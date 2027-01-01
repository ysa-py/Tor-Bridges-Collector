# ai_agent — multi-provider AI failover router + guardrails

Rust crate (`crates/ai-agent`, binary `ai_agent`). This is the Rust port of
the retired `scripts/ai_agent/` Python package — the repo Quality Gate is
Python-free (`quality_gate py-check .` fails on any `.py` file), so the
package was ported 1:1, including its 76 unit tests. No network in tests
(mock transport), secrets from **environment variable names only** and
never printed, logged, or stored. The CLI contract is unchanged.

## Providers (skip-if-unset)

| Env names | Provider ids |
|---|---|
| `GEMINI_API_KEY`, `DEEPSEEK_API_KEY`, `GROQ_API_KEY`, `MISTRAL_API_KEY`, `HYPERBOLIC_API_KEY`, `HUGGINGFACE_API_KEY` | `gemini`, `deepseek`, `groq`, `mistral`, `hyperbolic`, `huggingface` |
| `CEREBRAS_API_KEY`, `CEREBRAS_API_KEY_1..3` | `cerebras`, `cerebras-1..3` |
| `PORTKEY_API_KEY`, `PORTKEY_API_KEY_1..3` + `PORTKEY_GATEWAY_URL`, `PORTKEY_HEALTH_MODEL`, `PORTKEY_PROVIDER_KEY` | `portkey`, `portkey-1..3` |
| `CF_ACCOUNT_ID_1..11` / `CF_AI_GATEWAY_URL_1..11` / `CF_API_TOKEN_1..11` | `cloudflare-1..11` |
| `CF_WORKER_URL[_1..11]` + `CF_WORKER_API_KEY[_i]` / `CF_WORKER_TOKEN[_i]` / `CF_WORKER_SECRET[_i]` (also `CF_WORKER_<i>_URL` shape, optional `CF_WORKER_MODEL[_i]`) | `cf-worker`, `cf-worker-1..11` |

Identical (kind, key) pairs are de-duplicated. All endpoints are called
OpenAI-compatibly (`POST {base}/chat/completions`, bearer credential;
Portkey also sends `x-portkey-api-key`) via the workspace reqwest
(blocking, rustls) transport, behind an injectable `Transport` trait.

## Routing

- **Health-scored rotation**: order by score (smoothed success rate, parse
  success rate, latency EWMA, consecutive-failure penalty); ties go to the
  least-recently-used provider. Providers in cooldown are skipped.
- **Failover** on HTTP 429 / 5xx / 401 / 403, timeout, network error,
  malformed JSON, empty content, and schema-invalid content. Other 4xx
  raise immediately (the request itself is wrong).
- **Backoff + jitter** between attempts (exponential, capped; `sleep` and
  `rng` are injectable). `Retry-After` sets the cooldown when present.
- **Budget**: token + estimated-cost caps checked *before* each attempt;
  actual usage (or an estimate) is charged after each answered call,
  including schema-invalid ones.
- **Strict JSON schemas** for `--expect patch` / `review`: exactly the
  documented keys/types, safe repo-relative paths, no secrets in a patch,
  no approve-with-critical-findings. One ```json fence is tolerated.
- **Durable health memory**: JSON with per-provider latency EWMA,
  cooldown-until, parse success, last failure class; saved atomically
  (tmp + fsync + rename, mode 0600). A corrupt file raises in the strict
  loader; the CLI recovers to empty **with a printed warning**.

## Guardrails

- **Redactor**: `sk-…`, `ghp_…`/`gho_…`…, `github_pat_…`, `AIza…`,
  `gsk_…`, PEM private-key blocks (including unterminated), `Bearer …`,
  `x-api-key: …`-style headers, URL credentials, and the exact values of
  all known secret env vars. Patch/diff secret rejection uses the same
  checks.
- **Error-span context slicer**: ±40 lines around error lines in a log
  (merged, numbered, capped, redacted); falls back to the log tail.
- **Anti-loop circuit breaker**: max 2 retries per normalised error hash,
  max 3 open AI PRs, `[skip ai]` guard in title/commit message.
- **Diff gates** (`gates` subcommand): ≤250 changed lines (`ai-fix`) /
  ≤400 (`ai-upgrade`); anti-cheating (deleted/weakened tests,
  `#[allow(warnings)]`, `#[ignore]`, `continue-on-error: true`,
  `@ts-ignore`/`@ts-nocheck`, `eslint-disable`, test-skip markers,
  signature/TLS weakening, `permissions: write-all`, binary files);
  updater-safety (signing pubkey removal/placeholder, plaintext `http://`
  update endpoint, endpoint removal).

## CLI (for workflows)

```bash
cargo run --locked --quiet -p ai-agent --bin ai_agent -- route  --expect patch --prompt-file prompt.txt --log-file ci.log
cargo run --locked --quiet -p ai-agent --bin ai_agent -- review --prompt-file diff.txt
cargo run --locked --quiet -p ai-agent --bin ai_agent -- gates  --mode ai-fix --diff-file change.diff --open-ai-prs 1
cargo run --locked --quiet -p ai-agent --bin ai_agent -- redact < ci.log > ci.redacted.log
cargo run --locked --quiet -p ai-agent --bin ai_agent -- health
# or build once: cargo build --locked -p ai-agent --bin ai_agent && ./target/debug/ai_agent <subcommand> ...
```

Exit codes: `0` ok · `1` gate failure · `2` no providers configured ·
`3` all providers failed · `4` budget exceeded · `5` usage/IO error.
`route --dry-run` lists providers in failover order without calling.
Health/state files default to `.ai-agent-health.json` /
`.ai-agent-state.json` (override with `--health-file` / `--state-file`);
persist them between workflow runs (e.g. actions/cache) for the health
memory and anti-loop counters to be durable.

## Tests (offline, mock transport only)

```bash
cargo test -p ai-agent --locked   # 76 tests, ported 1:1 from the Python suite
```
