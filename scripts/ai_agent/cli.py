"""Workflow CLI: route / review / gates / redact / health.

Secrets come from the environment only (see providers.py).  Every byte of
output passes through the redactor with the exact env secret values, so a
key can never reach workflow logs through this CLI.

Exit codes: 0 ok · 1 gate/validation failure · 2 no providers configured ·
3 all providers failed / non-retryable · 4 budget exceeded · 5 usage/IO error
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from collections.abc import Mapping, Sequence
from typing import Any, TextIO

try:
    from .gates import evaluate_diff
    from .guardrails import (
        AntiLoopGuard,
        count_open_ai_prs,
        error_hash,
        should_skip_ai,
        slice_error_context,
    )
    from .health import HealthStore
    from .providers import discover_providers
    from .redactor import Redactor, secret_values_from_env
    from .router import (
        AllProvidersFailedError,
        Budget,
        BudgetExceededError,
        NoProvidersError,
        NonRetryableError,
        Router,
        Transport,
    )
    from .schema import PATCH_SCHEMA_DESCRIPTION, REVIEW_SCHEMA_DESCRIPTION
except ImportError:  # pragma: no cover - direct script import
    from gates import evaluate_diff  # type: ignore[no-redef]
    from guardrails import (  # type: ignore[no-redef]
        AntiLoopGuard,
        count_open_ai_prs,
        error_hash,
        should_skip_ai,
        slice_error_context,
    )
    from health import HealthStore  # type: ignore[no-redef]
    from providers import discover_providers  # type: ignore[no-redef]
    from redactor import Redactor, secret_values_from_env  # type: ignore[no-redef]
    from router import (  # type: ignore[no-redef]
        AllProvidersFailedError,
        Budget,
        BudgetExceededError,
        NoProvidersError,
        NonRetryableError,
        Router,
        Transport,
    )
    from schema import PATCH_SCHEMA_DESCRIPTION, REVIEW_SCHEMA_DESCRIPTION  # type: ignore[no-redef]

EXIT_OK = 0
EXIT_GATE = 1
EXIT_NO_PROVIDERS = 2
EXIT_ALL_FAILED = 3
EXIT_BUDGET = 4
EXIT_USAGE = 5

DEFAULT_HEALTH_FILE = ".ai-agent-health.json"
DEFAULT_STATE_FILE = ".ai-agent-state.json"


def _read_input(path: str | None, stdin: TextIO) -> str:
    if path and path != "-":
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    return stdin.read()


class _Out:
    """Redacting output sink."""

    def __init__(self, stream: TextIO, redactor: Redactor) -> None:
        self.stream = stream
        self.redactor = redactor

    def write(self, text: str) -> None:
        self.stream.write(self.redactor.redact(text))

    def json(self, payload: Any) -> None:
        self.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")


def _build_router(
    env: Mapping[str, str],
    args: argparse.Namespace,
    transport: Transport | None,
    redactor: Redactor,
) -> tuple[Router, HealthStore]:
    providers = discover_providers(env)
    health = HealthStore.load_or_empty(args.health_file)
    router = Router(
        providers,
        transport=transport,
        health=health,
        budget=Budget(max_tokens=args.max_tokens, max_cost_usd=args.max_cost),
        redactor=redactor,
        exact_secret_values=secret_values_from_env(env),
    )
    return router, health


def _save_health(health: HealthStore, args: argparse.Namespace, err: _Out) -> None:
    try:
        health.save(args.health_file)
    except OSError as exc:
        err.write(f"warning: could not save health file: {exc}\n")


def _cmd_route(
    args: argparse.Namespace,
    env: Mapping[str, str],
    stdin: TextIO,
    out: _Out,
    err: _Out,
    transport: Transport | None,
    *,
    expect: str,
) -> int:
    redactor = out.redactor
    prompt = _read_input(args.prompt_file, stdin)
    if args.log_file:
        log_text = _read_input(args.log_file, stdin)
        context = slice_error_context(log_text, redactor=redactor)
        prompt = (prompt + "\n\nError context:\n" + context).strip()
    prompt = redactor.redact(prompt)
    if not prompt.strip():
        err.write("error: empty prompt\n")
        return EXIT_USAGE

    if should_skip_ai(args.title, args.commit_message):
        out.json({"skipped": True, "reason": "[skip ai] guard present"})
        return EXIT_OK

    router, health = _build_router(env, args, transport, redactor)
    if health.warning:
        err.write(f"warning: health file recovered: {health.warning}\n")
    if not router.providers:
        err.write("error: no AI providers configured (env vars unset)\n")
        return EXIT_NO_PROVIDERS
    if args.dry_run:
        out.json(
            {
                "dry_run": True,
                "providers_in_order": [
                    p.summary() for p in router.ordered_providers()
                ],
                "configured": [p.id for p in router.providers],
            }
        )
        return EXIT_OK

    system = args.system
    if expect == "patch":
        system = (system + "\n" if system else "") + PATCH_SCHEMA_DESCRIPTION
    elif expect == "review":
        system = (system + "\n" if system else "") + REVIEW_SCHEMA_DESCRIPTION

    try:
        result = router.route(
            prompt,
            system=system,
            expect=expect,
            model_override=args.model,
            timeout=args.timeout,
            max_completion_tokens=args.max_completion_tokens,
        )
    except BudgetExceededError as exc:
        _save_health(health, args, err)
        err.write(f"error: {exc}\n")
        return EXIT_BUDGET
    except (AllProvidersFailedError, NonRetryableError) as exc:
        _save_health(health, args, err)
        err.write(f"error: {exc}\n")
        if isinstance(exc, AllProvidersFailedError):
            out.json(
                {
                    "error": "all_providers_failed",
                    "attempts": [
                        {"provider": a.provider_id, "failure_class": a.failure_class}
                        for a in exc.attempts
                    ],
                }
            )
        return EXIT_ALL_FAILED
    _save_health(health, args, err)
    out.json(result.to_dict())
    return EXIT_OK


def _cmd_gates(
    args: argparse.Namespace,
    env: Mapping[str, str],
    stdin: TextIO,
    out: _Out,
    err: _Out,
) -> int:
    diff = _read_input(args.diff_file, stdin)
    violations: list[str] = []

    if should_skip_ai(args.title, args.commit_message):
        out.json({"passed": False, "skipped": True, "reason": "[skip ai] guard present"})
        return EXIT_GATE

    open_ai_prs = args.open_ai_prs
    if args.open_prs_file:
        try:
            prs = json.loads(_read_input(args.open_prs_file, stdin))
        except json.JSONDecodeError as exc:
            err.write(f"error: open PRs file is not valid JSON: {exc.msg}\n")
            return EXIT_USAGE
        if not isinstance(prs, list):
            err.write("error: open PRs file must contain a JSON list\n")
            return EXIT_USAGE
        open_ai_prs = count_open_ai_prs(prs)

    guard: AntiLoopGuard | None = None
    err_hash = None
    if args.error_file or open_ai_prs is not None:
        try:
            guard = AntiLoopGuard.load(args.state_file)
        except ValueError as exc:
            err.write(f"error: {exc}\n")
            return EXIT_USAGE
        error_text = _read_input(args.error_file, stdin) if args.error_file else None
        err_hash = error_hash(error_text) if error_text else None
        allowed, reason = guard.check(
            err_hash=err_hash,
            open_ai_prs=open_ai_prs,
            trigger_texts=(args.title, args.commit_message),
        )
        if not allowed:
            violations.append(f"anti-loop gate: {reason}")

    result = evaluate_diff(
        diff, mode=args.mode, exact_secret_values=secret_values_from_env(env)
    )
    payload = result.to_dict()
    if violations:
        payload["violations"] = violations + list(payload["violations"])  # type: ignore[arg-type]
        payload["passed"] = False
    if err_hash:
        payload["error_hash"] = err_hash
    out.json(payload)
    return EXIT_OK if payload["passed"] else EXIT_GATE


def _cmd_health(
    args: argparse.Namespace,
    env: Mapping[str, str],
    out: _Out,
    err: _Out,
) -> int:
    providers = discover_providers(env)
    health = HealthStore.load_or_empty(args.health_file)
    if health.warning:
        err.write(f"warning: health file recovered: {health.warning}\n")
    now = time.time()
    rows = []
    for provider in providers:
        h = health.peek(provider.id)
        rows.append(
            {
                **provider.summary(),
                "score": round(h.score(now), 4),
                "successes": h.successes,
                "failures": h.failures,
                "parse_successes": h.parse_successes,
                "parse_attempts": h.parse_attempts,
                "latency_ewma_ms": h.latency_ewma_ms,
                "cooldown_until": h.cooldown_until or None,
                "in_cooldown": h.in_cooldown(now),
                "last_failure_class": h.last_failure_class,
            }
        )
    rows.sort(key=lambda r: -float(r["score"]))  # type: ignore[arg-type]
    out.json({"providers": rows, "configured": len(rows)})
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ai_agent",
        description="Multi-provider AI failover router + guardrails. "
        "Secrets are read from the environment only and never printed.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    def route_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--prompt-file", help="prompt file (default: stdin)")
        p.add_argument("--log-file", help="log file; error context is sliced in")
        p.add_argument("--system", default=None)
        p.add_argument("--model", default=None, help="override provider model")
        p.add_argument("--timeout", type=float, default=60.0)
        p.add_argument("--max-tokens", type=int, default=200_000)
        p.add_argument("--max-cost", type=float, default=1.00)
        p.add_argument("--max-completion-tokens", type=int, default=4096)
        p.add_argument("--health-file", default=DEFAULT_HEALTH_FILE)
        p.add_argument("--title", default=None, help="checked for [skip ai]")
        p.add_argument("--commit-message", default=None, help="checked for [skip ai]")
        p.add_argument("--dry-run", action="store_true",
                       help="list providers in order, make no call")

    p_route = sub.add_parser("route", help="route a prompt with failover")
    route_args(p_route)
    p_route.add_argument("--expect", choices=("text", "patch", "review"),
                         default="text")

    p_review = sub.add_parser("review", help="route expecting a review JSON")
    route_args(p_review)

    p_gates = sub.add_parser("gates", help="run diff gates (exit 1 on failure)")
    p_gates.add_argument("--diff-file", help="diff file (default: stdin)")
    p_gates.add_argument("--mode", choices=("ai-fix", "ai-upgrade"),
                         default="ai-fix")
    p_gates.add_argument("--open-ai-prs", type=int, default=None)
    p_gates.add_argument("--open-prs-file",
                         help="JSON list of PRs to count AI PRs from")
    p_gates.add_argument("--error-file",
                         help="error log for the anti-loop retry check")
    p_gates.add_argument("--state-file", default=DEFAULT_STATE_FILE)
    p_gates.add_argument("--title", default=None)
    p_gates.add_argument("--commit-message", default=None)

    p_redact = sub.add_parser("redact", help="redact secrets from stdin/file")
    p_redact.add_argument("--file", help="input file (default: stdin)")

    p_health = sub.add_parser("health", help="show provider health (no secrets)")
    p_health.add_argument("--health-file", default=DEFAULT_HEALTH_FILE)
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    stdin: TextIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    transport: Transport | None = None,
) -> int:
    env = os.environ if env is None else env
    stdin = sys.stdin if stdin is None else stdin
    stdout = sys.stdout if stdout is None else stdout
    stderr = sys.stderr if stderr is None else stderr
    redactor = Redactor.from_env(env)
    out = _Out(stdout, redactor)
    err = _Out(stderr, redactor)
    args = build_parser().parse_args(argv)
    try:
        if args.command == "route":
            return _cmd_route(args, env, stdin, out, err, transport,
                              expect=args.expect)
        if args.command == "review":
            return _cmd_route(args, env, stdin, out, err, transport,
                              expect="review")
        if args.command == "gates":
            return _cmd_gates(args, env, stdin, out, err)
        if args.command == "redact":
            out.write(_read_input(args.file, stdin))
            return EXIT_OK
        if args.command == "health":
            return _cmd_health(args, env, out, err)
    except (OSError, UnicodeDecodeError) as exc:
        err.write(f"error: {exc}\n")
        return EXIT_USAGE
    return EXIT_USAGE  # pragma: no cover


if __name__ == "__main__":
    raise SystemExit(main())
