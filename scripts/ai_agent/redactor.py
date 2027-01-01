"""Secret redaction for the AI agent.

Stdlib only.  Nothing in this module ever logs or returns a secret value:
``find_secret_kinds`` reports only the *kind* of secret that matched, and
``redact`` replaces secret material with a fixed placeholder.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Mapping

REDACTED = "[REDACTED]"

# Ordered: longest / most specific first so a PEM block is consumed whole
# before any inner pattern can partially match it.
_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
    ),
    # Unterminated PEM block (truncated log): redact to end of text.
    (
        "pem_private_key",
        re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*\Z", re.DOTALL),
    ),
    ("github_pat", re.compile(r"github_pat_[A-Za-z0-9_]{20,}")),
    ("github_token", re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_\-]{20,}")),
    ("groq_api_key", re.compile(r"gsk_[A-Za-z0-9_\-]{16,}")),
    # OpenAI-style keys, including sk-proj-... / sk-ant-... variants.
    ("openai_style_key", re.compile(r"sk-(?:[A-Za-z]+-)?[A-Za-z0-9_\-]{16,}")),
    ("bearer_token", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=\-]{8,}")),
    # Authorization / x-api-key style headers with a non-Bearer value.
    (
        "auth_header",
        re.compile(
            r"(?i)\b(?:x-api-key|x-portkey-api-key|api[-_]?key)\s*[:=]\s*[\"']?[A-Za-z0-9._~+/=\-]{8,}"
        ),
    ),
    # Credentials embedded in a URL: scheme://user:pass@host
    (
        "url_credentials",
        re.compile(r"(?i)\b([a-z][a-z0-9+.\-]*://)[^/\s:@]+:[^/\s@]+@"),
    ),
)

# Env var names whose *values* must always be treated as secrets when they
# appear verbatim in text (logs, model output, patches).  This is the exact
# allow-list from the workflow spec; values are read by the caller and passed
# in, never printed here.
SECRET_ENV_NAMES: tuple[str, ...] = (
    "GEMINI_API_KEY",
    "DEEPSEEK_API_KEY",
    "GROQ_API_KEY",
    "MISTRAL_API_KEY",
    "HYPERBOLIC_API_KEY",
    "HUGGINGFACE_API_KEY",
    "CEREBRAS_API_KEY",
    *(f"CEREBRAS_API_KEY_{i}" for i in range(1, 4)),
    "PORTKEY_API_KEY",
    *(f"PORTKEY_API_KEY_{i}" for i in range(1, 4)),
    "PORTKEY_PROVIDER_KEY",
    *(f"CF_API_TOKEN_{i}" for i in range(1, 12)),
    "CF_WORKER_API_KEY",
    "CF_WORKER_TOKEN",
    "CF_WORKER_SECRET",
    *(f"CF_WORKER_API_KEY_{i}" for i in range(1, 12)),
    *(f"CF_WORKER_TOKEN_{i}" for i in range(1, 12)),
    *(f"CF_WORKER_SECRET_{i}" for i in range(1, 12)),
)

_MIN_EXACT_LEN = 8


def secret_values_from_env(env: Mapping[str, str]) -> tuple[str, ...]:
    """Exact secret values present in *env* (known names only), longest first."""
    values = {
        env[name].strip()
        for name in SECRET_ENV_NAMES
        if env.get(name) and len(env[name].strip()) >= _MIN_EXACT_LEN
    }
    return tuple(sorted(values, key=len, reverse=True))


def _exact_values(exact_values: Iterable[str] | None) -> tuple[str, ...]:
    if not exact_values:
        return ()
    vals = {v for v in exact_values if v and len(v) >= _MIN_EXACT_LEN}
    return tuple(sorted(vals, key=len, reverse=True))


def redact(text: str, exact_values: Iterable[str] | None = None) -> str:
    """Return *text* with every recognised secret replaced by ``[REDACTED]``.

    Exact env values are removed first (they may not match any pattern, e.g.
    a Cloudflare token), then pattern-based secrets.
    """
    if not text:
        return text
    out = text
    for value in _exact_values(exact_values):
        out = out.replace(value, REDACTED)
    for _kind, pattern in _PATTERNS:
        if _kind == "url_credentials":
            out = pattern.sub(r"\1" + REDACTED + "@", out)
        else:
            out = pattern.sub(REDACTED, out)
    return out


def find_secret_kinds(
    text: str, exact_values: Iterable[str] | None = None
) -> list[str]:
    """Kinds of secret present in *text* (never the values), de-duplicated."""
    kinds: list[str] = []
    if not text:
        return kinds
    for value in _exact_values(exact_values):
        if value in text:
            kinds.append("exact_env_value")
            break
    for kind, pattern in _PATTERNS:
        if kind not in kinds and pattern.search(text):
            kinds.append(kind)
    return kinds


def contains_secret(text: str, exact_values: Iterable[str] | None = None) -> bool:
    return bool(find_secret_kinds(text, exact_values))


class Redactor:
    """Bound redactor carrying the exact secret values for one run."""

    def __init__(self, exact_values: Iterable[str] | None = None) -> None:
        self._exact = _exact_values(exact_values)

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "Redactor":
        return cls(secret_values_from_env(env))

    def redact(self, text: str) -> str:
        return redact(text, self._exact)

    def find_kinds(self, text: str) -> list[str]:
        return find_secret_kinds(text, self._exact)

    def contains(self, text: str) -> bool:
        return contains_secret(text, self._exact)
