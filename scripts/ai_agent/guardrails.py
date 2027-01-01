"""Anti-loop circuit breaker and error-span context slicing."""

from __future__ import annotations

import hashlib
import json
import re
import time
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

try:
    from .health import atomic_write_json
    from .redactor import Redactor
except ImportError:  # pragma: no cover - direct script import
    from health import atomic_write_json  # type: ignore[no-redef]
    from redactor import Redactor  # type: ignore[no-redef]

MAX_RETRIES_PER_ERROR = 2
MAX_OPEN_AI_PRS = 3
CONTEXT_RADIUS = 40

_SKIP_AI_RE = re.compile(r"\[\s*skip\s+ai\s*\]", re.IGNORECASE)


def should_skip_ai(*texts: str | None) -> bool:
    """True if any text carries the ``[skip ai]`` guard marker."""
    return any(t and _SKIP_AI_RE.search(t) for t in texts)


def normalize_error(text: str) -> str:
    """Normalise an error/log excerpt so the same failure hashes equally.

    Timestamps, hex addresses, line/column numbers, durations and absolute
    paths are volatile between runs and are stripped before hashing.
    """
    out = text.lower()
    out = re.sub(r"\d{4}-\d{2}-\d{2}[t ]\d{2}:\d{2}:\d{2}(\.\d+)?(z|[+-]\d{2}:?\d{2})?", " ", out)
    out = re.sub(r"\b\d{2}:\d{2}:\d{2}(\.\d+)?\b", " ", out)
    out = re.sub(r"0x[0-9a-f]+", " ", out)
    out = re.sub(r"\b[0-9a-f]{32,}\b", " ", out)
    out = re.sub(r"(?:/[\w.\-]+)+", " ", out)  # absolute paths
    out = re.sub(r":\d+(?::\d+)?\b", " ", out)  # :line:col
    out = re.sub(r"\b\d+(\.\d+)?\s*(ms|s|sec|seconds|m|min)\b", " ", out)
    out = re.sub(r"\b\d+\b", " ", out)
    out = re.sub(r"\s+", " ", out).strip()
    return out


def error_hash(text: str) -> str:
    return hashlib.sha256(normalize_error(text).encode("utf-8")).hexdigest()[:32]


@dataclass
class AntiLoopGuard:
    """Circuit breaker against AI fix loops.

    Rules (all hard stops):
    * at most ``max_retries`` retries for the same error hash — the first
      attempt plus that many retries; the next attempt is refused;
    * at most ``max_open_ai_prs`` concurrently open AI PRs;
    * a ``[skip ai]`` marker anywhere in the triggering text refuses work.
    """

    max_retries: int = MAX_RETRIES_PER_ERROR
    max_open_ai_prs: int = MAX_OPEN_AI_PRS
    # error hash -> number of failed attempts recorded
    attempts: dict[str, int] = field(default_factory=dict)
    last_seen: dict[str, float] = field(default_factory=dict)

    def check(
        self,
        *,
        error_text: str | None = None,
        err_hash: str | None = None,
        open_ai_prs: int | None = None,
        trigger_texts: Iterable[str | None] = (),
    ) -> tuple[bool, str]:
        """(allowed, reason).  Reason is empty when allowed."""
        if should_skip_ai(*trigger_texts):
            return False, "[skip ai] guard present"
        if open_ai_prs is not None and open_ai_prs >= self.max_open_ai_prs:
            return (
                False,
                f"open AI PR limit reached ({open_ai_prs} >= {self.max_open_ai_prs})",
            )
        h = err_hash or (error_hash(error_text) if error_text else None)
        if h is not None:
            # attempts counts failures so far; the initial attempt plus
            # max_retries retries means failures > max_retries blocks.
            if self.attempts.get(h, 0) > self.max_retries:
                return (
                    False,
                    f"retry limit for error {h} reached "
                    f"({self.attempts[h]} failed attempts, max "
                    f"{self.max_retries} retries)",
                )
        return True, ""

    def record_failure(
        self, *, error_text: str | None = None, err_hash: str | None = None,
        now: float | None = None,
    ) -> str:
        h = err_hash or error_hash(error_text or "")
        self.attempts[h] = self.attempts.get(h, 0) + 1
        self.last_seen[h] = time.time() if now is None else now
        return h

    def record_success(
        self, *, error_text: str | None = None, err_hash: str | None = None
    ) -> None:
        h = err_hash or (error_hash(error_text) if error_text else None)
        if h is not None:
            self.attempts.pop(h, None)
            self.last_seen.pop(h, None)

    # -- persistence -----------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "version": 1,
            "attempts": dict(sorted(self.attempts.items())),
            "last_seen": dict(sorted(self.last_seen.items())),
        }

    @classmethod
    def from_dict(cls, data: Any, **kwargs: Any) -> "AntiLoopGuard":
        if not isinstance(data, dict) or data.get("version") != 1:
            raise ValueError("unsupported anti-loop state")
        attempts = data.get("attempts")
        last_seen = data.get("last_seen", {})
        if not isinstance(attempts, dict) or not isinstance(last_seen, dict):
            raise ValueError("corrupt anti-loop state")
        guard = cls(**kwargs)
        for key, value in attempts.items():
            if not isinstance(key, str) or isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise ValueError("corrupt anti-loop attempts")
            guard.attempts[key] = value
        for key, value in last_seen.items():
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                guard.last_seen[str(key)] = float(value)
        return guard

    def save(self, path: str | Path) -> None:
        atomic_write_json(path, self.to_dict())

    @classmethod
    def load(cls, path: str | Path, **kwargs: Any) -> "AntiLoopGuard":
        target = Path(path)
        if not target.exists():
            return cls(**kwargs)
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot read anti-loop state: {exc}") from exc
        return cls.from_dict(data, **kwargs)


def count_open_ai_prs(prs: Iterable[MappingLike]) -> int:
    """Count open AI PRs from dicts with title/branch/labels/state keys."""
    count = 0
    for pr in prs:
        state = str(pr.get("state", "open")).lower()
        if state != "open":
            continue
        title = str(pr.get("title", ""))
        branch = str(pr.get("branch", pr.get("head", "")))
        labels = pr.get("labels") or []
        label_names = {
            str(lbl.get("name", lbl) if isinstance(lbl, dict) else lbl).lower()
            for lbl in labels
        }
        if (
            branch.startswith(("ai/", "ai-", "ai-fix", "ai-upgrade"))
            or "ai" in label_names
            or "ai-fix" in label_names
            or "ai-upgrade" in label_names
            or title.lower().startswith(("[ai]", "[ai-fix]", "[ai-upgrade]"))
        ):
            count += 1
    return count


# typing alias kept simple to avoid importing Mapping generics at runtime
MappingLike = dict


# ---------------------------------------------------------------------------
# Error-span context slicer
# ---------------------------------------------------------------------------

_ERROR_LINE_RE = re.compile(
    r"(?i)\b(error|exception|panic|fatal|failed|failure|traceback|"
    r"assertion|undefined reference|cannot find|no such file)\b"
)
_FILE_LINE_RE = re.compile(
    r"(?P<file>[\w./\-]+\.[A-Za-z]{1,10}):(?P<line>\d+)(?::(?P<col>\d+))?"
)


@dataclass(frozen=True)
class ErrorSpan:
    file: str | None
    line: int  # 1-indexed line in the log (or in `file` when file is set)
    text: str


def extract_error_spans(log_text: str, max_spans: int = 20) -> list[ErrorSpan]:
    """Locate error lines and ``file:line`` references in a log."""
    spans: list[ErrorSpan] = []
    seen: set[tuple[str | None, int]] = set()
    for idx, line in enumerate(log_text.splitlines(), start=1):
        if not _ERROR_LINE_RE.search(line):
            continue
        match = _FILE_LINE_RE.search(line)
        if match:
            key = (match.group("file"), int(match.group("line")))
            span = ErrorSpan(key[0], key[1], line.strip())
        else:
            key = (None, idx)
            span = ErrorSpan(None, idx, line.strip())
        if key in seen:
            continue
        seen.add(key)
        spans.append(span)
        if len(spans) >= max_spans:
            break
    return spans


def slice_context(
    text: str,
    center_lines: Iterable[int],
    radius: int = CONTEXT_RADIUS,
    *,
    max_lines: int = 400,
    max_chars: int = 60_000,
    redactor: Redactor | None = None,
) -> str:
    """Extract ±``radius`` lines around each 1-indexed center line.

    Overlapping windows are merged, output lines are numbered, secrets are
    redacted, and the result is capped so a huge log cannot blow the token
    budget.  Windows are separated by a ``...`` marker.
    """
    lines = text.splitlines()
    if not lines:
        return ""
    windows: list[tuple[int, int]] = []
    for center in sorted(set(center_lines)):
        start = max(1, center - radius)
        end = min(len(lines), center + radius)
        if start > end:
            continue
        if windows and start <= windows[-1][1] + 1:
            windows[-1] = (windows[-1][0], max(windows[-1][1], end))
        else:
            windows.append((start, end))
    if not windows:
        return ""
    out: list[str] = []
    emitted = 0
    for wi, (start, end) in enumerate(windows):
        if wi:
            out.append("...")
        for lineno in range(start, end + 1):
            if emitted >= max_lines:
                out.append("... [context truncated]")
                result = "\n".join(out)
                return _finish(result, max_chars, redactor)
            out.append(f"{lineno}: {lines[lineno - 1]}")
            emitted += 1
    return _finish("\n".join(out), max_chars, redactor)


def _finish(result: str, max_chars: int, redactor: Redactor | None) -> str:
    if len(result) > max_chars:
        result = result[:max_chars] + "\n... [context truncated]"
    if redactor is not None:
        result = redactor.redact(result)
    return result


def slice_error_context(
    log_text: str,
    radius: int = CONTEXT_RADIUS,
    *,
    max_lines: int = 400,
    max_chars: int = 60_000,
    redactor: Redactor | None = None,
) -> str:
    """Slice ±``radius`` lines around every error line in a log.

    If no error line is recognised, the tail of the log is returned (the
    failure is almost always at the end) with the same caps/redaction.
    """
    spans = extract_error_spans(log_text)
    log_centers = [s.line for s in spans if s.file is None]
    # file:line spans point into source files, not the log; their log line
    # is still useful context, so find those lines by their text position.
    if spans and not log_centers:
        lines = log_text.splitlines()
        for span in spans:
            for idx, line in enumerate(lines, start=1):
                if span.text and span.text in line:
                    log_centers.append(idx)
                    break
    if not log_centers:
        total = len(log_text.splitlines())
        log_centers = [total] if total else []
    return slice_context(
        log_text,
        log_centers,
        radius,
        max_lines=max_lines,
        max_chars=max_chars,
        redactor=redactor,
    )
