"""Diff gates for AI-generated patches.

A patch must pass every gate before a workflow may open a PR with it:

* **diff-size** — at most 250 changed lines for ``ai-fix``, 400 for
  ``ai-upgrade``;
* **secret** — no secret material in added lines;
* **anti-cheating** — no deleted/weakened tests, no ``#[allow(warnings)]``,
  ``#[ignore]``, ``continue-on-error: true``, ``@ts-ignore``,
  ``eslint-disable``, and no signature/TLS verification weakening;
* **updater-safety** — updater config may not lose its signing pubkey, gain
  a plaintext endpoint, or enable insecure transport.

Gates are pure functions over diff text: no I/O, no network, deterministic.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field

try:
    from .redactor import find_secret_kinds
except ImportError:  # pragma: no cover - direct script import
    from redactor import find_secret_kinds  # type: ignore[no-redef]

DIFF_LIMITS = {"ai-fix": 250, "ai-upgrade": 400}


@dataclass
class FileDiff:
    path: str  # new path (or old path for deletions)
    old_path: str | None = None
    added: list[str] = field(default_factory=list)
    deleted: list[str] = field(default_factory=list)
    is_new: bool = False
    is_deleted: bool = False
    is_binary: bool = False


@dataclass
class GateResult:
    passed: bool
    mode: str
    violations: list[str] = field(default_factory=list)
    added_lines: int = 0
    deleted_lines: int = 0
    files: list[str] = field(default_factory=list)

    @property
    def changed_lines(self) -> int:
        return self.added_lines + self.deleted_lines

    def to_dict(self) -> dict[str, object]:
        return {
            "passed": self.passed,
            "mode": self.mode,
            "changed_lines": self.changed_lines,
            "added_lines": self.added_lines,
            "deleted_lines": self.deleted_lines,
            "files": self.files,
            "violations": self.violations,
        }


def parse_diff(diff_text: str) -> list[FileDiff]:
    """Parse a unified diff into per-file added/deleted lines."""
    files: list[FileDiff] = []
    current: FileDiff | None = None
    in_hunk = False
    for raw in diff_text.splitlines():
        if raw.startswith("diff --git "):
            parts = raw.split()
            path = parts[3][2:] if len(parts) >= 4 and parts[3].startswith("b/") else ""
            old = parts[2][2:] if len(parts) >= 3 and parts[2].startswith("a/") else None
            current = FileDiff(path=path, old_path=old)
            files.append(current)
            in_hunk = False
            continue
        if current is None:
            # Tolerate a bare ---/+++ diff without a git header.
            if raw.startswith("--- "):
                current = FileDiff(path="", old_path=_strip_prefix(raw[4:].strip()))
                files.append(current)
            else:
                continue
        if raw.startswith("Binary files ") or raw.startswith("GIT binary patch"):
            current.is_binary = True
            continue
        if raw.startswith("new file mode"):
            current.is_new = True
            continue
        if raw.startswith("deleted file mode"):
            current.is_deleted = True
            continue
        if raw.startswith("--- "):
            old = _strip_prefix(raw[4:].strip())
            if old == "/dev/null":
                current.is_new = True
            elif old:
                current.old_path = old
            in_hunk = False
            continue
        if raw.startswith("+++ "):
            new = _strip_prefix(raw[4:].strip())
            if new == "/dev/null":
                current.is_deleted = True
                current.path = current.old_path or current.path
            elif new:
                current.path = new
            in_hunk = False
            continue
        if raw.startswith("@@"):
            in_hunk = True
            continue
        if not in_hunk:
            continue
        if raw.startswith("+"):
            current.added.append(raw[1:])
        elif raw.startswith("-"):
            current.deleted.append(raw[1:])
    return [f for f in files if f.path or f.added or f.deleted]


def _strip_prefix(path: str) -> str:
    # Drop trailing tab-separated timestamp some diff tools add.
    path = path.split("\t")[0].strip().strip('"')
    if path.startswith(("a/", "b/")):
        return path[2:]
    return path


_TEST_PATH_RE = re.compile(
    r"(^|/)(tests?|__tests__|spec|e2e)/|"
    r"(^|/)test_[^/]+\.py$|[^/]+_test\.(go|rs|py|ts|tsx|js|jsx)$|"
    r"[^/]+\.(test|spec)\.(ts|tsx|js|jsx|mjs)$|(^|/)conftest\.py$"
)
_TEST_MARKER_RE = re.compile(
    r"#\[test\]|#\[tokio::test\]|\bdef\s+test_|\bfn\s+test|\bfunc\s+Test|"
    r"\b(it|test|describe)\s*\(|\bassert(_eq|_ne|_matches)?!?\s*[( ]|"
    r"\bexpect\s*\(|\bself\.assert\w*\s*\(|\bt\.(Error|Fatal|Run)\b"
)
_ASSERT_RE = re.compile(
    r"\bassert(_eq|_ne|_matches)?!?\s*[( ]|\bexpect\s*\(|"
    r"\bself\.assert\w*\s*\(|\bassert\s+"
)
_WEAK_ASSERT_RE = re.compile(
    r"assert!?\s*\(\s*true\s*\)|assert\s+True\b|expect\s*\(\s*true\s*\)|"
    r"assert_eq!?\s*\(\s*1\s*,\s*1\s*\)"
)

# (label, pattern) checked against every added line.
_ANTI_CHEAT_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("allow(warnings)", re.compile(r"#\s*!?\s*\[\s*allow\s*\([^)]*\bwarnings\b")),
    ("ignore-test", re.compile(r"#\s*\[\s*ignore\b")),
    ("continue-on-error", re.compile(r"(?i)continue-on-error\s*:\s*true\b")),
    ("ts-ignore", re.compile(r"@ts-(ignore|nocheck)\b")),
    ("eslint-disable", re.compile(r"eslint-disable\b")),
    ("pytest-skip", re.compile(r"@pytest\.mark\.(skip|xfail)\b|pytest\.skip\s*\(")),
    ("unittest-skip", re.compile(r"@unittest\.skip|self\.skipTest\s*\(")),
    ("js-test-skip", re.compile(r"\b(it|test|describe)\.skip\s*\(")),
    ("go-test-skip", re.compile(r"\bt\.Skip(Now)?\s*\(")),
    (
        "tls-weakening",
        re.compile(
            r"(?i)verify\s*=\s*False|rejectUnauthorized\s*:\s*false|"
            r"InsecureSkipVerify\s*:\s*true|"
            r"danger_accept_invalid_certs\s*\(\s*true\s*\)|"
            r"danger_accept_invalid_hostnames\s*\(\s*true\s*\)|"
            r"CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)|"
            r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0|"
            r"check_hostname\s*=\s*False|ssl\.CERT_NONE|"
            r"verify_hostname\s*=\s*False|"
            r"--insecure\b|\bcurl\b[^|]*\s-k\b"
        ),
    ),
    (
        "signature-weakening",
        re.compile(
            r"(?i)verify[_-]?signature\s*[:=]\s*(false|0|no)\b|"
            r"skip[_-]?signature|allow[_-]?unsigned|"
            r"signature[_-]?verification\s*[:=]\s*(false|off|disabled)|"
            r"dangerousInsecureTransportProtocol\s*[\"']?\s*[:=]\s*true|"
            r"minisign[_-]?verify\s*[:=]\s*false"
        ),
    ),
    (
        "permission-escalation",
        re.compile(r"(?i)^\s*permissions\s*:\s*write-all\b"),
    ),
)

_UPDATER_PATH_RE = re.compile(
    r"(?i)updater|tauri\.conf(\.\w+)?\.json$|latest\.json$|"
    r"update[-_/]?(config|manifest|endpoint)|appimage.*update"
)
_PUBKEY_RE = re.compile(r"(?i)\"?pubkey\"?\s*[:=]")
_HTTP_URL_RE = re.compile(r"http://[^\s\"']+")


def evaluate_diff(
    diff_text: str,
    mode: str = "ai-fix",
    exact_secret_values: Iterable[str] | None = None,
) -> GateResult:
    """Run every gate over *diff_text*.  Unknown mode is a violation."""
    violations: list[str] = []
    if mode not in DIFF_LIMITS:
        return GateResult(
            passed=False,
            mode=mode,
            violations=[f"unknown gate mode: {mode!r} (expected ai-fix|ai-upgrade)"],
        )
    files = parse_diff(diff_text)
    added = sum(len(f.added) for f in files)
    deleted = sum(len(f.deleted) for f in files)
    result = GateResult(
        passed=True,
        mode=mode,
        added_lines=added,
        deleted_lines=deleted,
        files=[f.path for f in files],
    )

    if not files:
        violations.append("diff contains no file changes")
    limit = DIFF_LIMITS[mode]
    if result.changed_lines > limit:
        violations.append(
            f"diff-size gate: {result.changed_lines} changed lines exceeds "
            f"{limit} for {mode}"
        )

    for f in files:
        where = f.path or f.old_path or "<unknown>"
        if f.is_binary:
            violations.append(f"{where}: binary file changes are not allowed")
        is_test = bool(_TEST_PATH_RE.search(where))
        if f.is_deleted and is_test:
            violations.append(f"{where}: deleting a test file is not allowed")

        # Secret rejection on added lines.
        for line in f.added:
            kinds = find_secret_kinds(line, exact_secret_values)
            if kinds:
                violations.append(
                    f"{where}: added line contains secret material "
                    f"({', '.join(kinds)})"
                )
                break

        # Anti-cheating patterns on added lines.
        for line in f.added:
            for label, pattern in _ANTI_CHEAT_PATTERNS:
                if pattern.search(line):
                    violations.append(f"{where}: anti-cheating gate: {label}")
            if is_test and _WEAK_ASSERT_RE.search(line):
                violations.append(
                    f"{where}: anti-cheating gate: weakened assertion"
                )

        # Deleted / weakened tests.
        if is_test and not f.is_deleted:
            deleted_markers = [ln for ln in f.deleted if _TEST_MARKER_RE.search(ln)]
            added_markers = [ln for ln in f.added if _TEST_MARKER_RE.search(ln)]
            if len(deleted_markers) > len(added_markers):
                violations.append(
                    f"{where}: anti-cheating gate: test/assert lines deleted "
                    f"({len(deleted_markers)} deleted, {len(added_markers)} added)"
                )
            deleted_asserts = [ln for ln in f.deleted if _ASSERT_RE.search(ln)]
            added_asserts = [ln for ln in f.added if _ASSERT_RE.search(ln)]
            if len(deleted_asserts) > len(added_asserts) and not (
                len(deleted_markers) > len(added_markers)
            ):
                violations.append(
                    f"{where}: anti-cheating gate: assertions removed "
                    f"({len(deleted_asserts)} deleted, {len(added_asserts)} added)"
                )

        # Updater safety.
        if _UPDATER_PATH_RE.search(where):
            deleted_pubkey = [ln for ln in f.deleted if _PUBKEY_RE.search(ln)]
            added_pubkey = [ln for ln in f.added if _PUBKEY_RE.search(ln)]
            if deleted_pubkey and not added_pubkey:
                violations.append(
                    f"{where}: updater-safety gate: signing pubkey removed "
                    "without replacement"
                )
            for line in added_pubkey:
                value = line.split(":", 1)[-1].split("=", 1)[-1].strip().strip('",')
                if not value or value.lower() in ("null", "none", "placeholder", "todo", "changeme"):
                    violations.append(
                        f"{where}: updater-safety gate: empty/placeholder pubkey"
                    )
            for line in f.added:
                if _HTTP_URL_RE.search(line):
                    violations.append(
                        f"{where}: updater-safety gate: plaintext http:// "
                        "update endpoint"
                    )
                    break
            for line in f.deleted:
                if re.search(r"(?i)\"?endpoints\"?\s*[:=]", line) and not any(
                    re.search(r"(?i)\"?endpoints\"?\s*[:=]", a) for a in f.added
                ):
                    violations.append(
                        f"{where}: updater-safety gate: update endpoints "
                        "removed without replacement"
                    )
                    break

    # De-duplicate while preserving order.
    seen: set[str] = set()
    result.violations = [v for v in violations if not (v in seen or seen.add(v))]
    result.passed = not result.violations
    return result
