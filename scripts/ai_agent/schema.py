"""Strict JSON schema validation for model patch / review responses.

"Strict" means: the model output must be exactly one JSON object (a single
```json fenced block is tolerated), with exactly the documented keys, exact
types (``bool`` is not an ``int``), bounded lengths, safe repo-relative
paths, and no secret material anywhere in a patch.  Anything else is a
validation failure and triggers provider failover in the router.
"""

from __future__ import annotations

import json
import re
from typing import Any

try:
    from .redactor import find_secret_kinds
except ImportError:  # pragma: no cover - direct script import
    from redactor import find_secret_kinds  # type: ignore[no-redef]


class SchemaError(ValueError):
    """Model output did not match the required schema."""


PATCH_SCHEMA_DESCRIPTION = (
    'Respond with ONLY a JSON object: {"summary": str, "patch": str '
    "(unified diff), \"files\": [str], \"risk\": \"low\"|\"medium\"|\"high\", "
    '"tests": [str]}. No extra keys, no prose outside the JSON.'
)
REVIEW_SCHEMA_DESCRIPTION = (
    'Respond with ONLY a JSON object: {"verdict": '
    '"approve"|"request_changes"|"reject", "summary": str, "findings": '
    '[{"severity": "info"|"low"|"medium"|"high"|"critical", "file": str, '
    '"line": int|null, "message": str}], "confidence": number 0..1}. '
    "No extra keys, no prose outside the JSON."
)

_MAX_SUMMARY = 2000
_MAX_PATCH = 200_000
_MAX_FILES = 50
_MAX_TESTS = 50
_MAX_FINDINGS = 100
_MAX_MESSAGE = 2000

_FENCE_RE = re.compile(r"\A```(?:json)?\s*\n(.*?)\n?```\s*\Z", re.DOTALL)


def extract_json_object(content: str) -> dict[str, Any]:
    """Parse *content* as exactly one JSON object or raise SchemaError."""
    if not isinstance(content, str) or not content.strip():
        raise SchemaError("empty model output")
    text = content.strip()
    fence = _FENCE_RE.match(text)
    if fence:
        text = fence.group(1).strip()
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise SchemaError(f"model output is not valid JSON: {exc.msg}") from exc
    if not isinstance(data, dict):
        raise SchemaError("model output JSON is not an object")
    return data


def _exact_keys(data: dict[str, Any], required: set[str], what: str) -> None:
    keys = set(data)
    if keys != required:
        missing = sorted(required - keys)
        extra = sorted(keys - required)
        raise SchemaError(
            f"{what} keys mismatch (missing={missing}, extra={extra})"
        )


def _str(value: Any, name: str, max_len: int, *, allow_empty: bool = False) -> str:
    if not isinstance(value, str):
        raise SchemaError(f"{name} must be a string")
    if not allow_empty and not value.strip():
        raise SchemaError(f"{name} must not be empty")
    if len(value) > max_len:
        raise SchemaError(f"{name} exceeds {max_len} characters")
    return value


def _str_list(value: Any, name: str, max_items: int, max_len: int = 500) -> list[str]:
    if not isinstance(value, list):
        raise SchemaError(f"{name} must be a list")
    if len(value) > max_items:
        raise SchemaError(f"{name} exceeds {max_items} items")
    return [_str(item, f"{name}[{i}]", max_len) for i, item in enumerate(value)]


def _safe_path(path: str, name: str) -> str:
    if path.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:[\\/]", path):
        raise SchemaError(f"{name} must be a repo-relative path: {path!r}")
    parts = path.replace("\\", "/").split("/")
    if ".." in parts or "" in parts or "." in parts:
        raise SchemaError(f"{name} contains an unsafe path component: {path!r}")
    if parts[0] == ".git":
        raise SchemaError(f"{name} must not point inside .git: {path!r}")
    return path


def validate_patch_response(
    content: str, exact_secret_values: Any = None
) -> dict[str, Any]:
    """Validate a patch response; returns the normalised dict."""
    data = extract_json_object(content)
    _exact_keys(data, {"summary", "patch", "files", "risk", "tests"}, "patch")
    summary = _str(data["summary"], "summary", _MAX_SUMMARY)
    patch = _str(data["patch"], "patch", _MAX_PATCH)
    files = [_safe_path(p, "files[]") for p in _str_list(data["files"], "files", _MAX_FILES)]
    if not files:
        raise SchemaError("files must not be empty")
    if len(set(files)) != len(files):
        raise SchemaError("files contains duplicates")
    risk = data["risk"]
    if risk not in ("low", "medium", "high"):
        raise SchemaError("risk must be low|medium|high")
    tests = _str_list(data["tests"], "tests", _MAX_TESTS)
    if "diff --git " not in patch and not (
        patch.startswith("--- ") and "\n+++ " in patch
    ):
        raise SchemaError("patch is not a unified diff")
    kinds = find_secret_kinds(patch, exact_secret_values)
    if kinds:
        raise SchemaError(f"patch contains secret material ({', '.join(kinds)})")
    kinds = find_secret_kinds(summary, exact_secret_values)
    if kinds:
        raise SchemaError(f"summary contains secret material ({', '.join(kinds)})")
    return {
        "summary": summary,
        "patch": patch,
        "files": files,
        "risk": risk,
        "tests": tests,
    }


def validate_review_response(content: str) -> dict[str, Any]:
    """Validate a review response; returns the normalised dict."""
    data = extract_json_object(content)
    _exact_keys(data, {"verdict", "summary", "findings", "confidence"}, "review")
    verdict = data["verdict"]
    if verdict not in ("approve", "request_changes", "reject"):
        raise SchemaError("verdict must be approve|request_changes|reject")
    summary = _str(data["summary"], "summary", _MAX_SUMMARY)
    raw_findings = data["findings"]
    if not isinstance(raw_findings, list):
        raise SchemaError("findings must be a list")
    if len(raw_findings) > _MAX_FINDINGS:
        raise SchemaError(f"findings exceeds {_MAX_FINDINGS} items")
    findings = []
    for i, item in enumerate(raw_findings):
        if not isinstance(item, dict):
            raise SchemaError(f"findings[{i}] must be an object")
        _exact_keys(item, {"severity", "file", "line", "message"}, f"findings[{i}]")
        severity = item["severity"]
        if severity not in ("info", "low", "medium", "high", "critical"):
            raise SchemaError(f"findings[{i}].severity is invalid")
        file = _safe_path(
            _str(item["file"], f"findings[{i}].file", 500), f"findings[{i}].file"
        )
        line = item["line"]
        if line is not None and (
            isinstance(line, bool) or not isinstance(line, int) or line < 1
        ):
            raise SchemaError(f"findings[{i}].line must be a positive int or null")
        message = _str(item["message"], f"findings[{i}].message", _MAX_MESSAGE)
        findings.append(
            {"severity": severity, "file": file, "line": line, "message": message}
        )
    confidence = data["confidence"]
    if (
        isinstance(confidence, bool)
        or not isinstance(confidence, (int, float))
        or not (0.0 <= float(confidence) <= 1.0)
    ):
        raise SchemaError("confidence must be a number in [0, 1]")
    if verdict == "approve" and any(
        f["severity"] in ("high", "critical") for f in findings
    ):
        raise SchemaError("approve verdict contradicts high/critical findings")
    return {
        "verdict": verdict,
        "summary": summary,
        "findings": findings,
        "confidence": float(confidence),
    }


def validate_response(
    kind: str, content: str, exact_secret_values: Any = None
) -> dict[str, Any] | str:
    """Validate *content* for kind patch|review|text."""
    if kind == "patch":
        return validate_patch_response(content, exact_secret_values)
    if kind == "review":
        return validate_review_response(content)
    if kind == "text":
        if not isinstance(content, str) or not content.strip():
            raise SchemaError("empty model output")
        return content
    raise SchemaError(f"unknown response kind: {kind!r}")
