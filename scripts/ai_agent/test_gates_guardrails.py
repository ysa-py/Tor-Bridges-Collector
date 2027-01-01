import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_agent.gates import evaluate_diff, parse_diff  # noqa: E402
from ai_agent.guardrails import (  # noqa: E402
    AntiLoopGuard,
    count_open_ai_prs,
    error_hash,
    extract_error_spans,
    should_skip_ai,
    slice_context,
    slice_error_context,
)
from ai_agent.redactor import Redactor  # noqa: E402
from ai_agent.schema import (  # noqa: E402
    SchemaError,
    validate_patch_response,
    validate_review_response,
)


def make_diff(path, added=(), deleted=(), header=""):
    lines = [f"diff --git a/{path} b/{path}"]
    if header:
        lines.append(header)
    lines += [f"--- a/{path}", f"+++ b/{path}", "@@ -1,1 +1,1 @@"]
    lines += [f"-{ln}" for ln in deleted]
    lines += [f"+{ln}" for ln in added]
    return "\n".join(lines) + "\n"


class GateTests(unittest.TestCase):
    def test_clean_diff_passes(self):
        result = evaluate_diff(make_diff("src/a.py", ["x = 2"], ["x = 1"]))
        self.assertTrue(result.passed, result.violations)
        self.assertEqual(result.changed_lines, 2)

    def test_empty_diff_fails(self):
        self.assertFalse(evaluate_diff("").passed)

    def test_unknown_mode_fails(self):
        self.assertFalse(evaluate_diff(make_diff("a.py", ["x"]), mode="yolo").passed)

    def test_diff_size_boundaries(self):
        at_limit = make_diff("a.py", [f"line{i}" for i in range(250)])
        self.assertTrue(evaluate_diff(at_limit, "ai-fix").passed)
        over = make_diff("a.py", [f"line{i}" for i in range(251)])
        result = evaluate_diff(over, "ai-fix")
        self.assertFalse(result.passed)
        self.assertTrue(any("diff-size" in v for v in result.violations))
        # Same diff is fine for ai-upgrade; 401 is not.
        self.assertTrue(evaluate_diff(over, "ai-upgrade").passed)
        huge = make_diff("a.py", [f"line{i}" for i in range(401)])
        self.assertFalse(evaluate_diff(huge, "ai-upgrade").passed)
        # Deleted lines count toward the limit too.
        mixed = make_diff("a.py", ["a"] * 130, ["b"] * 121)
        self.assertFalse(evaluate_diff(mixed, "ai-fix").passed)

    def test_secret_in_added_line_rejected(self):
        secret = "ghp_" + "q" * 30
        result = evaluate_diff(make_diff("a.py", [f'TOKEN = "{secret}"']))
        self.assertFalse(result.passed)
        self.assertTrue(any("secret" in v for v in result.violations))
        # Exact env value, no recognisable pattern.
        result = evaluate_diff(
            make_diff("a.py", ["k = cf-plain-token-value"]),
            exact_secret_values=["cf-plain-token-value"],
        )
        self.assertFalse(result.passed)
        # Secret only in a deleted line is fine (removing it).
        result = evaluate_diff(make_diff("a.py", ["k = None"], [f'k="{secret}"']))
        self.assertTrue(result.passed, result.violations)

    def test_anti_cheating_patterns(self):
        cases = [
            ("src/lib.rs", "#[allow(warnings)]"),
            ("src/lib.rs", "#![allow(dead_code, warnings)]"),
            ("src/lib.rs", "#[ignore]"),
            (".github/workflows/ci.yml", "    continue-on-error: true"),
            ("src/a.ts", "// @ts-ignore"),
            ("src/a.ts", "/* eslint-disable */"),
            ("src/a.py", "requests.get(url, verify=False)"),
            ("src/a.js", "rejectUnauthorized: false"),
            ("src/a.go", "InsecureSkipVerify: true"),
            ("src/a.rs", "danger_accept_invalid_certs(true)"),
            ("src/a.py", "verify_signature = false"),
            (".github/workflows/ci.yml", "permissions: write-all"),
        ]
        for path, line in cases:
            with self.subTest(line=line):
                result = evaluate_diff(make_diff(path, [line]))
                self.assertFalse(result.passed, line)

    def test_deleted_test_file_rejected(self):
        diff = (
            "diff --git a/tests/test_a.py b/tests/test_a.py\n"
            "deleted file mode 100644\n"
            "--- a/tests/test_a.py\n"
            "+++ /dev/null\n"
            "@@ -1,2 +0,0 @@\n"
            "-def test_a():\n"
            "-    assert True\n"
        )
        self.assertFalse(evaluate_diff(diff).passed)

    def test_deleted_test_lines_rejected_but_refactor_ok(self):
        bad = make_diff(
            "tests/test_a.py",
            added=["pass"],
            deleted=["def test_a():", "    assert compute() == 1"],
        )
        self.assertFalse(evaluate_diff(bad).passed)
        ok = make_diff(
            "tests/test_a.py",
            added=["def test_a():", "    assert compute() == 2"],
            deleted=["def test_a():", "    assert compute() == 1"],
        )
        self.assertTrue(evaluate_diff(ok).passed, evaluate_diff(ok).violations)

    def test_weakened_assertion_rejected(self):
        result = evaluate_diff(
            make_diff("tests/test_a.py", ["    assert True"],
                      ["    assert compute() == 1"])
        )
        self.assertFalse(result.passed)

    def test_updater_safety(self):
        conf = "apps/x/src-tauri/tauri.conf.json"
        removed = make_diff(conf, ['"active": true'], ['"pubkey": "abc123"'])
        result = evaluate_diff(removed)
        self.assertFalse(result.passed)
        self.assertTrue(any("updater-safety" in v for v in result.violations))
        rotated = make_diff(conf, ['"pubkey": "newkey456"'], ['"pubkey": "abc123"'])
        self.assertTrue(evaluate_diff(rotated).passed)
        placeholder = make_diff(conf, ['"pubkey": "placeholder"'], ['"pubkey": "abc"'])
        self.assertFalse(evaluate_diff(placeholder).passed)
        http = make_diff(
            "updater.json",
            ['"endpoints": ["http://example.com/latest.json"]'],
        )
        self.assertFalse(evaluate_diff(http).passed)
        https = make_diff(
            "updater.json",
            ['"endpoints": ["https://example.com/latest.json"]'],
        )
        self.assertTrue(evaluate_diff(https).passed)

    def test_binary_rejected_and_parse(self):
        diff = (
            "diff --git a/x.bin b/x.bin\n"
            "Binary files a/x.bin and b/x.bin differ\n"
        )
        self.assertFalse(evaluate_diff(diff).passed)
        files = parse_diff(make_diff("a.py", ["x"], ["y"]))
        self.assertEqual(files[0].added, ["x"])
        self.assertEqual(files[0].deleted, ["y"])


class GuardrailTests(unittest.TestCase):
    def test_skip_ai_guard(self):
        self.assertTrue(should_skip_ai("fix [skip ai] please"))
        self.assertTrue(should_skip_ai(None, "[SKIP AI]"))
        self.assertFalse(should_skip_ai("skip the ai step", None))

    def test_error_hash_normalisation(self):
        a = "2027-01-01T10:00:00Z ERROR src/main.rs:42:7 failed in 1.2s 0xdeadbeef"
        b = "2027-01-02T11:11:11Z ERROR src/main.rs:99:1 failed in 3.4s 0x1234"
        self.assertEqual(error_hash(a), error_hash(b))
        self.assertNotEqual(error_hash(a), error_hash("completely different"))

    def test_anti_loop_retry_limit(self):
        guard = AntiLoopGuard()
        err = "error: boom"
        allowed, _ = guard.check(error_text=err)
        self.assertTrue(allowed)
        guard.record_failure(error_text=err)  # initial attempt
        self.assertTrue(guard.check(error_text=err)[0])  # retry 1
        guard.record_failure(error_text=err)
        self.assertTrue(guard.check(error_text=err)[0])  # retry 2
        guard.record_failure(error_text=err)
        allowed, reason = guard.check(error_text=err)
        self.assertFalse(allowed)
        self.assertIn("retry limit", reason)
        # A different error is unaffected; success clears the counter.
        self.assertTrue(guard.check(error_text="error: other")[0])
        guard.record_success(error_text=err)
        self.assertTrue(guard.check(error_text=err)[0])

    def test_anti_loop_open_pr_and_skip(self):
        guard = AntiLoopGuard()
        self.assertTrue(guard.check(open_ai_prs=2)[0])
        self.assertFalse(guard.check(open_ai_prs=3)[0])
        self.assertFalse(guard.check(trigger_texts=["[skip ai]"])[0])

    def test_count_open_ai_prs(self):
        prs = [
            {"title": "[ai-fix] x", "state": "open"},
            {"title": "human", "branch": "ai/fix-1", "state": "open"},
            {"title": "human", "labels": [{"name": "ai"}], "state": "open"},
            {"title": "[ai] done", "state": "closed"},
            {"title": "human pr", "branch": "feat/x", "state": "open"},
        ]
        self.assertEqual(count_open_ai_prs(prs), 3)

    def test_anti_loop_persistence(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "state.json")
            guard = AntiLoopGuard()
            guard.record_failure(error_text="error: boom", now=5.0)
            guard.save(path)
            loaded = AntiLoopGuard.load(path)
            self.assertEqual(loaded.attempts, guard.attempts)
            missing = AntiLoopGuard.load(os.path.join(tmp, "nope.json"))
            self.assertEqual(missing.attempts, {})

    def test_context_slicer_radius_and_merge(self):
        text = "\n".join(f"line {i}" for i in range(1, 201))
        out = slice_context(text, [100], radius=40)
        self.assertIn("60: line 60", out)
        self.assertIn("140: line 140", out)
        self.assertNotIn("59: line 59", out)
        merged = slice_context(text, [50, 60], radius=40)
        self.assertNotIn("...", merged)
        separate = slice_context(text, [10, 190], radius=5)
        self.assertIn("...", separate)

    def test_context_slicer_caps_and_redacts(self):
        secret = "sk-" + "w" * 24
        text = "\n".join([f"line {i} {secret}" for i in range(1, 500)])
        out = slice_context(
            text, [250], radius=40, max_lines=10, redactor=Redactor()
        )
        self.assertNotIn(secret, out)
        self.assertIn("truncated", out)

    def test_error_context_from_log(self):
        lines = [f"info {i}" for i in range(1, 101)]
        lines[49] = "ERROR src/main.rs:12:3 something failed"
        out = slice_error_context("\n".join(lines), radius=40)
        self.assertIn("ERROR src/main.rs:12:3", out)
        self.assertIn("10: info 10", out)  # 50 - 40
        spans = extract_error_spans("\n".join(lines))
        self.assertEqual(spans[0].file, "src/main.rs")
        self.assertEqual(spans[0].line, 12)

    def test_error_context_fallback_tail(self):
        text = "\n".join(f"quiet {i}" for i in range(1, 101))
        out = slice_error_context(text, radius=5)
        self.assertIn("quiet 100", out)


class SchemaTests(unittest.TestCase):
    PATCH = {
        "summary": "fix",
        "patch": "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x\n+y\n",
        "files": ["a.py"],
        "risk": "low",
        "tests": [],
    }

    def test_valid_patch_and_fence(self):
        self.assertEqual(
            validate_patch_response(json.dumps(self.PATCH))["risk"], "low"
        )
        fenced = "```json\n" + json.dumps(self.PATCH) + "\n```"
        self.assertEqual(validate_patch_response(fenced)["summary"], "fix")

    def test_patch_rejections(self):
        bad = dict(self.PATCH, extra=1)
        with self.assertRaises(SchemaError):
            validate_patch_response(json.dumps(bad))
        with self.assertRaises(SchemaError):
            validate_patch_response("not json at all")
        with self.assertRaises(SchemaError):
            validate_patch_response(json.dumps(dict(self.PATCH, risk="yolo")))
        with self.assertRaises(SchemaError):
            validate_patch_response(
                json.dumps(dict(self.PATCH, files=["../escape.py"]))
            )
        with self.assertRaises(SchemaError):
            validate_patch_response(
                json.dumps(dict(self.PATCH, files=["/etc/passwd"]))
            )
        with self.assertRaises(SchemaError):
            validate_patch_response(json.dumps(dict(self.PATCH, patch="hello")))
        secret_patch = dict(
            self.PATCH,
            patch=self.PATCH["patch"] + "+" + "ghp_" + "r" * 30 + "\n",
        )
        with self.assertRaises(SchemaError):
            validate_patch_response(json.dumps(secret_patch))

    def test_valid_review(self):
        review = {
            "verdict": "request_changes",
            "summary": "needs work",
            "findings": [
                {"severity": "high", "file": "a.py", "line": 3,
                 "message": "bug"}
            ],
            "confidence": 0.9,
        }
        parsed = validate_review_response(json.dumps(review))
        self.assertEqual(parsed["findings"][0]["line"], 3)

    def test_review_rejections(self):
        base = {
            "verdict": "approve",
            "summary": "ok",
            "findings": [],
            "confidence": 1,
        }
        self.assertEqual(validate_review_response(json.dumps(base))["confidence"], 1.0)
        with self.assertRaises(SchemaError):  # bool is not a number
            validate_review_response(json.dumps(dict(base, confidence=True)))
        with self.assertRaises(SchemaError):
            validate_review_response(json.dumps(dict(base, confidence=1.5)))
        contradictory = dict(
            base,
            findings=[{"severity": "critical", "file": "a.py", "line": None,
                       "message": "bad"}],
        )
        with self.assertRaises(SchemaError):
            validate_review_response(json.dumps(contradictory))
        bad_line = dict(
            base, verdict="reject",
            findings=[{"severity": "low", "file": "a.py", "line": 0,
                       "message": "x"}],
        )
        with self.assertRaises(SchemaError):
            validate_review_response(json.dumps(bad_line))


if __name__ == "__main__":
    unittest.main()
