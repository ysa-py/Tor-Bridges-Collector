import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_agent.cli import main  # noqa: E402
from ai_agent.router import TransportResponse  # noqa: E402

ENV = {"GEMINI_API_KEY": "gemini-secret-123", "GROQ_API_KEY": "groq-secret-1234"}


def ok(content):
    return TransportResponse(
        200,
        json.dumps(
            {
                "choices": [{"message": {"content": content}}],
                "usage": {"prompt_tokens": 3, "completion_tokens": 2},
            }
        ),
    )


class CliTests(unittest.TestCase):
    def run_cli(self, argv, env=None, stdin_text="", transport=None):
        stdout, stderr = io.StringIO(), io.StringIO()
        code = main(
            argv,
            env=ENV if env is None else env,
            stdin=io.StringIO(stdin_text),
            stdout=stdout,
            stderr=stderr,
            transport=transport,
        )
        return code, stdout.getvalue(), stderr.getvalue()

    def test_redact(self):
        secret = "sk-" + "m" * 24
        code, out, _ = self.run_cli(
            ["redact"], stdin_text=f"key {secret} and gemini-secret-123\n"
        )
        self.assertEqual(code, 0)
        self.assertNotIn(secret, out)
        self.assertNotIn("gemini-secret-123", out)

    def test_health_lists_providers_without_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = self.run_cli(
                ["health", "--health-file", os.path.join(tmp, "h.json")]
            )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["configured"], 2)
        self.assertNotIn("gemini-secret-123", out)
        self.assertNotIn("groq-secret-1234", out)

    def test_route_dry_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = self.run_cli(
                ["route", "--dry-run", "--health-file",
                 os.path.join(tmp, "h.json")],
                stdin_text="hello",
            )
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(
            [p["id"] for p in payload["providers_in_order"]],
            ["gemini", "groq"],
        )
        self.assertNotIn("secret", out)

    def test_route_no_providers_exit_2(self):
        code, _out, err = self.run_cli(["route"], env={}, stdin_text="hello")
        self.assertEqual(code, 2)
        self.assertIn("no AI providers", err)

    def test_route_success_and_health_saved(self):
        calls = []

        def transport(provider, payload, timeout):
            calls.append(provider.id)
            return ok("answer")

        with tempfile.TemporaryDirectory() as tmp:
            health_file = os.path.join(tmp, "h.json")
            code, out, _ = self.run_cli(
                ["route", "--health-file", health_file],
                stdin_text="question gemini-secret-123",
                transport=transport,
            )
            self.assertEqual(code, 0)
            payload = json.loads(out)
            self.assertEqual(payload["provider"], "gemini")
            self.assertNotIn("gemini-secret-123", out)
            with open(health_file) as fh:
                saved = json.load(fh)
            self.assertEqual(saved["providers"]["gemini"]["successes"], 1)
            self.assertNotIn("gemini-secret-123", json.dumps(saved))

    def test_route_failover_and_all_failed_exit_3(self):
        def transport(provider, payload, timeout):
            return TransportResponse(500, "down")

        with tempfile.TemporaryDirectory() as tmp:
            code, out, _err = self.run_cli(
                ["route", "--health-file", os.path.join(tmp, "h.json")],
                stdin_text="hello",
                transport=transport,
            )
        self.assertEqual(code, 3)
        payload = json.loads(out)
        self.assertEqual(len(payload["attempts"]), 2)

    def test_review_expectation(self):
        review = json.dumps(
            {
                "verdict": "approve",
                "summary": "fine",
                "findings": [],
                "confidence": 0.8,
            }
        )

        def transport(provider, payload, timeout):
            return ok(review)

        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = self.run_cli(
                ["review", "--health-file", os.path.join(tmp, "h.json")],
                stdin_text="diff here",
                transport=transport,
            )
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["parsed"]["verdict"], "approve")

    def test_route_skip_ai(self):
        code, out, _ = self.run_cli(
            ["route", "--title", "fix [skip ai]"], stdin_text="hello"
        )
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["skipped"])

    def test_gates_pass_and_fail(self):
        good = (
            "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
            "@@ -1 +1 @@\n-x\n+y\n"
        )
        code, out, _ = self.run_cli(["gates"], stdin_text=good)
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(out)["passed"])

        bad = (
            "diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n"
            "+++ b/src/lib.rs\n@@ -1 +1 @@\n-#[test]\n+#[ignore]\n"
        )
        code, out, _ = self.run_cli(["gates"], stdin_text=bad)
        self.assertEqual(code, 1)
        self.assertFalse(json.loads(out)["passed"])

    def test_gates_open_ai_pr_limit(self):
        good = (
            "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n"
            "@@ -1 +1 @@\n-x\n+y\n"
        )
        with tempfile.TemporaryDirectory() as tmp:
            code, out, _ = self.run_cli(
                ["gates", "--open-ai-prs", "3",
                 "--state-file", os.path.join(tmp, "s.json")],
                stdin_text=good,
            )
        self.assertEqual(code, 1)
        self.assertIn("anti-loop", out)

    def test_gates_skip_ai(self):
        code, out, _ = self.run_cli(
            ["gates", "--commit-message", "chore [skip ai]"], stdin_text=""
        )
        self.assertEqual(code, 1)
        self.assertTrue(json.loads(out)["skipped"])


if __name__ == "__main__":
    unittest.main()
