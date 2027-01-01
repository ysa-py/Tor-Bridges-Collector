import json
import os
import random
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_agent.health import HealthStore, HealthStoreError  # noqa: E402
from ai_agent.providers import discover_providers  # noqa: E402
from ai_agent.redactor import Redactor  # noqa: E402
from ai_agent.router import (  # noqa: E402
    AllProvidersFailedError,
    Budget,
    BudgetExceededError,
    NoProvidersError,
    NonRetryableError,
    Router,
    TransportResponse,
)


def ok_body(content, prompt_tokens=10, completion_tokens=5):
    return json.dumps(
        {
            "choices": [{"message": {"content": content}}],
            "usage": {
                "prompt_tokens": prompt_tokens,
                "completion_tokens": completion_tokens,
            },
        }
    )


class MockTransport:
    """Scripted transport: provider id -> list of responses/exceptions."""

    def __init__(self, script):
        self.script = {k: list(v) for k, v in script.items()}
        self.calls = []

    def __call__(self, provider, payload, timeout):
        self.calls.append(provider.id)
        queue = self.script.get(provider.id)
        if not queue:
            raise AssertionError(f"unexpected call to {provider.id}")
        item = queue.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def make_router(env, transport, **kwargs):
    kwargs.setdefault("sleep", lambda _s: None)
    kwargs.setdefault("rng", random.Random(0))
    kwargs.setdefault("clock", lambda: 1_000_000.0)
    return Router(discover_providers(env), transport=transport, **kwargs)


ENV2 = {"GEMINI_API_KEY": "gemini-key-123", "GROQ_API_KEY": "groq-key-12345"}
PATCH_JSON = json.dumps(
    {
        "summary": "fix it",
        "patch": "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-x\n+y\n",
        "files": ["a.py"],
        "risk": "low",
        "tests": ["python -m unittest"],
    }
)


class RouterTests(unittest.TestCase):
    def test_no_providers(self):
        router = make_router({}, MockTransport({}))
        with self.assertRaises(NoProvidersError):
            router.route("hi")

    def test_first_provider_success(self):
        transport = MockTransport(
            {"gemini": [TransportResponse(200, ok_body("hello"))]}
        )
        result = make_router(ENV2, transport).route("hi")
        self.assertEqual(result.provider_id, "gemini")
        self.assertEqual(result.content, "hello")
        self.assertEqual(result.prompt_tokens, 10)

    def test_failover_on_429_then_success(self):
        transport = MockTransport(
            {
                "gemini": [TransportResponse(429, "slow down")],
                "groq": [TransportResponse(200, ok_body("from groq"))],
            }
        )
        router = make_router(ENV2, transport)
        result = router.route("hi")
        self.assertEqual(result.provider_id, "groq")
        self.assertEqual(result.attempts[0].failure_class, "rate_limited")
        health = router.health.peek("gemini")
        self.assertEqual(health.last_failure_class, "rate_limited")
        self.assertGreater(health.cooldown_until, 1_000_000.0)

    def test_failover_on_5xx_timeout_network_bad_json(self):
        env = dict(ENV2, MISTRAL_API_KEY="mistral-key-12",
                   DEEPSEEK_API_KEY="deepseek-key-1",
                   HYPERBOLIC_API_KEY="hyper-key-1234")
        transport = MockTransport(
            {
                "gemini": [TransportResponse(503, "down")],
                "deepseek": [TimeoutError("timed out")],
                "groq": [OSError("connection reset")],
                "mistral": [TransportResponse(200, "this is not json")],
                "hyperbolic": [TransportResponse(200, ok_body("finally"))],
            }
        )
        result = make_router(env, transport).route("hi")
        self.assertEqual(result.provider_id, "hyperbolic")
        classes = [a.failure_class for a in result.attempts]
        self.assertEqual(
            classes,
            ["server_error", "timeout", "network", "bad_json", None],
        )

    def test_failover_on_auth_and_schema_invalid(self):
        transport = MockTransport(
            {
                "gemini": [TransportResponse(401, "bad key")],
                "groq": [TransportResponse(200, ok_body(PATCH_JSON))],
            }
        )
        result = make_router(ENV2, transport).route("fix", expect="patch")
        self.assertEqual(result.parsed["summary"], "fix it")

        transport = MockTransport(
            {
                "gemini": [TransportResponse(200, ok_body('{"nope": true}'))],
                "groq": [TransportResponse(200, ok_body(PATCH_JSON))],
            }
        )
        router = make_router(ENV2, transport)
        result = router.route("fix", expect="patch")
        self.assertEqual(result.provider_id, "groq")
        self.assertEqual(router.health.peek("gemini").parse_successes, 0)
        self.assertEqual(router.health.peek("gemini").parse_attempts, 1)
        self.assertEqual(router.health.peek("groq").parse_successes, 1)

    def test_non_retryable_400_raises_immediately(self):
        transport = MockTransport({"gemini": [TransportResponse(400, "bad")]})
        with self.assertRaises(NonRetryableError):
            make_router(ENV2, transport).route("hi")
        self.assertEqual(transport.calls, ["gemini"])

    def test_all_failed(self):
        transport = MockTransport(
            {
                "gemini": [TransportResponse(500, "")],
                "groq": [TransportResponse(429, "")],
            }
        )
        with self.assertRaises(AllProvidersFailedError) as ctx:
            make_router(ENV2, transport).route("hi")
        self.assertEqual(len(ctx.exception.attempts), 2)
        self.assertNotIn("gemini-key-123", str(ctx.exception))

    def test_cooldown_provider_skipped(self):
        health = HealthStore()
        health.record_failure(
            "gemini", "rate_limited", cooldown_seconds=600, now=1_000_000.0
        )
        transport = MockTransport(
            {"groq": [TransportResponse(200, ok_body("ok"))]}
        )
        result = make_router(ENV2, transport, health=health).route("hi")
        self.assertEqual(result.provider_id, "groq")
        self.assertEqual(transport.calls, ["groq"])

    def test_all_in_cooldown_fails_without_calls(self):
        health = HealthStore()
        for pid in ("gemini", "groq"):
            health.record_failure(pid, "timeout", cooldown_seconds=60,
                                  now=1_000_000.0)
        transport = MockTransport({})
        with self.assertRaises(AllProvidersFailedError):
            make_router(ENV2, transport, health=health).route("hi")
        self.assertEqual(transport.calls, [])

    def test_health_score_orders_providers(self):
        health = HealthStore()
        for _ in range(10):
            health.record_success("groq", 100, now=999_000.0)
            health.record_failure("gemini", "server_error", now=999_000.0)
        router = make_router(ENV2, MockTransport({}), health=health)
        self.assertEqual(
            [p.id for p in router.ordered_providers()], ["groq", "gemini"]
        )

    def test_backoff_uses_injected_sleep_and_rng(self):
        sleeps = []
        transport = MockTransport(
            {
                "gemini": [TransportResponse(500, "")],
                "groq": [TransportResponse(200, ok_body("ok"))],
            }
        )
        router = make_router(
            ENV2, transport, sleep=sleeps.append, rng=random.Random(42)
        )
        router.route("hi")
        self.assertEqual(len(sleeps), 1)
        self.assertGreaterEqual(sleeps[0], 0.5)
        self.assertLessEqual(sleeps[0], 0.5 * 1.25)

    def test_retry_after_header_sets_cooldown(self):
        transport = MockTransport(
            {
                "gemini": [
                    TransportResponse(429, "", {"Retry-After": "120"})
                ],
                "groq": [TransportResponse(200, ok_body("ok"))],
            }
        )
        router = make_router(ENV2, transport)
        router.route("hi")
        self.assertEqual(
            router.health.peek("gemini").cooldown_until, 1_000_000.0 + 120
        )

    def test_budget_token_limit_blocks_before_call(self):
        transport = MockTransport({})
        router = make_router(
            ENV2, transport, budget=Budget(max_tokens=10, max_cost_usd=10)
        )
        with self.assertRaises(BudgetExceededError):
            router.route("hi", max_completion_tokens=100)
        self.assertEqual(transport.calls, [])

    def test_budget_cost_limit(self):
        transport = MockTransport({})
        router = make_router(
            ENV2, transport, budget=Budget(max_tokens=10**9, max_cost_usd=0.0)
        )
        with self.assertRaises(BudgetExceededError):
            router.route("hi")
        self.assertEqual(transport.calls, [])

    def test_budget_charged_on_success(self):
        transport = MockTransport(
            {"gemini": [TransportResponse(200, ok_body("ok", 1000, 1000))]}
        )
        budget = Budget(max_tokens=100_000, max_cost_usd=10)
        make_router(ENV2, transport, budget=budget).route(
            "hi", max_completion_tokens=1000
        )
        self.assertEqual(budget.used_tokens, 2000)
        self.assertGreater(budget.used_cost_usd, 0)

    def test_content_redacted_in_result(self):
        secret = "sk-" + "z" * 24
        transport = MockTransport(
            {"gemini": [TransportResponse(200, ok_body(f"leaked {secret}"))]}
        )
        result = make_router(ENV2, transport, redactor=Redactor()).route("hi")
        self.assertNotIn(secret, result.content)


class HealthStoreTests(unittest.TestCase):
    def test_save_load_roundtrip_atomic(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "sub", "health.json")
            store = HealthStore()
            store.record_success("gemini", 250, now=100.0)
            store.record_failure("groq", "timeout", 5000, 60, now=100.0)
            store.record_parse("gemini", True)
            store.save(path)
            loaded = HealthStore.load(path)
            self.assertEqual(loaded.peek("gemini").successes, 1)
            self.assertEqual(loaded.peek("gemini").latency_ewma_ms, 250)
            self.assertEqual(loaded.peek("groq").last_failure_class, "timeout")
            self.assertEqual(loaded.peek("groq").cooldown_until, 160.0)
            # No tmp files left behind by the atomic write.
            self.assertEqual(os.listdir(os.path.dirname(path)), ["health.json"])

    def test_missing_file_is_empty(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = HealthStore.load(os.path.join(tmp, "nope.json"))
            self.assertEqual(store.providers, {})

    def test_corrupt_file_raises_strict_and_recovers_lenient(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "health.json")
            with open(path, "w") as fh:
                fh.write("{not json")
            with self.assertRaises(HealthStoreError):
                HealthStore.load(path)
            recovered = HealthStore.load_or_empty(path)
            self.assertEqual(recovered.providers, {})
            self.assertIsNotNone(recovered.warning)

    def test_unknown_schema_rejected(self):
        with self.assertRaises(HealthStoreError):
            HealthStore.from_dict({"version": 99, "providers": {}})
        with self.assertRaises(HealthStoreError):
            HealthStore.from_dict(
                {"version": 1, "providers": {"x": {"bogus": 1}}}
            )

    def test_score_and_rotation_tiebreak(self):
        store = HealthStore()
        now = 1000.0
        # Identical records except last_used: least recently used first.
        store.record_success("a", 100, now=900.0)
        store.record_success("b", 100, now=800.0)
        self.assertEqual(store.order(["a", "b"], now), ["b", "a"])
        self.assertGreater(store.peek("a").score(now), 0.5)
        store.record_failure("a", "auth", cooldown_seconds=60, now=now)
        self.assertEqual(store.order(["a", "b"], now), ["b"])
        self.assertEqual(store.earliest_cooldown_end(["a", "b"], now), 1060.0)


if __name__ == "__main__":
    unittest.main()
