import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ai_agent.providers import discover_providers  # noqa: E402
from ai_agent.redactor import (  # noqa: E402
    Redactor,
    contains_secret,
    find_secret_kinds,
    redact,
    secret_values_from_env,
)

# Fake secrets are built by concatenation so no secret-shaped literal is
# committed to the repository.
FAKE_SK = "sk-" + "a" * 24
FAKE_GHP = "ghp_" + "B" * 30
FAKE_PAT = "github_pat_" + "C" * 30
FAKE_AIZA = "AIza" + "D" * 30
FAKE_GSK = "gsk_" + "E" * 30
FAKE_PEM = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    + "F" * 64
    + "\n-----END RSA PRIVATE KEY-----"
)


class ProviderDiscoveryTests(unittest.TestCase):
    def test_empty_env_no_providers(self):
        self.assertEqual(discover_providers({}), [])

    def test_blank_values_skipped(self):
        env = {"GEMINI_API_KEY": "  ", "GROQ_API_KEY": ""}
        self.assertEqual(discover_providers(env), [])

    def test_single_providers(self):
        env = {
            "GEMINI_API_KEY": "g-key-123456",
            "DEEPSEEK_API_KEY": "d-key-123456",
            "GROQ_API_KEY": "q-key-123456",
            "MISTRAL_API_KEY": "m-key-123456",
            "HYPERBOLIC_API_KEY": "h-key-123456",
            "HUGGINGFACE_API_KEY": "hf-key-12345",
        }
        ids = [p.id for p in discover_providers(env)]
        self.assertEqual(
            ids,
            ["gemini", "deepseek", "groq", "mistral", "hyperbolic", "huggingface"],
        )

    def test_cerebras_rotations_and_dedupe(self):
        env = {
            "CEREBRAS_API_KEY": "same-key-123",
            "CEREBRAS_API_KEY_1": "same-key-123",
            "CEREBRAS_API_KEY_2": "other-key-12",
            "CEREBRAS_API_KEY_3": "third-key-12",
            "CEREBRAS_API_KEY_4": "ignored-key1",
        }
        ids = [p.id for p in discover_providers(env)]
        self.assertEqual(ids, ["cerebras", "cerebras-2", "cerebras-3"])

    def test_portkey_defaults_and_overrides(self):
        env = {
            "PORTKEY_API_KEY": "pk-1-1234567",
            "PORTKEY_API_KEY_2": "pk-2-1234567",
            "PORTKEY_GATEWAY_URL": "https://gateway.example/v1/",
            "PORTKEY_HEALTH_MODEL": "health-model-x",
            "PORTKEY_PROVIDER_KEY": "provider-key1",
        }
        providers = discover_providers(env)
        self.assertEqual([p.id for p in providers], ["portkey", "portkey-2"])
        self.assertEqual(providers[0].base_url, "https://gateway.example/v1")
        self.assertEqual(providers[0].model, "health-model-x")
        self.assertEqual(providers[0].api_key, "provider-key1")
        self.assertEqual(
            providers[0].extra_headers["x-portkey-api-key"], "pk-1-1234567"
        )

    def test_portkey_without_provider_key_uses_own_key(self):
        (provider,) = discover_providers({"PORTKEY_API_KEY_1": "pk-only-1234"})
        self.assertEqual(provider.api_key, "pk-only-1234")
        self.assertEqual(provider.base_url, "https://api.portkey.ai/v1")

    def test_cloudflare_slots(self):
        env = {}
        for i in range(1, 12):
            env[f"CF_API_TOKEN_{i}"] = f"cf-token-{i}-12345"
            env[f"CF_ACCOUNT_ID_{i}"] = f"acct{i}"
        providers = discover_providers(env)
        self.assertEqual(len(providers), 11)
        self.assertEqual(providers[0].id, "cloudflare-1")
        self.assertIn("/accounts/acct1/ai/v1", providers[0].base_url)

    def test_cloudflare_gateway_url_preferred(self):
        env = {
            "CF_API_TOKEN_3": "cf-token-3-12345",
            "CF_ACCOUNT_ID_3": "acct3",
            "CF_AI_GATEWAY_URL_3": "https://gateway.ai.cloudflare.com/v1/a/g/compat",
        }
        (provider,) = discover_providers(env)
        self.assertTrue(provider.base_url.endswith("/compat"))

    def test_cloudflare_token_without_account_or_gateway_skipped(self):
        self.assertEqual(
            discover_providers({"CF_API_TOKEN_1": "cf-token-123456"}), []
        )
        self.assertEqual(
            discover_providers({"CF_ACCOUNT_ID_1": "acct1"}), []
        )

    def test_cf_worker_shapes(self):
        env = {
            "CF_WORKER_URL": "https://worker.example/v1",
            "CF_WORKER_TOKEN": "worker-secret1",
            "CF_WORKER_URL_2": "https://w2.example/v1",
            "CF_WORKER_API_KEY_2": "worker-secret2",
            "CF_WORKER_3_URL": "https://w3.example/v1",
            "CF_WORKER_3_SECRET": "worker-secret3",
            "CF_WORKER_MODEL_2": "worker-model",
            "CF_WORKER_URL_4": "https://w4.example/v1",  # no key -> skipped
        }
        providers = discover_providers(env)
        self.assertEqual(
            [p.id for p in providers], ["cf-worker", "cf-worker-2", "cf-worker-3"]
        )
        self.assertEqual(providers[1].model, "worker-model")

    def test_key_never_in_repr_or_summary(self):
        (provider,) = discover_providers({"GEMINI_API_KEY": "super-secret-value"})
        self.assertNotIn("super-secret-value", repr(provider))
        self.assertNotIn("super-secret-value", str(provider.summary()))


class RedactorTests(unittest.TestCase):
    def test_pattern_secrets_redacted(self):
        for secret in (FAKE_SK, FAKE_GHP, FAKE_PAT, FAKE_AIZA, FAKE_GSK):
            out = redact(f"key is {secret} ok")
            self.assertNotIn(secret, out)
            self.assertIn("[REDACTED]", out)

    def test_pem_block_redacted_wholly(self):
        out = redact(f"before\n{FAKE_PEM}\nafter")
        self.assertNotIn("F" * 64, out)
        self.assertIn("before", out)
        self.assertIn("after", out)

    def test_unterminated_pem_redacted(self):
        out = redact("x\n-----BEGIN PRIVATE KEY-----\n" + "G" * 40)
        self.assertNotIn("G" * 40, out)

    def test_bearer_and_headers_and_url_credentials(self):
        self.assertNotIn(
            "abc123token", redact("Authorization: Bearer abc123token")
        )
        self.assertNotIn("abc123token", redact("x-api-key: abc123token"))
        out = redact("https://user:pass1234@example.com/path")
        self.assertNotIn("pass1234", out)
        self.assertIn("example.com", out)

    def test_exact_env_values_redacted(self):
        env = {"CF_API_TOKEN_1": "cf-plain-token-value", "OTHER": "not-a-secret-1"}
        values = secret_values_from_env(env)
        self.assertIn("cf-plain-token-value", values)
        self.assertNotIn("not-a-secret-1", values)
        out = redact("token cf-plain-token-value leaked", values)
        self.assertNotIn("cf-plain-token-value", out)

    def test_short_exact_values_ignored(self):
        self.assertEqual(redact("a b c", ["a", "b"]), "a b c")

    def test_find_kinds_reports_kinds_not_values(self):
        kinds = find_secret_kinds(f"{FAKE_SK} {FAKE_GHP}")
        self.assertIn("openai_style_key", kinds)
        self.assertIn("github_token", kinds)
        self.assertTrue(contains_secret(FAKE_AIZA))
        self.assertFalse(contains_secret("perfectly ordinary log line"))

    def test_redactor_from_env(self):
        redactor = Redactor.from_env({"GROQ_API_KEY": "groq-plain-value-1"})
        self.assertNotIn(
            "groq-plain-value-1", redactor.redact("k=groq-plain-value-1")
        )
        self.assertTrue(redactor.contains("groq-plain-value-1"))


if __name__ == "__main__":
    unittest.main()
