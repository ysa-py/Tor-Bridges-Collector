//! Provider discovery from environment variable *names* only.
//!
//! Secrets are read exclusively from the env names enumerated in the spec.
//! Unset / blank variables are skipped silently (a workflow may configure
//! any subset). A provider's key is never shown in `Debug` or in any
//! summary. Rust port of the retired `scripts/ai_agent/providers.py`.

use std::collections::{HashMap, HashSet};
use std::fmt;

use serde_json::{json, Value};

/// One configured AI endpoint. `api_key` is write-only in practice.
#[derive(Clone, PartialEq)]
pub struct Provider {
    /// e.g. "gemini", "cerebras-2", "cloudflare-3", "cf-worker-1"
    pub id: String,
    /// Family, used for pricing / failure policy.
    pub kind: String,
    /// OpenAI-compatible base; /chat/completions is appended.
    pub base_url: String,
    pub model: String,
    pub api_key: String,
    /// Discovery order; lower is preferred on ties.
    pub priority: usize,
    pub extra_headers: Vec<(String, String)>,
    /// Env names this provider was built from (names only, safe to print).
    pub env_names: Vec<String>,
}

impl fmt::Debug for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // api_key and extra_headers deliberately excluded (secret material).
        f.debug_struct("Provider")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("base_url", &self.base_url)
            .field("model", &self.model)
            .field("priority", &self.priority)
            .field("env_names", &self.env_names)
            .finish()
    }
}

impl Provider {
    /// Secret-free description safe for logs / CLI output.
    pub fn summary(&self) -> Value {
        json!({
            "id": self.id,
            "kind": self.kind,
            "base_url": self.base_url,
            "model": self.model,
            "env_names": self.env_names,
        })
    }

    pub fn extra_header(&self, name: &str) -> Option<&str> {
        self.extra_headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

fn get(env: &HashMap<String, String>, name: &str) -> String {
    env.get(name)
        .map(|v| v.trim().to_string())
        .unwrap_or_default()
}

/// (env name, id, kind, base_url, default model) for single-key providers.
const SINGLE: &[(&str, &str, &str, &str, &str)] = &[
    (
        "GEMINI_API_KEY",
        "gemini",
        "gemini",
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "gemini-2.0-flash",
    ),
    (
        "DEEPSEEK_API_KEY",
        "deepseek",
        "deepseek",
        "https://api.deepseek.com/v1",
        "deepseek-chat",
    ),
    (
        "GROQ_API_KEY",
        "groq",
        "groq",
        "https://api.groq.com/openai/v1",
        "llama-3.3-70b-versatile",
    ),
    (
        "MISTRAL_API_KEY",
        "mistral",
        "mistral",
        "https://api.mistral.ai/v1",
        "mistral-small-latest",
    ),
    (
        "HYPERBOLIC_API_KEY",
        "hyperbolic",
        "hyperbolic",
        "https://api.hyperbolic.xyz/v1",
        "meta-llama/Meta-Llama-3.1-70B-Instruct",
    ),
    (
        "HUGGINGFACE_API_KEY",
        "huggingface",
        "huggingface",
        "https://router.huggingface.co/v1",
        "meta-llama/Llama-3.1-8B-Instruct",
    ),
];

struct Discoverer {
    providers: Vec<Provider>,
    seen: HashSet<(String, String)>,
}

impl Discoverer {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        pid: &str,
        kind: &str,
        base_url: &str,
        model: &str,
        api_key: String,
        env_names: Vec<String>,
        extra_headers: Vec<(String, String)>,
        dedupe_key: Option<String>,
    ) {
        if api_key.is_empty() || base_url.is_empty() {
            return;
        }
        // Portkey rotations share the downstream provider key but differ in
        // their own gateway key, so they pass that as the dedupe key.
        let dedupe = (
            kind.to_string(),
            dedupe_key.unwrap_or_else(|| api_key.clone()),
        );
        if !self.seen.insert(dedupe) {
            return;
        }
        let priority = self.providers.len();
        self.providers.push(Provider {
            id: pid.to_string(),
            kind: kind.to_string(),
            base_url: base_url.trim_end_matches('/').to_string(),
            model: model.to_string(),
            api_key,
            priority,
            extra_headers,
            env_names,
        });
    }
}

/// Build the provider list from *env*; unset providers are skipped.
///
/// Identical (kind, key) pairs are de-duplicated, so configuring both
/// `CEREBRAS_API_KEY` and `CEREBRAS_API_KEY_1` with the same value yields
/// one provider, not two attempts against the same quota.
pub fn discover_providers(env: &HashMap<String, String>) -> Vec<Provider> {
    let mut d = Discoverer {
        providers: Vec::new(),
        seen: HashSet::new(),
    };

    for (env_name, pid, kind, base_url, model) in SINGLE {
        d.add(
            pid,
            kind,
            base_url,
            model,
            get(env, env_name),
            vec![env_name.to_string()],
            Vec::new(),
            None,
        );
    }

    // Cerebras: base key plus _1.._3 rotations.
    for suffix in ["", "_1", "_2", "_3"] {
        let name = format!("CEREBRAS_API_KEY{suffix}");
        let pid = if suffix.is_empty() {
            "cerebras".to_string()
        } else {
            format!("cerebras{}", suffix.replace('_', "-"))
        };
        let key = get(env, &name);
        d.add(
            &pid,
            "cerebras",
            "https://api.cerebras.ai/v1",
            "llama-3.3-70b",
            key,
            vec![name],
            Vec::new(),
            None,
        );
    }

    // Portkey gateway: base key plus _1.._3. The gateway URL, health model
    // and downstream provider key are shared across the rotations.
    let portkey_url = {
        let v = get(env, "PORTKEY_GATEWAY_URL");
        if v.is_empty() {
            "https://api.portkey.ai/v1".to_string()
        } else {
            v
        }
    };
    let portkey_model = {
        let v = get(env, "PORTKEY_HEALTH_MODEL");
        if v.is_empty() {
            "gpt-4o-mini".to_string()
        } else {
            v
        }
    };
    let portkey_provider_key = get(env, "PORTKEY_PROVIDER_KEY");
    for suffix in ["", "_1", "_2", "_3"] {
        let name = format!("PORTKEY_API_KEY{suffix}");
        let key = get(env, &name);
        if key.is_empty() {
            continue;
        }
        let pid = if suffix.is_empty() {
            "portkey".to_string()
        } else {
            format!("portkey{}", suffix.replace('_', "-"))
        };
        let headers = vec![("x-portkey-api-key".to_string(), key.clone())];
        let mut env_names = vec![name];
        if !get(env, "PORTKEY_GATEWAY_URL").is_empty() {
            env_names.push("PORTKEY_GATEWAY_URL".to_string());
        }
        if !get(env, "PORTKEY_HEALTH_MODEL").is_empty() {
            env_names.push("PORTKEY_HEALTH_MODEL".to_string());
        }
        if !portkey_provider_key.is_empty() {
            env_names.push("PORTKEY_PROVIDER_KEY".to_string());
        }
        // When a downstream provider key is configured it is the bearer
        // credential and the Portkey key travels in its own header;
        // otherwise the Portkey key itself is the bearer credential.
        let bearer = if portkey_provider_key.is_empty() {
            key.clone()
        } else {
            portkey_provider_key.clone()
        };
        d.add(
            &pid,
            "portkey",
            &portkey_url,
            &portkey_model,
            bearer,
            env_names,
            headers,
            Some(key),
        );
    }

    // Cloudflare AI Gateway / Workers AI: _1.._11 account slots. A slot is
    // usable only with a token and either a gateway URL or an account id.
    for i in 1..12 {
        let token_name = format!("CF_API_TOKEN_{i}");
        let account_name = format!("CF_ACCOUNT_ID_{i}");
        let gateway_name = format!("CF_AI_GATEWAY_URL_{i}");
        let token = get(env, &token_name);
        if token.is_empty() {
            continue;
        }
        let gateway = get(env, &gateway_name);
        let account = get(env, &account_name);
        let (base_url, env_names) = if !gateway.is_empty() {
            (gateway, vec![token_name, gateway_name])
        } else if !account.is_empty() {
            (
                format!("https://api.cloudflare.com/client/v4/accounts/{account}/ai/v1"),
                vec![token_name, account_name],
            )
        } else {
            continue;
        };
        d.add(
            &format!("cloudflare-{i}"),
            "cloudflare",
            &base_url,
            "@cf/meta/llama-3.1-8b-instruct",
            token,
            env_names,
            Vec::new(),
            None,
        );
    }

    // Cloudflare Workers (CF_WORKER_*): a worker URL plus a bearer secret.
    // Supported shapes, unnumbered and _1.._11:
    //   CF_WORKER_URL[_i]  +  CF_WORKER_API_KEY[_i] | CF_WORKER_TOKEN[_i]
    //                         | CF_WORKER_SECRET[_i]
    //   CF_WORKER_<i>_URL  +  CF_WORKER_<i>_API_KEY | _TOKEN | _SECRET
    // CF_WORKER_MODEL[_i] optionally overrides the model name sent.
    for i in 0..12 {
        let suffix = if i == 0 {
            String::new()
        } else {
            format!("_{i}")
        };
        let url = {
            let a = get(env, &format!("CF_WORKER_URL{suffix}"));
            if !a.is_empty() {
                a
            } else {
                get(env, &format!("CF_WORKER{suffix}_URL"))
            }
        };
        if url.is_empty() {
            continue;
        }
        let mut key = String::new();
        let mut key_name = String::new();
        for candidate in [
            format!("CF_WORKER_API_KEY{suffix}"),
            format!("CF_WORKER_TOKEN{suffix}"),
            format!("CF_WORKER_SECRET{suffix}"),
            format!("CF_WORKER{suffix}_API_KEY"),
            format!("CF_WORKER{suffix}_TOKEN"),
            format!("CF_WORKER{suffix}_SECRET"),
        ] {
            let value = get(env, &candidate);
            if !value.is_empty() {
                key = value;
                key_name = candidate;
                break;
            }
        }
        if key.is_empty() {
            continue;
        }
        let model = {
            let a = get(env, &format!("CF_WORKER_MODEL{suffix}"));
            let b = get(env, &format!("CF_WORKER{suffix}_MODEL"));
            if !a.is_empty() {
                a
            } else if !b.is_empty() {
                b
            } else {
                "default".to_string()
            }
        };
        let pid = if i == 0 {
            "cf-worker".to_string()
        } else {
            format!("cf-worker-{i}")
        };
        let url_name = if !get(env, &format!("CF_WORKER_URL{suffix}")).is_empty() {
            format!("CF_WORKER_URL{suffix}")
        } else {
            format!("CF_WORKER{suffix}_URL")
        };
        d.add(
            &pid,
            "cf_worker",
            &url,
            &model,
            key,
            vec![url_name, key_name],
            Vec::new(),
            None,
        );
    }

    d.providers
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> HashMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    fn ids(providers: &[Provider]) -> Vec<&str> {
        providers.iter().map(|p| p.id.as_str()).collect()
    }

    #[test]
    fn empty_env_no_providers() {
        assert!(discover_providers(&HashMap::new()).is_empty());
    }

    #[test]
    fn blank_values_skipped() {
        let e = env(&[("GEMINI_API_KEY", "  "), ("GROQ_API_KEY", "")]);
        assert!(discover_providers(&e).is_empty());
    }

    #[test]
    fn single_providers() {
        let e = env(&[
            ("GEMINI_API_KEY", "g-key-123456"),
            ("DEEPSEEK_API_KEY", "d-key-123456"),
            ("GROQ_API_KEY", "q-key-123456"),
            ("MISTRAL_API_KEY", "m-key-123456"),
            ("HYPERBOLIC_API_KEY", "h-key-123456"),
            ("HUGGINGFACE_API_KEY", "hf-key-12345"),
        ]);
        assert_eq!(
            ids(&discover_providers(&e)),
            [
                "gemini",
                "deepseek",
                "groq",
                "mistral",
                "hyperbolic",
                "huggingface"
            ]
        );
    }

    #[test]
    fn cerebras_rotations_and_dedupe() {
        let e = env(&[
            ("CEREBRAS_API_KEY", "same-key-123"),
            ("CEREBRAS_API_KEY_1", "same-key-123"),
            ("CEREBRAS_API_KEY_2", "other-key-12"),
            ("CEREBRAS_API_KEY_3", "third-key-12"),
            ("CEREBRAS_API_KEY_4", "ignored-key1"),
        ]);
        assert_eq!(
            ids(&discover_providers(&e)),
            ["cerebras", "cerebras-2", "cerebras-3"]
        );
    }

    #[test]
    fn portkey_defaults_and_overrides() {
        let e = env(&[
            ("PORTKEY_API_KEY", "pk-1-1234567"),
            ("PORTKEY_API_KEY_2", "pk-2-1234567"),
            ("PORTKEY_GATEWAY_URL", "https://gateway.example/v1/"),
            ("PORTKEY_HEALTH_MODEL", "health-model-x"),
            ("PORTKEY_PROVIDER_KEY", "provider-key1"),
        ]);
        let providers = discover_providers(&e);
        assert_eq!(ids(&providers), ["portkey", "portkey-2"]);
        assert_eq!(providers[0].base_url, "https://gateway.example/v1");
        assert_eq!(providers[0].model, "health-model-x");
        assert_eq!(providers[0].api_key, "provider-key1");
        assert_eq!(
            providers[0].extra_header("x-portkey-api-key"),
            Some("pk-1-1234567")
        );
    }

    #[test]
    fn portkey_without_provider_key_uses_own_key() {
        let providers = discover_providers(&env(&[("PORTKEY_API_KEY_1", "pk-only-1234")]));
        assert_eq!(providers.len(), 1);
        assert_eq!(providers[0].api_key, "pk-only-1234");
        assert_eq!(providers[0].base_url, "https://api.portkey.ai/v1");
    }

    #[test]
    fn cloudflare_slots() {
        let mut e = HashMap::new();
        for i in 1..12 {
            e.insert(format!("CF_API_TOKEN_{i}"), format!("cf-token-{i}-12345"));
            e.insert(format!("CF_ACCOUNT_ID_{i}"), format!("acct{i}"));
        }
        let providers = discover_providers(&e);
        assert_eq!(providers.len(), 11);
        assert_eq!(providers[0].id, "cloudflare-1");
        assert!(providers[0].base_url.contains("/accounts/acct1/ai/v1"));
    }

    #[test]
    fn cloudflare_gateway_url_preferred() {
        let e = env(&[
            ("CF_API_TOKEN_3", "cf-token-3-12345"),
            ("CF_ACCOUNT_ID_3", "acct3"),
            (
                "CF_AI_GATEWAY_URL_3",
                "https://gateway.ai.cloudflare.com/v1/a/g/compat",
            ),
        ]);
        let providers = discover_providers(&e);
        assert_eq!(providers.len(), 1);
        assert!(providers[0].base_url.ends_with("/compat"));
    }

    #[test]
    fn cloudflare_token_without_account_or_gateway_skipped() {
        assert!(discover_providers(&env(&[("CF_API_TOKEN_1", "cf-token-123456")])).is_empty());
        assert!(discover_providers(&env(&[("CF_ACCOUNT_ID_1", "acct1")])).is_empty());
    }

    #[test]
    fn cf_worker_shapes() {
        let e = env(&[
            ("CF_WORKER_URL", "https://worker.example/v1"),
            ("CF_WORKER_TOKEN", "worker-secret1"),
            ("CF_WORKER_URL_2", "https://w2.example/v1"),
            ("CF_WORKER_API_KEY_2", "worker-secret2"),
            ("CF_WORKER_3_URL", "https://w3.example/v1"),
            ("CF_WORKER_3_SECRET", "worker-secret3"),
            ("CF_WORKER_MODEL_2", "worker-model"),
            ("CF_WORKER_URL_4", "https://w4.example/v1"), // no key -> skipped
        ]);
        let providers = discover_providers(&e);
        assert_eq!(ids(&providers), ["cf-worker", "cf-worker-2", "cf-worker-3"]);
        assert_eq!(providers[1].model, "worker-model");
    }

    #[test]
    fn key_never_in_debug_or_summary() {
        let providers = discover_providers(&env(&[("GEMINI_API_KEY", "super-secret-value")]));
        assert_eq!(providers.len(), 1);
        assert!(!format!("{:?}", providers[0]).contains("super-secret-value"));
        assert!(!providers[0]
            .summary()
            .to_string()
            .contains("super-secret-value"));
    }
}
