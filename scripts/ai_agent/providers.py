"""Provider discovery from environment variable *names* only.

Secrets are read exclusively from the env names enumerated in the spec.
Unset / blank variables are skipped silently (a workflow may configure any
subset).  A provider's key is never shown in ``repr`` or in any summary dict.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

try:  # package import (python -m scripts.ai_agent ...)
    from .redactor import secret_values_from_env
except ImportError:  # direct script import (python scripts/ai_agent/cli.py)
    from redactor import secret_values_from_env  # type: ignore[no-redef]


@dataclass(frozen=True)
class Provider:
    """One configured AI endpoint.  ``api_key`` is write-only in practice."""

    id: str  # e.g. "gemini", "cerebras-2", "cloudflare-3", "cf-worker-1"
    kind: str  # family, used for pricing / failure policy
    base_url: str  # OpenAI-compatible base; /chat/completions is appended
    model: str
    api_key: str = field(repr=False)
    priority: int = 0  # discovery order; lower is preferred on ties
    extra_headers: Mapping[str, str] = field(default_factory=dict, repr=False)
    # Env names this provider was built from (names only, safe to print).
    env_names: tuple[str, ...] = ()

    def summary(self) -> dict[str, object]:
        """Secret-free description safe for logs / CLI output."""
        return {
            "id": self.id,
            "kind": self.kind,
            "base_url": self.base_url,
            "model": self.model,
            "env_names": list(self.env_names),
        }


def _get(env: Mapping[str, str], name: str) -> str:
    return (env.get(name) or "").strip()


def _join_url(base: str) -> str:
    return base.rstrip("/")


# (env name, id, kind, base_url, default model) for single-key providers.
_SINGLE: tuple[tuple[str, str, str, str, str], ...] = (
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
)


def discover_providers(env: Mapping[str, str]) -> list[Provider]:
    """Build the provider list from *env*; unset providers are skipped.

    Identical (kind, key) pairs are de-duplicated, so configuring both
    ``CEREBRAS_API_KEY`` and ``CEREBRAS_API_KEY_1`` with the same value
    yields one provider, not two attempts against the same quota.
    """
    providers: list[Provider] = []
    seen: set[tuple[str, str]] = set()

    def add(
        pid: str,
        kind: str,
        base_url: str,
        model: str,
        api_key: str,
        env_names: tuple[str, ...],
        extra_headers: Mapping[str, str] | None = None,
        dedupe_key: str | None = None,
    ) -> None:
        if not api_key or not base_url:
            return
        # Portkey rotations share the downstream provider key but differ in
        # their own gateway key, so they pass that as the dedupe key.
        dedupe = (kind, dedupe_key if dedupe_key is not None else api_key)
        if dedupe in seen:
            return
        seen.add(dedupe)
        providers.append(
            Provider(
                id=pid,
                kind=kind,
                base_url=_join_url(base_url),
                model=model,
                api_key=api_key,
                priority=len(providers),
                extra_headers=dict(extra_headers or {}),
                env_names=env_names,
            )
        )

    for env_name, pid, kind, base_url, model in _SINGLE:
        add(pid, kind, base_url, model, _get(env, env_name), (env_name,))

    # Cerebras: base key plus _1.._3 rotations.
    for suffix in ("", "_1", "_2", "_3"):
        name = f"CEREBRAS_API_KEY{suffix}"
        pid = "cerebras" if not suffix else f"cerebras{suffix.replace('_', '-')}"
        add(
            pid,
            "cerebras",
            "https://api.cerebras.ai/v1",
            "llama-3.3-70b",
            _get(env, name),
            (name,),
        )

    # Portkey gateway: base key plus _1.._3.  The gateway URL, health model
    # and downstream provider key are shared across the rotations.
    portkey_url = _get(env, "PORTKEY_GATEWAY_URL") or "https://api.portkey.ai/v1"
    portkey_model = _get(env, "PORTKEY_HEALTH_MODEL") or "gpt-4o-mini"
    portkey_provider_key = _get(env, "PORTKEY_PROVIDER_KEY")
    for suffix in ("", "_1", "_2", "_3"):
        name = f"PORTKEY_API_KEY{suffix}"
        key = _get(env, name)
        if not key:
            continue
        pid = "portkey" if not suffix else f"portkey{suffix.replace('_', '-')}"
        headers = {"x-portkey-api-key": key}
        env_names = [name]
        if _get(env, "PORTKEY_GATEWAY_URL"):
            env_names.append("PORTKEY_GATEWAY_URL")
        if _get(env, "PORTKEY_HEALTH_MODEL"):
            env_names.append("PORTKEY_HEALTH_MODEL")
        if portkey_provider_key:
            env_names.append("PORTKEY_PROVIDER_KEY")
        # When a downstream provider key is configured it is the bearer
        # credential and the Portkey key travels in its own header;
        # otherwise the Portkey key itself is the bearer credential.
        add(
            pid,
            "portkey",
            portkey_url,
            portkey_model,
            portkey_provider_key or key,
            tuple(env_names),
            extra_headers=headers,
            dedupe_key=key,
        )

    # Cloudflare AI Gateway / Workers AI: _1.._11 account slots.  A slot is
    # usable only with a token and either a gateway URL or an account id.
    for i in range(1, 12):
        token_name = f"CF_API_TOKEN_{i}"
        account_name = f"CF_ACCOUNT_ID_{i}"
        gateway_name = f"CF_AI_GATEWAY_URL_{i}"
        token = _get(env, token_name)
        if not token:
            continue
        gateway = _get(env, gateway_name)
        account = _get(env, account_name)
        if gateway:
            base_url = gateway
            env_names = (token_name, gateway_name)
        elif account:
            base_url = (
                f"https://api.cloudflare.com/client/v4/accounts/{account}/ai/v1"
            )
            env_names = (token_name, account_name)
        else:
            continue
        add(
            f"cloudflare-{i}",
            "cloudflare",
            base_url,
            "@cf/meta/llama-3.1-8b-instruct",
            token,
            env_names,
        )

    # Cloudflare Workers (CF_WORKER_*): a worker URL plus a bearer secret.
    # Supported shapes, unnumbered and _1.._11:
    #   CF_WORKER_URL[_i]  +  CF_WORKER_API_KEY[_i] | CF_WORKER_TOKEN[_i]
    #                         | CF_WORKER_SECRET[_i]
    #   CF_WORKER_<i>_URL  +  CF_WORKER_<i>_API_KEY | _TOKEN | _SECRET
    # CF_WORKER_MODEL[_i] optionally overrides the model name sent.
    for i in range(0, 12):
        suffix = "" if i == 0 else f"_{i}"
        url = _get(env, f"CF_WORKER_URL{suffix}") or _get(env, f"CF_WORKER{suffix}_URL")
        if not url:
            continue
        key = ""
        key_name = ""
        for candidate in (
            f"CF_WORKER_API_KEY{suffix}",
            f"CF_WORKER_TOKEN{suffix}",
            f"CF_WORKER_SECRET{suffix}",
            f"CF_WORKER{suffix}_API_KEY",
            f"CF_WORKER{suffix}_TOKEN",
            f"CF_WORKER{suffix}_SECRET",
        ):
            if _get(env, candidate):
                key, key_name = _get(env, candidate), candidate
                break
        if not key:
            continue
        model = (
            _get(env, f"CF_WORKER_MODEL{suffix}")
            or _get(env, f"CF_WORKER{suffix}_MODEL")
            or "default"
        )
        pid = "cf-worker" if i == 0 else f"cf-worker-{i}"
        url_name = (
            f"CF_WORKER_URL{suffix}"
            if _get(env, f"CF_WORKER_URL{suffix}")
            else f"CF_WORKER{suffix}_URL"
        )
        add(pid, "cf_worker", url, model, key, (url_name, key_name))

    return providers


__all__ = ["Provider", "discover_providers", "secret_values_from_env"]
