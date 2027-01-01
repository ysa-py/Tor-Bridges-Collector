"""Multi-provider AI failover router with token/cost budget.

Transport is injectable: production uses urllib (stdlib), tests use a mock.
The router never prints anything and never puts a secret in an exception
message, an attempt record, or a result.
"""

from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import Any

try:
    from .health import HealthStore
    from .providers import Provider
    from .redactor import Redactor
    from .schema import SchemaError, validate_response
except ImportError:  # pragma: no cover - direct script import
    from health import HealthStore  # type: ignore[no-redef]
    from providers import Provider  # type: ignore[no-redef]
    from redactor import Redactor  # type: ignore[no-redef]
    from schema import SchemaError, validate_response  # type: ignore[no-redef]


class RouterError(Exception):
    """Base class; messages are always secret-free."""


class NoProvidersError(RouterError):
    pass


class AllProvidersFailedError(RouterError):
    def __init__(self, attempts: list["Attempt"]) -> None:
        self.attempts = attempts
        summary = ", ".join(
            f"{a.provider_id}:{a.failure_class}" for a in attempts
        ) or "none available (all in cooldown)"
        super().__init__(f"all providers failed ({summary})")


class BudgetExceededError(RouterError):
    pass


class NonRetryableError(RouterError):
    """A 4xx (other than 401/403/429): the request itself is wrong, so
    failing over would only repeat the same error everywhere."""

    def __init__(self, provider_id: str, status: int) -> None:
        self.provider_id = provider_id
        self.status = status
        super().__init__(f"provider {provider_id} rejected request (HTTP {status})")


@dataclass(frozen=True)
class TransportResponse:
    status: int
    body: str
    headers: Mapping[str, str] = field(default_factory=dict)


# transport(provider, payload, timeout_seconds) -> TransportResponse
# May raise TimeoutError / OSError for timeout / network failures.
Transport = Callable[[Provider, dict[str, Any], float], TransportResponse]


def urllib_transport(
    provider: Provider, payload: dict[str, Any], timeout: float
) -> TransportResponse:
    """Default OpenAI-compatible chat-completions transport (stdlib only)."""
    url = provider.base_url.rstrip("/") + "/chat/completions"
    body = json.dumps(payload).encode("utf-8")
    request = urllib.request.Request(url, data=body, method="POST")
    request.add_header("Content-Type", "application/json")
    request.add_header("Authorization", f"Bearer {provider.api_key}")
    for name, value in provider.extra_headers.items():
        request.add_header(name, value)
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return TransportResponse(
                status=response.status,
                body=response.read().decode("utf-8", errors="replace"),
                headers=dict(response.headers.items()),
            )
    except urllib.error.HTTPError as exc:
        return TransportResponse(
            status=exc.code,
            body=exc.read().decode("utf-8", errors="replace") if exc.fp else "",
            headers=dict(exc.headers.items()) if exc.headers else {},
        )
    except TimeoutError:
        raise
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, TimeoutError):
            raise TimeoutError(str(exc.reason)) from exc
        raise OSError(str(exc.reason)) from exc


# Rough USD per 1k tokens (input, output).  Deliberately conservative
# estimates for budgeting only — not billing data.
PRICE_PER_1K: dict[str, tuple[float, float]] = {
    "gemini": (0.0001, 0.0004),
    "deepseek": (0.0003, 0.0011),
    "groq": (0.0006, 0.0008),
    "mistral": (0.0002, 0.0006),
    "hyperbolic": (0.0004, 0.0004),
    "huggingface": (0.0005, 0.0005),
    "cerebras": (0.0006, 0.0006),
    "portkey": (0.0010, 0.0020),
    "cloudflare": (0.0003, 0.0003),
    "cf_worker": (0.0003, 0.0003),
}
_DEFAULT_PRICE = (0.0010, 0.0020)


def estimate_tokens(text: str) -> int:
    """Cheap upper-ish estimate: ~4 chars/token, at least 1."""
    return max(1, (len(text) + 3) // 4)


@dataclass
class Budget:
    max_tokens: int = 200_000
    max_cost_usd: float = 1.00
    used_tokens: int = 0
    used_cost_usd: float = 0.0

    def cost(self, kind: str, prompt_tokens: int, completion_tokens: int) -> float:
        price_in, price_out = PRICE_PER_1K.get(kind, _DEFAULT_PRICE)
        return (prompt_tokens * price_in + completion_tokens * price_out) / 1000.0

    def check(self, kind: str, prompt_tokens: int, completion_tokens: int) -> None:
        """Raise BudgetExceededError if this call would exceed the budget."""
        tokens = prompt_tokens + completion_tokens
        cost = self.cost(kind, prompt_tokens, completion_tokens)
        if self.used_tokens + tokens > self.max_tokens:
            raise BudgetExceededError(
                f"token budget exceeded ({self.used_tokens}+{tokens} > "
                f"{self.max_tokens})"
            )
        if self.used_cost_usd + cost > self.max_cost_usd:
            raise BudgetExceededError(
                f"cost budget exceeded (${self.used_cost_usd:.4f}+${cost:.4f} "
                f"> ${self.max_cost_usd:.4f})"
            )

    def charge(self, kind: str, prompt_tokens: int, completion_tokens: int) -> float:
        cost = self.cost(kind, prompt_tokens, completion_tokens)
        self.used_tokens += prompt_tokens + completion_tokens
        self.used_cost_usd += cost
        return cost


@dataclass
class Attempt:
    provider_id: str
    failure_class: str | None = None  # None on success
    status: int | None = None
    latency_ms: float | None = None
    detail: str = ""  # redacted, secret-free


@dataclass
class RouteResult:
    provider_id: str
    model: str
    content: str  # raw model text (redacted)
    parsed: Any  # dict for patch/review, str for text
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float
    attempts: list[Attempt] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "provider": self.provider_id,
            "model": self.model,
            "content": self.content,
            "parsed": self.parsed,
            "usage": {
                "prompt_tokens": self.prompt_tokens,
                "completion_tokens": self.completion_tokens,
                "cost_usd": round(self.cost_usd, 6),
            },
            "attempts": [
                {
                    "provider": a.provider_id,
                    "failure_class": a.failure_class,
                    "status": a.status,
                    "latency_ms": a.latency_ms,
                }
                for a in self.attempts
            ],
        }


def _retry_after_seconds(headers: Mapping[str, str]) -> float | None:
    for name, value in headers.items():
        if name.lower() == "retry-after":
            try:
                return max(0.0, float(value))
            except (TypeError, ValueError):
                return None
    return None


# failure class -> base cooldown seconds (scaled by consecutive failures)
_COOLDOWNS = {
    "rate_limited": 60.0,
    "server_error": 30.0,
    "timeout": 30.0,
    "network": 30.0,
    "bad_json": 15.0,
    "schema_invalid": 15.0,
    "auth": 600.0,
    "empty_response": 15.0,
}


class Router:
    """Health-scored failover across providers.

    Failover triggers: HTTP 429, 5xx, 401/403 (bad key for that provider),
    timeout, network error, malformed JSON body, empty content, and
    schema-invalid content.  Other 4xx raise immediately.
    """

    def __init__(
        self,
        providers: list[Provider],
        *,
        transport: Transport | None = None,
        health: HealthStore | None = None,
        budget: Budget | None = None,
        redactor: Redactor | None = None,
        sleep: Callable[[float], None] = time.sleep,
        rng: random.Random | None = None,
        clock: Callable[[], float] = time.time,
        base_backoff: float = 0.5,
        max_backoff: float = 30.0,
        exact_secret_values: Any = None,
    ) -> None:
        self.providers = list(providers)
        self.transport = transport or urllib_transport
        self.health = health if health is not None else HealthStore()
        self.budget = budget if budget is not None else Budget()
        self.redactor = redactor if redactor is not None else Redactor()
        self.sleep = sleep
        self.rng = rng if rng is not None else random.Random()
        self.clock = clock
        self.base_backoff = base_backoff
        self.max_backoff = max_backoff
        self._exact_secret_values = exact_secret_values

    def ordered_providers(self, now: float | None = None) -> list[Provider]:
        now = self.clock() if now is None else now
        by_id = {p.id: p for p in self.providers}
        order = self.health.order([p.id for p in self.providers], now)
        return [by_id[pid] for pid in order]

    def _backoff(self, attempt_index: int) -> float:
        base = min(self.max_backoff, self.base_backoff * (2**attempt_index))
        return base + self.rng.uniform(0, base * 0.25)

    def route(
        self,
        prompt: str,
        *,
        system: str | None = None,
        expect: str = "text",  # text | patch | review
        model_override: str | None = None,
        timeout: float = 60.0,
        max_completion_tokens: int = 4096,
        temperature: float = 0.2,
    ) -> RouteResult:
        if not self.providers:
            raise NoProvidersError(
                "no AI providers configured (all provider env vars unset)"
            )
        prompt_tokens_est = estimate_tokens((system or "") + prompt)
        ordered = self.ordered_providers()
        attempts: list[Attempt] = []

        for index, provider in enumerate(ordered):
            # Budget gate before spending anything on this attempt.
            self.budget.check(provider.kind, prompt_tokens_est, max_completion_tokens)
            if index > 0:
                self.sleep(self._backoff(index - 1))

            messages = []
            if system:
                messages.append({"role": "system", "content": system})
            messages.append({"role": "user", "content": prompt})
            model = model_override or provider.model
            payload = {
                "model": model,
                "messages": messages,
                "temperature": temperature,
                "max_tokens": max_completion_tokens,
            }
            started = self.clock()
            try:
                response = self.transport(provider, payload, timeout)
            except TimeoutError:
                latency = (self.clock() - started) * 1000
                attempts.append(self._fail(provider, "timeout", None, latency))
                continue
            except OSError as exc:
                latency = (self.clock() - started) * 1000
                attempts.append(
                    self._fail(provider, "network", None, latency, str(exc))
                )
                continue
            latency = (self.clock() - started) * 1000
            status = response.status

            if status == 429 or status >= 500 or status in (401, 403):
                failure = (
                    "rate_limited"
                    if status == 429
                    else "auth"
                    if status in (401, 403)
                    else "server_error"
                )
                cooldown = _retry_after_seconds(response.headers)
                attempts.append(
                    self._fail(provider, failure, status, latency, cooldown=cooldown)
                )
                continue
            if status != 200:
                self.health.record_failure(
                    provider.id, "client_error", latency, now=self.clock()
                )
                raise NonRetryableError(provider.id, status)

            # HTTP 200: body must be JSON with usable content.
            try:
                data = json.loads(response.body)
                content = data["choices"][0]["message"]["content"]
                if not isinstance(content, str):
                    raise TypeError("content is not a string")
            except (json.JSONDecodeError, KeyError, IndexError, TypeError):
                self.health.record_parse(provider.id, False)
                attempts.append(self._fail(provider, "bad_json", status, latency))
                continue
            if not content.strip():
                self.health.record_parse(provider.id, False)
                attempts.append(
                    self._fail(provider, "empty_response", status, latency)
                )
                continue

            usage = data.get("usage") if isinstance(data, dict) else None
            prompt_tokens = _usage_int(usage, "prompt_tokens", prompt_tokens_est)
            completion_tokens = _usage_int(
                usage, "completion_tokens", estimate_tokens(content)
            )

            try:
                parsed = validate_response(
                    expect, content, self._exact_secret_values
                )
            except SchemaError as exc:
                self.health.record_parse(provider.id, False)
                # The call still consumed tokens; charge the budget.
                self.budget.charge(provider.kind, prompt_tokens, completion_tokens)
                attempts.append(
                    self._fail(provider, "schema_invalid", status, latency, str(exc))
                )
                continue

            self.health.record_parse(provider.id, True)
            self.health.record_success(provider.id, latency, now=self.clock())
            cost = self.budget.charge(
                provider.kind, prompt_tokens, completion_tokens
            )
            attempts.append(
                Attempt(provider_id=provider.id, status=status, latency_ms=latency)
            )
            return RouteResult(
                provider_id=provider.id,
                model=model,
                content=self.redactor.redact(content),
                parsed=parsed,
                prompt_tokens=prompt_tokens,
                completion_tokens=completion_tokens,
                cost_usd=cost,
                attempts=attempts,
            )

        raise AllProvidersFailedError(attempts)

    def _fail(
        self,
        provider: Provider,
        failure_class: str,
        status: int | None,
        latency_ms: float,
        detail: str = "",
        cooldown: float | None = None,
    ) -> Attempt:
        now = self.clock()
        consecutive = self.health.peek(provider.id).consecutive_failures
        if cooldown is None:
            base = _COOLDOWNS.get(failure_class, 15.0)
            cooldown = min(1800.0, base * (2**min(consecutive, 4)))
        self.health.record_failure(
            provider.id,
            failure_class,
            latency_ms,
            cooldown_seconds=cooldown,
            now=now,
        )
        return Attempt(
            provider_id=provider.id,
            failure_class=failure_class,
            status=status,
            latency_ms=latency_ms,
            detail=self.redactor.redact(detail)[:500],
        )


def _usage_int(usage: Any, key: str, fallback: int) -> int:
    if isinstance(usage, dict):
        value = usage.get(key)
        if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
            return value
    return fallback
