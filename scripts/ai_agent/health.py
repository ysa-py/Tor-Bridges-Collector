"""Durable per-provider health memory (JSON, atomic save).

Records, per provider id: success/failure counts, parse success rate,
latency (EWMA + last), cooldown-until epoch, last failure class and
timestamps.  No secret material is ever stored here.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1


class HealthStoreError(Exception):
    """Health file exists but is corrupt / has an unknown schema."""


def atomic_write_json(path: str | Path, payload: Any) -> None:
    """Write JSON to *path* atomically (tmp file in same dir + os.replace)."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        dir=str(target.parent), prefix=target.name + ".", suffix=".tmp"
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp_name, 0o600)
        except OSError:
            pass
        os.replace(tmp_name, target)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


@dataclass
class ProviderHealth:
    successes: int = 0
    failures: int = 0
    parse_attempts: int = 0
    parse_successes: int = 0
    latency_ewma_ms: float | None = None
    last_latency_ms: float | None = None
    cooldown_until: float = 0.0  # epoch seconds; 0 = not cooling down
    last_failure_class: str | None = None
    last_success_at: float | None = None
    last_failure_at: float | None = None
    last_used_at: float | None = None
    consecutive_failures: int = 0

    @property
    def total(self) -> int:
        return self.successes + self.failures

    def score(self, now: float) -> float:
        """Health score in [0, 1]; higher is tried earlier.

        Unknown providers get a neutral prior so they are explored, known
        good providers rank above them, and a cooling-down provider scores
        below everything (callers normally filter those out first).
        """
        if self.cooldown_until > now:
            return -1.0
        # Bayesian-smoothed success rate (prior: 2 successes / 4 trials).
        success_rate = (self.successes + 2) / (self.total + 4)
        if self.parse_attempts:
            parse_rate = (self.parse_successes + 1) / (self.parse_attempts + 2)
        else:
            parse_rate = 0.5
        if self.latency_ewma_ms is None:
            latency_factor = 0.5
        else:
            latency_factor = 1.0 / (1.0 + self.latency_ewma_ms / 5000.0)
        penalty = min(0.3, 0.05 * self.consecutive_failures)
        return max(
            0.0,
            0.65 * success_rate + 0.2 * parse_rate + 0.15 * latency_factor - penalty,
        )

    def in_cooldown(self, now: float) -> bool:
        return self.cooldown_until > now

    @classmethod
    def from_dict(cls, data: Any) -> "ProviderHealth":
        if not isinstance(data, dict):
            raise HealthStoreError("provider health entry is not an object")
        known = {f for f in cls.__dataclass_fields__}  # type: ignore[attr-defined]
        kwargs: dict[str, Any] = {}
        for key, value in data.items():
            if key not in known:
                raise HealthStoreError(f"unknown health field: {key!r}")
            kwargs[key] = value
        try:
            obj = cls(**kwargs)
        except TypeError as exc:
            raise HealthStoreError(str(exc)) from exc
        # Reject bools masquerading as numbers and negative counts.
        for name in (
            "successes",
            "failures",
            "parse_attempts",
            "parse_successes",
            "consecutive_failures",
        ):
            value = getattr(obj, name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise HealthStoreError(f"health field {name} must be a count >= 0")
        if obj.parse_successes > obj.parse_attempts:
            raise HealthStoreError("parse_successes exceeds parse_attempts")
        return obj


@dataclass
class HealthStore:
    providers: dict[str, ProviderHealth] = field(default_factory=dict)
    warning: str | None = None  # set when load_or_empty recovered

    def get(self, provider_id: str) -> ProviderHealth:
        return self.providers.setdefault(provider_id, ProviderHealth())

    def peek(self, provider_id: str) -> ProviderHealth:
        return self.providers.get(provider_id, ProviderHealth())

    # -- recording -------------------------------------------------------
    def record_success(
        self, provider_id: str, latency_ms: float, now: float | None = None
    ) -> None:
        now = time.time() if now is None else now
        h = self.get(provider_id)
        h.successes += 1
        h.consecutive_failures = 0
        h.last_success_at = now
        h.last_used_at = now
        h.cooldown_until = 0.0
        self._record_latency(h, latency_ms)

    def record_failure(
        self,
        provider_id: str,
        failure_class: str,
        latency_ms: float | None = None,
        cooldown_seconds: float = 0.0,
        now: float | None = None,
    ) -> None:
        now = time.time() if now is None else now
        h = self.get(provider_id)
        h.failures += 1
        h.consecutive_failures += 1
        h.last_failure_class = failure_class
        h.last_failure_at = now
        h.last_used_at = now
        if cooldown_seconds > 0:
            h.cooldown_until = max(h.cooldown_until, now + cooldown_seconds)
        if latency_ms is not None:
            self._record_latency(h, latency_ms)

    def record_parse(self, provider_id: str, ok: bool) -> None:
        h = self.get(provider_id)
        h.parse_attempts += 1
        if ok:
            h.parse_successes += 1

    @staticmethod
    def _record_latency(h: ProviderHealth, latency_ms: float) -> None:
        latency_ms = max(0.0, float(latency_ms))
        h.last_latency_ms = latency_ms
        if h.latency_ewma_ms is None:
            h.latency_ewma_ms = latency_ms
        else:
            h.latency_ewma_ms = 0.7 * h.latency_ewma_ms + 0.3 * latency_ms

    # -- ordering --------------------------------------------------------
    def order(self, provider_ids: list[str], now: float) -> list[str]:
        """Health-scored rotation order for *provider_ids*.

        Best score first; ties go to the least-recently-used provider (so
        equally healthy providers rotate), then to the caller's order.
        Providers in cooldown are excluded.
        """
        indexed = list(enumerate(provider_ids))
        available = [
            (i, pid) for i, pid in indexed if not self.peek(pid).in_cooldown(now)
        ]
        available.sort(
            key=lambda item: (
                -self.peek(item[1]).score(now),
                self.peek(item[1]).last_used_at or 0.0,
                item[0],
            )
        )
        return [pid for _i, pid in available]

    def earliest_cooldown_end(self, provider_ids: list[str], now: float) -> float | None:
        ends = [
            self.peek(pid).cooldown_until
            for pid in provider_ids
            if self.peek(pid).in_cooldown(now)
        ]
        return min(ends) if ends else None

    # -- persistence -----------------------------------------------------
    def to_dict(self) -> dict[str, Any]:
        return {
            "version": SCHEMA_VERSION,
            "providers": {
                pid: asdict(h) for pid, h in sorted(self.providers.items())
            },
        }

    @classmethod
    def from_dict(cls, data: Any) -> "HealthStore":
        if not isinstance(data, dict):
            raise HealthStoreError("health file is not a JSON object")
        if data.get("version") != SCHEMA_VERSION:
            raise HealthStoreError(
                f"unsupported health schema version: {data.get('version')!r}"
            )
        raw = data.get("providers")
        if not isinstance(raw, dict):
            raise HealthStoreError("health file has no providers object")
        return cls(
            providers={pid: ProviderHealth.from_dict(h) for pid, h in raw.items()}
        )

    def save(self, path: str | Path) -> None:
        atomic_write_json(path, self.to_dict())

    @classmethod
    def load(cls, path: str | Path) -> "HealthStore":
        """Load from *path*; a missing file is an empty store.

        A corrupt file raises :class:`HealthStoreError` — health memory is
        never silently wiped by the strict loader.
        """
        target = Path(path)
        if not target.exists():
            return cls()
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HealthStoreError(f"cannot read health file: {exc}") from exc
        return cls.from_dict(data)

    @classmethod
    def load_or_empty(cls, path: str | Path) -> "HealthStore":
        """Like :meth:`load` but recovers to an empty store with a warning.

        Used by the router/CLI so a corrupt health file cannot block a
        self-healing workflow; the warning is surfaced, not swallowed.
        """
        try:
            return cls.load(path)
        except HealthStoreError as exc:
            store = cls()
            store.warning = str(exc)
            return store
