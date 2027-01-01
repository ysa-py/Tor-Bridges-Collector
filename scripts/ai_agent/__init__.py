"""Multi-provider AI failover router + guardrails (stdlib only).

Secrets are read from environment variable names only and are never
printed, logged, or stored.  See README.md in this directory.
"""

from .gates import DIFF_LIMITS, GateResult, evaluate_diff, parse_diff
from .guardrails import (
    AntiLoopGuard,
    count_open_ai_prs,
    error_hash,
    extract_error_spans,
    should_skip_ai,
    slice_context,
    slice_error_context,
)
from .health import HealthStore, HealthStoreError, ProviderHealth
from .providers import Provider, discover_providers
from .redactor import Redactor, contains_secret, find_secret_kinds, redact
from .router import (
    AllProvidersFailedError,
    Budget,
    BudgetExceededError,
    NoProvidersError,
    NonRetryableError,
    RouteResult,
    Router,
    TransportResponse,
)
from .schema import SchemaError, validate_patch_response, validate_review_response

__all__ = [
    "DIFF_LIMITS",
    "AllProvidersFailedError",
    "AntiLoopGuard",
    "Budget",
    "BudgetExceededError",
    "GateResult",
    "HealthStore",
    "HealthStoreError",
    "NoProvidersError",
    "NonRetryableError",
    "Provider",
    "ProviderHealth",
    "Redactor",
    "RouteResult",
    "Router",
    "SchemaError",
    "TransportResponse",
    "contains_secret",
    "count_open_ai_prs",
    "discover_providers",
    "error_hash",
    "evaluate_diff",
    "extract_error_spans",
    "find_secret_kinds",
    "parse_diff",
    "redact",
    "should_skip_ai",
    "slice_context",
    "slice_error_context",
    "validate_patch_response",
    "validate_review_response",
]
