//! Multi-provider AI failover router + guardrails.
//!
//! Secrets are read from environment variable names only and are never
//! printed, logged, or stored. See README.md in this crate.
//!
//! Rust port of the retired `scripts/ai_agent/` Python package (the repo
//! Quality Gate is Python-free). The CLI contract is unchanged:
//! `ai_agent route|review|gates|redact|health`, exit codes 0 ok, 1 gate,
//! 2 no providers, 3 all failed, 4 budget, 5 usage.

pub mod cli;
pub mod gates;
pub mod guardrails;
pub mod health;
pub mod providers;
pub mod redactor;
pub mod router;
pub mod schema;

pub use gates::{diff_limit, evaluate_diff, parse_diff, FileDiff, GateResult};
pub use guardrails::{
    count_open_ai_prs, error_hash, extract_error_spans, should_skip_ai, slice_context,
    slice_error_context, AntiLoopGuard, ErrorSpan,
};
pub use health::{HealthStore, HealthStoreError, ProviderHealth};
pub use providers::{discover_providers, Provider};
pub use redactor::{contains_secret, find_secret_kinds, redact, Redactor};
pub use router::{
    Attempt, Budget, ReqwestTransport, RouteOptions, RouteResult, Router, RouterError, Transport,
    TransportError, TransportResponse,
};
pub use schema::{validate_patch_response, validate_review_response, SchemaError};
