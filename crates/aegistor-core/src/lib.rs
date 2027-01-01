//! AegisTor on-device core.
//!
//! Honesty invariant: a bridge is `VERIFIED` only with real Stage-4
//! data-transfer evidence (see [`pipeline`]). CI/runner evidence and
//! on-device Iran-ISP evidence are distinct vantage labels and are never
//! conflated. All AI here is local, deterministic and offline (<5 MB state).

#![forbid(unsafe_code)]

pub mod ai;
pub mod antidpi;
pub mod bridge;
pub mod export;
pub mod pipeline;
pub mod security;
pub mod sync_bundle;

pub use bridge::{parse_bridge_line, BridgeLine, ParseError, Transport};
pub use pipeline::{Evidence, Stage, Vantage, Verdict};
