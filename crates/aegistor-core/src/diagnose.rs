//! Auto-diagnose checks logic, sanitized diagnostic export, quick wipe.
//!
//! Pure logic over observations the app collects: clock skew, DNS
//! leak/poisoning, SOCKS port conflict, pluggable-transport binary
//! integrity hashes, update health, and Orbot export syntax. A check
//! with no observation is `Skipped`, never a fake `Pass`. The sanitized
//! export contains check codes and redacted log lines only — no bridge
//! lines, hosts, IPs or fingerprints.

use crate::bridge::parse_bridge_line;
use crate::security::{redact_log_line, WipePlan};
use crate::update::{UpdateMachine, UpdateState};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckId {
    ClockSkew,
    DnsPoisoning,
    DnsLeak,
    PortConflict,
    PtIntegrity,
    UpdateHealth,
    OrbotSyntax,
    BridgePool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Pass,
    Skipped,
    Warn,
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticCheck {
    pub id: CheckId,
    pub status: CheckStatus,
    /// Stable machine-readable detail code (no user data).
    pub detail_code: String,
    pub remediation: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PtIntegrity {
    pub name: String,
    pub expected_sha256: String,
    /// `None` = binary missing/unreadable.
    pub actual_sha256: Option<String>,
}

/// Observations collected by the app. `None` means "not observed".
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DiagnoseInput {
    pub device_unix: i64,
    pub reference_unix: Option<i64>,
    /// System-DNS answers for a canary name.
    #[serde(default)]
    pub dns_answers: Vec<IpAddr>,
    pub dns_leak_detected: Option<bool>,
    pub doh_ok: Option<bool>,
    pub socks_port: u16,
    #[serde(default)]
    pub occupied_ports: Vec<u16>,
    #[serde(default)]
    pub pt_binaries: Vec<PtIntegrity>,
    pub update_machine: Option<UpdateMachine>,
    #[serde(default)]
    pub orbot_lines: Vec<String>,
    pub bridge_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnoseReport {
    pub generated_at_unix: i64,
    pub checks: Vec<DiagnosticCheck>,
    /// Worst status across checks (Fail > Warn > Skipped > Pass).
    pub overall: CheckStatus,
}

fn check(
    id: CheckId,
    status: CheckStatus,
    detail_code: impl Into<String>,
    remediation: &'static str,
) -> DiagnosticCheck {
    DiagnosticCheck {
        id,
        status,
        detail_code: detail_code.into(),
        remediation: remediation.to_string(),
    }
}

fn valid_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub fn run_diagnose(input: &DiagnoseInput) -> DiagnoseReport {
    let mut checks = Vec::new();

    // Clock skew: Tor consensus validity breaks beyond ~5 minutes.
    match input.reference_unix {
        None => checks.push(check(
            CheckId::ClockSkew,
            CheckStatus::Skipped,
            "no_reference_time",
            "connect once so reference time can be fetched",
        )),
        Some(reference) => {
            let skew = input.device_unix.saturating_sub(reference).unsigned_abs();
            let (status, code) = if skew > 300 {
                (CheckStatus::Fail, "skew_over_300s")
            } else if skew > 60 {
                (CheckStatus::Warn, "skew_over_60s")
            } else {
                (CheckStatus::Pass, "skew_ok")
            };
            checks.push(check(
                CheckId::ClockSkew,
                status,
                format!("{code}:{skew}s"),
                "enable automatic date/time; Tor fails with a skewed clock",
            ));
        }
    }

    // DNS poisoning: reserved/documentation answers from system DNS.
    if input.dns_answers.is_empty() && input.doh_ok.is_none() {
        checks.push(check(
            CheckId::DnsPoisoning,
            CheckStatus::Skipped,
            "no_dns_observation",
            "run the DNS canary check",
        ));
    } else if input
        .dns_answers
        .iter()
        .any(|ip| crate::bridge::is_reserved(*ip))
    {
        checks.push(check(
            CheckId::DnsPoisoning,
            CheckStatus::Fail,
            "reserved_dns_answer",
            "system DNS is poisoned; use built-in DoH/DoT with pinned fallbacks",
        ));
    } else if input.doh_ok == Some(false) {
        checks.push(check(
            CheckId::DnsPoisoning,
            CheckStatus::Warn,
            "doh_unreachable",
            "encrypted DNS unreachable; pinned fallback IPs will be used",
        ));
    } else {
        checks.push(check(
            CheckId::DnsPoisoning,
            CheckStatus::Pass,
            "dns_answers_clean",
            "no action needed",
        ));
    }

    match input.dns_leak_detected {
        None => checks.push(check(
            CheckId::DnsLeak,
            CheckStatus::Skipped,
            "leak_not_tested",
            "run the DNS leak test while connected",
        )),
        Some(true) => checks.push(check(
            CheckId::DnsLeak,
            CheckStatus::Fail,
            "dns_leak_detected",
            "route DNS through Tor/DoH; check VPN DNS settings",
        )),
        Some(false) => checks.push(check(
            CheckId::DnsLeak,
            CheckStatus::Pass,
            "no_dns_leak",
            "no action needed",
        )),
    }

    if input.socks_port == 0 {
        checks.push(check(
            CheckId::PortConflict,
            CheckStatus::Fail,
            "socks_port_unset",
            "choose a SOCKS port in settings",
        ));
    } else if input.occupied_ports.contains(&input.socks_port) {
        checks.push(check(
            CheckId::PortConflict,
            CheckStatus::Fail,
            format!("socks_port_{}_occupied", input.socks_port),
            "another app holds the SOCKS port; change it in settings",
        ));
    } else {
        checks.push(check(
            CheckId::PortConflict,
            CheckStatus::Pass,
            "socks_port_free",
            "no action needed",
        ));
    }

    if input.pt_binaries.is_empty() {
        checks.push(check(
            CheckId::PtIntegrity,
            CheckStatus::Skipped,
            "no_pt_binaries_reported",
            "verify bundled pluggable transports are installed",
        ));
    } else {
        let mut bad: Vec<&str> = Vec::new();
        for pt in &input.pt_binaries {
            let ok = valid_sha256_hex(&pt.expected_sha256)
                && pt.actual_sha256.as_deref().is_some_and(|actual| {
                    valid_sha256_hex(actual) && actual.eq_ignore_ascii_case(&pt.expected_sha256)
                });
            if !ok {
                // Binary names are app-internal constants, not user data;
                // still bound them before they enter a report.
                bad.push(
                    if pt.name.len() <= 32
                        && pt
                            .name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                    {
                        pt.name.as_str()
                    } else {
                        "unknown-pt"
                    },
                );
            }
        }
        if bad.is_empty() {
            checks.push(check(
                CheckId::PtIntegrity,
                CheckStatus::Pass,
                "pt_hashes_match",
                "no action needed",
            ));
        } else {
            checks.push(check(
                CheckId::PtIntegrity,
                CheckStatus::Fail,
                format!("pt_hash_mismatch:{}", bad.join(",")),
                "reinstall/update the app; do not run unverified PT binaries",
            ));
        }
    }

    match &input.update_machine {
        None => checks.push(check(
            CheckId::UpdateHealth,
            CheckStatus::Skipped,
            "update_state_unknown",
            "check for updates",
        )),
        Some(m) => {
            let (status, code, fix): (CheckStatus, String, &'static str) = match m.state {
                UpdateState::RolledBack => (
                    CheckStatus::Warn,
                    format!("update_rolled_back:{}", m.rollback_count),
                    "last update failed its health check and was rolled back; retry later",
                ),
                UpdateState::HealthCheck
                    if m.health_deadline_unix
                        .is_some_and(|d| input.device_unix > d) =>
                {
                    (
                        CheckStatus::Fail,
                        "health_check_overdue".to_string(),
                        "restart the app to complete rollback of the stuck update",
                    )
                }
                UpdateState::HealthCheck => (
                    CheckStatus::Warn,
                    "health_check_pending".to_string(),
                    "keep the app open until the update health check completes",
                ),
                _ => (
                    CheckStatus::Pass,
                    format!("update_state_{:?}", m.state).to_ascii_lowercase(),
                    "no action needed",
                ),
            };
            checks.push(check(CheckId::UpdateHealth, status, code, fix));
        }
    }

    if input.orbot_lines.is_empty() {
        checks.push(check(
            CheckId::OrbotSyntax,
            CheckStatus::Skipped,
            "no_orbot_lines",
            "export bridges to Orbot to validate the format",
        ));
    } else {
        let mut invalid = 0usize;
        let mut conjure = 0usize;
        for line in &input.orbot_lines {
            match parse_bridge_line(line) {
                Ok(parsed) => {
                    if !parsed.transport.orbot_supported() {
                        conjure += 1;
                    }
                }
                Err(_) => invalid += 1,
            }
        }
        if invalid > 0 {
            checks.push(check(
                CheckId::OrbotSyntax,
                CheckStatus::Fail,
                format!("orbot_invalid_lines:{invalid}"),
                "remove invalid lines before importing into Orbot",
            ));
        } else if conjure > 0 {
            checks.push(check(
                CheckId::OrbotSyntax,
                CheckStatus::Warn,
                format!("orbot_conjure_unsupported:{conjure}"),
                "Orbot cannot use conjure; those bridges are excluded from export",
            ));
        } else {
            checks.push(check(
                CheckId::OrbotSyntax,
                CheckStatus::Pass,
                "orbot_lines_valid",
                "no action needed",
            ));
        }
    }

    let (status, code) = match input.bridge_count {
        0 => (CheckStatus::Fail, "no_bridges"),
        1..=2 => (CheckStatus::Warn, "few_bridges"),
        _ => (CheckStatus::Pass, "bridge_pool_ok"),
    };
    checks.push(check(
        CheckId::BridgePool,
        status,
        format!("{code}:{}", input.bridge_count),
        "sync a fresh bridge pack or import bridges",
    ));

    let overall = checks
        .iter()
        .map(|c| c.status)
        .max()
        .unwrap_or(CheckStatus::Skipped);
    DiagnoseReport {
        generated_at_unix: input.device_unix,
        checks,
        overall,
    }
}

/// Sanitized export for support: check codes + redacted log lines as
/// JSON. Bridge lines, hosts, IPs and fingerprints from the input never
/// enter the report, and log lines pass through `redact_log_line`.
pub fn sanitized_export(report: &DiagnoseReport, raw_log_lines: &[String]) -> String {
    let redacted: Vec<String> = raw_log_lines
        .iter()
        .take(500)
        .map(|line| redact_log_line(line))
        .collect();
    let value = serde_json::json!({
        "format": "aegistor-diagnostics-v1",
        "generated_at_unix": report.generated_at_unix,
        "overall": report.overall,
        "checks": report.checks,
        "log_lines_redacted": redacted,
    });
    value.to_string()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WipeLevel {
    CacheOnly,
    Standard,
    Everything,
}

#[derive(Debug, Clone, Serialize)]
pub struct QuickWipe {
    pub level: WipeLevel,
    pub plan: WipePlan,
    /// Concrete stores the app must clear, in order.
    pub targets: Vec<&'static str>,
    pub requires_confirmation: bool,
}

/// Quick-wipe plan: what to erase, in what order. Execution (file and
/// keystore deletion) lives in the app; this is the auditable plan.
pub fn quick_wipe_plan(level: WipeLevel) -> QuickWipe {
    match level {
        WipeLevel::CacheOnly => QuickWipe {
            level,
            plan: WipePlan {
                bridge_cache: true,
                logs: true,
                ai_weights: false,
                settings: false,
            },
            targets: vec!["bridge_cache", "logs", "diagnostic_exports"],
            requires_confirmation: false,
        },
        WipeLevel::Standard => QuickWipe {
            level,
            plan: WipePlan::default(),
            targets: vec![
                "bridge_cache",
                "logs",
                "diagnostic_exports",
                "ai_weights",
                "feedback_counters",
                "pack_snapshot",
            ],
            requires_confirmation: true,
        },
        WipeLevel::Everything => QuickWipe {
            level,
            plan: WipePlan::everything(),
            targets: vec![
                "bridge_cache",
                "logs",
                "diagnostic_exports",
                "ai_weights",
                "feedback_counters",
                "pack_snapshot",
                "settings",
                "imported_bridges",
            ],
            requires_confirmation: true,
        },
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::update::Version;

    const FP: &str = "0123456789ABCDEF0123456789ABCDEF01234567";

    fn healthy_input() -> DiagnoseInput {
        DiagnoseInput {
            device_unix: 1_700_000_000,
            reference_unix: Some(1_700_000_010),
            dns_answers: vec!["93.184.216.34".parse().unwrap()],
            dns_leak_detected: Some(false),
            doh_ok: Some(true),
            socks_port: 9050,
            occupied_ports: vec![8080],
            pt_binaries: vec![PtIntegrity {
                name: "lyrebird".to_string(),
                expected_sha256: "a".repeat(64),
                actual_sha256: Some("A".repeat(64)),
            }],
            update_machine: Some(UpdateMachine::new(Version::parse("1.0.0").unwrap())),
            orbot_lines: vec![format!("45.33.32.156:9001 {FP}")],
            bridge_count: 25,
        }
    }

    #[test]
    fn healthy_input_passes_and_unobserved_skips() {
        let report = run_diagnose(&healthy_input());
        assert_eq!(report.overall, CheckStatus::Pass);
        assert!(report.checks.iter().all(|c| c.status == CheckStatus::Pass));
        let empty = run_diagnose(&DiagnoseInput::default());
        // Unobserved checks skip; empty bridge pool + unset port fail.
        assert_eq!(empty.overall, CheckStatus::Fail);
        assert!(empty
            .checks
            .iter()
            .any(|c| c.id == CheckId::ClockSkew && c.status == CheckStatus::Skipped));
        assert!(empty
            .checks
            .iter()
            .any(|c| c.id == CheckId::DnsLeak && c.status == CheckStatus::Skipped));
    }

    #[test]
    fn failures_are_named_with_remediation() {
        let mut input = healthy_input();
        input.reference_unix = Some(input.device_unix - 3600);
        input.dns_answers = vec!["10.10.34.35".parse().unwrap()]; // poisoned-style answer
        input.dns_leak_detected = Some(true);
        input.occupied_ports = vec![9050];
        input.pt_binaries[0].actual_sha256 = Some("b".repeat(64));
        input.orbot_lines = vec!["not a bridge".to_string()];
        input.bridge_count = 0;
        let report = run_diagnose(&input);
        assert_eq!(report.overall, CheckStatus::Fail);
        for id in [
            CheckId::ClockSkew,
            CheckId::DnsPoisoning,
            CheckId::DnsLeak,
            CheckId::PortConflict,
            CheckId::PtIntegrity,
            CheckId::OrbotSyntax,
            CheckId::BridgePool,
        ] {
            let c = report.checks.iter().find(|c| c.id == id).unwrap();
            assert_eq!(c.status, CheckStatus::Fail, "{id:?}");
            assert!(!c.remediation.is_empty());
        }
    }

    #[test]
    fn sanitized_export_leaks_nothing() {
        let mut input = healthy_input();
        input.orbot_lines = vec![format!("obfs4 45.33.32.156:443 {FP} cert=secretcertvalue")];
        let report = run_diagnose(&input);
        let export = sanitized_export(
            &report,
            &[
                format!("connecting to 45.33.32.156 fingerprint {FP}"),
                "Authorization: Bearer supersecrettoken".to_string(),
            ],
        );
        assert!(!export.contains("45.33.32.156"), "{export}");
        assert!(!export.contains(FP), "{export}");
        assert!(!export.contains("supersecrettoken"), "{export}");
        assert!(export.contains("aegistor-diagnostics-v1"));
    }

    #[test]
    fn quick_wipe_levels() {
        let cache = quick_wipe_plan(WipeLevel::CacheOnly);
        assert!(!cache.requires_confirmation);
        assert!(cache.plan.bridge_cache && !cache.plan.settings);
        let all = quick_wipe_plan(WipeLevel::Everything);
        assert!(all.requires_confirmation);
        assert!(all.plan.settings && all.targets.contains(&"imported_bridges"));
        assert!(!quick_wipe_plan(WipeLevel::Standard).plan.is_noop());
    }
}
