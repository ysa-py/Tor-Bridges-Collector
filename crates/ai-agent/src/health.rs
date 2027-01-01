//! Durable per-provider health memory (JSON, atomic save).
//!
//! Records, per provider id: success/failure counts, parse success rate,
//! latency (EWMA + last), cooldown-until epoch, last failure class and
//! timestamps. No secret material is ever stored here.
//! Rust port of the retired `scripts/ai_agent/health.py`.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub const SCHEMA_VERSION: i64 = 1;

/// Health file exists but is corrupt / has an unknown schema.
#[derive(Debug, Clone)]
pub struct HealthStoreError(pub String);

impl std::fmt::Display for HealthStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl std::error::Error for HealthStoreError {}

pub fn now_epoch() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

/// Write JSON to *path* atomically (tmp file in same dir + rename).
pub fn atomic_write_json(path: &Path, payload: &Value) -> std::io::Result<()> {
    let parent: PathBuf = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&parent)?;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "health".to_string());
    let unique = format!(
        "{}.{}.{}.tmp",
        file_name,
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let tmp_path = parent.join(unique);
    let result = (|| -> std::io::Result<()> {
        let mut text = serde_json::to_string_pretty(payload)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        text.push('\n');
        {
            let mut fh = fs::File::create(&tmp_path)?;
            fh.write_all(text.as_bytes())?;
            fh.flush()?;
            fh.sync_all()?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProviderHealth {
    pub successes: u64,
    pub failures: u64,
    pub parse_attempts: u64,
    pub parse_successes: u64,
    pub latency_ewma_ms: Option<f64>,
    pub last_latency_ms: Option<f64>,
    /// Epoch seconds; 0 = not cooling down.
    pub cooldown_until: f64,
    pub last_failure_class: Option<String>,
    pub last_success_at: Option<f64>,
    pub last_failure_at: Option<f64>,
    pub last_used_at: Option<f64>,
    pub consecutive_failures: u64,
}

impl ProviderHealth {
    pub fn total(&self) -> u64 {
        self.successes + self.failures
    }

    /// Health score in [0, 1]; higher is tried earlier.
    ///
    /// Unknown providers get a neutral prior so they are explored, known
    /// good providers rank above them, and a cooling-down provider scores
    /// below everything (callers normally filter those out first).
    pub fn score(&self, now: f64) -> f64 {
        if self.cooldown_until > now {
            return -1.0;
        }
        // Bayesian-smoothed success rate (prior: 2 successes / 4 trials).
        let success_rate = (self.successes as f64 + 2.0) / (self.total() as f64 + 4.0);
        let parse_rate = if self.parse_attempts > 0 {
            (self.parse_successes as f64 + 1.0) / (self.parse_attempts as f64 + 2.0)
        } else {
            0.5
        };
        let latency_factor = match self.latency_ewma_ms {
            None => 0.5,
            Some(ewma) => 1.0 / (1.0 + ewma / 5000.0),
        };
        let penalty = (0.05 * self.consecutive_failures as f64).min(0.3);
        (0.65 * success_rate + 0.2 * parse_rate + 0.15 * latency_factor - penalty).max(0.0)
    }

    pub fn in_cooldown(&self, now: f64) -> bool {
        self.cooldown_until > now
    }

    pub fn from_value(data: &Value) -> Result<Self, HealthStoreError> {
        let obj = data
            .as_object()
            .ok_or_else(|| HealthStoreError("provider health entry is not an object".into()))?;
        const KNOWN: &[&str] = &[
            "successes",
            "failures",
            "parse_attempts",
            "parse_successes",
            "latency_ewma_ms",
            "last_latency_ms",
            "cooldown_until",
            "last_failure_class",
            "last_success_at",
            "last_failure_at",
            "last_used_at",
            "consecutive_failures",
        ];
        for key in obj.keys() {
            if !KNOWN.contains(&key.as_str()) {
                return Err(HealthStoreError(format!("unknown health field: '{key}'")));
            }
        }
        // Reject bools masquerading as numbers and negative counts: serde's
        // u64 fields already refuse both, with a type error we surface.
        let health: ProviderHealth = serde_json::from_value(data.clone())
            .map_err(|e| HealthStoreError(format!("invalid health entry: {e}")))?;
        if health.parse_successes > health.parse_attempts {
            return Err(HealthStoreError(
                "parse_successes exceeds parse_attempts".into(),
            ));
        }
        Ok(health)
    }
}

#[derive(Debug, Clone, Default)]
pub struct HealthStore {
    pub providers: BTreeMap<String, ProviderHealth>,
    /// Set when `load_or_empty` recovered from a corrupt file.
    pub warning: Option<String>,
}

impl HealthStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn get_mut(&mut self, provider_id: &str) -> &mut ProviderHealth {
        self.providers.entry(provider_id.to_string()).or_default()
    }

    pub fn peek(&self, provider_id: &str) -> ProviderHealth {
        self.providers.get(provider_id).cloned().unwrap_or_default()
    }

    // -- recording -------------------------------------------------------
    pub fn record_success(&mut self, provider_id: &str, latency_ms: f64, now: Option<f64>) {
        let now = now.unwrap_or_else(now_epoch);
        let h = self.get_mut(provider_id);
        h.successes += 1;
        h.consecutive_failures = 0;
        h.last_success_at = Some(now);
        h.last_used_at = Some(now);
        h.cooldown_until = 0.0;
        record_latency(h, latency_ms);
    }

    pub fn record_failure(
        &mut self,
        provider_id: &str,
        failure_class: &str,
        latency_ms: Option<f64>,
        cooldown_seconds: f64,
        now: Option<f64>,
    ) {
        let now = now.unwrap_or_else(now_epoch);
        let h = self.get_mut(provider_id);
        h.failures += 1;
        h.consecutive_failures += 1;
        h.last_failure_class = Some(failure_class.to_string());
        h.last_failure_at = Some(now);
        h.last_used_at = Some(now);
        if cooldown_seconds > 0.0 {
            h.cooldown_until = h.cooldown_until.max(now + cooldown_seconds);
        }
        if let Some(latency) = latency_ms {
            record_latency(h, latency);
        }
    }

    pub fn record_parse(&mut self, provider_id: &str, ok: bool) {
        let h = self.get_mut(provider_id);
        h.parse_attempts += 1;
        if ok {
            h.parse_successes += 1;
        }
    }

    // -- ordering --------------------------------------------------------
    /// Health-scored rotation order for *provider_ids*.
    ///
    /// Best score first; ties go to the least-recently-used provider (so
    /// equally healthy providers rotate), then to the caller's order.
    /// Providers in cooldown are excluded.
    pub fn order(&self, provider_ids: &[String], now: f64) -> Vec<String> {
        let mut available: Vec<(usize, &String)> = provider_ids
            .iter()
            .enumerate()
            .filter(|(_, pid)| !self.peek(pid).in_cooldown(now))
            .collect();
        available.sort_by(|a, b| {
            let ha = self.peek(a.1);
            let hb = self.peek(b.1);
            hb.score(now)
                .partial_cmp(&ha.score(now))
                .unwrap_or(std::cmp::Ordering::Equal)
                .then_with(|| {
                    ha.last_used_at
                        .unwrap_or(0.0)
                        .partial_cmp(&hb.last_used_at.unwrap_or(0.0))
                        .unwrap_or(std::cmp::Ordering::Equal)
                })
                .then_with(|| a.0.cmp(&b.0))
        });
        available.into_iter().map(|(_, pid)| pid.clone()).collect()
    }

    pub fn earliest_cooldown_end(&self, provider_ids: &[String], now: f64) -> Option<f64> {
        provider_ids
            .iter()
            .map(|pid| self.peek(pid))
            .filter(|h| h.in_cooldown(now))
            .map(|h| h.cooldown_until)
            .fold(None, |acc: Option<f64>, end| {
                Some(acc.map_or(end, |a| a.min(end)))
            })
    }

    // -- persistence -----------------------------------------------------
    pub fn to_dict(&self) -> Value {
        let providers: serde_json::Map<String, Value> = self
            .providers
            .iter()
            .map(|(pid, h)| (pid.clone(), serde_json::to_value(h).unwrap_or(Value::Null)))
            .collect();
        json!({"version": SCHEMA_VERSION, "providers": providers})
    }

    pub fn from_dict(data: &Value) -> Result<Self, HealthStoreError> {
        let obj = data
            .as_object()
            .ok_or_else(|| HealthStoreError("health file is not a JSON object".into()))?;
        let version = obj.get("version");
        if version.and_then(Value::as_i64) != Some(SCHEMA_VERSION) {
            return Err(HealthStoreError(format!(
                "unsupported health schema version: {}",
                version
                    .map(|v| v.to_string())
                    .unwrap_or_else(|| "null".into())
            )));
        }
        let raw = obj
            .get("providers")
            .and_then(Value::as_object)
            .ok_or_else(|| HealthStoreError("health file has no providers object".into()))?;
        let mut providers = BTreeMap::new();
        for (pid, entry) in raw {
            providers.insert(pid.clone(), ProviderHealth::from_value(entry)?);
        }
        Ok(Self {
            providers,
            warning: None,
        })
    }

    pub fn save(&self, path: &Path) -> std::io::Result<()> {
        atomic_write_json(path, &self.to_dict())
    }

    /// Load from *path*; a missing file is an empty store.
    ///
    /// A corrupt file raises [`HealthStoreError`] — health memory is never
    /// silently wiped by the strict loader.
    pub fn load(path: &Path) -> Result<Self, HealthStoreError> {
        if !path.exists() {
            return Ok(Self::new());
        }
        let text = fs::read(path)
            .map_err(|e| HealthStoreError(format!("cannot read health file: {e}")))?;
        let text = String::from_utf8(text)
            .map_err(|e| HealthStoreError(format!("cannot read health file: {e}")))?;
        let data: Value = serde_json::from_str(&text)
            .map_err(|e| HealthStoreError(format!("cannot read health file: {e}")))?;
        Self::from_dict(&data)
    }

    /// Like [`HealthStore::load`] but recovers to an empty store with a
    /// warning. Used by the router/CLI so a corrupt health file cannot
    /// block a self-healing workflow; the warning is surfaced, not swallowed.
    pub fn load_or_empty(path: &Path) -> Self {
        match Self::load(path) {
            Ok(store) => store,
            Err(exc) => Self {
                providers: BTreeMap::new(),
                warning: Some(exc.0),
            },
        }
    }
}

fn record_latency(h: &mut ProviderHealth, latency_ms: f64) {
    let latency_ms = latency_ms.max(0.0);
    h.last_latency_ms = Some(latency_ms);
    h.latency_ewma_ms = Some(match h.latency_ewma_ms {
        None => latency_ms,
        Some(ewma) => 0.7 * ewma + 0.3 * latency_ms,
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ai-agent-health-test-{}-{}-{tag}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn save_load_roundtrip_atomic() {
        let tmp = temp_dir("roundtrip");
        let path = tmp.join("sub").join("health.json");
        let mut store = HealthStore::new();
        store.record_success("gemini", 250.0, Some(100.0));
        store.record_failure("groq", "timeout", Some(5000.0), 60.0, Some(100.0));
        store.record_parse("gemini", true);
        store.save(&path).expect("save");
        let loaded = HealthStore::load(&path).expect("load");
        assert_eq!(loaded.peek("gemini").successes, 1);
        assert_eq!(loaded.peek("gemini").latency_ewma_ms, Some(250.0));
        assert_eq!(
            loaded.peek("groq").last_failure_class.as_deref(),
            Some("timeout")
        );
        assert_eq!(loaded.peek("groq").cooldown_until, 160.0);
        // No tmp files left behind by the atomic write.
        let entries: Vec<String> = fs::read_dir(path.parent().expect("parent"))
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, ["health.json"]);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn missing_file_is_empty() {
        let tmp = temp_dir("missing");
        let store = HealthStore::load(&tmp.join("nope.json")).expect("load");
        assert!(store.providers.is_empty());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn corrupt_file_raises_strict_and_recovers_lenient() {
        let tmp = temp_dir("corrupt");
        let path = tmp.join("health.json");
        fs::write(&path, "{not json").expect("write");
        assert!(HealthStore::load(&path).is_err());
        let recovered = HealthStore::load_or_empty(&path);
        assert!(recovered.providers.is_empty());
        assert!(recovered.warning.is_some());
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn unknown_schema_rejected() {
        assert!(HealthStore::from_dict(&json!({"version": 99, "providers": {}})).is_err());
        assert!(
            HealthStore::from_dict(&json!({"version": 1, "providers": {"x": {"bogus": 1}}}))
                .is_err()
        );
    }

    #[test]
    fn score_and_rotation_tiebreak() {
        let mut store = HealthStore::new();
        let now = 1000.0;
        // Identical records except last_used: least recently used first.
        store.record_success("a", 100.0, Some(900.0));
        store.record_success("b", 100.0, Some(800.0));
        assert_eq!(
            store.order(&["a".to_string(), "b".to_string()], now),
            ["b", "a"]
        );
        assert!(store.peek("a").score(now) > 0.5);
        store.record_failure("a", "auth", None, 60.0, Some(now));
        assert_eq!(store.order(&["a".to_string(), "b".to_string()], now), ["b"]);
        assert_eq!(
            store.earliest_cooldown_end(&["a".to_string(), "b".to_string()], now),
            Some(1060.0)
        );
    }
}
