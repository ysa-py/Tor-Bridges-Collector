//! Export formats: Orbot, Tor Browser / torrc, plain list. Counts in the
//! UI must equal the number of lines actually delivered.

use crate::bridge::BridgeLine;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportResult {
    pub text: String,
    pub delivered: usize,
    /// Bridges skipped because the target cannot represent them.
    pub skipped_unsupported: usize,
}

pub fn export_orbot(bridges: &[BridgeLine], limit: Option<usize>) -> ExportResult {
    let mut lines = Vec::new();
    let mut skipped = 0usize;
    for b in bridges {
        match b.orbot_line() {
            Some(l) => lines.push(l),
            None => skipped += 1,
        }
    }
    if let Some(n) = limit {
        lines.truncate(n);
    }
    ExportResult {
        delivered: lines.len(),
        text: lines.join("\n"),
        skipped_unsupported: skipped,
    }
}

pub fn export_torrc(bridges: &[BridgeLine]) -> ExportResult {
    let lines: Vec<String> = bridges.iter().map(|b| b.torrc_line()).collect();
    ExportResult {
        delivered: lines.len(),
        text: lines.join("\n"),
        skipped_unsupported: 0,
    }
}

pub fn export_plain(bridges: &[BridgeLine]) -> ExportResult {
    let lines: Vec<String> = bridges.iter().map(|b| b.to_line()).collect();
    ExportResult {
        delivered: lines.len(),
        text: lines.join("\n"),
        skipped_unsupported: 0,
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::bridge::parse_bridge_line;
    #[test]
    fn orbot_count_equals_delivered() {
        let fp = "0123456789ABCDEF0123456789ABCDEF01234567";
        let bridges = vec![
            parse_bridge_line(&format!("1.2.3.4:9001 {fp}")).unwrap(),
            parse_bridge_line(&format!("conjure 1.2.3.4:443 {fp}")).unwrap(),
        ];
        let r = export_orbot(&bridges, None);
        assert_eq!(r.delivered, 1);
        assert_eq!(r.skipped_unsupported, 1);
        assert_eq!(r.text.lines().count(), r.delivered);
    }
}
