//! Happy-Eyeballs transport racing: pure scheduling logic.
//!
//! Candidates launch staggered, at most `max_parallel` at a time, each
//! with a bounded deadline inside a bounded overall deadline. Only a
//! *verified* outcome (real data transfer, bytes > 0) wins — a mere
//! reachable/handshake result never ends the race. The winner cancels
//! every loser through its cancellation token, and when the race is
//! finished every attempt is in a terminal state: no zombie tasks.
//!
//! This module owns no sockets and spawns no threads; the app drives it
//! with a monotonic millisecond clock and performs the actual attempts.
//! Tests use a simulated clock and are logic tests, not network tests.

use crate::bridge::Transport;
use crate::pipeline::CancelFlag;
use serde::{Deserialize, Serialize};

pub const MAX_RACE_CANDIDATES: usize = 32;
pub const MAX_RACE_PARALLEL: usize = 8;
pub const MAX_RACE_OVERALL_MS: u64 = 300_000;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaceCandidate {
    /// Caller-chosen stable id (e.g. bridge canonical key hash).
    pub id: String,
    pub transport: Transport,
    /// Lower races earlier.
    pub priority: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RaceConfig {
    pub stagger_ms: u64,
    pub per_attempt_deadline_ms: u64,
    pub overall_deadline_ms: u64,
    pub max_parallel: usize,
}

impl Default for RaceConfig {
    fn default() -> Self {
        Self {
            stagger_ms: 300,
            per_attempt_deadline_ms: 15_000,
            overall_deadline_ms: 60_000,
            max_parallel: 3,
        }
    }
}

impl RaceConfig {
    /// Hard caps: a corrupt/hostile config cannot create an unbounded
    /// race or a connection storm.
    pub fn bounded(&self) -> Self {
        Self {
            stagger_ms: self.stagger_ms.clamp(10, 5_000),
            per_attempt_deadline_ms: self.per_attempt_deadline_ms.clamp(100, 120_000),
            overall_deadline_ms: self.overall_deadline_ms.clamp(100, MAX_RACE_OVERALL_MS),
            max_parallel: self.max_parallel.clamp(1, MAX_RACE_PARALLEL),
        }
    }
}

/// Per-attempt cancellation token handed to the worker performing the
/// attempt. Losers and timed-out attempts are cancelled through it.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(CancelFlag);

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn cancel(&self) {
        self.0.cancel();
    }
    pub fn is_cancelled(&self) -> bool {
        self.0.is_cancelled()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttemptState {
    Pending,
    Running,
    Won,
    Failed,
    TimedOut,
    Cancelled,
}

impl AttemptState {
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Won | Self::Failed | Self::TimedOut | Self::Cancelled
        )
    }
}

/// Outcome reported by a worker. Only `Verified` with bytes transferred
/// can win; `Reachable` is progress information, not victory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AttemptOutcome {
    Verified { bytes_transferred: u64 },
    Reachable,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RaceEvent {
    Launched {
        id: String,
        at_ms: u64,
        deadline_ms: u64,
    },
    Reachable {
        id: String,
    },
    Failed {
        id: String,
    },
    TimedOut {
        id: String,
    },
    Cancelled {
        id: String,
    },
    Winner {
        id: String,
    },
    /// Overall deadline hit or every candidate exhausted, no winner.
    NoWinner,
}

#[derive(Debug, Clone)]
struct Attempt {
    candidate: RaceCandidate,
    state: AttemptState,
    launch_at_ms: u64,
    deadline_ms: Option<u64>,
    token: CancelToken,
}

#[derive(Debug, Clone)]
pub struct RaceEngine {
    config: RaceConfig,
    start_ms: u64,
    overall_deadline_ms: u64,
    attempts: Vec<Attempt>,
    winner: Option<String>,
    finished: bool,
    no_winner_emitted: bool,
}

impl RaceEngine {
    /// Build a race. Candidates are deduped by id, sorted by priority,
    /// capped, and scheduled staggered from `start_ms`. Candidates whose
    /// staggered launch would fall past the overall deadline are kept
    /// pending and cancelled at the deadline (counted, never launched).
    pub fn new(mut candidates: Vec<RaceCandidate>, config: RaceConfig, start_ms: u64) -> Self {
        let config = config.bounded();
        candidates.retain(|c| !c.id.is_empty() && c.id.len() <= 128);
        candidates.sort_by(|a, b| a.priority.cmp(&b.priority).then(a.id.cmp(&b.id)));
        candidates.dedup_by(|a, b| a.id == b.id);
        candidates.truncate(MAX_RACE_CANDIDATES);
        let overall_deadline_ms = start_ms.saturating_add(config.overall_deadline_ms);
        let attempts = candidates
            .into_iter()
            .enumerate()
            .map(|(i, candidate)| Attempt {
                launch_at_ms: start_ms.saturating_add((i as u64).saturating_mul(config.stagger_ms)),
                candidate,
                state: AttemptState::Pending,
                deadline_ms: None,
                token: CancelToken::new(),
            })
            .collect();
        Self {
            config,
            start_ms,
            overall_deadline_ms,
            attempts,
            winner: None,
            finished: false,
            no_winner_emitted: false,
        }
    }

    pub fn winner(&self) -> Option<&str> {
        self.winner.as_deref()
    }
    pub fn is_finished(&self) -> bool {
        self.finished
    }
    pub fn attempt_state(&self, id: &str) -> Option<AttemptState> {
        self.attempts
            .iter()
            .find(|a| a.candidate.id == id)
            .map(|a| a.state)
    }
    pub fn token(&self, id: &str) -> Option<CancelToken> {
        self.attempts
            .iter()
            .find(|a| a.candidate.id == id)
            .map(|a| a.token.clone())
    }
    pub fn running_count(&self) -> usize {
        self.attempts
            .iter()
            .filter(|a| a.state == AttemptState::Running)
            .count()
    }
    /// True when finished and every attempt is terminal — the no-zombie
    /// invariant the app can assert before dropping workers.
    pub fn all_terminal(&self) -> bool {
        self.attempts.iter().all(|a| a.state.is_terminal())
    }

    /// Advance the simulated/real clock: expire deadlines, launch due
    /// attempts while a parallel slot is free.
    pub fn tick(&mut self, now_ms: u64) -> Vec<RaceEvent> {
        let mut events = Vec::new();
        if self.finished {
            return events;
        }
        let now_ms = now_ms.max(self.start_ms);
        if now_ms >= self.overall_deadline_ms {
            for a in &mut self.attempts {
                if !a.state.is_terminal() {
                    a.token.cancel();
                    a.state = if a.state == AttemptState::Running {
                        AttemptState::TimedOut
                    } else {
                        AttemptState::Cancelled
                    };
                    events.push(if a.state == AttemptState::TimedOut {
                        RaceEvent::TimedOut {
                            id: a.candidate.id.clone(),
                        }
                    } else {
                        RaceEvent::Cancelled {
                            id: a.candidate.id.clone(),
                        }
                    });
                }
            }
            self.finish_no_winner(&mut events);
            return events;
        }
        // Expire per-attempt deadlines first so slots free up this tick.
        for a in &mut self.attempts {
            if a.state == AttemptState::Running && a.deadline_ms.is_some_and(|d| now_ms >= d) {
                a.token.cancel();
                a.state = AttemptState::TimedOut;
                events.push(RaceEvent::TimedOut {
                    id: a.candidate.id.clone(),
                });
            }
        }
        // Launch due pending attempts, in schedule order, bounded parallel.
        let mut running = self.running_count();
        for a in &mut self.attempts {
            if running >= self.config.max_parallel {
                break;
            }
            if a.state == AttemptState::Pending && a.launch_at_ms <= now_ms {
                let deadline = now_ms
                    .saturating_add(self.config.per_attempt_deadline_ms)
                    .min(self.overall_deadline_ms);
                a.state = AttemptState::Running;
                running += 1;
                a.deadline_ms = Some(deadline);
                events.push(RaceEvent::Launched {
                    id: a.candidate.id.clone(),
                    at_ms: now_ms,
                    deadline_ms: deadline,
                });
            }
        }
        if !self.attempts.is_empty() && self.all_terminal() && self.winner.is_none() {
            self.finish_no_winner(&mut events);
        }
        if self.attempts.is_empty() {
            self.finish_no_winner(&mut events);
        }
        events
    }

    /// Record a worker outcome. A verified outcome (bytes > 0) from a
    /// running, uncancelled attempt wins and cancels every loser.
    /// Late outcomes from cancelled/timed-out attempts are ignored —
    /// a zombie worker cannot resurrect a finished race.
    pub fn record_outcome(
        &mut self,
        id: &str,
        outcome: AttemptOutcome,
        now_ms: u64,
    ) -> Vec<RaceEvent> {
        let mut events = Vec::new();
        if self.finished {
            return events;
        }
        // Deadlines are honoured even if the caller forgot to tick.
        events.extend(self.tick(now_ms));
        if self.finished {
            return events;
        }
        let Some(idx) = self
            .attempts
            .iter()
            .position(|a| a.candidate.id == id && a.state == AttemptState::Running)
        else {
            return events;
        };
        match outcome {
            AttemptOutcome::Verified { bytes_transferred } if bytes_transferred > 0 => {
                if let Some(a) = self.attempts.get_mut(idx) {
                    a.state = AttemptState::Won;
                }
                self.winner = Some(id.to_string());
                events.push(RaceEvent::Winner { id: id.to_string() });
                for a in &mut self.attempts {
                    if !a.state.is_terminal() {
                        a.token.cancel();
                        a.state = AttemptState::Cancelled;
                        events.push(RaceEvent::Cancelled {
                            id: a.candidate.id.clone(),
                        });
                    }
                }
                self.finished = true;
            }
            AttemptOutcome::Verified { .. } => {
                // "Verified" with zero bytes is not verification; treat
                // as reachable progress, keep racing.
                events.push(RaceEvent::Reachable { id: id.to_string() });
            }
            AttemptOutcome::Reachable => {
                events.push(RaceEvent::Reachable { id: id.to_string() });
            }
            AttemptOutcome::Failed => {
                if let Some(a) = self.attempts.get_mut(idx) {
                    a.state = AttemptState::Failed;
                }
                events.push(RaceEvent::Failed { id: id.to_string() });
                // Freed slot launches the next due candidate immediately.
                events.extend(self.tick(now_ms));
            }
        }
        events
    }

    fn finish_no_winner(&mut self, events: &mut Vec<RaceEvent>) {
        self.finished = true;
        if !self.no_winner_emitted {
            self.no_winner_emitted = true;
            events.push(RaceEvent::NoWinner);
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    fn cand(id: &str, priority: u32) -> RaceCandidate {
        RaceCandidate {
            id: id.to_string(),
            transport: Transport::WebTunnel,
            priority,
        }
    }
    fn config() -> RaceConfig {
        RaceConfig {
            stagger_ms: 300,
            per_attempt_deadline_ms: 5_000,
            overall_deadline_ms: 20_000,
            max_parallel: 2,
        }
    }

    #[test]
    fn logic_staggered_launch_and_parallel_cap() {
        let mut race = RaceEngine::new(
            vec![cand("c", 2), cand("a", 0), cand("b", 1), cand("d", 3)],
            config(),
            0,
        );
        let events = race.tick(0);
        assert_eq!(
            events,
            vec![RaceEvent::Launched {
                id: "a".into(),
                at_ms: 0,
                deadline_ms: 5_000
            }]
        );
        // b due at 300; c due at 600 but parallel cap is 2.
        let events = race.tick(600);
        assert_eq!(events.len(), 1);
        assert_eq!(race.running_count(), 2);
        assert_eq!(race.attempt_state("c"), Some(AttemptState::Pending));
        // a fails -> c launches immediately in the freed slot.
        let events = race.record_outcome("a", AttemptOutcome::Failed, 700);
        assert!(events
            .iter()
            .any(|e| matches!(e, RaceEvent::Launched { id, .. } if id == "c")));
    }

    #[test]
    fn logic_first_verified_wins_and_cancels_losers() {
        let mut race = RaceEngine::new(vec![cand("a", 0), cand("b", 1), cand("c", 2)], config(), 0);
        race.tick(300);
        let b_token = race.token("b").unwrap();
        // Reachable does not win; zero-byte "verified" does not win.
        let events = race.record_outcome("a", AttemptOutcome::Reachable, 400);
        assert!(!events.iter().any(|e| matches!(e, RaceEvent::Winner { .. })));
        let events = race.record_outcome(
            "a",
            AttemptOutcome::Verified {
                bytes_transferred: 0,
            },
            450,
        );
        assert!(race.winner().is_none());
        assert!(!events.iter().any(|e| matches!(e, RaceEvent::Winner { .. })));
        // Real verified wins; losers cancelled via tokens; no zombies.
        race.record_outcome(
            "a",
            AttemptOutcome::Verified {
                bytes_transferred: 1024,
            },
            500,
        );
        assert_eq!(race.winner(), Some("a"));
        assert!(race.is_finished() && race.all_terminal());
        assert!(b_token.is_cancelled());
        assert_eq!(race.attempt_state("c"), Some(AttemptState::Cancelled));
        // Late zombie outcome cannot change the result.
        let events = race.record_outcome(
            "b",
            AttemptOutcome::Verified {
                bytes_transferred: 9999,
            },
            600,
        );
        assert!(events.is_empty());
        assert_eq!(race.winner(), Some("a"));
    }

    #[test]
    fn logic_deadlines_bound_the_race() {
        let mut race = RaceEngine::new(vec![cand("a", 0), cand("b", 1)], config(), 0);
        race.tick(0);
        race.tick(300);
        // a's per-attempt deadline (5000) expires.
        let events = race.tick(5_000);
        assert!(events
            .iter()
            .any(|e| matches!(e, RaceEvent::TimedOut { id } if id == "a")));
        // Overall deadline: everything terminal, NoWinner exactly once.
        let events = race.tick(20_000);
        assert!(events.iter().any(|e| matches!(e, RaceEvent::NoWinner)));
        assert!(race.is_finished() && race.all_terminal() && race.winner().is_none());
        assert!(race.tick(30_000).is_empty());
    }

    #[test]
    fn logic_config_caps_and_empty_race() {
        let capped = RaceConfig {
            stagger_ms: 0,
            per_attempt_deadline_ms: u64::MAX,
            overall_deadline_ms: u64::MAX,
            max_parallel: 10_000,
        }
        .bounded();
        assert_eq!(capped.max_parallel, MAX_RACE_PARALLEL);
        assert_eq!(capped.overall_deadline_ms, MAX_RACE_OVERALL_MS);
        assert!(capped.stagger_ms >= 10);
        let mut race = RaceEngine::new(vec![], config(), 0);
        let events = race.tick(0);
        assert_eq!(events, vec![RaceEvent::NoWinner]);
        assert!(race.all_terminal());
    }
}
