//! Single-slot confirmation state machine bound to (confirm_id, task_id, cmd_id).
//!
//! Fail-closed rules:
//! - Only one confirmation can be active at a time. A second arriving while one
//!   is pending is immediately denied as busy rather than overwriting the slot.
//! - Freefall's shorter deadline (`min(countdown_s, 60.0)`) is enforced.
//! - Duplicate replies, mismatched IDs, expiry, stale targets, stop, disconnect,
//!   or missing UI all resolve to `approved = false`.

use std::time::{Duration, Instant};

use serde::Serialize;

pub const MAX_COUNTDOWN_S: f64 = 60.0;

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct PendingConfirmView {
    pub confirm_id: String,
    pub task_id: Option<i64>,
    pub cmd_id: Option<String>,
    pub target_app: Option<String>,
    pub summary: String,
    pub remaining_s: f64,
    pub countdown_s: f64,
}

#[derive(Debug, Clone)]
pub struct PendingConfirm {
    pub confirm_id: String,
    pub task_id: Option<i64>,
    pub cmd_id: Option<String>,
    pub target_app: Option<String>,
    pub summary: String,
    pub countdown_s: f64,
    pub deadline: Instant,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmDecision {
    pub confirm_id: String,
    pub approved: bool,
    pub reason: &'static str,
}

#[derive(Default)]
pub struct ConfirmGate {
    pending: Option<PendingConfirm>,
}

impl ConfirmGate {
    pub fn new() -> Self {
        Self { pending: None }
    }

    pub fn has_pending(&self) -> bool {
        self.pending.is_some()
    }

    pub fn view(&self, now: Instant) -> Option<PendingConfirmView> {
        let p = self.pending.as_ref()?;
        let remaining_s = p.deadline.saturating_duration_since(now).as_secs_f64();
        Some(PendingConfirmView {
            confirm_id: p.confirm_id.clone(),
            task_id: p.task_id,
            cmd_id: p.cmd_id.clone(),
            target_app: p.target_app.clone(),
            summary: p.summary.clone(),
            remaining_s,
            countdown_s: p.countdown_s,
        })
    }

    /// Park a new request. If another confirmation is already pending, deny the
    /// newcomer immediately rather than replacing the active prompt.
    pub fn park(
        &mut self,
        confirm_id: String,
        task_id: Option<i64>,
        cmd_id: Option<String>,
        target_app: Option<String>,
        summary: String,
        countdown_s: f64,
        now: Instant,
    ) -> Result<(), ConfirmDecision> {
        if self.pending.is_some() {
            return Err(ConfirmDecision {
                confirm_id,
                approved: false,
                reason: "busy_existing_confirm",
            });
        }
        let clamped = if countdown_s.is_finite() && countdown_s > 0.0 {
            countdown_s.min(MAX_COUNTDOWN_S)
        } else {
            MAX_COUNTDOWN_S
        };
        self.pending = Some(PendingConfirm {
            confirm_id,
            task_id,
            cmd_id,
            target_app,
            summary,
            countdown_s: clamped,
            deadline: now + Duration::from_secs_f64(clamped),
        });
        Ok(())
    }

    /// Check deadline expiry without waiting for a UI reply.
    pub fn expire(&mut self, now: Instant) -> Option<ConfirmDecision> {
        let expired = self.pending.as_ref().is_some_and(|p| now >= p.deadline);
        if !expired {
            return None;
        }
        let p = self.pending.take()?;
        Some(ConfirmDecision {
            confirm_id: p.confirm_id,
            approved: false,
            reason: "expired",
        })
    }

    /// Cancel the pending confirmation on stop, disconnect, or missing UI.
    pub fn deny_active(&mut self, reason: &'static str) -> Option<ConfirmDecision> {
        let p = self.pending.take()?;
        Some(ConfirmDecision {
            confirm_id: p.confirm_id,
            approved: false,
            reason,
        })
    }

    /// Resolve a user reply. Fails closed on duplicate, mismatch, expiry, or stale target.
    pub fn resolve(
        &mut self,
        confirm_id: &str,
        task_id: Option<i64>,
        cmd_id: Option<&str>,
        approved: bool,
        target_alive: bool,
        now: Instant,
    ) -> Result<ConfirmDecision, &'static str> {
        let Some(current) = self.pending.as_ref() else {
            return Err("no_pending_or_duplicate");
        };
        if current.confirm_id != confirm_id {
            return Err("confirm_id_mismatch");
        }
        if current.task_id != task_id {
            let p = self.pending.take().unwrap();
            return Ok(ConfirmDecision {
                confirm_id: p.confirm_id,
                approved: false,
                reason: "task_id_mismatch",
            });
        }
        if current.cmd_id.as_deref() != cmd_id {
            let p = self.pending.take().unwrap();
            return Ok(ConfirmDecision {
                confirm_id: p.confirm_id,
                approved: false,
                reason: "cmd_id_mismatch",
            });
        }
        let p = self.pending.take().unwrap();
        if now >= p.deadline {
            return Ok(ConfirmDecision {
                confirm_id: p.confirm_id,
                approved: false,
                reason: "expired",
            });
        }
        if !target_alive {
            return Ok(ConfirmDecision {
                confirm_id: p.confirm_id,
                approved: false,
                reason: "stale_target",
            });
        }
        Ok(ConfirmDecision {
            confirm_id: p.confirm_id,
            approved,
            reason: if approved { "approved" } else { "denied" },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn approves_matching_live_request_once_and_rejects_duplicate() {
        let mut g = ConfirmGate::new();
        let t0 = Instant::now();
        g.park("c1".into(), Some(42), Some("cmd_1".into()), Some("fixture".into()), "Click OK".into(), 10.0, t0).unwrap();

        let d = g.resolve("c1", Some(42), Some("cmd_1"), true, true, t0 + Duration::from_secs(1)).unwrap();
        assert_eq!(d, ConfirmDecision { confirm_id: "c1".into(), approved: true, reason: "approved" });

        assert_eq!(
            g.resolve("c1", Some(42), Some("cmd_1"), true, true, t0 + Duration::from_secs(2)),
            Err("no_pending_or_duplicate")
        );
    }

    #[test]
    fn second_request_is_denied_without_replacing_first() {
        let mut g = ConfirmGate::new();
        let t0 = Instant::now();
        g.park("c1".into(), Some(1), Some("cmd_1".into()), None, "First".into(), 30.0, t0).unwrap();
        let err = g.park("c2".into(), Some(1), Some("cmd_2".into()), None, "Second".into(), 30.0, t0).unwrap_err();
        assert!(!err.approved && err.confirm_id == "c2" && err.reason == "busy_existing_confirm");
        assert_eq!(g.view(t0).unwrap().confirm_id, "c1");
    }

    #[test]
    fn expiry_stale_target_mismatch_and_stop_all_deny() {
        let mut g = ConfirmGate::new();
        let t0 = Instant::now();

        g.park("exp".into(), Some(1), Some("cmd_1".into()), None, "Send".into(), 2.0, t0).unwrap();
        assert!(g.expire(t0 + Duration::from_secs(1)).is_none());
        let d = g.expire(t0 + Duration::from_secs(2)).unwrap();
        assert!(!d.approved && d.reason == "expired");

        g.park("stale".into(), Some(1), Some("cmd_2".into()), None, "Send".into(), 10.0, t0).unwrap();
        let d = g.resolve("stale", Some(1), Some("cmd_2"), true, false, t0).unwrap();
        assert!(!d.approved && d.reason == "stale_target");

        g.park("mis".into(), Some(1), Some("cmd_3".into()), None, "Send".into(), 10.0, t0).unwrap();
        let d = g.resolve("mis", Some(99), Some("cmd_3"), true, true, t0).unwrap();
        assert!(!d.approved && d.reason == "task_id_mismatch");

        g.park("stop".into(), Some(2), Some("cmd_4".into()), None, "Send".into(), 10.0, t0).unwrap();
        let d = g.deny_active("stopped").unwrap();
        assert!(!d.approved && d.reason == "stopped");
    }

    #[test]
    fn countdown_clamped_to_60_seconds() {
        let mut g = ConfirmGate::new();
        let t0 = Instant::now();
        g.park("c60".into(), None, None, None, "Action".into(), 180.0, t0).unwrap();
        assert!((g.view(t0).unwrap().countdown_s - 60.0).abs() < 0.001);
    }
}
