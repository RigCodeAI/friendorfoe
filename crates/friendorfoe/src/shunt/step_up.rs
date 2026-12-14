//! Approval decisions and single-use challenges for each session.
use super::{BehavioralScorer, MAX_TRACKED_SESSIONS};
use crate::jwt::StepUpProof;
use crate::policy::{
    BehavioralEnvelope, MAX_STEP_UP_PROOF_MAX_AGE_SECONDS, MAX_STEP_UP_TTL_SECONDS,
};
use crate::sha256::sha256_hex;
use std::collections::{HashMap, VecDeque};

/// Most step-up challenges kept pending for one session. Issuing another
/// drops the oldest, so a session cannot grow its record by asking.
pub const MAX_PENDING_STEP_UP_CHALLENGES: usize = 8;

/// How long past the proof lifetime a challenge stays answerable, and an
/// answered one stays remembered: room for clock skew and the round trip.
const STEP_UP_CHALLENGE_SLACK_SECONDS: f64 = 30.0;

/// A step-up the engine asked for on one high-impact action and is still
/// waiting on.
#[derive(Debug, Clone)]
struct PendingChallenge {
    id: String,
    /// Digest of the action it was issued for: method, path, query and body.
    action: String,
    expires_at: f64,
}

/// What one session has proved and been asked to prove.
#[derive(Debug, Default)]
struct SessionStepUp {
    /// Start of the low-impact grace window: the `iat` of the newest proof
    /// accepted. Counting from `iat`, not from when the proof was shown,
    /// means showing a proof again never stretches the window.
    proved_at: Option<f64>,
    /// At most [`MAX_PENDING_STEP_UP_CHALLENGES`], oldest first.
    pending: VecDeque<PendingChallenge>,
    /// Ids of challenges already answered, each with the time it can be
    /// forgotten. Same cap as `pending`.
    consumed: VecDeque<(String, f64)>,
    /// When this record was last written, for pruning.
    touched: f64,
}

impl SessionStepUp {
    fn drop_expired(&mut self, now: f64) {
        self.pending.retain(|c| now < c.expires_at);
        self.consumed.retain(|(_, until)| now < *until);
    }

    fn was_consumed(&self, challenge: &str) -> bool {
        self.consumed.iter().any(|(id, _)| id == challenge)
    }

    fn prove(&mut self, proof: &StepUpProof, now: f64) {
        let at = (proof.iat as f64).min(now);
        self.proved_at = Some(self.proved_at.map_or(at, |earlier| earlier.max(at)));
    }
}

/// Step-up state for every session of one ledger (real or shadow).
#[derive(Debug, Default)]
pub(super) struct StepUpLedger {
    sessions: HashMap<String, SessionStepUp>,
    /// Challenges issued so far; part of each id, so two are never alike.
    issued: u64,
}

impl StepUpLedger {
    /// Bound the map: drop the records too old to matter to any TTL, then,
    /// if it is still full, the half written longest ago.
    pub(super) fn bound(&mut self, now: f64) {
        if self.sessions.len() < MAX_TRACKED_SESSIONS {
            return;
        }
        let cutoff = now - MAX_STEP_UP_TTL_SECONDS as f64;
        self.sessions.retain(|_, state| state.touched >= cutoff);
        if self.sessions.len() >= MAX_TRACKED_SESSIONS {
            let mut by_age: Vec<(String, f64)> = self
                .sessions
                .iter()
                .map(|(k, state)| (k.clone(), state.touched))
                .collect();
            by_age.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
            let drop_count = by_age.len() / 2;
            for (k, _) in by_age.into_iter().take(drop_count) {
                self.sessions.remove(&k);
            }
        }
    }

    fn has_presence(&self, session_hash: &str, ttl_seconds: u64, now: f64) -> bool {
        let ttl = ttl_seconds.min(MAX_STEP_UP_TTL_SECONDS) as f64;
        self.sessions
            .get(session_hash)
            .and_then(|state| state.proved_at)
            .is_some_and(|proved_at| now - proved_at < ttl)
    }
}

/// One write the step-up layer has found due, with what it carries.
pub(crate) struct StepUpAttempt<'a> {
    pub session_hash: &'a str,
    pub envelope: &'a BehavioralEnvelope,
    /// Real ledger when true, shadow ledger when observing.
    pub enforce: bool,
    pub now: f64,
    /// Digest of the action, for a high-impact write; `None` for a
    /// low-impact one.
    pub action: Option<&'a str>,
    /// The proof on the request, already verified in every respect but the
    /// challenge it names.
    pub proof: Option<&'a StepUpProof>,
    /// Whether to issue a challenge when none is pending. False for a caller
    /// that cannot be prompted.
    pub issue: bool,
}

/// What became of a [`StepUpAttempt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StepUpResolution {
    /// The proof satisfied the step-up; the write goes ahead.
    Passed,
    /// Still due. `challenge` is the id a proof must name, for a high-impact
    /// action that was (or already had been) issued one.
    Held { challenge: Option<String> },
}

impl BehavioralScorer {
    /// True while the session's low-impact writes are covered by a verified
    /// step-up proof: one whose `iat` is less than `ttl_seconds` ago (capped
    /// at [`MAX_STEP_UP_TTL_SECONDS`]). Reads the real ledger. A high-impact
    /// write is never covered by this.
    pub fn has_user_presence(
        &self,
        session_hash: &str,
        ttl_seconds: u64,
        now: Option<f64>,
    ) -> bool {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.step_up.has_presence(session_hash, ttl_seconds, ts)
    }

    /// Whether a write from this session should be held for a step-up:
    /// `Some(score)` when `envelope.step_up_threshold` is set, the session's
    /// score has reached it and the session is not shunted (a shunted session
    /// is diverted instead). A low-impact write is also let through while a
    /// verified proof covers the session ([`Self::has_user_presence`]); a
    /// `high_impact` one never is, because each needs a proof of its own.
    ///
    /// With `enforce_shunt` the real score, shunt and proofs decide; without
    /// it the shadow ones do ([`BehavioralScorer::shadow_score`],
    /// [`BehavioralScorer::would_shunt`]), so observing previews enforcing.
    /// Nothing is recorded either way. The caller decides that the request is
    /// a write and that the sender is not an authorized agent.
    pub fn step_up_due(
        &mut self,
        session_hash: &str,
        envelope: &BehavioralEnvelope,
        enforce_shunt: bool,
        high_impact: bool,
        now: Option<f64>,
    ) -> Option<i32> {
        if !envelope.enabled || envelope.step_up_threshold <= 0 {
            return None;
        }
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let score = self.approval_due(session_hash, enforce_shunt, Some(ts))?;
        if score < envelope.step_up_threshold {
            return None;
        }
        let ledger = if enforce_shunt {
            &self.step_up
        } else {
            &self.shadow_step_up
        };
        let covered =
            !high_impact && ledger.has_presence(session_hash, envelope.step_up_ttl_seconds, ts);
        (!covered).then_some(score)
    }

    /// Whether a write to an approval route should be held: always, unless
    /// the session is shunted (it is diverted instead). Returns the session's
    /// score. Unlike [`Self::step_up_due`] no threshold and no grace window
    /// applies: see [`BehavioralEnvelope::approval_routes`].
    pub fn approval_due(
        &mut self,
        session_hash: &str,
        enforce_shunt: bool,
        now: Option<f64>,
    ) -> Option<i32> {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let (score, shunted) = if enforce_shunt {
            (
                self.get_score(session_hash, Some(ts)),
                self.is_shunted(session_hash, Some(ts)),
            )
        } else {
            (
                self.shadow_score(session_hash, Some(ts)),
                self.would_shunt(session_hash, Some(ts)),
            )
        };
        (!shunted).then_some(score)
    }

    /// Settle a write that [`Self::step_up_due`] found due.
    ///
    /// Low-impact: any verified proof passes and starts the grace window,
    /// except one that names a challenge already answered. A spent proof
    /// buys nothing more.
    ///
    /// High-impact: the proof must name the challenge pending for exactly
    /// this action. Passing consumes the challenge, so the same proof shown
    /// again finds nothing to answer and the write is held under a new one:
    /// a replay cannot run the action twice. Otherwise the pending challenge
    /// for the action is returned, or a new one issued, so resending a paused
    /// action does not mint challenges without bound.
    pub(crate) fn resolve_step_up(&mut self, attempt: StepUpAttempt<'_>) -> StepUpResolution {
        let StepUpAttempt {
            session_hash,
            envelope,
            enforce,
            now,
            action,
            proof,
            issue,
        } = attempt;
        const HELD: StepUpResolution = StepUpResolution::Held { challenge: None };
        self.prune_stale_sessions_if_needed(now);
        let ledger = if enforce {
            &mut self.step_up
        } else {
            &mut self.shadow_step_up
        };
        // A write that brings nothing and is owed nothing leaves no record.
        let writes = proof.is_some() || (action.is_some() && issue);
        if !writes && !ledger.sessions.contains_key(session_hash) {
            return HELD;
        }
        let state = ledger.sessions.entry(session_hash.to_string()).or_default();
        state.drop_expired(now);

        let Some(action) = action else {
            let Some(proof) = proof else {
                return HELD;
            };
            let spent = proof
                .challenge
                .as_deref()
                .is_some_and(|id| state.was_consumed(id));
            if spent {
                return HELD;
            }
            state.touched = now;
            state.prove(proof, now);
            return StepUpResolution::Passed;
        };

        let pending_at = state.pending.iter().position(|c| c.action == action);
        if let (Some(at), Some(proof)) = (pending_at, proof) {
            if proof.challenge.as_deref() == Some(state.pending[at].id.as_str()) {
                if let Some(answered) = state.pending.remove(at) {
                    if state.consumed.len() >= MAX_PENDING_STEP_UP_CHALLENGES {
                        state.consumed.pop_front();
                    }
                    let forget_at = proof.exp as f64 + STEP_UP_CHALLENGE_SLACK_SECONDS;
                    state.consumed.push_back((answered.id, forget_at));
                }
                state.touched = now;
                // The person was verifiably present for this action, so the
                // proof also starts the low-impact grace window.
                state.prove(proof, now);
                return StepUpResolution::Passed;
            }
        }
        if let Some(at) = pending_at {
            return StepUpResolution::Held {
                challenge: Some(state.pending[at].id.clone()),
            };
        }
        if !issue {
            return HELD;
        }
        ledger.issued = ledger.issued.wrapping_add(1);
        let id = sha256_hex(
            format!(
                "friendorfoe-step-up-challenge\n{session_hash}\n{action}\n{:.3}\n{}",
                now, ledger.issued
            )
            .as_bytes(),
        );
        if state.pending.len() >= MAX_PENDING_STEP_UP_CHALLENGES {
            state.pending.pop_front();
        }
        let max_age = envelope
            .step_up_proof_max_age_seconds
            .min(MAX_STEP_UP_PROOF_MAX_AGE_SECONDS) as f64;
        state.pending.push_back(PendingChallenge {
            id: id.clone(),
            action: action.to_string(),
            expires_at: now + max_age + STEP_UP_CHALLENGE_SLACK_SECONDS,
        });
        state.touched = now;
        StepUpResolution::Held {
            challenge: Some(id),
        }
    }
}

#[cfg(test)]
mod tests;
