//! Session scores and diversion state for enforcement and observation.
use super::*;

impl BehavioralScorer {
    pub(super) fn prune_signals(&mut self, session_hash: &str, now: f64) -> &mut SignalQueue {
        self.prune_stale_sessions_if_needed(now);
        let cutoff = now - self.window_seconds;
        let q = self.signals.entry(session_hash.to_string()).or_default();
        drop_expired_signals(q, cutoff);
        q
    }

    pub fn get_score(&mut self, session_hash: &str, now: Option<f64>) -> i32 {
        // A lookup alone (for example on an approval route) should never
        // allocate a new session.
        if !self.signals.contains_key(session_hash) {
            return 0;
        }
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let q = self.prune_signals(session_hash, ts);
        q.iter()
            .fold(Points::default(), |sum, (_, p)| sum.combine(*p))
            .total()
    }

    pub fn force_shunt(&mut self, session_hash: &str, now: Option<f64>) {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.prune_stale_sessions_if_needed(ts);
        self.shunted_until
            .insert(session_hash.to_string(), ts + self.shunt_ttl);
        if let Some(exchange) = &self.exchange {
            exchange.score(
                true,
                ts,
                session_hash,
                Points::default(),
                ts + self.shunt_ttl,
            );
        }
    }

    pub fn is_shunted(&mut self, session_hash: &str, now: Option<f64>) -> bool {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        if let Some(&expiry) = self.shunted_until.get(session_hash) {
            if ts >= expiry {
                self.shunted_until.remove(session_hash);
                false
            } else {
                true
            }
        } else {
            false
        }
    }

    pub fn active_shunt_count(&mut self, now: Option<f64>) -> usize {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.shunted_until.retain(|_, exp| ts < *exp);
        self.shunted_until.len()
    }

    pub fn record_signal(
        &mut self,
        session_hash: &str,
        signal_name: &str,
        delta: i32,
        is_verified_friendly: bool,
        now: Option<f64>,
    ) -> i32 {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.record_points(
            session_hash,
            Points::signal(signal_name, delta, is_verified_friendly),
            true,
            ts,
        )
    }

    /// Read the active score without extending the session. Shadow evaluation
    /// combines the real and observed events before taking category maxima.
    pub fn evidence(&self, id: &str, shadow: bool, now: Option<f64>) -> EvidenceScore {
        let cutoff = now.unwrap_or_else(|| self.clock.now_unix_secs()) - self.window_seconds;
        let real = window_points(self.signals.get(id), cutoff);
        if shadow {
            real.combine(window_points(self.shadow_signals.get(id), cutoff))
        } else {
            real
        }
    }

    pub(crate) fn charge_evidence(
        &mut self,
        id: &str,
        points: EvidenceScore,
        force: bool,
        charge: Charge,
        ts: f64,
    ) -> i32 {
        if charge == Charge::ReportOnly {
            return self.evidence(id, true, Some(ts)).combine(points).total();
        }
        let enforce = charge == Charge::Enforce;
        let score = self.record_points(id, Some(points), enforce, ts);
        if force {
            if enforce {
                self.force_shunt(id, Some(ts));
            } else {
                self.force_shadow_shunt(id, Some(ts));
            }
        }
        score
    }

    /// Real and shadow scores use the same grouping and expiry rules. A
    /// shadow read combines both ledgers before taking either maximum.
    pub(super) fn record_points(
        &mut self,
        session_hash: &str,
        points: Option<Points>,
        enforce: bool,
        ts: f64,
    ) -> i32 {
        self.prune_stale_sessions_if_needed(ts);
        let cutoff = ts - self.window_seconds;
        let ledger = if enforce {
            &mut self.signals
        } else {
            &mut self.shadow_signals
        };
        if let Some(points) = points {
            let q = ledger.entry(session_hash.to_string()).or_default();
            drop_expired_signals(q, cutoff);
            push_signal(q, ts, points);
        }
        let total = if enforce {
            window_points(self.signals.get(session_hash), cutoff).total()
        } else {
            self.shadow_score(session_hash, Some(ts))
        };
        if points.is_some() && total >= self.shunt_threshold {
            let shunts = if enforce {
                &mut self.shunted_until
            } else {
                &mut self.shadow_shunted_until
            };
            shunts.insert(session_hash.to_string(), ts + self.shunt_ttl);
        }
        if let (Some(exchange), Some(points)) = (&self.exchange, points) {
            let until = if total >= self.shunt_threshold {
                ts + self.shunt_ttl
            } else {
                0.
            };
            exchange.score(enforce, ts, session_hash, points, until);
        }
        total
    }

    // Imported points retain their original time. Insert in timestamp order
    // for expiry and never rebroadcast a received event.
    pub(crate) fn merge_remote(
        &mut self,
        id: String,
        points: EvidenceScore,
        until: f64,
        enforce: bool,
        at: f64,
        now: f64,
    ) {
        self.prune_stale_sessions_if_needed(now);
        let cutoff = now - self.window_seconds;
        let mut expiry = until.min(at + self.shunt_ttl);
        if at >= cutoff && points != Points::default() {
            let ledger = if enforce {
                &mut self.signals
            } else {
                &mut self.shadow_signals
            };
            let q = ledger.entry(id.clone()).or_default();
            drop_expired_signals(q, cutoff);
            let index = q.partition_point(|(t, _)| *t <= at);
            // Do not grow a full queue or make a delayed event look new.
            if q.len() < MAX_EVENTS_PER_SESSION {
                q.insert(index, (at, points));
            } else if index > 0 {
                q.pop_front();
                q.insert(index - 1, (at, points));
            }
            let latest = q.back().map_or(at, |(t, _)| *t);
            if until == 0.
                && self.evidence(&id, !enforce, Some(now)).total() >= self.shunt_threshold
            {
                // The threshold was reached by the combination. Do not use
                // receipt time as the start of a new diversion.
                expiry = latest + self.shunt_ttl;
            }
        }
        if expiry > now {
            let shunts = if enforce {
                &mut self.shunted_until
            } else {
                &mut self.shadow_shunted_until
            };
            let end = shunts.entry(id).or_default();
            *end = end.max(expiry);
        }
    }

    /// As [`BehavioralScorer::record_signal`], for traffic that is only observed.
    ///
    /// The signal goes into the shadow ledger and the real score and shunt are
    /// untouched. Returns the score enforcement would have reached: the real
    /// score plus everything in the shadow ledger. Once that reaches
    /// `shunt_threshold` the session is [`BehavioralScorer::would_shunt`] for
    /// `shunt_ttl`, as a real shunt would last. The friendly exemption is the same.
    pub fn record_shadow_signal(
        &mut self,
        session_hash: &str,
        signal_name: &str,
        delta: i32,
        is_verified_friendly: bool,
        now: Option<f64>,
    ) -> i32 {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.record_points(
            session_hash,
            Points::signal(signal_name, delta, is_verified_friendly),
            false,
            ts,
        )
    }

    /// Mark the session as one enforcement would have shunted, for `shunt_ttl`.
    /// The real shunt state is untouched.
    pub fn force_shadow_shunt(&mut self, session_hash: &str, now: Option<f64>) {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.prune_stale_sessions_if_needed(ts);
        self.shadow_shunted_until
            .insert(session_hash.to_string(), ts + self.shunt_ttl);
        if let Some(exchange) = &self.exchange {
            exchange.score(
                false,
                ts,
                session_hash,
                Points::default(),
                ts + self.shunt_ttl,
            );
        }
    }

    /// The score enforcement would have reached for this session: the real
    /// and observed-only signals combined before applying group maxima. Equal to
    /// [`BehavioralScorer::get_score`] for a session that was never observed.
    pub fn shadow_score(&self, session_hash: &str, now: Option<f64>) -> i32 {
        self.evidence(session_hash, true, now).total()
    }

    /// True while enforcement would be diverting this session: it is really
    /// shunted, or observed-only traffic took it over `shunt_threshold` (or
    /// tripped a detection that shunts outright) less than `shunt_ttl` ago.
    pub fn would_shunt(&self, session_hash: &str, now: Option<f64>) -> bool {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let live = |map: &HashMap<String, f64>| map.get(session_hash).is_some_and(|exp| ts < *exp);
        live(&self.shunted_until) || live(&self.shadow_shunted_until)
    }

    /// Number of sessions [`BehavioralScorer::would_shunt`] is true for only
    /// because of observed traffic. Really shunted sessions are counted by
    /// [`BehavioralScorer::active_shunt_count`].
    pub fn active_shadow_shunt_count(&mut self, now: Option<f64>) -> usize {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.shadow_shunted_until.retain(|_, exp| ts < *exp);
        self.shadow_shunted_until
            .keys()
            .filter(|k| !self.shunted_until.get(*k).is_some_and(|exp| ts < *exp))
            .count()
    }

    /// Apply one detection to the ledger `charge` names and return the score
    /// that results. `shunt` marks a detection that shunts whatever the score.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn charge(
        &mut self,
        session_hash: &str,
        signal_name: &str,
        delta: i32,
        is_verified_friendly: bool,
        shunt: bool,
        charge: Charge,
        ts: f64,
    ) -> i32 {
        match charge {
            Charge::Enforce => {
                let score = self.record_signal(
                    session_hash,
                    signal_name,
                    delta,
                    is_verified_friendly,
                    Some(ts),
                );
                if shunt {
                    self.force_shunt(session_hash, Some(ts));
                }
                score
            }
            Charge::Shadow => {
                let score = self.record_shadow_signal(
                    session_hash,
                    signal_name,
                    delta,
                    is_verified_friendly,
                    Some(ts),
                );
                if shunt {
                    self.force_shadow_shunt(session_hash, Some(ts));
                }
                score
            }
            Charge::ReportOnly => self
                .shadow_score(session_hash, Some(ts))
                .saturating_add(delta),
        }
    }
}
