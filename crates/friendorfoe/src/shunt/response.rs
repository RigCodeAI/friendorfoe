//! Score status codes and repeated error responses.
use super::*;

impl BehavioralScorer {
    pub fn record_response(
        &mut self,
        session_hash: &str,
        path: &str,
        status_code: u16,
        payload_sig: &str,
        is_verified_friendly: bool,
        now: Option<f64>,
    ) -> i32 {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        self.score_response(
            session_hash,
            path,
            status_code,
            payload_sig,
            is_verified_friendly,
            Charge::Enforce,
            ts,
        );
        self.get_score(session_hash, Some(ts))
    }

    /// As [`BehavioralScorer::record_response`], for a response that is only
    /// observed: `error_oracle_burst` and `route_sweep` are detected the same
    /// way but charged to the shadow ledger, so the real score and shunt do
    /// not change. `triggered_signals` lists the ones that scored, `score` is
    /// [`BehavioralScorer::shadow_score`] and `would_shunt` is
    /// [`BehavioralScorer::would_shunt`]; `shunted` is always false.
    pub fn observe_response(
        &mut self,
        session_hash: &str,
        path: &str,
        status_code: u16,
        payload_sig: &str,
        is_verified_friendly: bool,
        now: Option<f64>,
    ) -> ValidTrafficVerdict {
        let ts = now.unwrap_or_else(|| self.clock.now_unix_secs());
        let triggered_signals = self.score_response(
            session_hash,
            path,
            status_code,
            payload_sig,
            is_verified_friendly,
            Charge::Shadow,
            ts,
        );
        ValidTrafficVerdict {
            triggered_signals,
            score: self.shadow_score(session_hash, Some(ts)),
            shunted: false,
            would_shunt: self.would_shunt(session_hash, Some(ts)),
        }
    }

    /// Response-side detection shared by the enforcing and observing paths.
    /// Returns the signals that scored (a friendly-exempt one does not).
    #[allow(clippy::too_many_arguments)]
    fn score_response(
        &mut self,
        session_hash: &str,
        path: &str,
        status_code: u16,
        payload_sig: &str,
        is_verified_friendly: bool,
        charge: Charge,
        ts: f64,
    ) -> Vec<(&'static str, i32)> {
        let mut fired: Vec<(&'static str, i32)> = Vec::new();

        // 1. Distinct-payload 4xx/5xx error-oracle bursts (excluding 404, which is handled
        //    by the lossy-link-aware route_sweep below so verified friendly 404 bursts never false-shunt).
        if status_code >= 400 && status_code != 404 {
            let cutoff = ts - self.window_seconds;
            let trigger = {
                let err_q = self
                    .error_payloads
                    .entry(session_hash.to_string())
                    .or_default();
                while let Some((t, _)) = err_q.front() {
                    if *t < cutoff {
                        err_q.pop_front();
                    } else {
                        break;
                    }
                }
                let existing: HashSet<&str> = err_q.iter().map(|(_, s)| s.as_str()).collect();
                let is_new = !existing.contains(payload_sig);
                let distinct = existing.len() + if is_new { 1 } else { 0 };
                if err_q.len() >= MAX_EVENTS_PER_SESSION {
                    err_q.pop_front();
                }
                err_q.push_back((ts, payload_sig.to_string()));
                is_new && distinct >= self.error_oracle_threshold
            };
            if trigger {
                fired.push(("error_oracle_burst", 25));
            }
        }

        // 2. 404 route sweeps (>=6 in 10s -> +20; exempt for verified friendly principals)
        if status_code == 404 {
            let cutoff = ts - self.route_sweep_window;
            let trigger = {
                let nf_q = self
                    .not_found_hits
                    .entry(session_hash.to_string())
                    .or_default();
                while let Some((t, _)) = nf_q.front() {
                    if *t < cutoff {
                        nf_q.pop_front();
                    } else {
                        break;
                    }
                }
                nf_q.push_back((ts, path.to_string()));
                if nf_q.len() >= self.route_sweep_threshold {
                    nf_q.clear();
                    true
                } else {
                    false
                }
            };
            if trigger {
                fired.push(("route_sweep", 20));
            }
        }

        // 3. Identifier guessing: more distinct 404 paths than the policy allows.
        //    A retry repeats a path and adds nothing, so a lossy link does not
        //    trip it, and it is not exempt for verified principals: a stolen
        //    credential is one.
        let mut guessing = false;
        if status_code == 404 && self.unknown_id_threshold > 0 {
            let cutoff = ts - self.unknown_id_window;
            let seen = self
                .unknown_id_paths
                .entry(session_hash.to_string())
                .or_default();
            while seen.front().is_some_and(|(t, _)| *t < cutoff) {
                seen.pop_front();
            }
            let path_key = path.to_ascii_lowercase();
            if !seen.iter().any(|(_, p)| *p == path_key) {
                if seen.len() >= MAX_EVENTS_PER_SESSION {
                    seen.pop_front();
                }
                seen.push_back((ts, path_key));
            }
            if seen.len() > self.unknown_id_threshold {
                seen.clear();
                guessing = true;
                fired.push(("unknown_id_guessing", self.shunt_threshold));
            }
        }

        for (signal_name, delta) in &fired {
            self.charge(
                session_hash,
                signal_name,
                *delta,
                is_verified_friendly,
                guessing && *signal_name == "unknown_id_guessing",
                charge,
                ts,
            );
        }
        fired.retain(|(signal_name, _)| {
            !(is_verified_friendly && LOSSY_LINK_EXEMPT_SIGNALS.contains(signal_name))
        });
        fired
    }
}
