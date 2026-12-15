//! Response gates, usage accounting, session review and mirror scoring.
use super::*;

impl Engine {
    /// Score valid-credential traffic against the caller's behavioural envelope,
    /// or just remember the route when no envelope applies.
    fn score_envelope(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        response_body: Option<&ResponseBody<'_>>,
        apply: bool,
        shadow: &mut Vec<Finding>,
    ) -> Option<EnvelopeOutcome> {
        if ctx.ephemeral_session {
            return None;
        }
        let (maybe_env, workflow_lookback, catalog) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let policy_wide = policy
                .behavioral_envelope
                .as_ref()
                .filter(|env| env.enabled);
            let mut effective = policy
                .effective_envelope(ctx.principal_role(), &ctx.actor_class)
                .cloned();
            // Which roles are console-only is said once, on the policy-wide
            // envelope; a role envelope that names none inherits them.
            if let (Some(env), Some(wide)) = (effective.as_mut(), policy_wide) {
                if env.console_only_roles.is_empty() {
                    env.console_only_roles.clone_from(&wide.console_only_roles);
                }
            }
            (
                effective,
                policy_wide.map_or(0, |env| env.workflow_lookback_seconds),
                ctx.catalog
                    .get()
                    .and(response_body)
                    .and(policy.catalog_workflows.as_ref())
                    .and_then(|rules| {
                        rules.group(
                            ctx,
                            req,
                            &self.record_hash,
                            &policy.identity_headers,
                            self.clock.now_unix_secs() as u64,
                        )
                    }),
            )
        };
        let env = match maybe_env {
            // Prerequisites are checked against the policy-wide envelope, so
            // its lookback decides how long this step is remembered for them,
            // whichever role envelope scores the step.
            Some(mut env) if env.enabled => {
                env.workflow_lookback_seconds = workflow_lookback;
                env
            }
            _ => {
                self.scorer
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .record_last_route(&ctx.session_hash, req.path, None);
                return None;
            }
        };
        // The body is parsed for a row count only when a row budget is set.
        let response_rows = response_body
            .filter(|_| env.long_horizon.max_response_rows > 0)
            .map(ResponseBody::rows)
            .unwrap_or(0);
        let verdict = self
            .scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .evaluate_catalog_traffic(
                &Caller {
                    session_hash: &ctx.session_hash,
                    principal: ctx.principal.as_ref(),
                    actor_class: &ctx.actor_class,
                    is_verified_friendly: ctx.is_verified_friendly(),
                },
                &TrafficStep {
                    method: req.method,
                    path: req.path,
                    query_params: req.query_params,
                    response_rows,
                },
                ctx.client_class,
                &env,
                apply,
                (None, catalog, ctx.independent_evidence),
            );
        if verdict.triggered_signals.is_empty() {
            return None;
        }
        let sig_names: Vec<&str> = verdict
            .triggered_signals
            .iter()
            .map(|(name, _)| *name)
            .collect();
        let outcome = EnvelopeOutcome {
            signals: sig_names.join(","),
            score: verdict.score,
            shunted: verdict.shunted,
            would_shunt: verdict.would_shunt,
        };
        if !apply && outcome.would_shunt {
            let mut finding = Finding::new(
                Layer::Envelope,
                Disposition::Divert,
                &outcome.signals,
                Some("CWE-799"),
            );
            finding.score = outcome.score;
            self.observe(shadow, ctx, finding);
        }
        Some(outcome)
    }

    /// Active category contributions to one bound session's score.
    pub fn session_evidence(&self, session: &str, mode: Mode) -> EvidenceScore {
        self.scorer().evidence(session, mode == Mode::Observe, None)
    }

    /// Review every principal's long-window record, away from the request path.
    ///
    /// The per-request layers each see one request, or a 30-second window. A
    /// caller who slows down and stays inside every rule gets past them. This
    /// looks at what each authenticated principal has done over the policy's
    /// `long_horizon` window and flags the ones whose requests keep reaching
    /// for something new. Call it on a timer, from outside the request path:
    /// it costs one pass over the tracked principals and nothing per request.
    ///
    /// In [`Mode::Enforce`] a flagged principal's latest session is scored and
    /// diverted; in [`Mode::Observe`] the reviews are only returned. Every
    /// reviewed principal comes back, flagged or not, so a host can hand the
    /// records to a heavier judge of its own and act on the answer with
    /// [`BehavioralScorer::force_shunt`].
    pub fn review_sessions(&self, mode: Mode) -> Vec<SessionReview> {
        let independent = self.policy().independent_evidence;
        self.scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .review_with_evidence(mode == Mode::Enforce, None, independent)
    }

    /// Observe a mirrored request that will never be forwarded. Never enforces.
    ///
    /// The envelope is scored into the shadow ledger, so `would_shunt` builds
    /// up across requests as a real score would. A request that
    /// [`Engine::screen`] already found enforcing would have stopped
    /// ([`RequestContext::would_block`]) is not scored.
    pub fn evaluate_mirror(&self, ctx: &RequestContext, req: &RequestView<'_>) -> MirrorEvaluation {
        drop(ctx.reservations.take());
        self.observe_baseline(ctx, req, 200, 0);
        let mut shadow = Vec::new();
        let envelope = if ctx.would_block() {
            None
        } else {
            self.score_envelope(ctx, req, None, false, &mut shadow)
        };
        MirrorEvaluation { shadow, envelope }
    }

    /// Evaluate the upstream response: ownership learning, baseline observation,
    /// egress gate, canary injection and response-side behavioural scoring.
    pub fn evaluate_response(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        status_code: u16,
        body: &[u8],
    ) -> ResponseEvaluation {
        self.evaluate_response_with_size(ctx, req, status_code, body, body.len() as u64)
    }

    /// Evaluate a response with a trusted total body size when the host
    /// supplies only part of it. JSON checks still need a complete body.
    pub fn evaluate_response_with_size(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        status_code: u16,
        body: &[u8],
        total_bytes: u64,
    ) -> ResponseEvaluation {
        let eval = self.evaluate_upstream(ctx, req, status_code, body, total_bytes);
        if let Some(ticket) = ctx.change.get() {
            let clean = (200..300).contains(&status_code)
                && !ctx.would_block()
                && eval.blocking.is_none()
                && eval.shadow.is_empty()
                && eval
                    .envelope
                    .as_ref()
                    .is_none_or(|v| !v.shunted && !v.would_shunt);
            let policy = self.policy();
            if let Some(rule) = &policy.session_changes {
                self.change[usize::from(ctx.enforcing())]
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .finish(rule, ticket, self.clock.now_unix_secs(), clean);
            }
        }
        eval
    }

    fn evaluate_upstream(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        status_code: u16,
        body: &[u8],
        total_bytes: u64,
    ) -> ResponseEvaluation {
        let mut eval = ResponseEvaluation::default();
        let response = ResponseBody::new(body);
        let is_2xx = (200..300).contains(&status_code);

        if is_2xx {
            eval.newly_owned = self.learn_ownership(ctx, &response);
        }

        // All traffic is observed when observing; only friendly 2xx when enforcing.
        if !ctx.enforcing() || (ctx.is_verified_friendly() && is_2xx) {
            self.observe_baseline(ctx, req, status_code, response.rows());
        }

        let bytes = total_bytes.max(body.len() as u64);
        if let Some(hit) = self.gate_egress(ctx, req, &response, bytes, is_2xx) {
            eval.blocking = self.settle(&mut eval.shadow, ctx, hit);
            return eval;
        }

        // Decoys go in after the egress gate and only when enforcing, so observing
        // never changes a response.
        if ctx.enforcing() && is_2xx {
            (eval.rewritten_body, eval.injections) = self.inject_canaries(ctx, req, body);
        }

        // Enforcing would have stopped this request before it was forwarded (or
        // stopped its response at the egress gate just now), so the response is
        // one the session would never have earned a score from.
        if ctx.would_block() || ctx.ephemeral_session {
            return eval;
        }

        if ctx.enforcing() {
            eval.response_score = Some(self.score_response(ctx, req, status_code));
        } else {
            self.observe_response_score(ctx, req, status_code, &mut eval.shadow);
        }

        // Valid-credential behaviour: authenticated agents use their role envelope and
        // are exempt from cadence signals; humans and telemetry keep the strict checks.
        if is_2xx {
            eval.envelope =
                self.score_envelope(ctx, req, Some(&response), ctx.enforcing(), &mut eval.shadow);
            if let Some(ticket) = ctx.adaptive.get() {
                let shunted = {
                    let mut scorer = self.scorer();
                    if ctx.enforcing() {
                        scorer.is_shunted(&ctx.session_hash, None)
                    } else {
                        scorer.would_shunt(&ctx.session_hash, None)
                    }
                };
                if !shunted && !ctx.would_block() {
                    self.adaptive[usize::from(ctx.enforcing())]
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .complete(ticket);
                }
            }
        }

        if let Some(Some(ticket)) = ctx.catalog.get() {
            let shunted = eval
                .envelope
                .as_ref()
                .is_some_and(|e| e.shunted || e.would_shunt);
            if !shunted && !ctx.would_block() {
                let policy = self.policy();
                if let Some(rules) = &policy.catalog_workflows {
                    let complete = status_code == 200
                        && total_bytes == body.len() as u64
                        && eval.rewritten_body.is_none()
                        && response.valid_text().is_some();
                    let observation = rules.observation(
                        ticket,
                        status_code,
                        complete.then(|| response.json()).flatten(),
                    );
                    self.catalogs[usize::from(ctx.enforcing())]
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .record_read(ticket, observation, self.clock.now_unix_secs());
                }
            }
        }
        eval
    }

    /// Inspect adaptive training progress and current limits without recording traffic.
    pub fn adaptive_usage(
        &self,
        principal_id: &str,
        scope: &str,
        mode: Mode,
    ) -> Vec<crate::adaptive::AdaptiveUsage> {
        let policy = self.policy();
        let Some(rules) = policy.adaptive_baselines.as_ref() else {
            return vec![];
        };
        self.adaptive[usize::from(mode == Mode::Enforce)]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .usage(
                rules,
                principal_id,
                scope,
                &self.record_hash,
                self.clock.now_unix_secs() as u64,
            )
    }

    /// Off-path review of one principal's admitted usage and active peers.
    pub fn response_usage(
        &self,
        principal_id: &str,
        scope: &str,
        mode: Mode,
    ) -> Vec<crate::consumption::ResponseUsage> {
        let policy = self.policy();
        self.consumption
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .usage(
                &policy.response_budgets,
                principal_id,
                scope,
                mode == Mode::Enforce,
                self.clock.now_unix_secs(),
            )
    }

    /// First apply the existing egress checks. Only successful responses
    /// that would reach the caller consume budget, before decoy injection.
    fn gate_egress(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        body: &ResponseBody<'_>,
        bytes: u64,
        is_2xx: bool,
    ) -> Option<Hit> {
        let policy = self.policy();
        // A shared context can settle its reservations at most once. On any
        // rejection the local holds drop without charging delivered usage.
        let Some(mut holds) = ctx.reservations.take() else {
            // An observed guard refusal already released its shadow hold.
            return (!ctx.would_block())
                .then(|| Self::reservation_hit("reservation_already_finished"));
        };
        if holds.generation.is_some()
            && !self
                .consumption
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .current(&holds)
        {
            return Some(Self::reservation_hit("reservation_policy_changed"));
        }
        let json = match inspect_egress(&policy, body, ctx.principal.as_ref()) {
            Ok(json) => json,
            Err(reason) => {
                return Some(Hit {
                    finding: Finding::new(
                        Layer::Egress,
                        Disposition::Divert,
                        reason,
                        Some(ctx.inferred_cwe_default),
                    ),
                    penalty: Penalty::Signal {
                        delta: 100,
                        shunt: true,
                    },
                })
            }
        };
        // An error or redirect must never carry unbudgeted task data.
        if ctx.would_block() {
            return None;
        }
        if !is_2xx {
            return (ctx.task.get().is_some() && bytes > 0)
                .then(|| Self::task_hit("task_error_body_denied"));
        }
        let principal = ctx.principal.as_ref()?;
        let samples = crate::consumption::samples(
            &policy.response_budgets,
            principal,
            req.path,
            json,
            bytes,
            &self.record_hash,
        );
        let binding = ctx
            .catalog
            .get()
            .and(policy.catalog_workflows.as_ref())
            .and_then(|r| r.restriction(ctx, &self.record_hash));
        if samples.is_empty()
            && ctx.task.get().is_none()
            && binding.is_none()
            && ctx.adaptive.get().is_none()
        {
            return None;
        }
        let task = if let Some(ticket) = ctx.task.get() {
            let Some(rules) = policy.task_authorization.as_ref() else {
                return Some(Self::task_hit("task_policy_changed"));
            };
            if body
                .valid_text()
                .is_none_or(|text| bytes != text.len() as u64)
            {
                return Some(Self::task_hit("task_response_incomplete"));
            }
            let records = match rules.response_records(
                ticket,
                ctx,
                self.clock.now_unix_secs() as u64,
                json,
                bytes,
            ) {
                Ok(n) => n,
                Err(reason) => return Some(Self::task_hit(reason)),
            };
            let ledger = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
            holds.tasks.clear();
            if let Err(reason) =
                ledger.check_response(rules, ticket, ctx.enforcing(), records, bytes)
            {
                return Some(Self::task_hit(reason));
            }
            Some((ledger, rules, ticket, records))
        } else {
            None
        };
        // Keep task, catalog, adaptive and rolling budget checks atomic, in that lock order.
        let catalog = if let Some(binding) = binding {
            let mut tracker = self.catalogs[usize::from(ctx.enforcing())]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match tracker.check(&binding, req, self.clock.now_unix_secs(), true) {
                Ok(pending) => Some((tracker, pending)),
                Err(reason) => return Some(Self::catalog_hit(reason)),
            }
        } else {
            None
        };
        let adaptive = if let Some(ticket) = ctx.adaptive.get() {
            let Some(rules) = policy.adaptive_baselines.as_ref() else {
                return Some(Self::adaptive_hit(crate::adaptive::Rejection::Stale));
            };
            let mut tracker = self.adaptive[usize::from(ctx.enforcing())]
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Err(e) =
                tracker.response(rules, ticket, bytes, self.clock.now_unix_secs() as u64)
            {
                return Some(Self::adaptive_hit(e));
            }
            Some((tracker, ticket))
        } else {
            None
        };
        let excess = if samples.is_empty() {
            None
        } else {
            let mut tracker = self
                .consumption
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            holds.rolling.clear();
            tracker
                .admit(
                    principal,
                    ctx.enforcing(),
                    samples,
                    self.clock.now_unix_secs(),
                )
                .err()
        };
        let Some(excess) = excess else {
            if let Some((mut tracker, ticket)) = adaptive {
                tracker.commit(ticket, bytes);
            }
            if let Some((mut tracker, pending)) = catalog {
                tracker.commit(pending)
            }
            if let Some((mut ledger, rules, ticket, records)) = task {
                ledger.commit(rules, ticket, ctx.enforcing(), records, bytes)
            }
            return None;
        };
        Some(Self::consumption_hit(excess))
    }

    pub(super) fn consumption_hit(excess: crate::consumption::Excess) -> Hit {
        let mut finding = Finding::new(
            Layer::Consumption,
            if excess.reason == "response_budget_busy" {
                Disposition::Conflict
            } else {
                Disposition::Deny
            },
            excess.reason,
            Some("CWE-799"),
        );
        finding.detail = Detail::Consumption {
            budget: excess.budget,
            window_seconds: excess.window_seconds,
            projected: excess.projected,
            limit: excess.limit,
        };
        Hit {
            finding,
            penalty: Penalty::None,
        }
    }

    /// Bind resources the caller just created or first touched to that caller.
    /// Returns the `(route_prefix, resource_id)` pairs that were newly bound.
    fn learn_ownership(
        &self,
        ctx: &RequestContext,
        body: &ResponseBody<'_>,
    ) -> Vec<(String, String)> {
        let mut newly_owned = Vec::new();
        let (Some((owner_prefix, opt_res_id)), Some(caller_id)) =
            (&ctx.ownership_match, ctx.principal_id())
        else {
            return newly_owned;
        };
        // Do the parse and ID extraction outside the shared ownership lock.
        let ids = if opt_res_id.is_none() {
            body.json().map(extract_resource_ids).unwrap_or_default()
        } else {
            Vec::new()
        };
        let mut tracker = self
            .ownership
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut bind = |res_id: &str| {
            if tracker.owner_of(owner_prefix, res_id).is_none() {
                tracker.bind_if_unowned(owner_prefix, res_id, caller_id);
                newly_owned.push((owner_prefix.clone(), res_id.to_string()));
            }
        };
        if let Some(res_id) = opt_res_id {
            bind(res_id);
        } else {
            for id in ids {
                bind(&id);
            }
        }
        newly_owned
    }

    /// Feed one exchange to the baseline learner.
    fn observe_baseline(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        status_code: u16,
        response_rows: usize,
    ) {
        self.baseline
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .observe(
                &BaselineExchange {
                    // Retain route aggregates without training transitions
                    // on identifiers that can never occur twice.
                    session_hash: if ctx.ephemeral_session {
                        ""
                    } else {
                        &ctx.session_hash
                    },
                    method: req.method,
                    path: req.path,
                    query_params: req.query_params,
                    body_json: ctx.body_json.as_ref(),
                    status_code,
                    response_rows,
                    principal_id: ctx.principal_id(),
                    cert_header: ctx.cert_header.as_deref(),
                    scope: ctx.principal_scope(),
                    role: ctx.baseline_role(),
                },
                None,
            );
    }

    /// Plant a per-session canary and/or the policy's static decoy in a list response.
    fn inject_canaries(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        body: &[u8],
    ) -> (Option<Vec<u8>>, Vec<CanaryInjection>) {
        let session_hash = ctx.session_hash.as_str();
        let mut rewritten_body = None;
        let mut injections = Vec::new();
        let (per_session_enabled, static_canary) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let static_canary = if policy.should_inject_breadcrumb(req.path) {
                policy.primary_breadcrumb_canary().map(|s| s.to_string())
            } else {
                None
            };
            (policy.per_session_canaries, static_canary)
        };

        if let Some(config) = self
            .session_canary_config
            .as_ref()
            .filter(|_| per_session_enabled)
        {
            let session_not_shunted = !self
                .scorer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .is_shunted(session_hash, None);
            if session_not_shunted && !body.is_empty() {
                let canary_id = breadcrumb::generate_session_canary_id(
                    config,
                    self.crypto.as_ref(),
                    session_hash,
                    req.path,
                );
                if let Some(injected) = breadcrumb::inject_session_canary_with(
                    body,
                    &canary_id,
                    req.path,
                    self.decoys.as_ref(),
                ) {
                    self.session_canaries
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .register(&canary_id, session_hash);
                    rewritten_body = Some(injected);
                    injections.push(CanaryInjection {
                        per_session: true,
                        canary_id,
                    });
                }
            }
        }

        if let Some(canary_id) = static_canary {
            let current = rewritten_body.as_deref().unwrap_or(body);
            if let Some(injected) =
                breadcrumb::inject_breadcrumb_decoy_with(current, &canary_id, self.decoys.as_ref())
            {
                rewritten_body = Some(injected);
                injections.push(CanaryInjection {
                    per_session: false,
                    canary_id,
                });
            }
        }
        (rewritten_body, injections)
    }

    /// Signature of the request a response answers, for telling distinct
    /// error-provoking payloads apart.
    fn payload_signature(req: &RequestView<'_>) -> String {
        let mut sorted_q = req.query_params.to_vec();
        sorted_q.sort();
        let body_preview = &req.body[..req.body.len().min(256)];
        let sig_input = format!(
            "{}:{}:{:?}:{:?}",
            req.method, req.path, sorted_q, body_preview
        );
        sha256_hex(sig_input.as_bytes())[..16].to_string()
    }

    /// The policy-wide envelope's limit on distinct `404` paths and its
    /// window in seconds; `(0, _)` when it is off.
    fn unknown_id_limits(&self) -> (usize, f64) {
        let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
        policy
            .behavioral_envelope
            .as_ref()
            .filter(|env| env.enabled)
            .map_or((0, 300.0), |env| {
                (
                    env.max_distinct_not_found,
                    env.not_found_window_seconds as f64,
                )
            })
    }

    /// Response-side behavioural scoring: error oracles, 404 sweeps and
    /// identifier guessing.
    fn score_response(&self, ctx: &RequestContext, req: &RequestView<'_>, status_code: u16) -> i32 {
        let (threshold, window) = self.unknown_id_limits();
        let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
        scorer.unknown_id_threshold = threshold;
        scorer.unknown_id_window = window;
        scorer.record_response(
            &ctx.session_hash,
            req.path,
            status_code,
            &Self::payload_signature(req),
            ctx.is_verified_friendly(),
            None,
        )
    }

    /// Response-side behavioural scoring when observing: the same detection,
    /// charged to the shadow ledger. Enforcing reports a shunt earned this way
    /// only through the session's state, so here the response that takes the
    /// session over the threshold is reported as a finding.
    fn observe_response_score(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        status_code: u16,
        shadow: &mut Vec<Finding>,
    ) {
        let (threshold, window) = self.unknown_id_limits();
        let (was_flagged, verdict) = {
            let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
            scorer.unknown_id_threshold = threshold;
            scorer.unknown_id_window = window;
            let now = Some(self.clock.now_unix_secs());
            (
                scorer.would_shunt(&ctx.session_hash, now),
                scorer.observe_response(
                    &ctx.session_hash,
                    req.path,
                    status_code,
                    &Self::payload_signature(req),
                    ctx.is_verified_friendly(),
                    now,
                ),
            )
        };
        if was_flagged || !verdict.would_shunt {
            return;
        }
        let signals: Vec<&str> = verdict
            .triggered_signals
            .iter()
            .map(|(name, _)| *name)
            .collect();
        let mut finding = Finding::new(
            Layer::Envelope,
            Disposition::Divert,
            &signals.join(","),
            Some("CWE-799"),
        );
        finding.score = verdict.score;
        self.observe(shadow, ctx, finding);
    }
}
