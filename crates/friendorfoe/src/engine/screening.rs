//! Request screening, layer order and enforcement decisions.
use super::*;

impl Engine {
    /// Run the content, identity and behaviour layers that need no response.
    pub fn screen(&self, ctx: &RequestContext, req: &RequestView<'_>) -> Screening {
        self.screen_layers(ctx, req, Layers::ALL)
    }

    /// As [`Engine::screen`], restricted to the given layers. A layer that is
    /// left out is not evaluated and leaves no trace in the session state.
    pub fn screen_layers(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Screening {
        let mut shadow: Vec<Finding> = Vec::new();

        // Caller-supplied layers run first, each in the order it was added.
        if layers.contains(Layer::Custom("")) {
            for layer in &self.custom_layers {
                let Some(verdict) = layer.evaluate(ctx, req) else {
                    continue;
                };
                let hit = Hit {
                    finding: Finding::new(
                        Layer::Custom(layer.id()),
                        verdict.disposition,
                        &verdict.reason,
                        verdict.cwe.as_deref(),
                    ),
                    penalty: Penalty::Signal {
                        delta: verdict.score_delta,
                        shunt: verdict.disposition == Disposition::Divert,
                    },
                };
                if let Some(blocking) = self.settle(&mut shadow, ctx, hit) {
                    return Screening {
                        shadow,
                        blocking: Some(blocking),
                    };
                }
            }
        }

        // Built-in layers, in evaluation order. A later layer never runs once an
        // earlier one blocks, which matters for the layers that keep state.
        const BUILT_IN: [ScreenStep; 13] = [
            Engine::screen_invariants,
            Engine::screen_session_canary,
            Engine::screen_static_canary,
            Engine::screen_token_required,
            Engine::screen_jwt_capability,
            Engine::screen_write_budget,
            Engine::screen_jwt_call_budget,
            Engine::screen_sticky_shunt,
            Engine::screen_long_horizon,
            Engine::screen_workflow,
            Engine::screen_route_transition,
            Engine::screen_catalog,
            Engine::screen_coordination,
        ];
        for step in BUILT_IN {
            let Some(hit) = step(self, ctx, req, layers) else {
                continue;
            };
            let already_diverted = hit.finding.layer == Layer::StickyShunt;
            // Observing, and an earlier finding on this very request is what
            // would shunt the session: that finding already says so.
            if already_diverted && ctx.would_block() {
                break;
            }
            if let Some(blocking) = self.settle(&mut shadow, ctx, hit) {
                return Screening {
                    shadow,
                    blocking: Some(blocking),
                };
            }
            // Observing a session enforcing would already be diverting: the
            // workflow and transition layers would judge it against steps that
            // enforcing never let it take, so they are not run.
            if already_diverted {
                break;
            }
        }

        // Check the actual mutation before asking a user to approve it.
        // Do not spend the grant on a challenge or an earlier denial.
        let action = if layers.contains(Layer::Action) && !ctx.would_block() {
            match self.prepare_action(ctx, req, layers) {
                Ok(ticket) => ticket,
                Err(reason) => {
                    if let Some(blocking) = self.settle(&mut shadow, ctx, Self::action_hit(reason))
                    {
                        return Screening {
                            shadow,
                            blocking: Some(blocking),
                        };
                    }
                    None
                }
            }
        } else {
            None
        };

        // Reserve a task attempt only after any step-up challenge is resolved.
        let mut holds = crate::reservation::Holds::default();
        let blocking = self
            .screen_step_up(ctx, req, layers)
            .and_then(|finding| self.settle_step_up(&mut shadow, ctx, finding))
            .or_else(|| {
                if !layers.contains(Layer::Consumption) || ctx.would_block() {
                    return None;
                }
                let hit = self.reserve_response(ctx, req, &mut holds)?;
                self.settle(&mut shadow, ctx, hit)
            })
            .or_else(|| {
                if !layers.contains(Layer::Task) || ctx.would_block() {
                    return None;
                }
                let reason = self.screen_task(ctx, req, &mut holds).err()?;
                self.settle(&mut shadow, ctx, Self::task_hit(reason))
            })
            .or_else(|| {
                let hit = self.screen_prospective(ctx, req, layers)?;
                self.settle(&mut shadow, ctx, hit)
            })
            .or_else(|| {
                let hit = self.screen_campaign(ctx, req, layers)?;
                self.settle(&mut shadow, ctx, hit)
            })
            .or_else(|| {
                if !layers.contains(Layer::Adaptive) || ctx.would_block() {
                    return None;
                }
                let hit = self.screen_adaptive(ctx, req)?;
                self.settle(&mut shadow, ctx, hit)
            })
            .or_else(|| {
                if !layers.contains(Layer::SessionChange) || ctx.would_block() {
                    return None;
                }
                let hit = self.screen_change(ctx, req)?;
                self.settle(&mut shadow, ctx, hit)
            })
            .or_else(|| {
                let ticket = action?;
                if ctx.would_block() {
                    return None;
                }
                let reason = self.consume_action(ctx, ticket).err()?;
                self.settle(&mut shadow, ctx, Self::action_hit(reason))
            });
        if blocking.is_none() && !ctx.would_block() && !ctx.reservations.attach(holds) {
            let blocking = self.settle(
                &mut shadow,
                ctx,
                Self::reservation_hit("reservation_already_screened"),
            );
            return Screening { shadow, blocking };
        }
        Screening { shadow, blocking }
    }

    fn prepare_action(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Result<Option<crate::action::Ticket>, &'static str> {
        let policy = self.policy();
        // Agents cannot answer a human presence challenge. Fail closed even
        // when there is no action issuer, or grants can lack an approver.
        if !policy.agent_approval_routes.is_empty()
            && (ctx.is_authorized_agent()
                || ctx
                    .principal
                    .as_ref()
                    .is_some_and(|p| p.actor_class().eq_ignore_ascii_case("agent")))
            && (!matches!(req.method, "GET" | "HEAD" | "OPTIONS")
                || crate::action::has_method_override(req))
            && policy.agent_approval_routes.contains(
                &PolicyConfig::canonicalize_route_path(&crate::invariants::percent_decode(
                    req.path,
                ))
                .to_ascii_lowercase(),
            )
            && !policy
                .action_authorization
                .as_ref()
                .is_some_and(crate::action::ActionPolicy::requires_approver)
        {
            return Err("action_approval_required");
        }
        let Some(rules) = &policy.action_authorization else {
            return Ok(None);
        };
        let ticket = rules.prepare(
            ctx,
            req,
            self.clock.now_unix_secs() as u64,
            policy.task_authorization.as_ref(),
        )?;
        if let Some(ticket) = &ticket {
            if policy.task_authorization.is_some() && !layers.contains(Layer::Task) {
                return Err("action_task_mismatch");
            }
            // A retry should not prompt a person or spend another task mutation.
            // Recheck under the same lock at admission to cover concurrent attempts.
            self.actions[usize::from(ctx.enforcing())]
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .check_unused(ticket)?;
        }
        Ok(ticket)
    }

    fn consume_action(
        &self,
        ctx: &RequestContext,
        ticket: crate::action::Ticket,
    ) -> Result<(), &'static str> {
        let policy = self.policy();
        self.actions[usize::from(ctx.enforcing())]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .consume(
                ticket,
                policy.action_authorization.as_ref(),
                self.clock.now_unix_secs() as u64,
            )
    }

    fn reserve_response(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        holds: &mut crate::reservation::Holds,
    ) -> Option<Hit> {
        let principal = ctx.principal.as_ref()?;
        let policy = self.policy();
        if !policy.response_budgets.iter().any(|r| r.reserves()) {
            return None;
        }
        let rules: Vec<_> =
            crate::consumption::matching(&policy.response_budgets, principal, req.path)
                .filter(|r| r.reserves())
                .collect();
        if rules.is_empty() {
            return None;
        }
        let write = ["POST", "PUT", "PATCH", "DELETE"]
            .iter()
            .any(|m| req.method.eq_ignore_ascii_case(m));
        let excess = self
            .consumption
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .reserve(
                principal,
                ctx.enforcing(),
                &rules,
                write,
                self.clock.now_unix_secs(),
                holds,
            )
            .err()?;
        Some(Self::consumption_hit(excess))
    }

    pub(super) fn reservation_hit(reason: &'static str) -> Hit {
        Hit {
            finding: Finding::new(Layer::Consumption, Disposition::Deny, reason, None),
            penalty: Penalty::None,
        }
    }

    fn screen_write_budget(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        if !layers.contains(Layer::Consumption)
            || ctx.would_block()
            || !["POST", "PUT", "PATCH", "DELETE"]
                .iter()
                .any(|m| req.method.eq_ignore_ascii_case(m))
        {
            return None;
        }
        let principal = ctx.principal.as_ref()?;
        let policy = self.policy();
        if !policy
            .response_budgets
            .iter()
            .any(|r| r.min_remaining_bytes_for_write > 0)
        {
            return None;
        }
        let rules: Vec<_> =
            crate::consumption::matching(&policy.response_budgets, principal, req.path)
                .filter(|rule| rule.min_remaining_bytes_for_write > 0)
                .collect();
        if rules.is_empty() {
            return None;
        }
        let now = self.clock.now_unix_secs();
        let excess = self
            .consumption
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .check_write(principal, ctx.enforcing(), &rules, now)?;
        Some(Self::consumption_hit(excess))
    }

    fn screen_change(&self, ctx: &RequestContext, req: &RequestView<'_>) -> Option<Hit> {
        let policy = self.policy();
        let rule = policy.session_changes.as_ref()?;
        let sample = rule.sample(ctx, req, &self.record_hash)?;
        let mut tracker = self.change[usize::from(ctx.enforcing())]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        use crate::session_change::Rejection;
        let (reason, detail, disposition) =
            match tracker.screen(rule, sample, self.clock.now_unix_secs()) {
                Ok(ticket) => {
                    if let Some(t) = ticket {
                        if ctx.change.set(t).is_err() {
                            return Some(Self::reservation_hit("reservation_already_screened"));
                        }
                    }
                    return None;
                }
                Err(Rejection::Capacity) => (
                    "session_change_capacity",
                    Detail::None,
                    Disposition::Conflict,
                ),
                Err(Rejection::Shift {
                    reason,
                    baseline_reads,
                    known_resources,
                    new_resources,
                }) => (
                    reason,
                    Detail::SessionChange {
                        baseline_reads,
                        known_resources,
                        new_resources,
                    },
                    Disposition::Deny,
                ),
            };
        let mut finding = Finding::new(Layer::SessionChange, disposition, reason, None);
        finding.detail = detail;
        Some(Hit {
            finding,
            penalty: Penalty::None,
        })
    }

    pub(super) fn adaptive_hit(error: crate::adaptive::Rejection) -> Hit {
        use crate::adaptive::Rejection;
        let (reason, detail) = match error {
            Rejection::Capacity => ("adaptive_capacity", Detail::None),
            Rejection::Stale => ("adaptive_stale_request", Detail::None),
            Rejection::Deviation(usage, projected) => {
                let peer_crossing = usage.peer.as_ref().is_some_and(|p| {
                    p.limit.is_some_and(|limit| projected > limit)
                        && p.personal_limit.is_none_or(|limit| projected <= limit)
                });
                let reason = if peer_crossing {
                    "peer_deviation"
                } else {
                    "adaptive_deviation"
                };
                (reason, Detail::Adaptive { usage, projected })
            }
        };
        let mut finding = Finding::new(Layer::Adaptive, Disposition::Deny, reason, Some("CWE-799"));
        finding.detail = detail;
        Hit {
            finding,
            penalty: Penalty::None,
        }
    }

    fn screen_adaptive(&self, ctx: &RequestContext, req: &RequestView<'_>) -> Option<Hit> {
        let principal = ctx.principal.as_ref()?;
        let policy = self.policy();
        let rules = policy.adaptive_baselines.as_ref()?;
        let sample = rules.sample(principal, &ctx.actor_class, req, &self.record_hash)?;
        let mut tracker = self.adaptive[usize::from(ctx.enforcing())]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if ctx.adaptive.get().is_some() {
            return Some(Self::adaptive_hit(crate::adaptive::Rejection::Stale));
        }
        match tracker.reserve(rules, sample, self.clock.now_unix_secs() as u64) {
            Ok(ticket) => {
                let _ = ctx.adaptive.set(ticket);
                None
            }
            Err(e) => Some(Self::adaptive_hit(e)),
        }
    }

    pub(super) fn catalog_hit(reason: &'static str) -> Hit {
        Hit {
            finding: Finding::new(Layer::Catalog, Disposition::Deny, reason, Some("CWE-841")),
            penalty: Penalty::None,
        }
    }

    fn screen_catalog(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        if !layers.contains(Layer::Catalog) || ctx.would_block() {
            return None;
        }
        let policy = self.policy();
        let rules = policy.catalog_workflows.as_ref()?;
        let ticket = rules.read_ticket(ctx, req, &self.record_hash);
        let binding = rules.restriction(ctx, &self.record_hash);
        if ticket.is_none() && binding.is_none() {
            let _ = ctx.catalog.set(None);
            return None;
        }
        let mut tracker = self.catalogs[usize::from(ctx.enforcing())]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now_unix_secs();
        let ticket = match tracker.preview_read(ticket, now) {
            Err(reason) => return Some(Self::catalog_hit(reason)),
            Ok(value) => value,
        };
        let _ = ctx.catalog.set(ticket.map(Arc::new));
        tracker
            .check(&binding?, req, now, false)
            .err()
            .map(Self::catalog_hit)
    }

    fn screen_task(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        holds: &mut crate::reservation::Holds,
    ) -> Result<(), &'static str> {
        let policy = self.policy();
        let Some(rules) = policy.task_authorization.as_ref() else {
            return Ok(());
        };
        // Traverse caller-controlled arrays outside the shared ledger lock.
        let ticket = rules.prepare(ctx, req)?;
        let mut ledger = self.tasks.lock().unwrap_or_else(PoisonError::into_inner);
        if ctx.task.get().is_some() {
            return Err("task_already_screened");
        }
        ledger.admit(
            rules,
            &ticket,
            ctx.enforcing(),
            self.clock.now_unix_secs() as u64,
            holds,
        )?;
        ctx.task.set(ticket).map_err(|_| "task_already_screened")
    }

    /// Graduated response: a write from a session whose score has reached the
    /// envelope's `step_up_threshold`, short of a shunt, is held until it is
    /// retried with a signed step-up proof. Reads never step up, and neither
    /// does an authorized agent, which has no person to ask. When observing,
    /// the shadow score and would-be shunt decide.
    ///
    /// A high-impact write (a `command_routes` route) needs a proof bound to
    /// a challenge issued for exactly that action, good once. Any other write
    /// passes on any valid proof, and for `step_up_ttl_seconds` after one.
    /// A caller the ingress classed as not a browser cannot be prompted, so
    /// for it a due step-up is a refusal.
    fn screen_step_up(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Finding> {
        let is_read = ["GET", "HEAD", "OPTIONS"]
            .iter()
            .any(|m| req.method.eq_ignore_ascii_case(m));
        // Observing a request an earlier finding would have stopped: enforcing
        // would never have got this far.
        if !layers.contains(Layer::StepUp)
            || is_read
            || ctx.is_authorized_agent()
            || ctx.would_block()
        {
            return None;
        }
        self.step_up_finding(
            &StepUpSubject {
                session_hash: &ctx.session_hash,
                principal_id: ctx.principal_id(),
                role: ctx.principal_role(),
                actor_class: &ctx.actor_class,
                promptable: !ctx.ephemeral_session && ctx.client_class != ClientClass::NonBrowser,
                enforce: ctx.enforcing(),
            },
            req,
        )
    }

    /// The step-up or refusal due for this request, or `None` when nothing is
    /// due or the proof it carries satisfies what is. Proofs are consumed and
    /// challenges issued here; no score changes.
    pub(super) fn step_up_finding(
        &self,
        who: &StepUpSubject<'_>,
        req: &RequestView<'_>,
    ) -> Option<Finding> {
        let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
        let env = policy
            .effective_envelope(who.role, who.actor_class)
            .filter(|env| env.enabled)?;
        // An approval route is held whatever the score: a valid credential
        // following the allowed workflow gives the scorer nothing to see.
        let always = env.requires_approval(req.path);
        if !always && env.step_up_threshold <= 0 {
            return None;
        }
        let high_impact = always || policy.is_command_route(req.path);
        let now = self.clock.now_unix_secs();
        let score = {
            let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
            if always {
                scorer.approval_due(who.session_hash, who.enforce, Some(now))
            } else {
                scorer.step_up_due(who.session_hash, env, who.enforce, high_impact, Some(now))
            }
        }?;

        // Only a request that is due pays for the signature check and digest.
        let (action, digest) = step_up_action(req);
        // A proof that names an action is proof for that action alone.
        let proof = self
            .verified_step_up_proof(&policy, env, who.principal_id, req, now)
            .filter(|proof| proof.action.as_deref().is_none_or(|named| named == digest));
        let resolution = self
            .scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .resolve_step_up(StepUpAttempt {
                session_hash: who.session_hash,
                envelope: env,
                enforce: who.enforce,
                now,
                action: high_impact.then_some(digest.as_str()),
                proof: proof.as_ref(),
                issue: who.promptable,
            });
        let challenge = match resolution {
            StepUpResolution::Passed => return None,
            StepUpResolution::Held { challenge } => challenge,
        };
        let mut finding = if who.promptable {
            Finding::new(Layer::StepUp, Disposition::StepUp, "step_up_required", None)
        } else {
            Finding::new(
                Layer::StepUp,
                Disposition::Deny,
                "step_up_unavailable",
                None,
            )
        };
        finding.score = score;
        finding.detail = Detail::StepUp {
            threshold: env.step_up_threshold,
            ttl_seconds: env.step_up_ttl_seconds,
            challenge,
            action,
            acr_values: env.step_up_acr_values.clone(),
            max_age_seconds: env
                .step_up_proof_max_age_seconds
                .min(MAX_STEP_UP_PROOF_MAX_AGE_SECONDS),
        };
        Some(finding)
    }

    /// The step-up proof on the request, if it carries one that holds: signed
    /// with the step-up key, unexpired, issued with `iat` and living no
    /// longer than the envelope allows, about this caller, and at an accepted
    /// `acr`. Whether it answers a challenge is the scorer's to decide.
    fn verified_step_up_proof(
        &self,
        policy: &PolicyConfig,
        env: &BehavioralEnvelope,
        principal_id: Option<&str>,
        req: &RequestView<'_>,
        now: f64,
    ) -> Option<StepUpProof> {
        let token = policy.identity_headers.step_up_proof_of(req.headers)?;
        // Without a verified principal there is nobody for `sub` to name.
        let principal_id = principal_id.filter(|id| !id.is_empty())?;
        if token.len() > MAX_STEP_UP_PROOF_BYTES {
            return None;
        }
        let now = now as u64;
        let proof = {
            let secret = self
                .step_up_secret
                .read()
                .unwrap_or_else(PoisonError::into_inner);
            verify_step_up_proof(token, &secret, now, self.crypto.as_ref()).ok()?
        };
        // `exp` is after now and not before `iat`: the verifier checked both.
        let max_age = env
            .step_up_proof_max_age_seconds
            .min(MAX_STEP_UP_PROOF_MAX_AGE_SECONDS);
        let short_lived = proof.exp - proof.iat <= max_age && proof.exp - now <= max_age;
        let acr_accepted = env.step_up_acr_values.is_empty()
            || proof
                .acr
                .as_ref()
                .is_some_and(|acr| env.step_up_acr_values.contains(acr));
        (short_lived && proof.sub == principal_id && acr_accepted).then_some(proof)
    }

    /// Decide what a step-up, or the refusal that stands in for one, becomes.
    /// It charges nothing in either mode. Enforcing, it is the blocking
    /// finding. Observing, it is recorded and the request is marked as one
    /// enforcing would not have forwarded, so the guards after it charge
    /// nothing and its response is not scored.
    fn settle_step_up(
        &self,
        shadow: &mut Vec<Finding>,
        ctx: &RequestContext,
        finding: Finding,
    ) -> Option<Finding> {
        if ctx.enforcing() {
            return Some(finding);
        }
        ctx.would_block.set();
        self.observe(shadow, ctx, finding);
        None
    }

    pub(super) fn action_hit(reason: &'static str) -> Hit {
        Hit {
            finding: Finding::new(Layer::Action, Disposition::Deny, reason, Some("CWE-863")),
            penalty: Penalty::None,
        }
    }

    pub(super) fn task_hit(reason: &'static str) -> Hit {
        Hit {
            finding: Finding::new(
                Layer::Task,
                if reason == "task_budget_busy" {
                    Disposition::Conflict
                } else {
                    Disposition::Deny
                },
                reason,
                Some("CWE-863"),
            ),
            penalty: Penalty::None,
        }
    }

    /// Decide what a hit becomes. When enforcing its penalty is applied and it
    /// is returned as the blocking finding. When observing it is recorded and
    /// evaluation goes on; its penalty goes to the shadow ledger if it is the
    /// first hit that would have stopped this request, and nowhere otherwise.
    pub(super) fn settle(
        &self,
        shadow: &mut Vec<Finding>,
        ctx: &RequestContext,
        hit: Hit,
    ) -> Option<Finding> {
        let Hit {
            mut finding,
            penalty,
        } = hit;
        let charge = ctx.next_charge();
        if let Some(points) = ctx
            .independent_evidence
            .then(|| finding.evidence(&penalty))
            .flatten()
        {
            let force = matches!(penalty, Penalty::Signal { shunt: true, .. });
            finding.score = self.scorer().charge_evidence(
                &ctx.session_hash,
                points,
                force,
                charge,
                self.clock.now_unix_secs(),
            );
        } else if let Penalty::Signal { delta, shunt } = penalty {
            let now = self.clock.now_unix_secs();
            finding.score = self
                .scorer
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .charge(
                    &ctx.session_hash,
                    &finding.reason,
                    delta,
                    ctx.is_verified_friendly(),
                    shunt,
                    charge,
                    now,
                );
        }
        if !ctx.enforcing() {
            self.observe(shadow, ctx, finding);
            return None;
        }
        Some(finding)
    }

    /// First-request structural invariants, evaluated in [`Engine::begin`].
    fn screen_invariants(
        &self,
        ctx: &RequestContext,
        _req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let inv_result = &ctx.inv_result;
        if inv_result.allowed || !layers.contains(Layer::Invariant) {
            return None;
        }
        let disposition = if inv_result.action == Action::Deny {
            Disposition::Deny
        } else {
            Disposition::Divert
        };
        Some(Hit {
            finding: Finding::new(
                Layer::Invariant,
                disposition,
                inv_result
                    .reason
                    .as_deref()
                    .unwrap_or("invariant_violation"),
                inv_result.cwe.as_deref(),
            ),
            penalty: Penalty::Signal {
                delta: inv_result.score_delta,
                shunt: disposition == Disposition::Divert,
            },
        })
    }

    /// A canary that was planted in an earlier response to some session.
    fn screen_session_canary(
        &self,
        _ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let matched_canary_id = self
            .session_canary_hit(req.path, req.query_params, req.body)
            .filter(|_| layers.contains(Layer::SessionCanary))?;
        let mut finding = Finding::new(
            Layer::SessionCanary,
            Disposition::Divert,
            "per_session_canary_tripwire",
            Some("CWE-200"),
        );
        finding.detail = Detail::Canary {
            id: matched_canary_id,
        };
        Some(Hit {
            finding,
            penalty: Penalty::Signal {
                delta: 100,
                shunt: true,
            },
        })
    }

    /// A policy-declared breadcrumb canary in the path, query or body.
    fn screen_static_canary(
        &self,
        _ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let breadcrumb_hit = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            policy.contains_breadcrumb_canary(req.path)
                || req.query_params.iter().any(|(k, v)| {
                    policy.contains_breadcrumb_canary(k) || policy.contains_breadcrumb_canary(v)
                })
                || (!req.body.is_empty()
                    && policy.contains_breadcrumb_canary(&String::from_utf8_lossy(req.body)))
        };
        if !breadcrumb_hit || !layers.contains(Layer::StaticCanary) {
            return None;
        }
        Some(Hit {
            finding: Finding::new(
                Layer::StaticCanary,
                Disposition::Divert,
                "breadcrumb_canary_trip",
                Some("CWE-200"),
            ),
            penalty: Penalty::Signal {
                delta: 100,
                shunt: true,
            },
        })
    }

    /// An actor class the policy says must carry a capability token, without one.
    fn screen_token_required(
        &self,
        ctx: &RequestContext,
        _req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let principal = ctx
            .principal
            .as_ref()
            .filter(|_| layers.contains(Layer::JwtCapability))?;
        let required = {
            let rules = &self
                .policy
                .read()
                .unwrap_or_else(PoisonError::into_inner)
                .token_rules;
            // Either the class the policy gave the principal or the class its
            // token claims: a token cannot talk its holder out of the rule.
            rules.required_for(principal.actor_class()) || rules.required_for(&ctx.actor_class)
        };
        let carries_limits = ctx
            .jwt_claims
            .as_ref()
            .is_some_and(|c| c.has_capability_constraints());
        (required && !carries_limits).then(|| Hit {
            finding: Finding::new(
                Layer::JwtCapability,
                Disposition::Deny,
                "capability_token_required",
                Some("CWE-306"),
            ),
            penalty: Penalty::None,
        })
    }

    /// Task-scoped token capabilities: route scopes and resource ids.
    fn screen_jwt_capability(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let claims = ctx
            .jwt_claims
            .as_ref()
            .filter(|c| c.has_capability_constraints())?;
        let jwt_inv = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            check_jwt_capabilities(&policy, req.method, req.path, claims)
        };
        if jwt_inv.allowed || !layers.contains(Layer::JwtCapability) {
            return None;
        }
        Some(Hit {
            finding: Finding::new(
                Layer::JwtCapability,
                Disposition::Deny,
                jwt_inv.reason.as_deref().unwrap_or("jwt_scope_violation"),
                Some(jwt_inv.cwe.as_deref().unwrap_or("CWE-863")),
            ),
            penalty: Penalty::Signal {
                delta: jwt_inv.score_delta,
                shunt: false,
            },
        })
    }

    /// Task-scoped token call budget. Each evaluation spends one call.
    fn screen_jwt_call_budget(
        &self,
        ctx: &RequestContext,
        _req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let claims = ctx
            .jwt_claims
            .as_ref()
            .filter(|c| c.has_capability_constraints())?;
        let max_calls = claims
            .max_calls
            .filter(|_| layers.contains(Layer::JwtCallBudget))?;
        let used = self
            .scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .check_and_increment_token_calls(claims.effective_jti(), max_calls)
            .err()?;
        let mut finding = Finding::new(
            Layer::JwtCallBudget,
            Disposition::Deny,
            "jwt_call_budget_exceeded",
            Some("CWE-799"),
        );
        finding.detail = Detail::CallBudget { max_calls, used };
        Some(Hit {
            finding,
            penalty: Penalty::None,
        })
    }

    /// A session an earlier finding already shunted or, when observing, one
    /// that enforcing would have shunted by now.
    fn screen_sticky_shunt(
        &self,
        ctx: &RequestContext,
        _req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let already_shunted = layers.contains(Layer::StickyShunt) && {
            let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
            if ctx.enforcing() {
                scorer.is_shunted(&ctx.session_hash, None)
            } else {
                scorer.would_shunt(&ctx.session_hash, None)
            }
        };
        already_shunted.then(|| Hit {
            finding: Finding::new(
                Layer::StickyShunt,
                Disposition::Divert,
                "sticky_session_shunt",
                Some(ctx.inferred_cwe_default),
            ),
            penalty: Penalty::None,
        })
    }

    fn screen_prospective(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        if !layers.contains(Layer::Prospective) || ctx.would_block() {
            return None;
        }
        let principal = ctx.principal.as_ref()?;
        let policy = self.policy();
        let rule = policy.prospective_scoring.as_ref()?;
        let env = policy
            .effective_envelope(ctx.principal_role(), &ctx.actor_class)
            .filter(|e| e.enabled)?;
        let catalog = ctx
            .catalog
            .get()
            .and(policy.catalog_workflows.as_ref())
            .and_then(|rules| {
                rules.group(
                    ctx,
                    req,
                    &self.record_hash,
                    &policy.identity_headers,
                    self.clock.now_unix_secs() as u64,
                )
            });
        let mut inherited;
        let effective = if let Some(wide) = policy.behavioral_envelope.as_ref().filter(|w| {
            w.enabled && !w.console_only_roles.is_empty() && env.console_only_roles.is_empty()
        }) {
            inherited = env.clone();
            inherited
                .console_only_roles
                .clone_from(&wide.console_only_roles);
            &inherited
        } else {
            env
        };
        let (signals, score) = self.scorer().prospective_crossing(
            &Caller {
                session_hash: &ctx.session_hash,
                principal: Some(principal),
                actor_class: &ctx.actor_class,
                is_verified_friendly: true,
            },
            &TrafficStep {
                method: req.method,
                path: req.path,
                query_params: req.query_params,
                response_rows: 0,
            },
            ctx.client_class,
            effective,
            ctx.enforcing(),
            (catalog, rule, ctx.independent_evidence),
        )?;
        let mut finding = Finding::new(
            Layer::Prospective,
            Disposition::Divert,
            &signals,
            Some("CWE-799"),
        );
        finding.score = score;
        Some(Hit {
            finding,
            penalty: Penalty::None,
        })
    }

    /// Check the proposed workflow step before forwarding.
    fn screen_campaign(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        if !layers.contains(Layer::Campaign)
            || ctx.would_block()
            || !req.method.eq_ignore_ascii_case("GET")
        {
            return None;
        }
        let who = ctx.principal.as_ref()?;
        let policy = self.policy();
        let rule = policy.campaign.as_ref()?;
        let (resource, suffix) =
            policy.scoped_action(&crate::invariants::percent_decode(req.path))?;
        if policy.resource_scope(&resource)? != who.scope {
            return None;
        }
        let step = rule.step(who, suffix)?;
        let mut tracker = self.campaign[usize::from(ctx.enforcing())]
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now_unix_secs();
        let hit = if let Some(exchange) = &self.exchange {
            let key = exchange.read_key(who, &resource);
            let result = tracker.check_key(rule, key, step, now, false);
            if result.is_none() {
                exchange.campaign(ctx.enforcing(), now, key, step);
            }
            result
        } else {
            tracker.check(rule, who, &resource, step, now)
        }?;
        let mut finding = Finding::new(
            Layer::Campaign,
            Disposition::Deny,
            "campaign_overlap",
            Some("CWE-799"),
        );
        finding.detail = Detail::Campaign {
            principals: hit.principals,
            min_shared_resources: hit.shared,
            window_seconds: hit.seconds,
        };
        Some(Hit {
            finding,
            penalty: Penalty::None,
        })
    }

    /// Count eligible read attempts at screening, before any upstream work.
    /// A denial does not consume budget or refresh the breach lifetime.
    fn screen_coordination(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        if !layers.contains(Layer::Coordination)
            || ctx.would_block()
            || !req.method.eq_ignore_ascii_case("GET")
        {
            return None;
        }
        let principal = ctx.principal.as_ref()?;
        let policy = self.policy();
        let rule = policy.coordinated_reads.as_ref()?;
        if principal.principal_id.trim().is_empty()
            || principal.scope.trim().is_empty()
            || rule
                .exempt_roles
                .iter()
                .any(|role| role.eq_ignore_ascii_case(principal.role.trim()))
        {
            return None;
        }
        let resource =
            policy.extract_scoped_resource(&crate::invariants::percent_decode(req.path))?;
        if policy.resource_scope(&resource)? != principal.scope {
            return None;
        }
        let mut tracker = self
            .coordination
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let now = self.clock.now_unix_secs();
        let mut boundary_score = None;
        let check = ctx.independent_evidence.then_some(|| {
            let mut scorer = self.scorer();
            // Filling the budget is allowed. It can contribute weak evidence,
            // but must never be sufficient by itself even at a low threshold.
            let weight = 20.min(scorer.shunt_threshold.saturating_sub(1));
            if weight <= 0 {
                return false;
            }
            let charge = if ctx.enforcing() {
                Charge::Enforce
            } else {
                Charge::Shadow
            };
            let score = scorer.charge_evidence(
                &ctx.session_hash,
                EvidenceScore {
                    coordination: weight,
                    ..Default::default()
                },
                false,
                charge,
                now,
            );
            if score >= scorer.shunt_threshold {
                boundary_score = Some(score);
                return true;
            }
            false
        });
        let evidence = if let Some(exchange) = &self.exchange {
            let key = exchange.read_key(principal, &resource);
            let result = tracker.admit_key(key, rule, ctx.enforcing(), now, check);
            if boundary_score.is_none() {
                exchange.partition(ctx.enforcing(), now, key, result.is_some());
            }
            result
        } else {
            tracker.admit_with_check(principal, &resource, rule, ctx.enforcing(), now, check)
        }?;
        let mut finding = if let Some(score) = boundary_score {
            let mut hit = Finding::new(
                Layer::Coordination,
                Disposition::Divert,
                "coordinated_read_corroborated",
                Some("CWE-799"),
            );
            hit.score = score;
            hit
        } else {
            Finding::new(
                Layer::Coordination,
                Disposition::Deny,
                "coordinated_read_budget",
                Some("CWE-799"),
            )
        };
        finding.detail = Detail::Coordination {
            principals: evidence.principals,
            resources: evidence.resources,
            limit: rule.max_distinct_resources,
            window_seconds: rule.window_seconds,
        };
        Some(Hit {
            finding,
            penalty: Penalty::None,
        })
    }

    /// A principal already at a long-window budget. Refused before the upstream
    /// call, so being over budget never earns one more served request.
    fn screen_long_horizon(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        let principal = ctx
            .principal
            .as_ref()
            .filter(|_| layers.contains(Layer::Envelope))?;
        let rules = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            policy
                .effective_envelope(ctx.principal_role(), &ctx.actor_class)
                .filter(|env| env.enabled && env.long_horizon.is_enabled())
                .map(|env| env.long_horizon)
        }?;
        let broken = self
            .scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .long_horizon_precheck(
                &principal.principal_id,
                &TrafficStep {
                    method: req.method,
                    path: req.path,
                    query_params: req.query_params,
                    response_rows: 0,
                },
                &rules,
                None,
            );
        if broken.is_empty() {
            return None;
        }
        Some(Hit {
            finding: Finding::new(
                Layer::Envelope,
                Disposition::Divert,
                &broken.join(","),
                Some("CWE-799"),
            ),
            penalty: Penalty::Signal {
                delta: rules.score,
                shunt: false,
            },
        })
    }

    /// Workflow prerequisites: a route reached without its required earlier step.
    /// The scorer records the signal itself, in the ledger the request is charged to.
    fn screen_workflow(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        if !layers.contains(Layer::Workflow) {
            return None;
        }
        let (missing, score) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
            let caller = Caller {
                session_hash: &ctx.session_hash,
                principal: ctx.principal.as_ref(),
                actor_class: "human",
                is_verified_friendly: ctx.is_verified_friendly(),
            };
            // Look before charging: the request is only marked as one that
            // would have been stopped if there is a violation.
            let now = Some(self.clock.now_unix_secs());
            scorer.check_workflow_prerequisite_charged(
                &caller,
                req.path,
                &policy,
                Charge::ReportOnly,
                now,
            )?;
            scorer.check_workflow_prerequisite_charged(
                &caller,
                req.path,
                &policy,
                ctx.next_charge(),
                now,
            )
        }?;
        let mut finding = Finding::new(
            Layer::Workflow,
            Disposition::Divert,
            "workflow_sequence_violation",
            Some("CWE-841"),
        );
        finding.score = score;
        finding.detail = Detail::Workflow { missing };
        Some(Hit {
            finding,
            penalty: Penalty::None,
        })
    }

    /// Per-role route-transition graph: a step the role's graph does not allow.
    /// The scorer records the signal itself, in the ledger the request is charged to.
    fn screen_route_transition(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        layers: Layers,
    ) -> Option<Hit> {
        if !layers.contains(Layer::RouteTransition) {
            return None;
        }
        let (from, allowed, score) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let mut scorer = self.scorer.lock().unwrap_or_else(PoisonError::into_inner);
            let caller = Caller {
                session_hash: &ctx.session_hash,
                principal: ctx.principal.as_ref(),
                actor_class: &ctx.actor_class,
                is_verified_friendly: ctx.is_verified_friendly(),
            };
            let now = Some(self.clock.now_unix_secs());
            scorer.check_route_transition_charged(
                &caller,
                req.path,
                &policy,
                Charge::ReportOnly,
                now,
            )?;
            scorer.check_route_transition_charged(
                &caller,
                req.path,
                &policy,
                ctx.next_charge(),
                now,
            )
        }?;
        let mut finding = Finding::new(
            Layer::RouteTransition,
            Disposition::Divert,
            "route_transition_violation",
            Some("CWE-841"),
        );
        finding.score = score;
        finding.detail = Detail::Transition { from, allowed };
        Some(Hit {
            finding,
            penalty: Penalty::None,
        })
    }
}
