//! Ownership, serialization, protocol guards and WebSocket upgrades.
use super::*;

impl Engine {
    /// Run the stateful business-logic guards: resource ownership, gRPC wire
    /// inspection and per-actor serialization of mutating routes.
    pub fn guard<'e>(&'e self, ctx: &mut RequestContext, req: &RequestView<'_>) -> Guarding<'e> {
        let result = self.guard_inner(ctx, req);
        if result.blocking.is_some() || ctx.would_block() {
            drop(ctx.reservations.take());
        }
        result
    }

    fn guard_inner<'e>(&'e self, ctx: &mut RequestContext, req: &RequestView<'_>) -> Guarding<'e> {
        let mut shadow: Vec<Finding> = Vec::new();
        let friendly = ctx.is_verified_friendly();

        // Dynamic BOLA/IDOR Ownership Check + Per-Principal Race-Condition Mutex
        let (ownership_match, is_serialized_mutation) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let om = policy.match_ownership_route(req.path);
            let is_mut = matches!(req.method, "POST" | "PUT" | "PATCH" | "DELETE");
            let ser = is_mut && policy.is_serialized_route(req.path);
            (om, ser)
        };
        ctx.ownership_match = ownership_match;

        if let Some((ref owner_prefix, Some(ref res_id))) = ctx.ownership_match {
            let known_owner: Option<String> = self
                .ownership
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .owner_of(owner_prefix, res_id)
                .map(|s| s.to_string());
            if let Some(owner_id) = known_owner {
                let caller_matches = ctx
                    .principal_id()
                    .map(|cid| cid == owner_id)
                    .unwrap_or(false);
                if !caller_matches {
                    let mut finding = Finding::new(
                        Layer::Ownership,
                        Disposition::Deny,
                        "bola_ownership_violation",
                        Some("CWE-639"),
                    );
                    finding.detail = Detail::Ownership { owner: owner_id };
                    if let Some(blocking) = self.settle(
                        &mut shadow,
                        ctx,
                        Hit {
                            finding,
                            penalty: Penalty::None,
                        },
                    ) {
                        return Guarding {
                            shadow,
                            blocking: Some(blocking),
                            lease: None,
                        };
                    }
                }
            }
        }

        // gRPC / gRPC-Web Length-Prefixed Protobuf Wire Inspection
        if let Some(ct) = get_header_ci(req.headers, "Content-Type") {
            if grpc_ws::is_grpc_content_type(ct) {
                if let Some(violation) = grpc_ws::inspect_grpc_payload(ct, req.body) {
                    let mut finding = Finding::new(
                        Layer::Grpc,
                        Disposition::Deny,
                        &violation.reason,
                        Some(violation.cwe),
                    );
                    finding.detail = Detail::Payload {
                        sample: violation.sample,
                    };
                    let now = self.clock.now_unix_secs();
                    finding.score = self
                        .scorer
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .charge(
                            &ctx.session_hash,
                            "grpc_payload_violation",
                            60,
                            friendly,
                            true,
                            ctx.next_charge(),
                            now,
                        );
                    if !ctx.enforcing() {
                        self.observe(&mut shadow, ctx, finding);
                    } else {
                        return Guarding {
                            shadow,
                            blocking: Some(finding),
                            lease: None,
                        };
                    }
                }
            }
        }

        let mut lease = None;
        if ctx.enforcing() && is_serialized_mutation {
            let canon_path = PolicyConfig::canonicalize_route_path(req.path).to_ascii_lowercase();
            let actor = ctx.actor_key();
            // Keep mutual exclusion on explicitly serialized routes even
            // when no caller key is available. Only the lease is shared.
            let lock_key = if ctx.ephemeral_session {
                format!("unkeyed|{canon_path}")
            } else {
                format!("{}:{}", actor, canon_path)
            };
            let acquired = self
                .inflight_mutations
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .insert(lock_key.clone());
            if !acquired {
                let mut finding = Finding::new(
                    Layer::Race,
                    Disposition::Conflict,
                    "race_condition_concurrent_mutation",
                    Some("CWE-362"),
                );
                finding.detail = Detail::Race {
                    actor: actor.to_string(),
                };
                return Guarding {
                    shadow,
                    blocking: Some(finding),
                    lease: None,
                };
            }
            lease = Some(SerialLease {
                engine: self,
                key: lock_key,
            });
        }

        Guarding {
            shadow,
            blocking: None,
            lease,
        }
    }

    /// Screen a WebSocket upgrade handshake and prepare per-connection frame inspection.
    ///
    /// Unlike [`Engine::screen`] this always enforces, whatever the autonomy mode:
    /// an already-shunted session or an invariant violation refuses the upgrade.
    /// So does a session a step-up is due for (`step_up_unavailable`): frames
    /// on an open connection cannot be held for a prompt one by one, so the
    /// connection is not opened until the session has shown a valid step-up
    /// proof, on a write or on the upgrade request itself.
    /// It records no score signal.
    pub fn screen_upgrade(
        &self,
        req: &RequestView<'_>,
        jwt_secret: Option<&[u8]>,
    ) -> UpgradeScreening {
        let (session_hash, principal, actor_class) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let auth = policy.authenticate_with_claims(
                req.headers,
                jwt_secret,
                self.clock.now_unix_secs() as u64,
                self.crypto.as_ref(),
            );
            let cert_header = policy.identity_headers.cert_value(req.headers);
            let verified_identity = verified_identity_key(
                auth.is_some(),
                auth.as_ref()
                    .and_then(|(_, c)| c.as_ref())
                    .map(|c| (c.sub.as_str(), c.effective_jti())),
                cert_header,
            );
            let session_hash = compute_bound_session_hash(
                req.headers,
                req.client_ip,
                verified_identity.as_deref(),
                &policy.identity_headers,
            );
            if policy.action_authorization.is_some() {
                return UpgradeScreening {
                    session_hash,
                    blocking: Some(Self::action_hit("action_upgrade_denied").finding),
                    frames: WsSession::new(Vec::new()),
                };
            }
            if policy.task_authorization.is_some() {
                return UpgradeScreening {
                    session_hash,
                    blocking: Some(Self::task_hit("task_upgrade_denied").finding),
                    frames: WsSession::new(Vec::new()),
                };
            }
            let actor_class = auth
                .as_ref()
                .and_then(|(principal, claims)| {
                    claims
                        .as_ref()
                        .and_then(|c| c.actor_class())
                        .or(Some(principal.actor_class()))
                })
                .unwrap_or("human")
                .to_string();
            (
                session_hash,
                auth.map(|(principal, _)| principal),
                actor_class,
            )
        };

        let already_shunted = self
            .scorer
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .is_shunted(&session_hash, None);
        if already_shunted {
            return UpgradeScreening {
                session_hash,
                blocking: Some(Finding::new(
                    Layer::StickyShunt,
                    Disposition::Deny,
                    "sticky_session_shunt",
                    None,
                )),
                frames: WsSession::new(Vec::new()),
            };
        }

        let (inv_result, immutable_fields) = {
            let policy = self.policy.read().unwrap_or_else(PoisonError::into_inner);
            let res = check_request_invariants_with_policy(
                &policy,
                req.method,
                req.path,
                req.query_params,
                None,
                req.headers,
                principal.as_ref(),
            );
            (res, policy.immutable_fields.clone())
        };
        let blocking = if !inv_result.allowed {
            Some(Finding::new(
                Layer::Invariant,
                Disposition::Deny,
                inv_result.reason.as_deref().unwrap_or("ws_invariant"),
                Some(inv_result.cwe.as_deref().unwrap_or("CWE-20")),
            ))
        } else if is_authorized_agent(principal.is_some(), &actor_class) {
            None
        } else {
            self.step_up_finding(
                &StepUpSubject {
                    session_hash: &session_hash,
                    principal_id: principal.as_ref().map(|p| p.principal_id.as_str()),
                    role: principal.as_ref().map_or("", |p| p.role.as_str()),
                    actor_class: &actor_class,
                    promptable: false,
                    enforce: true,
                },
                req,
            )
        };
        UpgradeScreening {
            session_hash,
            blocking,
            frames: WsSession::new(immutable_fields),
        }
    }
}
