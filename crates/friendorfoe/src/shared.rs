//! Facts for a host-owned atomic authorization store. Contains no request
//! bodies, credentials or raw resource IDs. Store access lives outside the core.
use crate::{
    consumption,
    engine::{RequestContext, RequestView},
    policy::PolicyConfig,
    sha256::sha256_hex,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Charge {
    /// Stable across worker processes and policy revisions.
    pub account: String,
    /// Zero means a lifetime cap. Otherwise count committed events in this window.
    pub window_seconds: u64,
    pub limit: u64,
    pub units: u64,
    /// A write can require more headroom than its estimated response.
    pub minimum: u64,
    /// Attempts never refund. Other dimensions settle on a successful reply.
    pub attempt: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Plan {
    pub expires_at: Option<u64>,
    pub charges: Vec<Charge>,
}

impl Plan {
    pub(crate) fn expire(&mut self, expiry: u64) {
        self.expires_at = Some(self.expires_at.map_or(expiry, |old| old.min(expiry)));
    }
    pub(crate) fn charge(
        &mut self,
        key: &[&str],
        window_seconds: u64,
        limit: u64,
        units: u64,
        minimum: u64,
        attempt: bool,
    ) {
        let mut raw = String::new();
        for part in key {
            raw.push_str(&part.len().to_string());
            raw.push(':');
            raw.push_str(part);
        }
        self.charges.push(Charge {
            account: sha256_hex(raw.as_bytes()),
            window_seconds,
            limit,
            units,
            minimum,
            attempt,
        });
    }
}

impl RequestContext {
    /// Only use after complete successful screening and guards, against the
    /// same immutable policy. Supply a complete body only for 2xx settlement.
    pub fn shared_plan(
        &self,
        policy: &PolicyConfig,
        req: &RequestView<'_>,
        body: Option<&[u8]>,
    ) -> Result<Plan, &'static str> {
        let mut plan = Plan::default();
        let write = !matches!(req.method, "GET" | "HEAD" | "OPTIONS");
        if let Some(rules) = &policy.action_authorization {
            if write {
                let ticket = rules
                    .prepare(self, req, 0, policy.task_authorization.as_ref())?
                    .ok_or("missing action")?;
                ticket.shared(&mut plan);
            }
        }
        let bytes = body.map_or(0, |b| b.len() as u64);
        let json = body
            .and_then(|b| std::str::from_utf8(b).ok())
            .and_then(|b| crate::json::parse_json(b).ok());
        if let Some(rules) = &policy.task_authorization {
            let ticket = self.task.get().ok_or("missing task")?;
            let actual = body
                .map(|_| rules.response_records(ticket, self, 0, json.as_ref(), bytes))
                .transpose()?;
            rules.shared(&mut plan, ticket, bytes, actual);
        }
        let Some(principal) = self.principal.as_ref() else {
            return Ok(plan);
        };
        let hash = std::collections::hash_map::RandomState::new();
        let samples = consumption::samples(
            &policy.response_budgets,
            principal,
            req.path,
            json.as_ref(),
            bytes,
            &hash,
        );
        for (r, sample) in samples {
            let mut add = |dimension: &str, limit: u64, reserve: u64, used: u64, minimum: u64| {
                if limit > 0 {
                    plan.charge(
                        &[
                            "principal",
                            &principal.scope,
                            &principal.principal_id,
                            &r.name,
                            dimension,
                        ],
                        r.window_seconds,
                        limit,
                        if body.is_some() { used } else { reserve },
                        if body.is_some() { 0 } else { minimum },
                        false,
                    );
                }
            };
            add(
                "bytes",
                r.max_bytes,
                r.reserve_bytes,
                bytes,
                if write {
                    r.min_remaining_bytes_for_write
                } else {
                    0
                },
            );
            add(
                "sensitive",
                r.max_sensitive_values,
                r.reserve_sensitive_values,
                sample.sensitive,
                0,
            );
            // Conservatively count deliveries. A repeated ID across replies
            // can cost more than it does in the local distinct-ID ledger.
            let records = sample.ids.len() as u64;
            add(
                "records",
                r.max_distinct_records,
                r.reserve_records,
                records,
                0,
            );
            add("novel", r.max_new_records, r.reserve_records, records, 0);
            if r.max_coverage_percent > 0 {
                let cap = (u128::from(r.collection_size) * u128::from(r.max_coverage_percent) / 100)
                    as u64;
                plan.charge(
                    &[
                        "principal",
                        &principal.scope,
                        &principal.principal_id,
                        &r.name,
                        "coverage",
                    ],
                    r.window_seconds,
                    cap,
                    if body.is_some() {
                        records
                    } else {
                        r.reserve_records
                    },
                    0,
                    false,
                );
            }
        }
        Ok(plan)
    }
}
