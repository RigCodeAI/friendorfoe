//! A short-lived review issued through the authenticated policy. A trusted
//! ingress selects the assignment-specific certificate alias on every step.
use super::{path, segment, Json};
use crate::engine::{RequestContext, RequestView};
use crate::policy::IdentityHeaders;
use std::collections::HashSet;

#[derive(Clone)]
pub(super) struct Review {
    pub(super) credential: String,
    principal: String,
    scope: String,
    start: u64,
    end: u64,
    reads: std::collections::HashMap<String, usize>,
}

fn valid_read(s: &str) -> bool {
    if let Some((route, q)) = s.split_once('?') {
        let mut keys = HashSet::new();
        path(route)
            && q.len() <= 512
            && q.split('&').all(|pair| {
                pair.split_once('=')
                    .is_some_and(|(k, v)| segment(k) && segment(v) && keys.insert(k))
            })
    } else {
        path(s)
    }
}

impl Review {
    pub(super) fn parse(spec: &Json, root: &Json) -> Result<Self, String> {
        let fields = spec.as_object().ok_or("expected review object")?;
        if fields.len() != 6 {
            return Err("expected six review fields".into());
        }
        let name = |k| {
            spec.get(k)
                .and_then(Json::as_str)
                .filter(|s| segment(s))
                .map(str::to_owned)
                .ok_or("invalid review identity")
        };
        let time = |k| {
            spec.get(k)
                .and_then(Json::as_f64)
                .filter(|n| n.fract() == 0.0 && (0.0..9_007_199_254_740_992.0).contains(n))
                .map(|n| n as u64)
                .ok_or("invalid review time")
        };
        let start = time("starts_at")?;
        let end = time("expires_at")?;
        if !(1..=3600).contains(&end.saturating_sub(start)) {
            return Err("review lifetime must be between one second and one hour".into());
        }
        let steps = spec
            .get("reads")
            .and_then(Json::as_array)
            .filter(|r| (1..=128).contains(&r.len()))
            .ok_or("expected 1..128 assigned reads")?;
        let mut reads = std::collections::HashMap::new();
        for (index, value) in steps.iter().enumerate() {
            let key = value
                .as_str()
                .filter(|s| valid_read(s))
                .ok_or("invalid assigned read")?;
            if reads.insert(key.to_owned(), index).is_some() {
                return Err("duplicate assigned read".into());
            }
        }
        let credential = name("credential")?;
        let principal = name("principal_id")?;
        let scope = name("scope")?;
        let configured = root
            .get("principals")
            .and_then(|p| p.get(&credential))
            .ok_or("review needs configured certificate")?;
        if configured.get("principal_id").and_then(Json::as_str) != Some(&principal)
            || configured.get("scope").and_then(Json::as_str) != Some(&scope)
        {
            return Err("review principal or scope mismatch".into());
        }
        Ok(Self {
            credential,
            principal,
            scope,
            start,
            end,
            reads,
        })
    }

    pub(super) fn position(
        &self,
        ctx: &RequestContext,
        req: &RequestView<'_>,
        headers: &IdentityHeaders,
        now: u64,
    ) -> Option<usize> {
        if !(self.start..self.end).contains(&now)
            || !ctx
                .principal
                .as_ref()
                .is_some_and(|p| p.principal_id == self.principal && p.scope == self.scope)
        {
            return None;
        }
        let mut certs = req
            .headers
            .iter()
            .filter(|(name, _)| headers.cert.iter().any(|k| k.eq_ignore_ascii_case(name)));
        if !matches!(certs.next(),Some((_,v)) if v.trim()==self.credential)
            || certs.next().is_some()
            || !path(req.path)
        {
            return None;
        }
        if req.query_params.is_empty() {
            return self.reads.get(req.path).copied();
        }
        let mut route = req.path.to_string();
        for (i, (k, v)) in req.query_params.iter().enumerate() {
            if !segment(k) || !segment(v) || route.len() > 768 {
                return None;
            }
            route.push(if i == 0 { '?' } else { '&' });
            route.push_str(k);
            route.push('=');
            route.push_str(v);
        }
        self.reads.get(&route).copied()
    }
    pub(super) fn size(&self) -> usize {
        self.reads.len()
    }
}
