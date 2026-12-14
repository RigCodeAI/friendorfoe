//! Optional host authorization boundary. Only the host store performs I/O.
//! Use one immutable detector per policy generation.
use super::{Detector, Finding, Mode, Options, Request, RequestCheck, ResponseCheck};
pub use friendorfoe::shared::{Charge, Plan};
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    Unavailable,
    Duplicate,
    Stale,
    Expired,
    Capacity,
    Invalid,
}

/// One atomic transaction per call. Never grant a duplicate delivery ID.
/// Include every pending reservation in admission and settlement checks.
/// Do not refund attempts on cancellation or permit an expired lease to settle.
pub trait Store: Send + Sync {
    fn reserve(&self, policy: &str, delivery: &str, plan: &Plan) -> Result<(), Refusal>;
    fn settle(&self, policy: &str, delivery: &str, actual: &Plan) -> Result<(), Refusal>;
    fn cancel(&self, policy: &str, delivery: &str) -> Result<(), Refusal>;
}

#[derive(Debug)]
pub enum Rejection {
    Local(Box<Finding>),
    Shared(Refusal),
}

pub struct SharedDetector {
    local: Detector,
    store: Arc<dyn Store>,
    policy: String,
}
impl SharedDetector {
    pub fn new(raw: &str, options: Options, store: Arc<dyn Store>) -> Result<Self, super::Error> {
        if options.mode != Mode::Enforce {
            return Err(super::Error::InvalidOption(
                "shared authorization requires enforcement".into(),
            ));
        }
        let local = Detector::from_policy_json(raw, options)?;
        Ok(Self {
            policy: local.policy_sha256(),
            local,
            store,
        })
    }
    /// Delivery IDs must be stable, trusted, unique host identifiers.
    pub fn admit(&self, delivery: &str, request: Request) -> Result<Admission, Rejection> {
        if delivery.is_empty() || delivery.len() > 256 {
            return Err(Rejection::Shared(Refusal::Invalid));
        }
        let mut check = self.local.check_request(request);
        if let Some(hit) = check.blocking.take() {
            return Err(Rejection::Local(Box::new(hit)));
        }
        let plan = plan(&check, None)?;
        self.store
            .reserve(&self.policy, delivery, &plan)
            .map_err(Rejection::Shared)?;
        Ok(Admission {
            check,
            store: self.store.clone(),
            policy: self.policy.clone(),
            delivery: delivery.into(),
            active: true,
        })
    }
}
fn plan(check: &RequestCheck, body: Option<&[u8]>) -> Result<Plan, Rejection> {
    let pending = check
        .pending
        .as_ref()
        .ok_or(Rejection::Shared(Refusal::Invalid))?;
    pending
        .ctx
        .shared_plan(
            &pending.inner.engine.policy(),
            &pending.request.view(),
            body,
        )
        .map_err(|_| Rejection::Shared(Refusal::Invalid))
}

#[must_use]
pub struct Admission {
    check: RequestCheck,
    store: Arc<dyn Store>,
    policy: String,
    delivery: String,
    active: bool,
}

impl Admission {
    /// Withhold the entire response on any error. A failed transaction
    /// never implies that an upstream mutation can safely be retried.
    pub fn finish(mut self, status: u16, body: &[u8]) -> Result<ResponseCheck, Rejection> {
        let success = (200..300).contains(&status);
        let actual = plan(&self.check, success.then_some(body))?;
        let mut response = self
            .check
            .finish(status, body)
            .ok_or(Rejection::Shared(Refusal::Invalid))?;
        if let Some(hit) = response.blocking.take() {
            return Err(Rejection::Local(Box::new(hit)));
        }
        if success {
            self.store
                .settle(&self.policy, &self.delivery, &actual)
                .map_err(Rejection::Shared)?;
        } else {
            self.store
                .cancel(&self.policy, &self.delivery)
                .map_err(Rejection::Shared)?;
        }
        self.active = false;
        Ok(response)
    }
    pub fn cancel(mut self) -> Result<(), Refusal> {
        self.active = false;
        self.store.cancel(&self.policy, &self.delivery)
    }
}
impl Drop for Admission {
    fn drop(&mut self) {
        if self.active {
            let _ = self.store.cancel(&self.policy, &self.delivery);
        }
    }
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "shared authorization refused ({self:?})")
    }
}
impl std::error::Error for Refusal {}
impl std::fmt::Display for Rejection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Shared(e) => std::fmt::Display::fmt(e, f),
            Self::Local(hit) => write!(f, "local refusal ({})", hit.reason),
        }
    }
}
impl std::error::Error for Rejection {}
