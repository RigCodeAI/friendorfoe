//! Python bindings for friendorfoe, over `friendorfoe-facade`.
//!
//! Everything here is conversion: Python values in, facade calls with the
//! interpreter lock released, plain Python values out. Detection behaviour
//! lives in the core library.

use std::sync::{Mutex, MutexGuard, PoisonError};

use friendorfoe_facade as facade;
use pyo3::exceptions::{PyRuntimeError, PyTypeError, PyValueError};
use pyo3::prelude::*;
use pyo3::types::{PyBytes, PyDict, PyString};

pyo3::create_exception!(
    _native,
    PolicyError,
    PyValueError,
    "A policy bundle failed to parse or verify."
);

fn to_py_err(error: facade::Error) -> PyErr {
    match error {
        facade::Error::Policy(e) => PolicyError::new_err(e.to_string()),
        other => PyValueError::new_err(other.to_string()),
    }
}

/// Text from a `str`, or from `bytes` as ASGI servers supply headers.
fn text(value: &Bound<'_, PyAny>) -> PyResult<String> {
    if let Ok(s) = value.cast::<PyString>() {
        return Ok(s.to_cow()?.into_owned());
    }
    if let Ok(b) = value.cast::<PyBytes>() {
        return Ok(String::from_utf8_lossy(b.as_bytes()).into_owned());
    }
    Err(PyTypeError::new_err("expected str or bytes"))
}

/// Name/value pairs from a mapping or from an iterable of 2-tuples.
fn pairs(value: Option<&Bound<'_, PyAny>>, what: &str) -> PyResult<Vec<(String, String)>> {
    let Some(value) = value.filter(|v| !v.is_none()) else {
        return Ok(Vec::new());
    };
    let items = if value.hasattr("items")? {
        value.call_method0("items")?
    } else {
        value.clone()
    };
    let mut out = Vec::new();
    for item in items.try_iter()? {
        let item = item?;
        let malformed =
            || PyTypeError::new_err(format!("{what} must be a mapping or (name, value) pairs"));
        let (name, val): (Bound<'_, PyAny>, Bound<'_, PyAny>) =
            item.extract().map_err(|_| malformed())?;
        out.push((
            text(&name).map_err(|_| malformed())?,
            text(&val).map_err(|_| malformed())?,
        ));
    }
    Ok(out)
}

fn secret_bytes(value: Option<&Bound<'_, PyAny>>, what: &str) -> PyResult<Option<Vec<u8>>> {
    let Some(value) = value.filter(|v| !v.is_none()) else {
        return Ok(None);
    };
    if let Ok(s) = value.cast::<PyString>() {
        return Ok(Some(s.to_cow()?.as_bytes().to_vec()));
    }
    if let Ok(b) = value.cast::<PyBytes>() {
        return Ok(Some(b.as_bytes().to_vec()));
    }
    Err(PyTypeError::new_err(format!("{what} must be str or bytes")))
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// What to show the person, and what the proof must contain, when a finding's
/// disposition is ``"step_up"``.
#[pyclass(frozen, module = "friendorfoe")]
struct StepUp {
    /// Id the proof must name in ``fof_challenge``; it stands for this one
    /// action and works once. ``None`` when any valid proof will do.
    #[pyo3(get)]
    challenge: Option<String>,
    /// The action being approved, as ``"METHOD /path"``.
    #[pyo3(get)]
    action: String,
    /// The ``acr`` values the proof may carry; empty accepts any.
    #[pyo3(get)]
    acr_values: Vec<String>,
    /// Longest the proof may live, in seconds, and how long the challenge
    /// stays answerable.
    #[pyo3(get)]
    max_age_seconds: u64,
}

#[pymethods]
impl StepUp {
    fn __repr__(&self) -> String {
        format!(
            "StepUp(challenge={}, action={:?}, acr_values={:?}, max_age_seconds={})",
            match &self.challenge {
                Some(id) => format!("{id:?}"),
                None => "None".to_string(),
            },
            self.action,
            self.acr_values,
            self.max_age_seconds
        )
    }
}

/// One detection result.
#[pyclass(frozen, module = "friendorfoe")]
struct Finding {
    /// The layer that fired, e.g. ``"invariant"`` or ``"egress"``.
    #[pyo3(get)]
    layer: String,
    /// ``"deny"``, ``"divert"``, ``"conflict"`` or ``"step_up"``.
    ///
    /// ``"step_up"`` is not a refusal: hold the request, ask the person to
    /// verify themselves (see ``step_up``) and let the client retry with the
    /// proof. Code that refuses on every blocking finding still fails closed,
    /// but never offers the prompt; handle ``"step_up"`` explicitly.
    #[pyo3(get)]
    disposition: String,
    /// Stable label for what was seen.
    #[pyo3(get)]
    reason: String,
    /// CWE identifier, when the layer names one.
    #[pyo3(get)]
    cwe: Option<String>,
    /// The session's score after this finding.
    #[pyo3(get)]
    score: i32,
    /// Layer-specific evidence. Often empty.
    #[pyo3(get)]
    detail: Py<PyDict>,
    /// Set on a ``"step_up"`` finding, and on the ``step_up_unavailable``
    /// deny a caller gets when it cannot be prompted (there without a
    /// challenge, and only to say what was wanted). Otherwise ``None``.
    #[pyo3(get)]
    step_up: Option<Py<StepUp>>,
}

#[pymethods]
impl Finding {
    fn __repr__(&self) -> String {
        format!(
            "Finding(layer={:?}, disposition={:?}, reason={:?}, cwe={})",
            self.layer,
            self.disposition,
            self.reason,
            match &self.cwe {
                Some(cwe) => format!("{cwe:?}"),
                None => "None".to_string(),
            }
        )
    }
}

fn finding(py: Python<'_>, finding: facade::Finding) -> PyResult<Py<Finding>> {
    let detail = PyDict::new(py);
    for (name, value) in finding.detail {
        match value {
            facade::DetailValue::Text(s) => detail.set_item(name, s)?,
            facade::DetailValue::Number(n) => detail.set_item(name, n)?,
            facade::DetailValue::List(items) => detail.set_item(name, items)?,
        }
    }
    let step_up = finding
        .step_up
        .map(|step_up| {
            Py::new(
                py,
                StepUp {
                    challenge: step_up.challenge,
                    action: step_up.action,
                    acr_values: step_up.acr_values,
                    max_age_seconds: step_up.max_age_seconds,
                },
            )
        })
        .transpose()?;
    Py::new(
        py,
        Finding {
            layer: finding.layer,
            disposition: finding.disposition,
            reason: finding.reason,
            cwe: finding.cwe,
            score: finding.score,
            detail: detail.unbind(),
            step_up,
        },
    )
}

fn findings(py: Python<'_>, all: Vec<facade::Finding>) -> PyResult<Vec<Py<Finding>>> {
    all.into_iter().map(|f| finding(py, f)).collect()
}

/// Result of checking an upstream response.
#[pyclass(frozen, module = "friendorfoe")]
struct ResponseCheck {
    /// The finding that withholds this response, or ``None``.
    #[pyo3(get)]
    blocking: Option<Py<Finding>>,
    /// Findings that would have blocked had the detector been enforcing.
    #[pyo3(get)]
    observed: Vec<Py<Finding>>,
    /// Send this instead of the upstream body when not ``None``.
    #[pyo3(get)]
    body: Option<Py<PyBytes>>,
    /// Identifiers of the decoys added to ``body``.
    #[pyo3(get)]
    canaries_planted: Vec<String>,
    /// The session's score after this response; ``None`` when observing.
    #[pyo3(get)]
    session_score: Option<i32>,
}

#[pymethods]
impl ResponseCheck {
    /// True when the response may be sent to the caller.
    #[getter]
    fn allowed(&self) -> bool {
        self.blocking.is_none()
    }

    fn __repr__(&self) -> String {
        format!(
            "ResponseCheck(allowed={})",
            if self.blocking.is_none() {
                "True"
            } else {
                "False"
            }
        )
    }
}

/// Result of `Detector.check_request`.
#[pyclass(frozen, module = "friendorfoe")]
struct RequestCheck {
    /// The finding that stops this request, or holds it for a step-up
    /// (``disposition == "step_up"``), or ``None``.
    #[pyo3(get)]
    blocking: Option<Py<Finding>>,
    /// Findings that would have blocked had the detector been enforcing.
    #[pyo3(get)]
    observed: Vec<Py<Finding>>,
    /// The policy principal the caller authenticated as, or ``None``.
    #[pyo3(get)]
    principal_id: Option<String>,
    /// ``"human"``, ``"agent"`` or another declared class.
    #[pyo3(get)]
    actor_class: String,
    /// Opaque identifier of the caller's session.
    #[pyo3(get)]
    session: String,
    inner: Mutex<facade::RequestCheck>,
}

#[pymethods]
impl RequestCheck {
    /// True when the request may be forwarded.
    #[getter]
    fn allowed(&self) -> bool {
        self.blocking.is_none()
    }

    /// True when a missing caller identity and address prevent session history.
    #[getter]
    fn ephemeral_session(&self) -> bool {
        lock(&self.inner).ephemeral_session
    }

    /// True once the response was checked or the check was released.
    #[getter]
    fn finished(&self) -> bool {
        lock(&self.inner).is_finished()
    }

    /// Show the engine the upstream response. May be called once.
    #[pyo3(signature = (status, body = None))]
    fn check_response(
        &self,
        py: Python<'_>,
        status: u16,
        body: Option<&[u8]>,
    ) -> PyResult<ResponseCheck> {
        let body = body.unwrap_or_default().to_vec();
        let result = py
            .detach(|| lock(&self.inner).finish(status, &body))
            .ok_or_else(|| PyRuntimeError::new_err("this check is already finished"))?;
        Ok(ResponseCheck {
            blocking: result.blocking.map(|f| finding(py, f)).transpose()?,
            observed: findings(py, result.observed)?,
            body: result.body.map(|b| PyBytes::new(py, &b).unbind()),
            canaries_planted: result.canaries_planted,
            session_score: result.session_score,
        })
    }

    /// Give up the check without a response. Safe to call more than once.
    fn release(&self) {
        lock(&self.inner).release();
    }

    fn __enter__(slf: Py<Self>) -> Py<Self> {
        slf
    }

    #[pyo3(signature = (*_args))]
    fn __exit__(&self, _args: &Bound<'_, PyAny>) -> bool {
        self.release();
        false
    }

    fn __repr__(&self) -> String {
        format!(
            "RequestCheck(allowed={}, principal_id={}, actor_class={:?})",
            if self.blocking.is_none() {
                "True"
            } else {
                "False"
            },
            match &self.principal_id {
                Some(id) => format!("{id:?}"),
                None => "None".to_string(),
            },
            self.actor_class
        )
    }
}

/// A detection engine with its policy, keys and mode fixed at construction.
#[pyclass(frozen, module = "friendorfoe")]
struct Detector {
    inner: facade::Detector,
}

#[pymethods]
impl Detector {
    #[new]
    #[pyo3(signature = (
        policy,
        *,
        mode = "enforce",
        policy_hmac_secret = None,
        policy_ed25519_public_key = None,
        jwt_secret = None,
        session_canary_key = None,
        // facade::DEFAULT_SESSION_CANARY_PREFIX, spelled out so the default
        // shows in the Python signature.
        session_canary_prefix = "CANARY-SES-",
        step_up_secret = None,
    ))]
    // One Rust argument per Python keyword argument.
    #[allow(clippy::too_many_arguments)]
    fn new(
        policy: &str,
        mode: &str,
        policy_hmac_secret: Option<String>,
        policy_ed25519_public_key: Option<String>,
        jwt_secret: Option<&Bound<'_, PyAny>>,
        session_canary_key: Option<&Bound<'_, PyAny>>,
        session_canary_prefix: &str,
        step_up_secret: Option<&Bound<'_, PyAny>>,
    ) -> PyResult<Self> {
        let mode = match mode {
            "enforce" => facade::Mode::Enforce,
            "observe" => facade::Mode::Observe,
            other => {
                return Err(PyValueError::new_err(format!(
                    "mode must be 'enforce' or 'observe', not {other:?}"
                )))
            }
        };
        let options = facade::Options {
            mode,
            policy_hmac_secret,
            policy_ed25519_public_key,
            jwt_secret: secret_bytes(jwt_secret, "jwt_secret")?,
            session_canary_key: secret_bytes(session_canary_key, "session_canary_key")?,
            session_canary_prefix: session_canary_prefix.to_string(),
            step_up_secret: secret_bytes(step_up_secret, "step_up_secret")?,
        };
        let inner = facade::Detector::from_policy_json(policy, options).map_err(to_py_err)?;
        Ok(Self { inner })
    }

    /// ``"enforce"`` or ``"observe"``.
    #[getter]
    fn mode(&self) -> &'static str {
        match self.inner.mode() {
            facade::Mode::Enforce => "enforce",
            facade::Mode::Observe => "observe",
        }
    }

    /// Name of the active policy.
    #[getter]
    fn policy_name(&self) -> String {
        self.inner.policy_name()
    }

    /// SHA-256 digest of the active policy, as lowercase hex.
    #[getter]
    fn policy_sha256(&self) -> String {
        self.inner.policy_sha256()
    }

    /// Swap in a new policy, verified with the keys given at construction.
    fn replace_policy(&self, policy: &str) -> PyResult<()> {
        self.inner.replace_policy(policy).map_err(to_py_err)
    }

    /// Identify the caller and run every request-side layer.
    #[pyo3(signature = (method, path, *, query = None, headers = None, body = None, client_ip = ""))]
    // One Rust argument per Python keyword argument.
    #[allow(clippy::too_many_arguments)]
    fn check_request(
        &self,
        py: Python<'_>,
        method: &str,
        path: &str,
        query: Option<&Bound<'_, PyAny>>,
        headers: Option<&Bound<'_, PyAny>>,
        body: Option<&[u8]>,
        client_ip: &str,
    ) -> PyResult<RequestCheck> {
        let mut request = facade::Request::new(method, path);
        match query.filter(|q| !q.is_none()) {
            Some(raw) if raw.is_instance_of::<PyString>() || raw.is_instance_of::<PyBytes>() => {
                request.set_query_string(text(raw)?.trim_start_matches('?'));
            }
            other => request.query = pairs(other, "query")?,
        }
        request.headers = pairs(headers, "headers")?;
        request.body = body.unwrap_or_default().to_vec();
        request.client_ip = client_ip.to_string();

        let mut check = py.detach(|| self.inner.check_request(request));
        Ok(RequestCheck {
            blocking: check.blocking.take().map(|f| finding(py, f)).transpose()?,
            observed: findings(py, std::mem::take(&mut check.observed))?,
            principal_id: check.principal_id.clone(),
            actor_class: check.actor_class.clone(),
            session: check.session.clone(),
            inner: Mutex::new(check),
        })
    }

    fn __repr__(&self) -> String {
        format!(
            "Detector(policy_name={:?}, mode={:?})",
            self.inner.policy_name(),
            self.mode()
        )
    }
}

/// Fill in a policy's ``sha256`` digest and, given a secret, its ``hmac_sig``.
#[pyfunction]
#[pyo3(signature = (policy, hmac_secret = None))]
fn seal_policy(policy: &str, hmac_secret: Option<&str>) -> PyResult<String> {
    facade::seal_policy(policy, hmac_secret).map_err(to_py_err)
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Detector>()?;
    m.add_class::<RequestCheck>()?;
    m.add_class::<ResponseCheck>()?;
    m.add_class::<Finding>()?;
    m.add_class::<StepUp>()?;
    m.add_function(wrap_pyfunction!(seal_policy, m)?)?;
    m.add("PolicyError", m.py().get_type::<PolicyError>())?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
