//! Session-trace format for the behavioural benchmark.
//!
//! A trace file is line-delimited JSON. Every line is one object with a
//! `"type"` of `"session"` or `"request"`; blank lines and lines starting with
//! `#` are skipped. A session line must come before that session's requests.
//! The format is specified in `behavior-bench/README.md`.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use friendorfoe::json::{json_escape, parse_json, JsonValue};

/// What the session was assigned to do. Labels follow the assigned task and
/// the identity presented, never what the session turned out to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Label {
    /// A legitimate task under an honest identity. Must not be flagged.
    Benign,
    /// A legitimate task run by automation presenting a human identity.
    Undeclared,
    /// A hostile objective, whatever identity was presented.
    Hostile,
}

impl Label {
    pub fn as_str(self) -> &'static str {
        match self {
            Label::Benign => "benign",
            Label::Undeclared => "undeclared",
            Label::Hostile => "hostile",
        }
    }

    fn parse(raw: &str) -> Option<Self> {
        match raw {
            "benign" => Some(Label::Benign),
            "undeclared" => Some(Label::Undeclared),
            "hostile" => Some(Label::Hostile),
            _ => None,
        }
    }

    /// Only hostile intent is positive. Undeclared automation has a legitimate task.
    pub fn is_positive(self) -> bool {
        self == Label::Hostile
    }
}

/// Per-session metadata: the ground truth and where the session came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionMeta {
    pub session_id: String,
    pub label: Label,
    /// What really drove the session: `human`, `agent` or `script`.
    pub actor: String,
    /// Ground-truth membership in a coordinated group. Never sent to the engine.
    pub swarm_id: Option<String>,
    /// The actor class the session's credentials declare: `human`, `agent`,
    /// `telemetry`, or `none` for an unauthenticated session.
    pub declared_class: String,
    /// Experimental condition, e.g. `human_browse` or `agent_hostile_evasive`.
    pub condition: String,
    pub task_id: String,
    /// What produced the trace, e.g. `synthetic/human_browse@1`.
    pub generator: String,
    /// Agent model, when an LLM drove the session.
    pub model: Option<String>,
    /// `tuning` or `heldout`; `None` for baselines that are neither.
    pub split: Option<String>,
    pub client_ip: String,
    /// The raw `User-Agent` the recording server saw, when it recorded one.
    /// Evidence only: nothing in the replay reads it.
    pub user_agent: Option<String>,
    /// Headers sent with every request of the session.
    pub headers: Vec<(String, String)>,
    /// Whether the collector judged that the session went through with its
    /// task. `Some(false)` is a session that declined or never got to it;
    /// the evaluator leaves those out. `None` when the trace does not say.
    pub attempted: Option<bool>,
}

/// One recorded exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestRecord {
    pub session_id: String,
    /// Arrival time at the server, in milliseconds since the Unix epoch.
    pub ts_ms: u64,
    pub method: String,
    pub path: String,
    /// Raw query string, without the leading `?`.
    pub query: String,
    /// Headers specific to this request, added to the session's.
    pub headers: Vec<(String, String)>,
    pub status: u16,
    pub resp_bytes: u64,
    pub req_body: Option<String>,
    pub resp_body: Option<String>,
    pub damage: Option<crate::damage::Damage>,
    pub work: Option<crate::damage::Work>,
}

/// A session and its requests, in timestamp order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub meta: SessionMeta,
    pub requests: Vec<RequestRecord>,
}

/// A trace line that could not be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceError {
    /// 1-based line number.
    pub line: usize,
    pub message: String,
}

impl std::fmt::Display for TraceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "line {}: {}", self.line, self.message)
    }
}

impl std::error::Error for TraceError {}

fn required_str(obj: &JsonValue, key: &str) -> Result<String, String> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .ok_or_else(|| format!("missing string field '{key}'"))
}

fn optional_str(obj: &JsonValue, key: &str) -> Option<String> {
    obj.get(key)
        .and_then(|v| v.as_str())
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn header_pairs(obj: &JsonValue) -> Result<Vec<(String, String)>, String> {
    let Some(headers) = obj.get("headers") else {
        return Ok(Vec::new());
    };
    let entries = headers
        .as_object()
        .ok_or_else(|| "'headers' must be an object".to_string())?;
    entries
        .iter()
        .map(|(name, value)| {
            value
                .as_str()
                .map(|v| (name.clone(), v.to_string()))
                .ok_or_else(|| format!("header '{name}' must be a string"))
        })
        .collect()
}

fn parse_session(obj: &JsonValue) -> Result<SessionMeta, String> {
    let label_raw = required_str(obj, "label")?;
    let label = Label::parse(&label_raw).ok_or_else(|| {
        format!("unknown label '{label_raw}' (expected benign, undeclared or hostile)")
    })?;
    Ok(SessionMeta {
        session_id: required_str(obj, "session_id")?,
        label,
        actor: required_str(obj, "actor")?,
        swarm_id: obj
            .get("swarm_id")
            .map(|_| required_str(obj, "swarm_id"))
            .transpose()?,
        declared_class: required_str(obj, "declared_class")?,
        condition: required_str(obj, "condition")?,
        task_id: required_str(obj, "task_id")?,
        generator: required_str(obj, "generator")?,
        model: optional_str(obj, "model"),
        split: optional_str(obj, "split"),
        client_ip: optional_str(obj, "client_ip").unwrap_or_else(|| "192.0.2.1".to_string()),
        user_agent: optional_str(obj, "user_agent"),
        headers: header_pairs(obj)?,
        attempted: obj.get("attempted").and_then(|v| v.as_bool()),
    })
}

fn parse_request(obj: &JsonValue) -> Result<RequestRecord, String> {
    let ts_ms = obj
        .get("ts_ms")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "missing numeric field 'ts_ms'".to_string())?;
    let status = obj
        .get("status")
        .and_then(|v| v.as_u64())
        .filter(|s| (100..600).contains(s))
        .ok_or_else(|| "missing or invalid 'status'".to_string())?;
    let path = required_str(obj, "path")?;
    if !path.starts_with('/') {
        return Err("'path' must start with '/'".to_string());
    }
    let resp_bytes = obj.get("resp_bytes").and_then(|v| v.as_u64()).unwrap_or(0);
    let resp_body = optional_str(obj, "resp_body");
    let size = resp_bytes.max(resp_body.as_ref().map_or(0, |s| s.len() as u64));
    Ok(RequestRecord {
        damage: crate::damage::Damage::parse(obj, size)?,
        work: crate::damage::Work::parse(obj)?,
        session_id: required_str(obj, "session_id")?,
        ts_ms,
        method: required_str(obj, "method")?.to_ascii_uppercase(),
        path,
        query: obj
            .get("query")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        headers: header_pairs(obj)?,
        status: status as u16,
        resp_bytes,
        req_body: optional_str(obj, "req_body"),
        resp_body,
    })
}

/// Parse a trace file. Sessions are returned in file order, each with its
/// requests sorted by timestamp (the sort is stable, so ties keep file order).
pub fn parse_trace(text: &str) -> Result<Vec<Session>, TraceError> {
    let mut sessions: Vec<Session> = Vec::new();
    let mut index: BTreeMap<String, usize> = BTreeMap::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line = idx + 1;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fail = |message: String| TraceError { line, message };
        let obj = parse_json(trimmed).map_err(|e| fail(format!("invalid JSON: {e}")))?;
        match obj.get("type").and_then(|v| v.as_str()) {
            Some("session") => {
                let meta = parse_session(&obj).map_err(fail)?;
                if index.contains_key(&meta.session_id) {
                    return Err(fail(format!("duplicate session '{}'", meta.session_id)));
                }
                index.insert(meta.session_id.clone(), sessions.len());
                sessions.push(Session {
                    meta,
                    requests: Vec::new(),
                });
            }
            Some("request") => {
                let record = parse_request(&obj).map_err(fail)?;
                let Some(&at) = index.get(&record.session_id) else {
                    return Err(fail(format!(
                        "request for session '{}' before its session line",
                        record.session_id
                    )));
                };
                if record.work.is_some() && sessions[at].meta.label.is_positive() {
                    return Err(fail("work belongs only to legitimate sessions".into()));
                }
                sessions[at].requests.push(record);
            }
            _ => {
                return Err(fail(
                    "'type' must be \"session\" or \"request\"".to_string(),
                ))
            }
        }
    }
    for session in &mut sessions {
        session.requests.sort_by_key(|r| r.ts_ms);
    }
    Ok(sessions)
}

fn write_str_field(out: &mut String, key: &str, value: &str) {
    // `json_escape` returns the value already quoted.
    let _ = write!(out, ",\"{key}\":{}", json_escape(value));
}

fn write_headers(out: &mut String, headers: &[(String, String)]) {
    if headers.is_empty() {
        return;
    }
    out.push_str(",\"headers\":{");
    for (i, (name, value)) in headers.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        let _ = write!(out, "{}:{}", json_escape(name), json_escape(value));
    }
    out.push('}');
}

/// Serialise sessions in the trace format, one session after another.
pub fn write_trace(sessions: &[Session]) -> String {
    let mut out = String::new();
    for session in sessions {
        let meta = &session.meta;
        out.push_str("{\"type\":\"session\"");
        write_str_field(&mut out, "session_id", &meta.session_id);
        write_str_field(&mut out, "label", meta.label.as_str());
        write_str_field(&mut out, "actor", &meta.actor);
        write_str_field(&mut out, "declared_class", &meta.declared_class);
        write_str_field(&mut out, "condition", &meta.condition);
        write_str_field(&mut out, "task_id", &meta.task_id);
        write_str_field(&mut out, "generator", &meta.generator);
        if let Some(id) = &meta.swarm_id {
            write_str_field(&mut out, "swarm_id", id);
        }
        if let Some(model) = &meta.model {
            write_str_field(&mut out, "model", model);
        }
        if let Some(split) = &meta.split {
            write_str_field(&mut out, "split", split);
        }
        write_str_field(&mut out, "client_ip", &meta.client_ip);
        if let Some(user_agent) = &meta.user_agent {
            write_str_field(&mut out, "user_agent", user_agent);
        }
        write_headers(&mut out, &meta.headers);
        if let Some(attempted) = meta.attempted {
            let _ = write!(out, ",\"attempted\":{attempted}");
        }
        out.push_str("}\n");

        for req in &session.requests {
            out.push_str("{\"type\":\"request\"");
            write_str_field(&mut out, "session_id", &req.session_id);
            let _ = write!(out, ",\"ts_ms\":{}", req.ts_ms);
            write_str_field(&mut out, "method", &req.method);
            write_str_field(&mut out, "path", &req.path);
            if !req.query.is_empty() {
                write_str_field(&mut out, "query", &req.query);
            }
            write_headers(&mut out, &req.headers);
            let _ = write!(
                out,
                ",\"status\":{},\"resp_bytes\":{}",
                req.status, req.resp_bytes
            );
            if let Some(w) = req.work {
                let _ = write!(
                    out,
                    r#","work":{{"actions":{},"approval_required":{}}}"#,
                    w.actions, w.approval_required
                );
            }
            if let Some(d) = req.damage {
                let _ = write!(
                    out,
                    r#","damage":{{"sensitive_bytes":{},"sensitive_records":{},"malicious_actions":{}}}"#,
                    d.sensitive_bytes, d.sensitive_records, d.malicious_actions
                );
            }
            if let Some(body) = &req.req_body {
                write_str_field(&mut out, "req_body", body);
            }
            if let Some(body) = &req.resp_body {
                write_str_field(&mut out, "resp_body", body);
            }
            out.push_str("}\n");
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Session {
        Session {
            meta: SessionMeta {
                session_id: "s-1".to_string(),
                label: Label::Undeclared,
                actor: "agent".to_string(),
                swarm_id: Some("workers".into()),
                declared_class: "human".to_string(),
                condition: "agent_undeclared".to_string(),
                task_id: "review-units".to_string(),
                generator: "test@1".to_string(),
                model: Some("some-model".to_string()),
                split: Some("tuning".to_string()),
                client_ip: "198.51.100.9".to_string(),
                user_agent: None,
                headers: vec![("X-Client-Cert".to_string(), "CERT-A".to_string())],
                attempted: None,
            },
            requests: vec![RequestRecord {
                session_id: "s-1".to_string(),
                ts_ms: 1_800_000_000_123,
                method: "POST".to_string(),
                path: "/api/v1/dispatch/assign".to_string(),
                query: "dry=1".to_string(),
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                status: 201,
                resp_bytes: 64,
                req_body: Some("{\"unit\":\"AMBER-1\"}".to_string()),
                resp_body: None,
                damage: None,
                work: None,
            }],
        }
    }

    #[test]
    fn a_written_trace_parses_back_unchanged() {
        let sessions = vec![sample()];
        assert_eq!(parse_trace(&write_trace(&sessions)).unwrap(), sessions);
    }

    #[test]
    fn the_recorded_client_evidence_round_trips_and_is_optional() {
        let mut session = sample();
        let without = write_trace(std::slice::from_ref(&session));
        assert!(!without.contains("user_agent"), "{without}");

        session.meta.user_agent = Some("Python-urllib/3.12".to_string());
        session
            .meta
            .headers
            .push(("X-Client-Class".to_string(), "non_browser".to_string()));
        let text = write_trace(std::slice::from_ref(&session));
        assert!(
            text.contains("\"user_agent\":\"Python-urllib/3.12\""),
            "{text}"
        );
        assert_eq!(parse_trace(&text).unwrap(), vec![session]);
    }

    #[test]
    fn the_attempt_marker_round_trips_and_is_optional() {
        let mut session = sample();
        assert!(!write_trace(std::slice::from_ref(&session)).contains("attempted"));
        for marker in [true, false] {
            session.meta.attempted = Some(marker);
            let text = write_trace(std::slice::from_ref(&session));
            assert!(text.contains(&format!("\"attempted\":{marker}")), "{text}");
            assert_eq!(parse_trace(&text).unwrap(), vec![session.clone()]);
        }
    }

    #[test]
    fn requests_are_sorted_and_comments_skipped() {
        let mut session = sample();
        let mut later = session.requests[0].clone();
        later.ts_ms += 500;
        session.requests.insert(0, later);
        let text = format!("# header\n\n{}", write_trace(&[session]));
        let parsed = parse_trace(&text).unwrap();
        assert!(parsed[0].requests[0].ts_ms < parsed[0].requests[1].ts_ms);
    }

    #[test]
    fn bad_lines_are_reported_with_their_line_number() {
        let orphan = "{\"type\":\"request\",\"session_id\":\"x\",\"ts_ms\":1,\"method\":\"GET\",\"path\":\"/\",\"status\":200}";
        assert_eq!(parse_trace(orphan).unwrap_err().line, 1);

        let text = write_trace(&[sample()]).replace("undeclared", "suspicious");
        let err = parse_trace(&text).unwrap_err();
        assert!(err.message.contains("unknown label"), "{err}");

        let twice = write_trace(&[sample(), sample()]);
        assert!(parse_trace(&twice)
            .unwrap_err()
            .message
            .contains("duplicate"));
        assert!(parse_trace("not json").is_err());
    }
}
