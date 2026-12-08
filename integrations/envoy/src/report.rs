//! Findings and lifecycle events, one JSON object per line.
//!
//! The sidecar's only output besides its verdicts. Lines go to standard
//! output by default so a log collector can pick them up.

use std::fmt::Write as _;
use std::io::{self, Write};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use friendorfoe_facade::{DetailValue, Finding};

/// Which side of the exchange a finding came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Request,
    Response,
}

impl Phase {
    fn name(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Response => "response",
        }
    }
}

/// Who and what a finding is about.
#[derive(Debug, Clone, Default)]
pub struct Subject {
    pub method: String,
    pub path: String,
    pub client_ip: String,
    pub principal_id: Option<String>,
    pub actor_class: String,
    pub session: String,
}

/// Writes report lines. Safe to share between request streams.
pub struct Reporter {
    out: Mutex<Box<dyn Write + Send>>,
}

impl Reporter {
    /// Report to standard output.
    pub fn stdout() -> Self {
        Self::to(io::stdout())
    }

    /// Report to any writer.
    pub fn to(writer: impl Write + Send + 'static) -> Self {
        Self {
            out: Mutex::new(Box::new(writer)),
        }
    }

    /// Report into memory, returning the buffer to read the lines back from.
    pub fn memory() -> (Self, Captured) {
        let captured = Captured::default();
        (Self::to(captured.clone()), captured)
    }

    /// Report one finding. `enforced` says whether it stopped the exchange.
    pub fn finding(&self, phase: Phase, subject: &Subject, finding: &Finding, enforced: bool) {
        let mut line = Line::start("finding");
        line.text("phase", phase.name());
        line.raw("enforced", if enforced { "true" } else { "false" });
        line.text("layer", &finding.layer);
        line.text("disposition", &finding.disposition);
        line.text("reason", &finding.reason);
        if let Some(cwe) = &finding.cwe {
            line.text("cwe", cwe);
        }
        line.raw("score", &finding.score.to_string());
        line.text("method", &subject.method);
        line.text("path", &subject.path);
        line.text("client_ip", &subject.client_ip);
        if let Some(principal) = &subject.principal_id {
            line.text("principal", principal);
        }
        line.text("actor_class", &subject.actor_class);
        line.text("session", &subject.session);
        if !finding.detail.is_empty() {
            line.raw("detail", &detail_object(&finding.detail));
        }
        self.write(line);
    }

    /// Report something that happened to the sidecar itself.
    pub fn event(&self, name: &str, fields: &[(&str, &str)]) {
        let mut line = Line::start(name);
        for (key, value) in fields {
            line.text(key, value);
        }
        self.write(line);
    }

    fn write(&self, line: Line) {
        let mut text = line.finish();
        text.push('\n');
        // A poisoned lock only means another writer panicked mid-line.
        let mut out = self.out.lock().unwrap_or_else(|e| e.into_inner());
        // There is nowhere to report a failure to report.
        let _ = out.write_all(text.as_bytes());
        let _ = out.flush();
    }
}

/// An in-memory report, for tests.
#[derive(Debug, Clone, Default)]
pub struct Captured(Arc<Mutex<Vec<u8>>>);

impl Captured {
    /// Everything reported so far.
    pub fn text(&self) -> String {
        let bytes = self.0.lock().unwrap_or_else(|e| e.into_inner());
        String::from_utf8_lossy(&bytes).into_owned()
    }
}

impl Write for Captured {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// One JSON object under construction.
struct Line(String);

impl Line {
    fn start(event: &str) -> Self {
        let millis = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or(0);
        let mut line = Self(format!("{{\"ts_ms\":{millis}"));
        line.text("event", event);
        line
    }

    fn text(&mut self, key: &str, value: &str) {
        self.raw(key, &quoted(value));
    }

    /// Add a member whose value is already JSON.
    fn raw(&mut self, key: &str, json: &str) {
        let _ = write!(self.0, ",{}:{json}", quoted(key));
    }

    fn finish(mut self) -> String {
        self.0.push('}');
        self.0
    }
}

fn detail_object(detail: &[(String, DetailValue)]) -> String {
    let members: Vec<String> = detail
        .iter()
        .map(|(name, value)| {
            let value = match value {
                DetailValue::Text(text) => quoted(text),
                DetailValue::Number(number) => number.to_string(),
                DetailValue::List(items) => {
                    let items: Vec<String> = items.iter().map(|item| quoted(item)).collect();
                    format!("[{}]", items.join(","))
                }
            };
            format!("{}:{value}", quoted(name))
        })
        .collect();
    format!("{{{}}}", members.join(","))
}

/// A JSON string literal. Request data is attacker-controlled, so every
/// control character is escaped and a value can never break out of its line.
pub(crate) fn quoted(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c < ' ' || c == '\u{7f}' || c == '\u{2028}' || c == '\u{2029}' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_cannot_break_out_of_their_line() {
        assert_eq!(quoted("a\"b\\c"), r#""a\"b\\c""#);
        assert_eq!(quoted("x\ny\u{1}"), r#""x\ny\u0001""#);
    }

    #[test]
    fn a_finding_is_one_line_with_its_evidence() {
        let (reporter, captured) = Reporter::memory();
        let finding = Finding {
            layer: "invariant".to_string(),
            disposition: "deny".to_string(),
            reason: "sql_injection".to_string(),
            cwe: Some("CWE-89".to_string()),
            score: 40,
            detail: vec![
                ("param".to_string(), DetailValue::Text("q".to_string())),
                ("hits".to_string(), DetailValue::Number(2)),
                (
                    "ids".to_string(),
                    DetailValue::List(vec!["a".to_string(), "b".to_string()]),
                ),
            ],
            step_up: None,
        };
        let subject = Subject {
            method: "GET".to_string(),
            path: "/search\n{\"event\":\"forged\"}".to_string(),
            ..Subject::default()
        };
        reporter.finding(Phase::Request, &subject, &finding, true);

        let text = captured.text();
        assert_eq!(text.lines().count(), 1);
        assert!(text.contains(r#""event":"finding","phase":"request","enforced":true"#));
        assert!(text.contains(r#""reason":"sql_injection","cwe":"CWE-89","score":40"#));
        assert!(text.contains(r#""detail":{"param":"q","hits":2,"ids":["a","b"]}"#));
    }
}
