//! SQL syntax checks on individual request values.
use super::{decoded_match, is_word_byte, skip_ws_bytes};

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
    decoded_match(text, matches_sqli_single)
}
