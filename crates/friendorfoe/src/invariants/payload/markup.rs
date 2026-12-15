//! Recognize active markup rather than isolated HTML or JavaScript keywords.
//! Split each tag once so long runs of unmatched delimiters stay linear.
use super::super::decoded_match;

pub(super) fn matches(s: &str, prose: bool) -> bool {
    decoded_match(s, |v| active(v, prose))
}

fn active(s: &str, prose: bool) -> bool {
    if !s.contains(['<', ':', '&']) {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    if !prose && script_uri(lower.trim_start(), false) {
        return true;
    }
    for fragment in lower.split('<').skip(1) {
        let (head, body) = fragment.split_once('>').unwrap_or((fragment, ""));
        let end = head
            .find(|c: char| !c.is_ascii_alphanumeric() && !matches!(c, ':' | '-'))
            .unwrap_or(head.len());
        if end == 0 || !head.as_bytes()[0].is_ascii_alphabetic() {
            continue;
        }
        let (name, attrs) = head.split_at(end);
        let script = matches!(name, "script" | "svg:script");
        if script
            && !body.trim().is_empty()
            && (body.contains(['(', '=', ';']) || !body.contains(char::is_whitespace))
        {
            return true;
        }
        if name == "style" && active_css(body) {
            return true;
        }
        if attrs.contains('=') && active_attrs(attrs, script) {
            return true;
        }
    }
    false
}

fn active_attrs(mut rest: &str, script: bool) -> bool {
    while !rest.is_empty() {
        rest = rest.trim_start_matches(|c: char| c.is_ascii_whitespace() || c == '/');
        let n = rest
            .find(|c: char| c.is_ascii_whitespace() || matches!(c, '=' | '/'))
            .unwrap_or(rest.len());
        let name = &rest[..n];
        rest = rest[n..].trim_start();
        let Some(after) = rest.strip_prefix('=') else {
            continue;
        };
        rest = after.trim_start();
        let value;
        if let Some(&quote @ (b'\'' | b'"')) = rest.as_bytes().first() {
            (value, rest) = rest[1..]
                .split_once(quote as char)
                .unwrap_or((&rest[1..], ""));
        } else {
            (value, rest) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
        }
        if value.is_empty() {
            continue;
        }
        if (script && matches!(name, "src" | "href" | "xlink:href"))
            || (name.starts_with("on")
                && name.len() > 2
                && name.bytes().all(|c| c.is_ascii_alphabetic())
                && value.contains(['(', '=', ';', '\x60']))
        {
            return true;
        }
        if matches!(
            name,
            "src"
                | "href"
                | "xlink:href"
                | "action"
                | "formaction"
                | "data"
                | "background"
                | "poster"
                | "content"
                | "style"
        ) {
            if script_uri(value.trim_start(), true) {
                return true;
            }
            if name == "style" && active_css(value) {
                return true;
            }
            if matches!(name, "src" | "data" | "href")
                && (value.starts_with("data:text/html") || value.starts_with("data:image/svg+xml"))
            {
                return true;
            }
            if name == "content"
                && value
                    .split_once("url=")
                    .is_some_and(|(_, v)| script_uri(v.trim_start(), true))
            {
                return true;
            }
        }
    }
    false
}

fn active_css(style: &str) -> bool {
    style.contains("expression(")
        || style.contains("-moz-binding:")
        || style
            .split("url(")
            .skip(1)
            .any(|url| script_uri(url.trim_start_matches([' ', '\'', '"']), true))
}

// Decode numeric HTML references in the scheme only. Do not turn escaped
// examples such as &lt;script&gt; into executable markup.
fn script_uri(mut s: &str, attribute: bool) -> bool {
    let mut scheme = [0u8; 10];
    let mut len = 0;
    for _ in 0..64 {
        let Some(&b) = s.as_bytes().first() else {
            return false;
        };
        let c = if let Some(rest) = s.strip_prefix("&#") {
            let (radix, digits) = rest.strip_prefix('x').map_or((10, rest), |v| (16, v));
            let n = digits
                .bytes()
                .take(8)
                .take_while(|c| {
                    if radix == 16 {
                        c.is_ascii_hexdigit()
                    } else {
                        c.is_ascii_digit()
                    }
                })
                .count();
            let Ok(c) = u8::from_str_radix(&digits[..n], radix) else {
                return false;
            };
            s = digits[n..].strip_prefix(';').unwrap_or(&digits[n..]);
            c.to_ascii_lowercase()
        } else if let Some(tail) = s.strip_prefix("&colon;") {
            s = tail;
            b':'
        } else if let Some(tail) = s
            .strip_prefix("&tab;")
            .or_else(|| s.strip_prefix("&newline;"))
        {
            s = tail;
            continue;
        } else {
            if !b.is_ascii() {
                return false;
            }
            s = &s[1..];
            b
        };
        match c {
            b':' => {
                return matches!(&scheme[..len], b"javascript" | b"vbscript")
                    && !s.is_empty()
                    && (attribute
                        || (!s.starts_with(char::is_whitespace) && s.contains(['(', '=', ';'])))
            }
            b'\t' | b'\n' | b'\r' => continue,
            b'a'..=b'z' if len < scheme.len() => {
                scheme[len] = c;
                len += 1;
            }
            _ => return false,
        }
    }
    false
}
