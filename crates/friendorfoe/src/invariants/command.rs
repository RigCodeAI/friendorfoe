//! Command checks for declared command fields and ordinary inputs.
use super::{decoded_match, is_word_byte, skip_ws_bytes};

fn matches_cmdi_single(text: &str) -> bool {
    text.bytes().any(|b| {
        matches!(
            b,
            b';' | b'&' | b'|' | b'`' | b'$' | b'>' | b'<' | b'\n' | b'\r'
        )
    })
}

pub fn matches_cmdi(text: &str) -> bool {
    decoded_match(text, matches_cmdi_single)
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
    if windows_listing(tail) {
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

// Only recognize drive-qualified directory listings. A lone "dir"
// also occurs in prose. Accept plus as a space only inside this grammar.
fn windows_listing(input: &[u8]) -> bool {
    let spacing = |b: &u8| b.is_ascii_whitespace() || *b == b'+';
    let mut args = input.iter().skip_while(|b| spacing(b)).copied();
    if !b"dir".iter().all(|c| args.next() == Some(*c)) || !args.next().is_some_and(|c| spacing(&c))
    {
        return false;
    }
    let mut path = args.skip_while(spacing);
    path.next().is_some_and(|c| c.is_ascii_alphabetic()) && path.next() == Some(b':')
}

/// Shell syntax on routes without a configured command handler.
fn matches_universal_cmdi_single(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    let b = lower.as_bytes();

    // Require a flag and argument for a bare diagnostic invocation.
    let diag = lower.trim_start_matches([' ', '"', '\'']);
    if let Some(args) = diag
        .strip_prefix("ping ")
        .or_else(|| diag.strip_prefix("ping.exe "))
    {
        let mut words = args.split_ascii_whitespace();
        if matches!(words.next(), Some("-i" | "-n" | "-c"))
            && words.next().is_some_and(|n| n.parse::<u32>().is_ok())
            && words.next().is_some()
        {
            return true;
        }
    }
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
        if matches!(b[i], b'|' | b'&' | b';') && windows_listing(&b[i + 1..]) {
            return true;
        }
        if sep_len == 0 && b[i] == b'&' && b.get(i + 1).is_some_and(u8::is_ascii_whitespace) {
            let args = &b[skip_ws_bytes(b, i + 1)..];
            if args.starts_with(b"ping -") || args.starts_with(b"ping.exe -") {
                return true;
            }
        }
        if sep_len > 0 && starts_with_shell_command(&b[i + sep_len..]) {
            return true;
        }
        i += if sep_len > 0 { sep_len } else { 1 };
    }

    false
}

pub fn matches_universal_cmdi(text: &str) -> bool {
    decoded_match(text, matches_universal_cmdi_single)
}
