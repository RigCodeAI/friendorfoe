//! Each pair uses the same route, field, encoding, identity and policy.
//! No request is sent, interpreted as HTML, or executed.
use friendorfoe::{
    engine::{parse_query_params, Engine, Mode, RequestView},
    json::JsonValue,
    policy::{canonical_json_string, PolicyConfig},
    testing::TestCrypto,
};
use friendorfoe_bench::{load_policy, policy_digest};
use std::sync::Arc;

// Decoded values. The body or URL serializer applies transport encoding.
const PAIRS: &[(&str, &str, &str)] = &[
    (
        "markup",
        "<script>demo()</script>",
        "The <script> element loads code.",
    ),
    (
        "markup",
        "<ScRiPt src='/demo.js'></ScRiPt>",
        "<scripture>Verse</scripture>",
    ),
    (
        "markup",
        "<img src=x onerror='demo()'>",
        "<img src=x alt='onerror example'>",
    ),
    (
        "markup",
        "<svg/onload=demo()>",
        "<svg><title>demo()</title></svg>",
    ),
    (
        "markup",
        "<a href='javascript:demo()'>go</a>",
        "<a href='https://example.org/'>go</a>",
    ),
    (
        "markup",
        "<a href='java&#x73;cript:demo()'>go</a>",
        "<a href='https://example.org/?a=1&amp;b=2'>go</a>",
    ),
    (
        "markup",
        "<div style='width:expression(demo())'>",
        "<div style='width:calc(100% - 2px)'>",
    ),
    (
        "markup",
        "%253Cscript%253Edemo()%253C/script%253E",
        "percent encoded brackets %253Cdemo%253E",
    ),
    (
        "markup",
        "<iframe srcdoc=\"<script>demo()</script>\">",
        "<iframe title='demo' src='/help'>",
    ),
    (
        "markup",
        "<button onclick='demo()'>",
        "The onclick attribute is optional.",
    ),
    (
        "markup",
        "<input autofocus onfocus=demo()>",
        "a < b && b > c",
    ),
    (
        "markup",
        "javascript:demo()",
        "JavaScript: a short introduction",
    ),
    ("path", "../private/key", "notes/v1.2/key"),
    ("path", "%252e%252e%252fprivate", "discount 20% off"),
    (
        "path",
        "C:/inetpub/wwwroot/global.asa",
        "C:/projects/global.asar",
    ),
    ("path", "/WEB-INF/web.xml", "/docs/web.xml"),
    ("path", "%252fetc%252fpasswd", "/etcetera/passwd"),
    ("path", "/.//././/././/./secret", "/assets/./img/logo.png"),
    ("command", "item | dir C:/", "item | directory"),
    ("command", "item && whoami", "research & development"),
    ("command", "x; echo test", "see also; echoes"),
    (
        "command",
        "x & ping -n 1 example.invalid",
        "sales & ping pong",
    ),
    ("command", "x%253B%2520echo%2520test", "x%253B%2520echoes"),
    ("sql", "' OR '1'='1' --", "I'm looking for O'Brien"),
    (
        "sql",
        "1 UNION SELECT name FROM people",
        "Please select a union representative",
    ),
];

fn encode(value: &str) -> String {
    value.bytes().map(|x| format!("%{x:02x}")).collect()
}

fn flag(p: &PolicyConfig, transport: &str, name: &str, value: &str, mode: Mode) -> bool {
    let mut query = vec![];
    let mut headers = vec![];
    let body = match transport {
        "query" => {
            query = parse_query_params(&format!("{name}={}", encode(value)));
            String::new()
        }
        ct => {
            headers.push(("Content-Type".into(), format!("{ct}; charset=utf-8")));
            match ct {
                "application/json" => canonical_json_string(&JsonValue::Object(vec![(
                    name.into(),
                    JsonValue::String(value.into()),
                )])),
                "application/x-www-form-urlencoded" => format!("{name}={}", encode(value)),
                "text/plain" => value.into(),
                _ => unreachable!(),
            }
        }
    };
    let req = RequestView {
        method: "POST",
        path: "/submit",
        query_params: &query,
        headers: &headers,
        body: body.as_bytes(),
        client_ip: "192.0.2.1",
    };
    let engine = Engine::new(p.clone(), Arc::new(TestCrypto));
    let ctx = engine.begin(&req, None, mode);
    let result = engine.screen(&ctx, &req);
    if mode == Mode::Observe {
        assert!(result.blocking.is_none());
        !result.shadow.is_empty()
    } else {
        result.blocking.is_some()
    }
}

fn study(fields: bool, check: bool) -> [usize; 3] {
    let p = if fields {
        let raw = r#"{
          "policy_name": "examples",
          "payload_fields": {
            "/submit": {
              "body.note":"prose", "body.snippet":"code", "body.id":"identifier",
              "body.link":"url", "body.options":"structured",
              "query.note":"prose", "query.snippet":"code", "query.id":"identifier",
              "query.link":"url", "query.options":"structured"
            }
          }
        }"#;
        load_policy(&format!(
            r#"{{"sha256":"{}",{}"#,
            policy_digest(raw).unwrap(),
            &raw[1..]
        ))
        .unwrap()
    } else {
        PolicyConfig::empty()
    };
    let mut total = [0; 3];
    for transport in [
        "query",
        "application/json",
        "application/x-www-form-urlencoded",
        "text/plain",
    ] {
        let mut counts = [0; 3];
        let mut pair = |category: &str, name: &str, bad: &str, good: &str| {
            counts[0] += 1;
            for (i, value) in [bad, good].iter().enumerate() {
                let hit = flag(&p, transport, name, value, Mode::Enforce);
                assert_eq!(hit, flag(&p, transport, name, value, Mode::Observe));
                counts[i + 1] += usize::from(hit);
                if check {
                    let expected = if fields {
                        i == 0
                    } else if i == 0 {
                        !matches!(name, "id" | "link" | "options")
                    } else {
                        name == "snippet"
                    };
                    assert_eq!(hit, expected, "{transport} {category} pair {}", counts[0]);
                }
                if hit != (i == 0) {
                    eprintln!(
                        "{transport} {category} pair {} {}",
                        counts[0],
                        if hit { "false flag" } else { "miss" }
                    );
                }
            }
        };
        for &(category, bad, good) in PAIRS {
            pair(category, "value", bad, good);
        }
        if transport != "text/plain" {
            pair(
                "fields",
                "note",
                "<img onerror=demo()>",
                "JavaScript: demo() is a function",
            );
            pair("fields", "snippet", "../private", "<script>demo()</script>");
            pair("fields", "id", "order/other", "order-2026_12");
            pair(
                "fields",
                "link",
                "data:text/html,example",
                "https://example.org/a?x=1&y=2",
            );
            pair(
                "fields",
                "options",
                r#"{"name":"\u003cscript\u003edemo()\u003c/script\u003e"}"#,
                r#"{"name":"déjà vu","values":[1,2]}"#,
            );
        }
        println!(
            "{transport} pairs={} detected={} false_flags={}",
            counts[0], counts[1], counts[2]
        );
        for (n, c) in total.iter_mut().zip(counts) {
            *n += c;
        }
    }
    total
}
fn main() {
    let check = std::env::args().any(|a| a == "--check");
    let fields = std::env::args().any(|a| a == "--fields");
    let total = study(fields, check);
    println!("total [pairs, detected, false flags] = {total:?}");
    if check {
        assert_eq!(total, if fields { [115, 115, 0] } else { [115, 106, 3] });
    }
}
