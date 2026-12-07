//! Screen a few requests and print what the engine found.
//!
//! ```text
//! cargo run -p friendorfoe --example screen_requests --features test-util
//! ```
//!
//! The example uses the reference crypto provider and sample policy from
//! `friendorfoe::testing`. A real host supplies its own [`CryptoProvider`]
//! (backed by an audited crate or an HSM) and loads a signed policy bundle
//! with `PolicyConfig::from_json_str_with_keys`.
//!
//! [`CryptoProvider`]: friendorfoe::crypto::CryptoProvider

use std::sync::Arc;

use friendorfoe::engine::{Engine, Mode, RequestView};
use friendorfoe::testing::{sample_policy, TestCrypto};

fn main() {
    let engine = Engine::new(sample_policy(), Arc::new(TestCrypto));

    // A known principal, identified by the certificate header the policy lists.
    let trusted = vec![("X-Client-Cert".to_string(), "CERT-AMBER-1".to_string())];
    let anonymous: Vec<(String, String)> = Vec::new();
    let no_query: Vec<(String, String)> = Vec::new();
    let injection = vec![("q".to_string(), "1' OR '1'='1".to_string())];

    let requests = [
        (
            "in-scope read",
            "/api/v1/units/AMBER-1/position",
            &trusted,
            &no_query,
        ),
        (
            "out-of-scope read",
            "/api/v1/units/BIRCH-1/position",
            &trusted,
            &no_query,
        ),
        ("SQL injection", "/api/v1/search", &anonymous, &injection),
    ];

    for (label, path, headers, query) in requests {
        let req = RequestView {
            method: "GET",
            path,
            query_params: query,
            headers,
            body: b"",
            client_ip: "192.0.2.10",
        };

        // 1. Resolve who is calling. Mode::Observe would record findings
        //    without ever blocking.
        let mut ctx = engine.begin(&req, None, Mode::Enforce);

        // 2. Stateless and session checks that need only the request.
        let screening = engine.screen(&ctx, &req);
        if let Some(finding) = screening.blocking {
            println!(
                "{label:<18} blocked by {:?}: {}",
                finding.layer, finding.reason
            );
            continue;
        }

        // 3. Stateful guards: ownership, protocol inspection, serialization.
        let guarding = engine.guard(&mut ctx, &req);
        if let Some(finding) = guarding.blocking {
            println!(
                "{label:<18} blocked by {:?}: {}",
                finding.layer, finding.reason
            );
            continue;
        }

        // 4. The host forwards the request, then hands back the response.
        let upstream_body = br#"{"id":"AMBER-1","status":"ok"}"#;
        let evaluation = engine.evaluate_response(&ctx, &req, 200, upstream_body);
        match evaluation.blocking {
            Some(finding) => {
                println!(
                    "{label:<18} response withheld by {:?}: {}",
                    finding.layer, finding.reason
                )
            }
            None => println!("{label:<18} allowed"),
        }
    }
}
