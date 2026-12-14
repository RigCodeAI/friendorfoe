use friendorfoe_facade::{seal_policy, Detector, Mode, Options, Request};

fn main() -> Result<(), friendorfoe_facade::Error> {
    // Seal trusted local configuration only. Authenticate external bundles.
    let policy = seal_policy(
        r#"{"policy_name":"demo","canary_markers":["SAMPLE-DECOY"]}"#,
        None,
    )?;
    let detector = Detector::from_policy_json(
        &policy,
        Options {
            mode: Mode::Observe,
            ..Options::default()
        },
    )?;

    for query in ["q=blue", "q=SAMPLE-DECOY"] {
        let mut request = Request::new("GET", "/items");
        request.client_ip = "192.0.2.1".into();
        request.set_query_string(query);
        let check = detector.check_request(request);
        for finding in &check.observed {
            println!("request: {}", finding.reason);
        }
        if let Some(hit) = &check.blocking {
            println!("refuse: {}", hit.reason);
            continue;
        }

        // Replace these sample bytes with the result of your handler.
        let upstream = b"inventory";
        let response = check.check_response(200, upstream);
        for finding in &response.observed {
            println!("response: {}", finding.reason);
        }
        if let Some(hit) = response.blocking {
            println!("withhold: {}", hit.reason);
            continue;
        }
        let body = response.body.as_deref().unwrap_or(upstream);
        println!("send {} bytes", body.len());
    }
    Ok(())
}
