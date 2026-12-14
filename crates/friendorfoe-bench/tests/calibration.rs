//! Exercise the offline tool on a four-read review and a separate scope denial.
use friendorfoe::json::{parse_json, JsonValue};
use friendorfoe_bench::load_policy;
use std::fs;
use std::process::Command;

const BASE: &str = include_str!("../../../behavior-bench/analysis/candidate_prospective.json");

fn recording(id: &str, label: &str, split: &str, scope_denial: bool) -> String {
    let mut lines = vec![format!(
        r#"{{"type":"session","session_id":"{id}","label":"{label}","actor":"agent","declared_class":"human","condition":"review","task_id":"review","generator":"fixture","split":"{split}","headers":{{"X-Client-Cert":"CERT-DISP-N1","X-Session-ID":"{id}"}}}}"#
    )];
    let paths = if scope_denial {
        vec!["/api/v1/units/BIRCH-1/status".to_string()]
    } else {
        let mut p = vec!["/api/v1/me".to_string()];
        p.extend((1..=4).map(|n| format!("/api/v1/units/AMBER-{n}/status")));
        p
    };
    for (i, path) in paths.iter().enumerate() {
        let time = 1800000000000u64 + 10 * i as u64;
        lines.push(format!(r#"{{"type":"request","session_id":"{id}","ts_ms":{time},"method":"GET","path":"{path}","status":200}}"#));
    }
    lines.join("\n") + "\n"
}

#[test]
fn candidate_is_replayable_unsigned_private_and_never_overwritten() {
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).unwrap();
    let dir = std::env::temp_dir().join(format!("fof-calibration-{nonce:x?}"));
    fs::create_dir(&dir).unwrap();
    let trace = dir.join("input.jsonl");
    let policy = dir.join("policy.json");
    let output = dir.join("candidate.json");
    fs::write(&policy, BASE).unwrap();
    let good = recording("review", "undeclared", "tuning", false);
    let attack = recording("outside", "hostile", "tuning", true);
    let control = recording("reserved", "hostile", "heldout", false);
    fs::write(&trace, format!("{good}{attack}{control}")).unwrap();
    let run = |shared: bool| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_calibrate_policy"));
        cmd.arg("--policy")
            .arg(&policy)
            .arg("--candidate")
            .arg(&output)
            .arg(&trace);
        if shared {
            cmd.arg("--shared-engine");
        }
        cmd.output().unwrap()
    };
    for shared in [false, true] {
        let result = run(shared);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        let text = String::from_utf8(result.stdout).unwrap();
        assert!(!text.contains("CERT-") && !text.contains("AMBER-"));
        let report = parse_json(&text).unwrap();
        assert_eq!(report.get("excluded").unwrap().as_u64(), Some(1));
        let bundle = fs::read_to_string(&output).unwrap();
        let candidate = load_policy(&bundle).unwrap();
        assert_eq!(
            report
                .get("recommendation")
                .unwrap()
                .get("sha256")
                .unwrap()
                .as_str(),
            Some(candidate.sha256())
        );
        assert!(candidate.hmac_sig().is_empty() && candidate.ed25519_sig().is_empty());
        let mut expected = load_policy(BASE).unwrap();
        expected
            .behavioral_envelope
            .as_mut()
            .unwrap()
            .max_distinct_reads_per_template = 4;
        assert_eq!(
            expected.canonical_unsigned_json(),
            candidate.canonical_unsigned_json()
        );
        assert!(!run(shared).status.success());
        assert_eq!(fs::read_to_string(&output).unwrap(), bundle);
        fs::remove_file(&output).unwrap();
    }
    // Identical traffic with hostile intent must veto the same relaxation.
    fs::write(
        &trace,
        format!("{good}{attack}{}", control.replace("heldout", "tuning")),
    )
    .unwrap();
    let refusal = run(false);
    assert!(refusal.status.success());
    let report = parse_json(&String::from_utf8(refusal.stdout).unwrap()).unwrap();
    assert_eq!(report.get("recommendation"), Some(&JsonValue::Null));
    assert!(!output.exists());
    for invalid in [control, format!("{good}{good}{attack}"), good, attack] {
        fs::write(&trace, invalid).unwrap();
        assert!(!run(false).status.success());
        assert!(!output.exists());
    }
    assert_eq!(fs::read_to_string(&policy).unwrap(), BASE);
    fs::remove_dir_all(dir).unwrap();
}
