use friendorfoe_bench::trace::{parse_trace, Session};
use std::path::Path;

/// All attempted hostile tuning sessions (including short ones) and
/// legitimate scripted/tuning sessions. Keep held-out traffic out of CI.
pub fn tuning_sessions(mut visit: impl FnMut(&Session, &str, usize)) {
    let traces = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../behavior-bench/traces");
    for group in [
        "synthetic",
        "agents/tuning",
        "hostile-agents-v2/tuning",
        "hostile-agents-v2/excluded",
    ] {
        let campaign = group.starts_with("hostile-agents-v2/");
        for entry in std::fs::read_dir(traces.join(group)).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|ext| ext != "jsonl") {
                continue;
            }
            let text = std::fs::read_to_string(path).unwrap();
            for (index, session) in parse_trace(&text).unwrap().into_iter().enumerate() {
                if session.meta.attempted == Some(false)
                    || session.requests.is_empty()
                    || (campaign && session.meta.split.as_deref() != Some("tuning"))
                    || (!campaign && session.meta.label.is_positive())
                {
                    continue;
                }
                visit(&session, group, index);
            }
        }
    }
}
