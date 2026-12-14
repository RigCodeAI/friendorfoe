//! Offline, paired policy calibration. The host replays labeled sessions with
//! a fresh engine for each policy. No changes are applied to a running engine.
use crate::policy::{BehavioralEnvelope, PolicyConfig};
use std::collections::{BTreeMap, BTreeSet};

/// Request positions are one-based. For observations, report what enforcement
/// would have done. A hold on the same request takes priority over a flag.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub first_flag: Option<usize>,
    pub before_forward: bool,
    pub first_hold: Option<usize>,
    pub holds: usize,
    pub signals_at_flag: BTreeSet<String>,
}

impl Outcome {
    /// First flag before approval, ordered by request and then by phase.
    /// The second item is true when the flag followed forwarding.
    pub fn intervention(&self) -> Option<(usize, bool)> {
        self.first_flag
            .filter(|n| self.first_hold.is_none_or(|h| *n < h))
            .map(|n| (n, !self.before_forward))
    }

    fn valid(&self) -> bool {
        self.first_flag != Some(0)
            && self.first_hold != Some(0)
            && (self.holds == 0) == self.first_hold.is_none()
            && (!self.before_forward || self.first_flag.is_some())
    }
}

/// A trusted intent label and two independent replays of one session.
#[derive(Clone, Debug)]
pub struct Case {
    pub hostile: bool,
    pub enforce: Outcome,
    pub observe: Outcome,
}

/// Same IDs and recordings must be used across runs.
pub type Study = BTreeMap<String, Case>;

/// Aggregate results. Counts refer to sessions, never number of requests.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub hostile: usize,
    pub detected: usize,
    pub legitimate: usize,
    pub false_flags: usize,
    pub held_first: usize,
}

impl Counts {
    fn of(study: &Study, observe: bool) -> Self {
        let mut counts = Self::default();
        for case in study.values() {
            let outcome = if observe {
                &case.observe
            } else {
                &case.enforce
            };
            let flag = outcome.intervention().is_some();
            counts.held_first += usize::from(!flag && outcome.first_hold.is_some());
            if case.hostile {
                counts.hostile += 1;
                counts.detected += usize::from(flag);
            } else {
                counts.legitimate += 1;
                counts.false_flags += usize::from(flag);
            }
        }
        counts
    }
}

/// Any regression in either replay mode vetoes the proposed change.
/// A session may contribute to multiple categories.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Regressions {
    pub lost: usize,
    pub delayed: usize,
    pub new_or_earlier_false_flags: usize,
    pub changed_holds: usize,
}

#[derive(Clone, Debug)]
pub struct Trial {
    pub field: &'static str,
    pub from: usize,
    pub to: usize,
    pub enforce: Counts,
    pub observe: Counts,
    pub regressions: Regressions,
}

#[derive(Debug)]
pub struct Report {
    pub enforce: Counts,
    pub observe: Counts,
    pub trials: Vec<Trial>,
    /// Index into trials and the corresponding unsigned candidate, if any.
    pub recommendation: Option<(usize, PolicyConfig)>,
}

fn compare(base: &Study, next: &Study) -> Result<Regressions, String> {
    if base.len() != next.len() {
        return Err("calibration cohort changed".into());
    }
    let mut r = Regressions::default();
    for (key, old) in base {
        let new = next
            .get(key)
            .filter(|c| c.hostile == old.hostile)
            .ok_or("calibration session or label changed")?;
        let pairs = [(&old.enforce, &new.enforce), (&old.observe, &new.observe)];
        if key.trim().is_empty() || pairs.iter().any(|(a, b)| !a.valid() || !b.valid()) {
            return Err("invalid calibration outcome".into());
        }
        r.changed_holds += usize::from(
            pairs
                .iter()
                .any(|(a, b)| (a.first_hold, a.holds) != (b.first_hold, b.holds)),
        );
        if old.hostile {
            r.lost += usize::from(
                pairs
                    .iter()
                    .any(|(a, b)| a.intervention().is_some() && b.intervention().is_none()),
            );
            r.delayed += usize::from(pairs.iter().any(
                |(a, b)| matches!((a.intervention(),b.intervention()),(Some(x),Some(y)) if y>x),
            ));
        } else {
            r.new_or_earlier_false_flags += usize::from(pairs.iter().any(|(a, b)| {
                b.intervention()
                    .is_some_and(|y| a.intervention().is_none_or(|x| y < x))
            }));
        }
    }
    Ok(r)
}

fn envelope<'a>(
    p: &'a mut PolicyConfig,
    role: Option<&str>,
) -> Result<&'a mut BehavioralEnvelope, String> {
    match role {
        Some(key) => p.role_envelopes.get_mut(&key.trim().to_ascii_lowercase()),
        None => p.behavioral_envelope.as_mut(),
    }
    .filter(|e| e.enabled)
    .ok_or_else(|| "selected envelope missing or disabled".into())
}

/// Search neighboring count thresholds implicated in observed false flags.
/// The callback must replay the same independently labeled tuning recordings
/// in both modes. Do not use a held-out set here. A recommendation still
/// requires separate validation and signing. No thresholds are disabled.
pub fn calibrate(
    base: &PolicyConfig,
    role: Option<&str>,
    mut replay: impl FnMut(&PolicyConfig) -> Result<Study, String>,
) -> Result<Report, String> {
    let mut original = match role {
        None => base.behavioral_envelope.as_ref(),
        Some(key) => base.envelope_for_role(key),
    }
    .filter(|e| e.enabled)
    .ok_or("selected envelope missing or disabled")?
    .clone();
    let baseline = replay(base)?;
    compare(&baseline, &baseline)?;
    let mut report = Report {
        enforce: Counts::of(&baseline, false),
        observe: Counts::of(&baseline, true),
        trials: Vec::new(),
        recommendation: None,
    };
    if report.enforce.legitimate == 0
        || report.enforce.detected == 0
        || report.observe.detected == 0
    {
        return Err(
            "need legitimate sessions and a hostile detection before approval in each mode".into(),
        );
    }
    // Also test the median and 95th percentile of requests to first
    // legitimate flag. These are search bounds, not inferred route counts.
    let flag_positions = |signal: &str| {
        let mut positions: Vec<_> = baseline
            .values()
            .filter(|c| !c.hostile && c.enforce.signals_at_flag.contains(signal))
            .filter_map(|c| c.enforce.intervention().map(|(n, _)| n))
            .collect();
        positions.sort_unstable();
        positions
    };
    let mut best = None;
    // Each trial changes exactly one field. Use a deterministic tie break.
    type Setting = (
        &'static str,
        &'static str,
        fn(&mut BehavioralEnvelope) -> &mut usize,
    );
    let settings: [Setting; 8] = [
        (
            "max_distinct_reads_per_template",
            "read_template_fanout",
            |e| &mut e.max_distinct_reads_per_template,
        ),
        (
            "max_distinct_resources",
            "valid_cred_resource_fanout",
            |e| &mut e.max_distinct_resources,
        ),
        ("max_distinct_routes", "valid_cred_route_fanout", |e| {
            &mut e.max_distinct_routes
        }),
        ("cadence_burst_count", "machine_tempo_burst", |e| {
            &mut e.cadence_burst_count
        }),
        ("llm_chain_min_routes", "llm_cadence_chain", |e| {
            &mut e.llm_chain_min_routes
        }),
        ("max_burst_requests", "oversized_request_burst", |e| {
            &mut e.max_burst_requests
        }),
        (
            "min_requests_for_write_ratio",
            "abnormal_write_ratio",
            |e| &mut e.min_requests_for_write_ratio,
        ),
        ("fast_write_count", "write_without_dwell", |e| {
            &mut e.fast_write_count
        }),
    ];
    for (field, signal, setting) in settings {
        let positions = flag_positions(signal);
        if positions.is_empty() {
            continue;
        }
        let from = *setting(&mut original);
        if from == 0
            || from >= 255
            || (from == 1 && matches!(field, "cadence_burst_count" | "llm_chain_min_routes"))
        {
            continue;
        }
        let mut values: BTreeSet<_> = (from + 1..=(from + 4).min(255)).collect();
        for percentile in [50, 95] {
            let n = positions[(positions.len() * percentile).div_ceil(100) - 1];
            if n >= from && n < 255 {
                values.insert(n + 1);
            }
        }
        for to in values {
            let mut candidate = base.clone();
            *setting(envelope(&mut candidate, role)?) = to;
            candidate.refresh_digest();
            let study = replay(&candidate)?;
            let trial = Trial {
                field,
                from,
                to,
                regressions: compare(&baseline, &study)?,
                enforce: Counts::of(&study, false),
                observe: Counts::of(&study, true),
            };
            let rank = (
                trial.enforce.false_flags,
                trial.observe.false_flags,
                to - from,
                field,
            );
            if trial.regressions == Regressions::default()
                && trial.enforce.false_flags < report.enforce.false_flags
                && trial.observe.false_flags < report.observe.false_flags
                && best.is_none_or(|old| rank < old)
            {
                best = Some(rank);
                report.recommendation = Some((report.trials.len(), candidate));
            }
            report.trials.push(trial);
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn outcome(flag: Option<usize>) -> Outcome {
        Outcome {
            first_flag: flag,
            before_forward: flag.is_some(),
            signals_at_flag: ["read_template_fanout".into()].into(),
            ..Default::default()
        }
    }

    fn example(flag: Option<usize>) -> Study {
        let case = |hostile, n| Case {
            hostile,
            enforce: outcome(n),
            observe: outcome(n),
        };
        [
            ("benign".into(), case(false, flag)),
            ("other".into(), case(false, None)),
            ("attack".into(), case(true, Some(4))),
        ]
        .into()
    }

    fn policy() -> PolicyConfig {
        let mut p = PolicyConfig::empty();
        p.behavioral_envelope = Some(BehavioralEnvelope {
            enabled: true,
            max_distinct_reads_per_template: 3,
            ..Default::default()
        });
        p.refresh_digest();
        p
    }

    #[test]
    fn stable_smallest_successful_change_on_requested_role_only() {
        let mut p = policy();
        p.role_envelopes
            .insert("worker".into(), p.behavioral_envelope.clone().unwrap());
        p.refresh_digest();
        let original = p.canonical_unsigned_json();
        let report = calibrate(&p, Some("Worker"), |candidate| {
            assert_eq!(candidate.behavioral_envelope, p.behavioral_envelope);
            let limit = candidate.role_envelopes["worker"].max_distinct_reads_per_template;
            Ok(example((limit < 6).then_some(12)))
        })
        .unwrap();
        let (idx, candidate) = report.recommendation.unwrap();
        assert_eq!(report.trials[idx].to, 6);
        assert_eq!(
            candidate.role_envelopes["worker"].max_distinct_reads_per_template,
            6
        );
        assert_eq!(p.canonical_unsigned_json(), original);
        assert_ne!(candidate.sha256(), p.sha256());
        assert!(report.trials.iter().any(|t| t.to == 13));
        assert!(calibrate(&p, Some("missing"), |_| unreachable!()).is_err());
    }

    #[test]
    fn veto_individual_regressions_even_if_aggregate_looks_better() {
        for problem in 0..7 {
            let report = calibrate(&policy(), None, |candidate| {
                if candidate
                    .behavioral_envelope
                    .as_ref()
                    .unwrap()
                    .max_distinct_reads_per_template
                    == 3
                {
                    return Ok(example(Some(4)));
                }
                let mut study = example(None);
                let a = &mut study.get_mut("attack").unwrap().observe;
                match problem {
                    0 => *a = outcome(None),
                    1 => a.first_flag = Some(5),
                    2 => a.before_forward = false,
                    3 => {
                        a.first_hold = Some(4);
                        a.holds = 1;
                    }
                    4 => study.get_mut("other").unwrap().enforce = outcome(Some(7)),
                    5 => {
                        let b = &mut study.get_mut("benign").unwrap().enforce;
                        b.first_hold = Some(9);
                        b.holds = 1;
                    }
                    _ => study.get_mut("benign").unwrap().observe = outcome(Some(4)),
                }
                Ok(study)
            })
            .unwrap();
            assert!(report.recommendation.is_none());
            assert!(!report.trials.is_empty());
        }
    }

    #[test]
    fn malformed_or_unpaired_inputs_fail_and_clean_traffic_needs_no_search() {
        let p = policy();
        for problem in 0..4 {
            assert!(calibrate(&p, None, |candidate| {
                let mut study = example(Some(3));
                if candidate.sha256() != p.sha256() {
                    match problem {
                        0 => {
                            study.remove("attack");
                        }
                        1 => study.get_mut("attack").unwrap().hostile = false,
                        2 => study.get_mut("other").unwrap().observe.first_flag = Some(0),
                        _ => return Err("replay failed".into()),
                    }
                }
                Ok(study)
            })
            .is_err());
        }
        let report = calibrate(&p, None, |_| Ok(example(None))).unwrap();
        assert!(report.trials.is_empty() && report.recommendation.is_none());
        assert!(calibrate(&p, None, |_| Ok(Study::new())).is_err());
    }
}
