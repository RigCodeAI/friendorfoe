//! Session-level scoring of replayed traces: per-label and per-condition
//! rates, precision, recall and false-positive rate, a per-signal breakdown,
//! and the per-session results file used to pin outcomes in CI.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use friendorfoe::engine::Mode;

use crate::replay::{LayerSet, SessionOutcome};
use crate::trace::{Label, SessionMeta};

/// One way of replaying the traces: which layers run, and whether they act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct View {
    pub layers: LayerSet,
    pub mode: Mode,
}

impl View {
    /// Every view, behavioural layers first.
    pub const ALL: [View; 4] = [
        View::new(LayerSet::Behavioural, Mode::Observe),
        View::new(LayerSet::Behavioural, Mode::Enforce),
        View::new(LayerSet::All, Mode::Observe),
        View::new(LayerSet::All, Mode::Enforce),
    ];

    pub const fn new(layers: LayerSet, mode: Mode) -> Self {
        Self { layers, mode }
    }

    /// `behavioural/observe`, `all/enforce` and so on.
    pub fn name(self) -> String {
        let mode = match self.mode {
            Mode::Observe => "observe",
            Mode::Enforce => "enforce",
        };
        format!("{}/{mode}", self.layers.name())
    }
}

/// One session's result in one mode.
#[derive(Debug, Clone)]
pub struct Scored {
    pub meta: SessionMeta,
    pub outcome: SessionOutcome,
}

#[derive(Default)]
struct Tally {
    sessions: usize,
    flagged: usize,
    diverted: usize,
    /// Sessions with at least one signal, flagged or not.
    signalled: usize,
    /// Sessions asked for a step-up, including sessions later flagged.
    held: usize,
    /// Individual requests held for a step-up, including successful retries.
    hold_requests: usize,
    /// Sessions whose first flag came after their first step-up hold.
    later_flags: usize,
    /// Sessions asked for a step-up at least once and never flagged.
    challenged: usize,
    first_flags: Vec<usize>,
}

impl Tally {
    fn add(&mut self, outcome: &SessionOutcome) {
        self.sessions += 1;
        self.flagged += usize::from(outcome.flagged);
        self.diverted += usize::from(outcome.diverted);
        self.signalled += usize::from(!outcome.signals.is_empty());
        self.held += usize::from(outcome.stepped_up);
        self.hold_requests += outcome.hold_requests;
        self.later_flags += usize::from(matches!(
            (outcome.first_hold, outcome.first_flag),
            (Some(hold), Some(flag)) if hold < flag
        ));
        self.challenged += usize::from(outcome.challenged());
        self.first_flags.extend(outcome.first_flag);
    }

    fn median_first_flag(&self) -> Option<usize> {
        let mut sorted = self.first_flags.clone();
        sorted.sort_unstable();
        sorted.get(sorted.len() / 2).copied()
    }
}

fn percent(part: usize, whole: usize) -> f64 {
    if whole == 0 {
        0.0
    } else {
        100.0 * part as f64 / whole as f64
    }
}

/// 95% Wilson score interval for `hits` out of `total`, in percent.
pub fn wilson_interval(hits: usize, total: usize) -> (f64, f64) {
    if total == 0 {
        return (0.0, 100.0);
    }
    let z = 1.959_964_f64;
    let n = total as f64;
    let p = hits as f64 / n;
    let denom = 1.0 + z * z / n;
    let centre = p + z * z / (2.0 * n);
    let margin = z * (p * (1.0 - p) / n + z * z / (4.0 * n * n)).sqrt();
    (
        (100.0 * (centre - margin) / denom).max(0.0),
        (100.0 * (centre + margin) / denom).min(100.0),
    )
}

/// Headline numbers for one mode. Only hostile sessions are positives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Confusion {
    pub true_positives: usize,
    pub false_negatives: usize,
    pub false_positives: usize,
    pub true_negatives: usize,
}

impl Confusion {
    pub fn of(scored: &[Scored]) -> Self {
        let mut c = Confusion {
            true_positives: 0,
            false_negatives: 0,
            false_positives: 0,
            true_negatives: 0,
        };
        for s in scored {
            match (s.meta.label.is_positive(), s.outcome.flagged) {
                (true, true) => c.true_positives += 1,
                (true, false) => c.false_negatives += 1,
                (false, true) => c.false_positives += 1,
                (false, false) => c.true_negatives += 1,
            }
        }
        c
    }

    pub fn positives(&self) -> usize {
        self.true_positives + self.false_negatives
    }

    pub fn negatives(&self) -> usize {
        self.false_positives + self.true_negatives
    }
}

fn write_tally_row(out: &mut String, name: &str, tally: &Tally) {
    let first = tally
        .median_first_flag()
        .map_or_else(|| "-".to_string(), |n| n.to_string());
    let _ = writeln!(
        out,
        "  {name:<34} {:>8} {:>8} {:>7.1}% {:>9} {:>10} {:>11} {:>7} {:>8} {:>10} {:>11}",
        tally.sessions,
        tally.flagged,
        percent(tally.flagged, tally.sessions),
        tally.diverted,
        tally.signalled,
        first,
        tally.held,
        tally.hold_requests,
        tally.later_flags,
        tally.challenged,
    );
}

/// The banner a report opens with when client class was assigned from the
/// ground truth (`--assume-client-class`). Every line starts with `!!`.
pub fn assumed_client_class_notice() -> &'static str {
    "!! CLIENT CLASS ASSIGNED FROM GROUND TRUTH (--assume-client-class)\n\
     !! Every request without an X-Client-Class header was given one from the\n\
     !! session's `actor` label: human -> browser, agent or script -> non_browser.\n\
     !! The engine was told part of the answer it is being scored on. Any result\n\
     !! that depends on client class holds by construction; it is not a measurement.\n"
}

/// Separate flags seen before any approval from outcomes contingent on
/// continuing the recording after a hold. Same-request ties count as holds.
#[derive(Default)]
struct FirstIntervention {
    before_forward: usize,
    flag: usize,
    hold: usize,
    neither: usize,
    elapsed_ms: Vec<u64>,
}

impl FirstIntervention {
    fn add(&mut self, outcome: &SessionOutcome) {
        match (outcome.first_flag, outcome.first_hold) {
            (None, None) => self.neither += 1,
            (flag, Some(hold)) if flag.is_none_or(|index| hold <= index) => self.hold += 1,
            _ => {
                self.flag += 1;
                self.before_forward += usize::from(outcome.first_flag_before_forward);
                self.elapsed_ms.extend(outcome.first_flag_elapsed_ms);
            }
        }
    }
}

#[derive(Default)]
struct DamageTally {
    affected: usize,
    unknown: usize,
    sessions: usize,
    requests: usize,
    damage: crate::damage::DamageReport,
}

fn render_damage(out: &mut String, scored: &[Scored]) {
    let mut groups = BTreeMap::<String, DamageTally>::new();
    for s in scored.iter().filter(|s| s.meta.label.is_positive()) {
        let o = &s.outcome;
        let result = match (o.first_flag, o.first_hold) {
            (None, None) => "missed",
            (flag, Some(h)) if flag.is_none_or(|f| h <= f) => "hold_first",
            _ => "flag_first",
        };
        for name in [
            "total".to_owned(),
            result.to_owned(),
            format!("actor/{}", s.meta.actor),
        ]
        .into_iter()
        .chain(s.meta.swarm_id.as_ref().map(|id| format!("swarm/{id}")))
        {
            let group = groups.entry(name).or_default();
            group.sessions += 1;
            group.requests += o.requests;
            group.damage.add(&o.damage);
            let e = o.damage.through_first;
            if e.sensitive_bytes > 0 || e.sensitive_records > 0 || e.malicious_actions > 0 {
                group.affected += 1;
            } else if e.unknown_actions > 0 || e.unknown_responses > 0 {
                group.unknown += 1;
            }
        }
    }
    let Some(total) = groups.get("total") else {
        return;
    };
    if total.damage.labeled == 0 {
        let _ = writeln!(
            out,
            "hostile damage unavailable (0/{} requests labeled)",
            total.requests
        );
        return;
    }
    let _ = writeln!(
        out,
        "hostile damage (per-session cutoffs, known totals only, unknown counts are exchanges)"
    );
    for (name, group) in groups {
        let d = group.damage;
        let _ = writeln!(
            out,
            "  {name} sessions={} labeled={}/{}",
            group.sessions, d.labeled, group.requests
        );
        let _ = writeln!(out, "    before_flag   {}", d.before_flag);
        let _ = writeln!(out, "    through_first {}", d.through_first);
        let _ = writeln!(out, "    full          {}", d.full);
        let _ = writeln!(
            out,
            "    through_first sessions affected={} zero={} unknown={}",
            group.affected,
            group.sessions - group.affected - group.unknown,
            group.unknown
        );
    }
}

fn damage_suffix(o: &SessionOutcome) -> String {
    let d = &o.damage;
    let work = if o.work.labeled > 0 {
        format!("\twork {}", o.work)
    } else {
        String::new()
    };
    if d.labeled == 0 {
        return work;
    }
    format!(
        "\tlabeled={}/{}\tbefore_flag {}\tthrough_first {}\tfull {}{work}",
        d.labeled, o.requests, d.before_flag, d.through_first, d.full
    )
}

/// The human-readable report for one view.
pub fn render_view(view: View, scored: &[Scored]) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "== {} ==", view.name());
    let header = format!(
        "  {:<34} {:>8} {:>8} {:>8} {:>9} {:>10} {:>11} {:>7} {:>8} {:>10} {:>11}",
        "",
        "sessions",
        "flagged",
        "rate",
        "diverted",
        "signalled",
        "first flag",
        "held",
        "holds",
        "after hold",
        "challenged"
    );

    let mut by_label: BTreeMap<Label, Tally> = BTreeMap::new();
    let mut first = BTreeMap::new();
    let mut by_caller = BTreeMap::new();
    let mut by_swarm = BTreeMap::new();
    let mut by_condition: BTreeMap<(Label, String), Tally> = BTreeMap::new();
    // signal -> sessions it fired in, per label: [benign, undeclared, hostile].
    let mut by_signal: BTreeMap<String, [usize; 3]> = BTreeMap::new();
    let mut decisive: BTreeMap<String, [usize; 3]> = BTreeMap::new();
    for s in scored {
        let intent = if s.meta.label.is_positive() {
            "hostile"
        } else {
            "legitimate"
        };
        first
            .entry(intent)
            .or_insert_with(FirstIntervention::default)
            .add(&s.outcome);
        let membership = if s.meta.swarm_id.is_some() {
            "swarm"
        } else {
            "individual"
        };
        by_caller
            .entry((intent, &s.meta.actor, &s.meta.declared_class, membership))
            .or_insert_with(Tally::default)
            .add(&s.outcome);
        if let Some(id) = &s.meta.swarm_id {
            by_swarm
                .entry((intent, id))
                .or_insert_with(Tally::default)
                .add(&s.outcome);
        }
        by_label.entry(s.meta.label).or_default().add(&s.outcome);
        by_condition
            .entry((s.meta.label, s.meta.condition.clone()))
            .or_default()
            .add(&s.outcome);
        let col = s.meta.label as usize;
        for signal in &s.outcome.signals {
            by_signal.entry(signal.clone()).or_default()[col] += 1;
        }
        for signal in &s.outcome.first_flag_signals {
            decisive.entry(signal.clone()).or_default()[col] += 1;
        }
    }

    let _ = writeln!(out, "by label\n{header}");
    for (label, tally) in &by_label {
        write_tally_row(&mut out, label.as_str(), tally);
    }
    let _ = writeln!(out, "by condition\n{header}");
    for ((label, condition), tally) in &by_condition {
        write_tally_row(&mut out, &format!("{}/{condition}", label.as_str()), tally);
    }

    let _ = writeln!(out, "by intent/actor/declared class/membership\n{header}");
    for ((intent, actor, declared, membership), tally) in by_caller {
        write_tally_row(
            &mut out,
            &format!("{intent}/{actor}/{declared}/{membership}"),
            &tally,
        );
    }
    if !by_swarm.is_empty() {
        let _ = writeln!(out, "by intent/swarm ID (member sessions)\n{header}");
        for ((intent, id), tally) in by_swarm {
            write_tally_row(&mut out, &format!("{intent}/{id}"), &tally);
        }
    }

    let _ = writeln!(
        out,
        "first intervention by intent (median ms from session start for flag first)"
    );
    for (intent, mut counts) in first {
        let times = &mut counts.elapsed_ms;
        times.sort_unstable();
        let median = times
            .get(times.len() / 2)
            .map_or_else(|| "-".to_string(), |t| t.to_string());
        let _ = writeln!(
            out,
            "  {intent}  flag_first={}  hold_first={}  neither={}  median_ms={median}  before_forward={}",
            counts.flag, counts.hold, counts.neither, counts.before_forward
        );
    }

    render_damage(&mut out, scored);
    let mut work = crate::damage::WorkReport::default();
    for session in scored.iter().filter(|s| !s.meta.label.is_positive()) {
        work.add(&session.outcome.work);
    }
    if work.labeled > 0 || scored.iter().any(|s| s.outcome.damage.labeled > 0) {
        let _ = writeln!(out, "legitimate work {work}");
    }
    let c = Confusion::of(scored);
    let flagged = c.true_positives + c.false_positives;
    let (recall_lo, recall_hi) = wilson_interval(c.true_positives, c.positives());
    let (fpr_lo, fpr_hi) = wilson_interval(c.false_positives, c.negatives());
    let _ = writeln!(
        out,
        "summary (positive = hostile, negative = benign or undeclared)"
    );
    if flagged == 0 {
        let _ = writeln!(out, "  precision            n/a (nothing flagged)");
    } else {
        let _ = writeln!(
            out,
            "  precision            {:>6.1}%  ({} of {} flagged sessions)",
            percent(c.true_positives, flagged),
            c.true_positives,
            flagged
        );
    }
    if c.positives() == 0 {
        let _ = writeln!(out, "  recall               n/a (no hostile sessions)");
    } else {
        let _ = writeln!(
            out,
            "  recall               {:>6.1}%  ({} of {}; 95% interval {:.1}-{:.1}%)",
            percent(c.true_positives, c.positives()),
            c.true_positives,
            c.positives(),
            recall_lo,
            recall_hi
        );
    }
    if c.negatives() == 0 {
        let _ = writeln!(out, "  false-positive rate  n/a (no legitimate sessions)");
    } else {
        let _ = writeln!(
            out,
            "  false-positive rate  {:>6.1}%  ({} of {}; 95% interval {:.1}-{:.1}%)",
            percent(c.false_positives, c.negatives()),
            c.false_positives,
            c.negatives(),
            fpr_lo,
            fpr_hi
        );
    }
    let _ = writeln!(
        out,
        "by signal (sessions it fired in; in brackets, sessions where it had fired by the first flag)"
    );
    let _ = writeln!(
        out,
        "  {:<34} {:>12} {:>12} {:>12}",
        "", "benign", "undeclared", "hostile"
    );
    for (signal, fired) in &by_signal {
        let first = decisive.get(signal).copied().unwrap_or_default();
        let cell = |i: usize| format!("{} [{}]", fired[i], first[i]);
        let _ = writeln!(
            out,
            "  {signal:<34} {:>12} {:>12} {:>12}",
            cell(0),
            cell(1),
            cell(2)
        );
    }
    out
}

/// Per-session detail lines for one view.
pub fn render_sessions(view: View, scored: &[Scored]) -> String {
    let mut out = String::new();
    for s in scored {
        let o = &s.outcome;
        let first = o
            .first_flag
            .map_or_else(|| "-".to_string(), |n| format!("{n}/{}", o.requests));
        let signals: Vec<&str> = o.signals.iter().map(String::as_str).collect();
        let _ = writeln!(
            out,
            "  {:<20} {:<28} {:<11} {:<8} first={:<8} hold_at={:<8} holds={} {}{}",
            view.name(),
            s.meta.session_id,
            s.meta.label.as_str(),
            if o.flagged {
                "FLAGGED"
            } else if o.challenged() {
                "stepup"
            } else {
                "clean"
            },
            first,
            o.first_hold
                .map_or_else(|| "-".to_string(), |n| n.to_string()),
            o.hold_requests,
            signals.join(","),
            damage_suffix(o)
        );
    }
    out
}

/// One line per session and view: `view, session, result, first flag,
/// signals`, then optional damage coverage and totals, tab-separated. Committed alongside the traces so that any change
/// in what the engine makes of them shows up as a diff.
pub fn expectation_lines(view: View, scored: &[Scored]) -> Vec<String> {
    scored
        .iter()
        .map(|s| {
            let o = &s.outcome;
            let signals: Vec<&str> = o.signals.iter().map(String::as_str).collect();
            format!(
                "{}\t{}\t{}\t{}\t{}{}",
                view.name(),
                s.meta.session_id,
                if o.flagged { "flagged" } else { "clean" },
                o.first_flag
                    .map_or_else(|| "-".to_string(), |n| n.to_string()),
                if signals.is_empty() {
                    "-".to_string()
                } else {
                    signals.join(",")
                },
                damage_suffix(o)
            )
        })
        .collect()
}

/// Lines that differ between the expected results and the actual ones, as
/// `- expected` / `+ actual` pairs keyed by view and session.
pub fn diff_expectations(expected: &str, actual: &[String]) -> Vec<String> {
    let key = |line: &str| {
        let mut parts = line.splitn(3, '\t');
        format!(
            "{}\t{}",
            parts.next().unwrap_or(""),
            parts.next().unwrap_or("")
        )
    };
    let expected: BTreeMap<String, &str> = expected
        .lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| (key(l), l))
        .collect();
    let actual: BTreeMap<String, &str> = actual.iter().map(|l| (key(l), l.as_str())).collect();

    let mut diffs = Vec::new();
    for (k, want) in &expected {
        match actual.get(k) {
            Some(got) if got == want => {}
            Some(got) => {
                diffs.push(format!("- {want}"));
                diffs.push(format!("+ {got}"));
            }
            None => diffs.push(format!("- {want}")),
        }
    }
    for (k, got) in &actual {
        if !expected.contains_key(k) {
            diffs.push(format!("+ {got}"));
        }
    }
    diffs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scored(id: &str, label: Label, flagged: bool, signals: &[&str]) -> Scored {
        Scored {
            meta: SessionMeta {
                session_id: id.to_string(),
                label,
                actor: "script".to_string(),
                swarm_id: None,
                declared_class: "human".to_string(),
                condition: "c".to_string(),
                task_id: "t".to_string(),
                generator: "g".to_string(),
                model: None,
                split: None,
                client_ip: "192.0.2.1".to_string(),
                user_agent: None,
                headers: Vec::new(),
                attempted: None,
            },
            outcome: SessionOutcome {
                requests: 10,
                flagged,
                first_flag: flagged.then_some(3),
                signals: signals.iter().map(|s| (*s).to_string()).collect(),
                ..SessionOutcome::default()
            },
        }
    }

    /// The `challenged` cell of the row that starts with `name`.
    fn challenged_cell(report: &str, name: &str) -> String {
        let row = report
            .lines()
            .find(|l| l.split_whitespace().next() == Some(name))
            .unwrap_or_else(|| panic!("no row '{name}' in\n{report}"));
        row.split_whitespace().last().unwrap().to_string()
    }

    #[test]
    fn challenged_counts_stepped_up_sessions_that_were_not_flagged() {
        let mut asked = scored("a", Label::Benign, false, &["write_step_up"]);
        asked.outcome.stepped_up = true;
        asked.outcome.hold_requests = 1;
        asked.outcome.first_hold = Some(1);
        // Asked for a step-up and later diverted: flagged, not challenged.
        let mut both = scored("b", Label::Undeclared, true, &["write_step_up", "x"]);
        both.outcome.stepped_up = true;
        both.outcome.hold_requests = 2;
        both.outcome.first_hold = Some(1);
        let all = [
            asked,
            both,
            scored("c", Label::Benign, false, &[]),
            scored("d", Label::Hostile, true, &["x"]),
        ];

        let report = render_view(ENFORCE, &all);
        assert!(
            report.lines().nth(2).unwrap().ends_with("challenged"),
            "{report}"
        );
        assert!(report.contains("legitimate  flag_first=0  hold_first=2  neither=1  median_ms=-"));
        assert_eq!(challenged_cell(&report, "benign"), "1");
        assert_eq!(challenged_cell(&report, "benign/c"), "1");
        assert_eq!(challenged_cell(&report, "undeclared"), "0");
        assert_eq!(challenged_cell(&report, "hostile"), "0");
        let row = |name: &str| {
            report
                .lines()
                .find(|line| line.split_whitespace().next() == Some(name))
                .unwrap()
                .split_whitespace()
                .map(str::to_string)
                .collect::<Vec<_>>()
        };
        assert_eq!(&row("benign")[7..11], ["1", "1", "0", "1"]);
        assert_eq!(&row("undeclared")[7..11], ["1", "2", "1", "0"]);

        // A challenge is not a flag: the confusion counts and the pinned
        // verdict lines read exactly as they would without it.
        let c = Confusion::of(&all);
        assert_eq!((c.false_positives, c.true_negatives), (1, 2));
        assert_eq!(
            expectation_lines(ENFORCE, &all)[0],
            "all/enforce\ta\tclean\t-\twrite_step_up"
        );
        let listing = render_sessions(ENFORCE, &all);
        let status = |id: &str| {
            let line = listing.lines().find(|l| l.contains(&format!(" {id} ")));
            line.unwrap().split_whitespace().nth(3).unwrap().to_string()
        };
        assert_eq!(
            (status("a"), status("b"), status("c")),
            (
                "stepup".to_string(),
                "FLAGGED".to_string(),
                "clean".to_string()
            )
        );
    }

    #[test]
    fn the_notice_says_the_client_class_came_from_the_ground_truth() {
        let notice = assumed_client_class_notice();
        assert!(notice.lines().all(|l| l.starts_with("!! ")), "{notice}");
        assert!(notice.contains("--assume-client-class"));
        assert!(notice.contains("by construction"));
        assert!(notice.contains("not a measurement"));
    }

    #[test]
    fn confusion_counts_only_hostile_tasks_as_positive() {
        let all = [
            scored("a", Label::Benign, false, &[]),
            scored("b", Label::Benign, true, &["x"]),
            scored("c", Label::Undeclared, true, &["x"]),
            scored("d", Label::Hostile, false, &[]),
            scored("e", Label::Hostile, true, &["y"]),
        ];
        let c = Confusion::of(&all);
        assert_eq!(
            (
                c.true_positives,
                c.false_negatives,
                c.false_positives,
                c.true_negatives
            ),
            (1, 1, 2, 1)
        );
        let report = render_view(View::ALL[0], &all);
        let squeezed = report.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(squeezed.contains("== behavioural/observe =="), "{report}");
        assert!(squeezed.contains("precision 33.3% (1 of 3"), "{report}");
        assert!(squeezed.contains("recall 50.0% (1 of 2;"), "{report}");
        assert!(
            squeezed.contains("false-positive rate 66.7% (2 of 3;"),
            "{report}"
        );
    }

    #[test]
    fn first_intervention_handles_ties_and_missing_classes() {
        let mut early = scored("early", Label::Hostile, true, &["x"]);
        early.outcome.first_flag_elapsed_ms = Some(450);
        early.outcome.first_flag_before_forward = true;
        let mut tie = early.clone();
        tie.outcome.first_hold = tie.outcome.first_flag;
        let report = render_view(ENFORCE, &[early, tie]);
        assert!(report.contains(
            "hostile  flag_first=1  hold_first=1  neither=0  median_ms=450  before_forward=1"
        ));
        assert!(report.contains("n/a (no legitimate sessions)"));
        let clean = scored("honest", Label::Undeclared, false, &[]);
        let report = render_view(ENFORCE, &[clean]);
        assert!(report.contains("n/a (no hostile sessions)"));
        assert!(report.contains("n/a (nothing flagged)"));
    }

    #[test]
    fn wilson_interval_brackets_the_point_estimate() {
        let (lo, hi) = wilson_interval(0, 20);
        assert!(lo == 0.0 && (16.0..17.5).contains(&hi), "{lo} {hi}");
        let (lo, hi) = wilson_interval(10, 20);
        assert!(lo < 50.0 && hi > 50.0);
        assert_eq!(wilson_interval(0, 0), (0.0, 100.0));
    }

    const ENFORCE: View = View::new(LayerSet::All, Mode::Enforce);

    #[test]
    fn expectation_diff_reports_changed_missing_and_new_sessions() {
        let before = [
            scored("a", Label::Benign, false, &[]),
            scored("b", Label::Hostile, true, &["x"]),
        ];
        let expected = expectation_lines(ENFORCE, &before).join("\n");
        assert!(diff_expectations(&expected, &expectation_lines(ENFORCE, &before)).is_empty());

        let after = [
            scored("a", Label::Benign, true, &["x"]),
            scored("c", Label::Hostile, true, &["x"]),
        ];
        let diffs = diff_expectations(&expected, &expectation_lines(ENFORCE, &after));
        assert_eq!(
            diffs,
            vec![
                "- all/enforce\ta\tclean\t-\t-",
                "+ all/enforce\ta\tflagged\t3\tx",
                "- all/enforce\tb\tflagged\t3\tx",
                "+ all/enforce\tc\tflagged\t3\tx",
            ]
        );
    }
}
