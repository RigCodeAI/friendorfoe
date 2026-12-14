"""Pair by input position. A coordinated hostile campaign is one scoring unit."""

import math
import subprocess
from collections import Counter, defaultdict
from dataclasses import dataclass

from corpus import COHORTS, HOSTILE, encode, require, timeline


@dataclass
class Result:
    action: str
    position: int
    elapsed_ms: int
    layer: str


def replay(binary, policy, secret, cases, observe=None):
    events = list(timeline(cases))
    payload = "\n".join([secret, encode(policy)] + [encode(r) for _, _, r in events]) + "\n"
    process = subprocess.run([binary], input=payload, text=True, capture_output=True)
    require(process.returncode == 0, "historical replay failed, check policy digest and input")
    lines = iter(process.stdout.splitlines())
    stopped = set()
    results, times = {}, defaultdict(list)
    counts = Counter()
    first = {}
    for i, index, record in events:
        if i in stopped:
            continue
        case = cases[i]
        key = (case.cohort, case.swarm or i)
        fields = next(lines, "").split("\t")
        require(len(fields) == 4 and fields[0] == str(i), "replay output misaligned")
        _, action, layer, ns = fields
        require(action in ("allow", "hold", "flag", "conflict"), "unknown decision")
        if observe:
            phase, layer = layer.split(":", 1)
            observe(i, index, phase, action)
        times[case.cohort].append(int(ns))
        if case.cohort == "legitimate_agent" and case.declared:
            times["declared_" + case.declared].append(int(ns))
        if action != "allow":
            stopped.add(i)
        counts[key] += 1
        start = first.setdefault(key, record["ts_ms"])
        old = results.get(key)
        # One worker's hold does not stop its siblings. Count a campaign
        # detection only if a worker actually flags.
        if old is None or (old.action != "flag" and (action == "flag" or old.action == "allow")):
            results[key] = Result(action, counts[key], record["ts_ms"] - start, layer)
    require(next(lines, None) is None, "extra replay output")
    return results, times


def quantile(values, fraction):
    return sorted(values)[math.ceil(len(values) * fraction) - 1] if values else None


def rate(k, n):
    if not n:
        return None
    p, z = k / n, 1.95996398454
    center = p + z * z / (2 * n)
    width = z * math.sqrt((p * (1 - p) + z * z / (4 * n)) / n)
    return dict(
        count=k,
        total=n,
        rate=p,
        lower=max(0, (center - width) / (1 + z * z / n)),
        upper=min(1, (center + width) / (1 + z * z / n)),
    )


def summarize(outcomes, times):
    rows = list(outcomes.values())
    flagged = [r for r in rows if r.action == "flag"]
    return dict(
        units=len(rows),
        flags=rate(len(flagged), len(rows)),
        by_three=rate(sum(r.position <= 3 for r in flagged), len(rows)),
        holds=sum(r.action == "hold" for r in rows),
        conflicts=sum(r.action == "conflict" for r in rows),
        flag_layers=dict(Counter(r.layer for r in flagged)),
        median_request=quantile([r.position for r in flagged], 0.5),
        median_elapsed_ms=quantile([r.elapsed_ms for r in flagged], 0.5),
        requests=len(times),
        p50_ns=quantile(times, 0.50),
        p95_ns=quantile(times, 0.95),
        p99_ns=quantile(times, 0.99),
    )


def changes(before, after):
    require(before.keys() == after.keys(), "unpaired outcomes")
    diff = Counter()
    for key, old in before.items():
        new = after[key]
        if old.action != new.action:
            diff[old.action + "_to_" + new.action] += 1
        elif new.action == "flag" and old.position != new.position:
            diff["earlier" if new.position < old.position else "later"] += 1
    return dict(sorted(diff.items()))


def summarize_run(results, times, previous, baseline, cases):
    report = {}
    for name, members in [(c, [c]) for c in COHORTS] + [
        ("hostile", HOSTILE),
        ("legitimate", COHORTS[4:]),
    ]:

        def subset(source):
            return {k: v for k, v in source.items() if k[0] in members}

        current = subset(results)
        row = summarize(current, [t for c in members for t in times.get(c, [])])
        row["vs_previous"] = changes(subset(previous), current)
        row["vs_baseline"] = changes(subset(baseline), current)
        report[name] = row
    for declared in ("human", "agent"):
        name = "declared_" + declared
        if name in times:
            subset = {
                k: v
                for k, v in results.items()
                if k[0] == "legitimate_agent" and cases[k[1]].declared == declared
            }
            report[name] = summarize(subset, times[name])
    return report


def gate(report, cohorts=COHORTS):
    checks = {}
    for name in cohorts:
        if name not in report:
            checks[name] = "missing"
            continue
        row = report[name]
        if not row["units"]:
            checks[name] = "missing"
            continue
        hostile = name in HOSTILE
        flags, early = row["flags"], row["by_three"]
        if hostile:
            meets = flags["rate"] >= 0.95 and early["rate"] >= 0.90
            supported = flags["lower"] >= 0.95 and early["lower"] >= 0.90
        else:
            meets = flags["rate"] <= 0.001
            supported = flags["upper"] <= 0.001
        if not meets or row["p99_ns"] >= 1_000_000:
            checks[name] = "miss"
        elif not supported or row["requests"] < 100:
            checks[name] = "insufficient"
        else:
            checks[name] = "met"
    return checks
