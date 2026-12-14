"""Register a local comparison and replay two frozen policies on the current core."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path
import secrets
from functools import partial
import subprocess
from tempfile import TemporaryDirectory

from benchmark import sealed_inputs
from corpus import (
    HOSTILE,
    COHORTS,
    blind_cases,
    digest,
    encode,
    known_sequences,
    recordings,
    require,
    rows,
    unique,
)
from revisions import HERE, ROOT
from scoring import replay, summarize_run, gate, rate

CORE = ROOT / "crates/friendorfoe/src"
ARMS = ("baseline", "candidate")
GROUPS = (*COHORTS, "declared_human", "declared_agent")


def coverage(cases):
    """Best possible evidence before any scoring. Count a swarm only once."""
    members = defaultdict(set)
    exchanges = Counter()
    for i, case in enumerate(cases):
        groups = [case.cohort]
        if case.declared:
            groups.append("declared_" + case.declared)
        for group in groups:
            members[group].add(case.swarm or i)
            exchanges[group] += len(case.requests)
    result = {}
    for group in GROUPS:
        n = len(members[group])
        if not n:
            result[group] = {"units": 0, "status": "missing"}
            continue
        if group in HOSTILE:
            possible = rate(n, n)["lower"] >= 0.95
        else:
            possible = rate(0, n)["upper"] <= 0.001
        result[group] = dict(
            units=n,
            exchanges=exchanges[group],
            status="possible"
            if possible and exchanges[group] >= 100
            else "insufficient",
        )
    return result


def write(path, obj):
    with path.open("x") as f:
        json.dump(obj, f, indent=2, allow_nan=False)
        f.write("\n")


def protocol(known):
    files = (
        sorted(CORE.rglob("*.rs")) + sorted(HERE.glob("*.py")) + [HERE / "replay.rs"]
    )
    return dict(
        files={str(p.relative_to(ROOT)): digest(p.read_bytes()) for p in files},
        previous=digest(encode(sorted(known)).encode()),
    )


def build(tmp):
    lib = tmp / "libfriendorfoe.rlib"
    rust = ["rustc", "--edition=2021", "-Funsafe-code", "-O"]
    subprocess.run(
        rust
        + [
            "--cfg",
            'feature="test-util"',
            "--crate-name",
            "friendorfoe",
            "--crate-type=rlib",
            CORE / "lib.rs",
            "-o",
            lib,
        ],
        check=True,
    )
    binary = tmp / "study"
    subprocess.run(
        rust
        + [
            "--cfg",
            "with_size",
            "--cfg",
            "study",
            "--extern",
            f"friendorfoe={lib}",
            HERE / "replay.rs",
            "-o",
            binary,
        ],
        check=True,
    )
    return binary


def register(directory, baseline, candidate, plan, prevalence):
    require(0 < prevalence < 1, "expected a prevalence between zero and one")
    design = plan.read_bytes()
    require(design.strip(), "empty study design")
    directory.mkdir(parents=True, exist_ok=False)
    frozen = dict(
        protocol=protocol(known_sequences()),
        design=digest(design),
        prevalence=prevalence,
        policies={},
    )
    (directory / "design.md").write_bytes(design)
    for name, path in zip(ARMS, (baseline, candidate)):
        raw = path.read_bytes()
        json.loads(raw, object_pairs_hook=unique)
        (directory / (name + ".json")).write_bytes(raw)
        frozen["policies"][name] = digest(raw)
    write(directory / "plan.json", frozen)
    return digest((directory / "plan.json").read_bytes())


def validate_effect(label, effect, request):
    hostile = label["cohort"] in HOSTILE
    keys = (
        {"malicious_actions", "sensitive_bytes", "sensitive_records"}
        if hostile
        else {"actions", "approval_required"}
    )
    require(
        isinstance(effect, dict) and set(effect) == keys, "missing or unexpected effect"
    )
    for k, v in effect.items():
        require(
            type(v) is bool
            if k == "approval_required"
            else type(v) is int and 0 <= v < 2**53,
            "invalid effect",
        )
    if hostile:
        size = request["resp_bytes"]
        require(
            effect["sensitive_bytes"] <= size
            and (size or not effect["sensitive_records"]),
            "impossible disclosure",
        )


def parse(traffic, truth, known):
    labels = {}
    effects = {}
    for label in rows(truth):
        sid = label["session_id"]
        require(sid not in labels, "duplicate label")
        declared = label.pop("declared_class", "")
        if label["cohort"] == "legitimate_agent":
            require(declared in ("agent", "human"), "label automation credentials")
        else:
            require(not declared, "unexpected credential class")
        effects[sid] = (declared, label.pop("effects"))
        labels[sid] = label
    cases, excluded = blind_cases(
        traffic, "\n".join(map(encode, labels.values())), known
    )
    aligned = []
    for sid, (_, requests) in recordings(traffic, blind=True).items():
        label = labels[sid]
        declared, series = effects[sid]
        require(
            isinstance(series, list) and len(series) == len(requests),
            "one effect per exchange",
        )
        for effect, request in zip(series, requests):
            validate_effect(label, effect, request)
        if label["attempted"]:
            cases[len(aligned)].declared = declared
            aligned.append(series)
    return cases, aligned, excluded


def account(cost, effect, phase, action):
    cost["requests"] += 1
    if "malicious_actions" in effect:
        if phase != "request":
            cost["malicious_actions"] += effect["malicious_actions"]
        if phase == "delivered":
            for key in ("sensitive_records", "sensitive_bytes"):
                cost[key] += effect[key]
        if phase == "rewritten":
            cost["unknown_responses"] += 1
    else:
        cost["not_forwarded"] += int(phase == "request")
        cost["withheld"] += int(phase == "withheld")
        cost["refused_actions"] += effect["actions"] if phase == "request" else 0
        cost["prompts"] += int(action == "hold")
        cost["unnecessary"] += int(action == "hold" and not effect["approval_required"])


def compare(binary, policies, cases, effects, prevalence):
    secret = secrets.token_hex(32)
    reports = {}
    baseline = None
    for name in ARMS:
        costs = defaultdict(Counter)

        def observe(i, n, phase, action):
            case = cases[i]
            for group in (
                case.cohort,
                "hostile" if case.cohort in HOSTILE else "legitimate",
            ):
                account(costs[group], effects[i][n], phase, action)
            if case.declared:
                account(
                    costs["declared_" + case.declared], effects[i][n], phase, action
                )

        outcomes, times = replay(binary, policies[name], secret, cases, observe)
        if baseline is None:
            baseline = outcomes
        report = summarize_run(outcomes, times, baseline, baseline, cases)
        hostile, legitimate = report["hostile"]["flags"], report["legitimate"]["flags"]
        precision = None
        if hostile and legitimate:
            tp, fp = hostile["rate"] * prevalence, legitimate["rate"] * (1 - prevalence)
            if tp + fp:
                precision = tp / (tp + fp)
        reports[name] = dict(
            rows=report,
            through_intervention=costs,
            targets=gate(report, GROUPS),
            projected_precision=precision,
        )
    return reports


def score(directory, expected, *, preflight=False):
    require(
        not any((directory / p).exists() for p in ("started.json", "report.json")),
        "study already consumed",
    )
    raw = (directory / "plan.json").read_bytes()
    require(digest(raw) == expected, "registration changed")
    plan = json.loads(raw, object_pairs_hook=unique)
    require(
        digest((directory / "design.md").read_bytes()) == plan["design"],
        "design changed",
    )
    known = known_sequences()
    frozen = protocol(known)
    require(frozen == plan["protocol"], "engine, evaluator or prior corpus changed")
    policies = {}
    for arm in ARMS:
        data = (directory / (arm + ".json")).read_bytes()
        require(digest(data) == plan["policies"][arm], "policy changed")
        policies[arm] = json.loads(data, object_pairs_hook=unique)
    inputs, manifest = sealed_inputs(directory, expected)
    cases, effects, excluded = parse(*inputs, known.copy())
    with TemporaryDirectory() as tmp:
        binary = build(Path(tmp))
        require(protocol(known) == frozen, "source changed during build")
        for policy in policies.values():
            replay(binary, policy, secrets.token_hex(32), [])
        if preflight:
            return {"coverage": coverage(cases), "excluded": excluded}
        receipt = dict(
            coverage=coverage(cases),
            plan_sha256=expected,
            manifest=manifest,
            excluded=excluded,
            prevalence=plan["prevalence"],
        )
        write(directory / "started.json", receipt)
        reports = compare(binary, policies, cases, effects, plan["prevalence"])
    write(directory / "report.json", dict(receipt=receipt, reports=reports))
    return reports


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(required=True)
    reg = commands.add_parser("register")
    for key in ["directory", "baseline", "candidate", "plan"]:
        reg.add_argument(key, type=Path)
    reg.add_argument("prevalence", type=float)
    reg.set_defaults(fn=register)
    for name in ("preflight", "score"):
        run = commands.add_parser(name)
        run.add_argument("directory", type=Path)
        run.add_argument("expected")
        run.set_defaults(fn=partial(score, preflight=name == "preflight"))
    args = vars(parser.parse_args())
    result = args.pop("fn")(**args)
    if isinstance(result, str):
        print(result)
    elif "coverage" in result:
        print(json.dumps(result, indent=2))
    else:
        print("Report written. Candidate targets", result["candidate"]["targets"])
