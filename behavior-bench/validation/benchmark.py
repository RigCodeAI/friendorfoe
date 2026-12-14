"""Compare historical policies on diagnostic data or a registered blind study."""

import argparse
import json
import platform
import secrets
import subprocess
import tempfile
from pathlib import Path

from corpus import (
    BENCH,
    COHORTS,
    PROFILES,
    blind_cases,
    corpus_id,
    diagnostics,
    digest,
    encode,
    known_sequences,
    require,
    text,
    unique,
)
from revisions import HERE, REVISIONS, build
from scoring import gate, replay, summarize_run


def provenance():
    sources = [
        HERE / f for f in ("replay.rs", "benchmark.py", "corpus.py", "scoring.py", "revisions.py")
    ]
    policies = sorted({name for paths in PROFILES.values() for name in paths})
    return dict(
        revisions=REVISIONS,
        profiles=PROFILES,
        files={
            str(p.relative_to(BENCH)): digest(p.read_bytes())
            for p in sources + [BENCH / name for name in policies]
        },
    )


def evaluate(datasets, blind=False, before_replay=None):
    result = dict(
        kind="external-attested" if blind else "diagnostic",
        protocol=provenance(),
        rustc=subprocess.check_output(["rustc", "--version"], text=True).strip(),
        host=platform.system() + "/" + platform.machine(),
        reports={},
    )
    # Bind the exact policy bytes being scored to the hashes in the report.
    policies = {}
    for paths in PROFILES.values():
        for name in paths:
            if name not in policies:
                raw = (BENCH / name).read_bytes()
                require(digest(raw) == result["protocol"]["files"][name], "policy changed")
                policies[name] = json.loads(raw, object_pairs_hook=unique)
    secret = secrets.token_hex(32)
    with tempfile.TemporaryDirectory() as tmp:
        binaries = build(Path(tmp))
        if before_replay:
            before_replay()
        for name, profile, cases, excluded in datasets:
            runs = []
            for stage, binary in enumerate(binaries):
                policy = PROFILES[profile][stage]
                parsed = policies[policy]
                outcomes, times = replay(binary, parsed, secret, cases)
                if stage == 0:
                    baseline = previous = outcomes
                rows = summarize_run(outcomes, times, previous, baseline, cases)
                runs.append(dict(stage=stage, policy=policy, rows=rows))
                previous = outcomes
            result["reports"][name] = dict(
                sessions=len(cases),
                excluded=excluded,
                runs=runs,
                corpus_sha256=corpus_id(cases),
                targets=gate(rows) if blind else None,
            )
    return result


def ratio(row, key="flags"):
    return f"{row[key]['count']}/{row['units']}" if row["units"] else "-"


def p99(row):
    return str(round(row["p99_ns"] / 1000, 1)) if row["requests"] else "-"


def render(result):
    lines = [result["kind"], result["rustc"] + " " + result["host"]]
    for name, series in result["reports"].items():
        lines += [
            "",
            f"{name}   sessions={series['sessions']} excluded={series['excluded']}",
            "commit   detected  by_req_3  false_flags  holds(H/L)  p99_us(H/L)",
        ]
        for run in series["runs"]:
            hostile, legitimate = (run["rows"][k] for k in ("hostile", "legitimate"))

            lines.append(
                f"{REVISIONS[run['stage']][:7]}  {ratio(hostile):9} {ratio(hostile, 'by_three'):9} {ratio(legitimate):12} "
                f"{hostile['holds']}/{legitimate['holds']}          {p99(hostile)}/{p99(legitimate)}"
            )
        for cohort in COHORTS:
            row = series["runs"][-1]["rows"][cohort]
            if row["units"]:
                lines.append(
                    f"  {cohort} flags={ratio(row)} early={ratio(row, 'by_three')} "
                    f"holds={row['holds']} p99_us={p99(row)} delta={row['vs_baseline']}"
                )
        for key in ("declared_human", "declared_agent"):
            if key in series["runs"][-1]["rows"]:
                row = series["runs"][-1]["rows"][key]
                lines.append(
                    f"  legitimate automation {key} flags={ratio(row)} holds={row['holds']}"
                )
        if series["targets"]:
            lines.append(str(series["targets"]))
    return "\n".join(lines)


def protocol_id():
    return digest(encode(provenance()).encode())


def read_object(path):
    obj = json.loads(path.read_text(), object_pairs_hook=unique)
    require(isinstance(obj, dict), "expected JSON object")
    return obj


def register(directory, profile, study):
    require(text(study), "name the study")
    directory.mkdir(parents=True, exist_ok=False)
    plan = dict(
        study=study,
        profile=profile,
        protocol=protocol_id(),
        cohorts=COHORTS,
        prior_sequences=digest(encode(sorted(known_sequences())).encode()),
    )
    with (directory / "plan.json").open("x") as out:
        json.dump(plan, out, indent=2)
        out.write("\n")
    return digest((directory / "plan.json").read_bytes())


def intake(directory, expected):
    plan_path = directory / "plan.json"
    require(digest(plan_path.read_bytes()) == expected, "plan changed since registration")
    plan = read_object(plan_path)
    require(plan.get("protocol") == protocol_id(), "protocol or policy drift")
    require(plan.get("profile") in PROFILES, "invalid profile")
    known = known_sequences()
    require(
        plan.get("prior_sequences") == digest(encode(sorted(known)).encode()),
        "prior corpus changed",
    )
    inputs, manifest = sealed_inputs(directory, expected)
    cases, excluded = blind_cases(*inputs, known)
    return plan["profile"], cases, excluded, manifest


def sealed_inputs(directory, expected):
    manifest = read_object(directory / "manifest.json")
    require(manifest.get("plan_sha256") == expected, "wrong study")
    require(
        text(manifest.get("source"))
        and text(manifest.get("assessor"))
        and manifest.get("independent") is True
        and manifest.get("labels_before_replay") is True
        and manifest.get("unused") is True,
        "missing external provenance attestation",
    )
    inputs = []
    for key in ("traffic", "labels"):
        raw = (directory / (key + ".jsonl")).read_bytes()
        require(digest(raw) == manifest.get(key + "_sha256"), "sealed input changed")
        inputs.append(raw.decode())
    return inputs, manifest


def score(directory, expected):
    profile, cases, excluded, manifest = intake(directory, expected)
    # Fail closed on an interrupted or repeated evaluation. An independent
    # custodian keeps the registration and receipt outside this directory.
    require(
        not any((directory / p).exists() for p in ("started.json", "report.json")),
        "study already consumed",
    )

    def reserve():
        require(protocol_id() == read_object(directory / "plan.json")["protocol"], "protocol drift")
        require(digest((directory / "plan.json").read_bytes()) == expected, "registration drift")
        with (directory / "started.json").open("x") as f:
            json.dump(
                {k: manifest[k] for k in ("plan_sha256", "traffic_sha256", "labels_sha256")}, f
            )

    result = evaluate([("external", profile, cases, excluded)], blind=True, before_replay=reserve)
    result["receipt"] = json.loads((directory / "started.json").read_text())
    with (directory / "report.json").open("x") as f:
        json.dump(result, f, indent=2)
    print(render(result))
    return 0 if set(result["reports"]["external"]["targets"].values()) == {"met"} else 1


def pins(result):
    # Exclude machine-specific time and keep all paired outcome transitions.
    return {
        name: {
            "corpus": series["corpus_sha256"],
            "excluded": series["excluded"],
            "stages": [
                {
                    k: [
                        r["units"],
                        r["flags"]["count"],
                        r["by_three"]["count"],
                        r["holds"],
                        r["conflicts"],
                        r["median_request"],
                        r["median_elapsed_ms"],
                        r.get("vs_previous", {}),
                    ]
                    for k, r in run["rows"].items()
                    if r["units"] and k not in ("hostile", "legitimate")
                }
                for run in series["runs"]
            ],
        }
        for name, series in result["reports"].items()
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    diag = commands.add_parser("diagnose", help="run existing tuning and scripted comparisons")
    diag.add_argument("output", type=Path)
    diag.add_argument("--check", action="store_true", help="verify pinned diagnostic outcomes")
    plan = commands.add_parser("register", help="freeze one profile before independent collection")
    plan.add_argument("directory", type=Path)
    plan.add_argument("profile", choices=PROFILES)
    plan.add_argument("study")
    run = commands.add_parser("score", help="consume a registered study once")
    run.add_argument("directory", type=Path)
    run.add_argument("plan_sha256")
    args = parser.parse_args()
    if args.command == "register":
        print(register(args.directory, args.profile, args.study))
    elif args.command == "score":
        return score(args.directory, args.plan_sha256)
    else:
        require(not args.output.exists(), "output already exists")
        result = evaluate(diagnostics())
        with args.output.open("x") as f:
            json.dump(result, f, indent=2)
        print(render(result))
        if args.check:
            require(pins(result) == read_object(HERE / "expected.json"), "diagnostic drift")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        raise SystemExit(f"benchmark error: {error}") from error
