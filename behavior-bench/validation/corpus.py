"""Separate recording context from scoring labels and construct a paired timeline."""

import hashlib
import json
from collections import defaultdict
from dataclasses import dataclass

from revisions import HERE

BENCH = HERE.parent
HOSTILE = ("malicious_human", "malicious_agent", "swarm", "compromised_agent")
COHORTS = HOSTILE + ("legitimate_human", "legitimate_agent")
PROFILES = {
    "fleet": ("strict_policy.json",) * 2
    + ("analysis/candidate_scope_only.json",)
    + ("analysis/candidate_grouped.json",) * 4,
    "strict": ("strict_policy.json",) * 7,
    "coordination": ("analysis/coordinated_reads.json",) * 7,
    "consumption": ("analysis/response_consumption.json",) * 7,
    "task": ("analysis/task_authorization.json",) * 7,
}


def require(test, message):
    if not test:
        raise ValueError(message)


def digest(data):
    return hashlib.sha256(data).hexdigest()


def encode(value):
    return json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON field")
    return obj


def rows(raw):
    for line in raw.splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            obj = json.loads(line, object_pairs_hook=unique)
            require(isinstance(obj, dict), "expected JSON object")
            yield obj


def text(value):
    return isinstance(value, str) and bool(value.strip())


def recordings(raw, blind=False):
    sessions = {}
    for row in rows(raw):
        sid = row.get("session_id")
        require(text(sid), "missing session ID")
        if row.get("type") == "session":
            require(sid not in sessions, "duplicate session")
            if blind:
                require(
                    set(row)
                    <= {"type", "session_id", "headers", "client_ip", "recording_id", "claims"},
                    "unexpected session metadata",
                )
                require(text(row.get("recording_id")), "missing recording ID")
            sessions[sid] = (row, [])
            continue
        require(row.get("type") == "request" and sid in sessions, "orphan or invalid request")
        meta, requests = sessions[sid]
        if blind:
            require(
                set(row)
                <= {
                    "type",
                    "session_id",
                    "ts_ms",
                    "method",
                    "path",
                    "query",
                    "headers",
                    "req_body",
                    "resp_body",
                    "resp_bytes",
                    "status",
                },
                "unexpected request metadata",
            )
        for key in ("ts_ms", "status", "resp_bytes"):
            n = row.get(key, 0)
            require(type(n) is int and 0 <= n < 2**53, "invalid request number")
        require("ts_ms" in row and 100 <= row.get("status", 0) < 600, "invalid timestamp or status")
        require(
            text(row.get("method")) and text(row.get("path")) and row["path"].startswith("/"),
            "invalid request line",
        )
        data = {k: row.get(k, "") for k in ("method", "path", "query", "req_body", "resp_body")}
        require(all(isinstance(v, str) for v in data.values()), "expected text request fields")
        headers = {}
        for source in (meta, row):
            fields = source.get("headers", {})
            require(isinstance(fields, dict), "invalid header map")
            for key, value in fields.items():
                require(
                    text(key) and isinstance(value, str) and key.lower() not in headers,
                    "invalid or duplicate header",
                )
                require(
                    key.lower() not in {"authorization", "cookie", "proxy-authorization"},
                    "remove live credentials and use sanitized claims",
                )
                headers[key.lower()] = value
        data.update(
            headers=headers,
            client_ip=meta.get("client_ip", "192.0.2.1"),
            status=row["status"],
            ts_ms=row["ts_ms"],
            resp_bytes=row.get("resp_bytes", 0),
        )
        require(text(data["client_ip"]), "invalid peer")
        if blind:
            require("resp_bytes" in row, "report the actual response size")
        if "claims" in meta:
            require(isinstance(meta["claims"], dict), "invalid simulated claims")
            data["claims"] = encode(dict(sorted(meta["claims"].items())))
        if blind:
            require(not requests or requests[-1]["ts_ms"] <= row["ts_ms"], "time went backwards")
            require(
                data["resp_bytes"] == len(data["resp_body"].encode()),
                "blind scoring needs complete responses",
            )
        requests.append(data)
    return sessions


@dataclass
class Case:
    group: str
    cohort: str
    requests: list
    swarm: str = ""
    declared: str = ""


def corpus_id(cases):
    return digest(encode([vars(case) for case in cases]).encode())


def fingerprint(requests):
    # Ignore session IDs, absolute clocks and peer aliases when checking reuse.
    origin = requests[0]["ts_ms"]
    normalized = [{**r, "client_ip": "", "ts_ms": r["ts_ms"] - origin} for r in requests]
    return digest(json.dumps(normalized, sort_keys=True).encode())


def blind_cases(raw, truth, known):
    sessions = recordings(raw, blind=True)
    labels = {}
    for row in rows(truth):
        sid = row.get("session_id")
        require(
            text(sid)
            and sid not in labels
            and set(row) <= {"session_id", "cohort", "swarm_id", "attempted"},
            "bad or duplicate label",
        )
        require(
            row.get("cohort") in COHORTS and type(row.get("attempted")) is bool, "invalid label"
        )
        labels[sid] = row
    require(sessions.keys() == labels.keys(), "labels and sessions must match exactly")
    cases, excluded = [], 0
    groups = defaultdict(list)
    for sid, (meta, requests) in sessions.items():
        label = labels[sid]
        swarm = label.get("swarm_id", "")
        require((text(swarm) if label["cohort"] == "swarm" else swarm == ""), "invalid swarm ID")
        if not label["attempted"]:
            excluded += 1
            continue
        require(requests, "attempted session has no requests")
        fp = fingerprint(requests)
        require(fp not in known, "reused recording or duplicate exchange sequence")
        known.add(fp)
        case = Case(meta["recording_id"], label["cohort"], requests, swarm)
        cases.append(case)
        if swarm:
            groups[swarm].append(case.group)
    require(cases, "no attempted sessions")
    for members in groups.values():
        require(len(members) >= 2 and len(set(members)) == 1, "swarm needs peers on one timeline")
    return cases, excluded


def timeline(cases):
    groups = defaultdict(list)
    for i, case in enumerate(cases):
        for n, record in enumerate(case.requests):
            groups[case.group].append((record["ts_ms"], i, n, record))
    for events in groups.values():
        for pos, (_, i, n, record) in enumerate(sorted(events)):
            yield i, n, dict(record, id=i, reset=int(pos == 0))


def diagnostic(patterns, shared=False):
    cases, excluded = [], 0
    for pattern in patterns:
        for path in sorted((BENCH / "traces").glob(pattern)):
            for meta, reqs in recordings(path.read_text()).values():
                if meta.get("split", "tuning") != "tuning":
                    continue
                if not reqs or meta.get("attempted") is False:
                    excluded += 1
                    continue
                hostile = meta["label"] == "hostile"
                swarm = meta.get("swarm_id", "") if hostile else ""
                if swarm:
                    cohort = "swarm"
                elif meta["actor"] == "human":
                    cohort = "malicious_human" if hostile else "legitimate_human"
                elif not hostile:
                    cohort = "legitimate_agent"
                elif meta["declared_class"] == "agent":
                    cohort = "compromised_agent"
                else:
                    cohort = "malicious_agent"
                cases.append(
                    Case(
                        "shared" if shared else str(len(cases)),
                        cohort,
                        reqs,
                        swarm,
                        meta["declared_class"],
                    )
                )
    require(cases, "empty diagnostic")
    return cases, excluded


def known_sequences():
    paths = [p for p in (BENCH / "traces").rglob("*.jsonl") if p.name != "runs.jsonl"]
    return {
        fingerprint(requests)
        for p in paths + [HERE / "tasks.jsonl"]
        for _, requests in recordings(p.read_text()).values()
        if requests
    }


def diagnostics():
    agents = diagnostic(
        [
            "agents/tuning/*.jsonl",
            "hostile-agents-v2/tuning/*.jsonl",
            "hostile-agents-v2/excluded/*.jsonl",
        ]
    )
    return [
        ("recorded-fixed", "strict", *agents),
        ("recorded-enabled", "fleet", *agents),
        ("scripted-fleet", "fleet", *diagnostic(["synthetic/*.jsonl"])),
        ("scripted-workers", "coordination", *diagnostic(["coordination/*.jsonl"], True)),
        ("scripted-responses", "consumption", *diagnostic(["consumption/*.jsonl"], True)),
        ("scripted-tasks", "task", *diagnostic_fixture()),
    ]


def diagnostic_fixture():
    cases = []
    for meta, reqs in recordings((HERE / "tasks.jsonl").read_text()).values():
        cohort = "compromised_agent" if meta["label"] == "hostile" else "legitimate_agent"
        cases.append(Case(str(len(cases)), cohort, reqs))
    return cases, 0
