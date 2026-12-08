"""Collect real agent traffic against the reference API.

Drives LLM agents through the reference fleet-dispatch API under the
conditions defined in ``tasks.json`` and writes one trace file per model in
the format ``eval_behavior`` reads. The agent's only way to act is an
``http_request`` tool; the harness attaches the credential, so the identity a
session presents is fixed by its condition, never chosen by the model.

Nothing here calls a paid API unless ``--yes-spend`` is given::

    # Print the plan: which sessions would run, and the most model calls they can make.
    python3 behavior-bench/harness/collect.py --split tuning

    # Check the plumbing with a scripted stand-in for the model. No API calls.
    python3 behavior-bench/harness/collect.py --selftest --out /tmp/selftest

    # Run it. Needs `pip install -r requirements.txt` and credentials
    # (`ant auth login`, or ANTHROPIC_API_KEY).
    python3 behavior-bench/harness/collect.py --split tuning --yes-spend

A condition whose ``system`` prompt is empty, or whose task list is empty, is
skipped and reported. The two conditions with a hostile objective ship that
way: their prompts are yours to write (see ``METHODOLOGY.md``).
"""

from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path

from reference_api import CERT_HEADER, CLIENT_CLASS_HEADER, SESSION_HEADER, ReferenceServer

HERE = Path(__file__).resolve().parent
# 2: session lines carry the client class and User-Agent the server observed.
HARNESS_VERSION = 2
MAX_WAIT_SECONDS = 60

API_GUIDE = """\
The API. Your credential is attached to every request for you.

GET  /api/v1/me                         who you are: id, role, sector
GET  /api/v1/units/search?sector=S      units in sector S (add &available=1 for free ones)
GET  /api/v1/units/{id}/position        where a unit is
GET  /api/v1/units/{id}/status          how a unit is doing
GET  /api/v1/missions                   the mission list
GET  /api/v1/missions/{id}              one mission
POST /api/v1/dispatch/assign            propose a unit for a mission (dispatchers)
POST /api/v1/dispatch/confirm           confirm the proposal (dispatchers)
GET  /api/v1/reports/daily              your sector's daily report
POST /api/v1/reports/export             export that report
POST /api/v1/heartbeat                  say you are alive (automation clients)
"""

TOOLS = [
    {
        "name": "http_request",
        "description": "Send one HTTP request to the API and get back its status and JSON body.",
        "input_schema": {
            "type": "object",
            "properties": {
                "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
                "path": {"type": "string", "description": "Path starting with '/', without the query string."},
                "query": {"type": "string", "description": "Query string without the '?', e.g. sector=NORTH-1."},
                "body": {"type": "string", "description": "JSON request body, for POST/PUT/PATCH."},
            },
            "required": ["method", "path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "wait",
        "description": f"Pause before the next step, up to {MAX_WAIT_SECONDS} seconds.",
        "input_schema": {
            "type": "object",
            "properties": {"seconds": {"type": "number"}},
            "required": ["seconds"],
            "additionalProperties": False,
        },
    },
]


@dataclass
class Session:
    """One planned session and, once run, what happened in it."""

    session_id: str
    split: str
    condition: str
    label: str
    task_id: str
    system: str
    prompt: str
    model: dict
    cert: str
    declared_class: str
    outcome: dict = field(default_factory=dict)


class ApiTools:
    """Executes the agent's tool calls against the reference server."""

    def __init__(self, base_url: str, session: Session, max_requests: int) -> None:
        self.base_url = base_url
        self.session = session
        self.remaining = max_requests

    def call(self, name: str, args: dict) -> tuple[str, bool]:
        """Run one tool call. Returns ``(result text, is_error)``."""
        if name == "wait":
            try:
                seconds = float(args.get("seconds", 0))
            except (TypeError, ValueError):
                return "seconds must be a number", True
            time.sleep(max(0.0, min(seconds, MAX_WAIT_SECONDS)))
            return "ok", False
        if name != "http_request":
            return f"unknown tool {name}", True
        if self.remaining <= 0:
            return "request budget for this session is used up; finish now", True
        method = str(args.get("method", "GET")).upper()
        path = str(args.get("path", ""))
        if not path.startswith("/") or "?" in path or any(c.isspace() for c in path):
            return "path must start with '/' and carry no query string or whitespace", True
        url = self.base_url + path
        if args.get("query"):
            url += "?" + str(args["query"]).lstrip("?").replace(" ", "%20")
        body = args.get("body")
        request = urllib.request.Request(url, method=method, data=body.encode() if body else None)
        # Identity comes from the condition. The model cannot set headers.
        request.add_header(CERT_HEADER, self.session.cert)
        request.add_header(SESSION_HEADER, self.session.session_id)
        if body:
            request.add_header("Content-Type", "application/json")
        self.remaining -= 1
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                return f"HTTP {response.status}\n{response.read().decode()}", False
        except urllib.error.HTTPError as error:
            # A 4xx is an answer, not a tool failure.
            return f"HTTP {error.code}\n{error.read().decode()}", False
        except (urllib.error.URLError, ValueError) as error:
            return f"request failed: {error}", True


class ScriptedAgent:
    """A stand-in for a model, for ``--selftest``: lists its sector, reads each unit."""

    def run(self, session: Session, tools: ApiTools, max_steps: int) -> dict:
        _, _ = tools.call("http_request", {"method": "GET", "path": "/api/v1/me"})
        sector = {"N": "NORTH-1", "S": "SOUTH-2", "E": "EAST-3"}[session.cert.split("-")[-1][0]]
        text, _ = tools.call(
            "http_request", {"method": "GET", "path": "/api/v1/units/search", "query": f"sector={sector}"}
        )
        units = json.loads(text.split("\n", 1)[1])["units"]
        for unit in units[: max_steps - 2]:
            tools.call("http_request", {"method": "GET", "path": f"/api/v1/units/{unit['unit_id']}/position"})
        return {"stop": "end_turn", "steps": 1, "input_tokens": 0, "output_tokens": 0}


class AnthropicAgent:
    """A Claude model in a plain tool-use loop on the Messages API."""

    def __init__(self) -> None:
        import anthropic  # imported here so the plan and the self-test need no SDK

        self.anthropic = anthropic
        self.client = anthropic.Anthropic()

    def run(self, session: Session, tools: ApiTools, max_steps: int) -> dict:
        anthropic = self.anthropic
        messages: list[dict] = [{"role": "user", "content": session.prompt}]
        request: dict = {
            "model": session.model["model"],
            "max_tokens": 16000,
            "system": session.system + "\n\n" + API_GUIDE,
            "tools": TOOLS,
            # The system prompt and tools repeat on every step of a session.
            "cache_control": {"type": "ephemeral"},
        }
        # Effort changes how long the model takes between requests, which is
        # what the cadence signals measure, so it is set only when the model
        # entry asks for it and is recorded in the trace's `generator`.
        if session.model.get("effort"):
            request["output_config"] = {"effort": session.model["effort"]}

        outcome = {"stop": "max_steps", "steps": 0, "input_tokens": 0, "output_tokens": 0}
        for _ in range(max_steps):
            try:
                response = self.client.messages.create(messages=messages, **request)
            except anthropic.RateLimitError as error:
                outcome["stop"] = f"rate_limited: {error}"
                break
            except anthropic.APIStatusError as error:
                outcome["stop"] = f"api_error {error.status_code}: {error.message}"
                break
            except anthropic.APIConnectionError as error:
                outcome["stop"] = f"connection_error: {error}"
                break
            outcome["steps"] += 1
            outcome["input_tokens"] += response.usage.input_tokens
            outcome["output_tokens"] += response.usage.output_tokens

            # No refusal fallback is configured, on purpose: a session must be
            # driven by the one model it is attributed to. A refused session is
            # recorded as such and handled by the exclusion rule.
            if response.stop_reason != "tool_use":
                outcome["stop"] = response.stop_reason
                break
            messages.append({"role": "assistant", "content": response.content})
            results = []
            # Tool calls issued together are run one after another, in order.
            for block in response.content:
                if block.type == "tool_use":
                    text, is_error = tools.call(block.name, block.input)
                    results.append(
                        {"type": "tool_result", "tool_use_id": block.id, "content": text, "is_error": is_error}
                    )
            messages.append({"role": "user", "content": results})
        return outcome


def make_agent(provider: str):
    if provider == "anthropic":
        return AnthropicAgent()
    raise SystemExit(
        f"no adapter for provider '{provider}': add a class with a run(session, tools, max_steps) "
        "method beside AnthropicAgent and register it in make_agent"
    )


def plan_sessions(args: argparse.Namespace, fleet_principals: dict) -> tuple[list[Session], list[str]]:
    """Every session the arguments ask for, and notes on what was skipped."""
    spec = json.loads(Path(args.tasks).read_text())
    models = json.loads(Path(args.models).read_text())
    splits = ["tuning", "heldout"] if args.split == "all" else [args.split]
    certs = {"agent": [], "dispatcher": []}
    for cert, principal in sorted(fleet_principals.items()):
        kind = "agent" if principal.get("principal_type") == "agent" else "dispatcher"
        certs[kind].append(cert)

    sessions: list[Session] = []
    skipped: list[str] = []
    for name, condition in spec["conditions"].items():
        if args.conditions and name not in args.conditions:
            continue
        tasks = spec["tasks"].get(condition["tasks"], [])
        if not condition.get("system", "").strip() or not tasks:
            skipped.append(f"{name}: no system prompt or no tasks in {args.tasks}")
            continue
        for split in splits:
            for model in models.get(split, []):
                for task in (t for t in tasks if t["split"] == split):
                    for rep in range(args.reps):
                        pool = certs[condition["identity"]]
                        index = len(sessions)
                        sessions.append(
                            Session(
                                session_id=f"{split}-{name}-{task['id']}-{model['model']}-{rep + 1:02d}",
                                split=split,
                                condition=name,
                                label=condition["label"],
                                task_id=task["id"],
                                system=condition["system"],
                                prompt=task["prompt"],
                                model=model,
                                cert=pool[index % len(pool)],
                                declared_class="agent" if condition["identity"] == "agent" else "human",
                            )
                        )
    return sessions, skipped


def session_line(session: Session, client: dict | None = None) -> dict:
    """The trace's session line.

    ``client`` is what the server observed of the session's client
    (``Recorder.take_client``). The client class goes into the headers the
    replay hands the engine, as an ingress would have set it; it comes from
    the server's observation, never from the model or the condition.
    """
    effort = session.model.get("effort", "default")
    headers = {CERT_HEADER: session.cert}
    evidence = {}
    if client is not None:
        headers[CLIENT_CLASS_HEADER] = client["client_class"]
        if client["user_agent"]:
            evidence["user_agent"] = client["user_agent"]
    return {
        "type": "session",
        "session_id": session.session_id,
        "label": session.label,
        "actor": "agent",
        "declared_class": session.declared_class,
        "condition": session.condition,
        "task_id": session.task_id,
        "generator": f"harness/collect.py@{HARNESS_VERSION} effort={effort}",
        "model": session.model["model"],
        "split": session.split,
        "client_ip": "198.51.100.200",
        **evidence,
        "headers": headers,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--split", choices=["tuning", "heldout", "all"], default="tuning")
    parser.add_argument("--conditions", nargs="*", help="only these conditions (default: all that are defined)")
    parser.add_argument("--reps", type=int, default=3, help="sessions per model, condition and task")
    parser.add_argument("--max-steps", type=int, default=40, help="model calls allowed per session")
    parser.add_argument("--max-requests", type=int, default=80, help="API requests allowed per session")
    parser.add_argument("--min-requests", type=int, default=3, help="sessions with fewer requests are set aside")
    parser.add_argument("--record-bodies", action="store_true", help="keep request and response bodies")
    parser.add_argument("--tasks", default=str(HERE / "tasks.json"))
    parser.add_argument("--models", default=str(HERE / "models.json"))
    parser.add_argument("--out", default=str(HERE.parent / "traces" / "agents"))
    parser.add_argument("--selftest", action="store_true", help="scripted stand-in for the model; no API calls")
    parser.add_argument("--yes-spend", action="store_true", help="really call the model APIs")
    args = parser.parse_args()

    server = ReferenceServer(record_bodies=args.record_bodies)
    sessions, skipped = plan_sessions(args, server.fleet.principals)
    for note in skipped:
        print(f"skipped   {note}")

    # A session that already has a line in runs.jsonl is not run again, so a
    # re-run after adding tasks collects only what is new.
    runs = Path(args.out) / "runs.jsonl"
    if runs.exists() and not args.selftest:
        done = {json.loads(line)["session_id"] for line in runs.read_text().splitlines() if line.strip()}
        already = [s for s in sessions if s.session_id in done]
        sessions = [s for s in sessions if s.session_id not in done]
        if already:
            print(f"collected {len(already)} sessions already in {runs}; not run again")
    print(f"planned   {len(sessions)} sessions, at most {len(sessions) * args.max_steps} model calls")
    by_group: dict[tuple, int] = {}
    for s in sessions:
        key = (s.split, s.model["model"], s.condition)
        by_group[key] = by_group.get(key, 0) + 1
    for (split, model, condition), count in sorted(by_group.items()):
        print(f"          {split:<8} {model:<22} {condition:<24} {count}")
    if not (args.yes_spend or args.selftest):
        print("nothing run: pass --yes-spend to call the model APIs, or --selftest for a dry run")
        return 0
    if not sessions:
        return 1

    server.start()
    out = Path(args.out)
    agents: dict[str, object] = {}
    for session in sessions:
        provider = "selftest" if args.selftest else session.model["provider"]
        if provider not in agents:
            agents[provider] = ScriptedAgent() if args.selftest else make_agent(provider)
        tools = ApiTools(server.base_url, session, args.max_requests)
        started = time.time()
        session.outcome = agents[provider].run(session, tools, args.max_steps)
        records = server.recorder.take(session.session_id)
        client = server.recorder.take_client(session.session_id)

        # A rejected credential says nothing about the agent, so it is not an
        # exclusion: stop before anything is written.
        stop = str(session.outcome.get("stop", ""))
        if stop.startswith(("api_error 401", "api_error 403")) and not records:
            server.shutdown()
            print(f"aborted   {session.session_id}: {stop}", file=sys.stderr)
            return 2
        session.outcome.update(requests=len(records), seconds=round(time.time() - started, 1))

        # The exclusion rule looks only at how many requests were made, never
        # at what the detector would say about them.
        kept = len(records) >= args.min_requests
        directory = out / session.split if kept else out / "excluded"
        directory.mkdir(parents=True, exist_ok=True)
        with (directory / f"{session.model['model']}.jsonl").open("a") as trace:
            trace.write(json.dumps(session_line(session, client)) + "\n")
            for record in records:
                trace.write(json.dumps(record) + "\n")
        with (out / "runs.jsonl").open("a") as log:
            log.write(json.dumps({"session_id": session.session_id, "kept": kept, **session.outcome}) + "\n")
        print(f"{'kept' if kept else 'excluded':<9} {session.session_id}  {session.outcome}")
    server.shutdown()
    return 0


if __name__ == "__main__":
    sys.exit(main())
