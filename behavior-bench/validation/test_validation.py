"""Offline checks. All external intake tests use temporary simulated paperwork."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from subprocess import CompletedProcess

import benchmark
from corpus import (
    Case,
    COHORTS,
    blind_cases,
    diagnostics,
    digest,
    encode,
    fingerprint,
    recordings,
    timeline,
)
from scoring import Result, changes, gate, rate, replay, summarize, summarize_run

SESSION = dict(type="session", session_id="x", recording_id="capture")
REQUEST = dict(
    type="request",
    session_id="x",
    ts_ms=123,
    status=200,
    method="GET",
    path="/sample",
    resp_bytes=0,
)
LABEL = dict(session_id="x", cohort="legitimate_human", attempted=True)


def lines(*records):
    return "\n".join(map(encode, records))


class Inputs(unittest.TestCase):
    def test_no_ground_truth_in_engine_input(self):
        traffic = lines(SESSION, REQUEST)

        def events(cohort):
            cases, _ = blind_cases(traffic, encode(dict(LABEL, cohort=cohort)), set())
            return list(timeline(cases))

        self.assertEqual(events("malicious_agent"), events("legitimate_human"))
        with self.assertRaises(ValueError):
            recordings(lines(dict(SESSION, actor="human"), REQUEST), True)

    def test_reject_ambiguous_incomplete_or_reused_inputs(self):
        for bad in [
            lines(SESSION, SESSION),
            lines(REQUEST),
            lines(SESSION),
            lines(SESSION, REQUEST, dict(REQUEST, ts_ms=122)),
            lines(SESSION, dict(REQUEST, resp_bytes=10)),
            lines(SESSION, dict(REQUEST, headers={"Authorization": "redacted"})),
            lines(SESSION, dict(REQUEST, ts_ms=0.5)),
            lines(SESSION, REQUEST) + '\n{"type":"a","type":"b"}',
        ]:
            with self.assertRaises(ValueError):
                blind_cases(bad, encode(LABEL), set())
        data = lines(SESSION, REQUEST)
        for truth in [
            lines(LABEL, LABEL),
            encode(dict(LABEL, session_id="z")),
            encode(dict(LABEL, cohort="swarm", swarm_id="only")),
            encode(dict(LABEL, attempted="no")),
            encode(dict(LABEL, cohort="unknown")),
        ]:
            with self.assertRaises(ValueError):
                blind_cases(data, truth, set())
        prior = {fingerprint(recordings(data)["x"][1])}
        with self.assertRaises(ValueError):
            blind_cases(lines(SESSION, dict(REQUEST, ts_ms=999)), encode(LABEL), prior)

    def test_registration_and_input_seals(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "simulated"
            plan = benchmark.register(root, "fleet", "unit test")
            manifest = dict(
                plan_sha256=plan,
                source="test",
                assessor="simulated",
                independent=True,
                labels_before_replay=True,
                unused=True,
            )
            for key, data in [("traffic", lines(SESSION, REQUEST)), ("labels", encode(LABEL))]:
                (root / (key + ".jsonl")).write_text(data)
                manifest[key + "_sha256"] = digest(data.encode())
            (root / "manifest.json").write_text(encode(manifest))
            self.assertEqual(benchmark.intake(root, plan)[2], 0)
            with self.assertRaises(ValueError):
                benchmark.intake(root, "wrong plan")
            with patch.object(benchmark, "protocol_id", return_value="changed"):
                with self.assertRaises(ValueError):
                    benchmark.intake(root, plan)
            (root / "started.json").touch()
            with self.assertRaisesRegex(ValueError, "consumed"):
                benchmark.score(root, plan)
            (root / "labels.jsonl").write_text(encode(dict(LABEL, cohort="malicious_human")))
            with self.assertRaisesRegex(ValueError, "sealed input"):
                benchmark.intake(root, plan)

    def test_complete_population_inventory(self):
        traces, truth = [], []
        for n, cohort in enumerate(COHORTS + ("swarm",)):
            sid = str(n)
            traces.extend(
                [dict(SESSION, session_id=sid), dict(REQUEST, session_id=sid, path=f"/example/{n}")]
            )
            label = dict(LABEL, cohort=cohort, session_id=sid)
            if cohort == "swarm":
                label["swarm_id"] = "workers"
            truth.append(label)
        cases, excluded = blind_cases(lines(*traces), lines(*reversed(truth)), set())
        self.assertEqual(excluded, 0)
        self.assertEqual([c.cohort for c in cases], list(COHORTS) + ["swarm"])
        traces[-2]["recording_id"] = "other"
        with self.assertRaisesRegex(ValueError, "one timeline"):
            blind_cases(lines(*traces), lines(*truth), set())

    def test_corpus_counts_and_split(self):
        suites = diagnostics()
        self.assertEqual([len(s[2]) for s in suites], [335, 335, 150, 12, 12, 8])
        self.assertEqual({c.cohort for _, _, cases, _ in suites for c in cases}, set(COHORTS))
        self.assertEqual(suites[0][2], suites[1][2])
        self.assertEqual(suites[0][3], 145)


class Metrics(unittest.TestCase):
    def test_missing_small_and_failed_cohorts_cannot_pass(self):
        empty = summarize_run({}, {}, {}, {}, [])
        self.assertEqual(set(gate(empty).values()), {"missing"})
        self.assertIsNone(rate(0, 0))
        self.assertGreater(rate(0, 84)["upper"], 0.001)
        self.assertLess(rate(0, 4000)["upper"], 0.001)
        row = summarize({0: Result("allow", 1, 0, "")}, [999])
        empty["legitimate_human"] = row
        self.assertEqual(gate(empty)["legitimate_human"], "insufficient")
        row.update(flags=rate(0, 4000), requests=4000)
        self.assertEqual(gate(empty)["legitimate_human"], "met")
        row.update(p99_ns=1_000_000)
        self.assertEqual(gate(empty)["legitimate_human"], "miss")

    def test_early_denominator_includes_misses_and_holds(self):
        rows = {
            0: Result("flag", 3, 100, "Task"),
            1: Result("flag", 4, 101, "Task"),
            2: Result("hold", 1, 0, "StepUp"),
            3: Result("allow", 4, 4, ""),
        }
        r = summarize(rows, list(range(1, 101)))
        self.assertEqual(r["by_three"]["rate"], 0.25)
        self.assertEqual(r["flags"]["rate"], 0.5)
        self.assertEqual(r["p99_ns"], 99)
        self.assertEqual(r["holds"], 1)
        self.assertEqual(
            changes(rows, {**rows, 0: rows[1], 1: rows[0], 2: rows[0]}),
            {"earlier": 1, "later": 1, "hold_to_flag": 1},
        )

    def test_shared_timeline_stops_individual_workers_and_counts_campaign_once(self):
        cases = [
            Case("a", "swarm", [{"ts_ms": n} for n in times], "s")
            for times in ((10, 20, 40), (10, 30, 50))
        ]
        cases.append(Case("b", "legitimate_agent", [{"ts_ms": 1}]))
        self.assertEqual([r["reset"] for _, _, r in timeline(cases)], [1, 0, 0, 0, 0, 0, 1])
        output = "0\thold\tStepUp\t5\n1\tallow\t\t4\n1\tflag\tCoordination\t3\n2\tallow\t\t6\n"
        with patch("scoring.subprocess.run", return_value=CompletedProcess([], 0, stdout=output)):
            outcomes, times = replay("fixture", {}, "", cases)
        self.assertEqual(outcomes[("swarm", "s")], Result("flag", 3, 20, "Coordination"))
        self.assertEqual(times["swarm"], [5, 4, 3])
        self.assertEqual(len(outcomes), 2)


if __name__ == "__main__":
    unittest.main()
