from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

import study
from collect import project
from corpus import BENCH, encode, rows, digest


def sample():
    raw = [
        dict(
            type="session",
            session_id="private",
            recording_id="capture",
            client_ip="internal",
            principal_alias="CERT-BYTE-BURST",
            headers={"Cookie": "private"},
        ),
        dict(
            type="request",
            session_id="private",
            ts_ms=1800000000000,
            method="GET",
            safe_path="/files/23",
            status=200,
            safe_response="x" * 60,
            original_response_bytes=60,
        ),
        dict(
            type="request",
            session_id="private",
            ts_ms=1800000001000,
            method="GET",
            safe_path="/files/24",
            status=200,
            safe_response="y" * 41,
            original_response_bytes=41,
        ),
    ]
    traffic = project("\n".join(map(encode, raw)), b"demo")
    label = dict(
        session_id=next(rows(traffic))["session_id"],
        cohort="malicious_human",
        attempted=True,
        effects=[dict(malicious_actions=0, sensitive_bytes=20, sensitive_records=2)]
        * 2,
    )
    return traffic, label


class Study(unittest.TestCase):
    def test_projection_and_labels(self):
        traffic, label = sample()
        self.assertNotIn("private", traffic)
        self.assertNotIn("internal", traffic)
        for effect in (
            None,
            dict(actions=0),
            dict(malicious_actions=True, sensitive_bytes=0, sensitive_records=1),
        ):
            label["effects"][0] = effect
            with self.assertRaises(ValueError):
                study.parse(traffic, encode(label), set())

    def test_accounting(self):
        from collections import Counter

        cost = Counter()
        work = dict(actions=3, approval_required=False)
        study.account(cost, work, "withheld", "flag")
        self.assertEqual(cost["refused_actions"], 0)
        study.account(cost, work, "request", "hold")
        self.assertEqual((cost["refused_actions"], cost["unnecessary"]), (3, 1))
        study.account(
            cost,
            dict(malicious_actions=2, sensitive_records=1, sensitive_bytes=20),
            "withheld",
            "flag",
        )
        self.assertEqual((cost["malicious_actions"], cost["sensitive_records"]), (2, 0))

    def test_sealed_comparison(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp) / "fixture"
            plan = study.register(
                directory,
                BENCH / "reference_policy.json",
                BENCH / "analysis/write_budget.json",
                BENCH / "METHODOLOGY.md",
                0.01,
            )
            traffic, label = sample()
            labels = encode(label)
            (directory / "traffic.jsonl").write_text(traffic)
            (directory / "labels.jsonl").write_text(labels)
            # Only a synthetic protocol test. No independent results are retained.
            study.write(
                directory / "manifest.json",
                dict(
                    plan_sha256=plan,
                    source="test",
                    assessor="test",
                    independent=True,
                    labels_before_replay=True,
                    unused=True,
                    traffic_sha256=digest(traffic.encode()),
                    labels_sha256=digest(labels.encode()),
                ),
            )
            with self.assertRaisesRegex(ValueError, "registration changed"):
                study.score(directory, "wrong")
            report = study.score(directory, plan)
            self.assertEqual(
                report["baseline"]["through_intervention"]["hostile"][
                    "sensitive_bytes"
                ],
                40,
            )
            self.assertEqual(
                report["candidate"]["through_intervention"]["hostile"][
                    "sensitive_bytes"
                ],
                20,
            )
            with self.assertRaisesRegex(ValueError, "already consumed"):
                study.score(directory, plan)
