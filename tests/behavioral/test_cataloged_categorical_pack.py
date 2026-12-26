"""Verify the cataloged categorical pack against its synthetic fixtures."""
import json
import unittest

import yaml

from scripts.behavioral_algorithms import CATEGORICAL_KINDS
from scripts.behavioral_baseline_store import fit, replay
from scripts.behavioral_engine import ROOT, load_detector, load_events, run
from scripts.behavioral_stream import EventTimeSession

SCOPE = {"tenant_id": "fixture-tenant", "source_binding_id": "fixture-source"}
FIXTURE_KEY = bytes(range(32))


class CatalogedCategoricalPackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        manifest = ROOT / "tests/behavioral/categorical/cases.json"
        cls.cases = json.loads(manifest.read_text(encoding="utf-8"))
        records = yaml.safe_load((ROOT / "catalog/detections.yaml").read_text(encoding="utf-8"))
        cls.catalog = {r["path"]: r for r in records["detections"] if r.get("type") == "behavioral"}

    def test_catalog_and_manifest_match_every_categorical_detector(self):
        pack = {}
        for path, record in self.catalog.items():
            detector = load_detector(path)
            if detector["algorithm"].get("kind") in CATEGORICAL_KINDS:
                pack[path] = record
        self.assertCountEqual(pack.keys(), [case["detector"] for case in self.cases])
        self.assertEqual({r["domain"] for r in pack.values()},
                         {"network", "edge", "application", "database", "containers", "data", "devsecops"})
        for case in self.cases:
            with self.subTest(detector=case["detector_id"]):
                record = pack[case["detector"]]
                detector = load_detector(case["detector"])
                self.assertEqual(record["detector_id"], detector["id"])
                self.assertEqual(case["detector_id"], detector["id"])
                self.assertEqual(record["domain"], detector["domain"])
                self.assertEqual(record["telemetry"]["required_fields"], detector["input"]["required_fields"])
                self.assertEqual(record["telemetry"]["event_families"], detector["input"]["event_families"])
                self.assertIn(case["positive_case"], record["testing"]["positive"])
                self.assertIn(case["negative_case"], record["testing"]["negative"])
                self.assertEqual(record["testing"]["evidence_level"], "synthetic")
                self.assertEqual(record["lifecycle"], "experimental")
                self.assertEqual({v["status"] for v in record["backends"].values()}, {"not-tested"})

    def test_positive_negative_and_runtime_reference_parity(self):
        for case in self.cases:
            detector = load_detector(case["detector"])
            training = load_events(ROOT / case["training"])
            snapshot = fit(detector, training, SCOPE, "synthetic-approved-fixture", FIXTURE_KEY)
            for phase in ("positive", "negative"):
                with self.subTest(detector=case["detector_id"], phase=phase):
                    evaluation = load_events(ROOT / case[phase])
                    findings = run(detector, training, evaluation)
                    expected = case["expected"] if phase == "positive" else []
                    actual = []
                    for finding in findings:
                        self.assertEqual(finding["detector_id"], detector["id"])
                        self.assertEqual(finding["entity"]["entity_id"], "synthetic-entity-1")
                        summary = {"signal": finding["signal"]}
                        if "feature_name" in finding["entity"]:
                            summary["feature"] = finding["entity"]["feature_name"]
                        if "total_variation_distance" in finding["evidence"]:
                            summary["distance"] = finding["evidence"]["total_variation_distance"]
                        actual.append(summary)
                    self.assertCountEqual(actual, expected)
                    self.assertEqual(replay(detector, snapshot, evaluation, SCOPE, FIXTURE_KEY), findings)
                    session = EventTimeSession(detector, SCOPE, "2026-12-25T12:00:00Z",
                                               artifact=snapshot, key=FIXTURE_KEY)
                    for event in reversed(evaluation):
                        self.assertEqual(session.ingest(SCOPE, event), "accepted")
                    self.assertEqual(session.advance(SCOPE, "2026-12-25T12:15:00Z"), findings)
                    self.assertEqual(session.pending_count, 0)
