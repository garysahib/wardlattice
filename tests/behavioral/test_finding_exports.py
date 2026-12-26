"""Offline contract tests for OCSF and SIEM finding projections."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest

from scripts.behavioral_engine import ROOT, load_detector, load_events, run
from scripts.export_behavioral_findings import load_findings, main, project_findings

DETECTOR = "behavioral/detectors/database/database_query_class_rarity/detector.yaml"
FIXTURES = ROOT / "tests/behavioral/categorical"
SCOPE = {"tenant": "fixture-tenant", "source_binding": "fixture-source",
         "created_at": "2026-12-26T00:00:00Z"}


class FindingExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.detector = load_detector(DETECTOR)
        training = load_events(FIXTURES / "database-query-class-rarity-training.jsonl")
        evaluation = load_events(FIXTURES / "database-query-class-rarity-positive.jsonl")
        cls.findings = run(cls.detector, training, evaluation)

    def export(self, fmt="ocsf", findings=None, **scope):
        return project_findings(self.detector, self.findings if findings is None else findings,
                                fmt, **{**SCOPE, **scope})

    def test_same_finding_ids_across_projections(self):
        ocsf, ecs, splunk = (self.export(fmt) for fmt in ("ocsf", "elastic", "splunk"))
        self.assertEqual(len(ocsf), 2)
        for source, elastic, hec in zip(ocsf, ecs, splunk):
            self.assertEqual(source["metadata"]["version"], "1.1.0")
            self.assertEqual(source["metadata"]["product"]["vendor_name"], "Wardlattice")
            self.assertEqual((source["category_uid"], source["class_uid"], source["activity_id"]), (2, 2004, 1))
            self.assertEqual(source["type_uid"], 200401)
            self.assertEqual(source["severity_id"], 3)
            self.assertEqual(source["time"], 1798243200000)
            self.assertEqual(elastic["@timestamp"], SCOPE["created_at"])
            self.assertEqual(elastic["event"]["kind"], "alert")
            self.assertEqual(elastic["rule"]["id"], self.detector["id"])
            self.assertEqual(hec["time"], "1798243200")
            self.assertEqual(hec["sourcetype"], "wardlattice:behavioral:json")
            self.assertEqual(source["finding_info"]["uid"], elastic["event"]["id"])
            self.assertEqual(elastic["event"]["id"], hec["event"]["finding_id"])
            portable = source["unmapped"]["wardlattice"]
            self.assertEqual(portable, elastic["wardlattice"])
            self.assertEqual(portable, {key: hec["event"][key] for key in portable})
            self.assertIn("baseline_observations", portable["evidence"])

    def test_entity_explanation_and_unrecognized_evidence_omitted(self):
        finding = deepcopy(self.findings[0])
        finding["entity"]["entity_id"] = "fixture-sensitive-identifier"
        finding["explanation"] = "fixture-sensitive-explanation"
        finding["evidence"]["raw_command"] = "fixture-sensitive-command"
        finding["evidence"]["unrecognized_count"] = 99
        for fmt in ("ocsf", "elastic", "splunk"):
            encoded = json.dumps(self.export(fmt, [finding]))
            self.assertNotIn("fixture-sensitive", encoded)
            self.assertNotIn("unrecognized_count", encoded)
            self.assertNotIn(SCOPE["tenant"], encoded)
            self.assertNotIn(SCOPE["source_binding"], encoded)

    def test_stable_identity_scoped_to_tenant_and_source(self):
        def uid(**scope):
            return self.export(**scope)[0]["finding_info"]["uid"]

        self.assertNotEqual(uid(), uid(tenant="other-tenant"))
        self.assertNotEqual(uid(), uid(source_binding="other-source"))
        self.assertEqual(uid(), uid(created_at="2026-12-27T00:00:00Z"))
        self.assertEqual(self.export(findings=[self.findings[0]] * 2),
                         self.export(findings=[self.findings[0]]))
        modified = deepcopy(self.findings[0])
        modified["evidence"]["baseline_observations"] += 1
        with self.assertRaisesRegex(ValueError, "conflicting"):
            self.export(findings=[self.findings[0], modified])

    def test_invalid_input_rejected_and_empty_result_valid(self):
        self.assertEqual(self.export(findings=[]), [])
        bad = deepcopy(self.findings[0])
        bad["detector_id"] = "another-rule"
        with self.assertRaises(ValueError):
            self.export(findings=[bad])
        with self.assertRaisesRegex(ValueError, "window"):
            self.export(created_at="2026-12-25T12:01:00Z")
        with self.assertRaisesRegex(ValueError, "scope"):
            self.export(tenant="bad tenant")
        bad = deepcopy(self.findings[0])
        bad["window"]["start"] = "2026-12-26T00:00:00Z"
        with self.assertRaisesRegex(ValueError, "window"):
            self.export(findings=[bad])

    def test_cli_validates_before_writing_and_does_not_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            input_path, output_path = root / "findings.json", root / "export.jsonl"
            args = ["--detector", DETECTOR, "--findings", str(input_path), "--format", "splunk",
                    "--tenant", SCOPE["tenant"], "--source-binding", SCOPE["source_binding"],
                    "--created-at", SCOPE["created_at"], "--output", str(output_path)]
            input_path.write_text('[{"one":1,"one":2}]', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_findings(input_path)
            self.assertEqual(main(args), 1)
            self.assertFalse(output_path.exists())
            input_path.write_text(json.dumps(self.findings), encoding="utf-8")
            self.assertEqual(main(args), 0)
            self.assertEqual([json.loads(line) for line in output_path.read_text().splitlines()],
                             self.export("splunk"))
            self.assertEqual(main(args), 1)
