"""Synthetic app-level evidence rollups, not runtime efficacy measurement."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

import yaml
from defense.application_coverage import review
from defense.discovery import reconcile
from defense.engine import ContractError, digest
from defense.threat_model import model
from scripts.build_synthetic_risk_case import synthetic_case

ROOT = Path(__file__).resolve().parents[1]


class ApplicationCoverageTests(unittest.TestCase):
    def setUp(self):
        self.case = synthetic_case()
        self.policy = json.loads((ROOT / "defense/application_examples/policy.json").read_text())
        self.claims = json.loads((ROOT / "defense/application_examples/claims.json").read_text())
        self.catalog = yaml.safe_load((ROOT / "catalog/detections.yaml").read_text())

    def result(self):
        return review(self.case, self.catalog, self.policy, self.claims)

    def test_rollup_exact_members_and_gaps_not_established_coverage(self):
        r = self.result()
        app = r["applications"][0]
        self.assertEqual(len(app["scoped_asset_ids"]), 3)
        self.assertEqual(len(app["unresolved_candidate_member_ids"]), 2)
        self.assertEqual(app["telemetry"]["configured_expectation_count"], 8)
        self.assertEqual(app["telemetry"]["delivery_status_counts"],
                         {"no_delivery_evidence": 6, "stale_evidence": 1, "usable_observed": 1})
        self.assertEqual(app["detections"]["configured_mapping_count"], 2)
        self.assertEqual(app["detections"]["runtime_detection_status"], "not_tested")
        self.assertEqual(len(app["detections"]["assets_without_mapping"]), 1)
        self.assertEqual(len(app["exposures"]["assets_without_binding"]), 3)
        self.assertEqual(app["threats"]["modeled_scenario_count"], 18)
        self.assertEqual(r["unique_modeled_scenario_count"], 51)
        self.assertFalse(app["application_coverage_established"])
        self.assertFalse(r["live_authorization"])
        self.assertEqual(r, self.result())

    def test_missing_receipts_and_mapping_not_zero_risk(self):
        self.case["delivery_evidence"]["receipts"] = []
        self.case["asset_mappings"]["detection_mappings"] = []
        self.case["control_policy"]["detection_bindings"] = []
        app = self.result()["applications"][0]
        self.assertEqual(app["telemetry"]["delivery_status_counts"], {"no_delivery_evidence": 8})
        self.assertEqual(app["detections"]["configured_mapping_count"], 0)
        self.assertEqual(len(app["detections"]["assets_without_mapping"]), 3)
        self.assertEqual(len(app["threats"]["scenarios_without_detection_mapping"]), 18)
        self.assertFalse(app["application_coverage_established"])

    def test_unresolved_membership_never_transfers_asset_coverage(self):
        r = self.result()
        app = r["applications"][0]
        by_id = {a["asset_id"]: a["key"]["kind"] for a in r["application_context"]["context_graph"]["assets"]}
        self.assertIn("cloud_compute", {by_id[i] for i in r["unattributed_asset_ids"]})
        self.assertNotIn("cloud_compute", {by_id[i] for i in app["scoped_asset_ids"]})
        self.assertEqual(app["exposures"]["binding_count"], 0)
        self.assertEqual(len(r["asset_coverage"]["exposures"]), 1)
        self.assertTrue(r["unattributed_scenario_ids"])

    def test_cross_application_scenario_attributed_to_both_not_globally_duplicated(self):
        batch = next(b for b in self.case["bundle"]["batches"] if b["slice"]["kind"] == "application")
        second = deepcopy(batch["observations"][0])
        second.update(evidence_id="coverage-second-app")
        second["asset"]["native_id"] = "second-application"
        batch["observations"].append(second)
        batch["asset_count"] += 1
        service = next(c for c in self.claims["claims"] if c["member"]["kind"] == "service")
        service["application"] = deepcopy(second["asset"])
        self.claims["claims"].append(dict(service, source_id="service-catalog", evidence_id="coverage-service-2"))
        b, dp, at = (self.case[k] for k in ("bundle", "discovery_profile", "evaluated_at"))
        graph = reconcile(b, dp, at)
        self.case["delivery_evidence"]["graph_id"] = self.case["context_claims"]["graph_id"] = self.claims["graph_id"] = graph["graph_id"]
        threat = model(b, dp, self.case["context_policy"], self.case["context_claims"], at)
        self.case["control_claims"]["threat_model_digest"] = digest(threat)
        r = self.result()
        row = next(s for s in r["scenario_scopes"] if s["scope_status"] == "cross_application")
        self.assertEqual(len(row["application_ids"]), 2)
        self.assertTrue(all(row["scenario_id"] in a["threats"]["scenario_ids"] for a in r["applications"]))
        self.assertEqual(r["unique_modeled_scenario_count"], len({s["scenario_id"] for s in r["scenario_scopes"]}))

    def test_binding_changes_denied(self):
        self.claims["graph_id"] = "0" * 64
        with self.assertRaises(ContractError):
            self.result()
        self.claims = json.loads((ROOT / "defense/application_examples/claims.json").read_text())
        self.case["delivery_evidence"]["graph_id"] = "0" * 64
        with self.assertRaises(ContractError):
            self.result()
        self.case = synthetic_case()
        self.case["asset_mappings"]["detection_mappings"][0]["catalog_entry_digest"] = "0" * 64
        with self.assertRaises(ContractError):
            self.result()


if __name__ == "__main__":
    unittest.main()
