"""Application context remains scoped, evidence-bound and advisory."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from defense.application_context import review
from defense.discovery import reconcile
from defense.engine import ContractError

ROOT = Path(__file__).resolve().parents[1] / "defense"
AT = "2026-12-25T12:00:30Z"


def read(path):
    return json.loads((ROOT / path).read_text())


class ApplicationContextTests(unittest.TestCase):
    def setUp(self):
        self.b = read("discovery_examples/current.json")
        self.p = read("discovery_examples/profile.json")
        self.ip = read("application_examples/policy.json")
        self.ic = read("application_examples/claims.json")
        self.cp = read("context_examples/policy.json")
        self.cc = read("context_examples/claims.json")

    def result(self):
        return review(self.b, self.p, self.ip, self.ic, self.cp, self.cc, AT)

    def test_scoped_context_and_no_attribute_inheritance(self):
        r = self.result()
        app = r["applications"][0]
        by_id = {a["asset_id"]: a for a in r["context_graph"]["assets"]}
        self.assertEqual({by_id[i]["key"]["kind"] for i in app["scoped_asset_ids"]},
                         {"application", "workload", "artifact"})
        self.assertEqual({by_id[i]["key"]["kind"] for i in app["unresolved_candidate_member_ids"]},
                         {"ai_tool", "service"})
        a = next(g for g in app["context_gaps"] if by_id[g["asset_id"]]["key"]["kind"] == "artifact")
        self.assertIn("inventory_attributes:environment", a["fields"])
        self.assertIn("context:trust_zone", a["fields"])
        self.assertEqual(app["application_context_completeness"], "not_established")
        self.assertFalse(r["live_authorization"])
        self.assertEqual(r, self.result())

    def test_flow_and_relationship_separation(self):
        r = self.result()
        by_id = {f["flow_id"]: f for f in r["context_graph"]["flows"]}
        internal = next(f for f in r["flow_boundaries"] if f["application_boundary"] == "internal_application")
        self.assertEqual(internal["trust_boundary"], "same_zone")
        self.assertEqual(by_id[internal["flow_id"]]["from_key"]["kind"], "application")
        cross = next(f for f in r["flow_boundaries"] if f["trust_boundary"] == "cross_zone")
        self.assertEqual(cross["application_boundary"], "application_boundary_unknown")
        self.assertTrue(cross["context_review_required"])
        self.assertIn("endpoint_not_current", {f["application_boundary"] for f in r["flow_boundaries"]})
        self.assertIn("endpoint_not_current", {f["application_boundary"] for f in r["relationship_boundaries"]})
        self.assertEqual(len(r["relationship_boundaries"]), len(r["context_graph"]["inventory_relationships"]))

    def test_cross_application_boundary_requires_both_memberships(self):
        batch = next(b for b in self.b["batches"] if b["slice"]["kind"] == "application")
        second = deepcopy(batch["observations"][0])
        second["asset"]["native_id"] = "other-application"
        second["evidence_id"] = "second-application-observation"
        batch["observations"].append(second)
        batch["asset_count"] += 1
        service_claim = next(c for c in self.ic["claims"] if c["member"]["kind"] == "service")
        service_claim["application"] = deepcopy(second["asset"])
        self.ic["claims"].append(dict(service_claim, source_id="service-catalog", evidence_id="second-service-membership"))
        graph_id = reconcile(self.b, self.p, AT)["graph_id"]
        self.ic["graph_id"] = self.cc["graph_id"] = graph_id
        r = self.result()
        boundary = next(f for f in r["flow_boundaries"] if f["trust_boundary"] == "cross_zone")
        self.assertEqual(boundary["application_boundary"], "cross_application")
        self.assertNotEqual(boundary["from_application_id"], boundary["to_application_id"])
        self.assertTrue(boundary["context_review_required"])
        self.assertTrue(all(boundary["flow_id"] in a["flow_ids"] for a in r["applications"]))

    def test_stale_flow_and_unresolved_membership(self):
        for claim in self.cc["flow_claims"]:
            if claim["from"]["kind"] == "application":
                claim["observed_at"] = "2026-12-01T00:00:00Z"
        r = self.result()
        flow = next(f for f in r["flow_boundaries"] if f["trust_boundary"] == "flow_stale")
        self.assertEqual(flow["application_boundary"], "evidence_stale")
        self.assertTrue(flow["context_review_required"])
        self.ic["claims"] = [c for c in self.ic["claims"] if c["member"]["kind"] != "workload"]
        r = self.result()
        self.assertEqual(len(r["applications"][0]["scoped_asset_ids"]), 2)

    def test_both_inputs_must_bind_same_recomputed_graph(self):
        for claims in (self.ic, self.cc):
            old = claims["graph_id"]
            claims["graph_id"] = "0" * 64
            with self.assertRaises(ContractError):
                self.result()
            claims["graph_id"] = old
        self.cc["tenant_id"] = "other-tenant"
        with self.assertRaises(ContractError):
            self.result()


if __name__ == "__main__":
    unittest.main()
