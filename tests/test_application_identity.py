"""Synthetic membership contracts; no live service catalog or identity assertions."""
import json
from copy import deepcopy
from pathlib import Path
import unittest

from defense.application_identity import resolve
from defense.discovery import reconcile
from defense.engine import ContractError

ROOT = Path(__file__).resolve().parents[1] / "defense"
AT = "2026-12-25T12:00:30Z"


def read(path):
    return json.loads((ROOT / path).read_text())


class ApplicationIdentityTests(unittest.TestCase):
    def setUp(self):
        self.bundle = read("discovery_examples/current.json")
        self.profile = read("discovery_examples/profile.json")
        self.policy = read("application_examples/policy.json")
        self.claims = read("application_examples/claims.json")

    def result(self):
        return resolve(self.bundle, self.profile, self.policy, self.claims, AT)

    def members(self):
        return {m["member_key"]["kind"]: m for m in self.result()["members"]}

    def test_exact_membership_and_unknown(self):
        result = self.result()
        members = self.members()
        self.assertEqual(result["summary"]["reported_memberships"], 2)
        self.assertEqual(members["workload"]["status"], "reported_membership")
        self.assertEqual(members["artifact"]["status"], "reported_membership")
        self.assertEqual(members["service"]["status"], "insufficient_corroboration")
        self.assertEqual(members["cloud_compute"]["status"], "unassigned")
        self.assertEqual(members["ai_tool"]["status"], "member_not_current")
        self.assertEqual(len(result["applications"][0]["reported_member_ids"]), 2)
        self.assertFalse(result["live_authorization"])
        self.assertEqual(result, self.result())

    def test_same_upstream_not_corroboration(self):
        self.policy["minimum_groups"] = 1
        self.policy["sources"][1]["independence_group"] = self.policy["sources"][0]["independence_group"]
        member = self.members()["workload"]
        self.assertEqual(len(member["fresh_candidates"][0]["attributed_groups"]), 1)
        self.policy["minimum_groups"] = 2
        with self.assertRaises(ContractError):
            self.result()

    def test_repository_artifact_workload_membership_preserves_exact_ids(self):
        batch = deepcopy(next(b for b in self.bundle["batches"] if b["slice"]["kind"] == "application"))
        repo = {"tenant_id": self.bundle["tenant_id"], "namespace": "github.lab.org", "kind": "source_repository",
                "native_id": "github.com/repository/123"}
        member_slice = {"namespace": repo["namespace"], "kind": repo["kind"]}
        batch.update(batch_id="repository-batch", coverage_evidence_id="repository-coverage",
                     slice=member_slice, asset_count=1, relationship_count=0, relationships=[])
        batch["observations"][0].update(asset=repo, evidence_id="repository-observation")
        self.bundle["batches"].append(batch)
        source = next(s for s in self.profile["sources"] if s["source_id"] == batch["source_id"])
        source["expected_slices"].append(member_slice)
        for source in self.policy["sources"]:
            source["allowed_pairs"].append({"application": {"namespace": "enterprise.lab", "kind": "application"},
                                             "member": member_slice})
            claim = deepcopy(self.claims["claims"][0])
            claim.update(member=repo, source_id=source["source_id"],
                         evidence_id=source["source_id"] + "-repository")
            self.claims["claims"].append(claim)
        self.claims["graph_id"] = reconcile(self.bundle, self.profile, AT)["graph_id"]
        result = self.result()
        self.assertEqual(result["summary"]["reported_memberships"], 3)
        self.assertEqual(self.members()["source_repository"]["member_key"], repo)
        self.assertEqual(len(result["applications"][0]["reported_member_ids"]), 3)

    def test_conflicting_even_if_other_candidate_missing(self):
        alternative = deepcopy(self.claims["claims"][0])
        alternative["application"]["native_id"] = "other-application"
        alternative["evidence_id"] = "conflicting-application"
        self.claims["claims"].append(alternative)
        member = self.members()["workload"]
        self.assertEqual(member["status"], "conflicting_or_shared")
        self.assertIsNone(member["application_id"])
        self.assertEqual(len(member["fresh_candidates"]), 2)

    def test_stale_and_missing_application(self):
        for claim in self.claims["claims"]:
            if claim["member"]["kind"] == "workload":
                claim["observed_at"] = "2026-12-25T11:00:00Z"
            if claim["member"]["kind"] == "artifact":
                claim["application"]["native_id"] = "unknown-application"
        members = self.members()
        self.assertEqual(members["workload"]["status"], "stale_claims")
        self.assertEqual(members["artifact"]["status"], "application_not_current")
        self.assertEqual(len(self.result()["applications"]), 1)

    def test_missing_member_no_synthetic_asset(self):
        for claim in self.claims["claims"]:
            if claim["member"]["kind"] == "workload":
                claim["member"]["native_id"] = "missing-workload"
        missing = next(m for m in self.result()["members"] if m["member_key"]["native_id"] == "missing-workload")
        self.assertEqual(missing["status"], "member_not_current")
        self.assertIsNone(missing["application_id"])
        self.assertEqual(len(self.result()["applications"][0]["reported_member_ids"]), 1)

    def test_deny_malformed_unauthorized_replayed(self):
        for field, bad in (("source_id", "unknown"), ("observed_at", "2026-12-25T12:01:00Z")):
            original = deepcopy(self.claims)
            self.claims["claims"][0][field] = bad
            with self.assertRaises(ContractError):
                self.result()
            self.claims = original
        self.claims["claims"].append(deepcopy(self.claims["claims"][0]))
        with self.assertRaises(ContractError):
            self.result()
        self.claims["claims"].pop()
        self.claims["graph_id"] = "0" * 64
        with self.assertRaises(ContractError):
            self.result()

    def test_deny_cross_tenant_and_pair_scope(self):
        original = deepcopy(self.claims)
        self.claims["claims"][0]["member"]["tenant_id"] = "other-tenant"
        with self.assertRaises(ContractError):
            self.result()
        self.claims = original
        self.claims["claims"][0]["application"]["namespace"] = "other-application-namespace"
        with self.assertRaises(ContractError):
            self.result()

    def test_graph_recomputed_and_bound(self):
        self.bundle["bundle_id"] = "new-graph"
        with self.assertRaises(ContractError):
            self.result()
        self.claims["graph_id"] = reconcile(self.bundle, self.profile, AT)["graph_id"]
        self.assertNotEqual(self.result()["view_id"], "")


if __name__ == "__main__":
    unittest.main()
