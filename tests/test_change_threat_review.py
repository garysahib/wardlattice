"""Read-only change review and exact graph joins using synthetic feed records."""
from copy import deepcopy
import json
from pathlib import Path
import unittest

from defense.change_monitor import ChangeFeed
from defense.change_threat_review import review
from defense.discovery import asset_id, reconcile
from defense.engine import ContractError

ROOT = Path(__file__).resolve().parents[1] / "defense"
AT = "2026-12-25T12:00:30Z"


def read(path):
    return json.loads((ROOT / path).read_text())


class ChangeThreatReviewTests(unittest.TestCase):
    def setUp(self):
        self.b = read("discovery_examples/current.json")
        self.p = read("discovery_examples/profile.json")
        self.ip = read("application_examples/policy.json")
        self.ic = read("application_examples/claims.json")
        self.cp = read("context_examples/policy.json")
        self.cc = read("context_examples/claims.json")
        self.policy = read("change_threat_examples/policy.json")
        self.triggers = read("change_threat_examples/triggers.json")

    def result(self):
        return review(self.b, self.p, self.ip, self.ic, self.cp, self.cc,
                      self.policy, self.triggers, AT)

    def add_asset(self, source_kind, key):
        original = next(b for b in self.b["batches"] if b["slice"]["kind"] == source_kind)
        batch = deepcopy(original)
        sl = {k: key[k] for k in ("namespace", "kind")}
        batch.update(batch_id="extra-batch-" + key["kind"], coverage_evidence_id="extra-coverage-" + key["kind"],
                     slice=sl, asset_count=1, relationship_count=0, relationships=[])
        batch["observations"][0].update(asset=key, evidence_id="extra-asset-" + key["kind"])
        self.b["batches"].append(batch)
        source = next(s for s in self.p["sources"] if s["source_id"] == batch["source_id"])
        source["expected_slices"].append(sl)
        graph_id = reconcile(self.b, self.p, AT)["graph_id"]
        self.ic["graph_id"] = self.cc["graph_id"] = self.triggers["graph_id"] = graph_id

    def direct_trigger(self, scope, stream, key):
        self.policy["rules"].append({"scope": scope, "stream": stream, "subject_mode": "graph_asset_id",
                                     "max_age_seconds": 600, "slices": [{k: key[k] for k in ("namespace", "kind")}],
                                     "mappings": []})
        with ChangeFeed(":memory:", scope) as feed, feed.transaction():
            feed.snapshot(stream, "2026-12-25T12:00:00Z", {asset_id(key): {"synthetic": True}}, ["threat_model"])
            self.triggers["records"].extend(feed.read()["records"])

    def test_mapped_argo_and_terraform_route_one_application(self):
        r = self.result()
        self.assertEqual(len(r["application_reviews"]), 1)
        app = r["application_reviews"][0]
        self.assertEqual(len(app["trigger_change_ids"]), 2)
        self.assertTrue(app["scenario_ids"])
        self.assertEqual({c["status"] for c in r["change_reviews"]}, {"application_review", "unresolved_subject"})
        scenario_ids = {s["scenario_id"] for s in r["threat_model"]["scenarios"]}
        self.assertTrue(set(app["scenario_ids"]) <= scenario_ids)
        self.assertFalse(r["closure_verified"])
        self.assertFalse(r["live_authorization"])
        self.assertEqual(r, self.result())

    def test_github_direct_subject_and_scope(self):
        key = {"tenant_id": self.b["tenant_id"], "namespace": "github.lab.org", "kind": "source_repository",
               "native_id": "github.com/repository/123"}
        self.add_asset("application", key)
        scope = {"tenant_id": key["tenant_id"], "provider": "github", "binding_id": "synthetic-gh",
                 "namespace": key["namespace"], "installation_id": "123", "app_id": "456", "owner_id": "789",
                 "repository_selection": "selected"}
        self.direct_trigger(scope, "github_inventory", key)
        r = self.result()
        row = next(c for c in r["change_reviews"] if c["stream"] == "github_inventory")
        self.assertEqual(row["status"], "asset_review")
        self.assertTrue(row["direct_scenario_ids"])
        self.policy["rules"][-1]["slices"][0]["namespace"] = "wrong-namespace"
        with self.assertRaises(ContractError):
            self.result()

    def test_aws_direct_account_region_scope(self):
        tenant = self.b["tenant_id"]
        key = {"tenant_id": tenant, "namespace": "aws.000000000000.us-west-2", "kind": "cloud_compute",
               "native_id": "arn:aws:lambda:us-west-2:000000000000:function:synthetic"}
        self.add_asset("cloud_compute", key)
        scope = {"tenant_id": tenant, "provider": "aws_environment", "environment": "production",
                 "account_id": "000000000000", "region": "us-west-2", "cluster_uid": "synthetic-uid",
                 "namespace": "ack"}
        self.direct_trigger(scope, "aws_lambda_function", key)
        row = next(c for c in self.result()["change_reviews"] if c["stream"] == "aws_lambda_function")
        self.assertEqual(row["asset_id"], asset_id(key))
        self.assertEqual(row["status"], "asset_review")
        self.policy["rules"][-1]["scope"]["account_id"] = "111111111111"
        with self.assertRaises(ContractError):
            self.result()

    def test_stale_unmapped_and_missing_evidence_do_not_assign(self):
        self.triggers["records"][0]["observed_at"] = "2026-12-25T10:00:00Z"
        r = self.result()
        row = next(c for c in r["change_reviews"] if c["status"] == "stale_trigger")
        self.assertFalse(row["direct_scenario_ids"])
        self.assertIsNone(row["application_id"])
        self.policy["rules"][1]["mappings"][0]["asset"]["native_id"] = "missing-workload"
        self.assertFalse(self.result()["application_reviews"])

    def test_deny_cross_tenant_stream_replay_or_future(self):
        for field, value in (("observed_at", "2026-12-25T12:01:00Z"), ("live_authorization", True)):
            saved = deepcopy(self.triggers)
            self.triggers["records"][0][field] = value
            with self.assertRaises(ContractError):
                self.result()
            self.triggers = saved
        saved = deepcopy(self.triggers)
        self.triggers["records"][0]["scope"]["tenant_id"] = "other-tenant"
        with self.assertRaises(ContractError):
            self.result()
        self.triggers = saved
        self.triggers["records"][0]["evidence"]["source"] = "unknown-stream"
        with self.assertRaises(ContractError):
            self.result()
        self.triggers = read("change_threat_examples/triggers.json")
        self.triggers["records"].append(deepcopy(self.triggers["records"][0]))
        with self.assertRaises(ContractError):
            self.result()

    def test_graph_binding_and_mapping_scope(self):
        self.triggers["graph_id"] = "0" * 64
        with self.assertRaises(ContractError):
            self.result()
        self.triggers = read("change_threat_examples/triggers.json")
        self.policy["rules"][0]["mappings"][0]["asset"]["namespace"] = "foreign"
        with self.assertRaises(ContractError):
            self.result()


if __name__ == "__main__":
    unittest.main()
