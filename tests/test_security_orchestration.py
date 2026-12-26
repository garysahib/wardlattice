"""Unified advisory cycle persistence, policy binding and replay tests."""
from copy import deepcopy
from pathlib import Path
import tempfile
import unittest

from defense.collection_runtime import poll_once
from defense.discovery import reconcile
from defense.engine import ContractError, digest
from defense.orchestration import OrchestrationStore, evaluate_cycle
from defense.threat_model import model
from scripts.build_synthetic_orchestration import synthetic_inputs
import json

AT = "2026-12-25T12:00:30Z"
LATER = "2026-12-25T12:00:31Z"


class OrchestrationTests(unittest.TestCase):
    def setUp(self):
        self.config, self.cycle, self.catalog = synthetic_inputs()

    def next_cycle(self, clear_triggers=False):
        cycle = deepcopy(self.cycle)
        cycle["cycle_id"] = "synthetic-cycle-02"
        cycle["evaluated_at"] = cycle["case"]["evaluated_at"] = LATER
        case = cycle["case"]
        graph_id = reconcile(case["bundle"], case["discovery_profile"], LATER)["graph_id"]
        for record in (case["context_claims"], case["delivery_evidence"], cycle["identity_claims"], cycle["change_triggers"]):
            record["graph_id"] = graph_id
        case["control_claims"]["threat_model_digest"] = digest(model(case["bundle"], case["discovery_profile"],
                                                     case["context_policy"], case["context_claims"], LATER))
        if clear_triggers:
            cycle["change_triggers"]["records"] = []
        return cycle

    def test_stage_bindings_and_determinism(self):
        r = evaluate_cycle(self.config, self.cycle, self.catalog)
        self.assertEqual(r["stage_digests"]["application_coverage"], digest(r["application_coverage"]))
        self.assertEqual(r["stage_digests"]["change_review"], digest(r["change_review"]))
        self.assertEqual(r["stage_digests"]["risk_review"], digest(r["risk_review"]))
        self.assertEqual(len(r["risk_review"]["review_rows"]), 51)
        self.assertEqual(len(r["change_review"]["change_reviews"]), 3)
        self.assertEqual(len(r["application_coverage"]["applications"]), 1)
        self.assertIsNone(r["risk_comparison"])
        self.assertFalse(r["live_authorization"])
        self.assertEqual(r, evaluate_cycle(self.config, self.cycle, self.catalog))

    def test_idempotence_restart_config_binding_and_report_integrity(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "test.db"
            with OrchestrationStore(path, self.config, self.catalog) as store:
                self.assertEqual(store.process(self.cycle, AT)["status"], "processed")
                self.assertEqual(store.process(self.cycle, AT)["status"], "already_processed")
                self.assertEqual(store.report(self.cycle["cycle_id"])["input_digest"], digest(self.cycle))
            with OrchestrationStore(path, self.config, self.catalog) as store:
                self.assertEqual(store.process(self.cycle, AT)["status"], "already_processed")
                modified = deepcopy(self.cycle)
                modified["change_triggers"]["records"] = []
                with self.assertRaisesRegex(ContractError, "cycle_id_conflict"):
                    store.process(modified, AT)
                store.db.execute("UPDATE orchestration_cycles SET report_json='{}'")
                with self.assertRaisesRegex(ContractError, "integrity"):
                    store.report(self.cycle["cycle_id"])
            modified_config = dict(self.config, config_id="other")
            with self.assertRaisesRegex(ContractError, "store_config_mismatch"):
                OrchestrationStore(path, modified_config, self.catalog)

    def test_replayed_change_rolls_back_and_next_cycle_can_compare(self):
        with OrchestrationStore(":memory:", self.config, self.catalog) as store:
            store.process(self.cycle, AT)
            second = self.next_cycle()
            with self.assertRaisesRegex(ContractError, "change_replayed"):
                store.process(second, LATER)
            self.assertEqual(store.db.execute("SELECT COUNT(*) FROM orchestration_cycles").fetchone()[0], 1)
            second["change_triggers"]["records"] = []
            second["previous_case"] = self.cycle["case"]
            self.assertEqual(store.process(second, LATER)["status"], "processed")
            r = store.report(second["cycle_id"])
            self.assertFalse(r["risk_comparison"]["closure_verified"])
            self.assertTrue(r["risk_comparison"]["changes"])
            self.assertEqual(store.db.execute("SELECT COUNT(*) FROM orchestration_changes").fetchone()[0], 3)

    def test_deny_modified_policies_catalog_and_scope(self):
        for field in ("identity_policy", "change_policy"):
            changed = deepcopy(self.cycle)
            changed[field]["policy_id"] = "other"
            with self.assertRaisesRegex(ContractError, "policy_mismatch"):
                evaluate_cycle(self.config, changed, self.catalog)
        changed = deepcopy(self.cycle)
        changed["case"]["monitor_policy"]["policy_id"] = "other"
        with self.assertRaisesRegex(ContractError, "case_policy_mismatch"):
            evaluate_cycle(self.config, changed, self.catalog)
        altered_catalog = deepcopy(self.catalog)
        altered_catalog["detections"] = []
        with self.assertRaisesRegex(ContractError, "catalog_binding"):
            evaluate_cycle(self.config, self.cycle, altered_catalog)
        changed = dict(self.cycle, tenant_id="other")
        with self.assertRaisesRegex(ContractError, "scope_mismatch"):
            evaluate_cycle(self.config, changed, self.catalog)

    def test_future_stale_capacity_order_and_inbox(self):
        config = dict(self.config, max_retained_cycles=1)
        with tempfile.TemporaryDirectory() as tmp, OrchestrationStore(":memory:", config, self.catalog) as store:
            with self.assertRaisesRegex(ContractError, "stale_or_future"):
                store.process(self.cycle, "2026-12-25T12:00:29Z")
            with self.assertRaisesRegex(ContractError, "stale_or_future"):
                store.process(self.cycle, "2026-12-25T13:00:30Z")
            inbox = Path(tmp)
            p = inbox / "cycle.json"
            p.write_text(json.dumps(self.cycle))
            (inbox / "bad.json").write_text('{"cycle":1,"cycle":2}')
            (inbox / "symlink.json").symlink_to(p)
            statuses = {r["file"]: r["status"] for r in poll_once(store, inbox, AT)}
            self.assertEqual(statuses, {"cycle.json": "processed", "bad.json": "rejected", "symlink.json": "rejected"})
            self.assertTrue(p.exists())
            with self.assertRaisesRegex(ContractError, "out_of_order"):
                store.process(dict(self.cycle, cycle_id="different"), AT)
            with self.assertRaisesRegex(ContractError, "capacity"):
                store.process(self.next_cycle(clear_triggers=True), LATER)


if __name__ == "__main__":
    unittest.main()
