"""Fit/replay parity, immutable candidate storage, scope and input boundaries."""
from copy import deepcopy
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys
import tempfile
import unittest

from scripts.behavioral_baseline_store import BaselineStore, fit, replay, verify
from scripts.behavioral_engine import ROOT, load_detector, load_events, run

SCOPE = {"tenant_id": "tenant-a", "source_binding_id": "source-a"}
KEY = bytes(range(32))
DETECTORS = ROOT / "behavioral/detectors"
FIXTURES = ROOT / "tests/behavioral"
CASES = (
    ("endpoint/linux/command_frequency", "fixtures/command-frequency"),
    ("endpoint/windows/process_lineage", "cross-domain/windows"),
    ("cloud/api_operation_burst", "cross-domain/cloud"),
    ("ai/agent_tool_behavior", "cross-domain/ai"),
)


def fixture(case=CASES[0]):
    name, path = case
    d = load_detector(DETECTORS / name / "detector.yaml")
    train, evaluation = (load_events(FIXTURES / (path + suffix + ".jsonl"))
                         for suffix in ("-training", "-evaluation"))
    # The legacy Linux fixture intentionally permits missing IDs. Persistence
    # requires IDs, so generate distinct synthetic fixture IDs.
    for label, rows in (("training", train), ("evaluation", evaluation)):
        for i, e in enumerate(rows):
            e.setdefault("event", {}).setdefault("id", f"{label}-{i}")
    return d, train, evaluation


class PersistentBaselineTests(unittest.TestCase):
    def test_all_stateful_algorithms_match_batch(self):
        for case in CASES:
            with self.subTest(case=case[0]):
                d, train, evaluation = fixture(case)
                a = fit(d, train, SCOPE, "dataset-one", KEY)
                self.assertEqual(a["status"], "candidate_only")
                self.assertEqual(replay(d, a, evaluation, SCOPE, KEY), run(d, train, evaluation))
                self.assertEqual(fit(d, list(reversed(train)), SCOPE, "dataset-one", KEY), a)
                before = deepcopy(a)
                replay(d, a, evaluation, SCOPE, KEY)
                self.assertEqual(a, before)

    def test_minimized_rows_and_hmac_tags(self):
        d, train, evaluation = fixture()
        train[0]["process"]["command_line"] = "RAW_SECRET_ARGUMENT"
        a = fit(d, train, SCOPE, "dataset-one", KEY)
        encoded = json.dumps(a)
        for term in ("RAW_SECRET_ARGUMENT", "command_line", "training-0", "@timestamp"):
            self.assertNotIn(term, encoded)
        self.assertEqual(len(a["training_event_tags"]), len(train))
        self.assertEqual(sum(r["count"] for r in a["rows"]), a["fitted_count"])

    def test_reject_unsafe_inputs(self):
        d, train, evaluation = fixture()
        a = fit(d, train, SCOPE, "dataset-one", KEY)
        with self.assertRaisesRegex(ValueError, "scope"):
            replay(d, a, evaluation, {**SCOPE, "tenant_id": "another"}, KEY)
        with self.assertRaisesRegex(ValueError, "key"):
            replay(d, a, evaluation, SCOPE, b"x"*32)
        with self.assertRaisesRegex(ValueError, "key"):
            fit(d, train, SCOPE, "dataset-one", b"short")
        changed = deepcopy(d)
        changed["algorithm"]["baseline"]["minimum_observations"] += 1
        with self.assertRaisesRegex(ValueError, "detector_binding"):
            replay(changed, a, evaluation, SCOPE, KEY)
        stale = deepcopy(evaluation)
        stale[0]["@timestamp"] = train[0]["@timestamp"]
        with self.assertRaisesRegex(ValueError, "must_precede"):
            replay(d, a, stale, SCOPE, KEY)
        overlap = deepcopy(evaluation)
        overlap[0]["event"]["id"] = train[0]["event"]["id"]
        with self.assertRaisesRegex(ValueError, "overlap"):
            replay(d, a, overlap, SCOPE, KEY)
        missing = deepcopy(evaluation)
        del missing[0]["event"]["id"]
        with self.assertRaisesRegex(ValueError, "unique_event_ids"):
            replay(d, a, missing, SCOPE, KEY)
        with self.assertRaisesRegex(ValueError, "unique_event_ids"):
            fit(d, train + [train[0]], SCOPE, "dataset-one", KEY)
        with self.assertRaisesRegex(ValueError, "empty_baseline"):
            fit(d, [], SCOPE, "dataset-one", KEY)
        stateless = load_detector(DETECTORS / "identity/service_principal_sequence/detector.yaml")
        with self.assertRaisesRegex(ValueError, "stateless"):
            fit(stateless, [], SCOPE, "dataset-one", KEY)

    def test_authentication_after_digest_recomputed(self):
        from scripts.behavioral_baseline_store import _digest
        d, train, _ = fixture()
        a = fit(d, train, SCOPE, "dataset-one", KEY)
        a["dataset_id"] = "forged-dataset"
        a["snapshot_id"] = "baseline-" + _digest({k: v for k, v in a.items() if k != "snapshot_id"})
        with self.assertRaisesRegex(ValueError, "authentication"):
            verify(a, SCOPE, KEY)

    def test_restart_idempotence_and_read_only(self):
        d, train, evaluation = fixture()
        a = fit(d, train, SCOPE, "dataset-one", KEY)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "baseline.sqlite"
            with BaselineStore(p, SCOPE, KEY) as store:
                self.assertEqual(store.put(a), "stored_candidate")
                self.assertEqual(store.put(a), "already_stored")
                with self.assertRaisesRegex(ValueError, "dataset_reused"):
                    store.put(fit(d, train, SCOPE, "alias-dataset", KEY))
                changed = deepcopy(train)
                changed[0]["event"]["id"] = "modified"
                with self.assertRaisesRegex(ValueError, "dataset_reused"):
                    store.put(fit(d, changed, SCOPE, "dataset-one", KEY))
            before = p.read_bytes()
            with BaselineStore(p, SCOPE, KEY, read_only=True) as store:
                self.assertEqual(store.get(a["snapshot_id"]), a)
                self.assertEqual(replay(d, store.get(a["snapshot_id"]), evaluation, SCOPE, KEY),
                                 run(d, train, evaluation))
                with self.assertRaisesRegex(ValueError, "read_only"):
                    store.put(a)
            self.assertEqual(p.read_bytes(), before)
            if os.name == "posix":
                self.assertEqual(p.stat().st_mode & 0o777, 0o600)
            with self.assertRaisesRegex(ValueError, "binding"):
                BaselineStore(p, {**SCOPE, "source_binding_id": "different"}, KEY)
            with self.assertRaisesRegex(ValueError, "binding"):
                BaselineStore(p, SCOPE, b"x"*32)
            nofile = Path(tmp) / "missing.sqlite"
            with self.assertRaises(sqlite3.Error):
                BaselineStore(nofile, SCOPE, KEY, read_only=True)
            self.assertFalse(nofile.exists())

    def test_tampered_database_is_denied(self):
        d, train, _ = fixture()
        a = fit(d, train, SCOPE, "dataset-one", KEY)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "baseline.sqlite"
            with BaselineStore(p, SCOPE, KEY) as store:
                store.put(a)
                altered = deepcopy(a)
                altered["dataset_id"] = "forged"
                store.db.execute("UPDATE baseline_snapshots SET artifact_json=?", (json.dumps(altered),))
                with self.assertRaisesRegex(ValueError, "digest"):
                    store.get(a["snapshot_id"])

    def test_cli_fit_replay_and_no_overwrite(self):
        d, train, evaluation = fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            training, evalpath = root / "training.jsonl", root / "evaluation.jsonl"
            for path, rows in ((training, train), (evalpath, evaluation)):
                path.write_text("".join(json.dumps(e) + "\n" for e in rows))
            base = [sys.executable, str(ROOT / "scripts/run_behavioral_baseline.py"),
                    "--database", str(root / "baseline.sqlite"), "--tenant", "tenant-a",
                    "--source-binding", "source-a"]
            detector = str(DETECTORS / CASES[0][0] / "detector.yaml")
            env = {**os.environ, "WARDLATTICE_BASELINE_KEY": KEY.hex()}
            def invoke(args):
                return subprocess.run(base + args, env=env, text=True, capture_output=True)
            r = invoke(["fit", "--detector", detector, "--training", str(training), "--dataset-id", "one"])
            self.assertEqual(r.returncode, 0, r.stderr)
            sid = json.loads(r.stdout)["snapshot_id"]
            r = invoke(["inspect", "--snapshot", sid])
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertNotIn("rows", json.loads(r.stdout))
            out = root / "findings.json"
            cmd = ["replay", "--detector", detector, "--snapshot", sid, "--evaluation", str(evalpath),
                   "--output", str(out)]
            r = invoke(cmd)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(out.read_text()), run(d, train, evaluation))
            self.assertNotEqual(invoke(cmd).returncode, 0)
            self.assertEqual(json.loads(out.read_text()), run(d, train, evaluation))


if __name__ == "__main__":
    unittest.main()
