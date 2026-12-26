"""Synthetic event-time fixture parity and fail-closed stream boundaries."""
from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from scripts.behavioral_baseline_store import BaselineStore, fit
from scripts.behavioral_engine import ROOT, load_detector, load_events, run
from scripts.behavioral_stream import EventTimeSession

SCOPE = {"tenant_id": "tenant-one", "source_binding_id": "source-one"}
KEY = bytes(range(32))
START = "2026-12-25T09:00:00Z"
END = "2026-12-25T14:00:00Z"
CASES = (
    ("endpoint/linux/command_frequency", "fixtures/command-frequency", "fixtures/command-frequency"),
    ("endpoint/windows/process_lineage", "cross-domain/windows", "cross-domain/windows"),
    ("cloud/api_operation_burst", "cross-domain/cloud", "cross-domain/cloud"),
    ("ai/agent_tool_behavior", "cross-domain/ai", "cross-domain/ai"),
    ("identity/service_principal_sequence", "cross-domain/empty", "cross-domain/identity"),
)


def material(case):
    name, trainpath, evalpath = case
    d = load_detector(ROOT / "behavioral/detectors" / name / "detector.yaml")
    train, evaluation = (load_events(ROOT / "tests/behavioral" / path)
                         for path in (trainpath + "-training.jsonl", evalpath + "-evaluation.jsonl"))
    for label, rows in (("train", train), ("eval", evaluation)):
        for i, row in enumerate(rows):
            row.setdefault("event", {}).setdefault("id", f"{label}-{i}")
    a = fit(d, train, SCOPE, "dataset", KEY) if train else None
    return d, train, evaluation, a


def session(d, a, initial=START, **kwargs):
    return EventTimeSession(d, SCOPE, initial, artifact=a, key=KEY if a else None, **kwargs)


def canonical(findings):
    return sorted(json.dumps(f, sort_keys=True) for f in findings)


class EventTimeTests(unittest.TestCase):
    def test_all_five_algorithms_match_batch_when_out_of_order(self):
        for case in CASES:
            with self.subTest(case=case[0]):
                d, train, evaluation, a = material(case)
                s = session(d, a)
                for e in reversed(evaluation):
                    self.assertEqual(s.ingest(SCOPE, e), "accepted")
                    self.assertEqual(s.ingest(SCOPE, e), "duplicate")
                self.assertEqual(s.pending_count, len(evaluation))
                self.assertEqual(canonical(s.advance(SCOPE, END)), canonical(run(d, train, evaluation)))
                self.assertEqual(s.pending_count, 0)
                self.assertEqual(s.advance(SCOPE, END), [])
                self.assertEqual(s.ingest(SCOPE, evaluation[0]), "duplicate")

    def test_windows_close_only_at_end_and_no_late_reopening(self):
        d, train, evaluation, a = material(CASES[0])
        s = session(d, a)
        for e in evaluation:
            s.ingest(SCOPE, e)
        self.assertEqual(s.advance(SCOPE, "2026-12-25T12:59:59Z"), [])
        self.assertEqual(canonical(s.advance(SCOPE, "2026-12-25T13:00:00Z")),
                         canonical(run(d, train, evaluation)))
        late = deepcopy(evaluation[0])
        late["event"]["id"] = "late"
        with self.assertRaisesRegex(ValueError, "late_event"):
            s.ingest(SCOPE, late)
        self.assertEqual(s.pending_count, 0)
        self.assertEqual(s.advance(SCOPE, END), [])

    def test_identity_sequence_crosses_watermarks_and_inclusive_endpoint(self):
        d, _, evaluation, _ = material(CASES[4])
        first, second = deepcopy(evaluation)
        second["@timestamp"] = "2026-12-25T10:30:00Z"
        s = session(d, None)
        s.ingest(SCOPE, first)
        self.assertEqual(s.advance(SCOPE, "2026-12-25T10:30:00Z"), [])
        # Exactly the watermark is still admissible, and the end of the
        # sequence horizon is inclusive.
        s.ingest(SCOPE, second)
        result = s.advance(SCOPE, "2026-12-25T10:30:01Z")
        self.assertEqual(result, run(d, [], [first, second]))
        self.assertEqual(s.advance(SCOPE, "2026-12-25T11:01:00Z"), [])
        self.assertEqual(s.pending_count, 0)

    def test_identity_incremental_starts_are_emitted_once(self):
        d, _, evaluation, _ = material(CASES[4])
        first, second = deepcopy(evaluation)
        another = deepcopy(first)
        another["event"]["id"] = "another-first"
        another["@timestamp"] = "2026-12-25T10:10:00Z"
        s = session(d, None)
        for e in (first, another, second):
            s.ingest(SCOPE, e)
        first_result = s.advance(SCOPE, "2026-12-25T10:31:00Z")
        self.assertEqual(len(first_result), 1)
        second_result = s.advance(SCOPE, "2026-12-25T10:41:00Z")
        self.assertEqual(len(second_result), 1)
        self.assertEqual(canonical(first_result + second_result), canonical(run(d, [], [first, another, second])))
        self.assertEqual(s.advance(SCOPE, END), [])
        self.assertEqual(s.pending_count, 0)

    def test_identity_prefers_earliest_arrival_by_event_time(self):
        d, _, evaluation, _ = material(CASES[4])
        first, late_second = deepcopy(evaluation)
        early_second = deepcopy(late_second)
        early_second["@timestamp"] = "2026-12-25T10:05:00Z"
        early_second["event"]["id"] = "early"
        s = session(d, None)
        for e in (late_second, first, early_second):
            s.ingest(SCOPE, e)
        self.assertEqual(s.advance(SCOPE, END), run(d, [], [first, early_second, late_second]))

    def test_reject_scope_regression_future_conflict_and_missing_id(self):
        d, _, evaluation, a = material(CASES[0])
        s = session(d, a)
        e = evaluation[0]
        wrong = {**SCOPE, "tenant_id": "elsewhere"}
        with self.assertRaisesRegex(ValueError, "scope_mismatch"):
            s.ingest(wrong, e)
        with self.assertRaisesRegex(ValueError, "scope_mismatch"):
            s.advance(wrong, END)
        with self.assertRaisesRegex(ValueError, "regression"):
            s.advance(SCOPE, "2026-12-25T08:59:59Z")
        future = deepcopy(e)
        future["@timestamp"] = "2026-12-27T12:00:00Z"
        with self.assertRaisesRegex(ValueError, "future_event"):
            s.ingest(SCOPE, future)
        missing = deepcopy(e)
        del missing["event"]["id"]
        with self.assertRaisesRegex(ValueError, "stable_event_id"):
            s.ingest(SCOPE, missing)
        s.ingest(SCOPE, e)
        changed = deepcopy(e)
        changed["process"]["name"] = "other"
        with self.assertRaisesRegex(ValueError, "conflicting_duplicate"):
            s.ingest(SCOPE, changed)
        self.assertEqual(s.pending_count, 1)
        self.assertEqual(s.watermark, START)

    def test_training_binding_and_content_boundaries(self):
        d, train, evaluation, a = material(CASES[0])
        s = session(d, a)
        for row in (train[0],):
            early = session(d, a, initial="2026-12-01T00:00:00Z", max_future_seconds=604800)
            with self.assertRaisesRegex(ValueError, "training_overlap"):
                early.ingest(SCOPE, row)
        e = deepcopy(evaluation[0])
        e["event"]["id"] = train[0]["event"]["id"]
        with self.assertRaisesRegex(ValueError, "training_event_overlap"):
            s.ingest(SCOPE, e)
        with self.assertRaisesRegex(ValueError, "scope"):
            EventTimeSession(d, {**SCOPE, "source_binding_id": "elsewhere"}, START, artifact=a, key=KEY)
        with self.assertRaisesRegex(ValueError, "artifact"):
            session(d, None)
        changed = deepcopy(d)
        changed["algorithm"]["baseline"]["minimum_observations"] += 1
        with self.assertRaisesRegex(ValueError, "detector_binding"):
            session(changed, a)
        identity, _, _, _ = material(CASES[4])
        with self.assertRaisesRegex(ValueError, "stateless"):
            session(identity, a)

    def test_capacity_and_failed_advance_leave_state_unchanged(self):
        d, _, evaluation, a = material(CASES[0])
        s = session(d, a)
        e = deepcopy(evaluation[0])
        e["process"]["command_line"] = "RAW_SECRET_ARGUMENT"
        with patch("scripts.behavioral_stream.MAX_SESSION_EVENTS", 1):
            s.ingest(SCOPE, e)
            self.assertNotIn("RAW_SECRET_ARGUMENT", repr(s._pending))
            with self.assertRaisesRegex(ValueError, "capacity"):
                s.ingest(SCOPE, evaluation[1])
            with patch("scripts.behavioral_stream.replay", side_effect=ValueError("test_failure")):
                with self.assertRaisesRegex(ValueError, "test_failure"):
                    s.advance(SCOPE, END)
            self.assertEqual(s.pending_count, 1)
            self.assertEqual(s.watermark, START)
            s.advance(SCOPE, END)
            self.assertEqual(s.pending_count, 0)
            later = deepcopy(evaluation[1])
            later["@timestamp"] = END
            with self.assertRaisesRegex(ValueError, "capacity"):
                s.ingest(SCOPE, later)

    def test_cli_explicit_final_watermark_and_snapshot_selection(self):
        d, _, evaluation, a = material(CASES[1])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path, db, out = root / "commands.jsonl", root / "baseline.sqlite", root / "result.json"
            with BaselineStore(db, SCOPE, KEY) as store:
                store.put(a)
            cmd = [sys.executable, str(ROOT / "scripts/run_behavioral_stream.py"),
                   "--detector", str(ROOT / "behavioral/detectors" / CASES[1][0] / "detector.yaml"),
                   "--tenant", SCOPE["tenant_id"], "--source-binding", SCOPE["source_binding_id"],
                   "--start-watermark", START, "--commands", str(path), "--output", str(out),
                   "--database", str(db), "--snapshot", a["snapshot_id"]]
            def invoke(rows):
                path.write_text("".join(json.dumps(c) + "\n" for c in rows))
                return subprocess.run(cmd, capture_output=True, text=True,
                                      env={**os.environ, "WARDLATTICE_BASELINE_KEY": KEY.hex()})
            rows = [{"type": "event", "event": e} for e in evaluation]
            self.assertNotEqual(invoke(rows).returncode, 0)
            self.assertFalse(out.exists())
            r = invoke(rows + [{"type": "watermark", "timestamp": END}])
            self.assertEqual(r.returncode, 0, r.stderr)
            report = json.loads(out.read_text())
            self.assertEqual(report["snapshot_id"], a["snapshot_id"])
            self.assertEqual(report["accepted_events"], len(evaluation))
            self.assertTrue(report["findings"])
            self.assertNotEqual(invoke(rows + [{"type": "watermark", "timestamp": END}]).returncode, 0)


if __name__ == "__main__":
    unittest.main()
