"""Registry compatibility, bounded input and training/evaluation isolation."""
from copy import deepcopy
from pathlib import Path
import json
import tempfile
import unittest

from scripts.behavioral_engine import ROOT, MAX_EVENTS, load_detector, load_events, run, validate_detector
from scripts.run_behavioral_detection import run_detector
from scripts.run_behavioral_pack import RUNNERS

DETECTORS = ROOT / "behavioral/detectors"
FIXTURES = ROOT / "tests/behavioral"
CASES = (
    ("endpoint/linux/command_frequency", "fixtures/command-frequency", "fixtures/command-frequency"),
    ("endpoint/windows/process_lineage", "cross-domain/windows", "cross-domain/windows"),
    ("identity/service_principal_sequence", "cross-domain/empty", "cross-domain/identity"),
    ("cloud/api_operation_burst", "cross-domain/cloud", "cross-domain/cloud"),
    ("ai/agent_tool_behavior", "cross-domain/ai", "cross-domain/ai"),
)


def fixture(case):
    name, train, evaluation = case
    d = load_detector(DETECTORS / name / "detector.yaml")
    return d, load_events(FIXTURES / (train + "-training.jsonl")), load_events(FIXTURES / (evaluation + "-evaluation.jsonl"))


class UnifiedEngineTests(unittest.TestCase):
    def test_parity_for_all_registered_algorithms(self):
        for case in CASES:
            with self.subTest(case=case[0]):
                d, train, evaluation = fixture(case)
                legacy = run_detector if d["id"] == "linux-command-frequency-anomaly" else RUNNERS[d["id"]]
                out = run(d, train, evaluation)
                self.assertEqual(out, legacy(d, train, evaluation))
                self.assertTrue(out)
                self.assertNotIn("command_line", json.dumps(out))

    def test_yaml_algorithm_reuse_with_explicit_new_id(self):
        d, train, evaluation = fixture(CASES[0])
        d["id"] = "custom-command-frequency"
        self.assertEqual(validate_detector(d), "command_frequency")
        result = run(d, train, evaluation)
        self.assertTrue(all(f["detector_id"] == d["id"] for f in result))
        d["id"] = "linux-command-frequency-anomaly"
        d["algorithm"].pop("kind")
        self.assertTrue(run(d, train, evaluation))

    def test_wrong_kind_parameters_or_security_metadata_rejected(self):
        d, train, evaluation = fixture(CASES[0])
        for mutate in (
            lambda x: x["algorithm"].update(kind="api_operation_burst"),
            lambda x: x["algorithm"]["baseline"].update(minimum_observations=True),
            lambda x: x["algorithm"]["evaluation"].update(window_minutes=0),
            lambda x: x["algorithm"]["evaluation"].update(spike_multiplier=float("inf")),
            lambda x: x["algorithm"]["evaluation"].update(unknown_parameter=1),
            lambda x: x["algorithm"]["baseline"]["governance"].update(automatic_online_learning=True),
            lambda x: x["algorithm"]["baseline"].update(scope=["host.name"]),
            lambda x: x.update(status="deprecated"),
        ):
            other = deepcopy(d)
            mutate(other)
            with self.subTest(config=other["algorithm"]), self.assertRaises(ValueError):
                run(other, train, evaluation)

    def test_training_evaluation_overlap_and_stateless_training_rejected(self):
        d, train, evaluation = fixture(CASES[1])
        overlap = deepcopy(evaluation)
        overlap[0]["event"]["id"] = train[0]["event"]["id"]
        with self.assertRaisesRegex(ValueError, "event_overlap"):
            run(d, train, overlap)
        old = deepcopy(evaluation)
        old[0]["@timestamp"] = train[0]["@timestamp"]
        with self.assertRaisesRegex(ValueError, "training_must_precede"):
            run(d, train, old)
        d, _, evaluation = fixture(CASES[2])
        with self.assertRaisesRegex(ValueError, "empty_training"):
            run(d, evaluation, evaluation)

    def test_malformed_required_fields_and_event_limit_rejected(self):
        d, train, evaluation = fixture(CASES[3])
        missing = deepcopy(evaluation)
        del missing[0]["cloud"]["actor"]["id"]
        with self.assertRaisesRegex(ValueError, "required_telemetry"):
            run(d, train, missing)
        with self.assertRaisesRegex(ValueError, "event_limit"):
            run(d, train, [evaluation[0]] * (MAX_EVENTS + 1))

    def test_duplicate_keys_yaml_alias_nonfinite_json_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = root / "detector.yaml"
            p.write_text("id: one\nid: two\n")
            with self.assertRaisesRegex(ValueError, "mapping_key"):
                load_detector(p, root)
            p.write_text("name: &name original\nother: *name\n")
            with self.assertRaisesRegex(ValueError, "alias"):
                load_detector(p, root)
            p = root / "events.jsonl"
            for value in ('{"id":1,"id":2}', '{"number":NaN}', '{"number":1e999}'):
                p.write_text(value)
                with self.assertRaises(ValueError):
                    load_events(p)

    def test_legacy_entrypoint_family_restriction(self):
        d, train, evaluation = fixture(CASES[4])
        with self.assertRaisesRegex(ValueError, "entrypoint"):
            run(d, train, evaluation, {"command_frequency"})


if __name__ == "__main__":
    unittest.main()
