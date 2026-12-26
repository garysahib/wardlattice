"""Reusable categorical profiles, exact thresholds and execution-path parity."""
from copy import deepcopy
import json
from pathlib import Path
import tempfile
import unittest
import yaml

from scripts.behavioral_algorithms import CATEGORICAL_FIELDS, CATEGORICAL_SCOPE
from scripts.behavioral_baseline_store import fit, replay
from scripts.behavioral_engine import load_detector, run, validate_detector
from scripts.behavioral_stream import EventTimeSession

SCOPE = {"tenant_id": "tenant-a", "source_binding_id": "source-a"}
KEY = bytes(range(32))


def detector(kind, domain="database", entity_type="principal", feature_type="query_class"):
    alg = {"kind": kind, "profile": {"entity_type": entity_type, "feature_type": feature_type},
           "scope": CATEGORICAL_SCOPE.split(), "window_minutes": 15, "minimum_baseline_observations": 4}
    if kind == "categorical_rarity":
        alg.update(minimum_evaluation_count=2, maximum_baseline_share=0.25)
    else:
        alg.update(minimum_evaluation_observations=4, minimum_total_variation=0.5)
    return {"id": "test-" + kind.replace("_", "-"), "version": "1.0", "type": "behavioral",
            "name": "Synthetic categorical example", "status": "experimental", "domain": domain,
            "input": {"event_families": ["behavioral_categorical_activity"],
                      "required_fields": CATEGORICAL_FIELDS.split()}, "algorithm": alg}


def events(d, items, phase):
    base = "2026-12-01" if phase == "train" else "2026-12-25"
    out = []
    for i, (entity, feature) in enumerate(items):
        profile = d["algorithm"]["profile"]
        out.append({"@timestamp": base + "T12:00:00Z", "event": {"id": f"{phase}-{i}"},
                    "behavior": {"domain": d["domain"], "entity": {"id": entity, "type": profile["entity_type"]},
                                 "feature": {"name": feature, "type": profile["feature_type"]}},
                    "unrelated": {"payload": "RAW_SECRET_PAYLOAD"}})
    return out


def data(d):
    return (events(d, [("principal-1", "read")] * 3 + [("principal-1", "update")]
                   + [("cold", "read")], "train"),
            events(d, [("principal-1", "update")] * 2 + [("principal-1", "delete")] * 2
                   + [("cold", "delete")] * 4 + [("unseen", "delete")] * 4, "eval"))


class CategoricalAlgorithmsTests(unittest.TestCase):
    def test_rarity_and_novelty_exact_boundary(self):
        d = detector("categorical_rarity")
        train, evaluation = data(d)
        result = run(d, train, evaluation)
        self.assertEqual({f["signal"] for f in result}, {"categorical_rarity", "categorical_novelty"})
        self.assertEqual(len(result), 2)
        rare = next(f for f in result if f["signal"] == "categorical_rarity")
        self.assertEqual(rare["evidence"]["baseline_feature_share"], 0.25)
        self.assertEqual(rare["entity"]["feature_name"], "update")
        self.assertNotIn("RAW_SECRET_PAYLOAD", json.dumps(result))
        d["algorithm"]["maximum_baseline_share"] = 0.249999
        self.assertEqual([f["signal"] for f in run(d, train, evaluation)], ["categorical_novelty"])

    def test_distribution_shift_exact_distance_and_cold_start(self):
        d = detector("categorical_distribution_shift")
        train, evaluation = data(d)
        result = run(d, train, evaluation)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]["entity"]["entity_id"], "principal-1")
        self.assertEqual(result[0]["evidence"]["total_variation_distance"], 0.75)
        d["algorithm"]["minimum_total_variation"] = 0.75
        self.assertEqual(len(run(d, train, evaluation)), 1)
        d["algorithm"]["minimum_total_variation"] = 0.750001
        self.assertEqual(run(d, train, evaluation), [])
        same = events(d, [("principal-1", "read")]*3 + [("principal-1", "update")], "eval")
        self.assertEqual(run(d, train, same), [])
        d["algorithm"]["minimum_total_variation"] = 1.0
        disjoint = events(d, [("principal-1", "unknown")]*4, "eval")
        self.assertEqual(run(d, train, disjoint)[0]["evidence"]["total_variation_distance"], 1.0)

    def test_minimum_counts_and_duplicate_event_semantics(self):
        d = detector("categorical_rarity")
        train, evaluation = data(d)
        d["algorithm"]["minimum_evaluation_count"] = 3
        self.assertEqual(run(d, train, evaluation + [evaluation[0]]), [])
        d["algorithm"]["minimum_evaluation_count"] = 2
        changed = deepcopy(evaluation[0])
        changed["behavior"]["feature"]["name"] = "other"
        with self.assertRaisesRegex(ValueError, "conflicting"):
            run(d, train, evaluation + [changed])

    def test_batch_snapshot_and_stream_parity_for_both(self):
        for kind in ("categorical_rarity", "categorical_distribution_shift"):
            with self.subTest(kind=kind):
                d = detector(kind, "network", "workload", "destination_class")
                train, evaluation = data(d)
                a = fit(d, train, SCOPE, "dataset", KEY)
                self.assertNotIn("RAW_SECRET_PAYLOAD", json.dumps(a))
                batch = run(d, train, evaluation)
                self.assertEqual(replay(d, a, evaluation, SCOPE, KEY), batch)
                stream = EventTimeSession(d, SCOPE, "2026-12-25T11:00:00Z", artifact=a, key=KEY)
                for e in reversed(evaluation):
                    stream.ingest(SCOPE, e)
                self.assertEqual(stream.advance(SCOPE, "2026-12-25T12:14:59Z"), [])
                self.assertEqual(stream.advance(SCOPE, "2026-12-25T12:15:00Z"), batch)
                self.assertEqual(stream.pending_count, 0)

    def test_profile_and_token_mismatch_denied_everywhere(self):
        d = detector("categorical_rarity")
        train, evaluation = data(d)
        a = fit(d, train, SCOPE, "dataset", KEY)
        for path, value in (("domain", "network"), ("entity", "different"), ("feature", "different")):
            bad = deepcopy(evaluation)
            if path == "domain":
                bad[0]["behavior"]["domain"] = value
            else:
                bad[0]["behavior"][path]["type"] = value
            with self.subTest(path=path):
                with self.assertRaisesRegex(ValueError, "profile_mismatch"):
                    run(d, train, bad)
                with self.assertRaisesRegex(ValueError, "profile_mismatch"):
                    replay(d, a, bad, SCOPE, KEY)
                with self.assertRaisesRegex(ValueError, "profile_mismatch"):
                    fit(d, bad, SCOPE, "dataset", KEY)
                session = EventTimeSession(d, SCOPE, "2026-12-25T11:00:00Z", artifact=a, key=KEY)
                with self.assertRaisesRegex(ValueError, "profile_mismatch"):
                    session.ingest(SCOPE, bad[0])
                self.assertEqual(session.pending_count, 0)
        raw = deepcopy(evaluation)
        raw[0]["behavior"]["feature"]["name"] = "raw command with spaces"
        with self.assertRaisesRegex(ValueError, "invalid_token"):
            run(d, train, raw)

    def test_configuration_boundaries_and_yaml_loading(self):
        d = detector("categorical_distribution_shift", "edge", "service", "request_class")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = root / "detector.yaml"
            p.write_text(yaml.safe_dump(d))
            self.assertEqual(validate_detector(load_detector(p, root)), "categorical_distribution_shift")
        for modify in (
            lambda x: x["algorithm"].update(minimum_total_variation=0),
            lambda x: x["algorithm"].update(minimum_total_variation=float("nan")),
            lambda x: x["algorithm"].update(minimum_baseline_observations=True),
            lambda x: x["algorithm"].update(window_minutes=1441),
            lambda x: x["algorithm"].update(scope=["behavior.feature.name"]),
            lambda x: x["algorithm"]["profile"].update(feature_type="unbounded profile"),
            lambda x: x["algorithm"].update(unrecognized="value"),
            lambda x: x["input"].update(event_families=["raw_audit"]),
        ):
            changed = deepcopy(d)
            modify(changed)
            with self.assertRaises(ValueError):
                validate_detector(changed)

    def test_categorical_domains_align_with_taxonomy(self):
        for domain in ("endpoint", "identity", "cloud", "ai", "network", "edge", "application",
                       "database", "containers", "data", "devsecops"):
            self.assertEqual(validate_detector(detector("categorical_rarity", domain)), "categorical_rarity")
        with self.assertRaises(ValueError):
            validate_detector(detector("categorical_rarity", "container"))

    def test_isolated_entity_and_window_not_merged(self):
        d = detector("categorical_rarity")
        train, evaluation = data(d)
        e1, e2 = deepcopy(evaluation[:2])
        e2["@timestamp"] = "2026-12-25T12:15:00Z"
        self.assertEqual(run(d, train, [e1, e2]), [])


if __name__ == "__main__":
    unittest.main()
