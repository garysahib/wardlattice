"""Immutable, minimized offline count snapshots; no promotion or live execution."""
from copy import deepcopy
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import sqlite3

from scripts.behavioral_baseline_state import decode_counts
from scripts.behavioral_engine import (BASELINE_REGISTRY, MAX_EVENTS, MAX_DATA_BYTES, _event_bounds,
                               require, validate_detector, validate_findings, timestamp, _unique)

STATE_VERSION = "count-state-v1"
MAX_SNAPSHOTS = 1024
ARTIFACT_FIELDS = ("record_type contract_version state_version tenant_id source_binding_id "
                   "detector_id detector_digest algorithm_kind dataset_id training_start training_end "
                   "training_count fitted_count training_commitment training_event_tags "
                   "key_binding rows status artifact_tag snapshot_id")


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("utf-8")


def _digest(value):
    return hashlib.sha256(_json(value)).hexdigest()


def _mac(key, value):
    require(isinstance(key, bytes) and len(key) >= 32, "baseline_key_required")
    return hmac.new(key, _json(value), hashlib.sha256).hexdigest()


def _id(value):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}", value),
            "invalid_baseline_identifier")
    return value


def _hex(value):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value), "invalid_baseline_commitment")


def _scope(scope):
    require(isinstance(scope, dict) and set(scope) == {"tenant_id", "source_binding_id"},
            "invalid_baseline_scope")
    for value in scope.values():
        _id(value)


def _tag_ids(key, scope, detector_digest, ids):
    return sorted(_mac(key, ["baseline-event-v1", scope, detector_digest, i]) for i in ids)


def _key_binding(key, scope):
    return _mac(key, ["baseline-store-key-v1", scope])


def _utc(t):
    return t.isoformat().replace("+00:00", "Z")


def fit(detector, training, scope, dataset_id, key):
    """Build a candidate artifact from approved external training input, without retaining raw events."""
    _scope(scope)
    _id(dataset_id)
    kind = validate_detector(detector)
    require(kind in BASELINE_REGISTRY, "stateless_algorithm_has_no_baseline")
    times, ids = _event_bounds(training, kind, detector["input"]["required_fields"], detector)
    require(times, "empty_baseline_training")
    require(len(ids) == len(training), "baseline_requires_unique_event_ids")
    dd = _digest(detector)
    fitter, _, e, f = BASELINE_REGISTRY[kind]
    rows = fitter(training)
    _, totals = decode_counts(rows, e, f)
    artifact = {"record_type": "behavioral_baseline_snapshot", "contract_version": "1.0",
                "state_version": STATE_VERSION, **scope, "detector_id": detector["id"], "detector_digest": dd,
                "algorithm_kind": kind, "dataset_id": dataset_id, "training_start": _utc(min(times)),
                "training_end": _utc(max(times)), "training_count": len(training), "fitted_count": sum(totals.values()),
                "training_commitment": _mac(key, ["baseline-training-v1", scope, dd, sorted(_digest(e) for e in training)]),
                "training_event_tags": _tag_ids(key, scope, dd, ids),
                "key_binding": _key_binding(key, scope), "rows": rows, "status": "candidate_only"}
    artifact["artifact_tag"] = _mac(key, ["baseline-artifact-v1", artifact])
    artifact["snapshot_id"] = "baseline-" + _digest(artifact)
    verify(artifact, scope, key)
    return artifact


def verify(artifact, scope, key):
    _scope(scope)
    require(isinstance(artifact, dict) and set(artifact) == set(ARTIFACT_FIELDS.split()),
            "invalid_baseline_artifact")
    require(artifact["record_type"] == "behavioral_baseline_snapshot" and artifact["contract_version"] == "1.0"
            and artifact["state_version"] == STATE_VERSION and artifact["status"] == "candidate_only"
            and all(artifact[k] == v for k, v in scope.items()), "baseline_artifact_scope_mismatch")
    _id(artifact["dataset_id"])
    _id(artifact["detector_id"])
    for f in ("detector_digest", "training_commitment", "key_binding", "artifact_tag"):
        _hex(artifact[f])
    tags = artifact["training_event_tags"]
    require(isinstance(tags, list) and len(tags) <= MAX_EVENTS, "invalid_baseline_event_tags")
    for tag in tags:
        _hex(tag)
    require(tags == sorted(set(tags)), "invalid_baseline_event_tags")
    start, end = (timestamp({"@timestamp": artifact[k]}) for k in ("training_start", "training_end"))
    require(start <= end and _utc(start) == artifact["training_start"] and _utc(end) == artifact["training_end"],
            "invalid_baseline_training_window")
    kind = artifact["algorithm_kind"]
    require(isinstance(kind, str) and kind in BASELINE_REGISTRY, "invalid_baseline_algorithm")
    require(type(artifact["training_count"]) is int and 1 <= artifact["training_count"] <= MAX_EVENTS
            and type(artifact["fitted_count"]) is int and 0 <= artifact["fitted_count"] <= artifact["training_count"]
            and len(tags) == artifact["training_count"], "invalid_baseline_counts")
    _, _, e, f = BASELINE_REGISTRY[kind]
    _, totals = decode_counts(artifact["rows"], e, f)
    require(artifact["fitted_count"] == sum(totals.values()), "invalid_baseline_counts")
    require(hmac.compare_digest(artifact["key_binding"], _key_binding(key, scope)), "baseline_key_mismatch")
    body = {k: v for k, v in artifact.items() if k != "snapshot_id"}
    require(artifact["snapshot_id"] == "baseline-" + _digest(body), "baseline_digest_mismatch")
    unsigned = {k: v for k, v in body.items() if k != "artifact_tag"}
    require(hmac.compare_digest(artifact["artifact_tag"], _mac(key, ["baseline-artifact-v1", unsigned])),
            "baseline_authentication_mismatch")
    require(len(_json(artifact)) <= MAX_DATA_BYTES, "baseline_artifact_size_limit")


def replay(detector, artifact, evaluation, scope, key):
    """Explicit frozen snapshot evaluation; never edits a baseline or promotes it."""
    verify(artifact, scope, key)
    kind = validate_detector(detector)
    require(kind == artifact["algorithm_kind"] and detector["id"] == artifact["detector_id"]
            and _digest(detector) == artifact["detector_digest"], "baseline_detector_binding_mismatch")
    times, ids = _event_bounds(evaluation, kind, detector["input"]["required_fields"], detector)
    require(len(ids) == len(evaluation), "baseline_requires_unique_event_ids")
    require(not times or timestamp({"@timestamp": artifact["training_end"]}) < min(times),
            "baseline_training_must_precede_evaluation")
    require(not set(_tag_ids(key, scope, artifact["detector_digest"], ids)) & set(artifact["training_event_tags"]),
            "baseline_evaluation_event_overlap")
    _, scorer, _, _ = BASELINE_REGISTRY[kind]
    return validate_findings(detector, kind, scorer(detector, artifact["rows"], evaluation))


class BaselineStore:
    """One tenant and source binding, bounded immutable SQLite snapshot catalog."""
    def __init__(self, path, scope, key, *, read_only=False):
        _scope(scope)
        self.scope, self.key = deepcopy(scope), key
        binding = _key_binding(key, self.scope)
        self.read_only = read_only
        path = Path(path)
        if read_only:
            self.db = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5, isolation_level=None)
        else:
            # Create a new local snapshot file with owner-only permissions.
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                pass
            else:
                os.close(fd)
            self.db = sqlite3.connect(path, timeout=5, isolation_level=None)
        try:
            if read_only:
                require(self.db.execute("SELECT scope,key_binding FROM baseline_meta WHERE id=1").fetchone()
                        == (_digest(self.scope), binding), "baseline_store_binding_mismatch")
                return
            self.db.execute("BEGIN IMMEDIATE")
            self.db.execute("CREATE TABLE IF NOT EXISTS baseline_meta(id INTEGER PRIMARY KEY CHECK(id=1), scope TEXT NOT NULL,key_binding TEXT NOT NULL)")
            self.db.execute("""CREATE TABLE IF NOT EXISTS baseline_snapshots(
                snapshot_id TEXT PRIMARY KEY, detector_digest TEXT NOT NULL,dataset_id TEXT NOT NULL,
                training_commitment TEXT NOT NULL, artifact_json TEXT NOT NULL,
                UNIQUE(detector_digest,dataset_id), UNIQUE(detector_digest,training_commitment))""")
            self.db.execute("INSERT OR IGNORE INTO baseline_meta VALUES(1,?,?)", (_digest(self.scope), binding))
            require(self.db.execute("SELECT scope,key_binding FROM baseline_meta WHERE id=1").fetchone()
                    == (_digest(self.scope), binding), "baseline_store_binding_mismatch")
            self.db.commit()
        except Exception:
            self.db.rollback()
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def get(self, snapshot_id):
        require(isinstance(snapshot_id, str) and re.fullmatch(r"baseline-[0-9a-f]{64}", snapshot_id),
                "invalid_baseline_snapshot_id")
        row = self.db.execute("SELECT length(CAST(artifact_json AS BLOB)) FROM baseline_snapshots WHERE snapshot_id=?",
                              (snapshot_id,)).fetchone()
        require(row is not None, "baseline_snapshot_missing")
        require(type(row[0]) is int and 0 < row[0] <= MAX_DATA_BYTES, "baseline_artifact_size_limit")
        # Bound the returned value as well, even if another process modified the file.
        row = self.db.execute("SELECT artifact_json FROM baseline_snapshots WHERE snapshot_id=? "
                              "AND length(CAST(artifact_json AS BLOB)) BETWEEN 1 AND ?", (snapshot_id, MAX_DATA_BYTES)).fetchone()
        require(row is not None, "baseline_snapshot_missing_or_oversized")
        artifact = json.loads(row[0], object_pairs_hook=_unique)
        verify(artifact, self.scope, self.key)
        require(artifact["snapshot_id"] == snapshot_id, "baseline_snapshot_id_mismatch")
        return artifact

    def put(self, artifact):
        require(not self.read_only, "baseline_store_read_only")
        verify(artifact, self.scope, self.key)
        sid, dd, dataset = (artifact[k] for k in ("snapshot_id", "detector_digest", "dataset_id"))
        c = artifact["training_commitment"]
        self.db.execute("BEGIN IMMEDIATE")
        try:
            old = self.db.execute("SELECT 1 FROM baseline_snapshots WHERE snapshot_id=?", (sid,)).fetchone()
            if old:
                require(self.get(sid) == artifact, "baseline_snapshot_conflict")
                self.db.commit()
                return "already_stored"
            require(self.db.execute("SELECT COUNT(*) FROM baseline_snapshots").fetchone()[0] < MAX_SNAPSHOTS,
                    "baseline_store_capacity")
            require(self.db.execute("SELECT 1 FROM baseline_snapshots WHERE detector_digest=? AND (dataset_id=? OR training_commitment=?)",
                                    (dd, dataset, c)).fetchone() is None, "baseline_dataset_reused")
            self.db.execute("INSERT INTO baseline_snapshots VALUES(?,?,?,?,?)",
                            (sid, dd, dataset, c, _json(artifact).decode("utf-8")))
            self.db.commit()
            return "stored_candidate"
        except Exception:
            self.db.rollback()
            raise
