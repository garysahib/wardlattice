"""Bounded, single-source event-time reference. No background worker or promotion."""
from copy import deepcopy
import datetime as dt
import hashlib

from scripts.behavioral_baseline_store import _digest, _json, _scope, _tag_ids, verify, replay
from scripts.behavioral_engine import (_event_bounds, BASELINE_REGISTRY, MAX_EVENTS, MAX_DATA_BYTES,
                                       require, run, timestamp, field, validate_detector)
from scripts.run_behavioral_detection import normalize_event, window_start
from scripts.behavioral_algorithms import CATEGORICAL_KINDS

MAX_SESSION_EVENTS = MAX_EVENTS
MAX_SESSION_BYTES = MAX_DATA_BYTES
MAX_WATERMARK_ADVANCES = 2 * MAX_EVENTS


def _time(value):
    return timestamp({"@timestamp": value})


def _project(event, kind, required, t, eid):
    """Retain only normalized algorithm inputs in the pending buffer."""
    if kind == "command_frequency":
        (user, host), executable, _, _ = normalize_event(event)
        return {"@timestamp": t.isoformat(), "event": {"id": eid},
                "user": {"name": user}, "host": {"name": host}, "process": {"name": executable}}
    out = {"@timestamp": t.isoformat()}
    for name in required:
        if name == "@timestamp":
            continue
        node = out
        parts = name.split(".")
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = field(event, name)
    return out


class EventTimeSession:
    """One source, one detector, optional explicit candidate snapshot, finite capacity.

    Watermarks are supplied by an independently controlled source transport.
    A watermark W closes times strictly before W; events exactly at W can
    still arrive. Events do not advance watermarks.
    """
    def __init__(self, detector, scope, initial_watermark, *, artifact=None, key=None,
                 max_future_seconds=86400):
        _scope(scope)
        kind = validate_detector(detector)
        require(type(max_future_seconds) is int and 1 <= max_future_seconds <= 604800,
                "invalid_stream_future_bound")
        if kind in BASELINE_REGISTRY:
            verify(artifact, scope, key)
            require(artifact["detector_digest"] == _digest(detector) and artifact["algorithm_kind"] == kind
                    and artifact["detector_id"] == detector["id"], "baseline_detector_binding_mismatch")
        else:
            require(kind == "identity_sequence" and artifact is None and key is None,
                    "stateless_stream_has_no_baseline")
        self._detector, self._artifact, self._scope = deepcopy(detector), deepcopy(artifact), deepcopy(scope)
        self._kind, self._key = kind, key
        self._watermark = _time(initial_watermark)
        self._max_future = dt.timedelta(seconds=max_future_seconds)
        self._pending = {}
        self._receipts = {}
        self._bytes = 0
        self._advances = 0
        self._required = self._detector["input"]["required_fields"]
        if kind == "command_frequency":
            self._width = detector["algorithm"]["evaluation"]["window_minutes"]
        elif kind == "api_operation_burst" or kind in CATEGORICAL_KINDS:
            self._width = detector["algorithm"]["window_minutes"]
        else:
            self._width = 1
        self._horizon = (dt.timedelta(minutes=detector["algorithm"]["maximum_sequence_minutes"])
                         if kind == "identity_sequence" else None)

    @property
    def watermark(self):
        return self._watermark.isoformat().replace("+00:00", "Z")

    @property
    def pending_count(self):
        return len(self._pending)

    def _binding(self, scope):
        _scope(scope)
        require(scope == self._scope, "stream_scope_mismatch")

    def ingest(self, scope, event):
        self._binding(scope)
        times, ids = _event_bounds([event], self._kind, self._required, self._detector)
        require(len(ids) == 1, "stream_requires_stable_event_id")
        t, eid = times[0], next(iter(ids))
        # An in-memory receipt stores only a digest, never the raw event.
        payload = _json(event)
        fingerprint = hashlib.sha256(payload).hexdigest()
        prior = self._receipts.get(eid)
        if prior is not None:
            require(prior == fingerprint, "stream_conflicting_duplicate")
            return "duplicate"
        require(t >= self._watermark, "stream_late_event")
        require(t - self._watermark <= self._max_future, "stream_future_event")
        if self._artifact is not None:
            require(t > _time(self._artifact["training_end"]), "stream_training_overlap")
            tags = _tag_ids(self._key, self._scope, self._artifact["detector_digest"], [eid])
            require(tags[0] not in self._artifact["training_event_tags"], "stream_training_event_overlap")
        require(len(self._receipts) < MAX_SESSION_EVENTS and self._bytes + len(payload) <= MAX_SESSION_BYTES,
                "stream_session_capacity")
        projected = _project(event, self._kind, self._required, t, eid)
        # Enforce the known window arithmetic and chronological boundaries
        # before changing session state.
        if self._horizon is None:
            window_start(t, self._width) + dt.timedelta(minutes=self._width)
        self._receipts[eid] = fingerprint
        self._pending[eid] = (t, projected)
        self._bytes += len(payload)
        return "accepted"

    def advance(self, scope, watermark):
        """Evaluate closed windows, then commit the watermark and discard closed inputs."""
        self._binding(scope)
        new = _time(watermark)
        require(new >= self._watermark, "stream_watermark_regression")
        if new == self._watermark:
            return []
        require(self._advances < MAX_WATERMARK_ADVANCES, "stream_watermark_capacity")
        findings, remove = [], []
        if self._horizon is not None:
            # The upper sequence endpoint is inclusive. Finalize a start
            # only once the watermark is strictly beyond start + horizon.
            cutoff = new - self._horizon
            ordered = sorted(self._pending.items(), key=lambda item: (item[1][0], item[0]))
            if any(t < cutoff for _, (t, _) in ordered):
                rows = [event for _, (_, event) in ordered]
                findings = [f for f in run(self._detector, [], rows) if _time(f["window"]["start"]) < cutoff]
                remove = [eid for eid, (t, _) in ordered if t < cutoff]
        else:
            windows = {}
            for eid, (t, event) in self._pending.items():
                start = window_start(t, self._width)
                if start + dt.timedelta(minutes=self._width) <= new:
                    windows.setdefault(start, []).append((t, eid, event))
            for start in sorted(windows):
                ordered = sorted(windows[start], key=lambda item: (item[0], item[1]))
                findings.extend(replay(self._detector, self._artifact,
                                       [e for _, _, e in ordered], self._scope, self._key))
                remove.extend(eid for _, eid, _ in ordered)
        # Do not mutate state if validation/evaluation fails.
        for eid in remove:
            del self._pending[eid]
        self._watermark = new
        self._advances += 1
        return findings
