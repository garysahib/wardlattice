#!/usr/bin/env python3
"""Replay finite event/watermark commands into one scoped event-time session."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys
import yaml
import jsonschema
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.behavioral_baseline_store import BaselineStore
from scripts.behavioral_engine import BASELINE_REGISTRY, MAX_FINDINGS, load_detector, load_events, require, validate_detector
from scripts.behavioral_stream import EventTimeSession


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--detector", type=Path, required=True)
    p.add_argument("--tenant", required=True)
    p.add_argument("--source-binding", required=True)
    p.add_argument("--start-watermark", required=True)
    p.add_argument("--max-future-seconds", type=int, default=86400)
    p.add_argument("--commands", type=Path, required=True)
    p.add_argument("--output", type=Path, required=True)
    p.add_argument("--database", type=Path)
    p.add_argument("--snapshot")
    args = p.parse_args()
    scope = {"tenant_id": args.tenant, "source_binding_id": args.source_binding}
    try:
        d = load_detector(args.detector)
        kind = validate_detector(d)
        artifact = key = None
        if kind in BASELINE_REGISTRY:
            require(args.database is not None and args.snapshot is not None, "stream_candidate_required")
            key = bytes.fromhex(os.environ.get("WARDLATTICE_BASELINE_KEY", ""))
            with BaselineStore(args.database, scope, key, read_only=True) as store:
                artifact = store.get(args.snapshot)
        else:
            require(args.database is None and args.snapshot is None, "stateless_stream_has_no_baseline")
        session = EventTimeSession(d, scope, args.start_watermark, artifact=artifact, key=key,
                                   max_future_seconds=args.max_future_seconds)
        findings = []
        accepted = duplicates = 0
        for command in load_events(args.commands):
            if set(command) == {"type", "event"} and command["type"] == "event":
                result = session.ingest(scope, command["event"])
                accepted += result == "accepted"
                duplicates += result == "duplicate"
            elif set(command) == {"type", "timestamp"} and command["type"] == "watermark":
                findings.extend(session.advance(scope, command["timestamp"]))
                require(len(findings) <= MAX_FINDINGS, "stream_finding_limit")
            else:
                raise ValueError("invalid_stream_command")
        # No implicit end-of-file flush: a supplied watermark must finalize
        # every pending event or the reference rejects incomplete replay.
        require(session.pending_count == 0, "unfinalized_stream_events")
        report = {"status": "offline_event_time_replay", "tenant_id": args.tenant,
                  "source_binding_id": args.source_binding, "detector_id": d["id"],
                  "snapshot_id": args.snapshot, "accepted_events": accepted, "duplicate_events": duplicates,
                  "final_watermark": session.watermark, "findings": findings}
        args.output.parent.mkdir(parents=True, exist_ok=True)
        with args.output.open("x", encoding="utf-8") as output:
            output.write(json.dumps(report, indent=2, allow_nan=False) + "\n")
        return 0
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError, sqlite3.Error,
            yaml.YAMLError, jsonschema.ValidationError):
        print("DENIED: offline event-time replay failed validation or processing", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
