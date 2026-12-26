#!/usr/bin/env python3
"""Fit, store and explicitly replay immutable behavioral baseline snapshots."""
import argparse
import json
import os
from pathlib import Path
import sqlite3
import sys
import yaml
import jsonschema
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scripts.behavioral_baseline_store import BaselineStore, fit, replay
from scripts.behavioral_engine import load_detector, load_events


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, required=True)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--source-binding", required=True)
    modes = parser.add_subparsers(dest="mode", required=True)
    builder = modes.add_parser("fit")
    builder.add_argument("--detector", type=Path, required=True)
    builder.add_argument("--training", type=Path, required=True)
    builder.add_argument("--dataset-id", required=True)
    runner = modes.add_parser("replay")
    runner.add_argument("--detector", type=Path, required=True)
    runner.add_argument("--snapshot", required=True)
    runner.add_argument("--evaluation", type=Path, required=True)
    runner.add_argument("--output", type=Path, required=True)
    inspector = modes.add_parser("inspect")
    inspector.add_argument("--snapshot", required=True)
    args = parser.parse_args()
    scope = {"tenant_id": args.tenant, "source_binding_id": args.source_binding}
    try:
        key = bytes.fromhex(os.environ.get("WARDLATTICE_BASELINE_KEY", ""))
        if args.mode == "fit":
            artifact = fit(load_detector(args.detector), load_events(args.training), scope, args.dataset_id, key)
        with BaselineStore(args.database, scope, key, read_only=args.mode != "fit") as store:
            if args.mode == "fit":
                result = {"snapshot_id": artifact["snapshot_id"], "status": store.put(artifact)}
            else:
                artifact = store.get(args.snapshot)
                if args.mode == "inspect":
                    result = {k: v for k, v in artifact.items() if k not in ("rows", "training_event_tags")}
                else:
                    findings = replay(load_detector(args.detector), artifact, load_events(args.evaluation), scope, key)
                    args.output.parent.mkdir(parents=True, exist_ok=True)
                    with args.output.open("x", encoding="utf-8") as output:
                        output.write(json.dumps(findings, indent=2, allow_nan=False) + "\n")
                    result = {"snapshot_id": args.snapshot, "findings": len(findings), "status": "offline_replay"}
        print(json.dumps(result, sort_keys=True))
        return 0
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError, sqlite3.Error, yaml.YAMLError, jsonschema.ValidationError):
        print("DENIED: baseline operation failed validation or processing", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
