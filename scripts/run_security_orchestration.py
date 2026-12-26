#!/usr/bin/env python3
"""Read-only, bounded application security cycle intake and report retrieval."""
import argparse
import json
from pathlib import Path
import sys
import sqlite3
import yaml
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.collection_runtime import poll_once, read_cycle, utc_now
from defense.engine import ContractError, load_json
from defense.orchestration import OrchestrationStore


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=Path, required=True)
    parser.add_argument("--database", type=Path, required=True)
    modes = parser.add_mutually_exclusive_group(required=True)
    modes.add_argument("--inbox", type=Path)
    modes.add_argument("--cycle", type=Path)
    modes.add_argument("--report")
    parser.add_argument("--clock", help="Explicit offline fixture clock; omit for real intake.")
    args = parser.parse_args()
    try:
        catalog = yaml.safe_load((Path(__file__).resolve().parents[1] / "catalog/detections.yaml").read_text())
        with OrchestrationStore(args.database, load_json(args.config), catalog) as store:
            now = args.clock or utc_now()
            if args.report:
                result = store.report(args.report)
            elif args.cycle:
                result = store.process(read_cycle(args.cycle), now)
            else:
                result = poll_once(store, args.inbox, now)
    except (ContractError, RecursionError, OSError, KeyError, ValueError, sqlite3.Error, yaml.YAMLError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_orchestration_input"), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
