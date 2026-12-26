#!/usr/bin/env python3
"""Recompute threat hypotheses and route scoped change-feed triggers for review."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.change_threat_review import review
from defense.engine import ContractError, load_json
from scripts.run_asset_discovery import load_bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "profile", "identity-policy", "identity-claims", "context-policy", "context-claims",
                 "change-policy", "change-triggers"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--at", required=True)
    args = parser.parse_args()
    try:
        result = review(load_bundle(args.bundle), load_json(args.profile),
                        load_json(args.identity_policy), load_bundle(args.identity_claims),
                        load_json(args.context_policy), load_bundle(args.context_claims),
                        load_json(args.change_policy), load_bundle(args.change_triggers), args.at)
    except (ContractError, RecursionError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "nesting_limit"), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
