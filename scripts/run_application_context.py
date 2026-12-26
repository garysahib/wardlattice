#!/usr/bin/env python3
"""Review application membership and independently sourced environment context."""
import argparse
import json
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.application_context import review
from defense.engine import ContractError, load_json
from scripts.run_asset_discovery import load_bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("bundle", "profile", "identity-policy", "identity-claims", "context-policy", "context-claims"):
        parser.add_argument("--" + name, type=Path, required=True)
    parser.add_argument("--at", required=True)
    args = parser.parse_args()
    try:
        result = review(load_bundle(args.bundle), load_json(args.profile),
                        load_json(args.identity_policy), load_bundle(args.identity_claims),
                        load_json(args.context_policy), load_bundle(args.context_claims), args.at)
    except (ContractError, RecursionError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "nesting_limit"), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
