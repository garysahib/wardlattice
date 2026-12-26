#!/usr/bin/env python3
"""Review configured telemetry, detection and threat-control evidence by application."""
import argparse
import json
from pathlib import Path
import sys
import yaml
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.application_coverage import review
from defense.engine import ContractError, load_json
from scripts.run_asset_discovery import load_bundle


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("case", "identity-policy", "identity-claims"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    try:
        catalog = yaml.safe_load((Path(__file__).resolve().parents[1] / "catalog/detections.yaml").read_text())
        result = review(load_bundle(args.case), catalog, load_json(args.identity_policy), load_bundle(args.identity_claims))
    except (ContractError, RecursionError, OSError, KeyError, yaml.YAMLError) as exc:
        print("DENIED: " + (str(exc) if isinstance(exc, ContractError) else "invalid_application_coverage_input"), file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
