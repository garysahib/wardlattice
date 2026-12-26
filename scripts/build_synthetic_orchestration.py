#!/usr/bin/env python3
"""Print a fictional orchestration config or cycle using checked-in fixtures."""
import argparse
import json
from pathlib import Path
import sys
import yaml
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.engine import digest, load_json
from defense.orchestration import CASE_POLICY_FIELDS
from scripts.build_synthetic_risk_case import synthetic_case

ROOT = Path(__file__).resolve().parents[1]


def synthetic_inputs():
    case = synthetic_case()
    tenant = case["bundle"]["tenant_id"]
    identity_policy, identity_claims, change_policy, change_triggers = [
        load_json(ROOT / "defense" / path) for path in (
            "application_examples/policy.json", "application_examples/claims.json",
            "change_threat_examples/policy.json", "change_threat_examples/triggers.json")]
    catalog = yaml.safe_load((ROOT / "catalog/detections.yaml").read_text())
    pins = {k: digest(case[k]) for k in CASE_POLICY_FIELDS}
    pins.update(identity_policy=digest(identity_policy), change_policy=digest(change_policy), catalog=digest(catalog))
    config = {"record_type": "security_orchestration_config", "contract_version": "1.0", "tenant_id": tenant,
              "config_id": "synthetic-orchestration", "max_ingest_delay_seconds": 300,
              "max_retained_cycles": 100, "policy_digests": pins}
    cycle = {"record_type": "security_orchestration_cycle", "contract_version": "1.0", "tenant_id": tenant,
             "cycle_id": "synthetic-cycle-01", "evaluated_at": case["evaluated_at"], "case": case,
             "identity_policy": identity_policy, "identity_claims": identity_claims,
             "change_policy": change_policy, "change_triggers": change_triggers, "previous_case": None}
    return config, cycle, catalog


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--part", choices=("config", "cycle"), required=True)
    args = parser.parse_args()
    config, cycle, _ = synthetic_inputs()
    print(json.dumps(config if args.part == "config" else cycle, indent=2, sort_keys=True))
