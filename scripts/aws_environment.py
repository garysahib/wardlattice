#!/usr/bin/env python3
"""Read AWS environment signals from ACK, direct AWS APIs or both."""
import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from defense.aws_environment import aws_scope, aws_clients, observe
from defense.change_monitor import ChangeFeed
from defense.collection_runtime import read_cycle
from defense.deployment_changes import kube_clients


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--config", type=Path, required=True)
    p.add_argument("--database", type=Path, required=True)
    p.add_argument("--after", type=int)
    p.add_argument("--aws", action="store_true")
    p.add_argument("--discovery-profile", type=Path)
    p.add_argument("--profile")
    p.add_argument("--kube-context")
    p.add_argument("--kind", choices=["vpc", "bucket", "subnet", "route_table", "security_group", "internet_gateway", "nat_gateway", "load_balancer", "rds_instance", "lambda_function", "iam_role"], action="append")
    a = p.parse_args()
    if a.discovery_profile and not a.aws:
        p.error("--discovery-profile requires --aws")
    if a.profile and not a.aws:
        p.error("--profile requires --aws")
    if (a.after is not None) == bool(a.aws or a.kube_context):
        p.error("choose --after or enable --aws and/or --kube-context")
    try:
        config = read_cycle(a.config)
        scope = aws_scope(config)
        if a.after is not None:
            with ChangeFeed(a.database, scope) as feed:
                result = feed.read(a.after)
        else:
            key = os.environ["WARDLATTICE_FINGERPRINT_KEY"].encode() if a.kube_context or (a.aws and set(a.kind or []) & {"security_group", "iam_role"}) else None
            kube = kube_clients(a.kube_context) if a.kube_context else None
            aws = aws_clients(scope, a.profile) if a.aws else None
            profile = read_cycle(a.discovery_profile) if a.discovery_profile else None
            result = observe(config, a.database, key, kube, aws, a.kind or ("vpc", "bucket"), profile=profile)
    except Exception:
        print("Environment intake failed. Check the configured scope, credentials and ledger.", file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return int(any(r["status"] != "collected" for r in result.get("streams", {}).values()))


if __name__ == "__main__":
    sys.exit(main())
