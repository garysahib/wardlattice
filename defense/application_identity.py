"""Read-only cross-source application membership reconciliation.

Exact graph identities are never merged or renamed. Only separately supplied,
scope-bound membership claims can associate them with an observed application.
"""
from collections import defaultdict
from copy import deepcopy

from defense.discovery import asset_id, reconcile, require, slice_key, validate
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence

MAX_SOURCES = 128
MAX_PAIRS = 512
MAX_CLAIMS = 4096


def _policy(policy, tenant):
    exact(policy, "record_type contract_version tenant_id policy_id minimum_groups sources",
          "invalid_application_policy")
    require(policy["record_type"] == "application_identity_policy"
            and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == tenant, "application_policy_scope_mismatch")
    identifier(policy["policy_id"])
    require(type(policy["minimum_groups"]) is int and 1 <= policy["minimum_groups"] <= MAX_SOURCES,
            "invalid_application_minimum_groups")
    sequence(policy["sources"], MAX_SOURCES, "application_source_limit")
    sources, member_slices = {}, set()
    for source in policy["sources"]:
        exact(source, "source_id independence_group max_age_seconds allowed_pairs", "invalid_application_source")
        sid = identifier(source["source_id"])
        identifier(source["independence_group"])
        require(sid not in sources and type(source["max_age_seconds"]) is int
                and 1 <= source["max_age_seconds"] <= 604800, "invalid_application_source")
        sequence(source["allowed_pairs"], MAX_PAIRS, "application_pair_limit")
        pairs = set()
        for pair in source["allowed_pairs"]:
            exact(pair, "application member", "invalid_application_pair")
            for key in ("application", "member"):
                validate("slice", pair[key])
            require(pair["application"]["kind"] == "application"
                    and pair["member"]["kind"] != "application", "invalid_application_pair_kind")
            p = (slice_key(pair["application"]), slice_key(pair["member"]))
            require(p not in pairs, "duplicate_application_pair")
            pairs.add(p)
            member_slices.add(p[1])
        require(pairs, "empty_application_source_scope")
        sources[sid] = (source, pairs)
    require(sources and policy["minimum_groups"] <= len({s["independence_group"] for s, _ in sources.values()}),
            "unattainable_application_minimum_groups")
    return sources, member_slices


def resolve(bundle, discovery_profile, policy, claims_bundle, evaluated_at):
    """Recompute the graph and report membership without inferring equivalence."""
    graph = reconcile(bundle, discovery_profile, evaluated_at)
    now, tenant = timestamp(evaluated_at), graph["tenant_id"]
    sources, member_slices = _policy(policy, tenant)
    exact(claims_bundle, "record_type contract_version tenant_id graph_id bundle_id claims",
          "invalid_application_claim_bundle")
    require(claims_bundle["record_type"] == "application_identity_claims"
            and claims_bundle["contract_version"] == "1.0"
            and claims_bundle["tenant_id"] == tenant
            and claims_bundle["graph_id"] == graph["graph_id"], "application_graph_binding_mismatch")
    identifier(claims_bundle["bundle_id"])
    sequence(claims_bundle["claims"], MAX_CLAIMS, "application_claim_limit")
    nodes = {n["asset_id"]: n for n in graph["assets"]}
    member_keys = {aid: n["key"] for aid, n in nodes.items() if slice_key(n["key"]) in member_slices}
    claims_by_member = defaultdict(list)
    evidences, slots = set(), set()
    for claim in claims_bundle["claims"]:
        exact(claim, "application member source_id evidence_id observed_at", "invalid_application_claim")
        for field in ("application", "member"):
            validate("asset_key", claim[field])
            require(claim[field]["tenant_id"] == tenant, "application_claim_tenant_mismatch")
        app, member = claim["application"], claim["member"]
        sid, eid = identifier(claim["source_id"]), identifier(claim["evidence_id"])
        require(sid in sources, "application_source_not_allowed")
        source, pairs = sources[sid]
        require((slice_key(app), slice_key(member)) in pairs, "application_claim_outside_scope")
        app_id, member_id = asset_id(app), asset_id(member)
        slot = (sid, app_id, member_id)
        require(eid not in evidences and slot not in slots, "duplicate_application_claim")
        evidences.add(eid)
        slots.add(slot)
        seen = timestamp(claim["observed_at"])
        require(seen <= now, "future_application_claim")
        member_keys[member_id] = deepcopy(member)
        claims_by_member[member_id].append({
            "application_id": app_id, "application_key": deepcopy(app),
            "source_id": sid, "independence_group": source["independence_group"],
            "evidence_id": eid, "observed_at": claim["observed_at"],
            "fresh": (now - seen).total_seconds() <= source["max_age_seconds"],
            "claim_digest": digest(claim),
        })

    def status(aid):
        return nodes.get(aid, {}).get("status", "not_observed")

    resolved, members = defaultdict(list), []
    for member_id, key in sorted(member_keys.items()):
        claims = sorted(claims_by_member[member_id],
                        key=lambda c: (c["application_id"], c["source_id"], c["evidence_id"]))
        fresh = [c for c in claims if c["fresh"]]
        candidates = sorted({c["application_id"] for c in fresh})
        groups = sorted({c["independence_group"] for c in fresh})
        app_id = None
        if status(member_id) != "observed_current":
            result = "member_not_current"
        elif not claims:
            result = "unassigned"
        elif not fresh:
            result = "stale_claims"
        elif len(candidates) != 1:
            result = "conflicting_or_shared"
        elif status(candidates[0]) != "observed_current":
            result = "application_not_current"
        elif len(groups) < policy["minimum_groups"]:
            result = "insufficient_corroboration"
        else:
            result, app_id = "reported_membership", candidates[0]
            resolved[app_id].append(member_id)
        members.append({"member_id": member_id, "member_key": deepcopy(key),
                        "member_status": status(member_id), "status": result, "application_id": app_id,
                        "fresh_candidates": [{"application_id": a, "asset_status": status(a),
                                              "attributed_groups": sorted({c["independence_group"]
                                                   for c in fresh if c["application_id"] == a})}
                                             for a in candidates],
                        "claims": claims, "review_required": app_id is None})
    applications = [{"application_id": aid, "key": deepcopy(n["key"]), "asset_status": n["status"],
                     "reported_member_ids": resolved[aid]}
                    for aid, n in sorted(nodes.items()) if n["key"]["kind"] == "application"]
    result = {"record_type": "application_identity_view", "contract_version": "1.0", "mode": "advisory",
              "tenant_id": tenant, "evaluated_at": evaluated_at, "graph_id": graph["graph_id"],
              "policy_digest": digest(policy), "claims_digest": digest(claims_bundle),
              "applications": applications, "members": members,
              "summary": {"reported_memberships": sum(m["application_id"] is not None for m in members),
                          "members_requiring_review": sum(m["review_required"] for m in members)},
              "enterprise_visibility": "not_established", "live_authorization": False}
    return {**result, "view_id": digest(result)}
