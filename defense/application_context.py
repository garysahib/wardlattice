"""Application-scoped environment and boundary review, not inferred enforcement."""
from collections import defaultdict

from defense.application_identity import resolve
from defense.discovery import require
from defense.engine import digest
from defense.environment_context import enrich


def _context_gaps(asset):
    gaps = []
    if asset["asset_status"] != "observed_current":
        gaps.append("asset_not_current")
    for group in ("inventory_attributes", "context"):
        for field, claim in sorted(asset[group].items()):
            if claim["status"] != "reported" or claim["unknown_source_ids"]:
                gaps.append(group + ":" + field)
    return gaps


def review(bundle, discovery_profile, identity_policy, identity_claims,
           context_policy, context_claims, evaluated_at):
    """Recompute both source views from the same original graph and time."""
    identity = resolve(bundle, discovery_profile, identity_policy, identity_claims, evaluated_at)
    context = enrich(bundle, discovery_profile, context_policy, context_claims, evaluated_at)
    require(identity["graph_id"] == context["graph_id"] and identity["tenant_id"] == context["tenant_id"],
            "application_context_graph_mismatch")
    assets = {a["asset_id"]: a for a in context["assets"]}
    application_ids = {a["application_id"] for a in identity["applications"]}
    # A current canonical application identifies itself only. Other assets need
    # an explicitly resolved membership; no transitively inherited ownership.
    membership = {a["application_id"]: a["application_id"] for a in identity["applications"]
                  if a["asset_status"] == "observed_current"}
    unresolved = defaultdict(set)
    for member in identity["members"]:
        if member["status"] == "reported_membership":
            membership[member["member_id"]] = member["application_id"]
        else:
            for claim in member["claims"]:
                if claim["application_id"] in application_ids:
                    unresolved[claim["application_id"]].add(member["member_id"])

    def scope(a, b, fresh, endpoints_current):
        left, right = membership.get(a), membership.get(b)
        if not endpoints_current:
            state = "endpoint_not_current"
        elif not fresh:
            state = "evidence_stale"
        elif left is None or right is None:
            state = "application_boundary_unknown"
        elif left == right:
            state = "internal_application"
        else:
            state = "cross_application"
        return {"from_application_id": left, "to_application_id": right, "application_boundary": state}

    flows, relationships = [], []
    flow_by_app, relation_by_app = defaultdict(list), defaultdict(list)
    for flow in context["flows"]:
        a, b = flow["from_asset_id"], flow["to_asset_id"]
        current = all(assets.get(i, {}).get("asset_status") == "observed_current" for i in (a, b))
        s = scope(a, b, any(c["fresh"] for c in flow["claims"]), current)
        fid = flow["flow_id"]
        record = {"flow_id": fid, **s, "trust_boundary": flow["boundary_status"],
                  "context_review_required": flow["review_required"] or s["application_boundary"] != "internal_application"}
        flows.append(record)
        for app in sorted({s["from_application_id"], s["to_application_id"]} - {None}):
            flow_by_app[app].append(fid)
    for edge in context["inventory_relationships"]:
        s = scope(edge["from_asset_id"], edge["to_asset_id"], edge["status"] == "observed_current",
                  all(v == "observed_current" for v in edge["endpoint_status"].values()))
        rid = edge["relationship_id"]
        relationships.append({"relationship_id": rid, **s, "kind": edge["kind"],
                              "context_review_required": bool(edge["review_reasons"]) or s["application_boundary"] != "internal_application"})
        for app in sorted({s["from_application_id"], s["to_application_id"]} - {None}):
            relation_by_app[app].append(rid)

    applications = []
    for app in identity["applications"]:
        aid = app["application_id"]
        scoped_ids = [aid, *app["reported_member_ids"]]
        # Expose context per exact asset; never upgrade an unknown member
        # because the application or a neighboring asset reports a value.
        gaps = [{"asset_id": i, "fields": _context_gaps(assets[i])} for i in scoped_ids]
        gaps = [g for g in gaps if g["fields"]]
        applications.append({"application_id": aid, "asset_status": app["asset_status"],
                             "scoped_asset_ids": scoped_ids, "context_gaps": gaps,
                             "unresolved_candidate_member_ids": sorted(unresolved[aid]),
                             "flow_ids": sorted(flow_by_app[aid]),
                             "relationship_ids": sorted(relation_by_app[aid]),
                             "application_context_completeness": "not_established"})
    result = {"record_type": "application_environment_context", "contract_version": "1.0",
              "mode": "advisory", "tenant_id": identity["tenant_id"], "evaluated_at": evaluated_at,
              "graph_id": identity["graph_id"], "identity_view": identity, "context_graph": context,
              "applications": applications, "flow_boundaries": flows, "relationship_boundaries": relationships,
              "enterprise_visibility": "not_established", "live_authorization": False}
    return {**result, "view_id": digest(result)}
