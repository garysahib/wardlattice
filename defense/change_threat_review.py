"""Route scoped change-feed evidence to recomputed advisory threat hypotheses."""
from collections import defaultdict
import re

from defense.application_context import review as context_review
from defense.discovery import asset_id, require, slice_key, validate
from defense.engine import digest, timestamp
from defense.inventory_adapters import exact, identifier, sequence
from defense.threat_model import model

MAX_RULES = 512
MAX_MAPPINGS = 4096
MAX_CHANGES = 4096
MAX_LINKS = 65536


def _scope(scope, tenant):
    require(isinstance(scope, dict) and 2 <= len(scope) <= 16
            and scope.get("tenant_id") == tenant and "provider" in scope,
            "change_review_scope_mismatch")
    for k, v in scope.items():
        identifier(k)
        identifier(v, "native_id")
    return digest(scope)


def _direct_slice(scope, stream):
    provider = scope["provider"]
    if provider == "github" and stream in ("github_webhook", "github_inventory", "github_delivery_gap"):
        require("namespace" in scope, "invalid_direct_change_scope")
        return scope["namespace"], "source_repository"
    if provider == "argocd" and stream == "argocd_application":
        require("cluster_uid" in scope, "invalid_direct_change_scope")
        return "argocd." + digest(scope["cluster_uid"]), "application"
    if provider == "aws_environment" and stream.startswith("aws_"):
        # Reuse the actual direct collector's scope and identity projection.
        from defense.aws_environment import ACK, _namespace, _asset_kind, aws_scope
        kind = stream[4:]
        require(kind in ACK, "change_review_direct_subject_not_supported")
        aws_scope({k: v for k, v in scope.items() if k != "provider"})
        return _namespace(scope, kind), _asset_kind(kind)
    require(False, "change_review_direct_subject_not_supported")


def _rules(policy, tenant):
    exact(policy, "record_type contract_version tenant_id policy_id rules", "invalid_change_review_policy")
    require(policy["record_type"] == "change_threat_policy" and policy["contract_version"] == "1.0"
            and policy["tenant_id"] == tenant, "change_review_policy_scope_mismatch")
    identifier(policy["policy_id"])
    sequence(policy["rules"], MAX_RULES, "change_review_rule_limit")
    rules = {}
    total = 0
    for rule in policy["rules"]:
        exact(rule, "scope stream subject_mode max_age_seconds slices mappings", "invalid_change_review_rule")
        sid = _scope(rule["scope"], tenant)
        stream = identifier(rule["stream"])
        mode = rule["subject_mode"]
        require((sid, stream) not in rules and mode in ("graph_asset_id", "explicit_mapping")
                and type(rule["max_age_seconds"]) is int and 1 <= rule["max_age_seconds"] <= 604800,
                "invalid_change_review_rule")
        sequence(rule["slices"], 512, "change_review_slice_limit")
        for s in rule["slices"]:
            validate("slice", s)
        slices = {slice_key(s) for s in rule["slices"]}
        require(slices and len(slices) == len(rule["slices"]), "invalid_change_review_slices")
        if mode == "graph_asset_id":
            require(slices == {_direct_slice(rule["scope"], stream)}, "change_review_direct_slice_mismatch")
        sequence(rule["mappings"], MAX_MAPPINGS, "change_review_mapping_limit")
        total += len(rule["mappings"])
        require(total <= MAX_MAPPINGS and (mode != "graph_asset_id" or not rule["mappings"]),
                "invalid_change_review_mappings")
        mappings = {}
        for mapping in rule["mappings"]:
            exact(mapping, "subject asset", "invalid_change_review_mapping")
            subject = identifier(mapping["subject"], "native_id")
            validate("asset_key", mapping["asset"])
            require(subject not in mappings and mapping["asset"]["tenant_id"] == tenant
                    and slice_key(mapping["asset"]) in slices, "change_review_mapping_scope_mismatch")
            mappings[subject] = mapping["asset"]
        rules[(sid, stream)] = (rule, slices, mappings)
    return rules


def _scenario_assets(scenario):
    scope = scenario["scope"]
    return {scope["asset_id"]} if "asset_id" in scope else {scope["from_asset_id"], scope["to_asset_id"]}


def review(bundle, discovery_profile, identity_policy, identity_claims,
           context_policy, context_claims, change_policy, change_bundle, evaluated_at):
    """Recompute current model; a trigger routes review, never proves a threat or deployment."""
    ctx = context_review(bundle, discovery_profile, identity_policy, identity_claims,
                         context_policy, context_claims, evaluated_at)
    threat = model(bundle, discovery_profile, context_policy, context_claims, evaluated_at)
    tenant = ctx["tenant_id"]
    require(threat["graph_id"] == ctx["graph_id"] and threat["context_digest"] == digest(ctx["context_graph"]),
            "change_review_context_mismatch")
    rules = _rules(change_policy, tenant)
    exact(change_bundle, "record_type contract_version tenant_id graph_id bundle_id records",
          "invalid_change_review_bundle")
    require(change_bundle["record_type"] == "change_threat_triggers"
            and change_bundle["contract_version"] == "1.0"
            and change_bundle["tenant_id"] == tenant and change_bundle["graph_id"] == ctx["graph_id"],
            "change_review_graph_binding_mismatch")
    identifier(change_bundle["bundle_id"])
    sequence(change_bundle["records"], MAX_CHANGES, "change_review_record_limit")
    now = timestamp(evaluated_at)
    nodes = {a["asset_id"]: a for a in ctx["context_graph"]["assets"]}
    application_by_asset, application_assets = {}, {}
    for app in ctx["applications"]:
        if app["asset_status"] == "observed_current":
            aid = app["application_id"]
            application_assets[aid] = app["scoped_asset_ids"]
            application_by_asset.update({i: aid for i in app["scoped_asset_ids"]})
    scenario_by_asset = defaultdict(set)
    for scenario in threat["scenarios"]:
        for aid in _scenario_assets(scenario):
            scenario_by_asset[aid].add(scenario["scenario_id"])
    ids, slots, rows, app_changes = set(), set(), [], defaultdict(list)
    links = 0
    for record in change_bundle["records"]:
        exact(record, "sequence record_type contract_version change_id scope observed_at evidence review_required live_authorization",
              "invalid_change_record")
        sid = _scope(record["scope"], tenant)
        cid = record["change_id"]
        require(record["record_type"] == "defense_change_review" and record["contract_version"] == "1.0"
                and record["review_required"] is True and record["live_authorization"] is False
                and isinstance(cid, str) and re.fullmatch(r"[0-9a-f]{64}", cid)
                and type(record["sequence"]) is int and 1 <= record["sequence"] <= 100000,
                "invalid_change_record")
        slot = (sid, record["sequence"])
        require(cid not in ids and slot not in slots, "duplicate_change_trigger")
        ids.add(cid)
        slots.add(slot)
        evidence = record["evidence"]
        require(isinstance(evidence, dict) and {"source", "subject"} <= set(evidence), "invalid_change_evidence")
        stream, subject = identifier(evidence["source"]), identifier(evidence["subject"], "native_id")
        require((sid, stream) in rules, "change_review_stream_not_allowed")
        rule, slices, mappings = rules[(sid, stream)]
        seen = timestamp(record["observed_at"])
        require(seen <= now, "future_change_trigger")
        fresh = (now - seen).total_seconds() <= rule["max_age_seconds"]
        if rule["subject_mode"] == "graph_asset_id":
            require(re.fullmatch(r"asset-[0-9a-f]{64}", subject), "invalid_direct_change_subject")
            aid = subject
        else:
            aid = asset_id(mappings[subject]) if subject in mappings else None
        node = nodes.get(aid)
        require(node is None or slice_key(node["key"]) in slices, "change_review_subject_outside_scope")
        if node and rule["subject_mode"] == "graph_asset_id" and record["scope"]["provider"] == "aws_environment":
            from defense.aws_environment import _identity
            require(_identity(record["scope"], stream[4:], node["key"]["native_id"]) == node["key"],
                    "change_review_direct_asset_mismatch")
        app, scenarios = None, []
        if not fresh:
            status = "stale_trigger"
        elif aid is None or node is None:
            status = "unresolved_subject"
        elif node["asset_status"] != "observed_current":
            status = "asset_not_current"
        else:
            app = application_by_asset.get(aid)
            scenarios = sorted(scenario_by_asset.get(aid, set()))
            status = "application_review" if app else "asset_review"
            if app:
                app_changes[app].append(cid)
        links += len(scenarios)
        require(links <= MAX_LINKS, "change_review_link_limit")
        rows.append({"change_id": cid, "source_scope_digest": sid, "stream": stream, "observed_at": record["observed_at"],
                     "record_digest": digest(record), "asset_id": aid, "application_id": app, "status": status,
                     "direct_scenario_ids": scenarios, "review_required": True})
    app_reviews = []
    for app, changes in sorted(app_changes.items()):
        scenarios = sorted(set().union(*(scenario_by_asset.get(i, set()) for i in application_assets[app])))
        links += len(scenarios)
        require(links <= MAX_LINKS, "change_review_link_limit")
        app_reviews.append({"application_id": app, "trigger_change_ids": sorted(changes), "scenario_ids": scenarios,
                            "review_required": True})
    result = {"record_type": "change_driven_threat_review", "contract_version": "1.0", "mode": "advisory",
              "tenant_id": tenant, "evaluated_at": evaluated_at, "graph_id": ctx["graph_id"],
              "application_context_view_id": ctx["view_id"], "change_policy_digest": digest(change_policy),
              "change_bundle_digest": digest(change_bundle), "threat_model": threat,
              "change_reviews": sorted(rows, key=lambda r: r["change_id"]), "application_reviews": app_reviews,
              "closure_verified": False, "compromise_established": False, "live_authorization": False}
    return {**result, "review_id": digest(result)}
