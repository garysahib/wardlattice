"""Application-level review of modeled threats and observed security prerequisites."""
from collections import Counter, defaultdict

from defense.application_context import review as context_review
from defense.asset_coverage import coverage
from defense.continuous_risk import CASE_FIELDS
from defense.discovery import require
from defense.engine import digest
from defense.inventory_adapters import exact
from defense.telemetry_assurance import assess
from defense.threat_coverage import evaluate


def _counts(items):
    return dict(sorted(Counter(items).items()))


def review(case, catalog, identity_policy, identity_claims):
    """Recompute all evidence; aggregate exact memberships, never estimate true coverage."""
    exact(case, CASE_FIELDS, "invalid_application_coverage_case")
    b, dp, cp, cc, tp, mp, de, am, ei, ctp, ctc, at = [case[k] for k in CASE_FIELDS.split()]
    ctx = context_review(b, dp, identity_policy, identity_claims, cp, cc, at)
    assurance = assess(b, dp, tp, mp, de, at)
    assets = coverage(b, dp, tp, mp, de, catalog, am, ei, at)
    threats = evaluate(b, dp, cp, cc, tp, mp, de, catalog, am, ei, ctp, ctc, at)
    require(all(r["graph_id"] == ctx["graph_id"] and r["tenant_id"] == ctx["tenant_id"]
                for r in (assurance, assets, threats))
            and assets["assurance_digest"] == threats["assurance_digest"] == digest(assurance)
            and threats["asset_coverage_digest"] == digest(assets), "application_coverage_binding_mismatch")
    membership = {i: app["application_id"] for app in ctx["applications"]
                  if app["asset_status"] == "observed_current" for i in app["scoped_asset_ids"]}
    flows = {f["flow_id"]: f for f in ctx["flow_boundaries"]}
    signals, detections, exposures, scenarios = (defaultdict(list) for _ in range(4))
    unattributed_scenarios, scope_rows = [], []
    for signal in assurance["results"]:
        signals[signal["asset_id"]].append(signal)
    for detection in assets["detections"]:
        detections[detection["asset_id"]].append(detection)
    for exposure in assets["exposures"]:
        exposures[exposure["asset_id"]].append(exposure)
    for result in threats["results"]:
        s = result["scenario"]
        scope = s["scope"]
        ids = [scope["asset_id"]] if "asset_id" in scope else [scope["from_asset_id"], scope["to_asset_id"]]
        apps = sorted({membership[i] for i in ids if i in membership})
        boundary = ("asset_member" if apps else "asset_membership_unknown") if "asset_id" in scope else flows[scope["flow_id"]]["application_boundary"]
        scope_rows.append({"scenario_id": s["scenario_id"], "application_ids": apps, "scope_status": boundary,
                           "unattributed_asset_ids": sorted({i for i in ids if i not in membership})})
        if not apps:
            unattributed_scenarios.append(s["scenario_id"])
        for app in apps:
            scenarios[app].append(result)

    no_profile = {x["asset_id"] for x in assurance["unprofiled_assets"]}
    no_mapping = set(assets["assets_without_detection_mapping"])
    no_exposure = set(assets["assets_without_exposure_binding"])
    applications = []
    for app in ctx["applications"]:
        aid = app["application_id"]
        ids = set(app["scoped_asset_ids"]) if app["asset_status"] == "observed_current" else set()
        sr = [s for i in sorted(ids) for s in signals[i]]
        dr = [d for i in sorted(ids) for d in detections[i]]
        er = [e for i in sorted(ids) for e in exposures[i]]
        tr = scenarios[aid]
        applications.append({
            "application_id": aid, "asset_status": app["asset_status"],
            "scoped_asset_ids": sorted(ids), "unresolved_candidate_member_ids": app["unresolved_candidate_member_ids"],
            "context_gaps": app["context_gaps"],
            "telemetry": {"configured_expectation_count": len(sr),
                          "delivery_status_counts": _counts(s["delivery_status"] for s in sr),
                          "review_expectation_ids": sorted(s["expectation_id"] for s in sr
                              if s["delivery_status"] != "usable_observed" or s["context_review_required"]
                              or s["source_review_required"]),
                          "assets_without_profile": sorted(ids & no_profile)},
            "detections": {"configured_mapping_count": len(dr),
                           "mapping_status_counts": _counts(d["status"] for d in dr),
                           "mapped_detection_refs": [{"asset_id": d["asset_id"], "detection_id": d["detection_id"],
                                                       "status": d["status"], "runtime_detection_status": d["runtime_detection_status"]}
                                                      for d in dr],
                           "assets_without_mapping": sorted(ids & no_mapping),
                           "runtime_detection_status": "not_tested", "deployment_status": "not_assessed"},
            "exposures": {"binding_count": len(er), "status_counts": _counts(e["status"] for e in er),
                          "assets_without_binding": sorted(ids & no_exposure),
                          "bindings": [{"asset_id": e["asset_id"], "binding_id": e["binding_id"], "status": e["status"]}
                                       for e in er], "absence_established": False},
            "threats": {"modeled_scenario_count": len(tr),
                        "scenario_ids": sorted(t["scenario"]["scenario_id"] for t in tr),
                        "scenario_status_counts": _counts(t["scenario"]["status"] for t in tr),
                        "control_status_counts": _counts(c["status"] for t in tr for c in t["controls"]),
                        "scenarios_without_detection_mapping": sorted(t["scenario"]["scenario_id"] for t in tr
                            if t["detection_mapping_status"] == "not_mapped"), "coverage_established": False},
            "application_coverage_established": False, "review_required": True})
    all_assets = ({a["asset_id"] for a in ctx["context_graph"]["assets"]}
                  | set(signals) | set(detections) | set(exposures))
    result = {"record_type": "application_security_coverage", "contract_version": "1.0", "mode": "advisory",
              "tenant_id": ctx["tenant_id"], "evaluated_at": at, "graph_id": ctx["graph_id"],
              "application_context": ctx, "telemetry_assurance": assurance,
              "asset_coverage": assets, "threat_coverage": threats,
              "applications": applications, "scenario_scopes": scope_rows,
              "unattributed_asset_ids": sorted(all_assets - set(membership)),
              "unattributed_scenario_ids": sorted(unattributed_scenarios),
              "unique_modeled_scenario_count": len(scope_rows),
              "enterprise_visibility": "not_established", "live_authorization": False}
    return {**result, "view_id": digest(result)}
