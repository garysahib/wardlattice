# Asset-to-detection and vulnerability coverage (experimental)

This offline join connects the [telemetry-assurance reference](telemetry-assurance.md) to the governed detection catalog and the existing [zero-day/n-day exposure triage](enterprise-risk.md). It recomputes graph, signal expectations and assurance from original input, not from asserted readiness flags.

```bash
python scripts/run_asset_coverage.py \
  --bundle defense/discovery_examples/current.json \
  --profile defense/discovery_examples/profile.json \
  --telemetry-profile defense/telemetry_examples/profile.json \
  --monitor-policy defense/telemetry_examples/monitor-policy.json \
  --evidence defense/telemetry_examples/evidence.json \
  --mappings defense/coverage_examples/mappings.json \
  --exposures defense/coverage_examples/exposures.json \
  --at 2026-12-25T12:00:30Z
```

The independently reviewed mapping binds an exact tenant-scoped asset key to a specific governed catalog detection UUID and full catalog-entry digest, with explicit mappings from **every required catalog event family and field** to expected signal IDs and canonical field semantics. Field-to-signal mappings must reference an event-family signal. Missing event/field mappings, unprofiled signals, unavailable/poor-quality evidence, alternate source or context review, stale/absent assets and deprecated detections are surfaced. A positive result is only `prerequisites_observed` for that configured mapping, never a deployment, tested runtime detection, proven field equivalence or efficacy claim. The adopter must review applicability (platform, product, source requirements, normalization semantics and mapping fidelity) and separately perform runtime conformance; exact field names alone are inadequate.

Exposure bindings explicitly associate one graph asset with one existing enterprise v1 target scope. Input snapshot and enterprise risk profile are validated separately and triage is recomputed; stale, unknown or partial exposure evidence remains review, and missing input is never zero risk. The adopter establishes exact deployment/component identity independently, including SBOM association and intelligence provenance (see [vulnerability intelligence](vulnerability-intelligence.md)); this join does not infer CVEs, scan, close an exposure or grant authorization. Retain the existing triage evidence and risk results, including zero-day suspicion without a CVE and known vulnerabilities. A report of no exposures is not proof of absence.

The sample uses real repository catalog IDs and invented receipt/exposure records. Four mapped rules yield one reported prerequisite result and three review results. Six current/stale graph assets lack detection mapping; nine lack exposure bindings. The synthetic cloud target includes a suspected zero-day and a fictional disclosed CVE. These counts describe configured associations only, not enterprise coverage or deployment. The catalog remains unchanged; mapping digests intentionally require review if a referenced catalog entry changes. No automatic active tests, policy updates, patching or real remediation.

## Application-level coverage intelligence (experimental)

Use the same independently obtained raw risk-review case, along with
[application identity](application-identity.md) policy and claims:

```bash
python scripts/build_synthetic_risk_case.py > /tmp/synthetic-risk-case.json
python scripts/run_application_coverage.py --case /tmp/synthetic-risk-case.json \
  --identity-policy defense/application_examples/policy.json \
  --identity-claims defense/application_examples/claims.json
```

This advisory report recomputes application context, delivery assurance,
asset security coverage and threat-control coverage from original inputs.
It verifies shared graph, tenant and assurance/asset coverage digests.
Each currently observed application includes its own exact asset ID and
resolved member IDs, unresolved candidate memberships, context gaps,
configured signal delivery outcomes, expected signals needing review,
unprofiled assets, detection mapping and prerequisite status, absent
mappings, exposure bindings and missing exposure associations, modeled
threats and required control evidence outcomes.

Threat hypotheses scoped to both applications are shown in both review
groups but retain one stable scenario ID in the global unique scenario
list. Scenarios and assets without resolved application membership are
listed separately. A reported flow with unknown or stale endpoints is
not attributed to an invented application. Counts describe only
configured evidence and model hypotheses, not percentages of actual
enterprise attack or detection coverage. Do not add counts across
applications to determine a global scenario count.

In the fictional example, the single application has three scoped assets,
eight configured signal expectations (one usable observation), two
detection mappings requiring review, one unmapped asset, no exposure
bindings and eighteen associated threat hypotheses out of fifty-one
unique modeled scenarios. Missing receipts or mappings remain explicit
gaps, not evidence of zero risk. Even a reported detection prerequisite,
control test or exposure assessment does not establish deployment,
effectiveness, reachability, absence of exposure or authorization.
Live coverage metrics and independently tested SIEM detection runtime
and control conformance are outside the reference.
