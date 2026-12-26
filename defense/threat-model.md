# Living threat-model compiler (experimental advisory)

The deterministic compiler recomputes the [environmental context graph](environment-context.md) for each independently supplied observation cycle and generates scope-bound STRIDE-style threat hypotheses: spoofing, tampering, repudiation, information disclosure, denial of service and elevation of privilege. It is a small auditable template reference, not a complete threat landscape, attack simulation, autonomous scanner or model-generated instruction engine.

```bash
python scripts/run_threat_model.py --bundle defense/discovery_examples/current.json \
  --profile defense/discovery_examples/profile.json --context-policy defense/context_examples/policy.json \
  --claims defense/context_examples/claims.json --at 2026-12-25T12:00:30Z
```

Stable scenario IDs bind tenant, template and exact asset/flow scope, independently of changing evidence and evaluation time. The model carries context-claim digests and graph/context bindings, asset criticality if reported, typed control requirements, and proposed telemetry signal IDs for the next control mapping phase. Reported adverse conditions (such as plaintext sensitive-data transport) are reviewable conditions, **not proof of attack or exploitability**. Missing, conflicting or stale context yields context_review; a non-adverse claim still requires control review. Same-zone flows and encrypted claims never prove safety. Candidate scenarios include identity assurance, privileged authorization, audit, availability, sensitive data, and AI tool integrity; no exploitation instructions or state-changing actions.

Template requirements are illustrative and intentionally conservative. Missing expected telemetry profiles, evidence of control effectiveness, exact detection mappings, platform applicability, attack paths, threat model delta and production risk calibration remain separate work. The report marks model completeness and live authorization false. Context could change or a scenario could disappear; that is not verified mitigation. No LLM is required to compile these baseline hypotheses; an optional model may propose review candidates in later guarded workflows, never authorize changes.

## Change-driven application threat review (experimental)

Recompute the application context and threat model from original inputs and
route sanitized [change-feed](github-changes.md) records to advisory review:

```bash
python scripts/run_change_threat_review.py \
  --bundle defense/discovery_examples/current.json \
  --profile defense/discovery_examples/profile.json \
  --identity-policy defense/application_examples/policy.json \
  --identity-claims defense/application_examples/claims.json \
  --context-policy defense/context_examples/policy.json \
  --context-claims defense/context_examples/claims.json \
  --change-policy defense/change_threat_examples/policy.json \
  --change-triggers defense/change_threat_examples/triggers.json \
  --at 2026-12-25T12:00:30Z
```

The independent policy binds each exact feed scope (including tenant and
provider-specific identity), stream, allowed asset slices, age limit and
subject interpretation. Direct GitHub repository, Argo CD application and
AWS direct-inventory subjects are considered only in their collector's
canonical slice. AWS direct native keys are revalidated using the collector's
identity logic. For Terraform keyed resource subjects, ACK/controller
records or cross-source identity translations, provide explicit mappings to
exact canonical asset keys; do not reverse fingerprints or match names,
labels, addresses or repository slugs. Collect and authenticate the policy
and source feed independently. Reuse the feed records without modification;
a trigger bundle pins the recomputed graph ID and tenant. Duplicate change
IDs, duplicate scope/sequence slots, malformed contracts, unauthorized
streams, cross-scope mappings and future observations fail closed.

The result contains recomputed stable threat scenarios, a digest of each
change record, directly scoped scenario IDs, and one deduplicated review
group per resolved application (including its currently attributed members'
scenarios). Stale events, unmapped subjects, missing or stale graph sightings
are reported without inventing assets or initiating a scoped review.
A current asset without resolved application membership can still require
direct asset review. No scenario is closed because an event, asset or claim
disappeared. Existing [risk comparison](continuous-risk.md) is the separate
before/after assessment of independently recomputed threat hypotheses; an
event does not prove that a scenario changed or was remediated.

The fictional example contains three feed records: an Argo CD application
change, a mapped Terraform plan subject and an unmapped Terraform subject.
The first two trigger one application review; the unmapped subject remains
unresolved. Tests also exercise direct GitHub and AWS identity scopes.
Actual source authentication, feed scheduling, cursor persistence,
attribution mapping and production validation remain adopter responsibilities.
The output is review-only, never execution or remediation authority.
