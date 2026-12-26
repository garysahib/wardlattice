# Environmental context, trust boundaries and data flows (experimental)

This stage enriches the independently reconciled discovery graph with independently supplied, scoped context assertions. It is not an automatic architectural scanner or a claim of actual control enforcement. The separate policy enumerates tenant, trust zones, allowed source IDs, attributed independence groups, exact permitted identity namespace/kind slices and age limits. Context assertions are digest-bound to the exact graph and carry a source, evidence ID and observation time.

```bash
python scripts/run_environment_context.py --bundle defense/discovery_examples/current.json \
  --profile defense/discovery_examples/profile.json --context-policy defense/context_examples/policy.json \
  --claims defense/context_examples/claims.json --at 2026-12-25T12:00:30Z
```

Asset context extends existing lifecycle, environment, criticality and network exposure with data classification, authentication mechanism, authorization model, privilege and trust zone. Bounded enums describe reported contextual properties, not proven enforcement. Directed data-flow assertions independently identify exact endpoints, flow type (API, data access, authentication, model, tool, deployment or other), data classification, authentication and encryption. Existing graph relationships remain separate; a deployment relation is not automatically network reachability. A cross_zone classification requires both endpoints currently observed, fresh flow evidence and resolved zone assignments. Same_zone does not mean trusted, safe or authorized. Unknown or conflicting zones, stale flows and missing/stale endpoints remain review. No inferred edges from names/IPs, no transitive reachability or automatically asserted controls.

A source can assert only within its exact configured slices, including both endpoints of a flow. Duplicate claims, unexpected enums, scope/tenant/graph mismatches or future observations fail closed. Distinct fresh source values remain conflicting, stale-only/unknown claims do not become reported, and context for a previously unobserved asset is held as unresolved rather than synthesizing an asset. Source identity and independence are attributed, not authenticated. The fictional example produces ten asset-context records and four flow claims, including one cross-zone flow and one flow with a stale endpoint; conflicting application privilege is visible. Live context enrichment from cloud/identity/architecture sources, evidence authentication and proof of actual data flow/control effectiveness remain future work. No live authorization.


## Application-scoped environment review (experimental)

Combine independently administered [application membership](application-identity.md)
and environmental context contracts against the same recomputed discovery graph:

```bash
python scripts/run_application_context.py \
  --bundle defense/discovery_examples/current.json \
  --profile defense/discovery_examples/profile.json \
  --identity-policy defense/application_examples/policy.json \
  --identity-claims defense/application_examples/claims.json \
  --context-policy defense/context_examples/policy.json \
  --context-claims defense/context_examples/claims.json \
  --at 2026-12-25T12:00:30Z
```

The result contains the original recomputed membership view and context graph,
plus per-application exact scoped asset IDs, unresolved candidate membership IDs,
context gaps and reported flow and dependency IDs. Unknown, contradictory,
stale or partially unknown asset fields are visible individually. Application
context does not override a member's environment, trust zone, data classification,
privilege, authentication or authorization. No membership is inferred through
dependencies, common names, network paths or shared resources.

A fresh, currently observed flow or inventory relationship can be classified
as internal to one application, crossing two applications, or having an
unknown application boundary. Unobserved endpoints or stale evidence retain
their own explicit status. Application and trust-zone boundary classifications
are independent: two applications may share a zone, and one application may
span zones. Inventory relationships remain separate from reported data flows.
The `context_review_required` flag covers context and association review;
false does not establish safe or authorized traffic, or effective security
controls. Cross-application relationships and flows are reviewable, not attacks.

The example reports one observed application with two attributed member
assets, two unresolved candidate members, and separate flow and inventory
relationship boundaries. A content digest binds the advisory view with its
input-derived evidence. It does not establish application context completeness,
authenticate live claims, or authorize any change. Live cloud, identity,
network and deployment evidence acquisition and actual control validation
remain future work.
