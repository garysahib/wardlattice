# Cross-source application identity (experimental)

Application identity is an advisory membership view over the existing discovery
graph. An application is an observed canonical `application` asset, not a name,
hostname, repository slug or namespace. Repository, artifact, workload, service,
network, database and identity assets keep their original canonical identities.
The view does not merge assets, mutate inventory or infer relationships from
similar names, tags, labels, network paths or shared infrastructure.

An independently administered `application_identity_policy` v1.0 binds a tenant
and grants each attribution source explicit pairs of application and member
namespace/kind slices and a claim age limit. A pair is not a wildcard or an
independent cross-product of all allowed slices. The policy also requires a
minimum number of distinct attributed independence groups. Sources sharing an
upstream authority must use the same group. Independently obtained
`application_identity_claims` v1.0 identify the exact application key and member
key, source, evidence ID and observation time; the bundle binds the exact
recomputed discovery graph ID (which includes evaluation time). Use independently
controlled service catalog or deployment/provenance mappings, not untrusted
application-supplied ownership labels. No credential handling or authentication
is provided by this offline contract.

From the repository root:
```bash
python scripts/run_application_identity.py \
  --bundle defense/discovery_examples/current.json \
  --profile defense/discovery_examples/profile.json \
  --identity-policy defense/application_examples/policy.json \
  --claims defense/application_examples/claims.json \
  --at 2026-12-25T12:00:30Z
```

The fictional example reports two memberships (an artifact and workload),
with five member records requiring review. The view reports:

- `reported_membership`: exactly one fresh candidate, both endpoints observed
  current, and minimum attributed source-group threshold met.
- `conflicting_or_shared`: distinct fresh application candidates; no assignment.
  Shared infrastructure is not automatically assigned to one application.
- `insufficient_corroboration`, `stale_claims`, `unassigned`,
  `application_not_current` or `member_not_current`: no assigned application.
  Claims, evidence digests, candidate IDs and endpoint status are retained.
  Missing endpoints are never synthesized as observed assets.

The result binds the policy, claims and graph by digest and exposes exact
application-to-member IDs for future environment and coverage review. Only
configured member slices are considered, so the review count is not total
enterprise inventory or a completeness denominator. Duplicate evidence,
duplicate source/candidate/member claims, unknown sources, scope violations,
future times, malformed records and changed graph bindings fail closed.
The CLI uses existing bounded JSON loaders; the module limits sources, pairs
per source and total claims. Successful evaluation does not authenticate
source claims or prove application ownership, execution, reachability, security
control effectiveness or authorization.

Live authoritative service-catalog, GitHub, Argo CD and Terraform membership
collection and artifact-to-runtime evidence verification remain adopter work;
this stage accepts their independently normalized assertions, not raw provider
labels or names. Explicit multi-application membership semantics remain future
work. No live action is authorized.
