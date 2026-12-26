# Governed defense simulation (experimental v1)

This offline, deterministic reference implements the first defense decision loop:
**finding reference → scoped proposal → separately supplied evidence/context → risk assessment → policy decision → simulated plan → audit record.**

There is no live authorization, action executor, vendor integration, credential handling, autonomous learning, production risk calibration, or outcome verification in this stage. A successful CLI exit, approval record, simulation decision, or CI run does **not** authorize any real change.

For the optional [enterprise context and vulnerability-aware risk reference](enterprise-risk.md), use the separate `run_enterprise_risk.py` CLI. It preserves the v1 evaluator but binds enterprise context and risk-profile inputs into the effective context digest; v1-only approvals are not accepted by the enriched flow. The original v1 CLI remains an offline compatibility reference, not a production enforcement route.

For read-only ingestion of scoped SBOM, advisory, KEV, EPSS and VEX exports, see [vulnerability intelligence and asset correlation](vulnerability-intelligence.md). It emits partial snapshots and repeatable exposure reassessments, never live authorization.

The [governed response lab](lab-response.md) is a separate executable synthetic-state reference. It recomputes the enterprise evaluator decision before a transactional SQLite mock action, verifies readback and supports independently attributed rollback and emergency stop. It never enables real execution; this original simulation CLI remains unchanged.

The [adaptive learning reference](adaptive-learning.md) independently evaluates scoped robust count baselines and reports drift and held-out accuracy. A candidate is not a deployment or an authorization.

The [enterprise asset discovery reference](asset-discovery.md) reconciles normalized inventory exports into an offline asset graph, with source/slice coverage, freshness, conflicts and prior-bundle comparison. It is a prerequisite for future telemetry assurance and is not yet connected to the response authorization path.

The [cross-source application identity reference](application-identity.md) associates exact observed assets with canonical applications through separately scoped, attributed membership claims, preserving unresolved or conflicting evidence.

The [unified application security orchestration reference](security-orchestration.md) recomputes application coverage, change-triggered threat review and continuous risk review in a config-bound, transactional read-only local cycle.

## Quick start: synthetic examples

From the repository root, install the existing pinned dependencies from `requirements-ci.txt` in a virtual environment. No new dependencies are required.

```bash
python scripts/run_defense_simulation.py \
  --proposal defense/examples/low-impact-proposal.json \
  --context defense/examples/context.json \
  --policy defense/examples/policy.json \
  --at 2026-12-25T12:00:30Z
```

The example returns `auto_simulation` for an explicitly allowlisted, low-impact review marker, even though its synthetic finding has critical threat risk. It produces a plan but **no state change**.

For a high-impact endpoint-containment proposal:

```bash
python scripts/run_defense_simulation.py \
  --proposal defense/examples/high-impact-proposal.json \
  --context defense/examples/context.json \
  --policy defense/examples/policy.json \
  --at 2026-12-25T12:00:30Z
```

This returns `approval_required` and a null plan. Re-run the same command with the additional argument `--approval defense/examples/synthetic-high-impact-approval.json` to demonstrate a bound, independently attributed **synthetic** approval. The result is `approved_simulation`, not execution. All examples, identities, actions and evidence references are invented for offline tests; use the fixed fixture time rather than a wall clock.

Valid decisions (including denials and approval-required outcomes) return JSON on stdout and exit 0; malformed or oversize contracts return exit 2, a generic reason on stderr, and no plan. The caller must inspect the decision and never interpret exit 0 as authorization.

## Contracts and trust boundary

[Decision contract v1](schemas/decision-contract-v1.json) (JSON Schema Draft 2020-12) defines five independent, versioned record types. The finding, target context, risk assessment, simulation plan, execution and verification records are nested, explicitly typed contracts.

| Record | Source / trust requirement |
|---|---|
| Proposal | Untrusted detection or planning component. Contains a finding ID, claimed requester, exact single tenant/type/target, action kind and bounded issue/expiry times. No commands, risk overrides, policy, or approval fields. |
| Context | Independently sourced and controlled by the adopter. Provides bound requester attribution, scoped finding/severity/confidence/evidence IDs, target criticality/privilege/state/protection and capture times. |
| Policy | Separately administered, simulation-only configuration. Specifies enabled state, requester and approver allowlists, tenant scope, actions and target categories, explicit prohibitions, confidence threshold and maximum ages. |
| Approval | Separately administered, exact proposal/context/policy SHA-256 digests, approver identity, decision and bounded issue/expiry. The requester cannot be the approver. |
| Result | Deterministic decision trace, input digests, evidence IDs for matched scope, distinct risk scores and point contributions, approval reference when validated, optional plan, and explicit no-execution/no-verification status. |

The CLI takes separate files so the proposal cannot embed or override policy, evidence, risk or approval data. In deployment, **a trusted process must obtain and authenticate these files independently of the requester**. Merely storing them in separate files or passing schema validation does not create independent enforcement. The caller controls the evaluation time for deterministic replay; never use this interface as a production authorization service.

Canonical hashes are SHA-256 of Python JSON serialization with sorted keys, compact separators, ASCII escaping and no NaN. Array order is bound. Input IDs, timestamp strings and enums are bounded; only exact integers are accepted for numeric input. JSON duplicate keys, non-integer numbers and non-finite literals are rejected. Each input file is capped at 256 KiB. These digests are reproducible content bindings, **not digital signatures or proof of identity**. Any material change, including policy edits under the same version, requires a new assessment and new approval.

## Deterministic risk model

The example model uses illustrative, uncalibrated 0–100 scores; they are not probabilities of compromise or universal production rules.

- Threat score = severity points (informational 0, low 20, medium 40, high 60, critical 80) + asset criticality points (low 0, medium 5, high 10, critical 20), capped at 100. Confidence is retained separately and checked against a policy minimum.
- Action score = hard-coded action floor (recommendation 0, review marker 10, endpoint containment 60, session revocation 60). For changes, add criticality points (0/10/30/60) and 30 for privileged targets, capped at 100. A recommendation has no state-changing plan.
- Bands: low 0–24, medium 25–49, high 50–74, critical 75–100. Only a low action-risk decision may auto-simulate, and only if explicitly allowed. Medium, high and critical changes require an independent approval; containment and session revocation always exceed the low-risk band.
- A protected target cannot be authorized for a change even with approval. This reference also rejects denied/unknown actions, disallowed target types, disabled policy, inactive targets, unknown or stale context, mismatched tenant/target/finding, expired requests and inadequate confidence.
- Scope is restricted to one exact target, without wildcards, arbitrary parameters or a multi-target operation. Operational blast radius, business dependencies, reversibility and calibrated risk still need adopter-specific context and policies in later stages.

## Decision semantics

| Decision | Plan? | Meaning |
|---|---|---|
| `deny` | No | A prerequisite, authorization, scope, policy or approval check failed. |
| `approval_required` | No | Explicit independent human approval is needed, including all medium/high/critical action-impact cases. |
| `recommend_only` | No | Recommendation only; no change proposed for simulation. |
| `auto_simulation` | Yes | Low action-impact and explicitly allowlisted, with valid context and other prerequisites. |
| `approved_simulation` | Yes | Valid scoped approval and all policy/context prerequisites satisfied. |

Expiry is exclusive; future timestamps and expired approval or proposal records fail closed. An approval cannot predate issuance of the proposal or capture of its context, outlive the proposal's expiry, or exceed the policy's maximum approval lifetime. A supplied invalid approval denies even a low-impact proposal; an explicit rejection denies. Approval never overrides a prohibition. These are ordering/checks on the supplied data, not identity attestation or production clock enforcement.

## Security boundaries and limitations

- No code path invokes an enforcement system; output always has `execution.status=not_executed`, `live_authorization=false` and `verification.status=not_performed`. Verification and rollback text are **prospective** criteria, not successful outcome claims.
- This is not a security-isolated policy service. Operator-controlled input files, approver identities, the engine code, evaluation time and policy must be protected externally. Do not accept approvals or trusted files from an AI agent, detection producer, arbitrary event or prompt. Do not place secrets or raw sensitive event data in any sample.
- No signature/attestation, authenticated approval service, non-repudiation, durable immutable audit sink, persistent nonce/replay ledger, live policy distribution, rate limits or external emergency stop are implemented yet. Disabled policy is a local simulation stop, not an independent enterprise kill switch. Repeated exact inputs produce consistent decisions; no idempotent live execution is claimed.
- Finding references are not automatically ingested from Sigma or behavioral engines; an adopter-owned integration must establish provenance and scope. The example evidence IDs are references only; the reference does not inspect or verify source events.
- Actual scope expansion, asset dependency analysis, risk calibration, independently authenticated approvals, audit integrity and verification adapters require separate designs and isolated testing before any pilot.

## Tests

```bash
python -m unittest discover -s tests -p 'test_defense_simulation.py' -v
```

The existing CI unit-test discovery includes this suite. It covers valid simulation paths, separate threat/action risk, hard prohibitions, independent approval, exact input/digest binding, invalid and expired records, stale context, scope mismatch, unknown targets, malformed JSON, blocked live mode and explicit no-execution output. This is synthetic reference evidence, not production conformance.

See the [autonomous defense roadmap](../docs/architecture/autonomous-defense-roadmap.md) for the remaining stages.

