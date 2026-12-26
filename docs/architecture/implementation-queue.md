# Implementation queue

Proposed sequential engineering PRs; IDs below are roadmap identifiers, not GitHub PR numbers. No implementation or runtime validation is implied. Each PR must build on merged prerequisites, include focused positive/negative tests and document limitations. Existing reference components should be reused.

## Discovery and context

- [x] W01 — Expanded AWS discovery (experimental reference implementation; live validation outstanding)
- [x] W02 — Cross-source application identity (experimental attributed membership view; live evidence integration outstanding)
- [x] W03 — Environment context enrichment (experimental application-scoped review; live evidence validation outstanding)
- [x] W04 — Change-driven threat modeling (experimental scoped trigger review; live scheduling and validation outstanding)
- [x] W05 — Application-level coverage intelligence (experimental configured evidence rollup; runtime conformance outstanding)
- [x] W06 — Unified orchestration (experimental transactional read-only cycle; distributed and live validation outstanding)

W01 includes scoped EC2 and ACK network inventory, S3, ELBv2, RDS DB instances, Lambda functions, account-global IAM roles and co-observed configuration relationships. See [AWS environment discovery](../../defense/aws-environment.md) for supported operations and limitations. Discovery remains read-only. Live SDK/controller conformance, production coverage, effective permission and reachability evaluation, and broader resource families remain future work.

W02 adds an independently scoped, graph-bound [application membership view](../../defense/application-identity.md) for exact cross-source asset identities. Conflicting/shared, missing, stale and insufficiently corroborated claims require review. Live authoritative mapping and verification remain outstanding.

W03 composes existing context/trust-zone evidence with the W02 exact application membership view, preserving per-asset gaps and independently classifying application boundaries for reported flows and relationships. See [environment context](../../defense/environment-context.md). No inherited trust, reachability or control-effectiveness claims.

W04 adds [change-driven threat review](../../defense/threat-model.md#change-driven-application-threat-review-experimental) from the existing change feeds, recomputing application context and threat scenarios rather than trusting event-provided risk. Exact direct or explicitly mapped subjects only; unresolved or stale events do not create assets or close hypotheses.

W05 adds [application coverage intelligence](../../defense/asset-coverage.md#application-level-coverage-intelligence-experimental) by recomputing the existing assurance, governed detection mapping, exposure and threat-control evidence per exact application scope. Unattributed assets/scenarios and unknown delivery/mapping evidence remain visible. Counts are configured evidence, not operational coverage percentages.

W06 adds [unified read-only orchestration](../../defense/security-orchestration.md), composing original evidence, pinning independently administered policy/catalog digests, and committing complete reports and consumed trigger IDs in one local transaction. Reuses bounded collection intake and before/after risk comparison. No automated actuator or live authorization.

## Behavioral detection platform

- [x] W07 — Unified YAML behavioral engine (experimental bounded batch registry; runtime conformance outstanding)
- [x] W08 — Persistent baseline management (experimental immutable candidate snapshots; governed activation and live validation outstanding)
- [x] W09 — Streaming detection and event-time handling (experimental bounded event-time session; live/durable streaming outstanding)
- [x] W10 — Behavioral algorithm library (experimental reusable rarity/novelty and distribution-shift reference; adopter tuning outstanding)
- [x] W11 — Cross-domain behavioral detectors (seven experimental cataloged profiles with synthetic replay)
- [x] W12 — OCSF and SIEM interoperability (offline behavioral finding projections; runtime conformance outstanding)
- [ ] W13 — Threat-model integration
- [ ] W14 — Governed adaptive learning
- [ ] W15 — Scalability and runtime validation

W07 unifies the five existing behavioral algorithms under one [registered YAML replay boundary](../../behavioral/README.md#unified-yaml-engine-experimental-batch-reference), preserving legacy CLI finding formats and validating algorithm scopes, parameters and separated chronological datasets. W08 adds [persistent candidate baselines](../../behavioral/README.md#persistent-candidate-baselines-experimental-offline-reference) with explicit tenant/source/configuration binding, minimized count state, authenticated immutable snapshots and read-only offline replay. W09 adds a [bounded event-time session](../../behavioral/README.md#event-time-session-experimental-bounded-stream-reference) with monotonic watermarks, late/conflicting duplicate rejection, tumbling windows and cross-watermark identity sequence handling. W10 adds a [reusable categorical algorithm library](../../behavioral/README.md#reusable-categorical-algorithm-library-experimental) with explicit profile binding, rarity/novelty and total-variation distribution shift across batch, snapshot and event-time execution. W11 catalogues [seven typed detector profiles](../detection-packs/cross-domain-behavioral-starter-pack.md#categorical-profiles) covering network, edge, application, database, Kubernetes, data and CI/CD, with positive and negative synthetic fixtures. W12 adds [offline behavioral finding projections](behavioral-finding-interoperability.md) for OCSF, Elastic and Splunk. Live telemetry mappings, tuning, SIEM runtime conformance, distributed streaming and governed promotion remain outstanding.

## Agentic MDR

- [ ] W16 — Incident lifecycle and case management
- [ ] W17 — Human and agent participant registry
- [ ] W18 — Agent identity and capability contracts
- [ ] W19 — Alert correlation and incident creation
- [ ] W20 — Automated triage and investigation
- [ ] W21 — Incident evidence graph and timeline
- [ ] W22 — Threat hunting framework
- [ ] W23 — Response playbook engine
- [ ] W24 — Human-agent collaboration and escalation
- [ ] W25 — Configurable autonomy and approval policies
- [ ] W26 — External MDR provider integration
- [ ] W27 — Multi-tenant isolation and delegated access
- [ ] W28 — SOC dashboards and SLA metrics
- [ ] W29 — Incident simulation and response validation
- [ ] W30 — Post-incident learning and threat-model updates

## Open SOC and MDR ecosystem

- [ ] W31 — SOC operating models and ownership
- [ ] W32 — Bring your own LLM and model routing
- [ ] W33 — Agent interoperability: APIs, MCP and A2A
- [ ] W34 — Agent execution security and workload identity
- [ ] W35 — Agent security assurance and adversarial evaluation
- [ ] W36 — Shared responsibility framework
- [ ] W37 — Detection content federation and provenance
- [ ] W38 — Independent MDR provider assurance
- [ ] W39 — Incident and provider portability
- [ ] W40 — SOC economics and FinOps
- [ ] W41 — Continuous SOC evaluation and historical replay
- [ ] W42 — Enterprise deployment, resilience and disaster recovery

## Continuous adversarial validation

- [ ] W43 — Continuous vulnerability intelligence acquisition and exploit-evidence provenance (extend existing adapters)
- [ ] W44 — Runtime vulnerability applicability and reachability evidence (extend asset correlation and graph review)
- [ ] W45 — Authorized adversarial validation contracts and isolated lab adapters (reuse approval and execution gates)
- [ ] W46 — Portable security validation evidence and framework interoperability (reuse existing replay contracts)
- [ ] W47 — Threat-model-driven red-team agent coordination for approved isolated simulations (reuse agent registry and orchestration)
- [ ] W48 — Purple-team correlation of simulation evidence, telemetry and detection coverage (reuse assurance and replay)
- [ ] W49 — Independent remediation retesting and reviewed adversarial evidence feedback (reuse verification and learning)

### Reuse and overlap decisions

- Extend [vulnerability intelligence](../../defense/vulnerability-intelligence.md) and enterprise risk; do not recreate CVE, KEV, EPSS, CVSS, CycloneDX or VEX contracts. W43 adds independently acquired intelligence and evidence, not exploit execution.
- Extend [continuous risk](../../defense/continuous-risk.md) and environment context; reported flow/dependency paths are not proven attack paths. W44 adds independently sourced runtime applicability and reachability evidence; unknown remains unknown.
- W45–W47 reuse signed approval, controlled execution, W18/W25/W27/W34 and W33. Default to synthetic fixtures and isolated, explicitly authorized labs; no autonomous production exploitation or scope expansion. Independent authorization, isolation, revocation and stop controls precede any execution.
- Fold AI red teaming into W35; incident simulation into W29; historical replay and evaluation into W41. W48 adds the missing cross-domain simulation-to-detection evidence join, not another replay engine.
- W49 extends [outcome verification](../../defense/outcome-verification.md), W14 and W30; no separate learning or remediation engine. Retest evidence cannot automatically promote baselines or close incidents.
- Before opening each engineering PR, inspect merged code, schemas and tests, identify reuse and update the existing milestone if overlap is found. This is a documentation-level overlap review, not a full code audit.

## Dependency and acceptance gates

W01–W49 are stable backlog IDs, not assigned PR numbers. Implement tenant isolation (W27), scoped identity (W18), independent approvals (W25) and execution isolation (W34) before enabling external provider access (W26) or live agent actions. Earlier milestones may use synthetic local fixtures only. W17 supports humans and third-party agents; W21 requires evidence provenance and chain of custody; W23 requires versioned dry-run and rollback; W24 requires takeover and shift handover; W28 includes MTTD, MTTR and investigation quality; W29 includes adversarial simulations. Each milestone requires regression tests, explicit limitations and review before merge.

## MDR security requirements

Humans, customer agents and external MDR providers are first-class participants with tenant-scoped identities, explicit case assignment, least privilege, evidence provenance, independent authorization and revocation. Cases support human takeover, escalation, evidence preservation and audit. Agent output and telemetry are untrusted; no agent may authorize itself. Autonomy ranges from observe and recommend to human-approved execution and bounded pre-authorized actions; advanced coordination never bypasses independent policy. High-impact actions require independent approval; stop controls, verification and safe rollback remain mandatory. External providers require tenant isolation, delegated access expiry and cross-tenant negative tests. Integrations are planned, not certified. Baseline promotion remains review-gated.
