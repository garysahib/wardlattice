# Cross-domain behavioral starter pack

Four experimental behavioral detectors complement the Linux command-frequency reference. Each consumes a vendor-neutral event contract; adapters must preserve native evidence and validate mappings rather than invent semantics.

| Domain | Detector | Signal | Required evidence |
|---|---|---|---|
| Windows endpoint | Novel shell parent-child pair | Shell interpreter launched by a parent-child pair absent from a mature user/host baseline | Complete process creation, stable user/host IDs, parent lineage |
| Identity | Service-principal credential then privilege sequence | Successful credential addition followed by privileged role assignment to the same target within 30 minutes | Identity audit events, success semantics, stable target and actor IDs |
| Cloud | API operation burst | Successful operation share rises above actor-specific historical distribution in a 15-minute window | Complete control-plane audit, stable principal and operation names |
| AI agents | Sensitive and novel tool invocation | Adapter-classified sensitive tool use and tools absent from mature agent baseline | Governed agent/tool audit and reviewed risk taxonomy |

## Trust boundaries

- These fields are adapter contracts, not claims that every vendor emits them.
- Preserve provider event IDs, timestamps, native action names, actor/target identities, result codes, and provenance.
- Canonical actions require reviewed provider-specific success/failure semantics.
- Stable pseudonymous IDs are acceptable for fixtures; do not commit personal identifiers.
- AI tool risk labels must come from governed policy; the detector does not infer risk from tool names or inspect arguments.
- Cloud bursts, new process lineages, and identity sequences are investigation signals, not proof of compromise or unauthorized change.

## Maturity

All four detectors remain experimental and use synthetic fixtures only. The runner is an offline reference harness, not a streaming service. It has no durable state, late-event correction, distributed processing, or automatic baseline learning. Validate sanitized real events, source coverage, baseline governance, false-positive rates, privacy, and target-backend execution before promotion.

## Categorical profiles

These seven cataloged profiles use the shared rarity and distribution-shift algorithms. They require a reviewed adapter to project source records into the [typed categorical contract](../../behavioral/README.md#reusable-categorical-algorithm-library-experimental).

| Domain | Entity | Category | Signal |
|---|---|---|---|
| Network DNS | Workload | Destination class | Rare or new class |
| Edge gateway | Gateway service | Route class | Shift in route mix |
| Application | Service identity | Action class | Rare or new action |
| Database | Database principal | Query class | Rare or new query class |
| Kubernetes | Workload identity | API action class | Shift in API action mix |
| Data | Data principal | Access class | Rare or new access class |
| CI/CD | Pipeline identity | Pipeline action class | Shift in pipeline action mix |

The profiles use synthetic fixtures and illustrative thresholds. Before using a profile with live telemetry, validate stable entity and event IDs, class definitions, coverage and sampling, and use comparable historical and evaluation periods. Tune thresholds and event counts on reviewed representative data. Keep raw query strings, SQL, request bodies, scripts, prompts, and secrets out of category labels. Review deployments, migrations, release activity, or policy changes when investigating an alert.

Each positive and negative case in the [fixture manifest](../../tests/behavioral/categorical/cases.json) runs in batch, candidate replay, and the bounded event-time session. The negative cases cover routine activity, cold-start entities, and, for rarity profiles, single observations below the count gate. Elastic and Splunk runtime status is untested.

Run the database fixture from the repository root:

```bash
python scripts/run_behavioral.py \
  --detector behavioral/detectors/database/database_query_class_rarity/detector.yaml \
  --training tests/behavioral/categorical/database-query-class-rarity-training.jsonl \
  --evaluation tests/behavioral/categorical/database-query-class-rarity-positive.jsonl \
  --output build/behavioral/database-findings.json
```
