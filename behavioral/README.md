# Behavioral detection framework

Behavioral detectors evaluate sequences and aggregates of events against an explicit baseline or policy. They complement Sigma; they do not replace it.

Conceptual inspiration: [gadievron/cmdhist-frequency-analysis](https://github.com/gadievron/cmdhist-frequency-analysis). This implementation is a clean, process-telemetry-first reference; no upstream source code is imported. Review upstream licensing separately before reusing any upstream code or assets.

## Phase 1 scope

This reference implementation is an offline, deterministic batch engine and a Linux command-frequency detector. It consumes JSON Lines containing normalized process-execution events, builds a baseline from a separate training dataset, evaluates a later dataset in bounded event-time windows, and emits explainable findings.

It is not a streaming service, endpoint agent, EDR replacement, or production deployment. It does not read shell-history files. Process-execution telemetry is the primary evidence; shell history may be retained by an adopter as separately sourced context.

## Event contract

One JSON object per line:

- `@timestamp`: ISO-8601 timestamp with timezone.
- `user.name`: stable user identity.
- `host.name`: stable host identity.
- `process.executable` or `process.name`: executable name/path.
- `event.id`: recommended stable source event identifier; repeated IDs are deduplicated within each input dataset.
- `process.command_line`: optional and never emitted in findings.

The engine extracts only the executable basename. It does not persist or emit command arguments, reducing accidental exposure of secrets and sensitive data. Adapters should preserve raw source evidence in their own governed telemetry pipeline and supply a normalized projection to this engine.

## Window and duplicate semantics

Evaluation uses fixed UTC tumbling windows. Each window is evaluated independently; counts from separate windows are never combined to satisfy the minimum spike count. The configured window is a batch/replay semantic, not a claim of streaming state or late-event handling. When `event.id` is present, duplicate IDs within the training dataset or within the evaluation dataset are counted once. Events without IDs are retained and cannot be reliably deduplicated by this reference engine.

## Run locally

```bash
python scripts/run_behavioral_detection.py \
  --detector behavioral/detectors/endpoint/linux/command_frequency/detector.yaml \
  --training tests/behavioral/fixtures/command-frequency-training.jsonl \
  --evaluation tests/behavioral/fixtures/command-frequency-evaluation.jsonl \
  --output build/behavioral/findings.json
```

Install dependencies from `requirements-ci.txt`. Output is a JSON array conforming to `behavioral/schemas/finding.schema.json`.

## Behavioral safety principles

- Training and evaluation data are separate; evaluation events never update the baseline.
- Training data must be approved, time-bounded, representative, and protected from unreviewed contamination. The detector's governance fields are declarative metadata; the engine does not independently attest approval, establish trustworthiness, or prevent poisoning.
- No automatic baseline promotion or online learning.
- A cold-start entity is not anomaly-scored until it meets the configured minimum training observations.
- Baselines are scoped by user and host.
- Findings aggregate repeated activity per bounded evaluation window to limit alert floods.
- Only executable names and aggregate counts are emitted; raw command lines and arguments are not.
- Input events are treated as untrusted. Malformed records fail the run rather than being silently accepted.
- Watchlist matches are policy signals, not proof of maliciousness.
- A new executable is an investigative signal, not proof of compromise.

## Limitations and next steps

This batch engine does not provide streaming state storage, sliding windows, late-event correction, distributed aggregation, identity resolution, process lineage scoring, or SIEM runtime parity. Those require separate designs and adopter-specific validation. Real telemetry validation is documented in [the adopter validation guide](../docs/adoption/behavioral-telemetry-validation.md). Synthetic replay is necessary but insufficient.

## Unified YAML engine (experimental batch reference)

Use the common entry point for all registered algorithms:

```bash
python scripts/run_behavioral.py \
  --detector behavioral/detectors/endpoint/linux/command_frequency/detector.yaml \
  --training tests/behavioral/fixtures/command-frequency-training.jsonl \
  --evaluation tests/behavioral/fixtures/command-frequency-evaluation.jsonl \
  --output build/behavioral/findings.json
```

The static registry dispatches on `algorithm.kind`: `command_frequency`,
`parent_child_novelty`, `identity_sequence`, `api_operation_burst`, and
`agent_tool_behavior`. A YAML file configures a registered algorithm; it
cannot import code, execute commands or introduce an arbitrary expression.
Existing reserved detector IDs cannot be reassigned to different algorithms.
Additional detector IDs can reuse a registered algorithm with validated
parameters, scope, event family and required fields. Legacy Linux definitions
without a kind still resolve to command frequency. Both prior CLI scripts
delegate to the common engine while retaining their original algorithm-family
restriction and finding arrays. The legacy lower-level algorithm functions
remain available for fixture parity, but the unified engine is the validation
boundary for new integrations.

The engine checks algorithm-specific parameter bounds, exact currently
implemented scope and event semantics, domain, lifecycle and approved
offline-baseline metadata; unsupported configurations fail closed instead of
silently ignoring requested scope. It rejects duplicate YAML/JSON keys,
YAML aliases, non-finite numeric values, invalid event shape, overlapping
training/evaluation event IDs and training timestamps at or after evaluation.
The identity sequence algorithm is stateless and requires an empty training
file. Linux permits optional IDs as before; no reliable cross-dataset ID
overlap check is possible when a source omits them. The new entry point
keeps output identifiers, evidence and explanation compatible with the
existing finding schemas and additionally validates the generic finding
shape. Catalog governance and adoption/runtime conformance remain separate.

Bounds are 64 KiB for a detector, 8 MiB and 4,096 events per input batch,
and 12,288 findings. This intentionally conservative offline limit is not a
production throughput target. Adopters must supply tenant-isolated normalized
event batches and independently approved training data; this registry does
not establish source authenticity, baseline approval, contamination resistance
or SIEM runtime parity. Persistent candidate snapshots are described below; governed promotion,
streaming event time, additional algorithms and performance validation are future stages.

## Persistent candidate baselines (experimental offline reference)

The baseline store supports the four stateful registered algorithms. It
separates fitting from scoring and persists only sufficient aggregate counts
by the existing detector scope, not raw training events, command arguments,
or full timestamps per event. Entity and feature identifiers in count rows
can still be sensitive; use pseudonymized normalized identifiers and keep the
database in an adopter-controlled, tenant-isolated directory with restricted
access, encryption at rest and an appropriate retention policy.

Set `WARDLATTICE_BASELINE_KEY` through an independently managed secret
provider to a randomly generated key encoded as at least 32 bytes of hex.
Do not place it in the repository, logs, shell history or database. Every
database is bound to a single explicit tenant and source binding and that
key. Persistent fitting and replay require unique stable source event IDs
even for Linux, whose older transient fixture replay accepts missing IDs.
Adapt the telemetry or use transient replay where such IDs are unavailable.

For approved, time-bounded normalized training data:

```bash
mkdir -p build
python scripts/run_behavioral_baseline.py \
  --database build/baseline.sqlite --tenant example-tenant --source-binding example-source \
  fit --detector behavioral/detectors/endpoint/linux/command_frequency/detector.yaml \
  --training approved-training-with-ids.jsonl --dataset-id example-reviewed-dataset
```

The fit result contains an immutable snapshot ID. To inspect metadata or
score a strictly later evaluation batch against that explicit candidate:

```bash
python scripts/run_behavioral_baseline.py \
  --database build/baseline.sqlite --tenant example-tenant --source-binding example-source \
  inspect --snapshot SNAPSHOT_ID

python scripts/run_behavioral_baseline.py \
  --database build/baseline.sqlite --tenant example-tenant --source-binding example-source \
  replay --detector behavioral/detectors/endpoint/linux/command_frequency/detector.yaml \
  --snapshot SNAPSHOT_ID --evaluation evaluation-with-ids.jsonl --output build/replay.json
```

Replay and inspect open the store read-only; replay writes a new output file
and will not overwrite an existing one. New local database files are created
with owner-only permissions on POSIX. Protect existing files and parent
directories independently. Multiple snapshots are immutable and explicit;
there is no latest-baseline selection, implicit update, activation or
promotion. SQLite transactions prevent partial inserts. Identical fit
requests are idempotent, and reuse of a dataset identifier or equivalent
order-independent training commitment for the same detector is rejected
unless it is the identical snapshot. Replays reject changed detector
configuration, tenant/source/key mismatch, overlapping event IDs and training
at or after evaluation. The HMAC authenticates the snapshot with the supplied
key and conceals event IDs in the persisted overlap index. It is not evidence
of external source authenticity, dataset approval or independently attested
integrity. Anyone controlling the key or storage could forge or delete data;
protect both independently. No automated rotation, deletion or retention
enforcement is provided, and an old key remains necessary to read old
snapshots. The store is bounded to 1,024 snapshots, each within the same
offline 4,096-event/8 MiB contract as the unified engine. Identity sequences
are stateless and cannot be fitted. This reference does not establish
multi-process production scale or live SIEM conformance.
