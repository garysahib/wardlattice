# Stateful behavioral detections

Behavioral detections are a first-class detection type alongside Sigma. Sigma remains the portable source language for event-pattern detections. Behavioral detectors describe algorithms that require history, aggregation, baselines, or sequences and therefore must not be forced into a single-event Sigma expression.

## Architecture

1. Source adapters preserve native evidence and emit normalized process or activity events.
2. Behavioral detectors consume a documented event contract.
3. A detector-owned algorithm evaluates explicitly approved training data and a separate evaluation batch.
4. Findings use the common behavioral finding schema and carry bounded evidence plus an explanation.
5. The catalog governs ownership, lifecycle, telemetry prerequisites, test evidence, and backend status.

## Phase 1 implementation boundary

The Linux command-frequency detector is an offline batch reference implementation. It supports new executable, frequency-spike, and watchlist signals. It scopes baselines by user and host, evaluates fixed UTC tumbling windows, and uses an explicit training dataset. Duplicate events with stable `event.id` values are counted once within each input dataset. Evaluation never updates the baseline. Raw command lines and arguments are excluded from findings.

The implementation is intentionally not a streaming service and does not claim to solve distributed state, late-event corrections, automated baseline-poisoning resistance, process lineage, or SIEM parity. Watchlist matches remain policy signals; new executable observations are not proof of compromise. Events lacking stable IDs cannot be reliably deduplicated.

## Real-telemetry validation

Adopters must validate field semantics and source coverage using sanitized, representative events before promoting a detector. The [behavioral telemetry validation guide](../adoption/behavioral-telemetry-validation.md) defines the evidence and safety requirements. Repository fixtures remain synthetic and do not establish production fidelity.

## Future interoperability

Backends should ingest the common finding contract rather than independently reimplementing baseline algorithms. Elastic and Splunk can receive findings through adopter-owned ingestion/projection paths. Their runtime status remains not-tested until an adopter supplies execution evidence under the existing conformance process.

## Promotion requirements

Before a behavioral detector can move beyond experimental: validate source field semantics with sanitized real events; establish baseline maturity and contamination controls; measure false-positive rates over representative periods; test delayed, duplicate, missing, and reordered events; document privacy and retention; and obtain target-backend execution evidence. Synthetic replay is necessary but insufficient.


## Cross-domain starter pack

The [cross-domain behavioral starter pack](../detection-packs/cross-domain-behavioral-starter-pack.md) provides experimental Windows process-lineage, identity sequence, cloud API burst, and AI-agent tool behavior examples. It uses a separate generic finding schema; all examples are synthetic and require adopter validation.

## Unified execution entry point

The [unified YAML registry](../../behavioral/README.md#unified-yaml-engine-experimental-batch-reference) dispatches the five existing algorithms through a shared bounded input and validation boundary while preserving detector-specific legacy finding shapes. Strict algorithm parameter and scope validation, non-overlapping chronological training/evaluation and deterministic fixture parity precede persistent baseline and streaming work. No dynamic code or runtime qualification is inferred.

## Persistent candidate state

The [persistent candidate baseline reference](../../behavioral/README.md#persistent-candidate-baselines-experimental-offline-reference)
separates fitting and scoring for the four stateful algorithms, retains
minimized aggregate counts rather than full training records, and binds
immutable snapshots to explicit tenant, source, detector configuration and
key. Offline replay selects an exact candidate and never updates it. Event ID
and time-boundary checks are strict in persistent mode. Candidate snapshots
are not active or approved models; independent approval, governed activation,
rotation, retention, streaming state and production validation are later work.

## Event-time reference

The [bounded event-time session](../../behavioral/README.md#event-time-session-experimental-bounded-stream-reference)
uses independently supplied monotonic watermarks, stable event IDs, bounded
out-of-order buffering, native tumbling windows, and cross-watermark identity
sequence lookahead. It rejects newly arriving late/conflicting events rather
than altering closed findings. Candidate baselines are selected explicitly;
no online fitting occurs. It is an offline single-source reference, not a
broker integration or durable/distributed stream processor.

## Reusable algorithm library

The [categorical algorithm library](../../behavioral/README.md#reusable-categorical-algorithm-library-experimental)
adds scoped empirical rarity/novelty and total-variation distribution shift.
A vendor-neutral, explicitly typed normalized categorical profile constrains
domain, entity type and feature type across both datasets and all runtime
paths. It reuses bounded YAML dispatch, count snapshots, event-time windows
and the existing finding contract. No source-specific mapping or live
effectiveness is implied.
