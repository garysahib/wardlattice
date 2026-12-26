# Behavioral finding interoperability

The offline exporter takes one detector YAML and a JSON findings array produced by batch or stored-baseline replay. For an event-time report, extract its `findings` array first. Each projected record is one JSONL line. An empty findings array produces an empty file.

| Format | Projection | What the adopter configures |
|---|---|---|
| `ocsf` | OCSF 1.1.0 Detection Finding create event with severity, finding UID and Wardlattice aggregate details in `unmapped` | Validate against the adopted OCSF profile and downstream schema |
| `elastic` | JSON document with `@timestamp`, ECS `event.*` and `rule.*` fields and a separate `wardlattice` object | Supply an index or data stream, field mappings and document ID policy |
| `splunk` | HEC event envelope with an epoch-seconds `time`, `source`, `sourcetype` and a JSON `event` body | Supply the approved token and destination, configure extraction, and send through the event endpoint |

```bash
python scripts/export_behavioral_findings.py \
  --detector behavioral/detectors/database/database_query_class_rarity/detector.yaml \
  --findings build/behavioral/database-findings.json \
  --format ocsf --tenant example-tenant --source-binding example-audit-source \
  --created-at 2026-12-26T00:00:00Z \
  --output build/behavioral/database-ocsf.jsonl
```

Use the actual finding creation time with a UTC offset. It must be at or after the finding window end. OCSF time is in integer epoch milliseconds, the Splunk envelope uses decimal epoch seconds at millisecond precision, and the Elastic projection uses a UTC timestamp string. The evaluation window is kept separately. The three projections produce the same finding ID for the same tenant, source binding, detector ID, signal, entity and UTC window. Re-exporting the same logical finding with a different creation time retains its ID. Duplicate projected rows with the same ID are collapsed within an export, and conflicting rows with the same ID are rejected. Downstream deduplication is adopter-owned.

Exports retain the detector identity and version, signal, severity, window, and allowlisted numeric aggregates. Entity values contribute to the finding ID and are omitted from the output, along with free-text explanations and other evidence. Tenant and source binding likewise contribute to identity without appearing in the output. Treat IDs and aggregate context as potentially sensitive. The exporter validates input against the existing detector finding schema, limits array and file sizes, and writes a new local output without replacing an existing file.

This path creates offline artifacts. Live delivery, acknowledgments, search behavior, full upstream schema validation and SIEM runtime compatibility remain unverified. Retain catalog compatibility status until adopter evidence is reviewed. The existing OCSF source adapters and the [adopter SIEM evidence contract](adopter-siem-conformance.md) cover separate steps.

Field references:

- [OCSF 1.1.0 Detection Finding](https://github.com/ocsf/ocsf-schema/blob/v1.1.0/events/findings/detection_finding.json)
- [OCSF 1.1.0 Finding superclass and activity IDs](https://github.com/ocsf/ocsf-schema/blob/v1.1.0/events/findings/finding.json)
- [Elastic ECS event fields](https://www.elastic.co/docs/reference/ecs/ecs-event) and [rule fields](https://www.elastic.co/docs/reference/ecs/ecs-rule)
- [Splunk HEC event format](https://help.splunk.com/en/splunk-cloud-platform/get-started/get-data-in/10.7/get-data-with-http-event-collector/format-events-for-http-event-collector)
