#!/usr/bin/env python3
"""Project one detector's offline findings to OCSF, ECS fields, or Splunk HEC."""
from __future__ import annotations

import argparse
import datetime as dt
from decimal import Decimal
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile

import jsonschema
import yaml

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.behavioral_engine import (
    MAX_DATA_BYTES, _bounded, _finite, _reject_constant, _unique, load_detector,
    timestamp, validate_detector, validate_findings,
)

OCSF_VERSION = "1.1.0"
CLASS_UID = 2004
CATEGORY_UID = 2
CREATE = 1
SEVERITIES = {"low": 2, "medium": 3, "high": 4, "critical": 5}
FORMATS = ("ocsf", "elastic", "splunk")
IDENTIFIER = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}")
EPOCH = dt.datetime(1970, 1, 1, tzinfo=dt.timezone.utc)
AGGREGATES = frozenset({
    "evaluation_count", "baseline_count", "baseline_observations", "baseline_share",
    "evaluation_share", "baseline_process_events", "pair_baseline_count",
    "sequence_events", "elapsed_seconds", "baseline_events", "baseline_operation_count",
    "evaluation_operation_count", "baseline_invocations", "tool_baseline_count",
    "baseline_feature_count", "baseline_feature_share", "evaluation_feature_count",
    "maximum_baseline_share", "evaluation_observations", "baseline_distinct_features",
    "evaluation_distinct_features", "total_variation_distance", "minimum_total_variation",
})


def _json(value):
    return json.dumps(value, allow_nan=False, ensure_ascii=True, sort_keys=True, separators=(",", ":"))


def _utc(value):
    return timestamp({"@timestamp": value})


def _rfc3339(value):
    return value.isoformat().replace("+00:00", "Z")


def _milliseconds(value):
    return (value - EPOCH) // dt.timedelta(milliseconds=1)


def load_findings(path):
    findings = json.loads(_bounded(path, MAX_DATA_BYTES), object_pairs_hook=_unique,
                          parse_float=_finite, parse_constant=_reject_constant)
    if not isinstance(findings, list):
        raise ValueError("expected a JSON findings array")
    return findings


def _project(format_name, uid, created, severity, details, title):
    milliseconds = _milliseconds(created)
    if format_name == "ocsf":
        return {
            "category_uid": CATEGORY_UID, "class_uid": CLASS_UID, "activity_id": CREATE,
            "type_uid": CLASS_UID * 100 + CREATE, "time": milliseconds,
            "severity_id": SEVERITIES[severity],
            "metadata": {"version": OCSF_VERSION, "uid": uid,
                         "product": {"vendor_name": "Wardlattice", "name": "Wardlattice"}},
            "finding_info": {"uid": uid, "title": title},
            "unmapped": {"wardlattice": details},
        }
    if format_name == "elastic":
        return {
            "@timestamp": _rfc3339(created),
            "event": {"id": uid, "kind": "alert", "dataset": "wardlattice.behavioral",
                      "severity": SEVERITIES[severity]},
            "rule": {"id": details["detector_id"], "name": title},
            "wardlattice": details,
        }
    return {
        "time": str(Decimal(milliseconds) / 1000),
        "source": "wardlattice",
        "sourcetype": "wardlattice:behavioral:json",
        "event": {"finding_id": uid, "title": title, **details},
    }


def project_findings(detector, findings, format_name, *, tenant, source_binding, created_at):
    """Return bounded export records containing only aggregate finding details."""
    if format_name not in FORMATS:
        raise ValueError("unsupported export format")
    if not all(isinstance(value, str) and IDENTIFIER.fullmatch(value)
               for value in (tenant, source_binding)):
        raise ValueError("invalid scope identifier")
    kind = validate_detector(detector)
    if not isinstance(findings, list):
        raise ValueError("expected a findings array")
    validate_findings(detector, kind, findings)
    created = _utc(created_at)
    if created < EPOCH:
        raise ValueError("finding creation time precedes Unix epoch")

    title = detector["name"]
    if not 1 <= len(title) <= 256 or not title.isprintable():
        raise ValueError("invalid detector name for export")

    by_uid = {}
    for finding in findings:
        signal = finding["signal"]
        if not IDENTIFIER.fullmatch(signal):
            raise ValueError("invalid signal identifier")
        start, end = (_utc(finding["window"][key]) for key in ("start", "end"))
        if start > end or end > created:
            raise ValueError("finding window is invalid or ends after creation")
        window = {"start": _rfc3339(start), "end": _rfc3339(end)}
        severity = finding["severity"]
        identity = ["wardlattice-finding-v1", tenant, source_binding, detector["id"], signal,
                    window, finding["entity"]]
        uid = hashlib.sha256(_json(identity).encode("ascii")).hexdigest()
        details = {"projection_version": "1.0", "detector_id": detector["id"],
                   "detector_version": detector["version"], "signal": signal,
                   "severity": severity, "window": window,
                   "evidence": {key: value for key, value in finding["evidence"].items()
                                if key in AGGREGATES and type(value) in (int, float)}}
        record = _project(format_name, uid, created, severity, details, title)
        if uid in by_uid and by_uid[uid] != record:
            raise ValueError("conflicting records share a finding identity")
        by_uid[uid] = record

    records = list(by_uid.values())
    if sum(len(_json(record)) + 1 for record in records) > MAX_DATA_BYTES:
        raise ValueError("export exceeds size limit")
    return records


def write_export(output, records):
    """Publish the completed file exclusively, after all records are serialized."""
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n",
                                     dir=output.parent, delete=False) as stream:
        temporary = Path(stream.name)
        try:
            for record in records:
                stream.write(_json(record) + "\n")
            stream.close()
            os.link(temporary, output)
        finally:
            temporary.unlink()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--detector", required=True, type=Path)
    parser.add_argument("--findings", required=True, type=Path, help="JSON array emitted by the detector")
    parser.add_argument("--format", required=True, choices=FORMATS)
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--source-binding", required=True)
    parser.add_argument("--created-at", required=True, help="Timezone-aware finding creation timestamp")
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        detector = load_detector(args.detector)
        findings = load_findings(args.findings)
        records = project_findings(detector, findings, args.format, tenant=args.tenant,
                                   source_binding=args.source_binding, created_at=args.created_at)
        write_export(args.output, records)
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError,
            jsonschema.ValidationError, yaml.YAMLError):
        print("DENIED: unable to export behavioral findings", file=sys.stderr)
        return 1
    print(f"{len(records)} finding(s) exported")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
