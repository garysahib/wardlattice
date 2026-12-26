"""Bounded YAML dispatch for the registered offline behavioral algorithms."""
from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import sys

import jsonschema
import yaml

from scripts.run_behavioral_detection import run_detector, normalize_event, fit_command_frequency, score_command_frequency
from scripts.run_behavioral_pack import (windows, identity, cloud, ai, timestamp, field,
                                        fit_windows, score_windows, fit_cloud, score_cloud, fit_ai, score_ai)

from scripts.behavioral_algorithms import (CATEGORICAL_KINDS, CATEGORICAL_DOMAINS, CATEGORICAL_FIELDS,
                                           CATEGORICAL_SCOPE, PROFILE_ID, validate_profile_event,
                                           fit_categorical, score_rarity, score_distribution_shift,
                                           rarity, distribution_shift)

ROOT = Path(__file__).resolve().parents[1]
MAX_DETECTOR_BYTES = 64 * 1024
MAX_DATA_BYTES = 8 * 1024 * 1024
MAX_EVENTS = 4096
MAX_FINDINGS = 3 * MAX_EVENTS
REGISTRY = {
    "command_frequency": ("endpoint", run_detector, "detector.schema.json", "finding.schema.json"),
    "parent_child_novelty": ("endpoint", windows, "cross-domain-detector.schema.json", "cross-domain-finding.schema.json"),
    "identity_sequence": ("identity", identity, "cross-domain-detector.schema.json", "cross-domain-finding.schema.json"),
    "api_operation_burst": ("cloud", cloud, "cross-domain-detector.schema.json", "cross-domain-finding.schema.json"),
    "agent_tool_behavior": ("ai", ai, "cross-domain-detector.schema.json", "cross-domain-finding.schema.json"),
    "categorical_rarity": (None, rarity, "cross-domain-detector.schema.json", "cross-domain-finding.schema.json"),
    "categorical_distribution_shift": (None, distribution_shift, "cross-domain-detector.schema.json", "cross-domain-finding.schema.json"),
}
BASELINE_REGISTRY = {
    "command_frequency": (fit_command_frequency, score_command_frequency, 2, 1),
    "parent_child_novelty": (fit_windows, score_windows, 2, 2),
    "api_operation_burst": (fit_cloud, score_cloud, 1, 1),
    "agent_tool_behavior": (fit_ai, score_ai, 1, 1),
    "categorical_rarity": (fit_categorical, score_rarity, 1, 1),
    "categorical_distribution_shift": (fit_categorical, score_distribution_shift, 1, 1),
}
RESERVED_IDS = {
    "linux-command-frequency-anomaly": "command_frequency",
    "windows-process-lineage-novelty": "parent_child_novelty",
    "identity-service-principal-escalation-sequence": "identity_sequence",
    "cloud-api-operation-burst": "api_operation_burst",
    "ai-agent-sensitive-tool-behavior": "agent_tool_behavior",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def _unique(pairs):
    result = {}
    for k, v in pairs:
        require(isinstance(k, str) and k not in result, "duplicate_or_invalid_mapping_key")
        result[k] = v
    return result


class DetectorLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        require(not self.check_event(yaml.AliasEvent), "yaml_alias_not_supported")
        return super().compose_node(parent, index)


def _yaml_mapping(loader, node):
    return _unique(loader.construct_pairs(node, deep=True))


DetectorLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _yaml_mapping)


def _bounded(path, limit):
    with Path(path).open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "behavioral_input_size_limit")
    return data.decode("utf-8")


def load_detector(path, root=ROOT):
    path = (root / path).resolve()
    require(path.is_relative_to(root.resolve()), "detector_path_escapes_repository")
    result = yaml.load(_bounded(path, MAX_DETECTOR_BYTES), Loader=DetectorLoader)
    require(isinstance(result, dict), "invalid_detector_definition")
    return result


def _finite(value):
    parsed = float(value)
    require(math.isfinite(parsed), "non_finite_telemetry_number")
    return parsed


def _reject_constant(_):
    raise ValueError("non_finite_telemetry_number")


def load_events(path):
    result = []
    for line in _bounded(path, MAX_DATA_BYTES).splitlines():
        if not line.strip():
            continue
        require(len(result) < MAX_EVENTS, "behavioral_event_limit")
        event = json.loads(line, object_pairs_hook=_unique, parse_float=_finite, parse_constant=_reject_constant)
        require(isinstance(event, dict), "invalid_telemetry_event")
        result.append(event)
    return result


def _exact(value, fields):
    require(isinstance(value, dict) and set(value) == set(fields.split()), "unsupported_algorithm_configuration")


def _int(value, low=1, high=MAX_EVENTS):
    require(type(value) is int and low <= value <= high, "invalid_algorithm_integer")


def _number(value, low, high):
    require(type(value) in (int, float) and low <= value <= high and math.isfinite(value),
            "invalid_algorithm_number")


def _strings(value):
    require(isinstance(value, list) and 1 <= len(value) <= 128
            and all(isinstance(x, str) and 1 <= len(x.strip()) <= 256 for x in value)
            and len(set(value)) == len(value), "invalid_algorithm_string_list")


def _scope(value, expected):
    _strings(value)
    require(value == expected.split(), "unsupported_algorithm_scope")


def _fields(value, expected):
    _strings(value)
    require(set(value) == set(expected.split()), "unsupported_algorithm_input_fields")


def _schema(name):
    return json.loads((ROOT / "behavioral/schemas" / name).read_text(encoding="utf-8"))


def validate_detector(d):
    require(isinstance(d, dict) and isinstance(d.get("algorithm"), dict)
            and isinstance(d.get("id"), str), "invalid_detector_definition")
    alg = d["algorithm"]
    kind = alg.get("kind")
    if kind is None and d["id"] == "linux-command-frequency-anomaly":
        kind = "command_frequency"  # Legacy definitions retain compatibility.
    require(isinstance(kind, str) and kind in REGISTRY
            and RESERVED_IDS.get(d["id"], kind) == kind, "unsupported_or_mismatched_algorithm")
    domain, _, schema, _ = REGISTRY[kind]
    require((kind in CATEGORICAL_KINDS and isinstance(d.get("domain"), str) and d["domain"] in CATEGORICAL_DOMAINS)
            or (domain is not None and d.get("domain", domain) == domain
                and (kind == "command_frequency" or "domain" in d)), "algorithm_domain_mismatch")
    require(d.get("status") != "deprecated", "deprecated_detector_not_runnable")
    require(1 <= len(d["id"]) <= 128, "invalid_detector_id")
    jsonschema.validate(d, _schema(schema))
    config = d["input"]
    if kind == "command_frequency":
        _exact(config, "event_type required_fields" + (" optional_fields" if "optional_fields" in config else ""))
        if "optional_fields" in config:
            _fields(config["optional_fields"], "event.id process.executable")
        _exact(alg, ("kind " if "kind" in alg else "") + "baseline evaluation")
        b, e = alg["baseline"], alg["evaluation"]
        _exact(b, "minimum_observations scope training_only governance")
        _exact(e, "window_minutes minimum_spike_count spike_multiplier minimum_baseline_share deduplicate_by aggregate_by")
        _int(b["minimum_observations"])
        _scope(b["scope"], "user.name host.name")
        _exact(b["governance"], "approval_required evaluation_updates_baseline automatic_online_learning enforcement")
        require(b["training_only"] is True and b["governance"].get("approval_required") is True
                and b["governance"].get("enforcement") == "adopter_owned"
                and b["governance"].get("evaluation_updates_baseline") is False
                and b["governance"].get("automatic_online_learning") is False,
                "unsafe_baseline_configuration")
        _int(e["window_minutes"], 1, 1440)
        _int(e["minimum_spike_count"])
        _number(e["spike_multiplier"], 1, 100000)
        _number(e["minimum_baseline_share"], 0, 1)
        require(e["deduplicate_by"] == "event.id", "unsupported_deduplication_key")
        _scope(e["aggregate_by"], "user.name host.name process.executable_name")
        _fields(config["required_fields"], "@timestamp user.name host.name process.name")
        require(config.get("event_type") == "process_execution", "unsupported_event_family")
        if "watchlist" in d:
            _exact(d["watchlist"], "executable_names")
            _strings(d["watchlist"]["executable_names"])
    else:
        _exact(config, "event_families required_fields")
        if kind == "parent_child_novelty":
            _exact(alg, "kind minimum_baseline_observations shell_executables scope")
            _int(alg["minimum_baseline_observations"])
            _strings(alg["shell_executables"])
            _scope(alg["scope"], "user.id host.id process.parent.name process.name")
            fields, family = "@timestamp event.id user.id host.id process.parent.name process.name", "process_creation"
        elif kind == "identity_sequence":
            _exact(alg, "kind first_action second_action maximum_sequence_minutes correlation_key")
            require(alg["first_action"] == "service_principal_credential_added"
                    and alg["second_action"] == "privileged_role_assignment_added", "unsupported_identity_sequence_actions")
            _int(alg["maximum_sequence_minutes"], 1, 1440)
            require(alg["correlation_key"] == "identity.target.id", "unsupported_correlation_key")
            fields, family = "@timestamp event.id event.action event.outcome identity.target.id identity.target.type identity.actor.id", "identity_audit"
        elif kind == "api_operation_burst":
            _exact(alg, "kind minimum_baseline_events window_minutes minimum_evaluation_count spike_multiplier scope")
            _int(alg["minimum_baseline_events"])
            _int(alg["window_minutes"], 1, 1440)
            _int(alg["minimum_evaluation_count"])
            _number(alg["spike_multiplier"], 1, 100000)
            _scope(alg["scope"], "cloud.actor.id cloud.api.operation")
            fields, family = "@timestamp event.id event.outcome cloud.actor.id cloud.api.operation", "cloud_control_plane_audit"
        elif kind in CATEGORICAL_KINDS:
            common = "kind minimum_baseline_observations window_minutes scope profile "
            if kind == "categorical_rarity":
                _exact(alg, common + "minimum_evaluation_count maximum_baseline_share")
                _int(alg["minimum_evaluation_count"])
                _number(alg["maximum_baseline_share"], 0, 1)
            else:
                _exact(alg, common + "minimum_evaluation_observations minimum_total_variation")
                _int(alg["minimum_evaluation_observations"])
                _number(alg["minimum_total_variation"], 0.000001, 1)
            _int(alg["minimum_baseline_observations"])
            _int(alg["window_minutes"], 1, 1440)
            _scope(alg["scope"], CATEGORICAL_SCOPE)
            _exact(alg["profile"], "entity_type feature_type")
            require(all(isinstance(v, str) and PROFILE_ID.fullmatch(v) for v in alg["profile"].values()),
                    "invalid_categorical_profile")
            fields, family = CATEGORICAL_FIELDS, "behavioral_categorical_activity"
        else:
            _exact(alg, "kind minimum_baseline_invocations sensitive_risk_classes scope")
            _int(alg["minimum_baseline_invocations"])
            _strings(alg["sensitive_risk_classes"])
            _scope(alg["scope"], "ai.agent.id ai.agent.tool.name")
            fields, family = "@timestamp event.id ai.agent.id ai.agent.tool.name ai.agent.tool.risk", "agent_tool_audit"
        _fields(config["required_fields"], fields)
        require(config["event_families"] == [family], "unsupported_event_family")
    return kind


def _event_bounds(rows, kind, required, detector=None):
    require(isinstance(rows, list) and len(rows) <= MAX_EVENTS, "behavioral_event_limit")
    times, ids = [], set()
    byte_count = 0
    for e in rows:
        require(isinstance(e, dict), "invalid_telemetry_event")
        byte_count += len(json.dumps(e, ensure_ascii=True, allow_nan=False, separators=(",", ":")).encode("utf-8"))
        require(byte_count <= MAX_DATA_BYTES, "behavioral_input_size_limit")
        if kind == "command_frequency":
            _, _, t, eid = normalize_event(e)
        else:
            require(all(isinstance(field(e, f), str) and field(e, f).strip() for f in required),
                    "missing_required_telemetry_field")
            if kind in CATEGORICAL_KINDS:
                require(detector is not None, "categorical_detector_binding_required")
                validate_profile_event(detector, e)
            t, eid = timestamp(e), field(e, "event.id")
        times.append(t)
        if eid is not None:
            ids.add(eid)
    return times, ids


def run(detector, training, evaluation, allowed_kinds=None):
    kind = validate_detector(detector)
    require(allowed_kinds is None or kind in allowed_kinds, "detector_not_supported_by_entrypoint")
    require(kind != "identity_sequence" or training == [], "stateless_sequence_requires_empty_training")
    required = detector["input"]["required_fields"]
    train_times, train_ids = _event_bounds(training, kind, required, detector)
    eval_times, eval_ids = _event_bounds(evaluation, kind, required, detector)
    require(not (train_ids & eval_ids), "training_evaluation_event_overlap")
    require(not train_times or not eval_times or max(train_times) < min(eval_times),
            "training_must_precede_evaluation")
    _, runner, _, _ = REGISTRY[kind]
    findings = runner(detector, training, evaluation)
    return validate_findings(detector, kind, findings)


def validate_findings(detector, kind, findings):
    finding_schema = REGISTRY[kind][3]
    require(len(findings) <= MAX_FINDINGS, "behavioral_finding_limit")
    schema = _schema(finding_schema)
    common = _schema("cross-domain-finding.schema.json")
    for item in findings:
        jsonschema.validate(item, schema, format_checker=jsonschema.FormatChecker())
        jsonschema.validate(item, common, format_checker=jsonschema.FormatChecker())
        require(item["detector_id"] == detector["id"], "finding_detector_mismatch")
    return findings


def main(allowed_kinds=None):
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("detector", "training", "evaluation", "output"):
        parser.add_argument("--" + name, required=True, type=Path)
    args = parser.parse_args()
    try:
        detector = load_detector(args.detector)
        findings = run(detector, load_events(args.training), load_events(args.evaluation), allowed_kinds)
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(json.dumps(findings, indent=2, allow_nan=False) + "\n", encoding="utf-8")
        print(f"{detector['id']}: {len(findings)} finding(s)")
        return 0
    except (OSError, UnicodeError, ValueError, TypeError, KeyError, RecursionError, OverflowError, yaml.YAMLError, jsonschema.ValidationError):
        # Never echo telemetry or malformed YAML values into logs.
        print("DENIED: behavioral replay failed validation or processing", file=sys.stderr)
        return 1
