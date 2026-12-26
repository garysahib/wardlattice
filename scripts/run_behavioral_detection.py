#!/usr/bin/env python3
"""Deterministic offline behavioral detection replay; not a streaming service."""
from __future__ import annotations

import collections
import datetime as dt
import json
import pathlib
import sys
from typing import Any


ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from scripts.behavioral_baseline_state import encode_counts, decode_counts


def load_jsonl(path: pathlib.Path) -> list[dict[str, Any]]:
    rows = []
    for line_no, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"{path}:{line_no}: invalid JSON: {exc}") from exc
        if not isinstance(item, dict):
            raise ValueError(f"{path}:{line_no}: event must be an object")
        rows.append(item)
    return rows


def get_field(obj: dict[str, Any], dotted: str) -> Any:
    value: Any = obj
    for part in dotted.split("."):
        if not isinstance(value, dict) or part not in value:
            return None
        value = value[part]
    return value


def normalize_event(event: dict[str, Any]) -> tuple[tuple[str, str], str, dt.datetime, str | None]:
    user = get_field(event, "user.name")
    host = get_field(event, "host.name")
    executable = get_field(event, "process.executable") or get_field(event, "process.name")
    timestamp = event.get("@timestamp")
    if not all(isinstance(v, str) and v.strip() for v in (user, host, executable, timestamp)):
        raise ValueError("event requires non-empty @timestamp, user.name, host.name, and process.name or process.executable")
    executable_name = pathlib.PurePosixPath(executable.strip()).name.lower()
    if not executable_name:
        raise ValueError("process executable must have a basename")
    try:
        parsed = dt.datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ValueError(f"invalid @timestamp {timestamp!r}") from exc
    if parsed.tzinfo is None:
        raise ValueError("@timestamp must include a timezone")
    event_id = event.get("event", {}).get("id") if isinstance(event.get("event"), dict) else None
    if event_id is not None and (not isinstance(event_id, str) or not event_id.strip()):
        raise ValueError("event.id must be a non-empty string when present")
    return (user.strip(), host.strip()), executable_name, parsed.astimezone(dt.timezone.utc), event_id


def deduplicate(events: list[dict[str, Any]]) -> list[tuple[tuple[str, str], str, dt.datetime]]:
    """Drop repeated event.id values within this input set; retain events without IDs."""
    seen: dict[str, tuple[tuple[str, str], str, dt.datetime]] = {}
    normalized = []
    for event in events:
        key, executable, timestamp, event_id = normalize_event(event)
        current = (key, executable, timestamp)
        if event_id is not None:
            previous = seen.get(event_id)
            if previous is not None:
                if previous != current:
                    raise ValueError(f"conflicting records share event.id {event_id!r}")
                continue
            seen[event_id] = current
        normalized.append(current)
    return normalized


def window_start(timestamp: dt.datetime, window_minutes: int) -> dt.datetime:
    epoch = int(timestamp.timestamp())
    width = window_minutes * 60
    return dt.datetime.fromtimestamp((epoch // width) * width, tz=dt.timezone.utc)


def fit_command_frequency(training):
    return encode_counts((key, (executable,)) for key, executable, _ in deduplicate(training))


def run_detector(detector: dict[str, Any], training: list[dict[str, Any]], evaluation: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return score_command_frequency(detector, fit_command_frequency(training), evaluation)


def score_command_frequency(detector, baseline_rows, evaluation):
    if detector.get("type") != "behavioral" or (detector.get("id") != "linux-command-frequency-anomaly" and detector.get("algorithm", {}).get("kind") != "command_frequency"):
        raise ValueError("unsupported behavioral detector definition")
    algorithm = detector["algorithm"]
    baseline_cfg = algorithm["baseline"]
    eval_cfg = algorithm["evaluation"]
    minimum_observations = int(baseline_cfg["minimum_observations"])
    minimum_spike_count = int(eval_cfg["minimum_spike_count"])
    spike_multiplier = float(eval_cfg["spike_multiplier"])
    minimum_share = float(eval_cfg["minimum_baseline_share"])
    window_minutes = int(eval_cfg["window_minutes"])
    if window_minutes < 1 or window_minutes > 1440:
        raise ValueError("evaluation.window_minutes must be between 1 and 1440")
    watchlist = {str(v).lower() for v in detector.get("watchlist", {}).get("executable_names", [])}

    baseline, totals = decode_counts(baseline_rows, 2, 1)

    windows: dict[tuple[tuple[str, str], dt.datetime], collections.Counter[str]] = collections.defaultdict(collections.Counter)
    window_times: dict[tuple[tuple[str, str], dt.datetime], list[dt.datetime]] = collections.defaultdict(list)
    for key, executable, timestamp in deduplicate(evaluation):
        start = window_start(timestamp, window_minutes)
        window_key = (key, start)
        windows[window_key][executable] += 1
        window_times[window_key].append(timestamp)

    findings = []
    signals = set(detector["signals"])
    for (key, start), commands in sorted(windows.items(), key=lambda item: (item[0][0], item[0][1])):
        user, host = key
        baseline_total = totals[key]
        mature = baseline_total >= minimum_observations
        evaluation_total = sum(commands.values())
        end = start + dt.timedelta(minutes=window_minutes)
        for executable, count in sorted(commands.items()):
            prior = baseline[key][(executable,)]
            baseline_share = prior / baseline_total if baseline_total else 0.0
            evaluation_share = count / evaluation_total if evaluation_total else 0.0
            candidates = []
            if mature and "new_command" in signals and prior == 0:
                candidates.append(("new_command", "medium", "Executable was not observed in the mature training baseline."))
            if mature and "frequency_spike" in signals and count >= minimum_spike_count and baseline_share >= minimum_share and evaluation_share >= baseline_share * spike_multiplier:
                candidates.append(("frequency_spike", "high", "Executable share in this bounded event-time window exceeded its training share by the configured multiplier and minimum count."))
            if "watchlist_match" in signals and executable in watchlist:
                candidates.append(("watchlist_match", "high", "Executable matched the detector's explicit watchlist policy."))
            for signal, severity, explanation in candidates:
                findings.append({
                    "schema_version": "1.0",
                    "detector_id": detector["id"],
                    "signal": signal,
                    "severity": severity,
                    "entity": {"user": user, "host": host, "executable": executable},
                    "window": {
                        "start": start.isoformat().replace("+00:00", "Z"),
                        "end": end.isoformat().replace("+00:00", "Z")
                    },
                    "evidence": {
                        "evaluation_count": count,
                        "baseline_count": prior,
                        "baseline_observations": baseline_total,
                        "baseline_share": round(baseline_share, 8),
                        "evaluation_share": round(evaluation_share, 8)
                    },
                    "explanation": explanation
                })
    return findings


def main() -> int:
    sys.path.insert(0, str(ROOT))
    from scripts.behavioral_engine import main as unified_main
    return unified_main({"command_frequency"})


if __name__ == "__main__":
    raise SystemExit(main())
