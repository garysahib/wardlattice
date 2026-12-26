"""Reusable bounded categorical algorithms over explicitly normalized profiles."""
from collections import Counter, defaultdict
import datetime as dt
from fractions import Fraction
import re

from scripts.behavioral_baseline_state import encode_counts, decode_counts
from scripts.run_behavioral_detection import window_start
from scripts.run_behavioral_pack import dedupe, field, req, timestamp, finding

CATEGORICAL_KINDS = {"categorical_rarity", "categorical_distribution_shift"}
CATEGORICAL_DOMAINS = {"endpoint", "identity", "cloud", "ai", "network", "edge",
                       "application", "database", "containers", "data", "devsecops"}
CATEGORICAL_FIELDS = ("@timestamp event.id behavior.domain behavior.entity.id behavior.entity.type "
                      "behavior.feature.name behavior.feature.type")
CATEGORICAL_SCOPE = "behavior.entity.id behavior.feature.name"
PROFILE_ID = re.compile(r"[a-z][a-z0-9_.-]{0,63}")
TOKEN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:/@-]{0,255}")


def validate_profile_event(detector, e):
    """Reject mixed profile semantics, not just missing required fields."""
    profile = detector["algorithm"]["profile"]
    for path, expected in (("behavior.domain", detector["domain"]),
                           ("behavior.entity.type", profile["entity_type"]),
                           ("behavior.feature.type", profile["feature_type"])):
        if field(e, path) != expected:
            raise ValueError("categorical_event_profile_mismatch")
    for path in ("behavior.entity.id", "behavior.feature.name"):
        value = field(e, path)
        if not isinstance(value, str) or TOKEN.fullmatch(value) is None:
            raise ValueError("categorical_event_invalid_token")


def fit_categorical(training):
    return encode_counts(((req(e, "behavior.entity.id"),), (req(e, "behavior.feature.name"),))
                         for e in dedupe(training))


def _windows(d, events):
    windows = defaultdict(Counter)
    width = d["algorithm"]["window_minutes"]
    for e in dedupe(events):
        entity = (req(e, "behavior.entity.id"),)
        feature = (req(e, "behavior.feature.name"),)
        windows[(entity, window_start(timestamp(e), width))][feature] += 1
    return sorted(windows.items())


def _entity(d, entity):
    profile = d["algorithm"]["profile"]
    return {"entity_id": entity[0], "entity_type": profile["entity_type"],
            "feature_type": profile["feature_type"], "domain": d["domain"]}


def score_rarity(d, state, events):
    cfg = d["algorithm"]
    base, totals = decode_counts(state, 1, 1)
    out = []
    threshold = Fraction(str(cfg["maximum_baseline_share"]))
    for (entity, start), counts in _windows(d, events):
        total = totals[entity]
        if total < cfg["minimum_baseline_observations"]:
            continue
        for feature, count in sorted(counts.items()):
            prior = base[entity][feature]
            share = Fraction(prior, total)
            if count < cfg["minimum_evaluation_count"] or share > threshold:
                continue
            end = start + dt.timedelta(minutes=cfg["window_minutes"])
            signal = "categorical_novelty" if prior == 0 else "categorical_rarity"
            out.append(finding(d["id"], signal, "medium", {**_entity(d, entity), "feature_name": feature[0]},
                               start, end, {"baseline_observations": total, "baseline_feature_count": prior,
                                            "baseline_feature_share": round(float(share), 8),
                                            "evaluation_feature_count": count, "maximum_baseline_share": float(threshold)},
                               "A normalized feature was absent or rare in a mature entity-specific baseline and met the evaluation count threshold."))
    return out


def score_distribution_shift(d, state, events):
    cfg = d["algorithm"]
    base, totals = decode_counts(state, 1, 1)
    out = []
    threshold = Fraction(str(cfg["minimum_total_variation"]))
    for (entity, start), counts in _windows(d, events):
        old_n, new_n = totals[entity], sum(counts.values())
        if old_n < cfg["minimum_baseline_observations"] or new_n < cfg["minimum_evaluation_observations"]:
            continue
        old = base[entity]
        # Total variation = half the L1 difference in empirical shares.
        # Integer arithmetic plus a single fraction keeps boundary decisions exact.
        distance = Fraction(sum(abs(old[f] * new_n - counts[f] * old_n)
                                for f in set(old) | set(counts)), 2 * old_n * new_n)
        if distance < threshold:
            continue
        end = start + dt.timedelta(minutes=cfg["window_minutes"])
        out.append(finding(d["id"], "categorical_distribution_shift", "medium", _entity(d, entity),
                           start, end, {"baseline_observations": old_n, "evaluation_observations": new_n,
                                        "baseline_distinct_features": len(old),
                                        "evaluation_distinct_features": len(counts),
                                        "total_variation_distance": round(float(distance), 8),
                                        "minimum_total_variation": float(threshold)},
                           "The empirical categorical distribution differed from the mature entity-specific baseline by at least the configured total variation threshold."))
    return out


def rarity(d, training, evaluation):
    return score_rarity(d, fit_categorical(training), evaluation)


def distribution_shift(d, training, evaluation):
    return score_distribution_shift(d, fit_categorical(training), evaluation)
