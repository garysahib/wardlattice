"""Canonical minimized count state shared by fit and replay algorithms."""
from collections import Counter, defaultdict

MAX_OBSERVATIONS = 4096


def encode_counts(observations):
    counts = Counter(observations)
    return [{"entity": list(entity), "feature": list(feature), "count": count}
            for (entity, feature), count in sorted(counts.items())]


def decode_counts(rows, entity_arity, feature_arity):
    if not isinstance(rows, list) or len(rows) > MAX_OBSERVATIONS:
        raise ValueError("invalid_baseline_rows")
    base, totals, seen = defaultdict(Counter), Counter(), set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"entity", "feature", "count"}:
            raise ValueError("invalid_baseline_row")
        e, f, n = row["entity"], row["feature"], row["count"]
        if (not isinstance(e, list) or not isinstance(f, list) or len(e) != entity_arity
                or len(f) != feature_arity or not all(isinstance(v, str) and 0 < len(v) <= 1024 for v in e + f)
                or type(n) is not int or not 1 <= n <= MAX_OBSERVATIONS):
            raise ValueError("invalid_baseline_row")
        entity, feature = tuple(e), tuple(f)
        if (entity, feature) in seen:
            raise ValueError("duplicate_baseline_row")
        seen.add((entity, feature))
        base[entity][feature] = n
        totals[entity] += n
    if sum(totals.values()) > MAX_OBSERVATIONS:
        raise ValueError("baseline_observation_limit")
    return base, totals
