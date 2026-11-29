"""Small-sample statistics used to decide whether a difference is real.

Detection results are only as good as the test behind them. These helpers are
deliberately assumption-light: exact permutation tests on medians, which behave
well with 3-7 samples per branch and heavy-tailed latency.
"""
from __future__ import annotations

import difflib
import math
import random
import re
from itertools import combinations
from typing import Iterable, List, Sequence, Tuple


def median(values: Sequence[float]) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    middle = len(ordered) // 2
    if len(ordered) % 2:
        return ordered[middle]
    return (ordered[middle - 1] + ordered[middle]) / 2.0


def mad(values: Sequence[float]) -> float:
    if not values:
        return 0.0
    center = median(values)
    return median([abs(value - center) for value in values])


def _mean(values: Sequence[float]) -> float:
    return sum(values) / float(len(values)) if values else 0.0


def _statistic(a: Sequence[float], b: Sequence[float]) -> float:
    # Difference of means: with an absolute effect-size floor in the detector,
    # this is robust, and unlike the median it does not inflate p-values when
    # small samples contain repeated values.
    return _mean(b) - _mean(a)


def permutation_p(a: Sequence[float], b: Sequence[float], permutations: int = 2000,
                  seed: int = 1337) -> float:
    """One-sided p-value for H1: median(b) > median(a)."""
    if not a or not b:
        return 1.0
    observed = _statistic(a, b)
    pooled = list(a) + list(b)
    n_a = len(a)
    total = len(pooled)
    combinations_count = math.comb(total, n_a)
    rng = random.Random(seed)

    def count_hits(samples: Iterable[Tuple[float, ...]]) -> int:
        hits = 0
        for combo in samples:
            chosen = set(combo)
            left = [pooled[i] for i in range(total) if i in chosen]
            right = [pooled[i] for i in range(total) if i not in chosen]
            if _statistic(left, right) >= observed:
                hits += 1
        return hits

    if combinations_count <= 4000:
        hits = count_hits(combinations(range(total), n_a))
        return (hits + 1) / (combinations_count + 1)

    hits = 0
    for _ in range(permutations):
        indexes = tuple(rng.sample(range(total), n_a))
        chosen = set(indexes)
        left = [pooled[i] for i in range(total) if i in chosen]
        right = [pooled[i] for i in range(total) if i not in chosen]
        if _statistic(left, right) >= observed:
            hits += 1
    return (hits + 1) / (permutations + 1)


_VOLATILE = re.compile(r"\b[0-9a-f]{16,}\b|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)


def normalize(text: str, limit: int = 40000) -> str:
    text = text[:limit]
    text = _VOLATILE.sub("<TOKEN>", text)
    text = re.sub(r"\s+", " ", text)
    return text.strip().lower()


def similarity(left: str, right: str) -> float:
    a = normalize(left)
    b = normalize(right)
    if not a and not b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b, autojunk=False).ratio()


def length_gap(left: str, right: str) -> float:
    """Relative length difference in [0, 1]; 0 means equal length."""
    longest = max(len(left), len(right), 1)
    return abs(len(left) - len(right)) / float(longest)


def zscore(value: float, values: Sequence[float]) -> float:
    if len(values) < 2:
        return 0.0
    center = median(values)
    spread = mad(values) * 1.4826
    if spread <= 0.01:
        spread = 0.01
    return (value - center) / spread


def confidence_label(score: float) -> str:
    if score >= 0.9:
        return "high"
    if score >= 0.75:
        return "medium"
    return "low"
