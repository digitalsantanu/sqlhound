"""Adaptive mutation search against a WAF.

Greedy beam over composable mutations, scored by how many representative
probes make it through the WAF. The plan is cached per (dialect, waf), so a
campaign pays the discovery cost once.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable, List, Optional, Sequence, Tuple

from ..core.client import Client
from ..core.request import HttpRequest, InjectionPoint, render
from ..core import waf
from .dialects import Dialect
from .mutate import MUTATIONS, ORDERED, apply_plan, plan_cost

_CACHE: dict = {}


@dataclass
class Plan:
    mutations: Tuple[str, ...] = ()
    score: float = 0.0
    probes: int = 0
    note: str = ""

    def apply(self, payload: str, dialect: Dialect) -> str:
        return apply_plan(payload, self.mutations, dialect)

    def describe(self) -> str:
        if not self.mutations:
            return "identity"
        return " + ".join(self.mutations) + " (score %.2f)" % self.score


class MutationSearch:
    def __init__(
        self,
        client: Client,
        request: HttpRequest,
        point: InjectionPoint,
        dialect: Dialect,
        probes: Sequence[str],
        budget: int = 120,
        baseline_length: int = 0,
        log: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.client = client
        self.request = request
        self.point = point
        self.dialect = dialect
        self.probes = list(probes)[:4]
        self.budget = budget
        self.baseline_length = baseline_length
        self.log = log or (lambda message: None)
        self.spent = 0

    def _evaluate(self, plan: Sequence[str], probes: Sequence[str]) -> float:
        if not probes:
            return 1.0
        passed = 0
        for probe in probes:
            if self.spent >= self.budget:
                break
            payload = apply_plan(probe, plan, self.dialect)
            response = self.client.send(render(self.request, self.point, payload), note="waf-plan")
            self.spent += 1
            if not waf.is_blocked(response, self.baseline_length):
                passed += 1
        if not probes:
            return 1.0
        return passed / float(len(probes))

    def run(self, waf_name: str = "unknown") -> Plan:
        key = (self.dialect.name, waf_name)
        if key in _CACHE:
            return _CACHE[key]

        if not self.probes:
            return Plan()

        current: Tuple[str, ...] = ()
        score = self._evaluate(current, self.probes)
        self.log("mutation search: identity score %.2f" % score)
        if score < 1.0:
            # Keyword whitespace splitting is the highest-value generic bypass;
            # seed with it so the beam search does not have to discover it.
            seeded_score = self._evaluate(("ws",), self.probes)
            if seeded_score > score:
                current, score = ("ws",), seeded_score
                self.log("mutation search: seeded with ws -> %.2f" % score)
        if score >= 1.0:
            result = Plan(current, score, self.spent)
            _CACHE[key] = result
            return result

        explore = self.probes
        for _ in range(2):
            candidates: List[Tuple[float, Tuple[str, ...]]] = []
            for mutation in ORDERED:
                if mutation.name in current:
                    continue
                if self.spent >= self.budget:
                    break
                candidate = current + (mutation.name,)
                candidate_score = self._evaluate(candidate, explore)
                candidates.append((candidate_score, candidate))
            if not candidates:
                break
            candidates.sort(key=lambda item: (item[0], -plan_cost(item[1])), reverse=True)
            next_score, next_plan = candidates[0]
            if next_score <= score:
                break
            current, score = next_plan, next_score
            self.log("mutation search: %s -> %.2f" % (" + ".join(current), score))
            if score >= 1.0:
                break

        verified = self._evaluate(current, self.probes)
        result = Plan(current, verified, self.spent)
        _CACHE[key] = result
        return result
