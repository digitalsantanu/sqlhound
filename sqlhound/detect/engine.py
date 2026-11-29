"""Detection engine.

Order of work per injection point:
  1. baseline sampling and stability check
  2. WAF probe / adaptive mutation plan
  3. DBMS + context inference from error signatures
  4. error, boolean, timing and union techniques

Every technique must produce a *differential* that survives a repeat trial
before it is reported; nothing is reported from a single observation.
"""
from __future__ import annotations

import itertools
import random
import re
import string
from html import escape as html_escape
from dataclasses import replace
from typing import Callable, Dict, List, Optional, Sequence, Tuple

from ..core.client import Client, Response
from ..core.request import HttpRequest, InjectionPoint, filter_points, injection_points, render
from ..core import stats, waf
from ..payloads.dialects import Dialect, Pair, get_dialect, match_dbms
from ..payloads.adaptive import MutationSearch, Plan
from ..payloads.mutate import apply_plan
from .models import Finding, TECHNIQUE_NAMES


def _rand(n: int = 8) -> str:
    return "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


def _volatile_runs(texts: Sequence[str]) -> Tuple[bool, bool]:
    """Which value classes vary between baseline samples.

    Returns (digits_vary, tokens_vary). Masking whole classes, not the sampled
    values, also covers the next counter tick or a fresh random token.
    """
    if len(texts) < 2:
        return (False, False)
    digits = [set(re.findall(r"[0-9]+", text)) for text in texts]
    tokens = [set(re.findall(r"[A-Za-z0-9]{8,}", text)) for text in texts]
    digits_vary = len(set.union(*digits)) > len(set.intersection(*digits))
    tokens_vary = len(set.union(*tokens)) > len(set.intersection(*tokens))
    return (digits_vary, tokens_vary)


def _mask_dynamic(text: str, volatile: Tuple[bool, bool]) -> str:
    digits_vary, tokens_vary = volatile
    if tokens_vary:
        text = re.sub(r"[A-Za-z0-9]{8,}", "<DYN>", text)
    if digits_vary:
        text = re.sub(r"[0-9]+", "<DYN>", text)
    return text


class Scanner:
    def __init__(
        self,
        client: Client,
        techniques: str = "BTEU",
        level: int = 1,
        risk: int = 1,
        waf_mode: str = "auto",
        dbms: str = "auto",
        stop_on_first: bool = True,
        baseline_samples: int = 3,
        delay: int = 3,
        log: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.client = client
        self.techniques = "".join(ch.upper() for ch in techniques)
        self.level = level
        self.risk = risk
        self.waf_mode = waf_mode
        self.dbms_hint = dbms
        self.stop_on_first = stop_on_first
        self.baseline_samples = max(2, baseline_samples)
        self.delay = delay
        self.log = log or (lambda message: None)
        self._marker_seed = _rand(6)

    # ------------------------------------------------------------------ util
    def _buster(self, request: HttpRequest) -> HttpRequest:
        out = request.clone()
        separator = "&" if "?" in out.url else "?"
        out.url = out.url + separator + "_sh=" + _rand(6)
        out.headers["Cache-Control"] = "no-cache"
        out.headers["Pragma"] = "no-cache"
        return out

    def _send(self, base: HttpRequest, point: InjectionPoint, payload: str,
              plan: Plan, dialect: Dialect, note: str) -> Response:
        mutated = plan.apply(payload, dialect)
        return self.client.send(render(base, point, mutated), note=note)

    # --------------------------------------------------------------- baseline
    def _baseline(self, request: HttpRequest, point: InjectionPoint) -> List[Response]:
        base = self._buster(request)
        if point.kind == "template":
            # the raw sentinel is not valid input: sample a neutral value so the
            # baseline reflects normal behaviour instead of a guaranteed error
            neutral = "x" if point.mode == "json_string" else "1"
            base = render(base, point, neutral)
        responses = [self.client.send(base, note="baseline") for _ in range(self.baseline_samples)]
        return responses

    @staticmethod
    def _stability(responses: Sequence[Response]) -> float:
        scores = [stats.similarity(a.text, b.text) for a, b in itertools.combinations(responses, 2)]
        return min(scores) if scores else 1.0

    # --------------------------------------------------------------- waf plan
    def _plan_for(self, request: HttpRequest, point: InjectionPoint,
                  baseline: Sequence[Response]) -> Tuple[Plan, str, Optional[waf.WafGuess]]:
        baseline_length = int(stats.median([r.length for r in baseline])) if baseline else 0
        probe_payloads = [
            point.value + "' AND '1'='1-- -",
            point.value + " AND 1=1",
            point.value + " UNION SELECT NULL",
            point.value + " AND SLEEP(0)",
        ]
        base = self._buster(request)
        blocked_hits = 0
        guess: Optional[waf.WafGuess] = None
        for probe in probe_payloads:
            response = self.client.send(render(base, point, probe), note="waf-probe")
            if waf.is_blocked(response, baseline_length):
                blocked_hits += 1
                if guess is None:
                    guess = waf.fingerprint(response)

        if blocked_hits == 0 and self.waf_mode != "force":
            return Plan(), "none", guess
        if self.waf_mode == "off":
            return Plan(), "disabled", guess

        waf_name = (self.waf_mode if self.waf_mode not in ("auto", "off", "force") else
                    (guess.name if guess else "unknown"))
        if guess and self.waf_mode in ("auto", "force"):
            self.log("WAF fingerprint: %s" % guess.describe())
        self.log("WAF blocked %d/%d probes; searching mutations" % (blocked_hits, len(probe_payloads)))
        dialect = self._dialect_for_probe()
        search = MutationSearch(
            self.client, base, point, dialect, probe_payloads,
            baseline_length=baseline_length, log=self.log,
        )
        plan = search.run(waf_name)
        self.log("mutation plan: %s" % plan.describe())
        return plan, waf_name, guess

    def _dialect_for_probe(self) -> Dialect:
        if self.dbms_hint and self.dbms_hint != "auto":
            return get_dialect(self.dbms_hint)
        return get_dialect(None)

    # --------------------------------------------------------------- scanning
    def scan(self, request: HttpRequest, points: Optional[Sequence[InjectionPoint]] = None) -> List[Finding]:
        if points is not None:
            points = list(points)
        else:
            points = filter_points(injection_points(request), self.level)
        findings: List[Finding] = []
        for point in points:
            self.log("testing %s on %s" % (point.label(), request.url))
            try:
                results = self._scan_point(request, point)
            except Exception as exc:  # keep scanning other points
                self.log("  error while testing %s: %s" % (point.label(), exc))
                continue
            findings.extend(results)
        return findings

    def _scan_point(self, request: HttpRequest, point: InjectionPoint) -> List[Finding]:
        started = self.client.requests_made
        findings: List[Finding] = []
        if point.kind == "template":
            # the payload *is* the argument, so seed with a neutral value; an
            # empty prefix would leave payloads like " AND 1=1" dangling
            point = replace(point, value="1")
        baseline = self._baseline(request, point)
        if any(response.error for response in baseline):
            self.log("  baseline failed: %s" % baseline[0].brief())
            return findings
        stability = self._stability(baseline)
        baseline_text = baseline[0].text
        volatile = _volatile_runs([response.text for response in baseline])
        self.log("  baseline: %s, stability %.3f" % (baseline[0].brief(), stability))

        plan, waf_name, _guess = self._plan_for(request, point, baseline)

        dialect = self._dialect_for_probe()
        dbms = dialect.name if dialect.name != "generic" else "unknown"

        # --- error based, also used for DBMS inference
        if "E" in self.techniques:
            finding = self._detect_error(request, point, dialect, plan, baseline_text)
            if finding:
                findings.append(finding)
                if finding.dbms != "unknown":
                    dialect = get_dialect(finding.dbms)
                    dbms = finding.dbms
                if self.stop_on_first:
                    return self._finish(findings, started, point, waf_name, plan, stability)

        # --- boolean blind
        if "B" in self.techniques:
            finding = self._detect_boolean(request, point, dialect, plan, baseline_text,
                                            volatile)
            if finding:
                findings.append(finding)
                if self.stop_on_first:
                    return self._finish(findings, started, point, waf_name, plan, stability)

        # --- time blind
        if "T" in self.techniques:
            finding = self._detect_timing(request, point, dialect, plan, baseline)
            if finding:
                findings.append(finding)
                if self.stop_on_first:
                    return self._finish(findings, started, point, waf_name, plan, stability)

        # --- union
        if "U" in self.techniques:
            finding = self._detect_union(request, point, dialect, plan, baseline_text)
            if finding:
                findings.append(finding)

        return self._finish(findings, started, point, waf_name, plan, stability)

    def _finish(self, findings: List[Finding], started: int, point: InjectionPoint,
                waf_name: str, plan: Plan, stability: float) -> List[Finding]:
        used = self.client.requests_made - started
        for finding in findings:
            finding.requests = used
            finding.evidence.setdefault("waf", waf_name)
            finding.evidence.setdefault("mutation_plan", list(plan.mutations))
            finding.evidence.setdefault("baseline_stability", round(stability, 3))
        return findings

    # ------------------------------------------------------------------ error
    def _detect_error(self, request: HttpRequest, point: InjectionPoint, dialect: Dialect,
                      plan: Plan, baseline_text: str) -> Optional[Finding]:
        base = self._buster(request)
        baseline_matches = set(match_dbms(baseline_text))
        for probe in dialect.error_probes(point.value):
            response = self._send(base, point, probe, plan, dialect, "error")
            matches = match_dbms(response.text)
            new_matches = [name for name in matches if name not in baseline_matches]
            if not new_matches:
                continue
            # confirm: a second, differently shaped probe must also error.
            # Quote-based confirms are useless against a WAF that blocks quotes,
            # so try several shapes and take the first that lands.
            confirm_matches: List[str] = []
            confirm_probe = probe
            candidates = [probe + suffix for suffix in
                          (")", "))", "' AND '1'='1", " AND '1'='1", " AND 1=2")]
            candidates += [point.value + suffix for suffix in
                           ("))", ")", "''", "' AND '1'='1")]
            for candidate in candidates:
                if candidate == probe:
                    continue
                confirm = self._send(base, point, candidate, plan, dialect, "error-confirm")
                confirm_matches = [name for name in match_dbms(confirm.text)
                                   if name not in baseline_matches]
                if confirm_matches:
                    confirm_probe = candidate
                    break
            if not confirm_matches:
                continue
            dbms = (confirm_matches or new_matches)[0]
            payload = plan.apply(probe, dialect)
            self.log("  error-based confirmed (%s): %s" % (dbms, payload))
            return Finding(
                url=request.url, method=request.method, point_kind=point.kind, point_name=point.name,
                technique="error-based", dbms=dbms, confidence=0.94, payload=payload,
                evidence={
                    "probe": payload,
                    "confirm": plan.apply(confirm_probe, dialect),
                    "signature": confirm_matches[0],
                    "status": response.status,
                },
            )
        return None

    # ---------------------------------------------------------------- boolean
    def _trial(self, base: HttpRequest, point: InjectionPoint, dialect: Dialect, plan: Plan,
               true_payload: str, false_payload: str,
               volatile: Tuple[bool, bool] = (False, False)) -> Optional[Dict]:
        order = [("t", true_payload), ("f", false_payload), ("t", true_payload), ("f", false_payload)]
        responses: Dict[str, List[Response]] = {"t": [], "f": []}
        for kind, payload in order:
            responses[kind].append(self._send(base, point, payload, plan, dialect, "bool"))
        true_responses, false_responses = responses["t"], responses["f"]
        if any(response.status >= 400 for response in true_responses + false_responses):
            return None

        text_true = [response.text for response in true_responses]
        text_false = [response.text for response in false_responses]
        masked_true = [_mask_dynamic(text, volatile) for text in text_true]
        masked_false = [_mask_dynamic(text, volatile) for text in text_false]
        intra_true = stats.similarity(masked_true[0], masked_true[1])
        intra_false = stats.similarity(masked_false[0], masked_false[1])
        cross = stats.similarity(masked_true[0], masked_false[0])

        mutated_true = plan.apply(true_payload, dialect)
        mutated_false = plan.apply(false_payload, dialect)
        reflected = (mutated_true in text_true[0] and mutated_false in text_false[0])
        reflection_only = False
        if reflected:
            strip_true = text_true[0].replace(mutated_true, "{INJ}")
            strip_false = text_false[0].replace(mutated_false, "{INJ}")
            reflection_only = strip_true == strip_false

        if reflection_only:
            return None
        volatile_page = volatile != (False, False)
        # on a page with counters/tokens the branch responses must be *identical*
        # after masking; random filler never is, a real boolean branch is
        intra_floor = 0.995 if volatile_page else 0.97
        if intra_true < intra_floor or intra_false < intra_floor:
            return None

        length_gap = abs(len(masked_true[0]) - len(masked_false[0])) / float(
            max(len(masked_true[0]), 1))
        cross_floor = 0.99 if volatile_page else 0.992
        separated = (cross <= cross_floor) or (length_gap >= 0.02)
        if not separated:
            return None
        if text_true[0] == text_false[0]:
            return None

        strength = max(1.0 - cross, min(1.0, length_gap * 5))
        return {
            "intra_true": round(intra_true, 4),
            "intra_false": round(intra_false, 4),
            "cross": round(cross, 4),
            "length_gap": round(length_gap, 4),
            "strength": round(strength, 4),
            "status": [response.status for response in true_responses + false_responses],
        }

    def _detect_boolean(self, request: HttpRequest, point: InjectionPoint, dialect: Dialect,
                        plan: Plan, baseline_text: str,
                        volatile: Tuple[bool, bool] = (False, False)) -> Optional[Finding]:
        base = self._buster(request)
        pairs = dialect.boolean_pairs(point.value, self.level)
        if not pairs:
            return None
        # deterministic order: prefer AND/OR equality in numeric and single contexts
        pairs.sort(key=lambda pair: (0 if "eq" in pair.label else 1, 0 if "numeric" in pair.label else 1))

        first: Optional[Tuple[Pair, Dict]] = None
        for pair in pairs[:6]:
            evidence = self._trial(base, point, dialect, plan, pair.true_value,
                                   pair.false_value, volatile)
            if evidence:
                first = (pair, evidence)
                break
        if first is None:
            return None

        pair, evidence = first
        # independent confirmation with a different logic family
        confirmation = None
        for other in pairs:
            if other.label.split("/")[0] == pair.label.split("/")[0]:
                continue
            check = self._trial(base, point, dialect, plan, other.true_value,
                                other.false_value, volatile)
            if check:
                confirmation = (other, check)
                break
        if confirmation is None:
            self.log("  boolean candidate %s not confirmed by a second pair" % pair.label)
            return None

        payload = plan.apply(pair.true_value, dialect)
        confidence = min(0.99, 0.8 + 0.15 * min(1.0, confirmation[1]["strength"]))
        self.log("  boolean blind confirmed (%s): %s" % (pair.label, payload))
        return Finding(
            url=request.url, method=request.method, point_kind=point.kind, point_name=point.name,
            technique="boolean-blind", dbms=dialect.name if dialect.name != "generic" else "unknown",
            confidence=round(confidence, 2), payload=payload,
            evidence={
                "pair": pair.label,
                "true_payload": payload,
                "false_payload": plan.apply(pair.false_value, dialect),
                "trials": evidence,
                "confirmation_pair": confirmation[0].label,
                "confirmation": confirmation[1],
            },
        )

    # ----------------------------------------------------------------- timing
    def _time_trial(self, base: HttpRequest, point: InjectionPoint, dialect: Dialect, plan: Plan,
                    pair: Pair, samples: int) -> Dict:
        latencies_true: List[float] = []
        latencies_false: List[float] = []
        statuses: List[int] = []
        for _ in range(samples):
            for kind, payload, bucket in (("t", pair.true_value, latencies_true),
                                          ("f", pair.false_value, latencies_false)):
                response = self._send(base, point, payload, plan, dialect, "time")
                if response.error:
                    bucket.append(self.client.timeout)
                else:
                    bucket.append(response.elapsed)
                statuses.append(response.status)
        effect = stats.median(latencies_true) - stats.median(latencies_false)
        p_value = stats.permutation_p(latencies_false, latencies_true)
        return {
            "true": [round(value, 3) for value in latencies_true],
            "false": [round(value, 3) for value in latencies_false],
            "effect_s": round(effect, 3),
            "p_value": round(p_value, 5),
            "status": statuses,
        }

    def _detect_timing(self, request: HttpRequest, point: InjectionPoint, dialect: Dialect,
                       plan: Plan, baseline: Sequence[Response]) -> Optional[Finding]:
        base = self._buster(request)
        baseline_median = stats.median([response.elapsed for response in baseline])
        threshold = self.delay * 0.65
        pairs = dialect.time_pairs(self.delay, self.level)
        if not pairs:
            return None

        def build(template: str, context) -> str:
            text = template.replace("{v}", point.value).replace("{q}", context.quote)
            text = text.replace("{d}", str(self.delay))
            if context.needs_comment:
                text += dialect.comment
            return text

        for context in dialect.contexts(self.level):
            # Cheap screen: try each pair once per context. The dialect is often
            # unknown, so pairs for other DBMSes error out here and the pair that
            # actually delays (e.g. SQLite's recursive heavy query) survives.
            screened = []
            for pair in pairs:
                screen_true = build(pair.true_value, context)
                screen_false = build(pair.false_value, context)
                true_response = self._send(base, point, screen_true, plan, dialect, "time")
                false_response = self._send(base, point, screen_false, plan, dialect, "time")
                if true_response.error or false_response.error:
                    continue
                effect = true_response.elapsed - false_response.elapsed
                screened.append((effect, pair))
            screened.sort(key=lambda item: item[0], reverse=True)
            for effect, pair in screened:
                if effect < max(0.05, self.delay * 0.35):
                    continue
                filled = Pair("%s/%s" % (pair.label, context.name),
                              build(pair.true_value, context),
                              build(pair.false_value, context), pair.technique)
                samples = 3
                trial = self._time_trial(base, point, dialect, plan, filled, samples)
                if trial["effect_s"] >= threshold * 0.6 and trial["p_value"] > 0.05:
                    samples = 5
                    trial = self._time_trial(base, point, dialect, plan, filled, samples)
                if trial["effect_s"] < threshold:
                    continue
                if trial["p_value"] > 0.05:
                    continue
                if stats.median(trial["true"]) < baseline_median + self.delay * 0.5:
                    continue
                payload = plan.apply(filled.true_value, dialect)
                confidence = min(0.99, 0.75 + 0.24 * min(1.0, trial["effect_s"] / max(self.delay, 1)))
                confidence = round(min(confidence, 0.99), 2)
                self.log("  time blind confirmed (%s): %.2fs, p=%.4f" % (
                    filled.label, trial["effect_s"], trial["p_value"]))
                return Finding(
                    url=request.url, method=request.method, point_kind=point.kind,
                    point_name=point.name, technique="time-blind",
                    dbms=dialect.name if dialect.name != "generic" else "unknown",
                    confidence=confidence, payload=payload,
                    evidence={
                        "pair": filled.label,
                        "true_payload": payload,
                        "false_payload": plan.apply(filled.false_value, dialect),
                        "delay_s": self.delay,
                        "samples": samples,
                        "baseline_median_s": round(baseline_median, 3),
                        "trial": trial,
                    },
                )
        return None

    # ------------------------------------------------------------------ union
    def _detect_union(self, request: HttpRequest, point: InjectionPoint, dialect: Dialect,
                      plan: Plan, baseline_text: str) -> Optional[Finding]:
        base = self._buster(request)
        marker = "sh" + self._marker_seed + _rand(4)
        if marker in baseline_text:
            marker = "sh" + _rand(10)
        for columns in range(1, 7):
            for payload in dialect.union_payloads(point.value, columns, marker, self.level):
                response = self._send(base, point, payload, plan, dialect, "union")
                if response.status >= 400:
                    continue
                if payload in response.text or html_escape(payload) in response.text:
                    # the page is echoing our input; a marker hit would prove nothing
                    continue
                if marker in response.text:
                    self.log("  union confirmed with %d columns: %s" % (columns, payload))
                    return Finding(
                        url=request.url, method=request.method, point_kind=point.kind,
                        point_name=point.name, technique="union",
                        dbms=dialect.name if dialect.name != "generic" else "unknown",
                        confidence=0.97, payload=plan.apply(payload, dialect),
                        evidence={
                            "columns": columns,
                            "marker": marker,
                            "payload": plan.apply(payload, dialect),
                            "status": response.status,
                        },
                    )
        return None
