"""Report writers: JSON, SARIF 2.1.0, Markdown, and retest comparison."""
from __future__ import annotations

import datetime
import json
import os
from typing import Any, Dict, Iterable, List, Optional
from urllib.parse import urlsplit

from .. import __version__
from ..detect.models import Finding

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
TICK = chr(96)


def build_report(findings: List[Finding], target: str = "", requests: int = 0,
                 meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    return {
        "tool": "sqlhound",
        "version": __version__,
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "target": target,
        "requests": requests,
        "findings": [finding.to_dict() for finding in findings],
        "summary": summarize(findings),
        "meta": meta or {},
    }


def summarize(findings: List[Finding]) -> Dict[str, Any]:
    by_technique: Dict[str, int] = {}
    by_dbms: Dict[str, int] = {}
    for finding in findings:
        by_technique[finding.technique] = by_technique.get(finding.technique, 0) + 1
        by_dbms[finding.dbms] = by_dbms.get(finding.dbms, 0) + 1
    return {
        "findings": len(findings),
        "by_technique": by_technique,
        "by_dbms": by_dbms,
        "max_confidence": max((finding.confidence for finding in findings), default=0.0),
    }


def write_json(report: Dict[str, Any], path: str) -> str:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=False)
    return path


def load_json(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def to_sarif(findings: Iterable[Finding]) -> Dict[str, Any]:
    results = []
    for finding in findings:
        results.append({
            "ruleId": "CWE-89",
            "level": "error",
            "message": {
                "text": "%s SQL injection in %s parameter %r (%s confidence %.2f)" % (
                    finding.technique, finding.point_kind, finding.point_name,
                    finding.dbms, finding.confidence),
            },
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": finding.url},
                },
            }],
            "fingerprints": {"sqlhound/v1": finding.fingerprint},
            "properties": {
                "technique": finding.technique,
                "dbms": finding.dbms,
                "payload": finding.payload,
                "confidence": finding.confidence,
                "evidence": finding.evidence,
            },
        })
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "sqlhound",
                    "version": __version__,
                    "informationUri": "https://github.com/",
                    "rules": [{
                        "id": "CWE-89",
                        "name": "SQLInjection",
                        "shortDescription": {
                            "text": "Improper Neutralization of Special Elements used in an SQL Command",
                        },
                        "helpUri": "https://cwe.mitre.org/data/definitions/89.html",
                        "properties": {"tags": ["security", "external/cwe/cwe-89"]},
                        "defaultConfiguration": {"level": "error"},
                    }],
                },
            },
            "results": results,
        }],
    }


def write_sarif(findings: Iterable[Finding], path: str) -> str:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(to_sarif(findings), handle, indent=2)
    return path


def _code(text: str) -> str:
    return TICK + text + TICK


def to_markdown(report: Dict[str, Any]) -> str:
    findings = report.get("findings", [])
    lines = ["# sqlhound report", ""]
    if report.get("target"):
        lines.append("Target: %s" % report["target"])
    lines.append("Generated: %s" % report.get("generated", ""))
    lines.append("Requests: %s" % report.get("requests", 0))
    lines.append("")
    if not findings:
        lines.append("No SQL injection was confirmed.")
        return "\n".join(lines) + "\n"

    lines.append("| # | Technique | Parameter | DBMS | Confidence |")
    lines.append("|---|-----------|-----------|------|------------|")
    for index, finding in enumerate(findings, 1):
        lines.append("| %d | %s | %s %s | %s | %.2f |" % (
            index, finding["technique"], finding["point_kind"],
            _code(finding["point_name"]), finding["dbms"], finding["confidence"]))
    lines.append("")
    for index, finding in enumerate(findings, 1):
        lines.append("## %d. %s in %s" % (index, finding["technique"], _code(finding["point_name"])))
        lines.append("")
        lines.append("- URL: %s" % _code(finding["url"]))
        lines.append("- Payload: %s" % _code(finding["payload"]))
        evidence = finding.get("evidence", {})
        pair = evidence.get("pair")
        if pair:
            lines.append("- Pair: %s" % _code(pair))
        trial = evidence.get("trials") or evidence.get("trial") or {}
        if "p_value" in trial:
            lines.append("- Timing p-value: %s, effect %ss" % (trial.get("p_value"), trial.get("effect_s")))
        if "cross" in trial:
            lines.append("- Similarity gap: %.3f" % (1 - trial["cross"]))
        lines.append("")
    return "\n".join(lines) + "\n"


def write_markdown(report: Dict[str, Any], path: str) -> str:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(to_markdown(report))
    return path


def _key(finding: Dict[str, Any]) -> tuple:
    split = urlsplit(finding.get("url", ""))
    return (split.scheme, split.netloc, split.path, finding.get("point_kind"), finding.get("point_name"))


def compare(old: Dict[str, Any], new: Dict[str, Any]) -> Dict[str, Any]:
    """Retest: what is new, what is fixed, what is still present."""
    old_map = {_key(f): f for f in old.get("findings", [])}
    new_map = {_key(f): f for f in new.get("findings", [])}
    added = [new_map[k] for k in new_map if k not in old_map]
    fixed = [old_map[k] for k in old_map if k not in new_map]
    still = [new_map[k] for k in new_map if k in old_map]
    return {
        "new": added,
        "fixed": fixed,
        "still_vulnerable": still,
        "summary": {
            "new": len(added),
            "fixed": len(fixed),
            "still_vulnerable": len(still),
        },
    }
