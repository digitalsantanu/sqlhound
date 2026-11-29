"""Meta mode: run sqlhound, sqlmap and ghauri on one request and merge findings.

sqlhound runs first and keeps its fast defaults (stop at the first confirmed
technique). The two external scanners then run with conservative flags, and the
results are merged into one structure. This is orchestration, not code reuse:
no sqlmap or ghauri code is imported or bundled.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Dict, List, Optional, Sequence
from urllib.parse import urlsplit

from .core.request import HttpRequest, header_set
from .detect.models import Finding

ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
PARAMETER = re.compile(r"^Parameter:\s+(.+?)\s+\(([^()]+)\)\s*$")
TYPE = re.compile(r"^Type:\s+(.+?)\s*$")
PAYLOAD = re.compile(r"^Payload:\s+(.+)$")
CLEAN = ("does not seem to be injectable", "all tested parameters do not appear",
         "not injectable", "no injectable parameters")

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def strip_ansi(text: str) -> str:
    return ANSI.sub("", text or "")


def normalize_technique(value: str) -> str:
    text = (value or "").strip().lower()
    if "boolean" in text:
        return "boolean-blind"
    if "time" in text:
        return "time-blind"
    if "error" in text:
        return "error-based"
    if "union" in text:
        return "union"
    if "stacked" in text:
        return "stacked"
    if "inline" in text:
        return "inline"
    if "rlike" in text or "oracle" in text:
        return "other"
    return text.replace(" ", "-") or "other"


def parse_tool_output(output: str) -> List[Dict[str, str]]:
    """Parse the 'Parameter:' blocks printed by sqlmap and ghauri."""
    findings: List[Dict[str, str]] = []
    current: Optional[Dict[str, object]] = None
    for raw_line in strip_ansi(output).splitlines():
        line = raw_line.strip()
        match = PARAMETER.match(line)
        if match:
            current = {"parameter": match.group(1).strip(),
                       "place": match.group(2).strip().upper(),
                       "types": [], "payloads": []}
            findings.append(current)  # type: ignore[arg-type]
            continue
        if current is None:
            continue
        match = TYPE.match(line)
        if match:
            current["types"].append(match.group(1).strip())  # type: ignore[index,union-attr]
            continue
        match = PAYLOAD.match(line)
        if match:
            current["payloads"].append(match.group(1).strip())  # type: ignore[index,union-attr]

    flattened: List[Dict[str, str]] = []
    for item in findings:
        types = item.get("types") or []
        payloads = item.get("payloads") or []
        for index, name in enumerate(types):
            flattened.append({
                "parameter": item["parameter"],
                "place": item["place"],
                "type": name,
                "payload": payloads[index] if index < len(payloads) else (payloads[0] if payloads else ""),
            })
    return flattened


def is_clean(output: str) -> bool:
    text = strip_ansi(output).lower()
    return any(marker in text for marker in CLEAN)


def resolve_tool(tool: str) -> Optional[List[str]]:
    override = os.environ.get("SQLHOUND_" + tool.upper())
    if override:
        return [override]
    found = shutil.which(tool)
    if found:
        return [found]
    if tool == "sqlmap":
        vendor = os.path.join(ROOT, "vendor", "sqlmap", "sqlmap.py")
        if os.path.exists(vendor):
            return [sys.executable, vendor]
    return None


def raw_request(request: HttpRequest, cookies: Optional[Dict[str, str]] = None) -> str:
    parsed = urlsplit(request.url)
    target = parsed.path or "/"
    if parsed.query:
        target += "?" + parsed.query
    host = parsed.hostname or ""
    if parsed.port:
        host += ":%d" % parsed.port
    headers = dict(request.headers)
    jar: Dict[str, str] = dict(cookies or {})
    for chunk in (headers.get("Cookie") or "").split(";"):
        name, sep, value = chunk.strip().partition("=")
        if sep:
            jar[name.strip()] = value.strip()
    if jar:
        header_set(headers, "Cookie", "; ".join("%s=%s" % item for item in jar.items()))
    # ghauri assumes https for raw requests unless a same-host http Referer is
    # present; add one for http targets so it does not try https on port 80/8080
    if parsed.scheme == "http" and not any(name.lower() == "referer" for name in headers):
        headers["Referer"] = request.url

    lines = ["%s %s HTTP/1.1" % (request.method.upper(), target), "Host: " + host]
    for name, value in headers.items():
        if name.lower() in ("host", "content-length"):
            continue
        lines.append("%s: %s" % (name, value))
    body = request.body or ""
    if body:
        lines.append("Content-Length: %d" % len(body.encode("utf-8")))
    lines.append("")
    lines.append(body)
    return "\n".join(lines)


def command_for(tool: str, binary: Sequence[str], request_file: str, output_dir: str,
                params: Optional[Sequence[str]], timeout: int) -> List[str]:
    command = list(binary)
    if tool == "sqlmap":
        command += ["-r", request_file, "--batch", "--flush-session", "--time-sec=2",
                    "--level=1", "--risk=1", "--threads=1", "--technique=BEUST",
                    "--disable-coloring", "--output-dir", output_dir]
    else:
        command += ["-r", request_file, "--batch", "--flush-session", "--time-sec=2",
                    "--level=1", "--technique=BEST"]
    if params:
        command += ["-p", ",".join(params)]
    return command


def run_tool(tool: str, request: HttpRequest, timeout: int,
             params: Optional[Sequence[str]] = None,
             cookies: Optional[Dict[str, str]] = None) -> Dict:
    binary = resolve_tool(tool)
    result = {"name": tool, "available": bool(binary), "detected": False,
              "techniques": [], "findings": [], "seconds": 0.0,
              "command": [], "output_tail": "", "error": ""}
    if not binary:
        result["error"] = "%s not found on PATH" % tool
        return result

    with tempfile.TemporaryDirectory(prefix="sqlhound-meta-") as directory:
        request_file = os.path.join(directory, "request.txt")
        with open(request_file, "w", encoding="utf-8", newline="\n") as handle:
            handle.write(raw_request(request, cookies))
        command = command_for(tool, binary, request_file, directory, params, timeout)
        result["command"] = command
        started = time.time()
        try:
            proc = subprocess.run(command, capture_output=True, text=True,
                                  timeout=timeout, errors="replace")
            output = (proc.stdout or "") + "\n" + (proc.stderr or "")
        except subprocess.TimeoutExpired as exc:
            output = ""
            if isinstance(exc.stdout, str):
                output += exc.stdout
            if isinstance(exc.stderr, str):
                output += exc.stderr
            output += "\n[meta] %s timed out after %ss" % (tool, timeout)
            result["error"] = "timeout"
        except OSError as exc:
            result["error"] = str(exc)
            result["seconds"] = round(time.time() - started, 1)
            return result
        result["seconds"] = round(time.time() - started, 1)
        tail = strip_ansi(output)[-4000:]
        tail = re.sub(r"(?i)(cookie\s*:\s*)[^\n]+", r"\1[redacted]", tail)
        tail = re.sub(r"(?i)(session|token|phpsessid|jsessionid)=([^;\s&]+)",
                      r"\1=[redacted]", tail)
        result["output_tail"] = tail

    parsed = parse_tool_output(result["output_tail"])
    result["findings"] = parsed
    result["techniques"] = sorted({normalize_technique(item["type"]) for item in parsed})
    result["detected"] = bool(parsed) and not is_clean(result["output_tail"])
    if is_clean(result["output_tail"]):
        result["techniques"] = []
    return result


def _sqlhound_run(findings: Sequence[Finding], seconds: float) -> Dict:
    place = {"query": "GET", "form": "POST", "json": "JSON",
             "cookie": "COOKIE", "header": "HEADER"}
    rows = []
    for finding in findings:
        rows.append({
            "parameter": finding.point_name,
            "place": place.get(finding.point_kind, finding.point_kind.upper()),
            "type": finding.technique,
            "payload": finding.payload,
        })
    return {"name": "sqlhound", "available": True,
            "detected": bool(findings),
            "techniques": sorted({normalize_technique(row["type"]) for row in rows}),
            "findings": rows, "seconds": round(seconds, 1),
            "command": [], "output_tail": "", "error": ""}


def merge_runs(runs: Dict[str, Dict]) -> List[Dict]:
    merged: Dict[tuple, Dict] = {}
    for tool, run in runs.items():
        for finding in run.get("findings", []):
            family = normalize_technique(finding.get("type", ""))
            key = (finding.get("place", "").upper(),
                   str(finding.get("parameter", "")).lower(), family)
            entry = merged.setdefault(key, {
                "parameter": finding.get("parameter", ""),
                "place": finding.get("place", ""),
                "technique": family,
                "payload": finding.get("payload", ""),
                "sources": [],
            })
            if tool not in entry["sources"]:
                entry["sources"].append(tool)
    order = {"sqlhound": 0, "sqlmap": 1, "ghauri": 2}
    return sorted(merged.values(), key=lambda item: (
        order.get(item["sources"][0], 9), item["parameter"], item["technique"]))


def run_meta(request: HttpRequest, findings: Sequence[Finding], seconds: float = 0.0,
             tools: Sequence[str] = ("sqlmap", "ghauri"), timeout: int = 300,
             params: Optional[Sequence[str]] = None,
             cookies: Optional[Dict[str, str]] = None) -> Dict:
    runs = {"sqlhound": _sqlhound_run(findings, seconds)}
    for tool in tools:
        print("[meta] running %s ..." % tool)
        sys.stdout.flush()
        runs[tool] = run_tool(tool, request, timeout, params, cookies)

    merged = merge_runs(runs)
    counts = {"agreed": 0, "sqlhound_only": 0, "sqlmap_only": 0,
              "ghauri_only": 0, "other": 0}
    for entry in merged:
        sources = entry["sources"]
        if len(sources) > 1:
            counts["agreed"] += 1
        elif sources == ["sqlhound"]:
            counts["sqlhound_only"] += 1
        elif sources == ["sqlmap"]:
            counts["sqlmap_only"] += 1
        elif sources == ["ghauri"]:
            counts["ghauri_only"] += 1
        else:
            counts["other"] += 1

    for name, run in runs.items():
        state = ("%d technique(s)" % len(run["techniques"])) if run["detected"] else "clean"
        if run.get("error"):
            state = run["error"]
        print("[meta] %-8s %-16s %5.1fs  %s" % (name, state, run["seconds"],
                                                ", ".join(run["techniques"])))
        for entry in merged:
            if entry["sources"] == [name]:
                print("       only %s: %s %s (%s)" % (name, entry["place"],
                                                      entry["parameter"], entry["technique"]))
    print("[meta] merged %d finding(s): %d agreed, %d sqlhound-only, %d sqlmap-only, %d ghauri-only"
          % (len(merged), counts["agreed"], counts["sqlhound_only"],
             counts["sqlmap_only"], counts["ghauri_only"]))

    return {
        "target": request.url,
        "generated": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tools": runs,
        "merged": merged,
        "summary": counts,
    }


def write_meta(results: Sequence[Dict], path: str) -> str:
    directory = os.path.dirname(os.path.abspath(path))
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"runs": list(results)}, handle, indent=2)
    return path
