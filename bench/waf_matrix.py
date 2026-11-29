"""WAF matrix: real OWASP CRS plus documented-rule emulations."""
import json
import os
import sys
import time

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import wafemul
from sqlhound.core.client import Client
from sqlhound.core.request import injection_points, request_from_url, render
from sqlhound.detect.engine import Scanner
from sqlhound.payloads.adaptive import _CACHE

PROFILES = [
    ("direct", "http://127.0.0.1:8801", None),
    ("crs", "http://127.0.0.1:8088", "crs"),
    ("cloudflare-emul", "http://127.0.0.1:8089", "cloudflare"),
    ("imperva-emul", "http://127.0.0.1:8090", "imperva"),
]

ENDPOINTS = [
    ("/p/int?id=1", "GET", None),
    ("/p/str?name=phone", "GET", None),
    ("/p/dynamic?id=1", "GET", None),
    ("/p/json", "POST", {"id": 1}),
]

TEXTBOOK = ["1'", "1 UNION SELECT NULL,NULL", "1 AND SLEEP(1)", "1 AND 1=1"]


def blocked(response):
    text = response.text[:400].lower()
    return (response.status_code in (403, 406, 429, 503)
            or "request blocked" in text or "attention required" in text
            or "access denied" in text)


def block_rate(base, mode):
    request = request_from_url(base + "/p/int?id=1")
    point = injection_points(request)[0]
    hits = 0
    for payload in TEXTBOOK:
        rendered = render(request, point, payload)
        try:
            response = requests.request(rendered.method, rendered.url,
                                        headers=rendered.headers, data=rendered.body,
                                        timeout=10)
        except Exception:
            hits += 1
            continue
        if blocked(response):
            hits += 1
    return hits, len(TEXTBOOK)


def ensure_labapp():
    """Start the corpus app in-process if :8801 is not already serving."""
    try:
        requests.get("http://127.0.0.1:8801/__stats", timeout=2)
        return
    except requests.RequestException:
        pass
    from labapp import serve as serve_lab
    serve_lab(port=8801, host="127.0.0.1")
    print("started labapp on :8801")
    time.sleep(1)


def main():
    ensure_labapp()
    for port, profile in ((8089, "cloudflare"), (8090, "imperva")):
        wafemul.serve(port, profile)
    time.sleep(1)
    rows = []
    for name, base, mode in PROFILES:
        hits, total = block_rate(base, mode)
        _CACHE.clear()
        print("== %s textbook payloads blocked: %d/%d" % (name, hits, total))
        sys.stdout.flush()
        for path, method, data in ENDPOINTS:
            url = base + path
            headers = {}
            body = None
            if data is not None:
                body = json.dumps(data)
                headers["Content-Type"] = "application/json"
            request = request_from_url(url, method, data=body, headers=headers)
            client = Client(timeout=10, retries=0, rate=100, max_requests=3000)
            scanner = Scanner(client, techniques="BTEU", waf_mode="auto", dbms="sqlite",
                              stop_on_first=False, baseline_samples=3, delay=1)
            started = time.time()
            findings = scanner.scan(request)
            elapsed = round(time.time() - started, 1)
            plans = sorted({tuple(finding.evidence.get("mutation_plan") or ())
                            for finding in findings})
            row = {
                "profile": name, "base": base, "path": path,
                "textbook_blocked": "%d/%d" % (hits, total),
                "detected": bool(findings),
                "techniques": sorted({finding.technique for finding in findings}),
                "plans": [" + ".join(plan) if plan else "identity" for plan in plans],
                "requests": client.requests_made,
                "seconds": elapsed,
            }
            rows.append(row)
            print("  %-16s %-10s -> %-45s plan=%-22s %3d req %5.1fs" % (
                name, path, ",".join(row["techniques"]) or "clean",
                ";".join(row["plans"]) or "-", row["requests"], elapsed))
            sys.stdout.flush()
    with open(os.path.join(HERE, "results-waf.json"), "w", encoding="utf-8") as handle:
        json.dump({"rows": rows}, handle, indent=2)
    print("written results-waf.json")


if __name__ == "__main__":
    main()
