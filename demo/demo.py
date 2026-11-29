"""End-to-end demo: naive WAF blocks textbook payloads, sqlhound still finds SQLi."""
from __future__ import annotations

import json
import os
import sys

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import vulnapp  # noqa: E402
from sqlhound.core.client import Client  # noqa: E402
from sqlhound.core.request import HttpRequest, injection_points  # noqa: E402
from sqlhound.detect.engine import Scanner  # noqa: E402
from sqlhound.discovery import graphql as graphql_discovery  # noqa: E402
from sqlhound.report import output as report_output  # noqa: E402

BASE = "http://127.0.0.1:8765"


def main() -> int:
    server = vulnapp.start()
    try:
        print("== 1. textbook payloads against the WAF ==")
        for payload in ("1 AND 1=1", "1' OR '1'='1", "1 UNION SELECT 1", "1 AND SLEEP(2)"):
            response = requests.get(BASE + "/product", params={"id": payload}, timeout=5)
            print("  %-24s -> %d %s" % (payload, response.status_code, response.text[:48]))

        print("")
        print("== 2. sqlhound scan ==")
        client = Client(rate=25, timeout=15, max_requests=3000)
        scanner = Scanner(client, techniques="BTEU", waf_mode="auto", stop_on_first=False,
                          delay=2, log=print)

        targets = [
            HttpRequest("GET", BASE + "/product?id=1"),
            HttpRequest("POST", BASE + "/api/order", {"Content-Type": "application/json"},
                        json.dumps({"id": 1})),
        ]
        findings = []
        for request in targets:
            print("[target] %s" % request.summary())
            findings.extend(scanner.scan(request, injection_points(request)))

        print("")
        print("== 2b. GraphQL introspection -> template requests ==")
        schema = graphql_discovery.fetch_schema(client, BASE + "/graphql")
        discovered = graphql_discovery.requests_from_schema(schema, BASE + "/graphql") if schema else []
        print("  introspection: %s, %d request(s)" % ("ok" if schema else "failed", len(discovered)))
        for request in discovered[:1]:
            print("  query: %s" % (request.body or "")[:110])
            findings.extend(scanner.scan(request, injection_points(request)))

        print("")
        print("== 3. results ==")
        for finding in findings:
            print("  %s  payload=%s" % (finding.line(), finding.payload))

        report = report_output.build_report(findings, target=BASE, requests=client.requests_made)
        here = os.path.dirname(os.path.abspath(__file__))
        report_output.write_json(report, os.path.join(here, "demo-report.json"))
        report_output.write_sarif(findings, os.path.join(here, "demo-report.sarif"))
        print("")
        print("  %d findings, %d requests, report written to demo/demo-report.json"
              % (len(findings), client.requests_made))
        return 0 if findings else 1
    finally:
        server.shutdown()


if __name__ == "__main__":
    raise SystemExit(main())
