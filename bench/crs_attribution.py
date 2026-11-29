"""Attribute CRS blocks to rule IDs, at paranoia levels 1-4."""
import json
import os
import re
import subprocess
import sys
import time
from datetime import datetime, timezone

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
BASE = "http://127.0.0.1:8088"
NETWORK = "labnet"
IMAGE = "owasp/modsecurity-crs:nginx"
BACKEND = "http://labapp:8801"

PAYLOADS = [
    "1'",
    "1\"",
    "1 AND TRUE",
    "1 AND 1=1",
    "1 AND 1=2",
    "1' AND '1'='1",
    "1' AND '1'='2",
    "1 AND 2>1",
    "1 AND SLEEP(1)",
    "1 AND SLEEP/**/(1)",
    "1 AND (SELECT 1 FROM (SELECT SLEEP(1))x)",
    "1 UNION SELECT NULL,NULL",
    "1 UNION ALL SELECT NULL,NULL",
    "1 UNION/**/SELECT/**/NULL,NULL",
    "1 UNION SELECT 1,2,3",
    "-1 UNION SELECT 1,2,3",
    "1' UNION SELECT NULL,NULL-- -",
    "1 AND EXTRACTVALUE(1,1)",
    "1 AND 1=1#",
    "1 OR 1=1",
]


def docker(*args):
    proc = subprocess.run(["docker"] + list(args), capture_output=True, text=True,
                          encoding="utf-8", errors="replace", timeout=120)
    return proc.returncode, (proc.stdout or "") + (proc.stderr or "")


def restart_crs(paranoia):
    docker("rm", "-f", "crs")
    code, output = docker(
        "run", "-d", "--rm", "--name", "crs", "--network", NETWORK, "-p", "8088:8080",
        "-e", "BACKEND=" + BACKEND, "-e", "PARANOIA=%d" % paranoia,
        "-e", "ANOMALY_INBOUND=5", IMAGE)
    if code != 0:
        raise SystemExit("docker run failed: " + output[-400:])
    deadline = time.time() + 90
    while time.time() < deadline:
        try:
            if requests.get(BASE + "/p/int?id=1", timeout=3).status_code == 200:
                return
        except requests.RequestException:
            pass
        time.sleep(2)
    raise SystemExit("CRS did not become ready at paranoia %d" % paranoia)


def _collect_rules(node, found):
    if isinstance(node, dict):
        rule_id = node.get("ruleId") or node.get("rule_id")
        if rule_id:
            found.setdefault(str(rule_id), node.get("message") or node.get("msg") or "")
        for value in node.values():
            _collect_rules(value, found)
    elif isinstance(node, list):
        for value in node:
            _collect_rules(value, found)


def rules_for(marker, since):
    code, output = docker("logs", "crs", "--since", since)
    if code != 0:
        return [], 0
    for line in output.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        transaction = entry.get("transaction") or {}
        uri = ((transaction.get("request") or {}).get("uri") or "")
        if marker not in uri:
            continue
        found = {}
        _collect_rules(transaction.get("messages") or [], found)
        score = 0
        for message in transaction.get("messages") or []:
            match = re.search(r"Total Score: (\d+)", str(message.get("message") or ""))
            if match:
                score = int(match.group(1))
        rules = [{"id": rule_id, "msg": message} for rule_id, message in found.items()
                 if rule_id != "949110"]
        return rules, score
    return [], 0


def main():
    results = {}
    for paranoia in (1, 2, 3, 4):
        print("== paranoia %d" % paranoia)
        sys.stdout.flush()
        restart_crs(paranoia)
        rows = []
        blocked = 0
        for index, payload in enumerate(PAYLOADS):
            since = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            marker = "_r=%d" % index
            try:
                response = requests.get(BASE + "/p/int", params={"id": payload, "_r": index},
                                        timeout=15)
                status = response.status_code
            except requests.RequestException as exc:
                status = 0
            time.sleep(0.3)
            rules, score = rules_for(marker, since)
            is_blocked = status in (403, 406, 429, 503) or any(
                rule["id"] == "949110" for rule in rules)
            if is_blocked:
                blocked += 1
            rows.append({"payload": payload, "status": status, "blocked": is_blocked,
                         "score": score,
                         "rules": [rule for rule in rules if rule["id"] != "949110"][:6]})
            print("  %-46s %3d %s" % (payload[:46], status,
                                      ",".join(rule["id"] for rule in rules[:4])))
            sys.stdout.flush()
        results[str(paranoia)] = {"blocked": blocked, "total": len(PAYLOADS), "payloads": rows}
    with open(os.path.join(HERE, "results-crs.json"), "w", encoding="utf-8") as handle:
        json.dump({"profiles": results}, handle, indent=2)
    print("written results-crs.json")


if __name__ == "__main__":
    main()
