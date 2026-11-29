"""DVWA and Juice Shop: sqlhound vs sqlmap on real deliberately vulnerable apps."""
import json
import os
import re
import subprocess
import sys
import time

import requests

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from sqlhound.core.client import Client
from sqlhound.core.request import HttpRequest
from sqlhound.detect.engine import Scanner

SQLMAP = os.path.join(ROOT, "vendor", "sqlmap", "sqlmap.py")
DVWA = "http://127.0.0.1:8080"
JUICE = "http://127.0.0.1:3001"


def dvwa_cookie():
    session = requests.Session()
    page = session.get(DVWA + "/login.php", timeout=15).text
    match = re.search(r"name='user_token' value='([^']+)'", page)
    token = match.group(1) if match else ""
    session.post(DVWA + "/login.php",
                 data={"username": "admin", "password": "password", "Login": "Login",
                       "user_token": token}, timeout=15)
    session.get(DVWA + "/security.php", timeout=15)
    session.post(DVWA + "/security.php", data={"security": "low", "seclev_submit": "Submit"},
                 timeout=15)
    cookies = "; ".join("%s=%s" % (key, value) for key, value in session.cookies.get_dict().items())
    return cookies


def run_sqlhound(url, headers, techniques="BTEU", delay=1.0, all_techniques=False):
    client = Client(timeout=10, retries=0, rate=100, max_requests=3000)
    scanner = Scanner(client, techniques=techniques, waf_mode="off",
                      stop_on_first=not all_techniques,
                      baseline_samples=3, delay=delay)
    started = time.time()
    findings = scanner.scan(HttpRequest("GET", url, dict(headers)))
    return {
        "detected": bool(findings),
        "techniques": sorted(set(finding.technique for finding in findings)),
        "requests": client.requests_made,
        "seconds": round(time.time() - started, 1),
    }


def run_sqlmap(url, extra, timeout=600):
    command = [sys.executable, SQLMAP, "-u", url, "--batch", "--flush-session",
               "--level=1", "--risk=1", "--threads=1", "--technique=BEUST",
               "--time-sec=2", "--disable-coloring", "--output-dir",
               os.path.join(HERE, "sqlmap-ext")] + extra
    started = time.time()
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout,
                              cwd=ROOT, errors="replace")
        output = (proc.stdout or "") + (proc.stderr or "")
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        output = ((exc.stdout or "") + (exc.stderr or "")) if isinstance(exc.stdout, str) else ""
        timed_out = True
    techniques = sorted(set(item.strip() for item in re.findall(r"Type: ([A-Za-z -]+)", output)))
    detected = ("is vulnerable" in output or "Parameter:" in output) and not timed_out
    return {"detected": bool(detected), "techniques": techniques, "timed_out": timed_out,
            "seconds": round(time.time() - started, 1), "tail": output[-400:]}


def main():
    cookie = dvwa_cookie()
    targets = [
        {"name": "DVWA /vulnerabilities/sqli/", "url": DVWA + "/vulnerabilities/sqli/?id=1&Submit=Submit",
         "headers": {"Cookie": cookie}, "sqlmap": ["--cookie", cookie, "--dbms=MySQL"]},
        {"name": "Juice Shop /rest/products/search", "url": JUICE + "/rest/products/search?q=apple",
         "headers": {}, "sqlmap": []},
    ]
    rows = []
    for target in targets:
        print("== %s" % target["name"])
        fast = run_sqlhound(target["url"], target["headers"], all_techniques=False)
        print("  sqlhound fast: %s %s %d req %.0fs" % (fast["detected"], fast["techniques"],
                                                       fast["requests"], fast["seconds"]))
        sys.stdout.flush()
        everything = run_sqlhound(target["url"], target["headers"], all_techniques=True)
        print("  sqlhound all:  %s %s %d req %.0fs" % (
            everything["detected"], everything["techniques"],
            everything["requests"], everything["seconds"]))
        sys.stdout.flush()
        mapped = run_sqlmap(target["url"], target["sqlmap"])
        print("  sqlmap:   %s %s %.0fs%s" % (mapped["detected"], mapped["techniques"],
                                            mapped["seconds"],
                                            " TIMEOUT" if mapped["timed_out"] else ""))
        sys.stdout.flush()
        rows.append({"target": target["name"], "sqlhound_fast": fast,
                     "sqlhound_all": everything, "sqlmap": mapped})
    with open(os.path.join(HERE, "results-external.json"), "w", encoding="utf-8") as handle:
        json.dump({"rows": rows}, handle, indent=2)
    print("written results-external.json")


if __name__ == "__main__":
    main()
