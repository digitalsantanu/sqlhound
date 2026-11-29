"""ghauri head-to-head: SQLite lab corpus (expect: unsupported DBMS) and DVWA/MySQL."""
import json
import os
import re
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from bench.compare_external import dvwa_cookie  # noqa: E402  (path set below)

sys.path.insert(0, HERE)

LOG_DIR = os.path.join(HERE, "ghauri-logs")


def run_ghauri(url, extra, timeout=600):
    os.makedirs(LOG_DIR, exist_ok=True)
    slug = re.sub(r"[^A-Za-z0-9]+", "_", url.split("://", 1)[-1])[:80]
    log_path = os.path.join(LOG_DIR, slug + ".txt")
    command = ["ghauri", "-u", url, "--batch", "--flush-session", "--level", "1",
               "--time-sec", "2", "--technique", "BEST"] + extra
    started = time.time()
    try:
        proc = subprocess.run(command, capture_output=True, text=True, timeout=timeout,
                              errors="replace")
        output = (proc.stdout or "") + (proc.stderr or "")
        timed_out = False
    except subprocess.TimeoutExpired as exc:
        output = ((exc.stdout or "") + (exc.stderr or "")) if isinstance(exc.stdout, str) else ""
        timed_out = True
    with open(log_path, "w", encoding="utf-8") as handle:
        handle.write(output)
    techniques = sorted(set(item.strip() for item in re.findall(r"Type: ([A-Za-z -]+)", output)))
    detected = ("is vulnerable" in output or "Parameter:" in output) and not timed_out
    return {"detected": bool(detected), "techniques": techniques, "timed_out": timed_out,
            "seconds": round(time.time() - started, 1), "log": os.path.relpath(log_path, ROOT),
            "tail": output[-300:]}


def main():
    rows = []
    cookie = dvwa_cookie()
    targets = [
        {"name": "lab /p/int (SQLite)", "url": "http://127.0.0.1:8801/p/int?id=1",
         "extra": []},
        {"name": "DVWA /vulnerabilities/sqli/ (MySQL)",
         "url": "http://127.0.0.1:8080/vulnerabilities/sqli/?id=1&Submit=Submit",
         "extra": ["--cookie", cookie, "--dbms", "MySQL"]},
    ]
    for target in targets:
        print("== %s" % target["name"])
        sys.stdout.flush()
        result = run_ghauri(target["url"], target["extra"])
        print("  ghauri: %s %s %.0fs%s" % (result["detected"], result["techniques"],
                                          result["seconds"],
                                          " TIMEOUT" if result["timed_out"] else ""))
        sys.stdout.flush()
        rows.append({"target": target["name"], "ghauri": result})
    with open(os.path.join(HERE, "results-ghauri.json"), "w", encoding="utf-8") as handle:
        json.dump({"rows": rows}, handle, indent=2)
    print("written results-ghauri.json")


if __name__ == "__main__":
    main()
