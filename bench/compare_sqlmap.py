"""Head-to-head: sqlhound vs sqlmap on the same labelled endpoints."""
import json
import os
import re
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import labapp

SQLMAP = os.path.join(ROOT, "vendor", "sqlmap", "sqlmap.py")
PORT = 8803
BASE = "http://127.0.0.1:%d" % PORT

TARGETS = [
    ("/p/int?id=1&Submit=Submit", True),
    ("/p/str?name=phone", True),
    ("/p/like?q=ph", True),
    ("/p/dynamic?id=1", True),
    ("/n/int?id=1", False),
    ("/n/echo?q=x", False),
    ("/n/error?id=1", False),
    ("/n/noisy?page=1", False),
    ("/n/like?q=ph", False),
]


def stats():
    with urllib.request.urlopen(BASE + "/__stats", timeout=5) as response:
        return json.loads(response.read().decode("utf-8"))


def reset():
    urllib.request.urlopen(BASE + "/__reset", timeout=5).read()


def parse(output):
    techniques = re.findall(r"Type: ([A-Za-z -]+)", output)
    vulnerable = ("is vulnerable" in output or "injection point" in output
                  or ("Parameter:" in output and techniques))
    return vulnerable, sorted(set(item.strip() for item in techniques))


def main():
    only = sys.argv[1] if len(sys.argv) > 1 else ""
    server = labapp.serve(PORT)
    rows = []
    for path, labelled in TARGETS:
        if only and only not in path:
            continue
        reset()
        command = [
            sys.executable, SQLMAP, "-u", BASE + path,
            "--batch", "--flush-session", "--time-sec=1", "--level=1", "--risk=1",
            "--threads=1", "--technique=BEUST", "--disable-coloring",
            "--output-dir", os.path.join(HERE, "sqlmap-out"),
        ]
        started = time.time()
        try:
            proc = subprocess.run(command, capture_output=True, text=True, timeout=420,
                                  cwd=ROOT, errors="replace")
            output = (proc.stdout or "") + (proc.stderr or "")
            timed_out = False
        except subprocess.TimeoutExpired as exc:
            output = ((exc.stdout or "") + (exc.stderr or "")) if isinstance(exc.stdout, str) else ""
            timed_out = True
        elapsed = time.time() - started
        logdir = os.path.join(HERE, "sqlmap-logs")
        os.makedirs(logdir, exist_ok=True)
        slug = path.replace("/", "_").replace("?", "_").replace("&", "_").replace("=", "-")
        with open(os.path.join(logdir, slug + ".txt"), "w", encoding="utf-8") as handle:
            handle.write(output)
        vulnerable, techniques = parse(output)
        if timed_out:
            vulnerable = False
        counted = stats()["total"]
        rows.append({
            "path": path, "vulnerable": labelled, "detected": bool(vulnerable),
            "techniques": techniques, "requests": counted,
            "seconds": round(elapsed, 1), "timed_out": timed_out,
        })
        mark = "OK " if bool(vulnerable) == labelled else "BAD"
        print("%s sqlmap %-28s -> %s %s (%d req, %.0fs)" % (
            mark, path, ",".join(techniques) or "clean", "" if labelled else "(safe)",
            counted, elapsed))
        sys.stdout.flush()

    tp = sum(1 for row in rows if row["vulnerable"] and row["detected"])
    fp = sum(1 for row in rows if not row["vulnerable"] and row["detected"])
    fn = sum(1 for row in rows if row["vulnerable"] and not row["detected"])
    tn = sum(1 for row in rows if not row["vulnerable"] and not row["detected"])
    precision = tp / float(tp + fp) if tp + fp else 1.0
    recall = tp / float(tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    summary = {
        "tool": "sqlmap",
        "version": subprocess.run([sys.executable, SQLMAP, "--version"], capture_output=True,
                                  text=True, cwd=ROOT).stdout.strip(),
        "config": {"level": 1, "risk": 1, "time_sec": 1, "threads": 1},
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 3), "recall": round(recall, 3), "f1": round(f1, 3),
        "requests": sum(row["requests"] for row in rows),
        "rows": rows,
    }
    with open(os.path.join(HERE, "results-sqlmap.json"), "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    print("\nsqlmap TP=%d FP=%d FN=%d TN=%d  precision=%.3f recall=%.3f f1=%.3f"
          % (tp, fp, fn, tn, precision, recall, f1))
    server.shutdown()


if __name__ == "__main__":
    main()
