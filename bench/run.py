"""Benchmark runner: labelled corpus, per-parameter precision and recall."""
import argparse
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import labapp
from sqlhound.core.client import Client
from sqlhound.core.request import request_from_url
from sqlhound.detect.engine import Scanner

HERE = os.path.dirname(os.path.abspath(__file__))


def build_request(base, label):
    url = base + label["path"]
    if label.get("query"):
        url += "?" + label["query"]
    headers = dict(label.get("headers") or {})
    data = None
    method = label.get("method", "GET")
    if "json" in label:
        data = json.dumps(label["json"])
        headers["Content-Type"] = "application/json"
    elif "graphql" in label:
        data = json.dumps({"query": label["graphql"]})
        headers["Content-Type"] = "application/json"
    if label.get("cookie"):
        headers["Cookie"] = label["cookie"]
    return request_from_url(url, method, data=data, headers=headers)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag", default="run")
    parser.add_argument("--base", default="http://127.0.0.1:8801")
    parser.add_argument("--port", type=int, default=8801)
    parser.add_argument("--techniques", default="BTEU")
    parser.add_argument("--delay", type=float, default=1.0)
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--baseline-samples", type=int, default=3)
    parser.add_argument("--filter", default="")
    args = parser.parse_args()

    labels = json.load(open(os.path.join(HERE, "labels.json"), encoding="utf-8"))
    if args.filter:
        labels = [item for item in labels if args.filter in item["path"]]

    server = labapp.serve(args.port)
    client = Client(timeout=args.timeout, retries=0, rate=200, max_requests=6000)
    rows = []
    started = time.time()
    for label in labels:
        request = build_request(args.base, label)
        before = client.requests_made
        clock = time.time()
        scanner = Scanner(client, techniques=args.techniques, waf_mode="off", level=2,
                          stop_on_first=False, baseline_samples=args.baseline_samples,
                          delay=args.delay)
        findings = scanner.scan(request)
        elapsed = time.time() - clock
        found = {}
        for finding in findings:
            found.setdefault((finding.point_kind, finding.point_name), []).append(
                finding.technique)
        for param in label["params"]:
            key = (param["kind"], param["name"])
            techniques = sorted(set(found.get(key, [])))
            rows.append({
                "path": label["path"],
                "kind": param["kind"],
                "param": param["name"],
                "vulnerable": param["vulnerable"],
                "detected": bool(techniques),
                "techniques": techniques,
                "requests": client.requests_made - before,
                "seconds": round(elapsed, 2),
            })
            mark = "OK " if bool(techniques) == param["vulnerable"] else "BAD"
            print("%s %-16s %-8s %-10s -> %s %s" % (
                mark, label["path"], param["kind"], param["name"],
                ",".join(techniques) or "clean", "" if param["vulnerable"] else "(safe)"))

    tp = sum(1 for row in rows if row["vulnerable"] and row["detected"])
    fp = sum(1 for row in rows if not row["vulnerable"] and row["detected"])
    fn = sum(1 for row in rows if row["vulnerable"] and not row["detected"])
    tn = sum(1 for row in rows if not row["vulnerable"] and not row["detected"])
    precision = tp / float(tp + fp) if tp + fp else 1.0
    recall = tp / float(tp + fn) if tp + fn else 1.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    summary = {
        "tag": args.tag,
        "config": {"techniques": args.techniques, "delay": args.delay,
                   "timeout": args.timeout, "baseline_samples": args.baseline_samples},
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "f1": round(f1, 3),
        "requests": client.requests_made,
        "seconds": round(time.time() - started, 1),
        "rows": rows,
    }
    path = os.path.join(HERE, "results-%s.json" % args.tag)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    print("\nTP=%d FP=%d FN=%d TN=%d  precision=%.3f recall=%.3f f1=%.3f  %d requests in %.1fs"
          % (tp, fp, fn, tn, precision, recall, f1, client.requests_made,
             summary["seconds"]))
    print("written to %s" % path)
    server.shutdown()


if __name__ == "__main__":
    main()
