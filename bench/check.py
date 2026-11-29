"""CI gate: run the labelled corpus and compare it with bench/expected.json."""
import argparse
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)


def key(row):
    return "%s|%s|%s" % (row["path"], row["kind"], row["param"])


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--delay", default="0.1")
    parser.add_argument("--timeout", default="6")
    parser.add_argument("--tag", default="ci")
    parser.add_argument("--strict-techniques", action="store_true",
                        help="also fail when the confirmed technique set drifts")
    args = parser.parse_args()

    expected = json.load(open(os.path.join(HERE, "expected.json"), encoding="utf-8"))
    command = [sys.executable, os.path.join(HERE, "run.py"), "--tag", args.tag,
               "--delay", args.delay, "--timeout", args.timeout]
    completed = subprocess.run(command, cwd=ROOT)
    if completed.returncode != 0:
        print("FAIL: corpus runner exited %d" % completed.returncode)
        return 1
    actual = json.load(open(os.path.join(HERE, "results-%s.json" % args.tag), encoding="utf-8"))

    by_key = {key(row): row for row in actual["rows"]}
    failures = []
    drift = []
    for want in expected["params"]:
        got = by_key.get(key(want))
        if got is None:
            failures.append("missing parameter %s" % key(want))
            continue
        if bool(got["detected"]) != bool(want["vulnerable"]):
            failures.append("%s: detected=%s, labelled vulnerable=%s" % (
                key(want), got["detected"], want["vulnerable"]))
        want_techniques = set(want["techniques"])
        got_techniques = set(got["techniques"])
        if got_techniques != want_techniques:
            drift.append("%s: %s -> %s" % (key(want), ",".join(sorted(want_techniques)) or "none",
                                           ",".join(sorted(got_techniques)) or "none"))

    for field in ("tp", "fp", "fn", "tn"):
        if actual[field] != expected["counts"][field]:
            failures.append("count %s: %d != %d" % (field, actual[field], expected["counts"][field]))

    total = len(expected["params"])
    print("\n== gate: %d parameters, detected %d/%d" % (
        total, sum(1 for row in actual["rows"] if row["detected"]),
        sum(1 for row in actual["rows"] if row["vulnerable"])))
    if drift:
        print("technique drift (%d):" % len(drift))
        for line in drift:
            print("  " + line)
    if failures:
        print("FAIL (%d):" % len(failures))
        for line in failures:
            print("  " + line)
        return 1
    if args.strict_techniques and drift:
        print("FAIL: technique drift under --strict-techniques")
        return 1
    print("PASS: detection and counts match expected.json")
    return 0


if __name__ == "__main__":
    sys.exit(main())
