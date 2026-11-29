"""Mine the OWASP CRS SQLi rule set and measure which regexes a plan evades.

Approximation: CRS pipes payloads through transformations and also uses
libinjection (@detectSQLi), which a Python regex cannot model. This only says
whether a raw regex matches the raw payload string; it is evidence for which
rules a mutation family avoids, not a bypass claim.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from sqlhound.payloads.dialects import get_dialect
from sqlhound.payloads.mutate import apply_plan

RULES = os.path.join(ROOT, "vendor", "coreruleset", "rules",
                     "REQUEST-942-APPLICATION-ATTACK-SQLI.conf")

PROBES = [
    "1' AND '1'='1",
    "1 AND 1=1",
    "1 UNION SELECT NULL",
    "1 AND SLEEP(2)",
    "1 OR 1=1",
]

PLANS = [
    (),
    ("ws",),
    ("tab",),
    ("case",),
    ("like",),
    ("ge",),
    ("bools",),
    ("paren",),
    ("concat",),
    ("hash",),
    ("block",),
    ("fncomment",),
    ("hex",),
    ("inline",),
    ("ws", "fncomment"),
    ("bools", "case"),
    ("ws", "bools"),
]


def split_operator(line):
    """Return (operator, pattern, actions) for a single-line SecRule."""
    start = line.find('"@')
    if start < 0:
        return None
    index = start + 1
    quote = -1
    while index < len(line):
        char = line[index]
        if char == "\\":
            index += 2
            continue
        if char == '"':
            quote = index
            break
        index += 1
    if quote < 0:
        return None
    operator_text = line[start + 1:quote]
    parts = operator_text.split(None, 1)
    operator = parts[0]
    pattern = parts[1] if len(parts) > 1 else ""
    return operator, pattern, line[quote + 1:]


def parse_rules(path):
    rules = []
    logical = []
    buffer = ""
    with open(path, "r", encoding="utf-8", errors="replace") as handle:
        for raw in handle:
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith("#"):
                continue
            buffer = (buffer + " " + line.strip()) if buffer else line.strip()
            if buffer.endswith("\\"):
                buffer = buffer[:-1]
                continue
            logical.append(buffer)
            buffer = ""
    for line in logical:
            if not line.startswith("SecRule "):
                continue
            split = split_operator(line)
            if not split:
                continue
            operator, pattern, actions = split
            found_id = re.search(r"id:(\d+)", actions)
            if not found_id:
                continue
            message = re.search(r"msg:'((?:[^'\\]|\\.)*)'", actions)
            level = re.search(r"tag:'paranoia-level/(\d)'", actions)
            rules.append({
                "id": found_id.group(1),
                "operator": operator,
                "pattern": pattern,
                "msg": (message.group(1) if message else "")[:160],
                "paranoia": int(level.group(1)) if level else 0,
            })
    return rules


def compile_rule(rule):
    if rule["operator"] not in ("@rx", "@contains"):
        return None
    pattern = rule["pattern"]
    if rule["operator"] == "@contains":
        return re.compile(re.escape(pattern), re.I)
    try:
        return re.compile(pattern, re.I)
    except re.error:
        return None


def main():
    rules = parse_rules(RULES)
    compiled = []
    unsupported = 0
    for rule in rules:
        if rule["operator"] == "@detectSQLi":
            unsupported += 1
            continue
        regex = compile_rule(rule)
        if regex is None:
            unsupported += 1
            continue
        compiled.append((rule, regex))
    dialect = get_dialect("sqlite")
    results = {}
    for plan in PLANS:
        name = " + ".join(plan) if plan else "identity"
        matched = []
        for rule, regex in compiled:
            for probe in PROBES:
                try:
                    payload = apply_plan(probe, plan, dialect)
                except KeyError:
                    payload = probe
                if regex.search(payload):
                    matched.append(rule["id"])
                    break
        results[name] = {"matched": len(matched), "rules": matched}
    base = set(results["identity"]["rules"])
    for name, entry in results.items():
        entry["evaded"] = sorted(base - set(entry["rules"]))
    summary = {
        "rules_file": os.path.relpath(RULES, ROOT),
        "rules_total": len(rules),
        "regex_rules": len(compiled),
        "detectsqli_or_unsupported": unsupported,
        "identity_matches": len(base),
        "plans": results,
    }
    with open(os.path.join(HERE, "results-rule-mining.json"), "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
    print("rules=%d regex=%d detectSQLi/unparsed=%d identity matches=%d" % (
        len(rules), len(compiled), unsupported, len(base)))
    for name, entry in results.items():
        print("%-22s match %2d  evaded %2d" % (name, entry["matched"], len(entry["evaded"])))
    print("written results-rule-mining.json")


if __name__ == "__main__":
    main()
