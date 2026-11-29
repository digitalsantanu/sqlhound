"""Build bench/dashboard.html from the committed results JSON files."""
import json
import os
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "dashboard.html")


def load(name, default=None):
    path = os.path.join(HERE, name)
    if not os.path.exists(path):
        return default
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def table(headers, rows, cls=""):
    head = "".join("<th>%s</th>" % h for h in headers)
    body = "".join("<tr>" + "".join("<td>%s</td>" % cell for cell in row) + "</tr>"
                   for row in rows)
    return "<table class='%s'><thead><tr>%s</tr></thead><tbody>%s</tbody></table>" % (
        cls, head, body)


def techniques(items):
    return ", ".join(items) if items else "none"


def main():
    corpus = load("results-final.json", {})
    sqlmap = load("results-sqlmap.json", {})
    external = load("results-external.json", {"rows": []})
    waf = load("results-waf.json", {"rows": []})
    crs = load("results-crs.json", {"profiles": {}})
    mining = load("results-rule-mining.json", {})
    ghauri = load("results-ghauri.json", {"rows": []})

    cards = []
    if corpus:
        cards.append((corpus.get("tp", 0), "true positives"))
        cards.append((corpus.get("fp", 0), "false positives"))
        cards.append((corpus.get("fn", 0), "false negatives"))
        cards.append((corpus.get("tn", 0), "true negatives"))
    card_html = "".join("<div class='card'><b>%s</b><span>%s</span></div>" % (value, label)
                        for value, label in cards)
    corpus_line = ""
    if corpus:
        corpus_line = ("%s requests, %.1f s at delay %s; precision %.3f, recall %.3f."
                       % (corpus.get("requests"), corpus.get("seconds", 0),
                          corpus.get("config", {}).get("delay"), corpus.get("precision", 0),
                          corpus.get("recall", 0)))

    corpus_rows = [(row.get("path", ""), row.get("param", ""), row.get("kind", ""),
                    "vulnerable" if row.get("vulnerable") else "safe",
                    techniques(row.get("techniques")), row.get("requests"))
                   for row in corpus.get("rows", [])]
    sqlmap_rows = [(row.get("path", ""), techniques(row.get("techniques")),
                    row.get("requests"), "%.1f" % row.get("seconds", 0))
                   for row in sqlmap.get("rows", [])]
    external_rows = []
    for row in external.get("rows", []):
        fast = row.get("sqlhound_fast", {})
        allm = row.get("sqlhound_all", {})
        slow = row.get("sqlmap", {})
        external_rows.append((
            row.get("target", ""),
            "%s (%s req, %.0f s)" % (techniques(fast.get("techniques")),
                                     fast.get("requests"), fast.get("seconds", 0)),
            "%s (%s req, %.0f s)" % (techniques(allm.get("techniques")),
                                     allm.get("requests"), allm.get("seconds", 0)),
            "%s (%s req, %.0f s)" % (techniques(slow.get("techniques")),
                                     slow.get("requests"), slow.get("seconds", 0)),
        ))
    waf_rows = []
    for row in waf.get("rows", []):
        waf_rows.append((row.get("profile"), row.get("path"), row.get("textbook_blocked"),
                         techniques(row.get("techniques")), ", ".join(row.get("plans", [])),
                         row.get("requests")))
    crs_rows = []
    for level in sorted(crs.get("profiles", {}), key=int):
        entry = crs["profiles"][level]
        passed = [row["payload"] for row in entry.get("payloads", []) if not row.get("blocked")]
        crs_rows.append((level, "%s/%s" % (entry.get("blocked"), entry.get("total")),
                         ", ".join(passed)))
    plans = mining.get("plans", {})
    mining_rows = [(name, entry.get("matched"), ", ".join(entry.get("evaded", [])) or "-")
                   for name, entry in plans.items()]
    ghauri_rows = []
    for row in ghauri.get("rows", []):
        entry = row.get("ghauri", {})
        ghauri_rows.append((row.get("target"), str(entry.get("detected")),
                            techniques(entry.get("techniques")),
                            "%.0f" % entry.get("seconds", 0)))

    html = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>sqlhound benchmarks</title>
<style>
:root { color-scheme: light dark; --line: #d7dbe0; --muted: #5b6472; --bg: #ffffff; --fg: #16181c; --soft: #f4f6f8; }
@media (prefers-color-scheme: dark) {
  :root { --line: #333a44; --muted: #9aa4b2; --bg: #14171b; --fg: #e8eaed; --soft: #1c2127; }
}
body { margin: 0 auto; max-width: 1080px; padding: 28px 20px 60px; background: var(--bg);
  color: var(--fg); font: 15px/1.5 -apple-system, "Segoe UI", Roboto, sans-serif; }
h1 { font-size: 26px; margin: 0 0 4px; }
h2 { font-size: 18px; margin: 34px 0 10px; padding-bottom: 6px; border-bottom: 1px solid var(--line); }
p { margin: 6px 0; color: var(--muted); }
.cards { display: flex; gap: 12px; flex-wrap: wrap; margin: 14px 0; }
.card { background: var(--soft); border: 1px solid var(--line); border-radius: 10px;
  padding: 12px 18px; min-width: 110px; }
.card b { display: block; font-size: 24px; }
.card span { color: var(--muted); font-size: 12px; text-transform: uppercase; letter-spacing: .04em; }
table { border-collapse: collapse; width: 100%; margin: 8px 0 4px; font-size: 13px; }
th, td { border: 1px solid var(--line); padding: 6px 8px; text-align: left; vertical-align: top; }
th { background: var(--soft); font-weight: 600; }
code { font: 12px ui-monospace, Consolas, monospace; background: var(--soft); padding: 1px 4px; border-radius: 4px; }
.foot { margin-top: 34px; padding-top: 12px; border-top: 1px solid var(--line); font-size: 12px; color: var(--muted); }
</style></head><body>
<h1>sqlhound benchmark dashboard</h1>
<p>Generated %s from <code>bench/results-*.json</code>. Every number comes from a local run; nothing is estimated.</p>
<div class="cards">%s</div>
<p>%s</p>

<h2>Labelled corpus (SQLite, 22 parameters)</h2>
%s

<h2>Head-to-head with sqlmap</h2>
<p>sqlmap 1.10 on nine endpoints at <code>--level=1 --risk=1</code>. Request counts are the meaningful cost metric on loopback.</p>
%s

<h2>DVWA / Juice Shop</h2>
%s

<h2>WAF matrix (real CRS + emulations)</h2>
<p>CRS is the real OWASP ModSecurity rule set; Cloudflare and Imperva rows are regex emulations, not the vendors' engines.</p>
%s

<h2>CRS paranoia attribution (20 payloads)</h2>
%s

<h2>Rule-level mutation analysis</h2>
<p>%s regex rules parsed, %s <code>@detectSQLi</code>/unparsed; identity matches %s. Matched counts are raw-regex matches, not blocks.</p>
%s

<h2>ghauri</h2>
%s

<div class="foot">Honest scope: local lab, synthetic corpus, one run per profile unless a matrix was rerun. ghauri has no SQLite backend; the CRS paranoia table shows matched rules and status codes, not a guarantee about any commercial WAF.<br>
Source and scanner: <a href="https://github.com/digitalsantanu/sqlhound">github.com/digitalsantanu/sqlhound</a> · MIT</div>
</body></html>"""
    values = [
        datetime.now().strftime("%Y-%m-%d %H:%M"),
        card_html,
        corpus_line,
        table(["path", "parameter", "kind", "label", "techniques", "requests"], corpus_rows),
        table(["path", "techniques", "requests", "seconds"], sqlmap_rows),
        table(["target", "sqlhound default", "sqlhound --all-techniques", "sqlmap"], external_rows),
        table(["profile", "path", "textbook blocked", "techniques", "plan", "requests"], waf_rows),
        table(["paranoia", "blocked", "payloads still passing"], crs_rows),
        mining.get("regex_rules", 0), mining.get("detectsqli_or_unsupported", 0),
        mining.get("identity_matches", 0),
        table(["plan", "regex rules matched", "identity rules evaded"], mining_rows),
        table(["target", "detected", "techniques", "seconds"], ghauri_rows),
    ]
    for value in values:
        html = html.replace("%s", str(value), 1)
    with open(OUT, "w", encoding="utf-8") as handle:
        handle.write(html)
    pages = os.path.join(HERE, "..", "docs", "index.html")
    with open(pages, "w", encoding="utf-8") as handle:
        handle.write(html)
    print("written", os.path.relpath(OUT, os.path.dirname(HERE)), "and docs/index.html")


if __name__ == "__main__":
    main()
