# sqlhound

**SQL injection detection with statistical confirmation and WAF-adaptive payload search.**

`sqlhound` is a detection-first SQL injection scanner. It combines four detection
techniques (error, boolean-blind, time-blind, UNION) with an explicit
false-positive model and a live mutation search that adapts payloads to the WAF
in front of the target. It reads URLs, raw HTTP requests, JSON bodies, cookies,
headers, OpenAPI/Swagger specs, GraphQL schemas and crawled HTML forms.

It is **not** an exploitation framework. It proves that a parameter is
injectable and then hands the finding to sqlmap or ghauri if you want data
extraction, shells or file access.

```
python -m pip install -e ".[dev]"
python demo/demo.py                       # local vulnerable app, end to end
sqlhound scan -u "https://target/item?id=1" --output report.json
```

---

## Why another SQLi scanner?

sqlmap is still the reference implementation for SQL injection *exploitation*,
and ghauri is a fast, focused blind injector. Both are excellent at what they
were built for. The gaps this project targets are on the **detection** side:

| Gap | sqlmap / ghauri behaviour | What sqlhound does instead |
|-----|---------------------------|----------------------------|
| Tamper selection | static `--tamper` scripts chosen by the operator | greedy search over composable, semantics-preserving mutations, scored against the live target |
| False positives | heuristic checks (string match, ratio, response time) | exact permutation test on latency, similarity separation on bodies, reflection-only-match suppression, repeat trials |
| Quote-blocking WAFs | most tampers still emit quotes | automatic quote-free literal fallback (`CHAR()` / `CHR()`) |
| WAF vs application error | usually treated as generic failures | block classifier (status, body signatures, length collapse) plus vendor fingerprinting |
| Input discovery | URL / request file / Burp log | OpenAPI and Swagger specs, GraphQL introspection, HTML form and link crawling |
| GraphQL arguments | not modelled | template injection points with JSON-aware escaping |
| CI integration | none built in | SARIF 2.1.0 with CWE-89 plus Markdown and a retest diff |

This is engineering composition, not new academic research. The statistical
layer and the adaptive mutation loop are the two parts that differ most from
the classic scanners.

---

## What is implemented (v0.1.0)

- **Techniques**: error-based, boolean-blind, time-blind, UNION, each with a
  confirmation rule (see below).
- **DBMS dialect layer**: SQLite, MySQL/MariaDB, MSSQL, PostgreSQL, Oracle and a
  generic fallback, with per-context payload templates (numeric, single-quote,
  double-quote).
- **WAF layer**: fingerprinting for 15 products (Cloudflare, AWS WAF, Akamai,
  Imperva, F5, Sucuri, ModSecurity, Wordfence, Barracuda, FortiWeb, Azure Front
  Door, Fastly, Citrix, DenyAll, ...) and a response classifier
  (`blocked`, `challenge`, `ok`, `timeout`, `error`).
- **13 composable mutations** applied in sequence, evaluated on the target, and
  cached per `(dialect, waf)` pair for the rest of the run.
- **Discovery**: OpenAPI 2/3 (JSON or YAML), GraphQL introspection, HTML crawl
  (forms and query links).
- **Reporting**: JSON, SARIF 2.1.0 (rule `CWE-89`), Markdown, and a retest
  comparison (new / fixed / still vulnerable).
- **CLI**: `scan`, `discover`, `retest`, `mutators`.
- **Chaining**: `--chain sqlmap|ghauri` prints an equivalent exploitation
  command; `--chain-run` executes it when the tool is installed.
- **43 tests** (`pytest -q`), no network access required.

### Not implemented

- data extraction, DB dumps, file read/write, OS shell, privilege escalation
- stacked queries, out-of-band (DNS/HTTP) exfiltration, second-order injection
- authenticated scanning workflows, session recording, scope files
- a benchmark against sqlmap on real-world targets (see *Honest limitations*)

---

## Quickstart

Requirements: Python 3.9+, `requests`. Optional: `PyYAML` for YAML specs.

```bash
python -m pip install -e ".[dev]"

# 1. local demo: a deliberately naive WAF + vulnerable app
python demo/demo.py

# 2. scan a URL
sqlhound scan -u "http://127.0.0.1:8765/product?id=1" --all-techniques

# 3. scan a raw request saved from a proxy
sqlhound scan -r request.txt --param id --output report.json

# 4. discover inputs from a spec, then scan them
sqlhound discover --openapi api.json --scan
sqlhound discover --graphql https://target/graphql --scan
sqlhound discover -u https://target/ --crawl --max-pages 20 --scan

# 5. CI artefacts
sqlhound scan -u "https://target/item?id=1" --sarif out.sarif --markdown out.md

# 6. retest after a fix (exit code 1 while anything is still injectable)
sqlhound retest before.json after.json
```

Useful flags: `--technique BEUT`, `--level 1..3`, `--risk 1..3`,
`--waf auto|off|force|<vendor>`, `--dbms auto|sqlite|mysql|...`, `--delay`,
`--timeout`, `--rate`, `--max-requests`, `--proxy`, `--insecure`, `--quiet`,
`--all-techniques` (keep going after the first confirmed technique).

---

## Demo: what it looks like

`demo/vulnapp.py` is a SQLite app with three injection points and a deliberately
naive regex WAF that blocks the textbook payloads:

```
1' OR '1'='1           -> 403 Blocked by WAF (rule: ')
1 UNION SELECT NULL    -> 403 Blocked by WAF (rule: union\s+select)
1 AND SLEEP(2)         -> 403 Blocked by WAF (rule: sleep\s*\()
```

`python demo/demo.py` then runs the real engine against the same endpoints.
Real excerpt from the last run:

```
[target] GET http://127.0.0.1:8765/product?id=1
  baseline: 200 92B 3ms, stability 1.000
WAF blocked 4/4 probes; searching mutations
mutation search: seeded with ws -> 0.50
mutation search: ws + fncomment -> 0.75
mutation plan: ws + fncomment (score 0.75)
  error-based confirmed (sqlite): 1)
  boolean blind confirmed (and-eq/numeric): 1/**/AND/**/1=1
  time blind confirmed (sleep-udf): 2.00s, p=0.0079
  union confirmed with 3 columns: 1 UNION SELECT NULL,NULL,CHAR(115,104,...)

[target] POST http://127.0.0.1:8765/api/order   (JSON body)
  error-based confirmed (sqlite): 1"
  ...

[target] POST http://127.0.0.1:8765/graphql    (from introspection)
  boolean blind confirmed (and-eq/numeric): 1/**/AND/**/1=1
  time blind confirmed (sleep-if): 1.98s, p=0.0079
  union confirmed with 2 columns: 1 UNION SELECT NULL,CHAR(...)

  11 findings, 395 requests, report written to demo/demo-report.json
```

Every reported payload above had to defeat the WAF first: whitespace became
`/**/`, `SLEEP(` became `SLEEP/**/(`, and string literals became `CHAR(...)`
because quotes are blocked. The quotes in the JSON body case are allowed by that
endpoint, so a plain double quote worked there.

---

## How detection works

Per injection point:

1. **Baseline**: three samples, similarity stability. Unstable points still get
   scanned, but the similarity thresholds tighten around the observed noise.
2. **WAF probes**: four payloads (`' AND '1'='1-- -`, ` AND 1=1`, ` UNION SELECT
   NULL`, ` AND SLEEP(0)`). If any are blocked, the mutation search runs; a
   fingerprint is recorded when a vendor signature matches.
3. **Adaptive mutation plan**: greedy search, two rounds, identity included.
   Score = fraction of probes that stop looking blocked, with a small cost
   penalty per mutation. The winning plan is applied to every later payload.
4. **Error-based**: error probes, DBMS signature match, then a confirmation
   probe built by appending `)`, `))` or `''` and requiring the same signature.
5. **Boolean-blind**: logic pairs (`AND 1=1` / `AND 1=2`, `OR`, string and
   numeric contexts), four samples per branch, then a *second, different* logic
   family must also separate. Bodies must be internally consistent, different
   across branches, and must not be explained by the payload reflecting into the
   response.
6. **Time-blind**: three samples per branch as a screen; if the effect is large
   but p > 0.05, five samples are taken. Reported only when the effect exceeds
   `0.65 * delay`, the exact permutation p-value is <= 0.05, and the delayed
   median is at least `baseline + 0.5 * delay`.
7. **UNION**: 1..6 columns, marker literal in the first and last column, quoted
   and quote-free encodings, confirmed only when the marker appears in the
   response and the baseline did not contain it.

### The statistics

- **Exact permutation test** on the difference of means, one-sided
  (`P(observed or larger | exchangeability)`), computed by enumeration for
  small samples: `(hits + 1) / (combinations + 1)`. With 5 vs 5 samples the
  smallest attainable p-value is 0.0079; with 3 vs 3 it is 0.095, which is why
  a large effect triggers a resample instead of a report.
- **Median-based effect size** in seconds, so a single slow outlier cannot
  manufacture a finding, plus an absolute floor tied to the requested delay.
- **Similarity separation** for boolean: `difflib.SequenceMatcher` over
  normalised bodies (whitespace collapsed, long hex/uuid tokens masked), with
  per-branch consistency and cross-branch difference both required.
- **Reflection suppression**: if the differing text is just the payload echoed
  back, the finding is discarded.

These rules trade sensitivity for precision: the scanner prefers to miss an
unstable target than to report a page that merely looks different.

---

## WAF-adaptive mutations

Instead of a fixed tamper list, payloads are transformed by composable,
semantics-preserving primitives:

| Mutation | Cost | Effect |
|---|---|---|
| `ws` | 1 | keywords separated by `/**/` instead of spaces |
| `tab` | 1 | whitespace replaced by tabs |
| `case` | 1 | mixed keyword casing |
| `like` | 1 | `=` comparisons rewritten as `LIKE` |
| `ge` | 1 | `=` comparisons rewritten as `>=` |
| `bools` | 1 | `1=1` / `1=2` rewritten as `TRUE` / `FALSE` |
| `paren` | 1 | numeric comparisons parenthesised |
| `concat` | 1 | `AND` / `OR` rewritten as `&&` / `||` |
| `hash` | 1 | trailing `-- -` comment becomes `#` (MySQL) |
| `block` | 1 | trailing comment becomes `/*` (MySQL) |
| `fncomment` | 1 | `SLEEP(` becomes `SLEEP/**/(` |
| `hex` | 2 | string literals become `0x...` (MySQL) |
| `inline` | 2 | keywords wrapped in `/*!...*/` (MySQL) |

The search is budgeted (120 requests), runs twice, and the result is cached per
`(dialect, waf)` so later points skip the probing cost. The demo output above
shows the search discovering `ws + fncomment` on its own; nobody hard-coded that
pair for that target.

---

## Discovery

- `--openapi spec.json|yaml`: resolves `$ref`, samples every parameter
  (query, path, header, body), builds one request per operation.
- `--graphql URL`: introspection query, then one template request per field
  argument. Numeric arguments use raw mode; string arguments use JSON-escaped
  mode so `"` in a payload cannot break the GraphQL document.
- `--crawl`: same-host forms and query links, bounded by `--max-pages`.

All three feed the same engine, so a GraphQL argument is tested exactly like a
query parameter, including WAF adaptation.

---

## Reports and CI

- `--output report.json`: machine-readable, includes technique, DBMS,
  confidence, payload, evidence (p-values, samples, baseline stability, WAF,
  mutation plan) and a summary block.
- `--sarif out.sarif`: SARIF 2.1.0, rule `CWE-89`, GitHub code-scanning ready.
- `--markdown out.md`: human summary.
- `sqlhound retest before.json after.json`: exit code 1 while anything is new or
  still vulnerable, 0 when everything is fixed. Findings are matched by
  scheme/host/path/point kind/point name, not by payload, so a technique change
  is still the same open issue.

Exit codes: `0` no findings, `1` findings (scan) or open issues (retest), `2`
usage/runtime error.

---

## Chaining to sqlmap / ghauri

Detection and exploitation are separate concerns. sqlhound prints a command
that reuses the confirmed injection point:

```bash
sqlhound scan -r request.txt --chain sqlmap
# [i] sqlmap -r request.txt -p id --batch --dbms=sqlite
```

`--chain-run` executes it when the binary is on `PATH`; otherwise it prints a
clear message and continues. No sqlmap or ghauri code is vendored: sqlmap is
GPLv2 (with commercial licensing options) and ghauri is MIT, so sqlhound stays
original code under MIT.

---

## Repository layout

```
sqlhound/
  cli.py                 command line entry points
  chain.py               sqlmap / ghauri command construction
  core/request.py        URL, raw request, JSON, cookie, header, path, template points
  core/client.py         HTTP client, retries, rate limit, request budget
  core/stats.py          permutation test, similarity, medians, MAD
  core/waf.py            vendor fingerprints + response classifier
  payloads/dialects.py   DBMS templates, literals, error signatures
  payloads/mutate.py     mutation primitives
  payloads/adaptive.py   greedy mutation search
  detect/engine.py       per-point pipeline and confirmation rules
  detect/models.py       Finding model
  discovery/             openapi.py, graphql.py, crawl.py
  report/output.py       JSON, SARIF, Markdown, retest diff
demo/                    vulnerable app, WAF, demo runner
tests/                   43 unit tests
```

---

## Testing

```
pytest -q
43 passed
```

The suite covers request parsing and rendering (including duplicate parameters,
JSON paths and both template modes), statistics (exact p-values, similarity),
WAF classification, dialect literals and payload builders, mutation plans,
report writers, discovery front-ends and the CLI. The demo is the integration
test: it starts a real server and runs the real engine against it.

---

## Honest limitations

- **The demo WAF is simulated.** It is a small regex blocklist, not Cloudflare
  or Imperva. The evasion results prove the mutation search works against the
  rules it is given; they do not prove a bypass of any specific commercial WAF.
- **No benchmark against sqlmap or ghauri.** No head-to-head numbers are claimed
  here. A fair benchmark needs a labelled corpus and controlled targets; that
  is future work, not a result.
- **Detection only.** No extraction, no shells, no OOB channels. sqlmap and
  ghauri remain the right tools after a finding.
- **Heuristics can still be wrong.** Statistical confirmation reduces false
  positives but cannot eliminate them on highly dynamic pages; time-blind
  detection is sensitive to network jitter and should be run with a suitable
  `--delay` and `--timeout`.
- **Coverage is bounded by the dialects and templates implemented.** Exotic
  DBMSs, unusual query contexts and second-order flows are out of scope.
- **Tested on Windows with Python 3.14.** The code targets 3.9+ and has no
  platform-specific logic, but other platforms are unverified.
- **No claim of being the number one repository of the week.** That is not
  something a project can assert about itself; what is claimed is what the demo
  and tests above actually show.

---

## Ethics and legal use

Use this only against systems you own or have explicit written permission to
test. Unauthorized scanning is illegal in most jurisdictions and harmful
regardless of intent. The default request budget and rate limit exist to keep
test runs gentle; do not remove them on production targets.

---

## License

MIT. See `LICENSE`.

sqlmap (GPLv2) and ghauri (MIT) inspired the detection model and the CLI
surface; no code from either project is included.
