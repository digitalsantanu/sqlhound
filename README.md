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
- **48 tests** (`pytest -q`), no network access required.
- **Measured benchmark**: a 22-parameter labelled corpus (8 injectable, 14 safe
  controls), head-to-head with sqlmap, and a real OWASP CRS run in Docker
  (numbers and reproduction commands under *Benchmarks*).

### Not implemented

- data extraction, DB dumps, file read/write, OS shell, privilege escalation
- stacked queries, out-of-band (DNS/HTTP) exfiltration, second-order injection
- authenticated scanning workflows, session recording, scope files
- a ghauri head-to-head (only command construction is implemented)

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

## Benchmarks

Everything in this section was run on the machine described below, from the
scripts in `bench/`, with the raw output committed next to them. The corpus,
the WAF and the vulnerable apps are local; no external host was touched.

Environment: Windows 11, Python 3.14.5, sqlmap 1.9.x from `vendor/sqlmap`,
Docker Desktop 29.6.1 (Linux containers).

### Labelled corpus

`bench/labapp.py` exposes 22 labelled parameters over SQLite and
`bench/labels.json` is the ground truth:

- eight injectable parameters: numeric query, single-quote string, LIKE, JSON
  body, cookie, custom header, dynamic page, GraphQL template argument;
- fourteen safe controls chosen as classic false-positive traps: parameterized
  numeric/string/JSON/GraphQL, reflection-only echo, 500-on-bad-input, random
  token + counter, random-length filler, random 0-50 ms latency, permanent 404.

Run: `python bench/run.py --tag final` (starts the corpus app on :8801).

| metric | value |
|---|---|
| TP / FP / FN / TN | 8 / 0 / 0 / 14 |
| precision / recall / F1 | 1.000 / 1.000 / 1.000 |
| requests | 2,760 |
| wall time | 73.8 s |

Confirmed techniques: all four (error, boolean, time, UNION) on the numeric,
JSON, cookie, header and dynamic parameters; error + UNION on the string and
LIKE contexts; boolean + error + time on the GraphQL template point.

The first full run (`bench/results-before.json`) scored recall 0.750 and
precision 0.857. It exposed four gaps: a UNION marker reflected by an echo page
(counted as injection; fixed with a payload-echo guard), custom `X-*` headers
missing from the injection-point allowlist (fixed), a harness bug that sent the
GraphQL body without the injection sentinel (fixed in `bench/`), and the
dynamic-page boolean miss described below.

### Head-to-head with sqlmap

`python bench/compare_sqlmap.py` runs the real `vendor/sqlmap/sqlmap.py` with
`--batch --level=1 --risk=1 --technique=BEUST --time-sec=1` and a fresh session
per target, against nine of the same endpoints (four injectable, five safe).

| tool | TP | FP | FN | TN | precision | recall |
|---|---|---|---|---|---|---|
| sqlhound | 4 | 0 | 0 | 5 | 1.000 | 1.000 |
| sqlmap | 4 | 0 | 0 | 5 | 1.000 | 1.000 |

Both tools find every injectable parameter and stay clean on the controls. The
differences are in cost and in which technique fires:

| endpoint | sqlhound | sqlmap |
|---|---|---|
| `/p/like?q=ph` | error + UNION, 53 req | UNION only, 115 req |
| `/p/dynamic?id=1` | error + boolean + time + UNION, 48 req | UNION only, 125 req |
| `/p/int?id=1` | four techniques, 48 req | four techniques, 62 req |

Timing was not normalised (local loopback, one run per target), so request
counts are the more meaningful cost metric here.

### DVWA and Juice Shop

`python bench/compare_external.py` uses containers `vulnerables/web-dvwa`
(:8080) and `bkimminich/juice-shop` (:3001).

| target | sqlhound | sqlmap |
|---|---|---|
| DVWA `/vulnerabilities/sqli/?id=1` (MySQL) | error + UNION, 463 req, 13 s | boolean + error + time + UNION, 10 s |
| Juice Shop `/rest/products/search?q=apple` (SQLite) | error-based, 89 req, 3 s | not detected (40 x HTTP 500), 5 s |

The DVWA row is a real trade-off: the scanner runs every technique when asked
(the same behaviour as `--all-techniques`), which costs delayed requests;
sqlmap stops earlier. The Juice Shop row is the interesting one: sqlmap's
payloads mostly ended in 500s, while SQLite's error text leaked enough to
confirm with a single quote.

### Real WAF: OWASP ModSecurity CRS

`python bench/waf_matrix.py` runs the corpus app in a container, puts
`owasp/modsecurity-crs:nginx` (paranoia level 1, inbound anomaly threshold 5) in
front of it on :8088, and sends four textbook probes before scanning:
`1'`, `1 UNION SELECT NULL,NULL`, `1 AND SLEEP(1)`, `1 AND 1=1`.

| profile | textbook blocked | techniques still confirmed | plan chosen |
|---|---|---|---|
| direct (control) | 0/4 | boolean, error, time, UNION | identity |
| OWASP CRS (real rules) | 3/4 | boolean, error | `bools` |
| Cloudflare (emulated) | 3/4 | boolean, error, time | `ws + fncomment` |
| Imperva (emulated) | 3/4 | boolean, error, time | `ws + fncomment` |

Reading the CRS row: the lone quote passes the CRS rules, so error-based still
works; `1 AND 1=1` is blocked, but the search discovers `bools` (`1 AND TRUE`)
and boolean-blind is confirmed on all four endpoints. UNION and time-based were
not confirmed: every union shape tried and `SLEEP/**/(0)` returned 403. That is
the honest result - the mutation loop found the bypasses that exist at PL1 and
did not manufacture one that does not.

The Cloudflare and Imperva rows come from `bench/wafemul.py`, a regex proxy
that mirrors publicly documented signature families (keyword pairing,
sleep/benchmark, tautology, quote+logic). It is **not** the vendors' engines,
and those rows are labelled as emulation, not as a bypass of the commercial
products. With that caveat, the loop found a two-mutation combination
(`ws + fncomment`) that keeps `SLEEP` working through the emulated rules while
UNION stays blocked.

The matrix passes the known backend (`sqlite`) so dialect-specific mutations
such as `bools` are eligible. First scan through a WAF pays the plan search
(193 requests on CRS); later endpoints reuse the cached `(dialect, waf)` plan
(81-89 requests).

### Boolean detection on dynamic pages

`/p/dynamic` changes on every request: random 12-char token, incrementing
counter, `time.time()` clock. Before this work, two true-branch responses were
0.94 similar, below the 0.97 intra-branch floor, so boolean comparison gave up.
The parameter was still reported by error/time/UNION, but a page whose only
visible difference is boolean would have been a miss.

The fix, in `detect/engine.py`, samples the baseline three times and detects
which value classes vary between samples:

```python
digits_vary, tokens_vary = _volatile_runs(baseline_texts)
```

Digit runs and long alphanumeric tokens are then replaced with `<DYN>` in every
baseline and trial response before similarity and length are computed. On a
page flagged volatile the intra-branch floor rises from 0.97 to 0.995, so a
page with random filler (`/n/noisy`) cannot pass by chance while a real boolean
branch must be identical after masking.

Measured effect on the corpus: `/p/dynamic` went from three techniques to all
four (boolean confirmed with `1 AND 1=1` / `1 AND 1=2`). An early version of
the masking produced one false positive on `/n/noisy`; the stricter per-class
rule and 0.995 floor removed it, and the final run is 0 FP.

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
bench/                   labelled corpus, sqlmap head-to-head, WAF matrix, emulations
tests/                   48 unit tests
```

---

## Testing

```
pytest -q
48 passed
```

The suite covers request parsing and rendering (including duplicate parameters,
JSON paths and both template modes), statistics (exact p-values, similarity),
WAF classification, dialect literals and payload builders, mutation plans,
report writers, discovery front-ends and the CLI. The demo is the integration
test: it starts a real server and runs the real engine against it.

The benchmark scripts are integration tests too, and they need no network:

```bash
python bench/run.py --tag final        # labelled corpus, 74 s
python bench/compare_sqlmap.py         # head-to-head, needs vendor/sqlmap
python bench/compare_external.py       # needs the DVWA and Juice Shop containers
python bench/waf_matrix.py             # needs the CRS container and :8801
```

---

## Honest limitations

- **WAF coverage is split.** Real-rule behaviour is measured against OWASP
  ModSecurity CRS in Docker (see *Benchmarks*). Cloudflare and Imperva rows are
  regex emulations of documented signatures, not the vendors' engines; the demo
  WAF is a naive blocklist. None of this proves a bypass of a specific
  commercial product.
- **The benchmark is small and local.** Twenty-two synthetic parameters plus two
  deliberately vulnerable apps, with sqlmap at `--level=1 --risk=1` and a 1-2 s
  delay. It is evidence, not a claim about the whole web. ghauri was not run.
- **Detection only.** No extraction, no shells, no OOB channels. sqlmap and
  ghauri remain the right tools after a finding.
- **Heuristics can still be wrong.** Dynamic pages are handled by masking
  counters, tokens and clocks; a page that changes *structure* on every request
  can still degrade. Time-blind detection is sensitive to network jitter and
  should be run with a suitable `--delay` and `--timeout`.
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
