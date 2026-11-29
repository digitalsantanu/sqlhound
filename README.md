<p align="center">
  <img src="docs/logo.svg" alt="sqlhound" width="470">
</p>

<p align="center">
  <img alt="tests" src="https://img.shields.io/badge/tests-64%20passed-2ea44f">
  <a href="https://github.com/digitalsantanu/sqlhound/actions/workflows/ci.yml"><img alt="ci"
    src="https://github.com/digitalsantanu/sqlhound/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/digitalsantanu/sqlhound/releases/tag/v0.1.0"><img alt="release"
    src="https://img.shields.io/badge/release-v0.1.0-f97316"></a>
  <img alt="python" src="https://img.shields.io/badge/python-3.9%2B-3776ab">
  <img alt="license" src="https://img.shields.io/badge/license-MIT-22c55e">
  <img alt="meta mode" src="https://img.shields.io/badge/meta-sqlmap%20%2B%20ghauri-f97316">
  <a href="https://digitalsantanu.github.io/sqlhound/"><img alt="live benchmarks"
    src="https://img.shields.io/badge/live-benchmarks-0ea5e9"></a>
</p>

<p align="center"><b>Detection-first SQL injection scanner with statistical confirmation,
WAF-adaptive payloads, and a meta mode that runs sqlmap and ghauri alongside it.</b></p>

`sqlhound` combines four detection techniques (error, boolean-blind, time-blind,
UNION) with an explicit false-positive model and a live mutation search that
adapts payloads to the WAF in front of the target. It reads URLs, raw HTTP
requests, JSON bodies, cookies, headers, OpenAPI/Swagger specs, GraphQL schemas
and crawled HTML forms.

Detection is its own engine, not a wrapper. `--meta` then runs sqlmap and
ghauri on the same request and merges the findings, so one command gives you
the fast confirmation and the mature scanners' extra techniques. Exploitation
still belongs to sqlmap/ghauri: `--chain` builds their commands.

```bash
python -m pip install -e ".[dev]"
python demo/demo.py                       # local vulnerable app, end to end

sqlhound scan -u "https://target/item?id=1" --output report.json
sqlhound scan -u "https://target/item?id=1" --meta --meta-json meta.json
```

Release wheel (v0.1.0, no clone):

```bash
pip install https://github.com/digitalsantanu/sqlhound/releases/download/v0.1.0/sqlhound-0.1.0-py3-none-any.whl
```

<p align="center"><img src="docs/meta-demo.png" width="680"
  alt="sqlhound meta mode running sqlhound, sqlmap and ghauri on DVWA"></p>

> Use this only on systems you own or have explicit written permission to test.
> `--meta` executes third-party scanners, so the same authorization covers them.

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

## Meta mode: sqlhound first, sqlmap and ghauri after

`--meta` runs three scanners on one request and merges the result:

1. **sqlhound** with its fast defaults: stop at the first confirmed technique,
   usually a handful of requests.
2. **sqlmap** at `--level=1 --risk=1 --technique=BEUST` with a 2 s time delay.
3. **ghauri** at `--level=1 --technique=BEST` with the same delay.

All three receive the same request, headers and session cookies. sqlhound's
loaded cookie jar is merged into the raw request the external tools get, so an
authenticated scan stays authenticated.

```bash
sqlhound scan -u "http://127.0.0.1:8080/vulnerabilities/sqli/?id=1" \
  --session-load bench/dvwa-session.json --param id \
  --meta --meta-json meta.json
```

Real run on DVWA/MySQL:

| scanner | techniques | time |
|---|---|---|
| sqlhound | error-based | 1.3 s |
| sqlmap | boolean, error, time, UNION | 8.6 s |
| ghauri | boolean, error, time | 11.4 s |
| **merged** | 4 findings: 3 agreed, 1 sqlmap-only | 21.3 s total |

`meta.json`:

```json
{"runs": [{
  "target": "...",
  "tools": {
    "sqlhound": {"detected": true, "techniques": ["error-based"]},
    "sqlmap":   {"detected": true, "techniques": ["boolean-blind", "error-based", "time-blind", "union"]},
    "ghauri":   {"detected": true, "techniques": ["boolean-blind", "error-based", "time-blind"]}
  },
  "merged": [{"place": "GET", "parameter": "id", "technique": "union",
              "sources": ["sqlmap"]}],
  "summary": {"agreed": 3, "sqlhound_only": 0, "sqlmap_only": 1, "ghauri_only": 0}
}]}
```

Disagreement is the point: a finding only one scanner confirms is printed as
`only sqlmap: GET id (union)`. Exit code is `1` if any of the three confirms
something, `0` otherwise.

Details that matter:

- `--meta-tools sqlmap,ghauri` selects the external scanners. Missing binaries
  are reported and skipped, never fatal.
- `--meta-timeout` (default 300 s) applies per tool.
- The external tools get conservative flags: no stacked queries, no extraction,
  no data dumping.
- `--all-techniques` makes sqlhound keep looking after its first confirmation;
  without it the fast phase stays fast.
- sqlhound remains MIT and original. Meta mode orchestrates binaries; it does
  not import sqlmap/ghauri source. Upstream notes live in `upstream/`.

```mermaid
flowchart LR
  A[URL / raw request / spec / crawl] --> B[injection points + level]
  B --> C[sqlhound: error, boolean, time, UNION]
  C --> D{WAF blocks probes?}
  D -- yes --> E[mutation search]
  D -- no --> F[statistical confirmation]
  E --> F
  F --> G[--meta: sqlmap + ghauri + merge]
  F --> H[--chain: exploit with either tool]
```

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
- **Meta mode**: `--meta` runs sqlhound, then sqlmap and ghauri, merges the
  findings, prints disagreements and writes `--meta-json`.
- **Authenticated scanning**: login flow with CSRF token refresh, cookie
  save/load, and cookie propagation into meta-mode tools.
- **Chaining**: `--chain sqlmap|ghauri` prints an equivalent exploitation
  command; `--chain-run` executes it when the tool is installed.
- **64 tests** (`pytest -q`), no network access required.
- **Measured benchmark**: a 22-parameter labelled corpus (8 injectable, 14 safe
  controls), head-to-head with sqlmap and ghauri, and a real OWASP CRS run in
  Docker (numbers and reproduction commands under *Benchmarks*).

### Not implemented

- data extraction, DB dumps, file read/write, OS shell, privilege escalation
- stacked queries, out-of-band (DNS/HTTP) exfiltration, second-order injection
- JavaScript-challenge solving: such pages are classified as `challenge`, not bypassed
- live validation against Cloudflare/Imperva (CRS is real; those two are emulated)
- merged upstream PRs: proposals are in `upstream/`, no PR could be opened here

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

Levels follow sqlmap's convention: level 1 tests query, form, path and template
points; level 2 also tests cookies and custom `X-*` headers; level 3 adds the
extra payload shapes. That is why a default DVWA scan is cheap: its session and
`security` cookies are not injection candidates until `--level 2`.

Authenticated targets:

```bash
sqlhound scan -u "http://target/account?id=1" \
  --login-url "http://target/login.php" \
  --login-data username=admin --login-data password=secret \
  --session-save session.json          # later: --session-load session.json
```

`--login-token-field` (default `user_token`) and `--login-token-regex` handle
CSRF tokens; the login POST carries the token and the session cookies are reused
for the scan.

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
`python bench/dashboard.py` renders every result file into
`bench/dashboard.html` (the same numbers as the tables below).

<p align="center"><img src="docs/dashboard.png" width="720"
  alt="sqlhound benchmark dashboard: corpus counts, sqlmap and WAF tables"></p>

Live page: <https://digitalsantanu.github.io/sqlhound/> (rendered from the same
result files; the screenshot above is a crop).

Environment: Windows 11, Python 3.14.5, sqlmap 1.10.11.91 from
`vendor/sqlmap`, Docker Desktop 29.6.1 (Linux containers).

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
| requests | 3,024 |
| wall time | 112.6 s |

Confirmed techniques: all four (error, boolean, time, UNION) on the numeric,
JSON, cookie, header and dynamic parameters; error + time + UNION on the string
context; error + UNION on LIKE; boolean + error + time on the GraphQL template
point. The CI run at `--delay 0.1` makes the same 3,024 requests in 45.6 s.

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

| endpoint | sqlhound (`--all-techniques`) | sqlmap |
|---|---|---|
| `/p/like?q=ph` | error + UNION, 49 req | UNION only, 115 req |
| `/p/dynamic?id=1` | error + boolean + time + UNION, 52 req | UNION only, 125 req |
| `/p/int?id=1` | four techniques, 52 req | four techniques, 62 req |

Those sqlhound costs are the evidence-first mode. The default stops at the first
confirmed technique and needs 9 requests on each of these three endpoints; the
table uses `--all-techniques` so the comparison against sqlmap, which always
tests every technique, is like for like. Timing was not normalised (local
loopback, one run per target), so request counts are the more meaningful cost
metric here.

### DVWA and Juice Shop

`python bench/compare_external.py` uses containers `vulnerables/web-dvwa`
(:8080) and `bkimminich/juice-shop` (:3001).

| target | sqlhound (default) | sqlhound `--all-techniques` | sqlmap |
|---|---|---|---|
| DVWA `/vulnerabilities/sqli/?id=1` (MySQL) | error, 142 req, 6 s | error + time + UNION, 203 req, 23 s | boolean + error + time + UNION, 9 s |
| Juice Shop `/rest/products/search?q=apple` (SQLite) | error, 9 req, 0 s | error, 85 req, 2 s | not detected (HTTP 500s), 6 s |

The default scan stops at the first confirmed technique, so DVWA costs 142
requests instead of 203 and stops before the 1-second sleep trials. The
`--all-techniques` column is the evidence-first mode: it keeps testing after a
finding and therefore pays for timing. Both modes cost more than sqlmap's 9 s
because sqlmap starts with cheaper checks and our timing trials are explicit
permutation tests rather than one delay comparison.

The Juice Shop row is the interesting one: sqlmap's payloads mostly ended in
500s, while SQLite's error text leaked enough to confirm with a single quote.

### Head-to-head with ghauri

`python bench/compare_ghauri.py` runs ghauri 1.4.3 (installed from its GitHub
repository, MIT) with `--batch --level 1 --time-sec 2 --technique BEST`.

| target | sqlhound | ghauri |
|---|---|---|
| lab `/p/int` (SQLite) | all four techniques, 52 req | not detected: ghauri has no SQLite backend, 33 s |
| DVWA (MySQL) | error (fast), error + time + UNION (all), 142 / 203 req | boolean + error + time, 12 s |

That SQLite row is not a win: ghauri simply does not claim SQLite support, so
the comparison is invalid there. On MySQL the two tools agree on error, boolean
and time; ghauri missed UNION on this target, sqlhound missed boolean in the
default (stop-on-first) mode. We did port ghauri's subquery timing shapes
(`(SELECT 1 FROM (SELECT SLEEP(n))a)` and `IF(1=1,SLEEP(n),0)` inside a
subquery) into the MySQL time pairs. They are exercised by the unit tests and
by a direct DVWA timing scan, which now confirms
`1' AND IF(1=1,SLEEP(2),0)-- -` in 26 requests.

That scan exposed a real bug: timing templates only substituted the value, not
the surrounding quote, so time-blind detection silently failed on any
single-quoted context. Templates now carry `{q}` and the engine screens each
context with every time pair before paying for the permutation trials.

### Meta mode: three scanners, merged

`--meta` was measured on the SQLite lab and on authenticated DVWA/MySQL. Each
row is one run of `sqlhound scan --meta`; the external tools return their own
technique names, normalised for merging.

| target | sqlhound | sqlmap | ghauri | merged |
|---|---|---|---|---|
| lab `/p/int` (SQLite) | error, 0.8 s | boolean + error + time + UNION, 4.5 s | clean (no SQLite backend), 1.1 s | 4 findings: 1 agreed, 3 sqlmap-only |
| DVWA `/vulnerabilities/sqli/` (MySQL) | error, 1.3 s | boolean + error + time + UNION, 8.6 s | boolean + error + time, 11.4 s | 4 findings: 3 agreed, 1 sqlmap-only (UNION) |

The sqlhound phase is fast because it stops at the first confirmed technique;
`--all-techniques` would keep testing and usually closes the sqlmap-only gap.
The merged set is not a request total: sqlmap and ghauri run with their own
budgets after sqlhound finishes. On the lab, ghauri contributes nothing because
SQLite is not one of its backends; that is a capability difference, not a
detection result.

The same run is the check that meta mode really combines the tools: on DVWA,
sqlhound alone reported error-based, sqlmap added UNION, ghauri agreed on
boolean/error/time, and the merged output named the source of each finding.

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
(189 requests on CRS); later endpoints reuse the cached `(dialect, waf)` plan
(85, 77 and 77 requests). The emulated profiles cost 193 for the first scan and
85-89 afterwards.

### CRS rule attribution, paranoia levels 1-4

`python bench/crs_attribution.py` restarts the CRS container once per paranoia
level, sends 20 payloads with a unique `_r` marker, then reads the JSON audit
log (the image already enables `MODSEC_AUDIT_LOG=/dev/stdout`) and maps each
transaction URI to its `ruleId` messages. This is evidence, not inference: the
status and the rule IDs come from the same request.

| paranoia | blocked | distinct rule IDs | payloads that still passed |
|---|---|---|---|
| 1 | 17/20 | 7 | `1'`, `1"`, `1 AND TRUE` |
| 2 | 17/20 | 24 | same three |
| 3 | 17/20 | 22 | same three |
| 4 | 17/20 | 20 | same three |

Raising paranoia adds rules (24 distinct IDs at PL2 versus 7 at PL1, including
942130/942180/942200/942330/942361/942362/942370/942390/942400/942410/942480)
but does not change the three payloads that pass. The quote alone is matched by
942330 at PL4, yet the response was a backend 500, not a 403: a matching rule
and a blocked request are different facts, which is why the script records both.

Representative attributions at PL1:

| payload | triggering CRS rules |
|---|---|
| `1 AND 1=1` | 942100 (libinjection), 942130 (boolean-based attack) |
| `1 OR 1=1` | 942100, 942130 |
| `1 UNION SELECT NULL,NULL` | 942100, 942190 (code execution/information gathering) |
| `1 AND SLEEP(1)` | 942100, 942160 (sleep/benchmark blind tests) |
| `1 AND EXTRACTVALUE(1,1)` | 942100, 942151 (SQL function name) |
| `1 AND 1=1#` | 942100, 942130 |

The remaining IDs in the logs (920350, 932350, 933161, 920273) come from generic
protocol/header rules, not from the SQLi family; they are kept in
`bench/results-crs.json` but not credited as SQLi detections.

This explains the matrix result: `bools` uses `AND TRUE`, and `TRUE` is one of
the three forms that pass at every paranoia level. The mutation loop did not
find a magic comment; it found the one boolean literal CRS does not score.

### Rule-level mutation analysis

`python bench/rule_mining.py` parses the 68 `SecRule` entries in
`vendor/coreruleset/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf`: 53 are
plain regexes that Python can compile, 15 are `@detectSQLi` (libinjection) or
unparsed. It then applies each mutation plan to five probes and counts how many
of the 53 regexes still match the raw string.

| plan | regex rules matched | rules from identity that no longer match |
|---|---|---|
| identity | 18 | - |
| `ws` | 15 | 942190, 942300, 942360, 942362, 942390 |
| `fncomment` | 18 | 942160, 942300 |
| `ws + fncomment` | 14 | 942160, 942190, 942300, 942360, 942362, 942390 |
| `bools` | 17 | 942390 |

Caveat: CRS transforms payloads (URL decode, comment removal, case folding) and
uses libinjection, which this script does not model. A regex that does not match
the raw string may still match after transformations, and 15 rules cannot be
tested at all. The table is a map of which signatures a mutation family touches,
not a bypass claim; the PL1-4 attribution above is the end-to-end check.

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

Releasing: the v0.1.0 wheel and sdist are attached to the GitHub release. The
PyPI workflow is manual (`workflow_dispatch`) until a trusted publisher is
configured on PyPI; tag pushes no longer fail on a missing publisher.

---

## Chaining to sqlmap / ghauri

Detection and exploitation are separate concerns. sqlhound prints a command
that reuses the confirmed injection point:

```bash
sqlhound scan -r request.txt --chain sqlmap
# [i] sqlmap -r request.txt -p id --batch --dbms=sqlite
```

`--chain-run` executes it when the binary is on `PATH`; otherwise it prints a
clear message and continues. `--chain` is the single-tool path for exploitation;
`--meta` is the detection path: it runs all three scanners and merges what they
confirm, without extracting data.

No sqlmap or ghauri code is vendored: sqlmap is GPLv2 (with commercial licensing
options) and ghauri is MIT, so sqlhound stays original code under MIT.

---

## Repository layout

```
sqlhound/
  cli.py                 command line entry points
  chain.py               sqlmap / ghauri command construction
  meta.py                run sqlmap + ghauri, parse and merge findings
  core/request.py        URL, raw request, JSON, cookie, header, path, template points
  core/client.py         HTTP client, retries, rate limit, request budget
  core/session.py        login flows, CSRF token extraction, cookie save/load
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
bench/                   labelled corpus, sqlmap/ghauri head-to-head, WAF matrix,
                         CRS paranoia attribution, rule mining, CI gate
bench/dashboard.py       renders bench/dashboard.html from the result files
docs/                    logo, meta-mode screenshot, benchmark dashboard
upstream/                ghauri SQLite proposal and sqlmap observations (no PRs)
tests/                   64 unit tests
.github/workflows/       CI (tests + corpus gate) and tagged PyPI release
```

---

## Testing

```
pytest -q
64 passed
```

The suite covers request parsing and rendering (including duplicate parameters,
JSON paths and both template modes), statistics (exact p-values, similarity),
WAF classification (including the DVWA false-positive regressions), dialect
literals and payload builders, mutation plans, report writers, discovery
front-ends, meta-mode parsing/merging and the CLI. The demo is the integration
test: it starts a real server and runs the real engine against it.

The benchmark scripts are integration tests too, and they need no network:

```bash
python bench/run.py --tag final        # labelled corpus, 113 s at --delay 1
python bench/check.py                  # CI gate: fixed matrix at --delay 0.1, 45 s
python bench/compare_sqlmap.py         # head-to-head, needs vendor/sqlmap
python bench/compare_ghauri.py         # needs ghauri on PATH
python bench/compare_external.py       # needs the DVWA and Juice Shop containers
python bench/waf_matrix.py             # needs the CRS container and :8801
python bench/crs_attribution.py        # CRS PL1-4, restarts the container
python bench/rule_mining.py            # parses vendor/coreruleset, no network
python bench/dashboard.py              # renders bench/dashboard.html
```

`.github/workflows/ci.yml` runs `pytest -q`, then `python bench/check.py` on
Python 3.9 and 3.12, so a detection or count regression fails the build.

---

## Honest limitations

- **WAF coverage is split.** Real-rule behaviour is measured against OWASP
  ModSecurity CRS in Docker (see *Benchmarks*). Cloudflare and Imperva rows are
  regex emulations of documented signatures, not the vendors' engines; the demo
  WAF is a naive blocklist. None of this proves a bypass of a specific
  commercial product.
- **The benchmark is small and local.** Twenty-two synthetic parameters plus two
  deliberately vulnerable apps, with sqlmap at `--level=1 --risk=1` and a 1-2 s
  delay. It is evidence, not a claim about the whole web. ghauri was run only on
  its supported DBMS (MySQL via DVWA); it has no SQLite backend, so its lab
  result says nothing about detection quality.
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
