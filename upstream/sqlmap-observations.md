# sqlmap observations

No sqlmap code is changed here. sqlmap is GPLv2; a patch would have to be
offered under that license, and this environment cannot open or merge a PR.

## Reproduced results (sqlmap 1.10, local)

`bench/compare_sqlmap.py` runs:

    sqlmap -r request.txt --batch --level=1 --risk=1 --technique=BEUST \
      --time-sec=1 --threads=1

| endpoint | sqlmap result | requests |
|---|---|---|
| `/p/int?id=1` | UNION, boolean, error, time | 62 |
| `/p/str?name=phone` | UNION, boolean, error, time | 61 |
| `/p/like?q=ph` | UNION only | 115 |
| `/p/dynamic?id=1` | UNION only | 125 |
| five safe controls | clean | 10-108 each |

## Juice Shop

sqlmap did not detect `/rest/products/search?q=apple`; the log tail shows
repeated HTTP 500 responses to its payloads, while a single quote exposes
SQLite's error text. This is one data point on one target, not evidence of a
generic sqlmap bug: the target's error handling and the scanner's payload order
both matter.

## What would be worth discussing upstream

- Whether `--technique=BEUST` should try dialect-specific error probes
  before UNION on targets that 500 on UNION payloads (Juice Shop). This is a
  design question, not a defect.
- sqlmap has no SQLite time-blind payload that works without a SLEEP UDF; a
  recursive-CTE heavy query could be added, but that is a feature request, not a
  bug report.

What sqlmap does better and should stay the default after detection: data
extraction, tamper scripts, DBMS coverage, OS/file primitives. sqlhound does
not try to replace those.
