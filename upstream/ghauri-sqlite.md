# ghauri feature request: SQLite backend

Status: proposal, tested locally against ghauri 1.4.3. No upstream PR was opened
(no GitHub credentials in this environment).

## Reproduction

    python bench/labapp.py --port 8801
    ghauri -u "http://127.0.0.1:8801/p/int?id=1" --batch --level 1 --time-sec 2 \
      --technique BEST --flush-session

Observed (full log in `bench/ghauri-logs/127_0_0_1_8801_p_int_id_1.txt`):

    [WARNING] GET parameter 'id' does not seem to be injectable
    [CRITICAL] all tested parameters do not appear to be injectable.

The same endpoint is injectable (numeric SQLite context, four techniques
confirmed by sqlhound and by sqlmap with a SQLite build). ghauri's payload
tables cover MySQL, Microsoft SQL Server, PostgreSQL and Oracle; there is no
SQLite class, so the result is expected rather than a detection failure.

## Suggested implementation

1. Error fingerprints: `unrecognized token`, `near "...": syntax error`,
   `no such column`, `no such function`.
2. Boolean pairs: `AND 1=1` / `AND 1=2`, `' AND '1'='1` / `' AND '1'='2`,
   `AND (SELECT 1)=1` / `AND (SELECT 1)=2`.
3. UNION: `UNION SELECT NULL,...` with a marker string literal, trying
   `CHAR()` when quotes are filtered.
4. Time: SQLite usually has no `SLEEP()`. A recursive CTE is portable:
   `AND CASE WHEN 1=1 THEN (SELECT count(*) FROM (WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x+1 FROM c WHERE x<3000000) SELECT x FROM c)) ELSE 0 END`
   with the `1=2` control. Scale the row count with the requested delay.
5. Error-based confirmation can stay minimal: SQLite reports type errors rather
   than leaking data, so boolean/UNION/time carry the detection.
6. Acceptance test: the `bench/labapp.py` corpus has 8 injectable and 14 safe
   parameters; expect 8/8 detected and 0 false positives.

License: ghauri is MIT, so this can be contributed under the same terms.
