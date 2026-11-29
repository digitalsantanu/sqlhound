from sqlhound.meta import (is_clean, merge_runs, normalize_technique,
                           parse_tool_output, raw_request)
from sqlhound.core.request import HttpRequest

SQLMAP_SAMPLE = """
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 1=1
    Type: time-based blind
    Title: MySQL >= 5.0.12 AND time-based blind (query SLEEP)
    Payload: id=1 AND SLEEP(5)
Parameter: q (GET)
    Type: UNION query
    Payload: q=x UNION SELECT NULL
"""

CLEAN_SAMPLE = """
[CRITICAL] all tested parameters do not appear to be injectable.
"""


def test_parse_sqlmap_blocks():
    rows = parse_tool_output(SQLMAP_SAMPLE)
    assert [(row["parameter"], row["type"]) for row in rows] == [
        ("id", "boolean-based blind"),
        ("id", "time-based blind"),
        ("q", "UNION query"),
    ]
    assert normalize_technique(rows[0]["type"]) == "boolean-blind"
    assert normalize_technique(rows[1]["type"]) == "time-blind"
    assert normalize_technique(rows[2]["type"]) == "union"


def test_clean_output_detected_as_clean():
    assert parse_tool_output(CLEAN_SAMPLE) == []
    assert is_clean(CLEAN_SAMPLE)
    assert not is_clean(SQLMAP_SAMPLE)


def test_merge_marks_agreement_and_single_source():
    runs = {
        "sqlhound": {"findings": [
            {"parameter": "id", "place": "GET", "type": "error-based", "payload": "1'"},
        ]},
        "sqlmap": {"findings": [
            {"parameter": "id", "place": "GET", "type": "error-based", "payload": "1'"},
            {"parameter": "id", "place": "GET", "type": "time-based blind", "payload": "1 AND SLEEP(2)"},
        ]},
        "ghauri": {"findings": []},
    }
    merged = merge_runs(runs)
    assert len(merged) == 2
    assert merged[0]["sources"] == ["sqlhound", "sqlmap"]
    assert merged[1]["sources"] == ["sqlmap"]


def test_raw_request_has_host_and_body():
    request = HttpRequest("POST", "http://example.test:8080/a?b=1",
                          {"Content-Type": "application/x-www-form-urlencoded",
                           "Content-Length": "99"}, "x=1")
    raw = raw_request(request)
    assert raw.startswith("POST /a?b=1 HTTP/1.1\nHost: example.test:8080")
    assert "Content-Length: 3" in raw
    assert raw.endswith("x=1")
