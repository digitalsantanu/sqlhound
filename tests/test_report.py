import json

from sqlhound.detect.models import Finding
from sqlhound.report import output


def make(technique="boolean-blind", url="http://h/p?id=1", name="id"):
    return Finding(url=url, method="GET", point_kind="query", point_name=name,
                   technique=technique, dbms="sqlite", confidence=0.95,
                   payload="1 AND 1=1", evidence={"pair": "and-eq/numeric"}, requests=42)


def test_report_shape_and_sarif(tmp_path):
    findings = [make(), make("union", "http://h/p?id=2")]
    report = output.build_report(findings, target="http://h", requests=42)
    assert report["summary"]["findings"] == 2
    assert report["findings"][0]["technique"]

    path = output.write_sarif(findings, str(tmp_path / "out.sarif"))
    sarif = json.loads(open(path, encoding="utf-8").read())
    assert sarif["version"] == "2.1.0"
    rule = sarif["runs"][0]["tool"]["driver"]["rules"][0]
    assert rule["id"] == "CWE-89"
    assert "89" in json.dumps(rule["properties"]["tags"])
    result = sarif["runs"][0]["results"][0]
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == "http://h/p?id=1"


def test_compare_new_fixed_still():
    old = output.build_report([make(), make("union", "http://h/a?id=1")])
    new = output.build_report([make("union", "http://h/a?id=1")])
    diff = output.compare(old, new)
    assert diff["summary"]["new"] == 0
    assert diff["summary"]["fixed"] == 1
    assert diff["summary"]["still_vulnerable"] == 1


def test_markdown_renders_without_crashing():
    text = output.to_markdown(output.build_report([make()]))
    assert "sqlhound" in text.lower()
    assert "boolean-blind" in text
