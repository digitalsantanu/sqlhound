import json

from sqlhound import cli


def test_mutators_lists_all_primitives(capsys):
    assert cli.main(["mutators"]) == 0
    out = capsys.readouterr().out
    for name in ("ws", "fncomment", "like", "hex", "inline"):
        assert name in out
    assert "cost" in out


def _finding(point_name: str) -> dict:
    return {
        "technique": "union",
        "url": "http://h/p?id=1",
        "point_kind": "query",
        "point_name": point_name,
        "dbms": "sqlite",
        "confidence": 0.9,
        "payload": "1 UNION SELECT NULL",
        "evidence": {},
        "fingerprint": "fp-" + point_name,
    }


def test_retest_detects_fixed_and_still(tmp_path, capsys):
    before = tmp_path / "before.json"
    after = tmp_path / "after.json"
    before.write_text(json.dumps({"findings": [_finding("id"), _finding("q")]}), encoding="utf-8")
    after.write_text(json.dumps({"findings": [_finding("q")]}), encoding="utf-8")
    assert cli.main(["retest", str(before), str(after), "--output", str(tmp_path / "diff.json")]) == 1
    out = capsys.readouterr().out
    assert "new: 0" in out and "fixed: 1" in out and "still vulnerable: 1" in out
    diff = json.loads((tmp_path / "diff.json").read_text(encoding="utf-8"))
    assert diff["summary"] == {"new": 0, "fixed": 1, "still_vulnerable": 1}


def test_retest_clean_exit_code(tmp_path, capsys):
    empty = tmp_path / "empty.json"
    empty.write_text(json.dumps({"findings": []}), encoding="utf-8")
    assert cli.main(["retest", str(empty), str(empty)]) == 0
    assert "new: 0" in capsys.readouterr().out
