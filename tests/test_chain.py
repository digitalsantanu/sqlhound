import sys

from sqlhound.chain import build_command
from sqlhound.detect.models import Finding


def _finding(kind="query"):
    return Finding(url="http://h/p?id=1", method="GET", point_kind=kind, point_name="id",
                   technique="error-based", dbms="sqlite", confidence=0.9,
                   payload="1'", evidence={})


def test_ghauri_command_omits_unsupported_flags(monkeypatch):
    monkeypatch.setattr("sqlhound.chain.shutil.which", lambda name: "C:/bin/" + name)
    command = build_command("ghauri", _finding())
    assert command and "--risk" not in command
    assert command[command.index("--technique") + 1] == "BEST"


def test_sqlmap_command_keeps_risk_and_stacked(monkeypatch):
    monkeypatch.setattr("sqlhound.chain.shutil.which", lambda name: "C:/bin/" + name)
    command = build_command("sqlmap", _finding())
    assert "--risk" in command
    assert command[command.index("--technique") + 1] == "BEUSTQ"


def test_chain_refuses_unsupported_point_kinds(monkeypatch):
    monkeypatch.setattr("sqlhound.chain.shutil.which", lambda name: "C:/bin/" + name)
    assert build_command("sqlmap", _finding("cookie")) is None
