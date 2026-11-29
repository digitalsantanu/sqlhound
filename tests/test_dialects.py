import pytest

from sqlhound.payloads.dialects import (
    DBMS_ERRORS, MySQL, PostgreSQL, SQLite, dialect_names, get_dialect, match_dbms,
)


@pytest.mark.parametrize("text,expected", [
    ("You have an error in your SQL syntax; check the manual that corresponds to your MySQL server", "mysql"),
    ('unrecognized token: "\'"', "sqlite"),
    ('near ")": syntax error', "sqlite"),
    ('ERROR: syntax error at or near "\'"', "postgresql"),
    ("Unclosed quotation mark after the character string", "mssql"),
    ("ORA-01756: quoted string not properly terminated", "oracle"),
])
def test_match_dbms(text, expected):
    assert expected in match_dbms(text)


def test_boolean_pairs_are_fully_filled():
    pairs = PostgreSQL().boolean_pairs("1", level=2)
    assert pairs
    for pair in pairs:
        assert "{v}" not in pair.true_value and "{q}" not in pair.true_value
        assert "{v}" not in pair.false_value and "{q}" not in pair.false_value


def test_quote_free_literals():
    assert SQLite().literal("ab", quote_free=True) == "CHAR(97,98)"
    assert "CHR(97)" in PostgreSQL().literal("ab", quote_free=True)
    assert SQLite().literal("ab") == "'ab'"


def test_union_payloads_include_quote_free_variant():
    payloads = SQLite().union_payloads("1", 3, "mark", level=1)
    assert any("CHAR(" in payload for payload in payloads)
    assert any("UNION SELECT" in payload for payload in payloads)
    assert len(payloads) == len(set(payloads))


def test_mysql_time_pairs_include_subquery_shapes():
    names = {pair.label for pair in MySQL().time_pairs(2)}
    assert {"sleep-subquery", "if-subquery"} <= names


def test_time_pairs_are_templates_with_placeholders():
    for dialect in (MySQL(), SQLite()):
        pairs = dialect.time_pairs(2)
        assert pairs, dialect.name
        assert all("{v}" in pair.true_value for pair in pairs)


def test_registry_lookup():
    assert isinstance(get_dialect("mariadb"), MySQL)
    assert get_dialect("nonsense").name == "generic"
    assert "sqlite" in dialect_names()
    assert set(DBMS_ERRORS) >= {"mysql", "postgresql", "mssql", "oracle", "sqlite", "generic"}
