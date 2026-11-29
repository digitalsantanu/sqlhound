import pytest

from sqlhound.payloads.dialects import MSSQL, MySQL, SQLite
from sqlhound.payloads.mutate import MUTATIONS, ORDERED, apply_plan, describe, plan_cost, split_literals


def test_split_literals_keeps_quoted_text_intact():
    parts = split_literals("1 AND 'hello world'='hello world'")
    literals = [text for is_literal, text in parts if is_literal]
    assert literals == ["'hello world'", "'hello world'"]


def test_ws_does_not_touch_string_literals():
    payload = "1 AND name='a AND b'"
    mutated = apply_plan(payload, ["ws"], SQLite())
    assert "'a AND b'" in mutated
    assert "AND/**/" in mutated or "/**/AND" in mutated


def test_like_and_bools_rewrite_comparisons():
    assert "LIKE" in apply_plan("1 AND 1=1", ["like"], SQLite())
    assert "TRUE" in apply_plan("1 AND 1=1", ["bools"], SQLite())
    assert ">=" in apply_plan("1 AND 1=1", ["ge"], SQLite())


def test_fncomment_splits_function_paren():
    assert apply_plan("1 AND SLEEP(2)", ["fncomment"], SQLite()) == "1 AND SLEEP/**/(2)"


def test_hex_rewrites_short_literals_on_supported_engines():
    assert apply_plan("1 AND 'a'='a'", ["hex"], SQLite()).count("0x61") == 2
    assert "0x" in apply_plan("1 AND 'a'='a'", ["hex"], MySQL())
    assert apply_plan("1 AND 'a'='a'", ["hex"], MSSQL()) == "1 AND 'a'='a'"


def test_case_keeps_payload_semantics():
    payload = "1 UNION SELECT NULL"
    mutated = apply_plan(payload, ["case"], SQLite())
    assert mutated.lower() == payload.lower()
    assert "UNION" in mutated.upper()


def test_plan_cost_and_registry():
    assert plan_cost(("ws", "fncomment")) == 2
    assert set(MUTATIONS) >= {"ws", "like", "fncomment", "hex"}
    assert len(ORDERED) == len(MUTATIONS)
    assert describe("ws").startswith("ws")


def test_unknown_mutation_raises():
    with pytest.raises(KeyError):
        apply_plan("1", ["nope"], SQLite())
