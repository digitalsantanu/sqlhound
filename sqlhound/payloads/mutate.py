"""Composable, semantics-preserving payload mutations.

Unlike a fixed tamper corpus, mutations compose: a plan is a tuple of names and
the same plan is applied to every payload of a finding, so true/false pairs stay
consistent.
"""
from __future__ import annotations

import random
import re
import zlib
from dataclasses import dataclass
from typing import Callable, Dict, List, Sequence, Tuple

from .dialects import Dialect

KEYWORDS = (
    r"(?:AND|OR|UNION|SELECT|FROM|WHERE|ORDER|BY|LIKE|NULL|SLEEP|IF|CASE|WHEN|THEN|ELSE|"
    r"WAITFOR|DELAY|BENCHMARK|PG_SLEEP|TRUE|FALSE|NOT|IS|IN)"
)

COMPARISON = re.compile(r"(?<![\w><=!])(\d+)\s*=\s*(\d+)(?![\w])")


def split_literals(payload: str) -> List[Tuple[bool, str]]:
    """Split into (is_literal, text) chunks so transforms can avoid string bodies."""
    parts: List[Tuple[bool, str]] = []
    buffer: List[str] = []
    quote = None
    for char in payload:
        if quote:
            buffer.append(char)
            if char == quote:
                parts.append((True, "".join(buffer)))
                buffer = []
                quote = None
        elif char in ("'", '"'):
            if buffer:
                parts.append((False, "".join(buffer)))
                buffer = []
            buffer.append(char)
            quote = char
        else:
            buffer.append(char)
    if buffer:
        parts.append((bool(quote), "".join(buffer)))
    return parts


def transform_code(payload: str, transform: Callable[[str], str]) -> str:
    return "".join(transform(text) if not is_literal else text for is_literal, text in split_literals(payload))


def _seed(text: str) -> int:
    return zlib.crc32(text.encode("utf-8", "replace"))


def _mixed_case(payload: str, dialect: Dialect) -> str:
    def flip(segment: str) -> str:
        def replace(match: "re.Match[str]") -> str:
            word = match.group(0)
            rng = random.Random(_seed(payload) ^ _seed(word.lower()))
            return "".join(char.upper() if rng.random() < 0.5 else char.lower() for char in word)

        return re.sub(KEYWORDS, replace, segment, flags=re.I)

    return transform_code(payload, flip)


def _ws_comment(payload: str, dialect: Dialect) -> str:
    def comments(segment: str) -> str:
        segment = re.sub(r"\s+(?=" + KEYWORDS + r")", "/**/", segment, flags=re.I)
        segment = re.sub("(" + KEYWORDS + r")\s+", r"\1/**/", segment, flags=re.I)
        return segment

    return transform_code(payload, comments)


def _ws_tab(payload: str, dialect: Dialect) -> str:
    return transform_code(payload, lambda segment: re.sub(r"\s+", "\t", segment))


def _like(payload: str, dialect: Dialect) -> str:
    if not dialect.like_ok:
        return payload
    return transform_code(payload, lambda segment: re.sub(r"(?<![<>=!])=(?!=)", " LIKE ", segment))


def _ge(payload: str, dialect: Dialect) -> str:
    return transform_code(payload, lambda segment: re.sub(r"(?<![<>=!])=(?!=)", " >= ", segment))


def _bools(payload: str, dialect: Dialect) -> str:
    if dialect.name not in ("mysql", "sqlite", "postgresql"):
        return payload
    text = payload
    for needle, replacement in (
        ("'1'='1'", "TRUE"),
        ("'1'='2'", "FALSE"),
        ('"1"="1"', "TRUE"),
        ('"1"="2"', "FALSE"),
        ("2>1", "TRUE"),
        ("1>2", "FALSE"),
    ):
        text = text.replace(needle, replacement)
    text = re.sub(r"(?<![\w])1=1(?![\w])", "TRUE", text)
    text = re.sub(r"(?<![\w])1=2(?![\w])", "FALSE", text)
    return text


def _paren(payload: str, dialect: Dialect) -> str:
    return transform_code(payload, lambda segment: COMPARISON.sub(r"(\1)=(\2)", segment))


def _hex(payload: str, dialect: Dialect) -> str:
    if dialect.name not in ("mysql", "sqlite"):
        return payload
    chunks = []
    for is_literal, text in split_literals(payload):
        if is_literal and len(text) >= 3 and text[0] == "'" and text[-1] == "'":
            inner = text[1:-1]
            if inner and re.fullmatch(r"[0-9A-Za-z]+", inner):
                chunks.append((True, "0x" + inner.encode("ascii").hex()))
                continue
        chunks.append((is_literal, text))
    return "".join(text for _, text in chunks)


def _inline(payload: str, dialect: Dialect) -> str:
    if dialect.name != "mysql":
        return payload
    return transform_code(
        payload,
        lambda segment: re.sub(KEYWORDS, lambda m: "/*!50000%s*/" % m.group(0), segment, flags=re.I),
    )


def _fn_comment(payload: str, dialect: Dialect) -> str:
    """Insert a comment between a function name and its parenthesis.

    SLEEP(2) -> SLEEP/**/(2) defeats rules like sleep followed by an open paren
    for SQLite, and for most engines that accept comments as whitespace.
    """
    return transform_code(
        payload,
        lambda segment: re.sub(r"(?<=[A-Za-z0-9_])\(", "/**/(", segment),
    )


def _concat_ops(payload: str, dialect: Dialect) -> str:
    if dialect.name != "mysql":
        return payload
    return transform_code(
        payload,
        lambda segment: re.sub(r"\bAND\b", "&&", re.sub(r"\bOR\b", "||", segment, flags=re.I), flags=re.I),
    )


def _comment_hash(payload: str, dialect: Dialect) -> str:
    if dialect.name != "mysql" or "-- -" not in payload:
        return payload
    return payload.replace("-- -", "#")


def _comment_block(payload: str, dialect: Dialect) -> str:
    if dialect.name != "mysql" or "-- -" not in payload:
        return payload
    return payload.replace("-- -", "/*")


@dataclass(frozen=True)
class Mutation:
    name: str
    cost: int
    doc: str
    fn: Callable[[str, Dialect], str]


MUTATIONS: Dict[str, Mutation] = {
    "case": Mutation("case", 1, "randomize keyword casing", _mixed_case),
    "ws": Mutation("ws", 1, "replace keyword whitespace with comments", _ws_comment),
    "tab": Mutation("tab", 1, "replace whitespace with tabs", _ws_tab),
    "like": Mutation("like", 1, "rewrite = comparisons as LIKE", _like),
    "ge": Mutation("ge", 1, "rewrite = comparisons as >=", _ge),
    "bools": Mutation("bools", 1, "replace 1=1 / 1=2 with TRUE / FALSE", _bools),
    "paren": Mutation("paren", 1, "parenthesize numeric comparisons", _paren),
    "hash": Mutation("hash", 1, "switch trailing comment to #", _comment_hash),
    "block": Mutation("block", 1, "switch trailing comment to /*", _comment_block),
    "concat": Mutation("concat", 1, "use && / || operators", _concat_ops),
    "fncomment": Mutation("fncomment", 1, "comment between function name and '('", _fn_comment),
    "hex": Mutation("hex", 2, "encode string literals as hex", _hex),
    "inline": Mutation("inline", 2, "wrap keywords in MySQL version comments", _inline),
}

ORDERED = sorted(MUTATIONS.values(), key=lambda mutation: (mutation.cost, mutation.name))


def apply_plan(payload: str, plan: Sequence[str], dialect: Dialect) -> str:
    text = payload
    for name in plan:
        if name not in MUTATIONS:
            raise KeyError("unknown mutation: %s" % name)
        text = MUTATIONS[name].fn(text, dialect)
    return text


def plan_cost(plan: Sequence[str]) -> int:
    return sum(MUTATIONS[name].cost for name in plan if name in MUTATIONS)


def describe(name: str) -> str:
    mutation = MUTATIONS.get(name)
    return "%s (cost %d): %s" % (mutation.name, mutation.cost, mutation.doc) if mutation else name
