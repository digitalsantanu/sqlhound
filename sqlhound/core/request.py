"""HTTP request model: raw request parsing, injection point discovery, rendering.

A request is deliberately a plain data object. Every payload attempt produces a
new HttpRequest through render(), so callers can diff, log or replay attempts
without mutating shared state.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Sequence, Tuple
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

SENTINEL = "{{INJ}}"

INJECTABLE_HEADERS = (
    "user-agent",
    "referer",
    "x-forwarded-for",
    "x-real-ip",
    "client-ip",
    "x-originating-ip",
    "true-client-ip",
    "origin",
)

# headers whose value is a fixed protocol token, not application input
HEADER_SKIP = ("x-requested-with", "x-csrf-token", "x-xsrf-token")

_JSON_SAFE = (str, int, float)


@dataclass(frozen=True)
class InjectionPoint:
    """A single place inside a request where a payload can be substituted."""

    kind: str
    name: str
    value: str
    index: int = 0
    json_path: Tuple[str, ...] = ()
    mode: str = "url"

    def label(self) -> str:
        where = {
            "query": "GET",
            "form": "POST",
            "json": "JSON",
            "cookie": "Cookie",
            "header": "Header",
            "path": "Path",
            "template": "Template",
        }.get(self.kind, self.kind)
        return "%s %s" % (where, self.name)

    def key(self) -> Tuple:
        return (self.kind, self.name, self.index, self.json_path)


@dataclass
class HttpRequest:
    method: str
    url: str
    headers: Dict[str, str] = field(default_factory=dict)
    body: Optional[str] = None
    template_mode: str = "raw"

    def clone(self) -> "HttpRequest":
        return HttpRequest(self.method, self.url, dict(self.headers), self.body, self.template_mode)

    def header(self, name: str, default: str = "") -> str:
        return header_get(self.headers, name) or default

    def summary(self) -> str:
        return "%s %s" % (self.method.upper(), self.url)


def header_get(headers: Dict[str, str], name: str) -> Optional[str]:
    lname = name.lower()
    for key, value in headers.items():
        if key.lower() == lname:
            return value
    return None


def header_set(headers: Dict[str, str], name: str, value: str) -> None:
    for key in list(headers):
        if key.lower() == name.lower():
            headers[key] = value
            return
    headers[name] = value


def header_del(headers: Dict[str, str], name: str) -> None:
    for key in list(headers):
        if key.lower() == name.lower():
            del headers[key]


def parse_raw_request(text: str, default_scheme: str = "https", default_host: str = "") -> HttpRequest:
    """Parse a burp/sqlmap style raw request (method line, headers, body)."""
    lines = text.replace("\r\n", "\n").split("\n")
    while lines and not lines[0].strip():
        lines.pop(0)
    if not lines:
        raise ValueError("empty request")

    first = lines[0].strip()
    if re.match(r"^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|TRACE)\s", first, re.I):
        parts = first.split()
        method = parts[0].upper()
        target = parts[1] if len(parts) > 1 else "/"
    elif " " not in first and first:
        method, target = "GET", first
    else:
        raise ValueError("cannot parse request line: %r" % first)

    headers: Dict[str, str] = {}
    index = 1
    while index < len(lines) and lines[index].strip():
        name, sep, value = lines[index].partition(":")
        if sep:
            headers[name.strip()] = value.strip()
        index += 1

    body_lines = lines[index + 1 :] if index + 1 <= len(lines) else []
    body = "\n".join(body_lines)
    if not body.strip():
        body = None

    if target.startswith("http://") or target.startswith("https://"):
        url = target
    else:
        host = header_get(headers, "host") or default_host
        if not host:
            raise ValueError("no Host header and no default host given")
        if ":" not in target.split("?")[0]:
            pass
        url = "%s://%s%s" % (default_scheme, host, target if target.startswith("/") else "/" + target)
    return HttpRequest(method, url, headers, body)


def request_from_url(url: str, method: str = "GET", data: Optional[str] = None,
                     headers: Optional[Dict[str, str]] = None) -> HttpRequest:
    headers = dict(headers or {})
    body = None
    if data:
        body = data
        if not header_get(headers, "content-type"):
            header_set(headers, "Content-Type", "application/x-www-form-urlencoded")
        if method.upper() == "GET":
            method = "POST"
    return HttpRequest(method.upper(), url, headers, body)


def _walk_json(node: Any, path: Tuple[str, ...] = ()):
    if isinstance(node, dict):
        for key, value in node.items():
            yield from _walk_json(value, path + (str(key),))
    elif isinstance(node, list):
        for position, value in enumerate(node):
            yield from _walk_json(value, path + (str(position),))
    elif isinstance(node, _JSON_SAFE) and not isinstance(node, bool):
        yield path, node
    elif isinstance(node, bool):
        yield path, node


def _parse_cookies(value: str) -> List[Tuple[str, str]]:
    pairs = []
    for chunk in value.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        name, sep, val = chunk.partition("=")
        if sep:
            pairs.append((name.strip(), val.strip()))
    return pairs


def injection_points(request: HttpRequest) -> List[InjectionPoint]:
    """Enumerate candidate injection points in deterministic order."""
    points: List[InjectionPoint] = []
    seen = set()

    def add(point: InjectionPoint) -> None:
        if point.key() in seen:
            return
        seen.add(point.key())
        points.append(point)

    split = urlsplit(request.url)
    for position, (name, value) in enumerate(parse_qsl(split.query, keep_blank_values=True)):
        add(InjectionPoint("query", name, value, index=position))

    content_type = (header_get(request.headers, "content-type") or "").lower()
    if request.body:
        if "json" in content_type:
            try:
                parsed = json.loads(request.body)
            except ValueError:
                parsed = None
            if isinstance(parsed, (dict, list)):
                for path, value in _walk_json(parsed):
                    add(InjectionPoint("json", ".".join(path) or "$", str(value), json_path=path))
        elif "x-www-form-urlencoded" in content_type or (
            "=" in request.body and "&" in request.body and not content_type
        ):
            for position, (name, value) in enumerate(parse_qsl(request.body, keep_blank_values=True)):
                add(InjectionPoint("form", name, value, index=position))

    cookie = header_get(request.headers, "cookie")
    if cookie:
        for position, (name, value) in enumerate(_parse_cookies(cookie)):
            add(InjectionPoint("cookie", name, value, index=position))

    for candidate in list(request.headers):
        lower = candidate.lower()
        if lower in HEADER_SKIP:
            continue
        if lower in INJECTABLE_HEADERS or lower.startswith("x-"):
            value = request.headers[candidate]
            if value:
                add(InjectionPoint("header", candidate, value))

    if SENTINEL in request.url or (request.body and SENTINEL in request.body):
        add(InjectionPoint("template", "template", SENTINEL, mode=request.template_mode))

    for position, segment in enumerate(split.path.split("/")):
        if re.fullmatch(r"[0-9]{1,12}", segment or ""):
            add(InjectionPoint("path", str(position), segment))

    return points


HEADER_KINDS = ("cookie", "header")


def filter_points(points: Sequence[InjectionPoint], level: int = 1) -> List[InjectionPoint]:
    """sqlmap-style levels: cookies and headers are tested from level 2 up."""
    if level >= 2:
        return list(points)
    return [point for point in points if point.kind not in HEADER_KINDS]


def _encode_pairs(pairs: Sequence[Tuple[str, str]]) -> str:
    return "&".join("%s=%s" % (quote(name, safe=""), quote(value, safe="")) for name, value in pairs)


def _rebuild_url(url: str, query: str) -> str:
    split = urlsplit(url)
    return urlunsplit((split.scheme, split.netloc, split.path, query, split.fragment))


def render(request: HttpRequest, point: InjectionPoint, payload: str, encode: bool = True) -> HttpRequest:
    """Return a copy of request with payload placed at point."""
    out = request.clone()

    if point.kind == "template":
        if point.mode == "url":
            encoded = quote(payload, safe="")
        elif point.mode == "json_string":
            encoded = json.dumps(payload)[1:-1]
        else:
            encoded = payload
        out.url = out.url.replace(SENTINEL, encoded)
        if out.body:
            out.body = out.body.replace(SENTINEL, encoded)
        for name in list(out.headers):
            out.headers[name] = out.headers[name].replace(SENTINEL, encoded)
        return out

    if point.kind in ("query", "path"):
        split = urlsplit(out.url)
        if point.kind == "query":
            pairs = parse_qsl(split.query, keep_blank_values=True)
            if point.index < len(pairs):
                pairs[point.index] = (pairs[point.index][0], payload)
            out.url = _rebuild_url(out.url, _encode_pairs(pairs) if encode else "&".join(
                "%s=%s" % (k, v) for k, v in pairs))
        else:
            segments = split.path.split("/")
            if point.index < len(segments):
                segments[point.index] = quote(payload, safe="")
            out.url = urlunsplit((split.scheme, split.netloc, "/".join(segments), split.query, split.fragment))
        return out

    if point.kind == "form":
        pairs = parse_qsl(out.body or "", keep_blank_values=True)
        if point.index < len(pairs):
            pairs[point.index] = (pairs[point.index][0], payload)
        out.body = _encode_pairs(pairs) if encode else "&".join("%s=%s" % (k, v) for k, v in pairs)
        return out

    if point.kind == "json":
        try:
            data = json.loads(out.body or "{}")
        except ValueError:
            return out
        node: Any = data
        for step in point.json_path[:-1]:
            if isinstance(node, list):
                node = node[int(step)]
            else:
                node = node[step]
        last = point.json_path[-1]
        if isinstance(node, list):
            node[int(last)] = payload
        else:
            node[last] = payload
        out.body = json.dumps(data, ensure_ascii=True)
        return out

    if point.kind == "cookie":
        pairs = _parse_cookies(header_get(out.headers, "cookie") or "")
        if point.index < len(pairs):
            pairs[point.index] = (pairs[point.index][0], payload)
        header_set(out.headers, "Cookie", "; ".join("%s=%s" % (k, v) for k, v in pairs))
        return out

    if point.kind == "header":
        safe_value = payload.replace("\r", "").replace("\n", "")
        header_set(out.headers, point.name, safe_value)
        return out

    return out
