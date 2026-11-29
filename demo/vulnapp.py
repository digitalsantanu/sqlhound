"""Deliberately vulnerable demo target with a simulated naive WAF.

Endpoints are intentionally injectable; the WAF is a small regex blocklist that
stands in for the kind of rule set that stops textbook payloads (and therefore
stops tools that only send textbook payloads).
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

WAF_RULES = [
    re.compile(r"union\s+select", re.I),
    re.compile(r"sleep\s*\(", re.I),
    re.compile(r"benchmark\s*\(", re.I),
    re.compile(r"\b(and|or)\s+\d+\s*[=<>]", re.I),
    re.compile(r"'", re.I),
    re.compile(r"--", re.I),
    re.compile(r"/\*!", re.I),
    re.compile(r"information_schema", re.I),
]

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.create_function("SLEEP", 1, lambda seconds: (time.sleep(float(seconds)), 1)[1])
DB.executescript(
    """
    CREATE TABLE products (id INTEGER, name TEXT, price REAL);
    INSERT INTO products VALUES (1, 'phone', 499.0);
    INSERT INTO products VALUES (2, 'laptop', 1299.0);
    INSERT INTO products VALUES (3, 'tablet', 399.0);
    CREATE TABLE orders (id INTEGER, status TEXT);
    INSERT INTO orders VALUES (1, 'paid');
    INSERT INTO orders VALUES (2, 'pending');
    """
)

GRAPHQL_SCHEMA = {"data": {"__schema": {
    "queryType": {"name": "Query"},
    "mutationType": None,
    "types": [
        {"name": "Query", "kind": "OBJECT", "fields": [
            {"name": "product", "args": [{"name": "id", "type": {"kind": "SCALAR", "name": "Int"}}]},
            {"name": "search", "args": [{"name": "term", "type": {"kind": "SCALAR", "name": "String"}}]},
        ]},
    ],
}}}

PAGE = """<!doctype html><html><body>
<h1>demo shop</h1>
<p>products: {rows}</p>
</body></html>"""


def _balanced_argument(document: str, field: str, argument: str):
    """Extract an argument the way a real GraphQL parser would: balanced parens."""
    match = re.search(r"\b%s\s*\(\s*%s\s*:\s*" % (field, argument), document)
    if not match:
        return None
    depth = 1
    index = match.end()
    start = index
    while index < len(document):
        if document[index] == "(":
            depth += 1
        elif document[index] == ")":
            depth -= 1
            if depth == 0:
                return document[start:index]
        index += 1
    return None


def waf_block(raw: str, allow_quotes: bool = False):
    for rule in WAF_RULES:
        if rule.search(raw):
            return rule.pattern
    if not allow_quotes and '"' in raw:
        return "double quote in URL"
    return None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):  # keep the demo output clean
        return

    def _send(self, status: int, body: str, content_type: str = "text/html; charset=utf-8") -> None:
        payload = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def _read_body(self) -> str:
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length).decode("utf-8", "replace") if length else ""

    def do_GET(self) -> None:
        split = urlsplit(self.path)
        params = parse_qs(split.query)
        raw = unquote(self.path).replace("+", " ")
        blocked = waf_block(raw)
        if blocked:
            self._send(403, "Blocked by WAF (rule: %s)" % blocked)
            return

        if split.path == "/product":
            pid = params.get("id", ["1"])[0]
            try:
                rows = DB.execute("SELECT id, name, price FROM products WHERE id = " + pid).fetchall()
            except sqlite3.Error as exc:
                self._send(500, "SQL error: %s" % exc)
                return
            if not rows:
                self._send(200, "<html><body><h1>demo shop</h1><p>no products found</p></body></html>")
                return
            listing = ", ".join("%s (%s)" % (row[1], row[2]) for row in rows)
            self._send(200, PAGE.format(rows=listing))
            return

        if split.path == "/search":
            query = params.get("q", [""])[0]
            try:
                rows = DB.execute(
                    "SELECT id, name FROM products WHERE name LIKE '%" + query + "%'"
                ).fetchall()
            except sqlite3.Error as exc:
                self._send(500, "SQL error: %s" % exc)
                return
            listing = ", ".join(row[1] for row in rows) or "nothing"
            self._send(200, "<html><body><h1>search</h1><p>%s</p></body></html>" % listing)
            return

        if split.path == "/":
            self._send(200, "<html><body><h1>demo shop</h1>"
                            "<p>GET /product?id=1 | GET /search?q=phone | POST /api/order</p>"
                            "</body></html>")
            return

        self._send(404, "not found")

    def do_POST(self) -> None:
        split = urlsplit(self.path)
        body = self._read_body()
        raw = unquote(self.path).replace("+", " ") + "\n" + unquote(body)
        blocked = waf_block(raw, allow_quotes=True)
        if blocked:
            self._send(403, "Blocked by WAF (rule: %s)" % blocked)
            return

        if split.path == "/graphql":
            try:
                document = json.loads(body or "{}").get("query", "")
            except ValueError:
                self._send(400, "bad json")
                return
            if "__schema" in document:
                self._send(200, json.dumps(GRAPHQL_SCHEMA), "application/json")
                return
            argument = _balanced_argument(document, "product", "id")
            if argument is None:
                self._send(200, json.dumps({"data": {"product": None}}), "application/json")
                return
            try:
                rows = DB.execute("SELECT id, name FROM products WHERE id = " + argument).fetchall()
            except sqlite3.Error as exc:
                self._send(200, json.dumps({"errors": [{"message": str(exc)}]}), "application/json")
                return
            name = rows[0][1] if rows else None
            self._send(200, json.dumps({"data": {"product": {"__typename": "Product", "name": name}}}),
                       "application/json")
            return

        if split.path == "/api/order":
            try:
                data = json.loads(body or "{}")
            except ValueError:
                self._send(400, "bad json")
                return
            order_id = data.get("id", 1)
            try:
                rows = DB.execute("SELECT id, status FROM orders WHERE id = %s" % order_id).fetchall()
            except sqlite3.Error as exc:
                self._send(500, "SQL error: %s" % exc)
                return
            self._send(200, json.dumps({"orders": [{"id": row[0], "status": row[1]} for row in rows]}),
                       "application/json")
            return

        self._send(404, "not found")


def start(port: int = 8765) -> ThreadingHTTPServer:
    server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


if __name__ == "__main__":
    server = start()
    print("demo target on http://127.0.0.1:8765")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        server.shutdown()
