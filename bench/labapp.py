"""Labelled corpus app used by the benchmark. No WAF: the WAF matrix runs separately."""
import json
import random
import sqlite3
import string
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, price REAL)")
DB.executemany("INSERT INTO products VALUES (?,?,?)", [
    (1, "phone", 499.0), (2, "laptop", 1299.0), (3, "tablet", 399.0), (4, "watch", 199.0),
])
DB.commit()
DB.create_function("SLEEP", 1, lambda seconds: time.sleep(min(float(seconds), 5.0)))

RANDOM = random.Random(1234)
COUNTER = [0]
LOCK = threading.Lock()
STATS = {"total": 0, "by_ua": {}}

ALPHABET = string.ascii_lowercase + string.digits


def token(size=12):
    return "".join(RANDOM.choice(ALPHABET) for _ in range(size))


def page(title, body):
    return ("<html><head><title>%s</title></head><body>"
            "<h1>%s</h1><div class=content>%s</div></body></html>" % (title, title, body))


def sql_error(exc):
    return "SQL error: %s" % exc


def balanced_argument(document, field, argument):
    import re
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


class Handler(BaseHTTPRequestHandler):
    server_version = "labapp/1.0"

    def log_message(self, *args):
        pass

    def _send(self, status, body, ctype="text/html; charset=utf-8"):
        raw = body.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        try:
            self.wfile.write(raw)
        except Exception:
            pass

    def _query(self):
        return urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query, keep_blank_values=True)

    def _body(self):
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length).decode("utf-8", "replace") if length else ""

    def do_GET(self):
        STATS["total"] += 1
        ua = (self.headers.get("User-Agent") or "?")[:12]
        STATS["by_ua"][ua] = STATS["by_ua"].get(ua, 0) + 1
        path = urllib.parse.urlsplit(self.path).path
        query = self._query()
        if path == "/__stats":
            return self._send(200, json.dumps(STATS), "application/json")
        if path == "/__reset":
            STATS["total"] = 0
            STATS["by_ua"] = {}
            return self._send(200, "reset")
        handler = getattr(self, "route_" + path.strip("/").replace("/", "_").replace("-", "_"), None)
        if handler is None:
            return self._send(404, page("Not Found", "<p>no such page</p>"))
        try:
            handler(query)
        except Exception as exc:
            self._send(500, page("Error", "<p>SQL error: %s</p>" % exc))

    def do_POST(self):
        STATS["total"] += 1
        ua = (self.headers.get("User-Agent") or "?")[:12]
        STATS["by_ua"][ua] = STATS["by_ua"].get(ua, 0) + 1
        path = urllib.parse.urlsplit(self.path).path
        if path == "/p/json":
            return self.post_json(self._body(), safe=False)
        if path == "/n/json":
            return self.post_json(self._body(), safe=True)
        if path == "/p/graphql":
            return self.post_graphql(self._body(), safe=False)
        if path == "/n/graphql":
            return self.post_graphql(self._body(), safe=True)
        return self._send(404, page("Not Found", "<p>no such page</p>"))

    # -- vulnerable ------------------------------------------------------
    def route_p_int(self, query):
        value = query.get("id", ["1"])[0]
        row = DB.execute("SELECT id, name FROM products WHERE id = " + value).fetchone()
        body = "<p>Product: %s</p>" % (row[1] if row else "not found")
        self._send(200, page("Product", body))

    def route_p_str(self, query):
        value = query.get("name", ["phone"])[0]
        row = DB.execute("SELECT id, name FROM products WHERE name = '%s'" % value).fetchone()
        body = "<p>Product: %s</p>" % (row[1] if row else "not found")
        self._send(200, page("Product", body))

    def route_p_like(self, query):
        value = query.get("q", ["ph"])[0]
        rows = DB.execute("SELECT id, name FROM products WHERE name LIKE '%" + value + "%'").fetchall()
        body = "<ul>%s</ul>" % "".join("<li>%s</li>" % row[1] for row in rows)
        self._send(200, page("Search", body))

    def route_p_dynamic(self, query):
        COUNTER[0] += 1
        value = query.get("id", ["1"])[0]
        row = DB.execute("SELECT id, name FROM products WHERE id = " + value).fetchone()
        body = ("<p>Product: %s</p><span id=token>%s</span>"
                "<span id=counter>%d</span><span id=clock>%.3f</span>"
                % (row[1] if row else "not found", token(), COUNTER[0], time.time()))
        self._send(200, page("Product", body))

    def route_p_cookie(self, query):
        cookies = urllib.parse.parse_qs((self.headers.get("Cookie") or "").replace("; ", "&"))
        value = (cookies.get("sid") or ["1"])[0]
        row = DB.execute("SELECT id, name FROM products WHERE id = " + value).fetchone()
        self._send(200, page("Cart", "<p>Cart for %s</p>" % (row[1] if row else "guest")))

    def route_p_header(self, query):
        value = self.headers.get("X-Item") or "1"
        row = DB.execute("SELECT id, name FROM products WHERE id = " + value).fetchone()
        self._send(200, page("Item", "<p>Item %s</p>" % (row[1] if row else "unknown")))

    # -- safe ------------------------------------------------------------
    def route_n_int(self, query):
        value = query.get("id", ["1"])[0]
        try:
            row = DB.execute("SELECT id, name FROM products WHERE id = ?", (value,)).fetchone()
        except Exception:
            row = None
        self._send(200, page("Product", "<p>Product: %s</p>" % (row[1] if row else "not found")))

    def route_n_like(self, query):
        value = query.get("q", ["ph"])[0]
        rows = DB.execute("SELECT id, name FROM products WHERE name LIKE ?", ("%" + value + "%",)).fetchall()
        self._send(200, page("Search", "<ul>%s</ul>" % "".join("<li>%s</li>" % row[1] for row in rows)))

    def route_n_echo(self, query):
        value = query.get("q", ["x"])[0]
        self._send(200, page("Search", "<p>You searched for: %s</p>" % value))

    def route_n_error(self, query):
        value = query.get("id", ["1"])[0]
        if not value.isdigit():
            return self._send(500, page("Error", "<p>Invalid parameter</p>"))
        row = DB.execute("SELECT id, name FROM products WHERE id = ?", (value,)).fetchone()
        self._send(200, page("Product", "<p>Product: %s</p>" % (row[1] if row else "not found")))

    def route_n_dynamic(self, query):
        COUNTER[0] += 1
        value = query.get("page", ["1"])[0]
        self._send(200, page("Page", "<p>Page %s</p><span id=token>%s</span>"
                               "<span id=counter>%d</span>" % (value[:8], token(), COUNTER[0])))

    def route_n_noisy(self, query):
        value = query.get("page", ["1"])[0]
        filler = "".join(RANDOM.choice(ALPHABET) for _ in range(RANDOM.randint(0, 60)))
        self._send(200, page("Page", "<p>Page %s</p><div>%s</div>" % (value[:8], filler)))

    def route_n_slow(self, query):
        time.sleep(RANDOM.uniform(0.0, 0.05))
        value = query.get("id", ["1"])[0]
        row = DB.execute("SELECT id, name FROM products WHERE id = ?", (value,)).fetchone()
        self._send(200, page("Product", "<p>Product: %s</p>" % (row[1] if row else "not found")))

    def route_n_404(self, query):
        self._send(404, page("Not Found", "<p>no such page</p>"))

    # -- JSON / GraphQL --------------------------------------------------
    def post_json(self, body, safe):
        try:
            data = json.loads(body or "{}")
        except Exception:
            return self._send(400, "bad json", "text/plain")
        value = str(data.get("id", "1"))
        try:
            if safe:
                row = DB.execute("SELECT id, name FROM products WHERE id = ?", (value,)).fetchone()
            else:
                row = DB.execute("SELECT id, name FROM products WHERE id = " + value).fetchone()
        except Exception as exc:
            return self._send(500, json.dumps({"error": str(exc)}), "application/json")
        self._send(200, json.dumps({"id": 1, "product": row[1] if row else None}), "application/json")

    def post_graphql(self, body, safe):
        try:
            document = str(json.loads(body or "{}").get("query", ""))
        except Exception:
            return self._send(400, "bad json", "text/plain")
        argument = balanced_argument(document, "product", "id")
        if argument is None:
            return self._send(200, json.dumps({"data": {"product": None}}), "application/json")
        try:
            if safe:
                if not argument.isdigit():
                    return self._send(200, json.dumps({"data": {"product": None}}), "application/json")
                row = DB.execute("SELECT name FROM products WHERE id = ?", (argument,)).fetchone()
            else:
                row = DB.execute("SELECT name FROM products WHERE id = " + argument).fetchone()
        except Exception as exc:
            return self._send(500, json.dumps({"errors": [{"message": str(exc)}]}), "application/json")
        self._send(200, json.dumps({"data": {"product": {"__typename": "Product",
                                                      "name": row[0] if row else None}}}),
                   "application/json")


def serve(port=8801, host="0.0.0.0"):
    server = ThreadingHTTPServer((host, port), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8801)
    parser.add_argument("--host", default="0.0.0.0")
    args = parser.parse_args()
    server = ThreadingHTTPServer((args.host, args.port), Handler)
    print("labapp on http://127.0.0.1:%d" % args.port)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
