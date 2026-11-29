"""Regex emulations of publicly documented WAF rule families.

These are NOT the vendors' engines. They mirror the shape of documented
signatures (keyword pairing, sleep/benchmark, tautology, quote+logic) so the
mutation loop can be exercised without a paid account. Real-rule validation is
done separately against OWASP ModSecurity CRS in Docker.
"""
import re
import sys
import urllib.parse

import requests
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BACKEND = "http://127.0.0.1:8801"

PROFILES = {
    "cloudflare": {
        "label": "Cloudflare managed rules (emulated)",
        "rules": [
            r"\bunion\b[\s\S]{0,20}?\bselect\b",
            r"\bselect\b[\s\S]{0,20}?\bfrom\b",
            r"\bsleep\s*\(",
            r"\bbenchmark\s*\(",
            r"\bwaitfor\s+delay\b",
            r"\binformation_schema\b",
            r"/\*!",
            r"'\s*(?:or|and)\b",
            r"\b(?:or|and)\b\s+\d+\s*=\s*\d+",
            r";\s*(?:drop|truncate|delete)\b",
        ],
    },
    "imperva": {
        "label": "Imperva documented signatures (emulated)",
        "rules": [
            r"\bunion\b[\s\S]{0,30}?\bselect\b",
            r"\b(?:and|or)\b\s+\d+\s*[=<>]",
            r"\bsleep\s*\(|\bbenchmark\s*\(|\bwaitfor\b",
            r"\binformation_schema\b",
            r"'\s*(?:or|and)\b",
            r"/\*!\d*",
        ],
    },
}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, status, body, ctype="text/html; charset=utf-8"):
        raw = body if isinstance(body, bytes) else body.encode("utf-8", "replace")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        try:
            self.wfile.write(raw)
        except Exception:
            pass

    def do_GET(self):
        self._proxy(b"")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        self._proxy(self.rfile.read(length) if length else b"")

    def _proxy(self, body):
        decoded = urllib.parse.unquote_plus(self.path + " " + body.decode("utf-8", "replace"))
        for pattern in self.server.rules:
            if pattern.search(decoded):
                return self._send(403, "<html><body>Request blocked by %s</body></html>"
                                  % self.server.profile)
        headers = {key: value for key, value in self.headers.items()
                   if key.lower() not in ("host", "connection", "content-length")}
        try:
            upstream = requests.request(self.command, BACKEND + self.path, headers=headers,
                                        data=body or None, timeout=15)
        except Exception as exc:
            return self._send(502, "upstream error: %s" % exc)
        self._send(upstream.status_code, upstream.content,
                   upstream.headers.get("Content-Type", "text/html"))


def compile_profile(name):
    return [re.compile(pattern, re.I) for pattern in PROFILES[name]["rules"]]


def serve(port, profile):
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.profile = profile
    server.rules = compile_profile(profile)
    thread = __import__("threading").Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


if __name__ == "__main__":
    name = sys.argv[1] if len(sys.argv) > 1 else "cloudflare"
    port = int(sys.argv[2]) if len(sys.argv) > 2 else 8089
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.profile = name
    server.rules = compile_profile(name)
    print("%s on :%d -> %s" % (PROFILES[name]["label"], port, BACKEND))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
