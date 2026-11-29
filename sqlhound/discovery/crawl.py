"""Authenticated-friendly HTML form/link discovery."""
from __future__ import annotations

from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlencode, urljoin, urlsplit

from ..core.client import Client
from ..core.request import HttpRequest

_SKIP_INPUTS = {"submit", "button", "image", "file", "reset", "checkbox", "radio"}


class _Collector(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: List[Dict] = []
        self.links: List[str] = []
        self._current: Optional[Dict] = None

    def handle_starttag(self, tag: str, attrs) -> None:
        attributes = {name: (value or "") for name, value in attrs}
        if tag == "form":
            self._current = {
                "action": attributes.get("action", ""),
                "method": (attributes.get("method") or "get").lower(),
                "inputs": [],
            }
            self.forms.append(self._current)
        elif tag == "input" and self._current is not None:
            name = attributes.get("name")
            kind = (attributes.get("type") or "text").lower()
            if name and kind not in _SKIP_INPUTS:
                self._current["inputs"].append((name, attributes.get("value") or "1"))
        elif tag == "a":
            href = attributes.get("href")
            if href:
                self.links.append(href)

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._current = None


def crawl(client: Client, start_url: str, max_pages: int = 10,
          same_host: bool = True) -> List[HttpRequest]:
    origin = urlsplit(start_url)
    seen: set = set()
    queue: List[str] = [start_url]
    found: List[HttpRequest] = []
    keys: set = set()

    def add(request: HttpRequest) -> None:
        key = (request.method, request.url, request.body)
        if key not in keys:
            keys.add(key)
            found.append(request)

    while queue and len(seen) < max_pages:
        url = queue.pop(0)
        if url in seen:
            continue
        seen.add(url)
        response = client.send(HttpRequest("GET", url))
        if response.error or response.status >= 400:
            continue
        collector = _Collector()
        try:
            collector.feed(response.text)
        except Exception:
            continue

        for form in collector.forms:
            action = urljoin(url, form["action"] or url)
            if form["method"] == "post":
                add(HttpRequest("POST", action,
                                {"Content-Type": "application/x-www-form-urlencoded"},
                                urlencode(form["inputs"])))
            else:
                separator = "&" if "?" in action else "?"
                add(HttpRequest("GET", action + separator + urlencode(form["inputs"])))

        for href in collector.links:
            absolute = urljoin(url, href)
            if same_host and urlsplit(absolute).netloc != origin.netloc:
                continue
            if urlsplit(absolute).query:
                add(HttpRequest("GET", absolute))
            elif absolute not in seen and len(queue) < max_pages * 3:
                queue.append(absolute)
    return found
