"""HTTP client with rate limiting, request budgets and evidence capture."""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional

import requests

from .request import HttpRequest

DEFAULT_UA = "sqlhound/0.1 (authorized security testing)"


class BudgetExhausted(RuntimeError):
    """Raised when the configured request budget is spent."""


@dataclass
class Response:
    status: int
    headers: Dict[str, str]
    text: str
    elapsed: float
    url: str
    error: Optional[str] = None

    @property
    def ok(self) -> bool:
        return self.error is None and 200 <= self.status < 400

    @property
    def length(self) -> int:
        return len(self.text)

    def header(self, name: str, default: str = "") -> str:
        lower = name.lower()
        for key, value in self.headers.items():
            if key.lower() == lower:
                return value
        return default

    def brief(self) -> str:
        if self.error:
            return "ERR %s" % self.error
        return "%d %dB %.0fms" % (self.status, self.length, self.elapsed * 1000)


@dataclass
class Attempt:
    request: HttpRequest
    response: Response
    note: str = ""


class Client:
    def __init__(
        self,
        timeout: float = 10.0,
        retries: int = 1,
        rate: float = 10.0,
        max_requests: int = 4000,
        allow_redirects: bool = False,
        insecure: bool = False,
        proxy: Optional[str] = None,
        user_agent: str = DEFAULT_UA,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        self.timeout = timeout
        self.retries = max(0, retries)
        self.rate = rate
        self.max_requests = max_requests
        self.allow_redirects = allow_redirects
        self.session = requests.Session()
        self.session.verify = not insecure
        if proxy:
            self.session.proxies.update({"http": proxy, "https": proxy})
        self.base_headers = {"User-Agent": user_agent, "Accept": "*/*", "Connection": "close"}
        if extra_headers:
            self.base_headers.update(extra_headers)
        self.requests_made = 0
        self.history: List[Attempt] = []
        self._last_call = 0.0

    def remaining(self) -> int:
        return max(0, self.max_requests - self.requests_made)

    def _throttle(self) -> None:
        if self.rate <= 0:
            return
        minimum = 1.0 / self.rate
        delta = time.perf_counter() - self._last_call
        if delta < minimum:
            time.sleep(minimum - delta)
        self._last_call = time.perf_counter()

    def send(self, request: HttpRequest, note: str = "") -> Response:
        if self.requests_made >= self.max_requests:
            raise BudgetExhausted("request budget of %d exhausted" % self.max_requests)
        self._throttle()
        headers = dict(self.base_headers)
        for key, value in request.headers.items():
            headers[key] = value
        body = request.body.encode("utf-8", "replace") if isinstance(request.body, str) else request.body
        response: Optional[Response] = None
        for attempt in range(self.retries + 1):
            started = time.perf_counter()
            try:
                raw = self.session.request(
                    request.method,
                    request.url,
                    headers=headers,
                    data=body,
                    timeout=self.timeout,
                    allow_redirects=self.allow_redirects,
                )
                elapsed = time.perf_counter() - started
                response = Response(raw.status_code, dict(raw.headers), raw.text, elapsed, raw.url)
                break
            except requests.RequestException as exc:
                elapsed = time.perf_counter() - started
                if attempt >= self.retries:
                    response = Response(0, {}, "", elapsed, request.url, error="%s: %s" % (type(exc).__name__, exc))
        assert response is not None
        self.requests_made += 1
        self.history.append(Attempt(request, response, note))
        if len(self.history) > 500:
            self.history = self.history[-200:]
        return response
