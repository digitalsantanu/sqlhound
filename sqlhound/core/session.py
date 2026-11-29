"""Login flows and cookie persistence for authenticated scans."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Dict, Optional

import requests

from .client import Client


@dataclass
class LoginFlow:
    url: str
    data: Dict[str, str] = field(default_factory=dict)
    token_field: str = "user_token"
    token_regex: Optional[str] = None


def extract_token(html: str, token_field: str, pattern: Optional[str] = None) -> str:
    """Find a CSRF token in a hidden input, or with an explicit regex."""
    if pattern:
        match = re.search(pattern, html)
    else:
        match = re.search(
            r"name=['\"]%s['\"]\s+value=['\"]([^'\"]+)['\"]" % re.escape(token_field), html)
    return match.group(1) if match else ""


def login(client: Client, flow: LoginFlow) -> requests.Response:
    """GET the login page for cookies/token, then POST the credentials."""
    page = client.session.get(flow.url, timeout=client.timeout)
    token = extract_token(page.text, flow.token_field, flow.token_regex)
    data = dict(flow.data)
    if token:
        data[flow.token_field] = token
    return client.session.post(flow.url, data=data, timeout=client.timeout,
                               allow_redirects=True)


def save_cookies(client: Client, path: str) -> int:
    cookies = requests.utils.dict_from_cookiejar(client.session.cookies)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(cookies, handle, indent=2, sort_keys=True)
    return len(cookies)


def load_cookies(client: Client, path: str) -> int:
    with open(path, "r", encoding="utf-8") as handle:
        cookies = json.load(handle)
    client.session.cookies.update(cookies)
    return len(cookies)
