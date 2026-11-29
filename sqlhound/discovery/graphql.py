"""GraphQL introspection driven target generation.

sqlmap and ghauri expect a URL plus parameters; GraphQL puts the injection point
inside a JSON query document, which neither models. Here each argument of each
query/mutation becomes its own template request.
"""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from ..core.client import Client
from ..core.request import HttpRequest

INTROSPECTION = (
    "query IntrospectionQuery { __schema { queryType { name } mutationType { name } "
    "types { name kind fields { name args { name type { kind name ofType { kind name "
    "ofType { kind name ofType { kind name } } } } } } } } }"
)


def _unwrap(type_ref: Dict[str, Any]) -> str:
    node = type_ref or {}
    while node.get("kind") in ("NON_NULL", "LIST") and node.get("ofType"):
        node = node["ofType"]
    return node.get("name") or "String"


def fetch_schema(client: Client, url: str, headers: Optional[Dict[str, str]] = None) -> Optional[Dict[str, Any]]:
    body = json.dumps({"query": INTROSPECTION})
    merged = {"Content-Type": "application/json"}
    merged.update(headers or {})
    response = client.send(HttpRequest("POST", url, merged, body))
    if response.error or response.status >= 400:
        return None
    try:
        payload = json.loads(response.text)
    except ValueError:
        return None
    if payload.get("errors") or not payload.get("data"):
        return None
    return payload["data"]


def requests_from_schema(data: Dict[str, Any], url: str,
                         headers: Optional[Dict[str, str]] = None, limit: int = 80) -> List[HttpRequest]:
    schema = data.get("__schema") or {}
    types = {entry.get("name"): entry for entry in schema.get("types") or []}
    query_root = (schema.get("queryType") or {}).get("name")
    mutation_root = (schema.get("mutationType") or {}).get("name")
    out: List[HttpRequest] = []
    for root_name, operation in ((query_root, "query"), (mutation_root, "mutation")):
        if not root_name:
            continue
        root = types.get(root_name) or {}
        for field in root.get("fields") or []:
            arguments = field.get("args") or []
            for target_index, argument in enumerate(arguments):
                parts = []
                for index, arg in enumerate(arguments):
                    type_name = _unwrap(arg.get("type") or {})
                    quoted = type_name in ("String", "ID")
                    if index == target_index:
                        parts.append('%s: "{{INJ}}"' % arg["name"] if quoted else "%s: {{INJ}}" % arg["name"])
                    elif type_name in ("Int", "Float"):
                        parts.append("%s: 1" % arg["name"])
                    elif type_name == "Boolean":
                        parts.append("%s: true" % arg["name"])
                    else:
                        parts.append('%s: "1"' % arg["name"])
                document = "%s { %s(%s) { __typename } }" % (operation, field["name"], ", ".join(parts))
                mode = "json_string" if _unwrap(arguments[target_index].get("type") or {}) in ("String", "ID") else "raw"
                merged = {"Content-Type": "application/json"}
                merged.update(headers or {})
                out.append(HttpRequest("POST", url, merged, json.dumps({"query": document}), template_mode=mode))
                if len(out) >= limit:
                    return out
    return out
