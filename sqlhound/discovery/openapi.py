"""OpenAPI / Swagger driven target generation."""
from __future__ import annotations

import json
from typing import Any, Dict, List, Optional
from urllib.parse import urlencode

from ..core.request import HttpRequest


def load_spec(path: str) -> Dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        text = handle.read()
    if path.lower().endswith((".yaml", ".yml")):
        try:
            import yaml  # type: ignore
        except ImportError as exc:
            raise RuntimeError("PyYAML is required to read YAML specs (pip install pyyaml)") from exc
        return yaml.safe_load(text)
    return json.loads(text)


def _resolve(spec: Dict[str, Any], node: Any, depth: int = 0) -> Any:
    if depth > 8 or not isinstance(node, dict):
        return node
    reference = node.get("$ref")
    if isinstance(reference, str) and reference.startswith("#/"):
        target: Any = spec
        for part in reference[2:].split("/"):
            target = target.get(part, {}) if isinstance(target, dict) else {}
        return _resolve(spec, target, depth + 1)
    return node


def _sample(spec: Dict[str, Any], schema: Any, depth: int = 0) -> Any:
    schema = _resolve(spec, schema)
    if depth > 6 or not isinstance(schema, dict):
        return "1"
    kind = schema.get("type")
    if kind == "object" or "properties" in schema:
        return {key: _sample(spec, value, depth + 1) for key, value in schema.get("properties", {}).items()}
    if kind == "array":
        return [_sample(spec, schema.get("items", {}), depth + 1)]
    if kind in ("integer", "number"):
        return 1
    if kind == "boolean":
        return True
    return "1"


def requests_from_openapi(spec: Dict[str, Any], base_url: Optional[str] = None,
                          limit: int = 200) -> List[HttpRequest]:
    servers = spec.get("servers") or []
    base = (base_url or (servers[0].get("url") if servers else "") or "").rstrip("/")
    out: List[HttpRequest] = []
    for path, item in (spec.get("paths") or {}).items():
        item = _resolve(spec, item)
        if not isinstance(item, dict):
            continue
        shared = item.get("parameters") or []
        for method in ("get", "post", "put", "patch", "delete"):
            operation = item.get(method)
            if not isinstance(operation, dict):
                continue
            parameters = list(shared) + list(operation.get("parameters") or [])
            url = base + path
            query: List[tuple] = []
            headers: Dict[str, str] = {}
            for parameter in parameters:
                parameter = _resolve(spec, parameter)
                if not isinstance(parameter, dict):
                    continue
                name = parameter.get("name")
                location = parameter.get("in")
                if not name:
                    continue
                if location == "path":
                    url = url.replace("{%s}" % name, "1")
                elif location == "query":
                    query.append((name, "1"))
                elif location == "header":
                    headers[name] = "1"
            body = None
            request_body = _resolve(spec, operation.get("requestBody")) if operation.get("requestBody") else None
            if isinstance(request_body, dict):
                content = request_body.get("content") or {}
                if "application/json" in content:
                    sample = _sample(spec, (content["application/json"] or {}).get("schema", {}))
                    body = json.dumps(sample)
                    headers["Content-Type"] = "application/json"
                elif "application/x-www-form-urlencoded" in content:
                    sample = _sample(spec, (content["application/x-www-form-urlencoded"] or {}).get("schema", {}))
                    body = urlencode(list(sample.items())) if isinstance(sample, dict) else "a=1"
                    headers["Content-Type"] = "application/x-www-form-urlencoded"
            if query:
                url += ("&" if "?" in url else "?") + urlencode(query)
            out.append(HttpRequest(method.upper(), url, headers, body))
            if len(out) >= limit:
                return out
    return out
