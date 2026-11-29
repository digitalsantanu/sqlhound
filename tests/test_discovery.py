import json

from sqlhound.core.client import Response
from sqlhound.discovery import crawl, graphql, openapi


class FakeClient:
    def __init__(self, pages):
        self.pages = pages
        self.seen = []

    def send(self, request):
        self.seen.append(request.url)
        return Response(200, {}, self.pages.get(request.url, "<html></html>"), 0.01, request.url)


def test_openapi_builds_query_and_json_requests():
    spec = {
        "servers": [{"url": "http://api.test"}],
        "paths": {
            "/items": {
                "get": {"parameters": [
                    {"name": "q", "in": "query"},
                    {"name": "X-Trace", "in": "header"},
                ]}
            },
            "/items/{id}": {
                "post": {
                    "parameters": [{"name": "id", "in": "path"}],
                    "requestBody": {"content": {"application/json": {"schema": {
                        "type": "object",
                        "properties": {"name": {"type": "string"}, "n": {"type": "integer"}},
                    }}}},
                }
            },
        },
    }
    requests = openapi.requests_from_openapi(spec)
    assert len(requests) == 2
    get_request = [item for item in requests if item.method == "GET"][0]
    assert get_request.url == "http://api.test/items?q=1"
    assert get_request.headers["X-Trace"] == "1"
    post_request = [item for item in requests if item.method == "POST"][0]
    assert post_request.url == "http://api.test/items/1"
    assert json.loads(post_request.body) == {"name": "1", "n": 1}


def test_graphql_builds_one_request_per_argument():
    schema = {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": None,
        "types": [{"name": "Query", "fields": [
            {"name": "product", "args": [{"name": "id", "type": {"kind": "SCALAR", "name": "Int"}}]},
            {"name": "search", "args": [{"name": "term", "type": {"kind": "SCALAR", "name": "String"}}]},
        ]}],
    }}
    requests = graphql.requests_from_schema(schema, "http://h/graphql")
    assert len(requests) == 2
    numeric, string = requests
    assert numeric.template_mode == "raw" and "id: {{INJ}}" in numeric.body
    assert string.template_mode == "json_string" and 'term: \\"{{INJ}}\\"' in string.body


def test_crawl_finds_forms_and_links():
    pages = {
        "http://h/": (
            '<form action="/login" method="post">'
            '<input name="user"><input name="pass" type="password"></form>'
            '<a href="/view?id=3">v</a><a href="http://other/out">o</a>'
        ),
    }
    client = FakeClient(pages)
    requests = crawl.crawl(client, "http://h/", max_pages=2)
    assert any(item.method == "POST" and item.url == "http://h/login" for item in requests)
    assert any(item.method == "GET" and item.url == "http://h/view?id=3" for item in requests)
    assert not any("other" in item.url for item in requests)
