import json

from sqlhound.core.request import (
    SENTINEL, HttpRequest, filter_points, injection_points, parse_raw_request, render,
    request_from_url,
)


def test_query_points_and_render_encoding():
    request = HttpRequest("GET", "http://h/p?a=1&b=two&a=3")
    points = injection_points(request)
    query = [point for point in points if point.kind == "query"]
    assert [(point.name, point.index) for point in query] == [("a", 0), ("b", 1), ("a", 2)]
    mutated = render(request, query[1], "1 AND 1=1")
    assert "b=1%20AND%201%3D1" in mutated.url
    assert mutated.url.count("a=") == 2


def test_json_points_and_render():
    body = json.dumps({"id": 7, "user": {"name": "bob"}})
    request = HttpRequest("POST", "http://h/api", {"Content-Type": "application/json"}, body)
    points = [point for point in injection_points(request) if point.kind == "json"]
    assert {point.name for point in points} == {"id", "user.name"}
    mutated = render(request, points[0], "1 AND 1=1")
    assert json.loads(mutated.body)["id"] == "1 AND 1=1"
    assert json.loads(mutated.body)["user"]["name"] == "bob"


def test_form_and_cookie_points():
    request = HttpRequest("POST", "http://h/login",
                          {"Content-Type": "application/x-www-form-urlencoded", "Cookie": "sid=9; theme=dark"},
                          "user=bob&pass=x")
    kinds = {(point.kind, point.name) for point in injection_points(request)}
    assert ("form", "user") in kinds and ("form", "pass") in kinds
    assert ("cookie", "sid") in kinds and ("cookie", "theme") in kinds


def test_template_rendering_modes():
    raw = HttpRequest("POST", "http://h/graphql", {"Content-Type": "application/json"},
                      '{"query": "query { p(id: %s) }"}' % SENTINEL)
    point = [item for item in injection_points(raw) if item.kind == "template"][0]
    assert point.mode == "raw"
    assert "1 AND 1=1" in render(raw, point, "1 AND 1=1").body

    quoted = HttpRequest("POST", "http://h/graphql", {"Content-Type": "application/json"},
                         '{"query": "query { p(t: \\"%s\\") }"}' % SENTINEL, template_mode="json_string")
    point = [item for item in injection_points(quoted) if item.kind == "template"][0]
    body = json.loads(render(quoted, point, 'x" OR 1=1--').body)
    # the payload's quote must survive JSON escaping and decode back to a quote
    assert 'x" OR 1=1--' in body["query"]


def test_parse_raw_request():
    raw = "POST /login HTTP/1.1\nHost: example.test\nContent-Type: application/x-www-form-urlencoded\n\nu=1&p=2"
    request = parse_raw_request(raw)
    assert request.method == "POST" and request.url == "https://example.test/login"
    assert request.body == "u=1&p=2"


def test_request_from_url_promotes_data_to_post():
    request = request_from_url("http://h/x", data="a=1")
    assert request.method == "POST" and request.body == "a=1"
    assert request.header("Content-Type") == "application/x-www-form-urlencoded"


def test_duplicate_json_detection_survives_lists():
    request = HttpRequest("POST", "http://h/x", {"Content-Type": "application/json"},
                          json.dumps({"items": [{"id": 1}, {"id": 2}]}))
    names = [point.name for point in injection_points(request) if point.kind == "json"]
    assert "items.0.id" in names and "items.1.id" in names

def test_custom_x_headers_are_points_but_hop_headers_are_not():
    request = HttpRequest("GET", "http://h/p", {
        "X-Item": "1",
        "X-Requested-With": "XMLHttpRequest",
        "X-Csrf-Token": "abc",
        "Accept": "*/*",
        "Content-Type": "text/plain",
    })
    names = {point.name for point in injection_points(request) if point.kind == "header"}
    assert "X-Item" in names
    assert "X-Requested-With" not in names
    assert "X-Csrf-Token" not in names
    assert "Accept" not in names

def test_level_filters_cookie_and_header_points():
    request = HttpRequest("GET", "http://h/p?a=1", {"Cookie": "sid=1", "X-Item": "1"})
    baseline = injection_points(request)
    assert any(point.kind == "cookie" for point in baseline)
    assert any(point.kind == "header" for point in baseline)
    assert all(point.kind not in ("cookie", "header")
               for point in filter_points(baseline, 1))
    assert len(filter_points(baseline, 2)) == len(baseline)
