from sqlhound.core.client import Response
from sqlhound.core.waf import classify, fingerprint, is_blocked


def response(status=200, headers=None, text="", elapsed=0.01):
    return Response(status, headers or {}, text, elapsed, "http://target/")


def test_fingerprint_cloudflare():
    guess = fingerprint(response(403, {"Server": "cloudflare", "CF-Ray": "8a1b2c3d"}, "blocked"))
    assert guess is not None
    assert "cloudflare" in guess.describe().lower()


def test_fingerprint_unknown_is_none():
    assert fingerprint(response(200, {"Server": "nginx"}, "<html>ok</html>")) is None


def test_classify_block_and_ok():
    assert classify(response(403, {}, "Access denied"), 500) == "blocked"
    assert classify(response(200, {}, "<html>" + "x" * 400 + "</html>"), 500) == "ok"
    assert is_blocked(response(429, {}, "slow down"), 500)
    assert classify(response(200, {}, "tiny"), 4000) == "blocked"


def test_generic_page_text_is_not_a_challenge():
    page = ("<html><body>Invalid request. Please check the form and try again."
            + "x" * 200 + "</body></html>")
    assert classify(response(200, {}, page), 500) == "ok"


def test_short_sql_error_is_not_a_waf_block():
    body = "You have an error in your SQL syntax; check the manual near '1''' at line 1"
    assert classify(response(200, {}, body), 4538) == "ok"
