from sqlhound.core.client import Client
from sqlhound.core.session import extract_token, load_cookies, save_cookies


def test_token_single_quotes():
    html = "<input type='hidden' name='user_token' value='a1b2c3' />"
    assert extract_token(html, "user_token") == "a1b2c3"


def test_token_double_quotes():
    html = '<input name="csrf" value="xyz" type="hidden">'
    assert extract_token(html, "csrf") == "xyz"


def test_token_explicit_regex():
    html = 'var token = "tok-42";'
    assert extract_token(html, "ignored", r'token = "([^"]+)"') == "tok-42"


def test_token_missing_returns_empty_string():
    assert extract_token("<html>no form</html>", "user_token") == ""


def test_cookie_roundtrip(tmp_path):
    client = Client()
    client.session.cookies.set("PHPSESSID", "abc", domain="127.0.0.1", path="/")
    client.session.cookies.set("security", "low", domain="127.0.0.1", path="/")
    path = tmp_path / "cookies.json"
    assert save_cookies(client, str(path)) == 2
    restored = Client()
    assert load_cookies(restored, str(path)) == 2
    jar = restored.session.cookies.get_dict()
    assert jar == {"PHPSESSID": "abc", "security": "low"}
