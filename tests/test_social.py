import base64
import hashlib
from urllib.parse import parse_qs, urlparse

import pytest
import requests

from app import social


def b64url_sha256(value: str) -> str:
    digest = hashlib.sha256(value.encode()).digest()
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode()


def test_pkce_challenge_is_s256_of_the_verifier():
    verifier, challenge = social.make_pkce_pair()
    assert challenge == b64url_sha256(verifier)


def test_pkce_verifier_meets_rfc7636_length_and_alphabet():
    verifier, _ = social.make_pkce_pair()
    assert 43 <= len(verifier) <= 128
    assert set(verifier) <= set("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")


def test_pkce_pairs_are_unique():
    assert social.make_pkce_pair()[0] != social.make_pkce_pair()[0]


def test_login_url_points_at_the_hosted_ui_with_the_right_parameters():
    data = social.build_login_url("https://app.test/callback")
    url = urlparse(data["url"])
    query = {k: v[0] for k, v in parse_qs(url.query).items()}

    assert f"{url.scheme}://{url.netloc}{url.path}" == (
        "https://test-domain.auth.us-east-1.amazoncognito.com/oauth2/authorize"
    )
    assert query["client_id"] == "test-client-id"
    assert query["response_type"] == "code"
    assert query["redirect_uri"] == "https://app.test/callback"
    assert query["identity_provider"] == "GoogleOIDC"
    assert query["code_challenge_method"] == "S256"
    assert query["state"] == data["state"]
    assert query["code_challenge"] == b64url_sha256(data["code_verifier"])


def test_each_login_gets_a_fresh_state():
    assert social.build_login_url("https://app.test/callback")["state"] != (
        social.build_login_url("https://app.test/callback")["state"]
    )


def test_unsupported_provider_is_rejected():
    with pytest.raises(ValueError):
        social.build_login_url("https://app.test/callback", provider="Facebook")


class FakeResponse:
    def __init__(self, payload=None, error=None):
        self._payload, self._error = payload, error

    def raise_for_status(self):
        if self._error:
            raise self._error

    def json(self):
        return self._payload


def test_exchange_code_posts_the_code_and_verifier_with_client_basic_auth(monkeypatch):
    captured = {}

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return FakeResponse({"access_token": "a", "id_token": "i", "refresh_token": "r"})

    monkeypatch.setattr(social.requests, "post", fake_post)
    tokens = social.exchange_code("auth-code", "https://app.test/callback", "the-verifier")

    assert captured["url"] == "https://test-domain.auth.us-east-1.amazoncognito.com/oauth2/token"
    assert captured["data"] == {
        "grant_type": "authorization_code",
        "client_id": "test-client-id",
        "code": "auth-code",
        "redirect_uri": "https://app.test/callback",
        "code_verifier": "the-verifier",
    }
    assert captured["auth"] == ("test-client-id", "test-client-secret-0123456789")
    assert captured["timeout"] == 10
    assert tokens["access_token"] == "a"


def test_exchange_code_propagates_http_errors(monkeypatch):
    error = requests.HTTPError("400 Client Error")
    monkeypatch.setattr(social.requests, "post", lambda url, **kw: FakeResponse(error=error))
    with pytest.raises(requests.HTTPError):
        social.exchange_code("bad", "https://app.test/callback", "v")


def test_apple_login_url_names_the_apple_identity_provider():
    url = social.build_login_url("myapp://auth/callback", "SignInWithApple")["url"]
    assert "identity_provider=SignInWithApple" in url
    assert "redirect_uri=myapp%3A%2F%2Fauth%2Fcallback" in url
