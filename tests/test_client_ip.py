"""Which IP the rate limiter counts a request against, with and without proxies."""
import pytest
from cheema import TestClient

from app import main
from app.client_ip import client_ip, make_rate_limit_key
from app.config import get_settings

REAL = "203.0.113.9"


def scope(peer="10.0.0.5", forwarded=None, path="/auth/login"):
    headers = [(b"x-forwarded-for", value.encode()) for value in (forwarded or [])]
    return {"client": (peer, 5000), "headers": headers, "path": path}


def test_without_trusted_proxies_the_forwarded_header_is_ignored():
    assert client_ip(scope(forwarded=["198.51.100.1"]), hops=0) == "10.0.0.5"


def test_one_proxy_the_client_is_the_entry_it_appended():
    assert client_ip(scope(forwarded=[REAL]), hops=1) == REAL


def test_a_forged_leftmost_entry_does_not_change_the_client():
    """The balancer appends the real address, so whatever the client wrote sits to its left."""
    assert client_ip(scope(forwarded=[f"1.2.3.4, 5.6.7.8, {REAL}"]), hops=1) == REAL


def test_two_proxies_count_from_the_right():
    assert client_ip(scope(forwarded=[f"{REAL}, 10.1.1.1"]), hops=2) == REAL


def test_several_header_lines_are_read_as_one_list():
    assert client_ip(scope(forwarded=["1.2.3.4", REAL]), hops=1) == REAL


def test_too_few_entries_falls_back_to_the_connection_address():
    # Two proxies are configured but only one entry arrived: the request did not come through them.
    assert client_ip(scope(forwarded=[REAL]), hops=2) == "10.0.0.5"


def test_a_missing_header_falls_back_to_the_connection_address():
    assert client_ip(scope(), hops=1) == "10.0.0.5"


def test_a_missing_client_is_handled():
    assert client_ip({"headers": []}, hops=0) == "unknown"


def test_the_rate_limit_key_is_per_client_and_path():
    key = make_rate_limit_key(1)
    assert key(scope(forwarded=[REAL], path="/me")) == f"{REAL}:/me"
    assert key(scope(forwarded=[REAL], path="/auth/login")) != key(scope(forwarded=[REAL], path="/me"))


# --- through the real app --------------------------------------------------- #
def limited_app(monkeypatch, hops):
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2")
    monkeypatch.setenv("TRUSTED_PROXY_HOPS", str(hops))
    get_settings.cache_clear()
    return TestClient(main.create_app())


def statuses(app, forwarded, n=4):
    return [app.get("/me", headers={"host": "localhost", "x-forwarded-for": forwarded}).status_code for _ in range(n)]


def test_behind_a_proxy_each_real_client_gets_its_own_limit(monkeypatch):
    app = limited_app(monkeypatch, hops=1)
    assert statuses(app, "198.51.100.1") == [401, 401, 429, 429]
    assert statuses(app, "198.51.100.2") == [401, 401, 429, 429]   # another client, fresh bucket


@pytest.mark.parametrize("hops", [1])
def test_rotating_a_forged_address_does_not_escape_the_limit(monkeypatch, hops):
    app = limited_app(monkeypatch, hops)
    results = [
        app.get("/me", headers={"host": "localhost", "x-forwarded-for": f"9.9.9.{i}, {REAL}"}).status_code
        for i in range(4)
    ]
    assert results == [401, 401, 429, 429]


def test_without_proxy_trust_a_forged_header_cannot_dodge_the_limit(monkeypatch):
    app = limited_app(monkeypatch, hops=0)
    results = [
        app.get("/me", headers={"host": "localhost", "x-forwarded-for": f"9.9.9.{i}"}).status_code
        for i in range(4)
    ]
    assert results == [401, 401, 429, 429]
