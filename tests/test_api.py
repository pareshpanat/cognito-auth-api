"""HTTP-level tests: the real py-cheema-api app, with the Cognito service layer faked.

These check routing, validation, status codes, response shapes and that handlers
pass the right values to the service. (Cognito call parameters themselves are
covered in test_cognito_service.py.)
"""
import jwt
import pytest
import requests
from botocore.exceptions import ClientError

from app import cognito_service as svc
from app import jwt_verifier, main, social
from app.config import get_settings
from tests.helpers import HostTestClient as TestClient

EMAIL = "ada@example.com"
PASSWORD = "Str0ng!Passw0rd#"
REDIRECT = "https://app.test/callback"
ID_TOKEN = jwt.encode({"cognito:username": "uuid-1", "sub": "uuid-1"}, "k" * 32, algorithm="HS256")
TOKENS = {"AccessToken": "access-1", "IdToken": ID_TOKEN, "RefreshToken": "refresh-1", "ExpiresIn": 3600}
BEARER = {"authorization": "Bearer access-1"}


def client_error(code):
    return ClientError({"Error": {"Code": code, "Message": "aws internal detail"}}, "Op")


@pytest.fixture
def client():
    main.pending_logins._items.clear()
    return TestClient(main.app)


@pytest.fixture
def fake(monkeypatch):
    """Replace service functions; records calls and returns/raises what the test sets."""

    class Fake:
        def __init__(self):
            self.calls = []

        def set(self, name, result=None, raises=None):
            def impl(*args):
                self.calls.append((name, args))
                if raises:
                    raise raises
                return result

            monkeypatch.setattr(svc, name, impl)

        def called(self, name):
            return [args for n, args in self.calls if n == name]

    return Fake()


# ------------------------------ registration ------------------------------ #
def test_signup_creates_the_account(client, fake):
    fake.set("sign_up", {"UserSub": "x"})
    r = client.post("/auth/signup", json={"email": EMAIL, "password": PASSWORD, "name": "Ada"})
    assert r.status_code == 201
    assert fake.called("sign_up") == [(EMAIL, PASSWORD, "Ada")]


@pytest.mark.parametrize(
    "payload",
    [
        {"email": "not-an-email", "password": PASSWORD, "name": "Ada"},
        {"email": EMAIL, "password": "short", "name": "Ada"},
        {"email": EMAIL, "password": PASSWORD, "name": ""},
        {"email": EMAIL, "password": PASSWORD},
        {},
    ],
)
def test_signup_validates_input_before_calling_cognito(client, fake, payload):
    fake.set("sign_up", {})
    assert client.post("/auth/signup", json=payload).status_code == 422
    assert fake.called("sign_up") == []


def test_signup_duplicate_email_is_a_409(client, fake):
    fake.set("sign_up", raises=client_error("UsernameExistsException"))
    r = client.post("/auth/signup", json={"email": EMAIL, "password": PASSWORD, "name": "Ada"})
    assert r.status_code == 409


def test_signup_weak_password_rejected_by_cognito_is_a_400(client, fake):
    fake.set("sign_up", raises=client_error("InvalidPasswordException"))
    r = client.post("/auth/signup", json={"email": EMAIL, "password": PASSWORD, "name": "Ada"})
    assert r.status_code == 400


def test_confirm_account(client, fake):
    fake.set("confirm_sign_up", {})
    r = client.post("/auth/confirm", json={"email": EMAIL, "code": "123456"})
    assert r.status_code == 200
    assert fake.called("confirm_sign_up") == [(EMAIL, "123456")]


def test_confirm_with_wrong_code_is_a_400(client, fake):
    fake.set("confirm_sign_up", raises=client_error("CodeMismatchException"))
    assert client.post("/auth/confirm", json={"email": EMAIL, "code": "000000"}).status_code == 400


def test_resend_code_never_reveals_whether_the_account_exists(client, fake):
    fake.set("resend_confirmation_code", {})
    known = client.post("/auth/resend-code", json={"email": EMAIL})
    fake.set("resend_confirmation_code", raises=client_error("UserNotFoundException"))
    unknown = client.post("/auth/resend-code", json={"email": "nobody@example.com"})
    assert known.status_code == unknown.status_code == 200
    assert known.json() == unknown.json()


# ------------------------------ login & MFA ------------------------------- #
def test_login_returns_tokens_and_the_internal_username(client, fake):
    fake.set("login", {"AuthenticationResult": TOKENS})
    r = client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 200
    assert r.json() == {
        "access_token": "access-1",
        "id_token": ID_TOKEN,
        "refresh_token": "refresh-1",
        "expires_in": 3600,
        "username": "uuid-1",
    }


def test_login_with_mfa_returns_a_challenge_instead_of_tokens(client, fake):
    fake.set(
        "login",
        {"ChallengeName": "SOFTWARE_TOKEN_MFA", "Session": "sess", "ChallengeParameters": {"USERNAME": "uuid-1"}},
    )
    body = client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD}).json()
    assert body == {"challenge": "SOFTWARE_TOKEN_MFA", "session": "sess", "username": "uuid-1"}


def test_wrong_password_is_a_401_with_a_generic_message(client, fake):
    fake.set("login", raises=client_error("NotAuthorizedException"))
    r = client.post("/auth/login", json={"email": EMAIL, "password": "wrong"})
    assert r.status_code == 401
    assert "aws internal detail" not in r.text


def test_unconfirmed_user_gets_a_403(client, fake):
    fake.set("login", raises=client_error("UserNotConfirmedException"))
    assert client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD}).status_code == 403


def test_unexpected_cognito_errors_become_a_generic_500(client, fake):
    fake.set("login", raises=client_error("InternalErrorException"))
    r = client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD})
    assert r.status_code == 500
    assert "aws internal detail" not in r.text


def test_mfa_verify_completes_login(client, fake):
    fake.set("respond_to_mfa", {"AuthenticationResult": TOKENS})
    r = client.post("/auth/mfa/verify", json={"username": "uuid-1", "session": "sess", "code": "123456"})
    assert r.status_code == 200
    assert r.json()["access_token"] == "access-1"
    assert fake.called("respond_to_mfa") == [("uuid-1", "sess", "123456")]


def test_mfa_code_must_be_six_digits(client, fake):
    fake.set("respond_to_mfa", {})
    r = client.post("/auth/mfa/verify", json={"username": "uuid-1", "session": "s", "code": "12"})
    assert r.status_code == 422


def test_refresh_returns_new_tokens(client, fake):
    without_refresh_token = {k: v for k, v in TOKENS.items() if k != "RefreshToken"}
    fake.set("refresh_tokens", {"AuthenticationResult": without_refresh_token})
    r = client.post("/auth/refresh", json={"username": "uuid-1", "refresh_token": "refresh-1"})
    assert r.status_code == 200
    assert r.json()["access_token"] == "access-1"
    assert r.json()["refresh_token"] is None   # Cognito does not rotate it on refresh
    assert fake.called("refresh_tokens") == [("uuid-1", "refresh-1")]


def test_logout_calls_global_sign_out_with_the_bearer_token(client, fake):
    fake.set("logout", {})
    assert client.post("/auth/logout", headers=BEARER).status_code == 200
    assert fake.called("logout") == [("access-1",)]


def test_logout_without_a_token_is_a_401(client, fake):
    fake.set("logout", {})
    assert client.post("/auth/logout").status_code == 401
    assert fake.called("logout") == []


# --------------------------------- OTP ------------------------------------ #
def test_otp_start_returns_the_session_to_resume_with(client, fake):
    fake.set("start_otp_login", {"session": "otp-sess", "username": "uuid-1", "hint": "Enter the code"})
    r = client.post("/auth/otp/start", json={"email": EMAIL})
    assert r.status_code == 200
    assert r.json() == {"session": "otp-sess", "username": "uuid-1", "hint": "Enter the code"}


def test_otp_start_for_unknown_user_returns_the_same_shape(client, fake):
    fake.set("start_otp_login", raises=client_error("UserNotFoundException"))
    r = client.post("/auth/otp/start", json={"email": "nobody@example.com"})
    assert r.status_code == 200
    assert set(r.json()) == {"session", "username", "hint"}


def test_otp_verify_success_returns_tokens(client, fake):
    fake.set("verify_otp", {"AuthenticationResult": TOKENS})
    r = client.post("/auth/otp/verify", json={"username": "uuid-1", "session": "s", "otp": "654321"})
    assert r.status_code == 200
    assert r.json()["access_token"] == "access-1"
    assert fake.called("verify_otp") == [("uuid-1", "s", "654321")]


def test_otp_verify_wrong_code_returns_a_session_to_retry_with(client, fake):
    fake.set("verify_otp", {"ChallengeName": "CUSTOM_CHALLENGE", "Session": "next"})
    r = client.post("/auth/otp/verify", json={"username": "uuid-1", "session": "s", "otp": "000000"})
    assert r.status_code == 200
    assert r.json() == {"retry": True, "session": "next", "username": "uuid-1"}


def test_otp_verify_after_too_many_attempts_is_a_401(client, fake):
    fake.set("verify_otp", raises=client_error("NotAuthorizedException"))
    r = client.post("/auth/otp/verify", json={"username": "uuid-1", "session": "s", "otp": "000000"})
    assert r.status_code == 401


# ------------------------------ social login ------------------------------ #
def test_social_login_returns_a_cognito_authorize_url(client):
    r = client.get("/auth/social/login", params={"redirect_uri": REDIRECT})
    assert r.status_code == 200
    assert r.json()["url"].startswith(
        "https://test-domain.auth.us-east-1.amazoncognito.com/oauth2/authorize?"
    )
    assert len(main.pending_logins) == 1


def test_social_login_rejects_redirect_uris_that_are_not_allow_listed(client):
    r = client.get("/auth/social/login", params={"redirect_uri": "https://evil.example.com/steal"})
    assert r.status_code == 400
    assert len(main.pending_logins) == 0


def test_social_login_rejects_unknown_providers(client):
    r = client.get("/auth/social/login", params={"redirect_uri": REDIRECT, "provider": "Myspace"})
    assert r.status_code == 400


def start_social(client):
    url = client.get("/auth/social/login", params={"redirect_uri": REDIRECT}).json()["url"]
    return dict(p.split("=", 1) for p in url.split("?", 1)[1].split("&"))["state"]


def test_social_callback_exchanges_the_code_with_the_stored_verifier(client, monkeypatch):
    state = start_social(client)
    seen = {}

    def fake_exchange(code, redirect_uri, verifier):
        seen.update(code=code, redirect_uri=redirect_uri, verifier=verifier)
        return {"access_token": "a", "id_token": ID_TOKEN, "refresh_token": "r"}

    monkeypatch.setattr(social, "exchange_code", fake_exchange)
    r = client.get("/auth/social/callback", params={"code": "auth-code", "state": state})

    assert r.status_code == 200
    assert r.json()["access_token"] == "a"
    assert r.json()["username"] == "uuid-1"   # needed by /auth/refresh
    assert seen["code"] == "auth-code"
    assert seen["redirect_uri"] == REDIRECT
    assert len(seen["verifier"]) >= 43   # the PKCE verifier created at login time


def test_social_callback_with_unknown_state_is_rejected(client, monkeypatch):
    monkeypatch.setattr(social, "exchange_code", lambda *a: pytest.fail("must not exchange"))
    r = client.get("/auth/social/callback", params={"code": "c", "state": "forged-state"})
    assert r.status_code == 400


def test_social_callback_state_cannot_be_replayed(client, monkeypatch):
    state = start_social(client)
    monkeypatch.setattr(social, "exchange_code", lambda *a: {"access_token": "a", "id_token": ID_TOKEN})
    assert client.get("/auth/social/callback", params={"code": "c", "state": state}).status_code == 200
    assert client.get("/auth/social/callback", params={"code": "c", "state": state}).status_code == 400


def test_social_callback_maps_token_endpoint_failures_to_502(client, monkeypatch):
    state = start_social(client)

    def boom(*args):
        raise requests.ConnectionError("cognito unreachable")

    monkeypatch.setattr(social, "exchange_code", boom)
    assert client.get("/auth/social/callback", params={"code": "c", "state": state}).status_code == 502


# ----------------------------- password reset ----------------------------- #
def test_forgot_password_is_identical_for_known_and_unknown_accounts(client, fake):
    fake.set("forgot_password", {})
    known = client.post("/auth/forgot-password", json={"email": EMAIL})
    fake.set("forgot_password", raises=client_error("UserNotFoundException"))
    unknown = client.post("/auth/forgot-password", json={"email": "nobody@example.com"})
    assert known.status_code == unknown.status_code == 200
    assert known.json() == unknown.json()


def test_reset_password(client, fake):
    fake.set("confirm_forgot_password", {})
    r = client.post(
        "/auth/reset-password", json={"email": EMAIL, "code": "123456", "new_password": "N3w!Passw0rd#xx"}
    )
    assert r.status_code == 200
    assert fake.called("confirm_forgot_password") == [(EMAIL, "123456", "N3w!Passw0rd#xx")]


def test_reset_password_with_an_expired_code_is_a_400(client, fake):
    fake.set("confirm_forgot_password", raises=client_error("ExpiredCodeException"))
    r = client.post(
        "/auth/reset-password", json={"email": EMAIL, "code": "123456", "new_password": "N3w!Passw0rd#xx"}
    )
    assert r.status_code == 400


# ------------------------------ protected routes -------------------------- #
def test_me_requires_a_bearer_token(client):
    assert client.get("/me").status_code == 401
    assert client.get("/me", headers={"authorization": "Basic abc"}).status_code == 401
    assert client.get("/me", headers={"authorization": "Bearer"}).status_code == 401


def test_me_rejects_invalid_tokens(client, monkeypatch):
    def reject(token):
        raise jwt_verifier.InvalidTokenError("bad")

    monkeypatch.setattr(jwt_verifier, "verify_access_token", reject)
    assert client.get("/me", headers=BEARER).status_code == 401


def test_me_returns_the_claims_of_a_valid_token(client, monkeypatch):
    monkeypatch.setattr(
        jwt_verifier, "verify_access_token", lambda token: {"sub": "uuid-1", "username": "uuid-1"}
    )
    r = client.get("/me", headers=BEARER)
    assert r.status_code == 200
    assert r.json() == {"sub": "uuid-1", "username": "uuid-1"}


def test_totp_setup_returns_the_secret(client, fake):
    fake.set("start_totp_enrollment", "JBSWY3DPEHPK3PXP")
    r = client.post("/auth/mfa/totp/setup", headers=BEARER)
    assert r.status_code == 200
    assert r.json() == {"secret": "JBSWY3DPEHPK3PXP"}


def test_totp_setup_requires_authentication(client, fake):
    fake.set("start_totp_enrollment", "x")
    assert client.post("/auth/mfa/totp/setup").status_code == 401


def test_totp_confirm_success(client, fake):
    fake.set("finish_totp_enrollment", None)
    r = client.post("/auth/mfa/totp/confirm", json={"code": "123456"}, headers=BEARER)
    assert r.status_code == 200
    assert fake.called("finish_totp_enrollment") == [("access-1", "123456")]


def test_totp_confirm_with_a_bad_code_is_a_400(client, fake):
    fake.set("finish_totp_enrollment", raises=svc.TotpVerificationError("no"))
    r = client.post("/auth/mfa/totp/confirm", json={"code": "000000"}, headers=BEARER)
    assert r.status_code == 400


# ------------------------------ app plumbing ------------------------------ #
def test_openapi_document_lists_the_auth_routes(client):
    paths = client.get("/openapi.json").json()["paths"]
    for route in ("/auth/signup", "/auth/login", "/auth/otp/start", "/auth/social/login", "/me"):
        assert route in paths


def test_cors_allows_only_configured_origins(client):
    allowed = client.get("/openapi.json", headers={"origin": "https://app.test"})
    other = client.get("/openapi.json", headers={"origin": "https://evil.example.com"})
    assert allowed.headers.get("access-control-allow-origin") == "https://app.test"
    assert "access-control-allow-origin" not in other.headers


def test_rate_limit_returns_429_once_exceeded(monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_PER_MINUTE", "2")
    get_settings.cache_clear()
    limited = TestClient(main.create_app())
    statuses = [limited.get("/me").status_code for _ in range(4)]
    assert statuses[:2] == [401, 401]   # reached the handler
    assert statuses[2:] == [429, 429]   # blocked by the limiter


def test_untrusted_host_header_is_rejected(client):
    r = client.get("/me", headers={"host": "evil.example.com"})
    assert r.status_code == 400


def test_responses_carry_a_request_id(client):
    r = client.get("/me")
    assert r.headers.get("x-request-id")


def test_docs_are_disabled_in_production_by_default(monkeypatch):
    monkeypatch.setenv("APP_ENV", "prod")
    monkeypatch.delenv("ENABLE_DOCS", raising=False)
    get_settings.cache_clear()
    prod = TestClient(main.create_app())
    assert prod.get("/openapi.json").status_code == 404
    assert prod.get("/docs").status_code == 404


def test_docs_can_be_enabled_explicitly_in_production(monkeypatch):
    monkeypatch.setenv("APP_ENV", "prod")
    monkeypatch.setenv("ENABLE_DOCS", "true")
    get_settings.cache_clear()
    assert TestClient(main.create_app()).get("/openapi.json").status_code == 200


# ------------------------------ MFA challenges ---------------------------- #
def mfa_challenge(**params):
    return {"ChallengeName": "SOFTWARE_TOKEN_MFA", "Session": "sess", "ChallengeParameters": params}


@pytest.mark.parametrize(
    "params,username", [({"USER_ID_FOR_SRP": "uuid-1"}, "uuid-1"), ({}, EMAIL)]
)
def test_login_mfa_challenge_always_names_the_user(client, fake, params, username):
    fake.set("login", mfa_challenge(**params))
    body = client.post("/auth/login", json={"email": EMAIL, "password": PASSWORD}).json()
    assert body["username"] == username


def test_otp_verify_passes_on_an_mfa_challenge(client, fake):
    fake.set("verify_otp", mfa_challenge(USER_ID_FOR_SRP="uuid-1"))
    r = client.post("/auth/otp/verify", json={"username": "uuid-1", "session": "s", "otp": "123456"})
    assert r.json() == {"challenge": "SOFTWARE_TOKEN_MFA", "session": "sess", "username": "uuid-1"}


def test_totp_confirm_with_a_code_cognito_rejects_is_a_400(client, fake):
    fake.set("finish_totp_enrollment", raises=client_error("EnableSoftwareTokenMFAException"))
    r = client.post("/auth/mfa/totp/confirm", json={"code": "000000"}, headers=BEARER)
    assert r.status_code == 400


# ----------------------------- hidden failures ---------------------------- #
HIDDEN_ERROR_ROUTES = [
    ("/auth/otp/start", "start_otp_login"),
    ("/auth/resend-code", "resend_confirmation_code"),
    ("/auth/forgot-password", "forgot_password"),
]


@pytest.mark.parametrize("path,function", HIDDEN_ERROR_ROUTES)
@pytest.mark.parametrize("code,status", [("ResourceNotFoundException", 500), ("TooManyRequestsException", 429)])
def test_service_failures_are_not_reported_as_success(client, fake, path, function, code, status):
    fake.set(function, raises=client_error(code))
    assert client.post(path, json={"email": EMAIL}).status_code == status


@pytest.mark.parametrize("path,function", HIDDEN_ERROR_ROUTES)
def test_account_errors_stay_hidden_but_are_logged(client, fake, caplog, path, function):
    fake.set(function, raises=client_error("UserNotFoundException"))
    assert client.post(path, json={"email": EMAIL}).status_code == 200
    assert "UserNotFoundException" in caplog.text
    assert EMAIL not in caplog.text


# --------------------------- social login CSRF ---------------------------- #
def fake_tokens(monkeypatch):
    monkeypatch.setattr(social, "exchange_code", lambda *a: {"access_token": "a", "id_token": ID_TOKEN})


def test_social_login_sets_a_protected_cookie(client):
    r = client.get("/auth/social/login", params={"redirect_uri": REDIRECT})
    cookie = r.headers["set-cookie"]
    assert cookie.startswith("__Host-oauth-")
    for flag in ("HttpOnly", "Secure", "SameSite=Lax", "Path=/", "Max-Age=600"):
        assert flag in cookie


def test_callback_from_another_browser_is_rejected(client, monkeypatch):
    """Login CSRF: the attacker starts a login and sends the callback link to a victim."""
    monkeypatch.setattr(social, "exchange_code", lambda *a: pytest.fail("must not exchange"))
    state = start_social(client)
    victim = TestClient(main.app)
    assert victim.get("/auth/social/callback", params={"code": "c", "state": state}).status_code == 400


def test_callback_with_the_wrong_cookie_value_is_rejected(client, monkeypatch):
    monkeypatch.setattr(social, "exchange_code", lambda *a: pytest.fail("must not exchange"))
    state = start_social(client)
    r = client.get(
        "/auth/social/callback",
        params={"code": "c", "state": state},
        headers={"cookie": f"__Host-oauth-{state}=forged"},
    )
    assert r.status_code == 400


def test_two_logins_in_one_browser_both_complete(client, monkeypatch):
    fake_tokens(monkeypatch)
    first, second = start_social(client), start_social(client)
    for state in (first, second):
        r = client.get("/auth/social/callback", params={"code": "c", "state": state})
        assert r.status_code == 200
        assert "Max-Age=0" in r.headers["set-cookie"]   # cookie is removed once used


def test_cookie_can_be_made_usable_over_plain_http(monkeypatch):
    monkeypatch.setenv("COOKIE_SECURE", "false")
    get_settings.cache_clear()
    dev = TestClient(main.create_app())
    cookie = dev.get("/auth/social/login", params={"redirect_uri": REDIRECT}).headers["set-cookie"]
    assert cookie.startswith("oauth-")
    assert "Secure" not in cookie


def test_allowed_origins_may_send_credentials(client):
    r = client.get("/openapi.json", headers={"origin": "https://app.test"})
    assert r.headers.get("access-control-allow-credentials") == "true"


# ----------------------------- per-email limit ---------------------------- #
def test_otp_codes_are_limited_per_email(fake, monkeypatch):
    monkeypatch.setenv("OTP_MAX_SENDS", "2")
    get_settings.cache_clear()
    limited = TestClient(main.create_app())
    fake.set("start_otp_login", {"session": "s", "username": "u", "hint": None})

    def start(email):
        return limited.post("/auth/otp/start", json={"email": email}).status_code

    assert [start(EMAIL), start(EMAIL.upper()), start(EMAIL)] == [200, 200, 429]
    assert start("grace@example.com") == 200            # other emails are unaffected
    assert len(fake.called("start_otp_login")) == 3     # the refused request never reached Cognito


# ------------------------------ mobile clients ------------------------------ #
NATIVE_REDIRECT = "myapp://auth/callback"


def native_login(client, redirect=NATIVE_REDIRECT, **params):
    r = client.get("/auth/social/login", params={"redirect_uri": redirect, "client": "native", **params})
    assert r.status_code == 200
    state = dict(p.split("=", 1) for p in r.json()["url"].split("?", 1)[1].split("&"))["state"]
    return r, state


def test_native_login_returns_the_binding_instead_of_a_cookie(client):
    r, _ = native_login(client)
    assert r.json()["login_binding"]
    assert "set-cookie" not in r.headers
    assert r.headers["cache-control"] == "no-store"


def test_native_login_accepts_a_custom_scheme_redirect_and_encodes_it(client):
    r, _ = native_login(client)
    assert "redirect_uri=myapp%3A%2F%2Fauth%2Fcallback" in r.json()["url"]


def test_native_callback_completes_with_the_binding_header(client, monkeypatch):
    seen = {}

    def fake_exchange(code, redirect_uri, verifier):
        seen["redirect_uri"] = redirect_uri
        return {"access_token": "a", "id_token": ID_TOKEN, "refresh_token": "r"}

    monkeypatch.setattr(social, "exchange_code", fake_exchange)
    r, state = native_login(client)
    done = client.get(
        "/auth/social/callback",
        params={"code": "c", "state": state},
        headers={"x-login-binding": r.json()["login_binding"]},
    )
    assert done.status_code == 200
    assert done.json()["username"] == "uuid-1"
    assert seen["redirect_uri"] == NATIVE_REDIRECT
    assert "set-cookie" not in done.headers


def test_native_callback_without_the_binding_is_rejected(client, monkeypatch):
    """Login CSRF against an app: a link carrying someone else's state and code."""
    monkeypatch.setattr(social, "exchange_code", lambda *a: pytest.fail("must not exchange"))
    _, state = native_login(client)
    assert client.get("/auth/social/callback", params={"code": "c", "state": state}).status_code == 400


def test_native_callback_with_the_wrong_binding_is_rejected(client, monkeypatch):
    monkeypatch.setattr(social, "exchange_code", lambda *a: pytest.fail("must not exchange"))
    _, state = native_login(client)
    r = client.get(
        "/auth/social/callback", params={"code": "c", "state": state}, headers={"x-login-binding": "forged"}
    )
    assert r.status_code == 400


def test_a_web_login_cannot_be_completed_with_the_native_header(client, monkeypatch):
    """No downgrade: only flows started with client=native accept the header."""
    monkeypatch.setattr(social, "exchange_code", lambda *a: pytest.fail("must not exchange"))
    state = start_social(client)
    secret = main.pending_logins._items[state][1]["binding"]
    other_device = TestClient(main.app)   # a fresh client: no cookie from the login above
    r = other_device.get(
        "/auth/social/callback", params={"code": "c", "state": state}, headers={"x-login-binding": secret}
    )
    assert r.status_code == 400


def test_a_native_login_cannot_be_completed_with_a_cookie(client, monkeypatch):
    monkeypatch.setattr(social, "exchange_code", lambda *a: pytest.fail("must not exchange"))
    native, state = native_login(client)
    secret = native.json()["login_binding"]
    r = TestClient(main.app).get(
        "/auth/social/callback",
        params={"code": "c", "state": state},
        headers={"cookie": f"__Host-oauth-{state}={secret}"},
    )
    assert r.status_code == 400


def test_native_login_still_enforces_the_redirect_allow_list(client):
    r = client.get(
        "/auth/social/login", params={"redirect_uri": "evilapp://callback", "client": "native"}
    )
    assert r.status_code == 400


def test_unknown_client_kinds_are_rejected(client):
    r = client.get("/auth/social/login", params={"redirect_uri": REDIRECT, "client": "desktop"})
    assert r.status_code == 400


def test_apple_is_a_supported_social_provider(client):
    r = client.get("/auth/social/login", params={"redirect_uri": REDIRECT, "provider": "SignInWithApple"})
    assert r.status_code == 200
    assert "identity_provider=SignInWithApple" in r.json()["url"]


def rotation_client(monkeypatch, on):
    monkeypatch.setenv("REFRESH_TOKEN_ROTATION", "true" if on else "false")
    get_settings.cache_clear()
    return TestClient(main.create_app())


def test_refresh_with_rotation_needs_no_username_and_returns_the_new_refresh_token(monkeypatch, fake):
    rotated = {**TOKENS, "RefreshToken": "refresh-2"}
    fake.set("refresh_tokens", {"AuthenticationResult": rotated})
    r = rotation_client(monkeypatch, on=True).post("/auth/refresh", json={"refresh_token": "refresh-1"})
    assert r.status_code == 200
    assert r.json()["refresh_token"] == "refresh-2"
    assert fake.called("refresh_tokens") == [(None, "refresh-1")]


def test_refresh_without_rotation_still_requires_the_username(monkeypatch, fake):
    fake.set("refresh_tokens", {"AuthenticationResult": TOKENS})
    r = rotation_client(monkeypatch, on=False).post("/auth/refresh", json={"refresh_token": "refresh-1"})
    assert r.status_code == 400
    assert fake.called("refresh_tokens") == []


def test_replaying_a_rotated_out_refresh_token_is_a_401(monkeypatch, fake):
    fake.set("refresh_tokens", raises=client_error("RefreshTokenReuseException"))
    r = rotation_client(monkeypatch, on=True).post("/auth/refresh", json={"refresh_token": "old"})
    assert r.status_code == 401
    assert "aws internal detail" not in r.text
