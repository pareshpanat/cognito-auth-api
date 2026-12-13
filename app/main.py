"""HTTP API (py-cheema-api) in front of Cognito.

Design notes
------------
* Handlers are thin: validate input, call ``cognito_service`` in a worker thread
  (boto3 is blocking), shape the response.
* Cognito errors become generic HTTP errors (see ``errors.py``).
* Endpoints that could reveal whether an email is registered (OTP start, forgot
  password) return the same response either way.
* Social login is tied to whoever started it: ``/auth/social/login`` sets a cookie
  that ``/auth/social/callback`` requires (stops login CSRF). Native apps pass
  ``?client=native`` instead and send the returned ``login_binding`` back in the
  ``X-Login-Binding`` header.
* Run with:  ``cheema dev app.main:app``
"""

from __future__ import annotations

import asyncio
import hmac
import logging
import secrets
from collections.abc import Callable
from typing import Any

import jwt
import requests
from botocore.exceptions import ClientError
from cheema import (
    Cheema,
    CORSMiddleware,
    Depends,
    Header,
    HTTPError,
    JSONResponse,
    Model,
    Query,
    RateLimitMiddleware,
    Request,
    RequestIDMiddleware,
    TrustedHostMiddleware,
    field,
)

from . import cognito_service as svc
from . import jwt_verifier, social
from .client_ip import make_rate_limit_key
from .config import get_settings
from .email_limiter import EmailLimiter
from .errors import error_code, to_http_error
from .pending_logins import PendingLoginStore

EMAIL = r"^[^@\s]+@[^@\s]+\.[^@\s]+$"

pending_logins = PendingLoginStore(ttl=600)
logger = logging.getLogger(__name__)

# Errors that happen whether or not the account exists, so reporting them to the
# client reveals nothing about who is registered.
ACCOUNT_INDEPENDENT_ERRORS = {
    "AccessDeniedException",
    "ExpiredTokenException",
    "InternalErrorException",
    "InvalidSignatureException",
    "ResourceNotFoundException",
    "TooManyRequestsException",
    "UnrecognizedClientException",
}


# --------------------------------------------------------------------------- #
# Request models
# --------------------------------------------------------------------------- #
class SignUpIn(Model):
    email: str = field(regex=EMAIL, max_len=254)
    password: str = field(min_len=12, max_len=256)
    name: str = field(min_len=1, max_len=100)


class ConfirmIn(Model):
    email: str = field(regex=EMAIL, max_len=254)
    code: str = field(min_len=4, max_len=10)


class EmailIn(Model):
    email: str = field(regex=EMAIL, max_len=254)


class LoginIn(Model):
    email: str = field(regex=EMAIL, max_len=254)
    password: str = field(min_len=1, max_len=256)


class MfaVerifyIn(Model):
    username: str = field(min_len=1, max_len=128)
    session: str = field(min_len=1)
    code: str = field(min_len=6, max_len=6)


class OtpVerifyIn(Model):
    username: str = field(min_len=1, max_len=128)
    session: str = field(min_len=1)
    otp: str = field(min_len=4, max_len=10)


class RefreshIn(Model):
    # Needed only when refresh token rotation is off (it goes into the SECRET_HASH).
    username: str | None = None
    refresh_token: str = field(min_len=1)


class ResetIn(Model):
    email: str = field(regex=EMAIL, max_len=254)
    code: str = field(min_len=4, max_len=10)
    new_password: str = field(min_len=12, max_len=256)


class TotpVerifyIn(Model):
    code: str = field(min_len=6, max_len=6)


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
async def run_cognito(fn: Callable[..., Any], *args: Any) -> Any:
    """Run a blocking boto3 call off the event loop; map Cognito errors to HTTP."""
    try:
        return await asyncio.to_thread(fn, *args)
    except ClientError as exc:
        raise to_http_error(exc) from exc


async def run_without_revealing_account(fn: Callable[..., Any], *args: Any) -> Any:
    """Like ``run_cognito``, but hide errors that depend on whether the account exists.

    Every failure is logged by error code only (AWS messages can contain email
    addresses). Returns ``None`` when the error was hidden.
    """
    try:
        return await asyncio.to_thread(fn, *args)
    except ClientError as exc:
        code = error_code(exc)
        logger.warning("Cognito call %s failed: %s", fn.__name__, code)
        if code in ACCOUNT_INDEPENDENT_ERRORS:
            raise to_http_error(exc) from exc
        return None


def token_response(result: dict[str, Any]) -> dict[str, Any]:
    id_token = result["IdToken"]
    # The ID token came straight from Cognito over TLS, so reading its claims
    # without re-verifying the signature is fine here. The client needs the
    # internal username to refresh tokens later.
    claims = jwt.decode(id_token, options={"verify_signature": False})
    return {
        "access_token": result["AccessToken"],
        "id_token": id_token,
        "refresh_token": result.get("RefreshToken"),   # absent on refresh responses
        "expires_in": result["ExpiresIn"],
        "username": claims.get("cognito:username"),
    }


def auth_outcome(resp: dict[str, Any], username: str) -> dict[str, Any]:
    """Either tokens, or the next challenge the client must answer.

    ``username`` is used only if Cognito does not name the user itself.
    """
    if "AuthenticationResult" in resp:
        return token_response(resp["AuthenticationResult"])
    params = resp.get("ChallengeParameters", {})
    return {
        "challenge": resp["ChallengeName"],
        "session": resp["Session"],
        # MFA challenges name the user in USER_ID_FOR_SRP rather than USERNAME.
        "username": params.get("USERNAME") or params.get("USER_ID_FOR_SRP") or username,
    }


async def bearer_token(authorization: str = Header(default="", alias="authorization")) -> str:
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise HTTPError(401, "Missing bearer token")
    return token


async def current_user(token: str = Depends(bearer_token)) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(jwt_verifier.verify_access_token, token)
    except jwt_verifier.InvalidTokenError:
        raise HTTPError(401, "Invalid or expired token") from None


# --------------------------------------------------------------------------- #
# App factory
# --------------------------------------------------------------------------- #
def create_app() -> Cheema:
    settings = get_settings()
    otp_limiter = EmailLimiter(settings.otp_max_sends, settings.otp_window_seconds)
    # "__Host-" stops other subdomains from planting the cookie; it needs Secure.
    cookie_prefix = "__Host-oauth-" if settings.cookie_secure else "oauth-"
    cookie_flags = "; Path=/; HttpOnly; SameSite=Lax" + ("; Secure" if settings.cookie_secure else "")

    def binding_cookie(state: str, value: str, max_age: int) -> tuple[bytes, bytes]:
        # One cookie per login attempt, so two open tabs do not overwrite each other.
        return (b"set-cookie", f"{cookie_prefix}{state}={value}; Max-Age={max_age}{cookie_flags}".encode())
    api = Cheema(
        title="Cognito Auth API",
        version="1.0.0",
        # Interactive docs are off unless ENABLE_DOCS=true (default: on outside production).
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url="/redoc" if settings.enable_docs else None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
    )
    # Bundled middlewares are ASGI-style: register *instances* with use_asgi().
    api.use_asgi(RequestIDMiddleware())
    api.use_asgi(TrustedHostMiddleware(list(settings.allowed_hosts)))
    api.use_asgi(
        RateLimitMiddleware(
            max_requests=settings.rate_limit_per_minute,
            window_seconds=60,
            # Count the real client, not the load balancer (see client_ip.py).
            key_func=make_rate_limit_key(settings.trusted_proxy_hops),
        )
    )
    if settings.cors_origins:
        api.use_asgi(
            CORSMiddleware(
                allow_origins=list(settings.cors_origins),
                allow_methods=["GET", "POST"],
                allow_headers=["authorization", "content-type"],
                # Lets an allowed front-end send the social-login cookie.
                allow_credentials="*" not in settings.cors_origins,
            )
        )

    # ---- registration ---------------------------------------------------- #
    @api.post("/auth/signup", status_code=201, tags=["registration"])
    async def signup(body: SignUpIn):
        await run_cognito(svc.sign_up, body.email, body.password, body.name)
        return {"message": "Account created. Check your email for the verification code."}

    @api.post("/auth/confirm", tags=["registration"])
    async def confirm(body: ConfirmIn):
        await run_cognito(svc.confirm_sign_up, body.email, body.code)  # fires welcome email
        return {"message": "Account confirmed."}

    @api.post("/auth/resend-code", tags=["registration"])
    async def resend_code(body: EmailIn):
        await run_without_revealing_account(svc.resend_confirmation_code, body.email)
        return {"message": "If the account exists, a new code was sent."}

    # ---- password login, MFA, refresh, logout ---------------------------- #
    @api.post("/auth/login", tags=["login"])
    async def login(body: LoginIn):
        return auth_outcome(await run_cognito(svc.login, body.email, body.password), body.email)

    @api.post("/auth/mfa/verify", tags=["login"])
    async def mfa_verify(body: MfaVerifyIn):
        resp = await run_cognito(svc.respond_to_mfa, body.username, body.session, body.code)
        return auth_outcome(resp, body.username)

    @api.post("/auth/refresh", tags=["login"])
    async def refresh(body: RefreshIn):
        if not settings.refresh_token_rotation and not (body.username and len(body.username) <= 128):
            raise HTTPError(400, "username is required")
        resp = await run_cognito(svc.refresh_tokens, body.username, body.refresh_token)
        return token_response(resp["AuthenticationResult"])

    @api.post("/auth/logout", tags=["login"])
    async def logout(token: str = Depends(bearer_token)):
        await run_cognito(svc.logout, token)
        return {"message": "Signed out on all devices."}

    # ---- passwordless OTP ------------------------------------------------ #
    @api.post("/auth/otp/start", tags=["otp"])
    async def otp_start(body: EmailIn):
        # Checked before calling Cognito, so known and unknown emails behave alike.
        if not otp_limiter.allow(body.email):
            raise HTTPError(429, "Too many codes requested for this email, try again later")
        started = await run_without_revealing_account(svc.start_otp_login, body.email)
        # Same shape whether or not the account exists.
        return started or {"session": None, "username": None, "hint": "If the account exists, a code was sent."}

    @api.post("/auth/otp/verify", tags=["otp"])
    async def otp_verify(body: OtpVerifyIn):
        resp = await run_cognito(svc.verify_otp, body.username, body.session, body.otp)
        if resp.get("ChallengeName") == "CUSTOM_CHALLENGE":
            # Wrong code with attempts left: Cognito issues a new session to retry with.
            return {"retry": True, "session": resp["Session"], "username": body.username}
        # Tokens, or a further challenge such as SOFTWARE_TOKEN_MFA.
        return auth_outcome(resp, body.username)

    # ---- social login ---------------------------------------------------- #
    @api.get("/auth/social/login", tags=["social"])
    async def social_login(
        redirect_uri: str = Query(required=True),
        provider: str = Query(default="GoogleOIDC"),
        client: str = Query(default="web"),
    ):
        if redirect_uri not in settings.allowed_redirect_uris:
            raise HTTPError(400, "redirect_uri is not allowed")
        if client not in {"web", "native"}:
            raise HTTPError(400, "client must be 'web' or 'native'")
        native = client == "native"
        try:
            data = social.build_login_url(redirect_uri, provider)
        except ValueError:
            raise HTTPError(400, "Unsupported identity provider") from None
        binding = secrets.token_urlsafe(32)
        pending_logins.put(
            data["state"],
            {
                "verifier": data["code_verifier"],
                "redirect_uri": redirect_uri,
                "binding": binding,
                "native": native,
            },
        )
        if native:
            # A mobile app has no browser cookie jar to rely on: it keeps this secret
            # itself and sends it back in X-Login-Binding. Only flows started this way
            # accept the header, so a web flow can never be completed without its cookie.
            return JSONResponse(
                {"url": data["url"], "login_binding": binding},
                headers=[(b"cache-control", b"no-store")],
            )
        return JSONResponse(
            {"url": data["url"]},
            headers=[binding_cookie(data["state"], binding, 600), (b"cache-control", b"no-store")],
        )

    @api.get("/auth/social/callback", tags=["social"])
    async def social_callback(
        request: Request,
        code: str = Query(required=True),
        state: str = Query(required=True),
    ):
        pending = pending_logins.pop(state)   # one-time use, expires after 10 minutes
        if pending is None:
            raise HTTPError(400, "Invalid or expired login state")
        # The state alone proves nothing: an attacker can start a login and send the
        # callback link to someone else. Require the secret handed to whoever started it:
        # a cookie for browsers, the X-Login-Binding header for native apps.
        if pending["native"]:
            presented = request.headers.get("x-login-binding", "")
        else:
            presented = request.cookies.get(f"{cookie_prefix}{state}", "")
        if not hmac.compare_digest(presented.encode(), pending["binding"].encode()):
            raise HTTPError(400, "Invalid or expired login state")
        try:
            tokens = await asyncio.to_thread(
                social.exchange_code, code, pending["redirect_uri"], pending["verifier"]
            )
        except requests.RequestException:
            raise HTTPError(502, "Could not complete social login") from None
        # /auth/refresh needs the internal username. The ID token came straight
        # from Cognito over TLS, as in token_response().
        claims = jwt.decode(tokens["id_token"], options={"verify_signature": False})
        headers = [(b"cache-control", b"no-store")]
        if not pending["native"]:
            headers.append(binding_cookie(state, "", 0))   # clear the one-time cookie
        return JSONResponse({**tokens, "username": claims.get("cognito:username")}, headers=headers)

    # ---- password reset -------------------------------------------------- #
    @api.post("/auth/forgot-password", tags=["password"])
    async def forgot_password(body: EmailIn):
        await run_without_revealing_account(svc.forgot_password, body.email)
        return {"message": "If the account exists, a reset code was sent."}

    @api.post("/auth/reset-password", tags=["password"])
    async def reset_password(body: ResetIn):
        await run_cognito(svc.confirm_forgot_password, body.email, body.code, body.new_password)
        return {"message": "Password updated."}

    # ---- protected ------------------------------------------------------- #
    @api.get("/me", tags=["user"])
    async def me(claims: dict = Depends(current_user)):
        return {"sub": claims["sub"], "username": claims.get("username")}

    @api.post("/auth/mfa/totp/setup", tags=["mfa"])
    async def totp_setup(token: str = Depends(bearer_token)):
        secret = await run_cognito(svc.start_totp_enrollment, token)
        return {"secret": secret}

    @api.post("/auth/mfa/totp/confirm", tags=["mfa"])
    async def totp_confirm(body: TotpVerifyIn, token: str = Depends(bearer_token)):
        try:
            await run_cognito(svc.finish_totp_enrollment, token, body.code)
        except svc.TotpVerificationError:
            raise HTTPError(400, "Invalid verification code") from None
        return {"message": "Authenticator app enabled."}

    return api


app = create_app()
