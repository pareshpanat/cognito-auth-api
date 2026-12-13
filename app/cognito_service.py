"""Thin wrapper around the boto3 ``cognito-idp`` client.

Every function maps to one Cognito API call. Functions are synchronous (boto3 is
blocking); the HTTP layer runs them in a worker thread.

SECRET_HASH
-----------
The app client has a secret, so every call that names a user must carry
``SECRET_HASH = base64(HMAC-SHA256(client_secret, username + client_id))``. The
*username* used for the hash must be exactly the value sent as ``Username`` /
``USERNAME`` in that same call. For calls that continue an earlier flow (MFA,
OTP, refresh) that is the username Cognito returned, not the email alias.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
from functools import lru_cache
from typing import Any

import boto3

from .config import get_settings


class TotpVerificationError(Exception):
    """The authenticator-app code did not verify."""


@lru_cache(maxsize=1)
def _client():
    return boto3.client("cognito-idp", region_name=get_settings().region)


def secret_hash(username: str) -> str:
    settings = get_settings()
    digest = hmac.new(
        settings.client_secret.encode(),
        (username + settings.client_id).encode(),
        hashlib.sha256,
    ).digest()
    return base64.b64encode(digest).decode()


# --------------------------------------------------------------------------- #
# Registration
# --------------------------------------------------------------------------- #
def sign_up(email: str, password: str, name: str) -> dict[str, Any]:
    return _client().sign_up(
        ClientId=get_settings().client_id,
        SecretHash=secret_hash(email),
        Username=email,
        Password=password,
        UserAttributes=[
            {"Name": "email", "Value": email},
            {"Name": "name", "Value": name},
        ],
    )


def confirm_sign_up(email: str, code: str) -> dict[str, Any]:
    return _client().confirm_sign_up(
        ClientId=get_settings().client_id,
        SecretHash=secret_hash(email),
        Username=email,
        ConfirmationCode=code,
    )


def resend_confirmation_code(email: str) -> dict[str, Any]:
    return _client().resend_confirmation_code(
        ClientId=get_settings().client_id,
        SecretHash=secret_hash(email),
        Username=email,
    )


# --------------------------------------------------------------------------- #
# Password login, MFA, refresh, logout
# --------------------------------------------------------------------------- #
def login(email: str, password: str) -> dict[str, Any]:
    """Returns either ``AuthenticationResult`` (tokens) or a ``ChallengeName``."""
    return _client().initiate_auth(
        ClientId=get_settings().client_id,
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={
            "USERNAME": email,
            "PASSWORD": password,
            "SECRET_HASH": secret_hash(email),
        },
    )


def respond_to_mfa(username: str, session: str, totp_code: str) -> dict[str, Any]:
    return _client().respond_to_auth_challenge(
        ClientId=get_settings().client_id,
        ChallengeName="SOFTWARE_TOKEN_MFA",
        Session=session,
        ChallengeResponses={
            "USERNAME": username,
            "SOFTWARE_TOKEN_MFA_CODE": totp_code,
            "SECRET_HASH": secret_hash(username),
        },
    )


def refresh_tokens(username: str | None, refresh_token: str) -> dict[str, Any]:
    """Exchange a refresh token for new tokens.

    With ``REFRESH_TOKEN_ROTATION=true`` the app client has rotation enabled, which
    Cognito only allows through ``GetTokensFromRefreshToken``: it returns a new
    refresh token and invalidates the one sent. Without rotation the older
    ``REFRESH_TOKEN_AUTH`` flow is used, which needs the internal username for the
    ``SECRET_HASH`` and returns no new refresh token.
    """
    settings = get_settings()
    if settings.refresh_token_rotation:
        return _client().get_tokens_from_refresh_token(
            ClientId=settings.client_id,
            ClientSecret=settings.client_secret,
            RefreshToken=refresh_token,
        )
    if not username:
        raise ValueError("username is required when refresh token rotation is off")
    return _client().initiate_auth(
        ClientId=settings.client_id,
        AuthFlow="REFRESH_TOKEN_AUTH",
        AuthParameters={
            "REFRESH_TOKEN": refresh_token,
            "SECRET_HASH": secret_hash(username),
        },
    )


def logout(access_token: str) -> dict[str, Any]:
    """Global sign-out: revokes every refresh token for the user, on all devices."""
    return _client().global_sign_out(AccessToken=access_token)


# --------------------------------------------------------------------------- #
# Password reset
# --------------------------------------------------------------------------- #
def forgot_password(email: str) -> dict[str, Any]:
    return _client().forgot_password(
        ClientId=get_settings().client_id,
        SecretHash=secret_hash(email),
        Username=email,
    )


def confirm_forgot_password(email: str, code: str, new_password: str) -> dict[str, Any]:
    return _client().confirm_forgot_password(
        ClientId=get_settings().client_id,
        SecretHash=secret_hash(email),
        Username=email,
        ConfirmationCode=code,
        Password=new_password,
    )


# --------------------------------------------------------------------------- #
# Passwordless OTP (custom auth challenge, see lambdas/)
# --------------------------------------------------------------------------- #
def start_otp_login(email: str) -> dict[str, Any]:
    """Begin CUSTOM_AUTH. The Create Auth Challenge Lambda emails the code."""
    response = _client().initiate_auth(
        ClientId=get_settings().client_id,
        AuthFlow="CUSTOM_AUTH",
        AuthParameters={"USERNAME": email, "SECRET_HASH": secret_hash(email)},
    )
    params = response.get("ChallengeParameters", {})
    return {
        "session": response["Session"],
        # Cognito tells us which username to use when answering the challenge.
        "username": params.get("USERNAME", email),
        "hint": params.get("hint"),
    }


def verify_otp(username: str, session: str, otp: str) -> dict[str, Any]:
    """Returns tokens on success, or a fresh ``Session`` if the code was wrong."""
    return _client().respond_to_auth_challenge(
        ClientId=get_settings().client_id,
        ChallengeName="CUSTOM_CHALLENGE",
        Session=session,
        ChallengeResponses={
            "USERNAME": username,
            "ANSWER": otp,
            "SECRET_HASH": secret_hash(username),
        },
    )


# --------------------------------------------------------------------------- #
# TOTP (authenticator app) enrolment
# --------------------------------------------------------------------------- #
def start_totp_enrollment(access_token: str) -> str:
    """Returns the shared secret to show as a QR code / manual-entry key."""
    return _client().associate_software_token(AccessToken=access_token)["SecretCode"]


def finish_totp_enrollment(access_token: str, code: str) -> None:
    result = _client().verify_software_token(
        AccessToken=access_token,
        UserCode=code,
        FriendlyDeviceName="Authenticator",
    )
    if result.get("Status") != "SUCCESS":
        raise TotpVerificationError("TOTP code was not accepted")
    _client().set_user_mfa_preference(
        AccessToken=access_token,
        SoftwareTokenMfaSettings={"Enabled": True, "PreferredMfa": True},
    )
