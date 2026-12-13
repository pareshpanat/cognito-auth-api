"""Unit tests for app.cognito_service.

A botocore Stubber validates that every call we make is well-formed against the
real Cognito API model, and that the exact parameters we expect are sent.
"""
import pytest

from app import cognito_service as svc
from app.config import get_settings
from tests.helpers import CLIENT_ID, CLIENT_SECRET, expected_secret_hash

EMAIL = "ada@example.com"
# Cognito sessions are long opaque strings (the API model enforces a 20-char minimum).
SESSION = "session-" + "x" * 30
NEXT_SESSION = "next-session-" + "y" * 30


def test_secret_hash_matches_independent_computation():
    assert svc.secret_hash(EMAIL) == expected_secret_hash(EMAIL)


def test_secret_hash_depends_on_the_username():
    assert svc.secret_hash("a@example.com") != svc.secret_hash("b@example.com")


def test_sign_up_sends_email_and_name_attributes(cognito_stub):
    cognito_stub.add_response(
        "sign_up",
        {"UserConfirmed": False, "UserSub": "sub-1"},
        {
            "ClientId": CLIENT_ID,
            "SecretHash": expected_secret_hash(EMAIL),
            "Username": EMAIL,
            "Password": "Str0ng!Passw0rd#",
            "UserAttributes": [
                {"Name": "email", "Value": EMAIL},
                {"Name": "name", "Value": "Ada"},
            ],
        },
    )
    assert svc.sign_up(EMAIL, "Str0ng!Passw0rd#", "Ada")["UserSub"] == "sub-1"


def test_confirm_sign_up(cognito_stub):
    cognito_stub.add_response(
        "confirm_sign_up",
        {},
        {
            "ClientId": CLIENT_ID,
            "SecretHash": expected_secret_hash(EMAIL),
            "Username": EMAIL,
            "ConfirmationCode": "123456",
        },
    )
    svc.confirm_sign_up(EMAIL, "123456")


def test_resend_confirmation_code(cognito_stub):
    cognito_stub.add_response(
        "resend_confirmation_code",
        {},
        {"ClientId": CLIENT_ID, "SecretHash": expected_secret_hash(EMAIL), "Username": EMAIL},
    )
    svc.resend_confirmation_code(EMAIL)


def test_login_uses_user_password_auth_flow(cognito_stub):
    tokens = {"AccessToken": "a", "IdToken": "i", "RefreshToken": "r", "ExpiresIn": 3600}
    cognito_stub.add_response(
        "initiate_auth",
        {"AuthenticationResult": tokens},
        {
            "ClientId": CLIENT_ID,
            "AuthFlow": "USER_PASSWORD_AUTH",
            "AuthParameters": {
                "USERNAME": EMAIL,
                "PASSWORD": "pw",
                "SECRET_HASH": expected_secret_hash(EMAIL),
            },
        },
    )
    assert svc.login(EMAIL, "pw")["AuthenticationResult"] == tokens


def test_login_can_return_an_mfa_challenge(cognito_stub):
    cognito_stub.add_response(
        "initiate_auth",
        {"ChallengeName": "SOFTWARE_TOKEN_MFA", "Session": SESSION, "ChallengeParameters": {"USERNAME": "uuid-1"}},
    )
    response = svc.login(EMAIL, "pw")
    assert response["ChallengeName"] == "SOFTWARE_TOKEN_MFA"
    assert "AuthenticationResult" not in response


def test_mfa_response_hashes_the_username_cognito_returned(cognito_stub):
    cognito_stub.add_response(
        "respond_to_auth_challenge",
        {"AuthenticationResult": {"AccessToken": "a", "IdToken": "i", "ExpiresIn": 3600}},
        {
            "ClientId": CLIENT_ID,
            "ChallengeName": "SOFTWARE_TOKEN_MFA",
            "Session": SESSION,
            "ChallengeResponses": {
                "USERNAME": "uuid-1",
                "SOFTWARE_TOKEN_MFA_CODE": "123456",
                "SECRET_HASH": expected_secret_hash("uuid-1"),   # not the email
            },
        },
    )
    svc.respond_to_mfa("uuid-1", SESSION, "123456")


def test_refresh_hashes_the_internal_username(cognito_stub):
    cognito_stub.add_response(
        "initiate_auth",
        {"AuthenticationResult": {"AccessToken": "a2", "IdToken": "i2", "ExpiresIn": 3600}},
        {
            "ClientId": CLIENT_ID,
            "AuthFlow": "REFRESH_TOKEN_AUTH",
            "AuthParameters": {"REFRESH_TOKEN": "r1", "SECRET_HASH": expected_secret_hash("uuid-1")},
        },
    )
    assert svc.refresh_tokens("uuid-1", "r1")["AuthenticationResult"]["AccessToken"] == "a2"


def test_logout_is_global_sign_out(cognito_stub):
    cognito_stub.add_response("global_sign_out", {}, {"AccessToken": "tok"})
    svc.logout("tok")


def test_forgot_password(cognito_stub):
    cognito_stub.add_response(
        "forgot_password",
        {},
        {"ClientId": CLIENT_ID, "SecretHash": expected_secret_hash(EMAIL), "Username": EMAIL},
    )
    svc.forgot_password(EMAIL)


def test_confirm_forgot_password(cognito_stub):
    cognito_stub.add_response(
        "confirm_forgot_password",
        {},
        {
            "ClientId": CLIENT_ID,
            "SecretHash": expected_secret_hash(EMAIL),
            "Username": EMAIL,
            "ConfirmationCode": "654321",
            "Password": "N3w!Passw0rd#xx",
        },
    )
    svc.confirm_forgot_password(EMAIL, "654321", "N3w!Passw0rd#xx")


# ----------------------------- OTP ---------------------------------------- #
def test_start_otp_login_returns_session_and_cognito_username(cognito_stub):
    cognito_stub.add_response(
        "initiate_auth",
        {
            "ChallengeName": "CUSTOM_CHALLENGE",
            "Session": SESSION,
            "ChallengeParameters": {"USERNAME": "uuid-1", "hint": "Enter the code"},
        },
        {
            "ClientId": CLIENT_ID,
            "AuthFlow": "CUSTOM_AUTH",
            "AuthParameters": {"USERNAME": EMAIL, "SECRET_HASH": expected_secret_hash(EMAIL)},
        },
    )
    assert svc.start_otp_login(EMAIL) == {
        "session": SESSION,
        "username": "uuid-1",
        "hint": "Enter the code",
    }


def test_start_otp_login_falls_back_to_email_when_no_username_returned(cognito_stub):
    cognito_stub.add_response(
        "initiate_auth",
        {"ChallengeName": "CUSTOM_CHALLENGE", "Session": SESSION, "ChallengeParameters": {}},
    )
    assert svc.start_otp_login(EMAIL)["username"] == EMAIL


def test_verify_otp_answers_the_custom_challenge(cognito_stub):
    cognito_stub.add_response(
        "respond_to_auth_challenge",
        {"AuthenticationResult": {"AccessToken": "a", "IdToken": "i", "ExpiresIn": 3600}},
        {
            "ClientId": CLIENT_ID,
            "ChallengeName": "CUSTOM_CHALLENGE",
            "Session": SESSION,
            "ChallengeResponses": {
                "USERNAME": "uuid-1",
                "ANSWER": "654321",
                "SECRET_HASH": expected_secret_hash("uuid-1"),
            },
        },
    )
    assert "AuthenticationResult" in svc.verify_otp("uuid-1", SESSION, "654321")


def test_verify_otp_wrong_code_returns_a_new_session(cognito_stub):
    cognito_stub.add_response(
        "respond_to_auth_challenge",
        {"ChallengeName": "CUSTOM_CHALLENGE", "Session": NEXT_SESSION},
    )
    assert svc.verify_otp("uuid-1", SESSION, "000000")["Session"] == NEXT_SESSION


# ----------------------------- TOTP --------------------------------------- #
def test_start_totp_enrollment_returns_secret(cognito_stub):
    cognito_stub.add_response(
        "associate_software_token", {"SecretCode": "JBSWY3DPEHPK3PXP", "Session": SESSION}, {"AccessToken": "tok"}
    )
    assert svc.start_totp_enrollment("tok") == "JBSWY3DPEHPK3PXP"


def test_finish_totp_enrollment_enables_mfa_on_success(cognito_stub):
    cognito_stub.add_response(
        "verify_software_token",
        {"Status": "SUCCESS"},
        {"AccessToken": "tok", "UserCode": "123456", "FriendlyDeviceName": "Authenticator"},
    )
    cognito_stub.add_response(
        "set_user_mfa_preference",
        {},
        {"AccessToken": "tok", "SoftwareTokenMfaSettings": {"Enabled": True, "PreferredMfa": True}},
    )
    svc.finish_totp_enrollment("tok", "123456")


def test_finish_totp_enrollment_does_not_enable_mfa_on_failure(cognito_stub):
    # Only verify_software_token is queued: calling set_user_mfa_preference would fail the test.
    cognito_stub.add_response("verify_software_token", {"Status": "ERROR"})
    with pytest.raises(svc.TotpVerificationError):
        svc.finish_totp_enrollment("tok", "000000")


def test_refresh_with_rotation_uses_get_tokens_from_refresh_token(cognito_stub, monkeypatch):
    monkeypatch.setenv("REFRESH_TOKEN_ROTATION", "true")
    get_settings.cache_clear()
    cognito_stub.add_response(
        "get_tokens_from_refresh_token",
        {"AuthenticationResult": {"AccessToken": "a2", "IdToken": "i2", "RefreshToken": "r2", "ExpiresIn": 3600}},
        {"ClientId": CLIENT_ID, "ClientSecret": CLIENT_SECRET, "RefreshToken": "r1"},
    )
    # No username and no SECRET_HASH: this API takes the client secret itself.
    result = svc.refresh_tokens(None, "r1")
    assert result["AuthenticationResult"]["RefreshToken"] == "r2"


def test_refresh_without_rotation_needs_a_username(monkeypatch):
    monkeypatch.setenv("REFRESH_TOKEN_ROTATION", "false")
    get_settings.cache_clear()
    with pytest.raises(ValueError):
        svc.refresh_tokens(None, "r1")
