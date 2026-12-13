"""Translate Cognito (botocore) errors into HTTP errors.

Cognito reports problems as ``ClientError`` with a string code. We map the codes
we expect to a status and a *generic* message, and collapse everything else to a
500 so that internal details never leak to API clients.
"""
from __future__ import annotations

from botocore.exceptions import ClientError
from cheema import HTTPError

ERROR_MAP: dict[str, tuple[int, str]] = {
    "UsernameExistsException": (409, "An account with this email already exists"),
    "InvalidPasswordException": (400, "Password does not meet the policy"),
    "InvalidParameterException": (400, "Invalid request parameters"),
    "CodeMismatchException": (400, "Invalid verification code"),
    "ExpiredCodeException": (400, "Verification code has expired"),
    "EnableSoftwareTokenMFAException": (400, "Invalid verification code"),  # wrong TOTP code at enrolment
    "NotAuthorizedException": (401, "Incorrect credentials or expired session"),
    # A refresh token that rotation already used was sent again.
    "RefreshTokenReuseException": (401, "Incorrect credentials or expired session"),
    "UserNotConfirmedException": (403, "Please confirm your email first"),
    "TooManyRequestsException": (429, "Too many requests, try again later"),
    "LimitExceededException": (429, "Attempt limit exceeded, try again later"),
}

DEFAULT_ERROR = (500, "Authentication service error")


def error_code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def to_http_error(exc: ClientError) -> HTTPError:
    status, message = ERROR_MAP.get(error_code(exc), DEFAULT_ERROR)
    return HTTPError(status, message)
