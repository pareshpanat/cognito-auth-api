"""Cognito trigger: Create Auth Challenge.

Generates a six-digit one-time code and emails it through Amazon SES.

* The code comes from ``secrets`` (cryptographically secure randomness).
* The expiry is fixed when the code is created and carried in
  ``challengeMetadata``; retries re-use the same code *and* the same expiry, so
  wrong guesses cannot extend a code's lifetime.
* ``privateChallengeParameters`` are visible only to the Verify Lambda;
  ``publicChallengeParameters`` are returned to the client.
"""
import os
import secrets
import time

import boto3

OTP_TTL_SECONDS = 300
OTP_LENGTH = 6

_ses_client = None


def _ses():
    global _ses_client
    if _ses_client is None:
        _ses_client = boto3.client("ses")
    return _ses_client


def generate_otp() -> str:
    return "".join(secrets.choice("0123456789") for _ in range(OTP_LENGTH))


def send_otp_email(email: str, otp: str) -> None:
    _ses().send_email(
        Source=os.environ["SES_SENDER"],
        Destination={"ToAddresses": [email]},
        Message={
            "Subject": {"Data": "Your login code"},
            "Body": {
                "Text": {
                    "Data": f"Your one-time code is {otp}. "
                    f"It expires in {OTP_TTL_SECONDS // 60} minutes. "
                    "If you did not request it, ignore this email."
                }
            },
        },
    )


def lambda_handler(event, context):
    session = event["request"].get("session") or []

    if session:
        # Retry within the same flow: reuse code and original expiry.
        _, otp, expires_at = session[-1]["challengeMetadata"].split("-")
    else:
        otp = generate_otp()
        expires_at = str(int(time.time()) + OTP_TTL_SECONDS)
        # An unknown user has no attributes: behave the same but send nothing.
        email = event["request"].get("userAttributes", {}).get("email")
        if email:
            send_otp_email(email, otp)

    event["response"]["publicChallengeParameters"] = {"hint": "Enter the code we emailed you"}
    event["response"]["privateChallengeParameters"] = {"otp": otp, "expires_at": expires_at}
    event["response"]["challengeMetadata"] = f"CODE-{otp}-{expires_at}"
    return event
