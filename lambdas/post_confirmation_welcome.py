"""Cognito trigger: Post Confirmation. Sends a welcome email via SES.

Fires after a user confirms their sign-up, and on a user's first federated
(social) sign-in. It also fires after a password reset is confirmed, which we
skip by checking ``triggerSource``.

Design rules:
* A trigger must always return the event, or Cognito fails the user's request.
* Email problems must never block registration, so SES errors are logged only.
* The display name is user-supplied, so it is HTML-escaped before being placed in
  the email body.
"""
import html
import os

import boto3

_ses_client = None


def _ses():
    global _ses_client
    if _ses_client is None:
        _ses_client = boto3.client("ses")
    return _ses_client


def build_message(name: str, app_name: str, get_started_url: str) -> dict:
    safe_name = html.escape(name)
    safe_app = html.escape(app_name)
    return {
        "Subject": {"Data": f"Welcome to {app_name}!"},
        "Body": {
            "Html": {
                "Data": (
                    f"<h2>Welcome, {safe_name}!</h2>"
                    f"<p>Your account is ready. We're glad to have you at {safe_app}.</p>"
                    f'<p><a href="{html.escape(get_started_url)}">Get started</a></p>'
                )
            },
            "Text": {"Data": f"Welcome, {name}! Your {app_name} account is ready."},
        },
    }


def lambda_handler(event, context):
    if event.get("triggerSource") != "PostConfirmation_ConfirmSignUp":
        return event

    attrs = event["request"]["userAttributes"]
    email = attrs.get("email")
    if not email:
        return event

    message = build_message(
        attrs.get("name", "there"),
        os.environ.get("APP_NAME", "MyApp"),
        os.environ.get("GET_STARTED_URL", "https://app.example.com/get-started"),
    )
    try:
        _ses().send_email(
            Source=os.environ["SES_SENDER"],
            Destination={"ToAddresses": [email]},
            Message=message,
        )
    except Exception as exc:  # noqa: BLE001 - never block sign-up on email trouble
        print(f"Welcome email failed for {email}: {exc}")
    return event
