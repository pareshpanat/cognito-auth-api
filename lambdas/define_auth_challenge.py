"""Cognito trigger: Define Auth Challenge.

Orchestrates the passwordless OTP flow. Cognito calls this before each step with
the history of challenges so far (``request.session``) and we decide: issue
tokens, fail, or present another CUSTOM_CHALLENGE.
"""

MAX_ATTEMPTS = 3


def lambda_handler(event, context):
    request = event["request"]
    response = event["response"]
    session = request.get("session") or []

    # request["userNotFound"] is set when the email matches no user (the app client has
    # PreventUserExistenceErrors enabled). We deliberately do NOT branch on it: an unknown
    # email gets the same challenge as a real one, so the response cannot be used to find
    # out which emails are registered. No code is ever emailed to an unknown user, so no
    # answer can verify.
    last = session[-1] if session else None
    if last and last["challengeName"] == "CUSTOM_CHALLENGE" and last["challengeResult"] is True:
        response["issueTokens"] = True
        response["failAuthentication"] = False
    elif len(session) >= MAX_ATTEMPTS:
        response["issueTokens"] = False
        response["failAuthentication"] = True
    else:
        response["issueTokens"] = False
        response["failAuthentication"] = False
        response["challengeName"] = "CUSTOM_CHALLENGE"
    return event
