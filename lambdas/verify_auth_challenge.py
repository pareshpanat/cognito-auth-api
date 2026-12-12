"""Cognito trigger: Verify Auth Challenge Response.

Accepts the answer only if the code matches and has not expired. The comparison
is constant-time so response timing does not leak how many digits matched.
"""
import hmac
import time


def lambda_handler(event, context):
    private = event["request"]["privateChallengeParameters"]
    answer = event["request"].get("challengeAnswer") or ""

    not_expired = time.time() < int(private["expires_at"])
    matches = hmac.compare_digest(private["otp"], str(answer))
    event["response"]["answerCorrect"] = bool(not_expired and matches)
    return event
