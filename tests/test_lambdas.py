"""Tests for the four Cognito trigger Lambdas (plain functions of an event dict)."""
import re

import create_auth_challenge as create
import define_auth_challenge as define
import post_confirmation_welcome as welcome
import pytest
import verify_auth_challenge as verify


# --------------------------- Define Auth Challenge ------------------------- #
def define_event(session=None, user_not_found=False):
    request = {"session": session or []}
    if user_not_found:
        request["userNotFound"] = True
    return {"request": request, "response": {}}


def attempt(result):
    return {"challengeName": "CUSTOM_CHALLENGE", "challengeResult": result}


def test_first_step_presents_a_custom_challenge():
    response = define.lambda_handler(define_event(), None)["response"]
    assert response == {
        "issueTokens": False,
        "failAuthentication": False,
        "challengeName": "CUSTOM_CHALLENGE",
    }


def test_correct_answer_issues_tokens():
    response = define.lambda_handler(define_event([attempt(True)]), None)["response"]
    assert response["issueTokens"] is True
    assert response["failAuthentication"] is False


def test_wrong_answer_with_attempts_left_presents_another_challenge():
    response = define.lambda_handler(define_event([attempt(False)]), None)["response"]
    assert response["challengeName"] == "CUSTOM_CHALLENGE"
    assert response["issueTokens"] is False
    assert response["failAuthentication"] is False


def test_three_wrong_answers_fail_authentication():
    response = define.lambda_handler(define_event([attempt(False)] * 3), None)["response"]
    assert response["failAuthentication"] is True
    assert response["issueTokens"] is False


def test_correct_answer_on_the_last_attempt_still_succeeds():
    session = [attempt(False), attempt(False), attempt(True)]
    assert define.lambda_handler(define_event(session), None)["response"]["issueTokens"] is True


def test_unknown_user_gets_the_same_challenge_as_a_real_user():
    """Otherwise the response would reveal which emails are registered."""
    known = define.lambda_handler(define_event(), None)["response"]
    unknown = define.lambda_handler(define_event(user_not_found=True), None)["response"]
    assert unknown == known


# --------------------------- Create Auth Challenge ------------------------- #
@pytest.fixture
def sent_emails(monkeypatch):
    sent = []
    monkeypatch.setattr(create, "send_otp_email", lambda email, otp: sent.append((email, otp)))
    return sent


def create_event(session=None):
    return {
        "request": {"session": session or [], "userAttributes": {"email": "ada@example.com"}},
        "response": {},
    }


def test_generate_otp_is_six_digits():
    for _ in range(50):
        assert re.fullmatch(r"\d{6}", create.generate_otp())


def test_first_attempt_generates_and_emails_a_code(monkeypatch, sent_emails):
    monkeypatch.setattr(create.time, "time", lambda: 1_000_000)
    response = create.lambda_handler(create_event(), None)["response"]

    assert len(sent_emails) == 1
    email, otp = sent_emails[0]
    assert email == "ada@example.com"
    assert response["privateChallengeParameters"] == {"otp": otp, "expires_at": "1000300"}
    assert response["challengeMetadata"] == f"CODE-{otp}-1000300"
    assert "otp" not in response["publicChallengeParameters"]   # the code never goes to the client


def test_unknown_user_gets_a_challenge_but_no_email(sent_emails):
    event = {"request": {"session": [], "userNotFound": True}, "response": {}}
    response = create.lambda_handler(event, None)["response"]
    assert sent_emails == []
    assert set(response["publicChallengeParameters"]) == {"hint"}
    assert re.fullmatch(r"CODE-\d{6}-\d+", response["challengeMetadata"])


def test_retry_reuses_the_code_and_does_not_send_another_email(monkeypatch, sent_emails):
    monkeypatch.setattr(create.time, "time", lambda: 1_000_100)   # 100 s after the original issue
    session = [{"challengeName": "CUSTOM_CHALLENGE", "challengeMetadata": "CODE-123456-1000300"}]
    response = create.lambda_handler(create_event(session), None)["response"]

    assert sent_emails == []
    assert response["privateChallengeParameters"] == {"otp": "123456", "expires_at": "1000300"}


def test_retries_cannot_extend_the_expiry(monkeypatch, sent_emails):
    monkeypatch.setattr(create.time, "time", lambda: 1_000_290)
    session = [{"challengeName": "CUSTOM_CHALLENGE", "challengeMetadata": "CODE-123456-1000300"}]
    response = create.lambda_handler(create_event(session), None)["response"]
    assert response["privateChallengeParameters"]["expires_at"] == "1000300"


def test_send_otp_email_uses_ses_with_the_configured_sender(monkeypatch):
    calls = []

    class FakeSes:
        def send_email(self, **kwargs):
            calls.append(kwargs)

    monkeypatch.setenv("SES_SENDER", "no-reply@example.com")
    monkeypatch.setattr(create, "_ses", lambda: FakeSes())
    create.send_otp_email("ada@example.com", "123456")

    assert calls[0]["Source"] == "no-reply@example.com"
    assert calls[0]["Destination"] == {"ToAddresses": ["ada@example.com"]}
    assert "123456" in calls[0]["Message"]["Body"]["Text"]["Data"]


# --------------------------- Verify Auth Challenge ------------------------- #
def verify_event(answer, expires_at, otp="123456"):
    return {
        "request": {
            "privateChallengeParameters": {"otp": otp, "expires_at": str(expires_at)},
            "challengeAnswer": answer,
        },
        "response": {},
    }


def test_correct_unexpired_code_is_accepted(monkeypatch):
    monkeypatch.setattr(verify.time, "time", lambda: 100)
    assert verify.lambda_handler(verify_event("123456", 200), None)["response"]["answerCorrect"] is True


def test_wrong_code_is_rejected(monkeypatch):
    monkeypatch.setattr(verify.time, "time", lambda: 100)
    assert verify.lambda_handler(verify_event("654321", 200), None)["response"]["answerCorrect"] is False


def test_expired_code_is_rejected_even_if_correct(monkeypatch):
    monkeypatch.setattr(verify.time, "time", lambda: 300)
    assert verify.lambda_handler(verify_event("123456", 200), None)["response"]["answerCorrect"] is False


def test_empty_or_missing_answer_is_rejected(monkeypatch):
    monkeypatch.setattr(verify.time, "time", lambda: 100)
    assert verify.lambda_handler(verify_event("", 200), None)["response"]["answerCorrect"] is False
    event = verify_event("123456", 200)
    del event["request"]["challengeAnswer"]
    assert verify.lambda_handler(event, None)["response"]["answerCorrect"] is False


# --------------------------- Post Confirmation ----------------------------- #
class FakeSes:
    def __init__(self, error=None):
        self.calls, self.error = [], error

    def send_email(self, **kwargs):
        if self.error:
            raise self.error
        self.calls.append(kwargs)


def welcome_event(trigger="PostConfirmation_ConfirmSignUp", **attrs):
    attributes = {"email": "ada@example.com", "name": "Ada"}
    attributes.update(attrs)
    return {"triggerSource": trigger, "request": {"userAttributes": attributes}, "response": {}}


@pytest.fixture
def ses(monkeypatch):
    fake = FakeSes()
    monkeypatch.setenv("SES_SENDER", "no-reply@example.com")
    monkeypatch.setenv("APP_NAME", "Acme")
    monkeypatch.setattr(welcome, "_ses", lambda: fake)
    return fake


def test_welcome_email_is_sent_on_sign_up_confirmation(ses):
    event = welcome_event()
    assert welcome.lambda_handler(event, None) is event
    call = ses.calls[0]
    assert call["Source"] == "no-reply@example.com"
    assert call["Destination"] == {"ToAddresses": ["ada@example.com"]}
    assert call["Message"]["Subject"]["Data"] == "Welcome to Acme!"
    assert "Welcome, Ada!" in call["Message"]["Body"]["Html"]["Data"]


def test_no_email_is_sent_after_a_password_reset(ses):
    welcome.lambda_handler(welcome_event(trigger="PostConfirmation_ConfirmForgotPassword"), None)
    assert ses.calls == []


def test_no_email_is_sent_when_the_user_has_no_email(ses):
    event = welcome_event()
    del event["request"]["userAttributes"]["email"]
    welcome.lambda_handler(event, None)
    assert ses.calls == []


def test_display_name_is_html_escaped(ses):
    welcome.lambda_handler(welcome_event(name="<script>alert(1)</script>"), None)
    html_body = ses.calls[0]["Message"]["Body"]["Html"]["Data"]
    assert "<script>" not in html_body
    assert "&lt;script&gt;" in html_body


def test_ses_failure_never_blocks_registration(monkeypatch, capsys):
    monkeypatch.setenv("SES_SENDER", "no-reply@example.com")
    monkeypatch.setattr(welcome, "_ses", lambda: FakeSes(error=RuntimeError("SES is down")))
    event = welcome_event()
    assert welcome.lambda_handler(event, None) is event   # still returns the event
    assert "Welcome email failed" in capsys.readouterr().out


def test_name_defaults_when_missing(ses):
    event = welcome_event()
    del event["request"]["userAttributes"]["name"]
    welcome.lambda_handler(event, None)
    assert "Welcome, there!" in ses.calls[0]["Message"]["Body"]["Html"]["Data"]
