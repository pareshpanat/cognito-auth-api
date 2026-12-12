"""Token verification: every rejection path matters for security, so each has a test."""
import time

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from app import jwt_verifier
from app.config import get_settings

ISSUER = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_TESTPOOL"


def make_key():
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pem = private.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return pem, private.public_key()


PRIVATE_PEM, PUBLIC_KEY = make_key()
OTHER_PEM, _ = make_key()


def claims(**overrides):
    now = int(time.time())
    base = {
        "sub": "uuid-1",
        "iss": ISSUER,
        "client_id": "test-client-id",
        "token_use": "access",
        "username": "uuid-1",
        "iat": now,
        "exp": now + 600,
    }
    base.update(overrides)
    return base


def sign(payload, key=PRIVATE_PEM, algorithm="RS256"):
    return jwt.encode(payload, key, algorithm=algorithm, headers={"kid": "key-1"})


@pytest.fixture(autouse=True)
def jwks(monkeypatch):
    """Pretend Cognito's JWKS contains exactly our test public key."""
    monkeypatch.setattr(jwt_verifier, "_signing_key", lambda token: PUBLIC_KEY)


def test_issuer_is_derived_from_settings():
    assert get_settings().issuer == ISSUER
    assert get_settings().jwks_url == f"{ISSUER}/.well-known/jwks.json"


def test_valid_access_token_returns_claims():
    result = jwt_verifier.verify_access_token(sign(claims()))
    assert result["sub"] == "uuid-1"


def test_expired_token_is_rejected():
    past = int(time.time()) - 10
    with pytest.raises(jwt_verifier.InvalidTokenError):
        jwt_verifier.verify_access_token(sign(claims(exp=past)))


def test_wrong_issuer_is_rejected():
    with pytest.raises(jwt_verifier.InvalidTokenError):
        jwt_verifier.verify_access_token(sign(claims(iss="https://evil.example.com")))


def test_id_tokens_are_not_accepted_as_access_tokens():
    with pytest.raises(jwt_verifier.InvalidTokenError, match="not an access token"):
        jwt_verifier.verify_access_token(sign(claims(token_use="id")))


def test_token_for_another_app_client_is_rejected():
    with pytest.raises(jwt_verifier.InvalidTokenError, match="different client"):
        jwt_verifier.verify_access_token(sign(claims(client_id="someone-elses-client")))


def test_token_signed_with_a_different_key_is_rejected():
    with pytest.raises(jwt_verifier.InvalidTokenError):
        jwt_verifier.verify_access_token(sign(claims(), key=OTHER_PEM))


def test_hs256_forgery_is_rejected():
    # Classic attack: sign with HMAC using a secret and hope the verifier accepts the header's alg.
    forged = jwt.encode(claims(), "x" * 64, algorithm="HS256")
    with pytest.raises(jwt_verifier.InvalidTokenError):
        jwt_verifier.verify_access_token(forged)


def test_unsigned_alg_none_token_is_rejected():
    unsigned = jwt.encode(claims(), key=None, algorithm="none")
    with pytest.raises(jwt_verifier.InvalidTokenError):
        jwt_verifier.verify_access_token(unsigned)


def test_garbage_is_rejected():
    with pytest.raises(jwt_verifier.InvalidTokenError):
        jwt_verifier.verify_access_token("not.a.jwt")


def test_unknown_signing_key_id_is_rejected(monkeypatch):
    def no_such_key(token):
        raise jwt.PyJWKClientError("Unable to find a signing key that matches")

    monkeypatch.setattr(jwt_verifier, "_signing_key", no_such_key)
    with pytest.raises(jwt_verifier.InvalidTokenError):
        jwt_verifier.verify_access_token(sign(claims()))
