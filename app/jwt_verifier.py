"""Verify Cognito access tokens locally (no network call per request, except to
refresh the cached JWKS).

A token is accepted only if ALL of these hold:

1. the RS256 signature verifies against a key published in the pool's JWKS;
2. ``iss`` is exactly this user pool's issuer URL;
3. it is not expired (PyJWT checks ``exp``);
4. ``token_use`` is ``access`` (an ID token must not work as an API credential);
5. ``client_id`` is our app client (a token minted for another app is rejected).
"""
from __future__ import annotations

from functools import lru_cache
from typing import Any

import jwt
from jwt import PyJWKClient

from .config import get_settings


class InvalidTokenError(Exception):
    """The token failed verification. The message is safe to log, not to show."""


@lru_cache(maxsize=1)
def _jwks_client() -> PyJWKClient:
    return PyJWKClient(get_settings().jwks_url, cache_keys=True)


def _signing_key(token: str):
    """Look up the public key whose ``kid`` matches the token header."""
    return _jwks_client().get_signing_key_from_jwt(token).key


def verify_access_token(token: str) -> dict[str, Any]:
    settings = get_settings()
    try:
        claims = jwt.decode(
            token,
            _signing_key(token),
            algorithms=["RS256"],          # never trust the alg header
            issuer=settings.issuer,
            options={"verify_aud": False},  # access tokens carry client_id, not aud
        )
    except jwt.PyJWTError as exc:
        raise InvalidTokenError(str(exc)) from exc

    if claims.get("token_use") != "access":
        raise InvalidTokenError("not an access token")
    if claims.get("client_id") != settings.client_id:
        raise InvalidTokenError("token was issued for a different client")
    return claims
