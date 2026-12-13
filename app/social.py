"""Social login through Cognito's Hosted UI using the authorization-code flow
with PKCE.

Flow
----
1. ``build_login_url`` creates a random ``state`` and a PKCE verifier/challenge
   pair and returns the Cognito ``/oauth2/authorize`` URL. The caller must keep
   ``state`` and ``code_verifier`` server-side.
2. The browser authenticates with the identity provider (e.g. Google) via Cognito
   and is redirected back with ``?code=...&state=...``.
3. ``exchange_code`` posts the code and the original verifier to ``/oauth2/token``
   and gets Cognito tokens back.
"""
from __future__ import annotations

import base64
import hashlib
import secrets
from typing import Any
from urllib.parse import urlencode

import requests

from .config import get_settings

# Names of identity providers created in the user pool (see scripts/provision.py).
SUPPORTED_PROVIDERS = {"GoogleOIDC", "SignInWithApple"}


def make_pkce_pair() -> tuple[str, str]:
    """Return ``(code_verifier, code_challenge)`` using the S256 method."""
    verifier = base64.urlsafe_b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()
    challenge = (
        base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
        .rstrip(b"=")
        .decode()
    )
    return verifier, challenge


def build_login_url(redirect_uri: str, provider: str = "GoogleOIDC") -> dict[str, str]:
    if provider not in SUPPORTED_PROVIDERS:
        raise ValueError(f"Unsupported identity provider: {provider}")
    settings = get_settings()
    verifier, challenge = make_pkce_pair()
    state = secrets.token_urlsafe(24)
    params = {
        "client_id": settings.client_id,
        "response_type": "code",
        "scope": "openid email profile",
        "redirect_uri": redirect_uri,
        "identity_provider": provider,   # skip the Hosted UI provider chooser
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    return {
        "url": f"{settings.hosted_ui_base}/oauth2/authorize?{urlencode(params)}",
        "state": state,
        "code_verifier": verifier,
    }


def exchange_code(code: str, redirect_uri: str, code_verifier: str) -> dict[str, Any]:
    settings = get_settings()
    response = requests.post(
        f"{settings.hosted_ui_base}/oauth2/token",
        data={
            "grant_type": "authorization_code",
            "client_id": settings.client_id,
            "code": code,
            "redirect_uri": redirect_uri,
            "code_verifier": code_verifier,
        },
        # The client has a secret, so Cognito expects client_secret_basic.
        auth=(settings.client_id, settings.client_secret),
        timeout=10,
    )
    response.raise_for_status()
    return response.json()
