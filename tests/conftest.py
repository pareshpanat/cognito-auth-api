"""Shared test setup.

Environment variables are set *before* any ``app`` module is imported, so the
suite never touches real AWS: boto3 clients are either replaced with botocore
``Stubber`` clients (real parameter validation, canned responses) or patched out.
"""
import os

os.environ.update(
    AWS_REGION="us-east-1",
    AWS_DEFAULT_REGION="us-east-1",
    AWS_ACCESS_KEY_ID="testing",
    AWS_SECRET_ACCESS_KEY="testing",
    COGNITO_USER_POOL_ID="us-east-1_TESTPOOL",
    COGNITO_CLIENT_ID="test-client-id",
    COGNITO_CLIENT_SECRET="test-client-secret-0123456789",
    COGNITO_DOMAIN="test-domain",
    ALLOWED_REDIRECT_URIS="https://app.test/callback,myapp://auth/callback",
    CORS_ORIGINS="https://app.test",
    RATE_LIMIT_PER_MINUTE="100000",
    OTP_MAX_SENDS="100000",
)

import boto3  # noqa: E402
import pytest  # noqa: E402
from botocore.stub import Stubber  # noqa: E402

from app import cognito_service  # noqa: E402
from app.config import get_settings  # noqa: E402


@pytest.fixture(autouse=True)
def _fresh_settings():
    get_settings.cache_clear()
    yield
    get_settings.cache_clear()


@pytest.fixture
def cognito_stub(monkeypatch):
    """A real boto3 cognito-idp client wired to a Stubber, injected into the service."""
    client = boto3.client("cognito-idp", region_name="us-east-1")
    stubber = Stubber(client)
    monkeypatch.setattr(cognito_service, "_client", lambda: client)
    with stubber:
        yield stubber
    stubber.assert_no_pending_responses()


@pytest.fixture
def stubbed_client():
    """Factory for a (client, stubber) pair for any boto3 service."""
    stubbers = []

    def make(service: str):
        client = boto3.client(service, region_name="us-east-1")
        stubber = Stubber(client)
        stubber.activate()
        stubbers.append(stubber)
        return client, stubber

    yield make
    for stubber in stubbers:
        stubber.assert_no_pending_responses()
        stubber.deactivate()
