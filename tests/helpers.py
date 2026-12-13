"""Small helpers shared by test modules."""
import base64
import hashlib
import hmac

CLIENT_ID = "test-client-id"
CLIENT_SECRET = "test-client-secret-0123456789"


def expected_secret_hash(username: str) -> str:
    """Independent re-implementation, so tests do not just echo the code under test."""
    digest = hmac.new(CLIENT_SECRET.encode(), (username + CLIENT_ID).encode(), hashlib.sha256).digest()
    return base64.b64encode(digest).decode()


from cheema import TestClient  # noqa: E402


class HostTestClient(TestClient):
    """TestClient that sends ``Host: localhost`` by default.

    TrustedHostMiddleware rejects the TestClient's built-in host, so (like the
    py-cheema-api sample project) tests send an allowed Host header explicitly.
    """

    def request(self, method, path, *, headers=None, **kwargs):
        return super().request(method, path, headers={"host": "localhost", **(headers or {})}, **kwargs)
