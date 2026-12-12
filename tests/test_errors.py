import pytest
from botocore.exceptions import ClientError

from app.errors import ERROR_MAP, to_http_error


def client_error(code: str, message: str = "internal detail from AWS") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": message}}, "SomeOperation")


@pytest.mark.parametrize("code,status", [(code, status) for code, (status, _) in ERROR_MAP.items()])
def test_known_codes_map_to_their_status(code, status):
    assert to_http_error(client_error(code)).status == status


def test_unknown_codes_become_a_generic_500():
    error = to_http_error(client_error("SomethingWeDidNotExpect"))
    assert error.status == 500
    assert error.message == "Authentication service error"


def test_aws_messages_are_never_forwarded_to_clients():
    error = to_http_error(client_error("NotAuthorizedException", "User ada@example.com does not exist"))
    assert "ada@example.com" not in error.message
    assert "does not exist" not in error.message


def test_a_malformed_client_error_does_not_crash():
    error = to_http_error(ClientError({}, "Op"))
    assert error.status == 500
