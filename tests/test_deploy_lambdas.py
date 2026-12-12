import io
import json
import zipfile

import pytest
from botocore.stub import ANY

from scripts import deploy_lambdas as deploy

ROLE = "arn:aws:iam::111111111111:role/lambda-role"
POOL_ARN = "arn:aws:cognito-idp:us-east-1:111111111111:userpool/us-east-1_TESTPOOL"
ENV = {"SES_SENDER": "no-reply@example.com", "APP_NAME": "Acme", "GET_STARTED_URL": "https://app.example.com"}


@pytest.fixture
def lam(stubbed_client):
    return stubbed_client("lambda")


def test_every_lambda_source_file_exists():
    for module, _ in deploy.FUNCTIONS.values():
        assert (deploy.LAMBDA_DIR / f"{module}.py").is_file()


def test_build_zip_has_the_module_at_the_archive_root():
    source = deploy.LAMBDA_DIR / "verify_auth_challenge.py"
    with zipfile.ZipFile(io.BytesIO(deploy.build_zip(source))) as archive:
        assert archive.namelist() == ["verify_auth_challenge.py"]
        assert archive.read("verify_auth_challenge.py") == source.read_bytes()


def test_new_function_is_created_with_the_right_handler_and_timeout(lam):
    client, stubber = lam
    stubber.add_client_error("get_function", "ResourceNotFoundException", http_status_code=404)
    stubber.add_response(
        "create_function",
        {"FunctionArn": "arn:aws:lambda:us-east-1:111111111111:function:app-verify"},
        {
            "FunctionName": "app-verify",
            "Runtime": "python3.13",
            "Role": ROLE,
            "Handler": "verify_auth_challenge.lambda_handler",
            "Code": {"ZipFile": ANY},
            "Timeout": 5,
            "MemorySize": 128,
            "Environment": {"Variables": ENV},
        },
    )
    arn = deploy.deploy_function(client, "app-verify", "verify_auth_challenge", ROLE, ENV)
    assert arn.endswith(":function:app-verify")


def test_existing_function_gets_its_code_and_settings_updated(lam):
    client, stubber = lam
    current = {"SES_SENDER": "old@example.com", "CUSTOM": "kept"}
    stubber.add_response("get_function", {"Configuration": {"Environment": {"Variables": current}}})
    stubber.add_response(
        "update_function_code",
        {"FunctionArn": "arn:aws:lambda:us-east-1:111111111111:function:app-verify"},
        {"FunctionName": "app-verify", "ZipFile": ANY},
    )
    stubber.add_response(
        "get_function", {"Configuration": {"LastUpdateStatus": "Successful"}}, {"FunctionName": "app-verify"}
    )
    stubber.add_response(
        "update_function_configuration",
        {},
        {
            "FunctionName": "app-verify",
            "Runtime": "python3.13",
            "Role": ROLE,
            "Handler": "verify_auth_challenge.lambda_handler",
            "Timeout": 5,
            "MemorySize": 128,
            "Environment": {"Variables": {**ENV, "CUSTOM": "kept"}},
        },
    )
    assert deploy.deploy_function(client, "app-verify", "verify_auth_challenge", ROLE, ENV).endswith("app-verify")


def test_other_lookup_errors_are_not_swallowed(lam):
    client, stubber = lam
    stubber.add_client_error("get_function", "AccessDeniedException", http_status_code=403)
    with pytest.raises(Exception, match="AccessDenied"):
        deploy.deploy_function(client, "app-verify", "verify_auth_challenge", ROLE, ENV)


def test_cognito_is_granted_permission_to_invoke(lam):
    client, stubber = lam
    stubber.add_response(
        "add_permission",
        {},
        {
            "FunctionName": "app-verify",
            "StatementId": "cognito-invoke",
            "Action": "lambda:InvokeFunction",
            "Principal": "cognito-idp.amazonaws.com",
            "SourceArn": POOL_ARN,
        },
    )
    deploy.allow_cognito_to_invoke(client, "app-verify", POOL_ARN)


def test_an_existing_permission_statement_is_fine(lam):
    client, stubber = lam
    stubber.add_client_error("add_permission", "ResourceConflictException", http_status_code=409)
    deploy.allow_cognito_to_invoke(client, "app-verify", POOL_ARN)   # does not raise


def test_other_permission_errors_are_raised(lam):
    client, stubber = lam
    stubber.add_client_error("add_permission", "AccessDeniedException", http_status_code=403)
    with pytest.raises(Exception, match="AccessDenied"):
        deploy.allow_cognito_to_invoke(client, "app-verify", POOL_ARN)


def test_deploy_all_returns_an_arn_for_each_trigger(lam):
    client, stubber = lam
    for _key, (_, suffix) in deploy.FUNCTIONS.items():
        stubber.add_client_error("get_function", "ResourceNotFoundException", http_status_code=404)
        stubber.add_response(
            "create_function", {"FunctionArn": f"arn:aws:lambda:us-east-1:111111111111:function:app-{suffix}"}
        )
        stubber.add_response("add_permission", {})
    arns = deploy.deploy_all(client, "app", ROLE, POOL_ARN, ENV)
    assert set(arns) == {"define", "create", "verify", "welcome"}
    assert arns["welcome"].endswith("app-post-confirmation-welcome")


def test_cli_prints_json_arns_on_stdout(lam, capsys):
    client, stubber = lam
    for _, (_, suffix) in deploy.FUNCTIONS.items():
        stubber.add_client_error("get_function", "ResourceNotFoundException", http_status_code=404)
        stubber.add_response("create_function", {"FunctionArn": f"arn:fn:{suffix}"})
        stubber.add_response("add_permission", {})
    code = deploy.main(
        ["--prefix", "app", "--role-arn", ROLE, "--pool-arn", POOL_ARN, "--ses-sender", "no-reply@example.com"],
        lambda_client=client,
    )
    out = capsys.readouterr()
    assert code == 0
    assert json.loads(out.out)["define"] == "arn:fn:define-auth-challenge"
    assert "deployed app-define-auth-challenge" in out.err
