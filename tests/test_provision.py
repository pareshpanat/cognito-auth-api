"""Provisioning script tests, using Stubber so each call is validated against the real
Cognito API model and the exact parameters are asserted."""
import json

import pytest
from botocore.stub import ANY

from scripts import provision

# The Cognito API model enforces realistic lengths, so test data must look real.
SECRET = "s" * 52
ARNS = {
    "define": "arn:aws:lambda:us-east-1:111111111111:function:app-define",
    "create": "arn:aws:lambda:us-east-1:111111111111:function:app-create",
    "verify": "arn:aws:lambda:us-east-1:111111111111:function:app-verify",
    "welcome": "arn:aws:lambda:us-east-1:111111111111:function:app-welcome",
}


@pytest.fixture
def cognito(stubbed_client):
    return stubbed_client("cognito-idp")


def test_create_user_pool_applies_the_secure_baseline(cognito):
    client, stubber = cognito
    stubber.add_response(
        "create_user_pool",
        {"UserPool": {"Id": "us-east-1_NEWPOOL"}},
        {
            "PoolName": "my-app-users",
            "UsernameAttributes": ["email"],
            "AutoVerifiedAttributes": ["email"],
            "UsernameConfiguration": {"CaseSensitive": False},
            "Policies": {
                "PasswordPolicy": {
                    "MinimumLength": 12,
                    "RequireUppercase": True,
                    "RequireLowercase": True,
                    "RequireNumbers": True,
                    "RequireSymbols": True,
                    "TemporaryPasswordValidityDays": 3,
                }
            },
            "AccountRecoverySetting": ANY,
            "Schema": ANY,
            "VerificationMessageTemplate": ANY,
        },
    )
    stubber.add_response(
        "set_user_pool_mfa_config",
        {"SoftwareTokenMfaConfiguration": {"Enabled": True}, "MfaConfiguration": "OPTIONAL"},
        {
            "UserPoolId": "us-east-1_NEWPOOL",
            "SoftwareTokenMfaConfiguration": {"Enabled": True},
            "MfaConfiguration": "OPTIONAL",
        },
    )
    assert provision.create_user_pool(client, "my-app-users") == "us-east-1_NEWPOOL"


def test_create_app_client_is_confidential_and_blocks_user_enumeration(cognito):
    client, stubber = cognito
    stubber.add_response(
        "create_user_pool_client",
        {"UserPoolClient": {"ClientId": "cid", "ClientSecret": SECRET}},
        {
            "UserPoolId": "pool",
            "ClientName": "backend",
            "GenerateSecret": True,
            "ExplicitAuthFlows": ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
            "PreventUserExistenceErrors": "ENABLED",
            "EnableTokenRevocation": True,
            "AccessTokenValidity": 60,
            "IdTokenValidity": 60,
            "RefreshTokenValidity": 30,
            "TokenValidityUnits": {"AccessToken": "minutes", "IdToken": "minutes", "RefreshToken": "days"},
        },
    )
    created = provision.create_app_client(client, "pool")
    assert created["ClientId"] == "cid"
    assert created["ClientSecret"] == SECRET


def test_create_domain(cognito):
    client, stubber = cognito
    stubber.add_response("create_user_pool_domain", {}, {"Domain": "my-app-auth", "UserPoolId": "pool"})
    provision.create_domain(client, "pool", "my-app-auth")


def test_add_oidc_provider_registers_google_as_generic_oidc(cognito):
    client, stubber = cognito
    stubber.add_response(
        "create_identity_provider",
        {"IdentityProvider": {"ProviderName": "GoogleOIDC"}},
        {
            "UserPoolId": "pool",
            "ProviderName": "GoogleOIDC",
            "ProviderType": "OIDC",
            "ProviderDetails": {
                "client_id": "google-id",
                "client_secret": "google-secret",
                "attributes_request_method": "GET",
                "oidc_issuer": "https://accounts.google.com",
                "authorize_scopes": "openid email profile",
            },
            "AttributeMapping": {"email": "email", "name": "name", "username": "sub"},
        },
    )
    provision.add_oidc_provider(client, "pool", "google-id", "google-secret")


def test_enable_social_login_preserves_existing_client_settings(cognito):
    """update_user_pool_client resets omitted settings, so unrelated ones must be re-sent."""
    client, stubber = cognito
    stubber.add_response(
        "describe_user_pool_client",
        {
            "UserPoolClient": {
                "UserPoolId": "pool",
                "ClientId": "cid",
                "ClientName": "backend",
                "ExplicitAuthFlows": ["ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
                "AccessTokenValidity": 30,
                "IdTokenValidity": 30,
                "RefreshTokenValidity": 7,
                "TokenValidityUnits": {"AccessToken": "minutes", "IdToken": "minutes", "RefreshToken": "days"},
                "PreventUserExistenceErrors": "ENABLED",
                "EnableTokenRevocation": True,
            }
        },
        {"UserPoolId": "pool", "ClientId": "cid"},
    )
    stubber.add_response(
        "update_user_pool_client",
        {},
        {
            "UserPoolId": "pool",
            "ClientId": "cid",
            # preserved from the existing client:
            "ClientName": "backend",
            "ExplicitAuthFlows": ["ALLOW_CUSTOM_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
            "AccessTokenValidity": 30,
            "IdTokenValidity": 30,
            "RefreshTokenValidity": 7,
            "TokenValidityUnits": {"AccessToken": "minutes", "IdToken": "minutes", "RefreshToken": "days"},
            "PreventUserExistenceErrors": "ENABLED",
            "EnableTokenRevocation": True,
            # added by this call:
            "SupportedIdentityProviders": ["COGNITO", "GoogleOIDC"],
            "CallbackURLs": ["https://app.example.com/auth/callback"],
            "LogoutURLs": ["https://app.example.com/"],
            "AllowedOAuthFlows": ["code"],
            "AllowedOAuthFlowsUserPoolClient": True,
            "AllowedOAuthScopes": ["openid", "email", "profile"],
        },
    )
    provision.enable_social_login(
        client, "pool", "cid", ["https://app.example.com/auth/callback"], ["https://app.example.com/"]
    )


def test_attach_triggers_keeps_existing_pool_settings_and_triggers(cognito):
    client, stubber = cognito
    stubber.add_response(
        "describe_user_pool",
        {
            "UserPool": {
                "Id": "pool",
                "Name": "my-app-users",
                "Policies": {"PasswordPolicy": {"MinimumLength": 12}},
                "MfaConfiguration": "OPTIONAL",
                "AutoVerifiedAttributes": ["email"],
                "LambdaConfig": {"PreSignUp": "arn:aws:lambda:us-east-1:111111111111:function:pre-signup"},
            }
        },
        {"UserPoolId": "pool"},
    )
    stubber.add_response(
        "update_user_pool",
        {},
        {
            "UserPoolId": "pool",
            "Policies": {"PasswordPolicy": {"MinimumLength": 12}},
            "MfaConfiguration": "OPTIONAL",
            "AutoVerifiedAttributes": ["email"],
            "LambdaConfig": {
                "PreSignUp": "arn:aws:lambda:us-east-1:111111111111:function:pre-signup",   # untouched
                "DefineAuthChallenge": ARNS["define"],
                "CreateAuthChallenge": ARNS["create"],
                "VerifyAuthChallengeResponse": ARNS["verify"],
                "PostConfirmation": ARNS["welcome"],
            },
        },
    )
    provision.attach_triggers(client, "pool", ARNS)


def test_attach_triggers_drops_the_legacy_expiry_field(cognito):
    client, stubber = cognito
    stubber.add_response(
        "describe_user_pool",
        {
            "UserPool": {
                "Id": "pool",
                "Policies": {"PasswordPolicy": {"MinimumLength": 12, "TemporaryPasswordValidityDays": 3}},
                "AdminCreateUserConfig": {"AllowAdminCreateUserOnly": False, "UnusedAccountValidityDays": 3},
            }
        },
    )
    stubber.add_response(
        "update_user_pool",
        {},
        {
            "UserPoolId": "pool",
            "Policies": {"PasswordPolicy": {"MinimumLength": 12, "TemporaryPasswordValidityDays": 3}},
            "AdminCreateUserConfig": {"AllowAdminCreateUserOnly": False},
            "LambdaConfig": ANY,
        },
    )
    provision.attach_triggers(client, "pool", ARNS)


def test_pick_ignores_missing_keys():
    assert provision._pick({"a": 1, "b": 2}, ("a", "c")) == {"a": 1}


def test_cli_pool_command_prints_the_pool_id(cognito, capsys):
    client, stubber = cognito
    stubber.add_response("create_user_pool", {"UserPool": {"Id": "us-east-1_CLI"}})
    stubber.add_response("set_user_pool_mfa_config", {})
    assert provision.main(["pool", "--name", "cli-pool"], client=client) == 0
    assert "us-east-1_CLI" in capsys.readouterr().out


def test_cli_triggers_command_reads_the_arns_file(cognito, tmp_path):
    client, stubber = cognito
    arns_file = tmp_path / "arns.json"
    arns_file.write_text(json.dumps(ARNS))
    stubber.add_response("describe_user_pool", {"UserPool": {"Id": "pool"}})
    stubber.add_response("update_user_pool", {}, {"UserPoolId": "pool", "LambdaConfig": ANY})
    assert provision.main(["triggers", "--pool-id", "pool", "--arns-file", str(arns_file)], client=client) == 0
