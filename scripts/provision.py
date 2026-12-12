"""Provision the Cognito side with boto3.

Usage (each step prints what it created):

    python -m scripts.provision pool   --name my-app-users
    python -m scripts.provision client --pool-id us-east-1_XXXX
    python -m scripts.provision domain --pool-id us-east-1_XXXX --prefix my-app-auth
    python -m scripts.provision oidc   --pool-id us-east-1_XXXX \\
        --google-client-id ... --google-client-secret ...
    python -m scripts.provision social --pool-id us-east-1_XXXX --client-id ... \\
        --callback https://app.example.com/auth/callback
    python -m scripts.provision triggers --pool-id us-east-1_XXXX --arns-file arns.json

Why the ``_merge`` helpers exist: ``update_user_pool`` and
``update_user_pool_client`` *replace* every setting you omit with its default.
Updating one setting would silently undo the others, so we read the current
configuration first and send it back with our change applied.
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any

import boto3

OIDC_PROVIDER_NAME = "GoogleOIDC"

# Writable settings accepted by update_user_pool (a subset of describe_user_pool).
POOL_UPDATE_KEYS = (
    "Policies", "DeletionProtection", "LambdaConfig", "AutoVerifiedAttributes",
    "VerificationMessageTemplate", "UserAttributeUpdateSettings", "MfaConfiguration",
    "DeviceConfiguration", "EmailConfiguration", "SmsConfiguration", "UserPoolTags",
    "AdminCreateUserConfig", "UserPoolAddOns", "AccountRecoverySetting",
)

# Writable settings accepted by update_user_pool_client.
CLIENT_UPDATE_KEYS = (
    "ClientName", "RefreshTokenValidity", "AccessTokenValidity", "IdTokenValidity",
    "TokenValidityUnits", "ReadAttributes", "WriteAttributes", "ExplicitAuthFlows",
    "SupportedIdentityProviders", "CallbackURLs", "LogoutURLs", "DefaultRedirectURI",
    "AllowedOAuthFlows", "AllowedOAuthScopes", "AllowedOAuthFlowsUserPoolClient",
    "AnalyticsConfiguration", "PreventUserExistenceErrors", "EnableTokenRevocation",
    "EnablePropagateAdditionalUserContextData", "AuthSessionValidity",
)


def _pick(source: dict[str, Any], keys: tuple[str, ...]) -> dict[str, Any]:
    return {k: source[k] for k in keys if k in source}


# --------------------------------------------------------------------------- #
# User pool and app client
# --------------------------------------------------------------------------- #
def create_user_pool(client, name: str) -> str:
    response = client.create_user_pool(
        PoolName=name,
        UsernameAttributes=["email"],
        AutoVerifiedAttributes=["email"],
        UsernameConfiguration={"CaseSensitive": False},
        Policies={
            "PasswordPolicy": {
                "MinimumLength": 12,
                "RequireUppercase": True,
                "RequireLowercase": True,
                "RequireNumbers": True,
                "RequireSymbols": True,
                "TemporaryPasswordValidityDays": 3,
            }
        },
        # MFA is configured below: asking for it here would require SMS settings.
        AccountRecoverySetting={"RecoveryMechanisms": [{"Priority": 1, "Name": "verified_email"}]},
        Schema=[
            {"Name": "email", "Required": True, "Mutable": True},
            {"Name": "name", "Required": False, "Mutable": True},
        ],
        VerificationMessageTemplate={
            "DefaultEmailOption": "CONFIRM_WITH_CODE",
            "EmailSubject": "Verify your account",
            "EmailMessage": "Your verification code is {####}",
        },
    )
    pool_id = response["UserPool"]["Id"]
    # Authenticator-app MFA. (SMS MFA would additionally need an SNS role.)
    client.set_user_pool_mfa_config(
        UserPoolId=pool_id,
        SoftwareTokenMfaConfiguration={"Enabled": True},
        MfaConfiguration="OPTIONAL",
    )
    return pool_id


def create_app_client(client, pool_id: str, name: str = "backend") -> dict[str, Any]:
    response = client.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=name,
        GenerateSecret=True,   # server-side client: the secret stays on the backend
        ExplicitAuthFlows=[
            "ALLOW_USER_PASSWORD_AUTH",
            "ALLOW_CUSTOM_AUTH",          # passwordless OTP
            "ALLOW_REFRESH_TOKEN_AUTH",
        ],
        PreventUserExistenceErrors="ENABLED",
        EnableTokenRevocation=True,
        AccessTokenValidity=60,
        IdTokenValidity=60,
        RefreshTokenValidity=30,
        TokenValidityUnits={"AccessToken": "minutes", "IdToken": "minutes", "RefreshToken": "days"},
    )
    return response["UserPoolClient"]


# --------------------------------------------------------------------------- #
# Social login (OIDC)
# --------------------------------------------------------------------------- #
def create_domain(client, pool_id: str, prefix: str) -> None:
    client.create_user_pool_domain(Domain=prefix, UserPoolId=pool_id)


def add_oidc_provider(
    client,
    pool_id: str,
    provider_client_id: str,
    provider_client_secret: str,
    issuer: str = "https://accounts.google.com",
    name: str = OIDC_PROVIDER_NAME,
) -> None:
    client.create_identity_provider(
        UserPoolId=pool_id,
        ProviderName=name,
        ProviderType="OIDC",
        ProviderDetails={
            "client_id": provider_client_id,
            "client_secret": provider_client_secret,
            "attributes_request_method": "GET",
            "oidc_issuer": issuer,
            "authorize_scopes": "openid email profile",
        },
        AttributeMapping={"email": "email", "name": "name", "username": "sub"},
    )


def enable_social_login(
    client,
    pool_id: str,
    app_client_id: str,
    callback_urls: list[str],
    logout_urls: list[str],
    provider_names: tuple[str, ...] = (OIDC_PROVIDER_NAME,),
) -> None:
    current = client.describe_user_pool_client(UserPoolId=pool_id, ClientId=app_client_id)["UserPoolClient"]
    settings = _pick(current, CLIENT_UPDATE_KEYS)
    settings.update(
        SupportedIdentityProviders=["COGNITO", *provider_names],
        CallbackURLs=callback_urls,
        LogoutURLs=logout_urls,
        AllowedOAuthFlows=["code"],   # authorization-code grant only, never implicit
        AllowedOAuthFlowsUserPoolClient=True,
        AllowedOAuthScopes=["openid", "email", "profile"],
    )
    client.update_user_pool_client(UserPoolId=pool_id, ClientId=app_client_id, **settings)


# --------------------------------------------------------------------------- #
# Lambda triggers
# --------------------------------------------------------------------------- #
def attach_triggers(client, pool_id: str, arns: dict[str, str]) -> None:
    """``arns`` keys: define, create, verify, welcome."""
    pool = client.describe_user_pool(UserPoolId=pool_id)["UserPool"]
    settings = _pick(pool, POOL_UPDATE_KEYS)
    lambda_config = dict(settings.get("LambdaConfig", {}))
    lambda_config.update(
        DefineAuthChallenge=arns["define"],
        CreateAuthChallenge=arns["create"],
        VerifyAuthChallengeResponse=arns["verify"],
        PostConfirmation=arns["welcome"],
    )
    settings["LambdaConfig"] = lambda_config

    # describe_user_pool also returns a legacy field that update_user_pool rejects
    # when it is sent together with the password policy.
    admin_config = dict(settings.get("AdminCreateUserConfig", {}))
    legacy_days = admin_config.pop("UnusedAccountValidityDays", None)
    if legacy_days is not None:
        settings["AdminCreateUserConfig"] = admin_config
        policies = dict(settings.get("Policies", {}))
        password_policy = dict(policies.get("PasswordPolicy", {}))
        password_policy.setdefault("TemporaryPasswordValidityDays", legacy_days)
        settings["Policies"] = {**policies, "PasswordPolicy": password_policy}
    client.update_user_pool(UserPoolId=pool_id, **settings)


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--region", default=None, help="AWS region (default: from your AWS config)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("pool")
    p.add_argument("--name", required=True)
    p = sub.add_parser("client")
    p.add_argument("--pool-id", required=True)
    p.add_argument("--name", default="backend")
    p = sub.add_parser("domain")
    p.add_argument("--pool-id", required=True)
    p.add_argument("--prefix", required=True)
    p = sub.add_parser("oidc")
    p.add_argument("--pool-id", required=True)
    p.add_argument("--google-client-id", required=True)
    p.add_argument("--google-client-secret", required=True)
    p = sub.add_parser("social")
    p.add_argument("--pool-id", required=True)
    p.add_argument("--client-id", required=True)
    p.add_argument("--callback", action="append", required=True, dest="callbacks")
    p.add_argument("--logout", action="append", dest="logouts", default=[])
    p = sub.add_parser("triggers")
    p.add_argument("--pool-id", required=True)
    p.add_argument("--arns-file", required=True, help="JSON from `scripts.deploy_lambdas`")
    return parser


def main(argv: list[str] | None = None, client=None) -> int:
    args = build_parser().parse_args(argv)
    client = client or boto3.client("cognito-idp", region_name=args.region)

    if args.command == "pool":
        print("USER_POOL_ID =", create_user_pool(client, args.name))
    elif args.command == "client":
        created = create_app_client(client, args.pool_id, args.name)
        print("COGNITO_CLIENT_ID =", created["ClientId"])
        print("COGNITO_CLIENT_SECRET =", created["ClientSecret"], "  # store in Secrets Manager")
    elif args.command == "domain":
        create_domain(client, args.pool_id, args.prefix)
        print("Hosted UI domain created:", args.prefix)
    elif args.command == "oidc":
        add_oidc_provider(client, args.pool_id, args.google_client_id, args.google_client_secret)
        print("Identity provider created:", OIDC_PROVIDER_NAME)
    elif args.command == "social":
        enable_social_login(client, args.pool_id, args.client_id, args.callbacks, args.logouts)
        print("Social login enabled on app client", args.client_id)
    elif args.command == "triggers":
        with open(args.arns_file) as handle:
            attach_triggers(client, args.pool_id, json.load(handle))
        print("Lambda triggers attached")
    return 0


if __name__ == "__main__":
    sys.exit(main())
