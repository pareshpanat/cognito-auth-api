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
APPLE_PROVIDER_NAME = "SignInWithApple"   # Cognito requires this exact name for the built-in Apple type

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
    "EnablePropagateAdditionalUserContextData", "AuthSessionValidity", "RefreshTokenRotation",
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


def create_app_client(
    client,
    pool_id: str,
    name: str = "backend",
    rotate_refresh_tokens: bool = False,
    rotation_grace_seconds: int = 10,
) -> dict[str, Any]:
    """Create the confidential app client the API uses.

    With ``rotate_refresh_tokens`` every refresh returns a new refresh token and
    retires the old one, so a stolen token stops working as soon as the real app
    refreshes. Cognito does not allow the ``REFRESH_TOKEN_AUTH`` flow on such a
    client (the API then refreshes with ``GetTokensFromRefreshToken``), so it is
    left out. Set ``REFRESH_TOKEN_ROTATION=true`` on the API to match.
    """
    flows = ["ALLOW_USER_PASSWORD_AUTH", "ALLOW_CUSTOM_AUTH"]   # password login, passwordless OTP
    extra: dict[str, Any] = {}
    if rotate_refresh_tokens:
        extra["RefreshTokenRotation"] = {
            "Feature": "ENABLED",
            # Lets a client that lost the response retry once with the old token.
            "RetryGracePeriodSeconds": rotation_grace_seconds,
        }
    else:
        flows.append("ALLOW_REFRESH_TOKEN_AUTH")
    response = client.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName=name,
        GenerateSecret=True,   # server-side client: the secret stays on the backend
        ExplicitAuthFlows=flows,
        PreventUserExistenceErrors="ENABLED",
        EnableTokenRevocation=True,
        AccessTokenValidity=60,
        IdTokenValidity=60,
        RefreshTokenValidity=30,
        TokenValidityUnits={"AccessToken": "minutes", "IdToken": "minutes", "RefreshToken": "days"},
        **extra,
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


def add_apple_provider(
    client,
    pool_id: str,
    services_id: str,
    team_id: str,
    key_id: str,
    private_key: str,
) -> None:
    """Register Sign in with Apple (required by the App Store if you offer other social logins).

    ``services_id`` is the Services ID from the Apple developer portal; its return
    URL must be ``https://<hosted-ui-domain>/oauth2/idpresponse``. Apple only sends
    the user's name the first time they sign in to an app.
    """
    client.create_identity_provider(
        UserPoolId=pool_id,
        ProviderName=APPLE_PROVIDER_NAME,
        ProviderType="SignInWithApple",
        ProviderDetails={
            "client_id": services_id,
            "team_id": team_id,
            "key_id": key_id,
            "private_key": private_key,
            "authorize_scopes": "email name",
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
    p.add_argument(
        "--rotate-refresh-tokens",
        action="store_true",
        help="issue a new refresh token on every refresh (also set REFRESH_TOKEN_ROTATION=true on the API)",
    )
    p = sub.add_parser("domain")
    p.add_argument("--pool-id", required=True)
    p.add_argument("--prefix", required=True)
    p = sub.add_parser("oidc")
    p.add_argument("--pool-id", required=True)
    p.add_argument("--google-client-id", required=True)
    p.add_argument("--google-client-secret", required=True)
    p = sub.add_parser("apple")
    p.add_argument("--pool-id", required=True)
    p.add_argument("--services-id", required=True)
    p.add_argument("--team-id", required=True)
    p.add_argument("--key-id", required=True)
    p.add_argument("--private-key-file", required=True, help="the .p8 key from Apple, read from a file")
    p = sub.add_parser("social")
    p.add_argument("--pool-id", required=True)
    p.add_argument("--client-id", required=True)
    p.add_argument("--callback", action="append", required=True, dest="callbacks")
    p.add_argument("--logout", action="append", dest="logouts", default=[])
    p.add_argument(
        "--provider",
        action="append",
        dest="providers",
        help=f"identity provider to enable, repeatable (default: {OIDC_PROVIDER_NAME})",
    )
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
        created = create_app_client(client, args.pool_id, args.name, args.rotate_refresh_tokens)
        print("COGNITO_CLIENT_ID =", created["ClientId"])
        print("COGNITO_CLIENT_SECRET =", created["ClientSecret"], "  # store in Secrets Manager")
    elif args.command == "domain":
        create_domain(client, args.pool_id, args.prefix)
        print("Hosted UI domain created:", args.prefix)
    elif args.command == "oidc":
        add_oidc_provider(client, args.pool_id, args.google_client_id, args.google_client_secret)
        print("Identity provider created:", OIDC_PROVIDER_NAME)
    elif args.command == "apple":
        with open(args.private_key_file, encoding="utf-8") as handle:
            add_apple_provider(client, args.pool_id, args.services_id, args.team_id, args.key_id, handle.read())
        print("Identity provider created:", APPLE_PROVIDER_NAME)
    elif args.command == "social":
        providers = tuple(args.providers or [OIDC_PROVIDER_NAME])
        enable_social_login(client, args.pool_id, args.client_id, args.callbacks, args.logouts, providers)
        print("Social login enabled on app client", args.client_id)
    elif args.command == "triggers":
        with open(args.arns_file) as handle:
            attach_triggers(client, args.pool_id, json.load(handle))
        print("Lambda triggers attached")
    return 0


if __name__ == "__main__":
    sys.exit(main())
