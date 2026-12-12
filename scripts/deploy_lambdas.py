"""Package and deploy the four Cognito trigger Lambdas.

    python -m scripts.deploy_lambdas --prefix my-app \\
        --role-arn arn:aws:iam::123456789012:role/my-app-cognito-lambda \\
        --ses-sender no-reply@example.com \\
        --pool-arn arn:aws:cognito-idp:us-east-1:123456789012:userpool/us-east-1_XXXX \\
        > arns.json

Each function is a single file, so the "package" is a zip with that file at the
root. Stdout is JSON with the function ARNs (feed it to
``scripts.provision triggers``); progress messages go to stderr.

The execution role needs the AWS-managed ``AWSLambdaBasicExecutionRole`` plus
``ses:SendEmail`` on your verified identity (for the create-challenge and welcome
functions).

Re-running updates both the code and the settings of existing functions.
Environment variables you do not pass keep their current values.
"""
from __future__ import annotations

import argparse
import io
import json
import sys
import zipfile
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

LAMBDA_DIR = Path(__file__).resolve().parent.parent / "lambdas"

# key used by provision.attach_triggers -> (module name, function-name suffix)
FUNCTIONS = {
    "define": ("define_auth_challenge", "define-auth-challenge"),
    "create": ("create_auth_challenge", "create-auth-challenge"),
    "verify": ("verify_auth_challenge", "verify-auth-challenge"),
    "welcome": ("post_confirmation_welcome", "post-confirmation-welcome"),
}
RUNTIME = "python3.13"


def build_zip(source: Path) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.write(source, arcname=source.name)
    return buffer.getvalue()


def deploy_function(lambda_client, name: str, module: str, role_arn: str, env: dict[str, str]) -> str:
    code = build_zip(LAMBDA_DIR / f"{module}.py")
    settings = {
        "Runtime": RUNTIME,
        "Role": role_arn,
        "Handler": f"{module}.lambda_handler",
        "Timeout": 5,   # Cognito gives triggers about 5 seconds
        "MemorySize": 128,
    }
    try:
        existing = lambda_client.get_function(FunctionName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        created = lambda_client.create_function(
            FunctionName=name,
            Code={"ZipFile": code},
            Environment={"Variables": env},
            **settings,
        )
        return created["FunctionArn"]
    updated = lambda_client.update_function_code(FunctionName=name, ZipFile=code)
    # Lambda rejects a second update while the first is still being applied.
    lambda_client.get_waiter("function_updated_v2").wait(FunctionName=name)
    current_env = existing.get("Configuration", {}).get("Environment", {}).get("Variables", {})
    lambda_client.update_function_configuration(
        FunctionName=name,
        Environment={"Variables": {**current_env, **env}},
        **settings,
    )
    return updated["FunctionArn"]


def allow_cognito_to_invoke(lambda_client, function_name: str, pool_arn: str) -> None:
    try:
        lambda_client.add_permission(
            FunctionName=function_name,
            StatementId="cognito-invoke",
            Action="lambda:InvokeFunction",
            Principal="cognito-idp.amazonaws.com",
            SourceArn=pool_arn,
        )
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceConflictException":
            raise   # "already exists" is fine; anything else is not


def deploy_all(lambda_client, prefix: str, role_arn: str, pool_arn: str, env: dict[str, str]) -> dict[str, str]:
    arns: dict[str, str] = {}
    for key, (module, suffix) in FUNCTIONS.items():
        name = f"{prefix}-{suffix}"
        arns[key] = deploy_function(lambda_client, name, module, role_arn, env)
        allow_cognito_to_invoke(lambda_client, name, pool_arn)
        print(f"deployed {name}", file=sys.stderr)
    return arns


def main(argv: list[str] | None = None, lambda_client=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--region", default=None)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--role-arn", required=True)
    parser.add_argument("--pool-arn", required=True)
    parser.add_argument("--ses-sender", required=True, help="a verified SES identity")
    parser.add_argument("--app-name", help="used in the welcome email")
    parser.add_argument("--get-started-url", help="link in the welcome email")
    args = parser.parse_args(argv)

    lambda_client = lambda_client or boto3.client("lambda", region_name=args.region)
    env = {"SES_SENDER": args.ses_sender}
    if args.app_name:
        env["APP_NAME"] = args.app_name
    if args.get_started_url:
        env["GET_STARTED_URL"] = args.get_started_url
    arns = deploy_all(lambda_client, args.prefix, args.role_arn, args.pool_arn, env)
    print(json.dumps(arns, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
