# cognito-auth-api

Authentication backend built on **Amazon Cognito**, driven entirely through **boto3**, and exposed as a REST API with **[py-cheema-api](https://pypi.org/project/py-cheema-api/)**.

| Feature | How it works |
|---|---|
| Email + password sign-up, confirmation, login, refresh, logout, password reset | Cognito user pool + `cognito-idp` API |
| MFA (authenticator app / TOTP) | `SOFTWARE_TOKEN_MFA` challenge + enrolment endpoints |
| Social login with OIDC (Google) | Hosted UI, authorization-code flow with PKCE, server-side `state` store |
| Passwordless login with an emailed OTP | Cognito custom-auth challenge: 3 Lambda triggers + SES |
| Welcome email on registration | Post Confirmation Lambda trigger + SES |
| Token validation | Local RS256 verification against the pool's JWKS |

## Project layout

```
app/
  config.py            environment-driven settings (lazy, cached)
  cognito_service.py   one function per Cognito API call; SECRET_HASH handling
  jwt_verifier.py      access-token verification (signature, iss, exp, token_use, client_id)
  social.py            PKCE + Hosted UI login URL + code exchange
  pending_logins.py    single-use, expiring store for in-flight social logins
  errors.py            Cognito error code -> HTTP status (generic messages only)
  main.py              py-cheema-api app: routes, validation models, middleware
lambdas/
  define_auth_challenge.py       OTP flow state machine (max 3 attempts)
  create_auth_challenge.py       generate + email the code (SES)
  verify_auth_challenge.py       constant-time check + expiry
  post_confirmation_welcome.py   welcome email (SES)
scripts/
  provision.py         create pool, app client, domain, OIDC provider, attach triggers
  deploy_lambdas.py    zip + deploy the four Lambdas, grant Cognito invoke permission
tests/                 164 unit tests (no AWS account needed)
```

## Requirements

* Python 3.11+ (required by py-cheema-api)
* An AWS account and credentials (`aws configure`)
* A verified **SES** sender identity (in the SES sandbox, recipients must be verified too)
* A Google Cloud OAuth client, for social login

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
```

## Run the tests

```bash
pytest
```

The suite never calls AWS. boto3 calls are checked with botocore's `Stubber`, which validates every request against the real Cognito/Lambda API model; Lambda handlers are plain functions tested with sample events; HTTP routes are tested through py-cheema-api's `TestClient`.

## Set it up in AWS

Run these in order. Each prints what it created.

```bash
# 1. User pool, app client (confidential, with secret) and Hosted UI domain
python -m scripts.provision pool   --name my-app-users
python -m scripts.provision client --pool-id <POOL_ID>
python -m scripts.provision domain --pool-id <POOL_ID> --prefix my-app-auth

# 2. Social login (Google as a generic OIDC provider)
#    In Google Cloud Console add this authorized redirect URI:
#    https://my-app-auth.auth.<region>.amazoncognito.com/oauth2/idpresponse
python -m scripts.provision oidc   --pool-id <POOL_ID> \
    --google-client-id <ID> --google-client-secret <SECRET>
python -m scripts.provision social --pool-id <POOL_ID> --client-id <APP_CLIENT_ID> \
    --callback https://app.example.com/auth/callback

# 3. Lambda triggers (needs an execution role with AWSLambdaBasicExecutionRole + ses:SendEmail)
python -m scripts.deploy_lambdas --prefix my-app \
    --role-arn <LAMBDA_ROLE_ARN> --pool-arn <POOL_ARN> \
    --ses-sender no-reply@example.com > arns.json
python -m scripts.provision triggers --pool-id <POOL_ID> --arns-file arns.json
```

> The provisioning scripts are verified against the AWS API models by the tests, but they have **not** been run against a live account. Try them in a development account first.

## Run the API

```bash
cp .env.example .env        # fill in the values from the steps above
set -a; source .env; set +a
cheema dev app.main:app     # http://127.0.0.1:8000/docs for interactive docs
```

In production use `cheema run app.main:app` (binds `0.0.0.0`, no reload) behind a TLS-terminating load balancer, and load `COGNITO_CLIENT_SECRET` from Secrets Manager or SSM Parameter Store rather than a file.

## Endpoints

| Method | Path | Auth | Purpose |
|---|---|---|---|
| POST | `/auth/signup` | – | Register (Cognito emails a verification code) |
| POST | `/auth/confirm` | – | Confirm with the code (fires the welcome email) |
| POST | `/auth/resend-code` | – | Resend the verification code |
| POST | `/auth/login` | – | Email + password. Returns tokens, or an MFA challenge |
| POST | `/auth/mfa/verify` | – | Answer the TOTP challenge |
| POST | `/auth/refresh` | – | Exchange a refresh token for new access/ID tokens |
| POST | `/auth/logout` | Bearer | Global sign-out (all devices) |
| POST | `/auth/otp/start` | – | Email a one-time code |
| POST | `/auth/otp/verify` | – | Verify the code. Returns tokens, `retry`, or an MFA challenge |
| GET | `/auth/social/login` | – | Returns the Cognito URL to send the browser to |
| GET | `/auth/social/callback` | – | Completes the social login |
| POST | `/auth/forgot-password` | – | Email a reset code (same answer for unknown emails) |
| POST | `/auth/reset-password` | – | Set a new password with the code |
| GET | `/me` | Bearer | Claims of the verified access token |
| POST | `/auth/mfa/totp/setup` | Bearer | Start authenticator-app enrolment |
| POST | `/auth/mfa/totp/confirm` | Bearer | Finish enrolment |

## Known security limitations

Address these before relying on this API in production.

* **Sign-up reveals registered emails:** `/auth/signup` answers 409 for an existing account.
* **OTP start may reveal them too:** the returned `username` may differ between known and unknown emails. This has not been checked against a real user pool.
* **OTP abuse:** every `/auth/otp/start` sends another email and allows three more guesses. Add a per-email limit, for example in the Create Auth Challenge trigger or with AWS WAF.
* **Rate limiting** is per IP address and path, held in memory. Behind a load balancer or proxy, all users can end up sharing one limit.
* **Social login CSRF:** the OAuth `state` is not tied to the browser that started the login. Bind it to a secure cookie.
* **OTP with MFA:** the API passes on an MFA challenge after an OTP, but whether Cognito sends one in this custom flow, and how the Define Auth Challenge trigger then behaves, has not been tested on a real user pool.

## Things to know

* **Multiple workers or instances:** `app/pending_logins.py` keeps social-login state in process memory. Re-implement its three methods on Redis or DynamoDB before running more than one instance.
* **Access-token revocation:** tokens are verified locally, so a signed-out token stays acceptable to this API until it expires (60 minutes by default). Shorten `AccessTokenValidity` or call Cognito's `GetUser` for sensitive operations if that matters to you.
* **Provider linking:** a Google sign-in creates a separate user from a password sign-up with the same email. Link them with a Pre Sign-up trigger and `AdminLinkProviderForUser` if you need one account per person.
* **Middleware:** the bundled middlewares (request ID, trusted hosts, rate limit, CORS) are ASGI-style and are registered as instances with `app.use_asgi(...)`. `app.use()` is for HTTP-style `(request, call_next)` middleware.
* **Trusted hosts:** requests whose `Host` header is not in `ALLOWED_HOSTS` get a 400. Set it to your real domain(s) in production; the tests send `Host: localhost`.
* **Docs:** `/docs` and `/openapi.json` are on in dev and off when `APP_ENV=prod`, unless `ENABLE_DOCS=true`.
* **py-cheema-api version:** 1.0.4 or newer is required. Earlier releases did not resolve postponed (`from __future__ import annotations`) annotations on route handlers, so request-body models were treated as missing query parameters.
* **Lint and container:** `ruff check .` runs in CI (`.github/workflows/ci.yml`); the `Dockerfile` runs `cheema run` as a non-root user and takes `COGNITO_*` from the environment, never from the image.

## License

[Apache License 2.0](LICENSE).
