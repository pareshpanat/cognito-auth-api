# cognito-auth-api

A ready-to-run authentication backend built on **Amazon Cognito** with **boto3**, exposed as a REST API with **[py-cheema-api](https://pypi.org/project/py-cheema-api/)**. Use it as a starting point for adding sign-up, login, MFA, social login and passwordless login to your own application.

> **Status:** covered by unit tests, but the provisioning scripts and full login flows have **not** been run against a live AWS account. Try it in a development account first and read [Known limitations](#known-limitations).

## Contents

- [Features](#features)
- [Architecture](#architecture)
- [Prerequisites](#prerequisites)
- [Quick start](#quick-start)
- [AWS setup](#aws-setup)
- [Configuration](#configuration)
- [Using the API](#using-the-api)
- [Mobile apps](#mobile-apps)
- [Endpoints and errors](#endpoints-and-errors)
- [Security design](#security-design)
- [Known limitations](#known-limitations)
- [Deploying](#deploying)
- [Troubleshooting](#troubleshooting)
- [Development](#development)

## Features

| Feature | How it works |
|---|---|
| Sign-up, email confirmation, login, refresh, logout, password reset | Cognito user pool and the `cognito-idp` API |
| MFA with an authenticator app (TOTP) | `SOFTWARE_TOKEN_MFA` challenge and enrolment endpoints |
| Social login with Google (OIDC) and Sign in with Apple | Cognito Hosted UI, authorization-code flow with PKCE; browser and native-app modes |
| Passwordless login with an emailed code | Cognito custom-auth challenge: three Lambda triggers and SES |
| Welcome email on registration | Post Confirmation Lambda trigger and SES |
| Protected routes | Access tokens verified locally against the pool's public keys |
| Refresh token rotation (optional) | A new refresh token on every refresh; a replayed old one is refused |

## Architecture

```
                       +------------------------+
  browser / mobile --> |  this API              | --boto3--> Amazon Cognito user pool
                       |  (holds client secret) |                  |
                       +------------------------+                  | triggers
                                                                   v
                                                  Lambda functions --> Amazon SES (email)
```

The app client is **confidential**: its secret stays in the API and never reaches the browser. The API signs each call with a `SECRET_HASH` derived from that secret.

The running API needs **no AWS credentials or IAM permissions**, because the Cognito calls it makes are authorised by the client secret or the user's token. AWS credentials are needed only to run the setup scripts.

```
app/
  main.py              routes, request validation, middleware
  cognito_service.py   one function per Cognito API call, SECRET_HASH handling
  jwt_verifier.py      access-token verification
  social.py            PKCE, Hosted UI login URL, code exchange
  pending_logins.py    single-use, expiring store for in-flight social logins
  email_limiter.py     per-email limit on one-time codes
  client_ip.py         real client address behind a load balancer, for rate limiting
  errors.py            Cognito error code -> HTTP status
  config.py            settings from environment variables
lambdas/
  define_auth_challenge.py       OTP flow (at most 3 attempts)
  create_auth_challenge.py       generates and emails the code
  verify_auth_challenge.py       constant-time check and expiry
  post_confirmation_welcome.py   welcome email
scripts/
  provision.py         creates the pool, app client, domain, identity provider, triggers
  deploy_lambdas.py    packages and deploys the four Lambdas
tests/                 unit tests (no AWS account needed)
```

## Prerequisites

- **Python 3.11 or newer**
- An **AWS account** and the [AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html), configured with `aws configure`
- An email address or domain you can verify in **Amazon SES** (for OTP and welcome emails)
- A **Google Cloud OAuth client** (only for social login)

## Quick start

```bash
git clone https://github.com/pareshpanat/cognito-auth-api.git
cd cognito-auth-api
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
pytest                             # no AWS account needed
```

To run the API you need a user pool, so continue with [AWS setup](#aws-setup).

## AWS setup

The commands use bash. Replace values in `<ANGLE_BRACKETS>`, and pick your region:

```bash
export AWS_REGION=us-east-1
ACCOUNT_ID=$(aws sts get-caller-identity --query Account --output text)
```

The identity running these commands needs permission to manage Cognito user pools and Lambda functions, to create the IAM role below, and to pass it to Lambda (`iam:PassRole`).

### 1. User pool, app client and domain

```bash
python -m scripts.provision --region $AWS_REGION pool --name my-app-users
# prints USER_POOL_ID

python -m scripts.provision --region $AWS_REGION client --pool-id <POOL_ID> --rotate-refresh-tokens
# prints COGNITO_CLIENT_ID and COGNITO_CLIENT_SECRET - keep the secret private

python -m scripts.provision --region $AWS_REGION domain --pool-id <POOL_ID> --prefix <DOMAIN_PREFIX>
```

`--rotate-refresh-tokens` is recommended for mobile apps: every refresh issues a new refresh token and retires the old one, so a stolen token stops working as soon as the real app refreshes. Cognito does not allow the older `REFRESH_TOKEN_AUTH` flow on such a client, so also set `REFRESH_TOKEN_ROTATION=true` on the API (see [Configuration](#configuration)). Leave both off to keep the simpler behaviour. The two settings must match.

The domain prefix must be unique in the region and cannot contain `aws`, `amazon` or `cognito`.

The pool uses email as the username, requires passwords of at least 12 characters with upper case, lower case, number and symbol, and offers optional TOTP MFA.

### 2. Verify your email sender in SES

```bash
aws ses verify-email-identity --email-address <SENDER_EMAIL> --region $AWS_REGION
```

Click the link AWS emails you. While your SES account is in the **sandbox**, each recipient must be verified the same way. [Request production access](https://docs.aws.amazon.com/ses/latest/dg/request-production-access.html) before real users sign up.

Verification and password-reset codes are sent by Cognito itself, not by your SES sender. Cognito's built-in email has a low daily limit, so [connect the pool to SES](https://docs.aws.amazon.com/cognito/latest/developerguide/user-pool-email.html) for production.

### 3. IAM role for the Lambda functions

```bash
aws iam create-role --role-name my-app-cognito-lambda --assume-role-policy-document '{
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]
}'
aws iam attach-role-policy --role-name my-app-cognito-lambda \
  --policy-arn arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole
aws iam put-role-policy --role-name my-app-cognito-lambda --policy-name send-email --policy-document '{
  "Version": "2012-10-17",
  "Statement": [{"Effect": "Allow", "Action": "ses:SendEmail", "Resource": "*"}]
}'
```

Narrow `Resource` to your SES identity's ARN for production. A new role can take a few seconds to become usable.

### 4. Deploy the Lambda triggers

```bash
python -m scripts.deploy_lambdas --region $AWS_REGION --prefix my-app \
    --role-arn arn:aws:iam::$ACCOUNT_ID:role/my-app-cognito-lambda \
    --pool-arn arn:aws:cognito-idp:$AWS_REGION:$ACCOUNT_ID:userpool/<POOL_ID> \
    --ses-sender <SENDER_EMAIL> \
    --app-name "My App" \
    --get-started-url https://app.example.com/get-started > arns.json

python -m scripts.provision --region $AWS_REGION triggers --pool-id <POOL_ID> --arns-file arns.json
```

Run the deploy command again to update the code or settings.

### 5. Social login with Google (optional)

1. In the [Google Cloud Console](https://console.cloud.google.com/apis/credentials), create an OAuth client of type **Web application**.
2. Add this authorized redirect URI: `https://<DOMAIN_PREFIX>.auth.<REGION>.amazoncognito.com/oauth2/idpresponse`
3. Register the provider and enable it on the app client:

```bash
python -m scripts.provision --region $AWS_REGION oidc --pool-id <POOL_ID> \
    --google-client-id <GOOGLE_ID> --google-client-secret <GOOGLE_SECRET>

python -m scripts.provision --region $AWS_REGION social --pool-id <POOL_ID> --client-id <APP_CLIENT_ID> \
    --callback https://app.example.com/auth/callback \
    --logout https://app.example.com/
```

Repeat `--callback` for each redirect URI, and list them all each time you run it. A mobile app's custom-scheme or app-link URI (for example `myapp://auth/callback`) goes here too; see [Mobile apps](#mobile-apps).

### 5b. Sign in with Apple (optional)

The App Store requires this if your iOS app offers other social logins.

1. In the Apple developer portal, create a **Services ID** and a **Sign in with Apple key** (a `.p8` file), and note your Team ID and Key ID.
2. Add the Services ID's return URL: `https://<DOMAIN_PREFIX>.auth.<REGION>.amazoncognito.com/oauth2/idpresponse`
3. Register the provider and enable both providers on the app client:

```bash
python -m scripts.provision --region $AWS_REGION apple --pool-id <POOL_ID> \
    --services-id <SERVICES_ID> --team-id <TEAM_ID> --key-id <KEY_ID> --private-key-file AuthKey_<KEY_ID>.p8

python -m scripts.provision --region $AWS_REGION social --pool-id <POOL_ID> --client-id <APP_CLIENT_ID> \
    --callback https://app.example.com/auth/callback --callback myapp://auth/callback \
    --provider GoogleOIDC --provider SignInWithApple
```

Apple sends the user's name only the first time they sign in to an app, and users can hide their email behind a private relay address. Then call `/auth/social/login?provider=SignInWithApple&...`.

### 6. Run the API

```bash
cp .env.example .env               # fill in the values from the steps above
set -a; source .env; set +a
cheema dev app.main:app            # http://127.0.0.1:8000/docs
```

On Windows PowerShell:

```powershell
Copy-Item .env.example .env
Get-Content .env | Where-Object { $_ -match '^\w+=' } |
    ForEach-Object { $name, $value = $_ -split '=', 2; Set-Item "env:$name" $value }
cheema dev app.main:app
```

## Configuration

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `AWS_REGION` | yes | | Region of the user pool |
| `COGNITO_USER_POOL_ID` | yes | | User pool ID |
| `COGNITO_CLIENT_ID` | yes | | App client ID |
| `COGNITO_CLIENT_SECRET` | yes | | App client secret |
| `COGNITO_DOMAIN` | yes | | Hosted UI domain prefix |
| `ALLOWED_REDIRECT_URIS` | for social login | empty | Comma-separated redirect URIs |
| `CORS_ORIGINS` | no | empty (CORS off) | Comma-separated browser origins |
| `ALLOWED_HOSTS` | in production | `127.0.0.1,localhost,testserver` | Accepted `Host` headers |
| `RATE_LIMIT_PER_MINUTE` | no | `60` | Requests per minute per IP and path |
| `OTP_MAX_SENDS` | no | `5` | One-time codes per email per window |
| `OTP_WINDOW_SECONDS` | no | `3600` | Length of that window |
| `COOKIE_SECURE` | no | `true` | Send the social-login cookie over HTTPS only |
| `TRUSTED_PROXY_HOPS` | behind a proxy | `0` | How many of your proxies sit in front of the API (1 for one load balancer). The rate limit then counts the real client; 0 ignores `X-Forwarded-For` |
| `REFRESH_TOKEN_ROTATION` | no | `false` | Must match the app client: `true` if it was created with `--rotate-refresh-tokens` |
| `APP_ENV` | no | `dev` | `prod` turns the interactive docs off |
| `ENABLE_DOCS` | no | on unless `prod` | Force `/docs` on or off |

## Using the API

These examples use `API=http://127.0.0.1:8000`.

### Sign up and confirm

```bash
curl -X POST $API/auth/signup -H 'content-type: application/json' \
  -d '{"email":"ada@example.com","password":"Str0ng!Passw0rd#","name":"Ada"}'

# use the code Cognito emails you
curl -X POST $API/auth/confirm -H 'content-type: application/json' \
  -d '{"email":"ada@example.com","code":"123456"}'
```

### Log in

```bash
curl -X POST $API/auth/login -H 'content-type: application/json' \
  -d '{"email":"ada@example.com","password":"Str0ng!Passw0rd#"}'
```

You get tokens:

```json
{"access_token": "...", "id_token": "...", "refresh_token": "...", "expires_in": 3600, "username": "..."}
```

or, if the user has MFA turned on, a challenge:

```json
{"challenge": "SOFTWARE_TOKEN_MFA", "session": "...", "username": "..."}
```

Answer it with the code from the authenticator app:

```bash
curl -X POST $API/auth/mfa/verify -H 'content-type: application/json' \
  -d '{"username":"<USERNAME>","session":"<SESSION>","code":"123456"}'
```

### Call protected routes, refresh and log out

```bash
curl $API/me -H "authorization: Bearer $ACCESS_TOKEN"

curl -X POST $API/auth/refresh -H 'content-type: application/json' \
  -d '{"username":"<USERNAME>","refresh_token":"<REFRESH_TOKEN>"}'
# with rotation on, send only the refresh token, and store the new one from the reply

curl -X POST $API/auth/logout -H "authorization: Bearer $ACCESS_TOKEN"
```

To protect your own routes, depend on `current_user` inside `create_app()`:

```python
@api.get("/orders")
async def orders(claims: dict = Depends(current_user)):
    return {"owner": claims["sub"]}
```

### Turn on MFA

```bash
curl -X POST $API/auth/mfa/totp/setup -H "authorization: Bearer $ACCESS_TOKEN"
# {"secret": "..."} - add it to an authenticator app, or show it as a QR code of
# otpauth://totp/MyApp:ada@example.com?secret=<SECRET>&issuer=MyApp

curl -X POST $API/auth/mfa/totp/confirm -H "authorization: Bearer $ACCESS_TOKEN" \
  -H 'content-type: application/json' -d '{"code":"123456"}'
```

### Passwordless login with an emailed code

```bash
curl -X POST $API/auth/otp/start -H 'content-type: application/json' -d '{"email":"ada@example.com"}'
# {"session": "...", "username": "...", "hint": "..."}

curl -X POST $API/auth/otp/verify -H 'content-type: application/json' \
  -d '{"username":"<USERNAME>","session":"<SESSION>","otp":"123456"}'
```

A wrong code returns `{"retry": true, "session": "..."}`; use the new session. Each code expires after 5 minutes and allows 3 attempts. Each email can request 5 codes per hour by default.

### Social login from a front end

The API sets a cookie when a login starts and requires it at the callback, so **both requests must come from the same browser and send credentials**:

```js
const API = "https://api.example.com";

// "Sign in with Google" button
const redirect = `${location.origin}/auth/callback`;
const start = await fetch(`${API}/auth/social/login?redirect_uri=${encodeURIComponent(redirect)}`,
                          { credentials: "include" });
location.assign((await start.json()).url);

// on your /auth/callback page
const query = new URLSearchParams(location.search);
const params = new URLSearchParams({ code: query.get("code"), state: query.get("state") });
const done = await fetch(`${API}/auth/social/callback?${params}`, { credentials: "include" });
const tokens = await done.json();
```

For this to work:

- the front end and API must be on the **same site** (for example `app.example.com` and `api.example.com`), because the cookie is `SameSite=Lax`;
- the front end's origin must be in `CORS_ORIGINS`, and its callback URL in `ALLOWED_REDIRECT_URIS` and on the app client.

**Trying it locally without a front end:** use `http://localhost:8000/auth/social/callback` as the redirect URI (in `ALLOWED_REDIRECT_URIS` and `--callback`), set `COOKIE_SECURE=false`, open `http://localhost:8000/auth/social/login?redirect_uri=http://localhost:8000/auth/social/callback` in a browser, then visit the returned `url`.

## Mobile apps

Every JSON endpoint works from a native app: they use Bearer tokens, not cookies, and the client secret never leaves your server. Store the refresh token in the iOS Keychain or Android Keystore, never in plain preferences, and send it only to `/auth/refresh`.

### Social login from a native app

Browsers prove they started a login with an `HttpOnly` cookie. A native app has no such cookie jar to rely on, so it asks for native mode and keeps a secret itself:

```text
1. App  -> API      GET  /auth/social/login?redirect_uri=myapp://auth/callback&client=native
                    <-   { "url": "...", "login_binding": "<secret>" }      (keep the secret in memory)
2. App  -> system browser   open "url"  (ASWebAuthenticationSession on iOS, Custom Tabs on Android)
3. Cognito redirects to myapp://auth/callback?code=...&state=...           (the OS hands it to the app)
4. App  -> API      GET  /auth/social/callback?code=...&state=...
                    header  X-Login-Binding: <secret>
                    <-   tokens
```

- Use the **system browser**, not an embedded web view: Google blocks sign-in inside web views.
- Register the redirect URI exactly as written in `ALLOWED_REDIRECT_URIS` and as a callback URL on the app client. Prefer an HTTPS app link (iOS Universal Link, Android App Link) over a custom scheme where you can, because another app can register the same custom scheme.
- A login started with `client=native` can only be finished with the header, and a browser login can only be finished with its cookie, so neither can be used to take over the other. An attacker who sends the app a link with their own `code` and `state` fails because they do not have the app's secret.
- Native-mode responses are marked `no-store`. Do not log the `login_binding` value.

### Other things to know

- **Rate limiting** counts requests per client IP and path. Phones on one mobile network often share an address, so raise `RATE_LIMIT_PER_MINUTE` if real users hit 429, and set `TRUSTED_PROXY_HOPS` behind a load balancer.
- **Logging out** a password user signs them out everywhere. For social-login users it does not work yet (see [Known limitations](#known-limitations)); delete the stored tokens on the device.
- **Not included:** Cognito remembered-device tracking, app attestation (Play Integrity, App Attest) and biometric unlock. Biometrics are done in the app by protecting the stored refresh token with Face ID or fingerprint.

## Endpoints and errors

| Method | Path | Auth | Body or query |
|---|---|---|---|
| POST | `/auth/signup` | – | `email`, `password`, `name` |
| POST | `/auth/confirm` | – | `email`, `code` |
| POST | `/auth/resend-code` | – | `email` |
| POST | `/auth/login` | – | `email`, `password` |
| POST | `/auth/mfa/verify` | – | `username`, `session`, `code` |
| POST | `/auth/refresh` | – | `refresh_token`, and `username` unless rotation is on |
| POST | `/auth/logout` | Bearer | signs out on all devices |
| POST | `/auth/otp/start` | – | `email` |
| POST | `/auth/otp/verify` | – | `username`, `session`, `otp` |
| GET | `/auth/social/login` | – | `redirect_uri`, optional `provider`, `client` (`web` or `native`) |
| GET | `/auth/social/callback` | cookie, or `X-Login-Binding` for native | `code`, `state` |
| POST | `/auth/forgot-password` | – | `email` |
| POST | `/auth/reset-password` | – | `email`, `code`, `new_password` |
| GET | `/me` | Bearer | |
| POST | `/auth/mfa/totp/setup` | Bearer | |
| POST | `/auth/mfa/totp/confirm` | Bearer | `code` |

| Status | Meaning |
|---|---|
| 400 | Bad code, weak password, disallowed redirect URI, or invalid social-login state |
| 401 | Wrong credentials, an invalid or expired token or session, or a refresh token that rotation already used |
| 403 | Email not confirmed yet |
| 409 | Account already exists |
| 422 | Request body failed validation |
| 429 | Rate limit or per-email code limit reached |
| 500 / 502 | Cognito or the token endpoint failed (details are never sent to clients) |

## Security design

- **Secrets:** the client secret stays on the server; `.env` is ignored by git and left out of the Docker image.
- **Tokens:** signature (RS256 only), issuer, expiry, `token_use=access` and `client_id` are all checked, so ID tokens and other apps' tokens are rejected.
- **Social login:** PKCE, a single-use `state` that expires in 10 minutes, an allow-list of redirect URIs, and a secret that ties the flow to whoever started it (an `HttpOnly` cookie for browsers, the `X-Login-Binding` header for native apps), which stops login CSRF.
- **Refresh tokens:** with rotation on, each refresh retires the old token, so a stolen one is refused once the real app has refreshed.
- **Rate-limit identity:** `X-Forwarded-For` is read only as far as `TRUSTED_PROXY_HOPS` says, counting from the right, because everything to its left is written by the client and can be forged.
- **One-time codes:** generated with `secrets`, compared in constant time, expire after 5 minutes, at most 3 guesses per code and a limited number of codes per email.
- **Account privacy:** forgot-password, resend-code and OTP start answer the same way for known and unknown emails (see the limitations below).
- **Errors:** clients get generic messages; logs record Cognito error codes, not messages.
- **HTTP:** trusted-host check, rate limiting, CORS allow-list, and interactive docs off in production.

## Known limitations

Review these before using the API in production.

- **In-memory state:** social-login state, the per-email code limit and the rate limit live in one process. With several workers or instances, move `pending_logins.py` and `email_limiter.py` to Redis or DynamoDB.
- **Code-limit lockout:** someone who knows an email address can use up its codes for the window. Password login still works.
- **Sign-up reveals registered emails:** `/auth/signup` answers 409 for an existing account.
- **OTP start may reveal them too:** the returned `username` may differ between known and unknown emails. Not checked against a real pool.
- **Rate limiting** is per client IP and path, held in one process. Set `TRUSTED_PROXY_HOPS` behind a load balancer, or all users share one limit. Phones on one carrier network can also share an address.
- **Refresh rotation is off by default**, to keep existing pools working. Turn it on at both ends, as described in the AWS setup.
- **Social-login users:** their access tokens do not carry the `aws.cognito.signin.user.admin` scope, so `/auth/logout` and the TOTP endpoints are expected to fail for them.
- **Separate accounts:** a Google sign-in and a password sign-up with the same email create two users. Link them with a Pre Sign-up trigger and `AdminLinkProviderForUser`.
- **Revoked tokens:** tokens are verified locally, so a signed-out access token works until it expires (60 minutes). Shorten `AccessTokenValidity` if that matters.
- **OTP with MFA:** the API passes on an MFA challenge after a code, but whether Cognito sends one in this flow, and how the Define Auth Challenge trigger then behaves, is untested.

## Deploying

```bash
docker build -t cognito-auth-api .
docker run -p 8000:8000 --env-file .env cognito-auth-api
```

Before going live:

- serve over HTTPS behind a load balancer or reverse proxy;
- load `COGNITO_CLIENT_SECRET` from AWS Secrets Manager or SSM Parameter Store;
- set `APP_ENV=prod`, `ENABLE_DOCS=false`, and your real `ALLOWED_HOSTS`, `CORS_ORIGINS` and `ALLOWED_REDIRECT_URIS`.

## Troubleshooting

| Symptom | Check |
|---|---|
| `Missing required environment variable` | Load `.env` in the same shell before starting |
| Every request returns 400 | The request's `Host` is not in `ALLOWED_HOSTS` |
| No one-time code arrives | SES sandbox recipients must be verified; see the Lambda logs in CloudWatch |
| Social callback returns 400 | The cookie is missing: same browser, `credentials: "include"`, same site, not older than 10 minutes, and `COOKIE_SECURE=false` on plain `http://localhost` |
| `redirect_uri is not allowed` | Add the exact URI to `ALLOWED_REDIRECT_URIS` |
| Native social callback returns 400 | The login was started without `client=native`, `X-Login-Binding` is missing or from another login, or the `state` is older than 10 minutes |
| `/auth/refresh` returns 400 or 401 | `REFRESH_TOKEN_ROTATION` does not match the app client, or the refresh token was already used |

## Development

```bash
pytest
ruff check .
```

The tests never call AWS: boto3 requests are validated with botocore's `Stubber` against the real API models, Lambda handlers are tested with sample events, and routes through py-cheema-api's `TestClient`. CI runs both commands on every push.

## License

[Apache License 2.0](LICENSE)
