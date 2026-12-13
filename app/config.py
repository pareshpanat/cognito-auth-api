"""Runtime configuration, read from environment variables (see .env.example).

Settings are loaded lazily and cached, so importing the package never requires
AWS configuration. Tests call ``get_settings.cache_clear()`` after changing the
environment.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache


def _csv(value: str) -> tuple[str, ...]:
    return tuple(item.strip() for item in value.split(",") if item.strip())


@dataclass(frozen=True)
class Settings:
    region: str
    user_pool_id: str
    client_id: str
    client_secret: str
    domain: str
    allowed_redirect_uris: tuple[str, ...]
    cors_origins: tuple[str, ...]
    rate_limit_per_minute: int
    app_env: str
    enable_docs: bool
    allowed_hosts: tuple[str, ...]
    cookie_secure: bool
    otp_max_sends: int
    otp_window_seconds: int
    trusted_proxy_hops: int
    refresh_token_rotation: bool

    @property
    def issuer(self) -> str:
        return f"https://cognito-idp.{self.region}.amazonaws.com/{self.user_pool_id}"

    @property
    def jwks_url(self) -> str:
        return f"{self.issuer}/.well-known/jwks.json"

    @property
    def hosted_ui_base(self) -> str:
        return f"https://{self.domain}.auth.{self.region}.amazoncognito.com"


def _bool(value: str | None, default: bool) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        raise RuntimeError(f"Missing required environment variable: {name}")
    return value


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    app_env = os.environ.get("APP_ENV", "dev")
    is_prod = app_env.strip().lower() in {"prod", "production"}
    return Settings(
        region=_required("AWS_REGION"),
        user_pool_id=_required("COGNITO_USER_POOL_ID"),
        client_id=_required("COGNITO_CLIENT_ID"),
        client_secret=_required("COGNITO_CLIENT_SECRET"),
        domain=_required("COGNITO_DOMAIN"),
        allowed_redirect_uris=_csv(os.environ.get("ALLOWED_REDIRECT_URIS", "")),
        cors_origins=_csv(os.environ.get("CORS_ORIGINS", "")),
        rate_limit_per_minute=int(os.environ.get("RATE_LIMIT_PER_MINUTE", "60")),
        app_env=app_env,
        enable_docs=_bool(os.environ.get("ENABLE_DOCS"), default=not is_prod),
        allowed_hosts=_csv(os.environ.get("ALLOWED_HOSTS", "127.0.0.1,localhost,testserver")),
        cookie_secure=_bool(os.environ.get("COOKIE_SECURE"), default=True),
        otp_max_sends=int(os.environ.get("OTP_MAX_SENDS", "5")),
        otp_window_seconds=int(os.environ.get("OTP_WINDOW_SECONDS", "3600")),
        trusted_proxy_hops=int(os.environ.get("TRUSTED_PROXY_HOPS", "0")),
        refresh_token_rotation=_bool(os.environ.get("REFRESH_TOKEN_ROTATION"), default=False),
    )
