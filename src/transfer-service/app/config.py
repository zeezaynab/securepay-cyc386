"""Runtime configuration. Every value comes from the environment (later: Vault-injected)."""
from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=None, extra="ignore")

    app_env: str = "dev"
    service_name: str = "transfer-service"
    enable_docs: bool = True

    database_url: str = "sqlite:///./dev.db"
    redis_url: str = "redis://localhost:6379/0"

    # OIDC / JWT (Keycloak)
    oidc_issuer: str = "http://localhost:8080/realms/securepay"
    oidc_jwks_url: str = "http://localhost:8080/realms/securepay/protocol/openid-connect/certs"
    oidc_audience: str = "securepay-api"
    jwt_leeway_seconds: int = 30

    # Kafka
    kafka_enabled: bool = True
    kafka_bootstrap: str = "localhost:9092"
    kafka_topic: str = "transfers.events"
    kafka_security_protocol: str = "PLAINTEXT"  # SSL / SASL_SSL from Tuesday
    kafka_ssl_ca: str | None = None
    kafka_ssl_cert: str | None = None
    kafka_ssl_key: str | None = None

    # Business / abuse limits
    starting_balance_cents: int = 100_000
    max_transfer_cents: int = 1_000_000
    transfer_rate_limit_per_min: int = 10
    global_rate_limit_per_min: int = 120
    max_body_bytes: int = 16 * 1024


@lru_cache
def get_settings() -> Settings:
    return Settings()
