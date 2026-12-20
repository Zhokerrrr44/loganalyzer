"""Конфігурація застосунку зі змінних середовища (12-factor)."""

from functools import lru_cache
from pathlib import Path

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    database_url: str = "sqlite:///./loganalyzer.db"
    jwt_secret: SecretStr = SecretStr(
        "dev-secret-change-me-dev-secret-change-me"
    )
    jwt_ttl_minutes: int = Field(default=60, ge=1)
    upload_dir: Path = Path("./data/uploads")
    max_upload_mb: int = Field(default=200, ge=1)
    batch_size: int = Field(default=5000, ge=100)
    log_level: str = "INFO"
    http_timeout_s: float = Field(default=10.0, gt=0)
    http_retries: int = Field(default=3, ge=0)
    http_concurrency: int = Field(default=3, ge=1)
    seed_admin_email: str = "admin@example.com"
    seed_admin_password: SecretStr = SecretStr("admin12345")

    @field_validator("database_url")
    @classmethod
    def _use_psycopg3(cls, url: str) -> str:
        """Хостинги (Render, Heroku) видають postgres:// чи postgresql://.

        SQLAlchemy для таких адрес шукає psycopg2, якого в проєкті немає,
        тому явно вказуємо драйвер psycopg 3.
        """
        for prefix in ("postgres://", "postgresql://"):
            if url.startswith(prefix):
                return "postgresql+psycopg://" + url.removeprefix(prefix)
        return url


@lru_cache
def get_settings() -> Settings:
    return Settings()
