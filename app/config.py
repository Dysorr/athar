from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url

from app import __version__

PROJECT_ROOT = Path(__file__).resolve().parent.parent
STATIC_ROOT = (PROJECT_ROOT / "app" / "static").resolve()
DEFAULT_SECRET_PLACEHOLDER = "replace-with-local-random-secret-key-min-32-chars"


def _resolve_project_path(path: Path) -> Path:
    expanded = path.expanduser()
    if expanded.is_absolute():
        return expanded.resolve()
    return (PROJECT_ROOT / expanded).resolve()


class Settings(BaseSettings):
    """Validated runtime settings loaded from ATHAR_* environment variables."""

    model_config = SettingsConfigDict(
        env_prefix="ATHAR_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = Field(default="Athar", min_length=1, max_length=80)
    app_version: str = Field(default=__version__, min_length=1, max_length=32)
    env: Literal["development", "test", "production"] = "development"
    debug: bool = False
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    host: str = Field(default="127.0.0.1", min_length=1)
    port: int = Field(default=8000, ge=1, le=65535)

    data_dir: Path = Field(default=Path("data"))
    database_path: Path = Field(default=Path("data/athar.sqlite3"))
    database_url: str | None = Field(default=None)

    secret_key: SecretStr = Field(default=SecretStr(DEFAULT_SECRET_PLACEHOLDER))

    session_cookie_name: str = Field(default="athar_session", min_length=1, max_length=64)
    csrf_cookie_name: str = Field(default="athar_csrf", min_length=1, max_length=64)
    session_ttl_hours: int = Field(default=12, ge=1, le=168)
    cookie_secure: bool = False

    login_max_attempts: int = Field(default=5, ge=1, le=50)
    login_window_minutes: int = Field(default=15, ge=1, le=1440)
    login_lockout_minutes: int = Field(default=15, ge=1, le=1440)

    max_upload_bytes: int = Field(default=25 * 1024 * 1024, ge=1)
    storage_quota_bytes: int = Field(default=250 * 1024 * 1024, ge=1)
    upload_chunk_bytes: int = Field(default=64 * 1024, ge=1024, le=4 * 1024 * 1024)

    @field_validator("host", "app_name", "session_cookie_name", "csrf_cookie_name")
    @classmethod
    def _must_not_be_blank(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Value must not be blank.")
        return stripped

    @field_validator("database_url", mode="before")
    @classmethod
    def _normalize_database_url(cls, value: object) -> object:
        if isinstance(value, str):
            stripped = value.strip()
            return stripped or None
        return value

    @field_validator("database_url")
    @classmethod
    def _validate_sqlite_url(cls, value: str | None) -> str | None:
        if value is not None and not value.startswith("sqlite:///"):
            raise ValueError("ATHAR_DATABASE_URL must use the sqlite:/// scheme.")
        return value

    @model_validator(mode="after")
    def _validate_security_and_paths(self) -> Settings:
        secret = self.secret_key.get_secret_value().strip()
        if not secret:
            raise ValueError("ATHAR_SECRET_KEY must not be empty.")
        if self.env == "production":
            if secret == DEFAULT_SECRET_PLACEHOLDER or len(secret) < 32:
                raise ValueError(
                    "ATHAR_SECRET_KEY must be a non-default secret of at least "
                    "32 characters when ATHAR_ENV=production."
                )
            if self.debug:
                raise ValueError("ATHAR_DEBUG must be false when ATHAR_ENV=production.")
            if "cookie_secure" not in self.model_fields_set:
                self.cookie_secure = True
            elif not self.cookie_secure:
                raise ValueError(
                    "ATHAR_COOKIE_SECURE must be true when ATHAR_ENV=production (HTTPS required)."
                )

        resolved_data = self.resolved_data_dir
        resolved_db = self.resolved_database_path
        if self.database_url:
            url = make_url(self.database_url)
            if url.query or not url.database or url.database == ":memory:":
                raise ValueError("ATHAR_DATABASE_URL must identify a local persistent SQLite file without query options.")
            resolved_db = _resolve_project_path(Path(url.database))
        if resolved_data == STATIC_ROOT or STATIC_ROOT in resolved_data.parents:
            raise ValueError("ATHAR_DATA_DIR must not be inside app/static.")
        if resolved_db == STATIC_ROOT or STATIC_ROOT in resolved_db.parents:
            raise ValueError("ATHAR_DATABASE_PATH must not be inside app/static.")

        return self

    @property
    def resolved_data_dir(self) -> Path:
        return _resolve_project_path(self.data_dir)

    @property
    def resolved_database_path(self) -> Path:
        if self.database_url:
            database = make_url(self.database_url).database
            if database and database != ":memory:":
                return _resolve_project_path(Path(database))
        return _resolve_project_path(self.database_path)

    @property
    def resolved_database_url(self) -> str:
        if self.database_url:
            database = make_url(self.database_url).database
            return f"sqlite:///{_resolve_project_path(Path(database)).as_posix()}"
        return f"sqlite:///{self.resolved_database_path.as_posix()}"

    def non_secret_summary(self) -> dict[str, object]:
        """Return safe configuration metadata without secret values."""
        return {
            "app_name": self.app_name,
            "app_version": self.app_version,
            "env": self.env,
            "debug": self.debug,
            "log_level": self.log_level,
            "host": self.host,
            "port": self.port,
            "data_dir": str(self.resolved_data_dir),
            "database_path": str(self.resolved_database_path),
            "session_ttl_hours": self.session_ttl_hours,
            "cookie_secure": self.cookie_secure,
            "login_max_attempts": self.login_max_attempts,
            "login_window_minutes": self.login_window_minutes,
            "login_lockout_minutes": self.login_lockout_minutes,
            "max_upload_bytes": self.max_upload_bytes,
            "storage_quota_bytes": self.storage_quota_bytes,
            "secret_key_configured": (
                self.secret_key.get_secret_value() != DEFAULT_SECRET_PLACEHOLDER
            ),
        }


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached validated settings."""
    return Settings()


def clear_settings_cache() -> None:
    """Reset the cached settings instance (useful in tests)."""
    get_settings.cache_clear()
