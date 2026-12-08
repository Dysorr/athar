from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from app.config import PROJECT_ROOT, Settings


def test_settings_local_defaults() -> None:
    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.app_name == "Athar"
    assert settings.env == "development"
    assert settings.host == "127.0.0.1"
    assert settings.port == 8000
    assert settings.resolved_data_dir == (PROJECT_ROOT / "data").resolve()
    assert settings.resolved_database_path == (PROJECT_ROOT / "data" / "athar.sqlite3").resolve()
    assert settings.resolved_database_url.startswith("sqlite:///")


def test_settings_reads_athar_env_vars(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    custom_data = tmp_path / "vault"
    custom_db = custom_data / "custom.sqlite3"
    monkeypatch.setenv("ATHAR_ENV", "test")
    monkeypatch.setenv("ATHAR_HOST", "0.0.0.0")
    monkeypatch.setenv("ATHAR_PORT", "9100")
    monkeypatch.setenv("ATHAR_DATA_DIR", str(custom_data))
    monkeypatch.setenv("ATHAR_DATABASE_PATH", str(custom_db))
    monkeypatch.setenv("ATHAR_LOG_LEVEL", "DEBUG")

    settings = Settings(_env_file=None)  # type: ignore[call-arg]
    assert settings.env == "test"
    assert settings.host == "0.0.0.0"
    assert settings.port == 9100
    assert settings.log_level == "DEBUG"
    assert settings.resolved_data_dir == custom_data.resolve()
    assert settings.resolved_database_path == custom_db.resolve()


def test_settings_rejects_invalid_port() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, port=70000)  # type: ignore[call-arg]


def test_settings_rejects_non_sqlite_database_url() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            database_url="postgresql://user:pass@localhost:5432/athar",
        )


def test_settings_rejects_private_paths_inside_static() -> None:
    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            data_dir=Path("app/static/private"),
        )

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            database_path=Path("app/static/athar.sqlite3"),
        )


def test_settings_enforces_strong_secret_in_production() -> None:
    with pytest.raises(ValidationError):
        Settings(_env_file=None, env="production")  # type: ignore[call-arg]

    with pytest.raises(ValidationError):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            env="production",
            secret_key="too-short",
        )

    valid = Settings(
        _env_file=None,  # type: ignore[call-arg]
        env="production",
        secret_key="a-very-strong-local-production-secret-value-0123456789",
    )
    summary = valid.non_secret_summary()
    assert summary["secret_key_configured"] is True
    assert "a-very-strong-local-production-secret-value-0123456789" not in str(summary)
