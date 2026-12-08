from __future__ import annotations

import re
from collections.abc import Generator
from pathlib import Path

import pytest
from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient

from app.config import PROJECT_ROOT, Settings, clear_settings_cache
from app.main import create_app


def run_alembic_upgrade(settings: Settings) -> None:
    """Apply Alembic migrations to the isolated SQLite database for a test."""
    settings.resolved_database_path.parent.mkdir(parents=True, exist_ok=True)
    alembic_cfg = Config(str(PROJECT_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(PROJECT_ROOT / "alembic"))
    # Temporarily inject ATHAR_DATABASE_PATH via settings cache override in alembic/env.py
    import os

    prev_db = os.environ.get("ATHAR_DATABASE_PATH")
    prev_url = os.environ.get("ATHAR_DATABASE_URL")
    os.environ["ATHAR_DATABASE_PATH"] = str(settings.resolved_database_path)
    os.environ.pop("ATHAR_DATABASE_URL", None)
    clear_settings_cache()
    try:
        command.upgrade(alembic_cfg, "head")
    finally:
        if prev_db is None:
            os.environ.pop("ATHAR_DATABASE_PATH", None)
        else:
            os.environ["ATHAR_DATABASE_PATH"] = prev_db
        if prev_url is not None:
            os.environ["ATHAR_DATABASE_URL"] = prev_url
        clear_settings_cache()


def extract_csrf_token(html: str) -> str:
    """Extract the hidden csrf_token input value from rendered HTML."""
    match = re.search(r'name="csrf_token"\s+value="([^"]+)"', html)
    assert match is not None, "Expected hidden csrf_token field in HTML form."
    return match.group(1)


@pytest.fixture()
def isolated_settings(tmp_path: Path) -> Settings:
    """Provide validated settings isolated to a temporary directory."""
    data_dir = tmp_path / "private_data"
    db_path = data_dir / "athar-test.sqlite3"
    return Settings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        data_dir=data_dir,
        database_path=db_path,
        secret_key="test-only-secret-key-for-isolated-smoke-tests",
        login_max_attempts=3,
        login_window_minutes=15,
        login_lockout_minutes=15,
    )


@pytest.fixture()
def client(isolated_settings: Settings) -> Generator[TestClient, None, None]:
    """Provide a TestClient running the full FastAPI lifespan against isolated storage."""
    clear_settings_cache()
    app = create_app(settings=isolated_settings)
    with TestClient(app) as test_client:
        yield test_client
    clear_settings_cache()


@pytest.fixture()
def migrated_client(isolated_settings: Settings) -> Generator[TestClient, None, None]:
    """Provide a TestClient with Alembic migrations applied to the isolated database."""
    run_alembic_upgrade(isolated_settings)
    clear_settings_cache()
    app = create_app(settings=isolated_settings)
    with TestClient(app) as test_client:
        yield test_client
    clear_settings_cache()
