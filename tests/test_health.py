from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import inspect

from app.config import Settings


def test_health_returns_minimal_ok_status(client: TestClient) -> None:
    response = client.get("/health")
    assert response.status_code == 200
    payload = response.json()

    assert payload == {
        "status": "ok",
        "service": "athar",
        "version": "0.1.0",
        "database": "ok",
    }


def test_health_does_not_leak_secrets_or_paths(
    client: TestClient, isolated_settings: Settings
) -> None:
    response = client.get("/health")
    body = response.text

    assert isolated_settings.secret_key.get_secret_value() not in body
    assert str(isolated_settings.resolved_data_dir) not in body
    assert str(isolated_settings.resolved_database_path) not in body
    assert "sqlite" not in body.lower()
    assert "secret" not in body.lower()


def test_startup_does_not_create_domain_tables_or_sample_files(
    client: TestClient, isolated_settings: Settings
) -> None:
    engine = client.app.state.db_engine
    inspector = inspect(engine)
    assert inspector.get_table_names() == []

    evidence_dir: Path = isolated_settings.resolved_data_dir / "evidence"
    exports_dir: Path = isolated_settings.resolved_data_dir / "exports"
    assert evidence_dir.is_dir()
    assert exports_dir.is_dir()
    assert list(evidence_dir.iterdir()) == []
    assert list(exports_dir.iterdir()) == []
