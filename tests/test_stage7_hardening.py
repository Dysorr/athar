from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.config import Settings
from app.models.user import UserRole
from app.services.accounts import create_user
from app.services.cases import assign_case_member, create_case
from scripts.verify_custody_chain import main as verify_cli_main
from tests.conftest import extract_csrf_token


def _login_as(app, username: str, password: str) -> TestClient:
    client = TestClient(app)
    csrf = extract_csrf_token(client.get("/login").text)
    resp = client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    return client


def test_production_config_enforces_secure_cookies_and_disables_debug() -> None:
    strong_secret = "a-very-strong-local-production-secret-value-0123456789"

    # Production defaults cookie_secure to True automatically
    prod_default = Settings(_env_file=None, env="production", secret_key=strong_secret)  # type: ignore[call-arg]
    assert prod_default.cookie_secure is True

    # Explicitly disabling cookie_secure in production is rejected
    with pytest.raises(ValidationError, match="ATHAR_COOKIE_SECURE"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            env="production",
            secret_key=strong_secret,
            cookie_secure=False,
        )

    # Enabling debug in production is rejected
    with pytest.raises(ValidationError, match="ATHAR_DEBUG"):
        Settings(
            _env_file=None,  # type: ignore[call-arg]
            env="production",
            secret_key=strong_secret,
            debug=True,
        )


def test_security_headers_and_strict_rejection_of_unexpected_protected_fields(
    migrated_client: TestClient,
    tmp_path: Path,
) -> None:
    app = migrated_client.app

    # Security headers present on public and authenticated responses
    home_resp = migrated_client.get("/")
    assert home_resp.headers["x-content-type-options"] == "nosniff"
    assert home_resp.headers["referrer-policy"] == "same-origin"
    assert "default-src 'self'" in home_resp.headers["content-security-policy"]

    with app.state.session_factory() as db:
        admin = create_user(
            db,
            username="hard_admin",
            full_name="Hardening Admin",
            role=UserRole.ADMINISTRATOR.value,
            password="StrongLabPassword!2026",
        )
        inv = create_user(
            db,
            username="hard_inv",
            full_name="Hardening Investigator",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )
        case = create_case(
            db,
            case_number="ATH-HARD-001",
            title="Hardening Test Case",
            description="Strict field rejection and offline verifier test.",
            actor=admin,
        )
        assign_case_member(db, case_id=case.id, user_id=inv.id, actor=admin)
        case_id = case.id

    with (
        _login_as(app, "hard_admin", "StrongLabPassword!2026") as admin_client,
        _login_as(app, "hard_inv", "StrongLabPassword!2026") as inv_client,
    ):
        # Reject unexpected protected field on case creation
        admin_csrf = extract_csrf_token(admin_client.get("/cases").text)
        bad_case = admin_client.post(
            "/cases",
            data={
                "csrf_token": admin_csrf,
                "case_number": "ATH-BAD-001",
                "title": "Should Fail",
                "description": "",
                "status": "closed",  # unexpected protected field
            },
            follow_redirects=False,
        )
        assert bad_case.status_code == 422

        # Reject unexpected protected field on evidence registration
        inv_csrf = extract_csrf_token(inv_client.get(f"/cases/{case_id}/evidence/new").text)
        bad_ev = inv_client.post(
            f"/cases/{case_id}/evidence",
            data={
                "csrf_token": inv_csrf,
                "evidence_number": "EV-BAD-1",
                "title": "Injected Hash Attempt",
                "description": "",
                "collection_time": "2026-12-08T10:00:00",
                "collection_timezone": "UTC",
                "collection_source": "Lab",
                "current_custodian": "Hardening Investigator",
                "sha256_hex": "0" * 64,  # unexpected protected field
            },
            files={"file": ("sample.txt", b"hello", "text/plain")},
            follow_redirects=False,
        )
        assert bad_ev.status_code == 422

        # Valid registration succeeds
        good_ev = inv_client.post(
            f"/cases/{case_id}/evidence",
            data={
                "csrf_token": inv_csrf,
                "evidence_number": "EV-GOOD-1",
                "title": "Valid Evidence",
                "description": "For offline verifier CLI check",
                "collection_time": "2026-12-08T10:00:00",
                "collection_timezone": "UTC",
                "collection_source": "Lab",
                "current_custodian": "Hardening Investigator",
            },
            files={"file": ("sample.txt", b"hello-world", "text/plain")},
            follow_redirects=False,
        )
        assert good_ev.status_code == 303
        ev_id = good_ev.headers["location"].rsplit("/", 1)[-1]

        # Reject unexpected protected field on API verify endpoint
        bad_api_verify = inv_client.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/verify",
            data={"csrf_token": inv_csrf, "notes": "ok", "status": "MATCH"},
        )
        assert bad_api_verify.status_code == 422

        # Export checkpoint + events JSON and verify with offline CLI (valid + tampered)
        cp_resp = inv_client.get(f"/cases/{case_id}/evidence/{ev_id}/custody/checkpoint")
        ev_resp = inv_client.get(f"/cases/{case_id}/evidence/{ev_id}/custody/export")
        assert cp_resp.status_code == 200
        assert ev_resp.status_code == 200

        cp_path = tmp_path / "checkpoint.json"
        ev_path = tmp_path / "events.json"
        cp_path.write_bytes(cp_resp.content)
        ev_path.write_bytes(ev_resp.content)
        assert verify_cli_main(["--events", str(ev_path), "--checkpoint", str(cp_path)]) == 0

        # Tamper exported event notes -> offline CLI must fail (non-zero exit)
        tampered = json.loads(ev_resp.text)
        tampered["events"][0]["notes"] = "TAMPERED"
        tampered_path = tmp_path / "events_tampered.json"
        tampered_path.write_text(json.dumps(tampered), encoding="utf-8")
        assert verify_cli_main(["--events", str(tampered_path), "--checkpoint", str(cp_path)]) != 0
