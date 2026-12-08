from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import OperationalError

from app.config import Settings
from app.main import create_app
from app.models.evidence import Evidence, VerificationResult, VerificationStatus
from app.models.user import UserRole
from app.services.accounts import create_user
from app.services.cases import assign_case_member, create_case
from app.services.storage import UnsafeStoragePathError, resolve_private_storage_path
from tests.conftest import extract_csrf_token, run_alembic_upgrade

# Independently specified NIST FIPS 180-4 SHA-256 test vector for b"abc"
NIST_ABC_BYTES = b"abc"
NIST_ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


def _login_as(app, username: str, password: str) -> TestClient:
    client = TestClient(app)
    page = client.get("/login")
    csrf = extract_csrf_token(page.text)
    resp = client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    return client


def _register_upload(
    client: TestClient,
    case_id: str,
    *,
    csrf: str,
    evidence_number: str = "EV-001",
    title: str = "Fixture Evidence",
    description: str = "Collected during lab exercise.",
    collection_time: str = "2026-12-08T10:30:00",
    collection_timezone: str = "Asia/Amman",
    collection_source: str = "Read-only forensic image",
    current_custodian: str = "",
    filename: str = "sample.bin",
    content: bytes = NIST_ABC_BYTES,
    content_type: str = "application/octet-stream",
):
    return client.post(
        f"/cases/{case_id}/evidence",
        data={
            "csrf_token": csrf,
            "evidence_number": evidence_number,
            "title": title,
            "description": description,
            "collection_time": collection_time,
            "collection_timezone": collection_timezone,
            "collection_source": collection_source,
            "current_custodian": current_custodian,
        },
        files={"file": (filename, content, content_type)},
        follow_redirects=False,
    )


def _seed_case_and_users(app):
    with app.state.session_factory() as db:
        admin = create_user(
            db,
            username="admin_ev",
            full_name="Admin Officer",
            role=UserRole.ADMINISTRATOR.value,
            password="StrongLabPassword!2026",
        )
        inv_a = create_user(
            db,
            username="inv_a",
            full_name="Investigator Alpha",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )
        inv_b = create_user(
            db,
            username="inv_b",
            full_name="Investigator Beta",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )
        case_a = create_case(
            db,
            case_number="ATH-EV-A",
            title="Case Alpha",
            description="Primary lab case",
            actor=admin,
        )
        case_b = create_case(
            db,
            case_number="ATH-EV-B",
            title="Case Beta",
            description="Restricted case",
            actor=admin,
        )
        assign_case_member(db, case_id=case_a.id, user_id=inv_a.id, actor=admin)
        return case_a.id, case_b.id


def test_known_fixture_hash_upload_download_and_verification_lifecycle(
    migrated_client: TestClient,
    isolated_settings: Settings,
) -> None:
    app = migrated_client.app
    case_a_id, _ = _seed_case_and_users(app)

    with _login_as(app, "inv_a", "StrongLabPassword!2026") as inv_client:
        case_page = inv_client.get(f"/cases/{case_a_id}")
        assert case_page.status_code == 200
        assert "byte-level integrity" in case_page.text
        csrf = extract_csrf_token(case_page.text)

        resp = _register_upload(
            inv_client,
            case_a_id,
            csrf=csrf,
            evidence_number="EV-NIST-1",
            title="NIST Vector File",
            filename="nist-abc.txt",
            content=NIST_ABC_BYTES,
            content_type="text/html",  # Untrusted media type must never be used on download
        )
        assert resp.status_code == 303
        detail_url = resp.headers["location"]
        evidence_id = detail_url.rsplit("/", 1)[-1]

        # Detail page separates server-observed vs user-supplied facts and shows "Not yet verified"
        detail = inv_client.get(detail_url)
        assert detail.status_code == 200
        assert NIST_ABC_SHA256 in detail.text
        assert "Not yet verified" in detail.text
        assert "Server-Observed Facts" in detail.text
        assert "User-Supplied Collection Facts" in detail.text
        assert "Not Independently Verified" in detail.text
        assert "byte-level integrity" in detail.text

        # Authenticated download preserves exact bytes with attachment + nosniff + octet-stream
        dl = inv_client.get(f"/cases/{case_a_id}/evidence/{evidence_id}/download")
        assert dl.status_code == 200
        assert dl.content == NIST_ABC_BYTES
        assert dl.headers["content-type"] == "application/octet-stream"
        assert dl.headers["x-content-type-options"] == "nosniff"
        assert "attachment;" in dl.headers["content-disposition"]
        assert 'filename="nist-abc.txt"' in dl.headers["content-disposition"]

        # On-demand verification records MATCH
        verify_csrf = extract_csrf_token(detail.text)
        verify_resp = inv_client.post(
            f"/cases/{case_a_id}/evidence/{evidence_id}/verify",
            data={"csrf_token": verify_csrf, "notes": "Initial check"},
            follow_redirects=False,
        )
        assert verify_resp.status_code == 303

        after_verify = inv_client.get(detail_url)
        assert "MATCH" in after_verify.text
        assert "Not yet verified" not in after_verify.text

    with app.state.session_factory() as db:
        ev = db.get(Evidence, evidence_id)
        assert ev is not None
        assert ev.sha256_hex == NIST_ABC_SHA256
        assert ev.stored_relpath == f"evidence/{evidence_id}.bin"
        stored_file = isolated_settings.resolved_data_dir / ev.stored_relpath
        assert stored_file.read_bytes() == NIST_ABC_BYTES


def test_oversize_and_quota_rejection_cleans_up_temp_files(tmp_path: Path) -> None:
    small_settings = Settings(
        _env_file=None,  # type: ignore[call-arg]
        env="test",
        data_dir=tmp_path / "vault",
        database_path=tmp_path / "vault" / "athar-quota.sqlite3",
        secret_key="test-only-secret-key-for-isolated-quota-tests",
        max_upload_bytes=1024,
        storage_quota_bytes=1500,
        upload_chunk_bytes=1024,
    )
    run_alembic_upgrade(small_settings)
    app = create_app(settings=small_settings)

    with TestClient(app):
        case_a_id, _ = _seed_case_and_users(app)

        with _login_as(app, "inv_a", "StrongLabPassword!2026") as inv_client:
            csrf = extract_csrf_token(inv_client.get(f"/cases/{case_a_id}").text)

            # 1. Oversize file (> 1024 bytes) rejected with 413
            oversize = _register_upload(
                inv_client,
                case_a_id,
                csrf=csrf,
                evidence_number="EV-BIG",
                content=b"X" * 1025,
            )
            assert oversize.status_code == 413
            assert list((small_settings.resolved_data_dir / "tmp").iterdir()) == []
            assert list((small_settings.resolved_data_dir / "evidence").iterdir()) == []

            # 2. First valid file (900 bytes) succeeds
            first_ok = _register_upload(
                inv_client,
                case_a_id,
                csrf=csrf,
                evidence_number="EV-OK-1",
                content=b"A" * 900,
            )
            assert first_ok.status_code == 303

            # 3. Second file (700 bytes -> 1600 > 1500 quota) rejected with 507 and cleaned up
            quota_fail = _register_upload(
                inv_client,
                case_a_id,
                csrf=csrf,
                evidence_number="EV-QUOTA-2",
                content=b"B" * 700,
            )
            assert quota_fail.status_code == 507
            assert list((small_settings.resolved_data_dir / "tmp").iterdir()) == []
            assert len(list((small_settings.resolved_data_dir / "evidence").iterdir())) == 1


def test_path_traversal_filenames_and_symlink_rejection(
    migrated_client: TestClient,
    isolated_settings: Settings,
) -> None:
    app = migrated_client.app
    case_a_id, _ = _seed_case_and_users(app)

    # Direct storage helper rejects path traversal and symlinks
    with pytest.raises(UnsafeStoragePathError):
        resolve_private_storage_path(isolated_settings, "../outside.txt")
    with pytest.raises(UnsafeStoragePathError):
        resolve_private_storage_path(isolated_settings, "/etc/passwd")

    with _login_as(app, "inv_a", "StrongLabPassword!2026") as inv_client:
        csrf = extract_csrf_token(inv_client.get(f"/cases/{case_a_id}").text)
        resp = _register_upload(
            inv_client,
            case_a_id,
            csrf=csrf,
            evidence_number="EV-TRAV",
            filename="../../etc/passwd",
            content=b"inert-payload",
        )
        assert resp.status_code == 303
        evidence_id = resp.headers["location"].rsplit("/", 1)[-1]

        # File is stored under UUID path inside private evidence dir, never at /etc/passwd
        stored_file = isolated_settings.resolved_data_dir / "evidence" / f"{evidence_id}.bin"
        assert stored_file.is_file()
        assert stored_file.read_bytes() == b"inert-payload"

        # Download header strips traversal components
        dl = inv_client.get(f"/cases/{case_a_id}/evidence/{evidence_id}/download")
        assert dl.status_code == 200
        assert ".." not in dl.headers["content-disposition"]
        assert 'filename="passwd"' in dl.headers["content-disposition"]


def test_unauthorized_upload_download_verify_and_duplicate_hash_non_disclosure(
    migrated_client: TestClient,
) -> None:
    app = migrated_client.app
    case_a_id, case_b_id = _seed_case_and_users(app)

    # Admin uploads identical bytes into Case B (inaccessible to inv_a)
    with _login_as(app, "admin_ev", "StrongLabPassword!2026") as admin_client:
        admin_csrf = extract_csrf_token(admin_client.get(f"/cases/{case_b_id}").text)
        resp_b = _register_upload(
            admin_client,
            case_b_id,
            csrf=admin_csrf,
            evidence_number="EV-SECRET-B",
            title="Restricted Duplicate",
            content=NIST_ABC_BYTES,
        )
        assert resp_b.status_code == 303
        ev_b_id = resp_b.headers["location"].rsplit("/", 1)[-1]

    # inv_a uploads same bytes into Case A -> must NOT see duplicate from inaccessible Case B
    with _login_as(app, "inv_a", "StrongLabPassword!2026") as inv_a_client:
        csrf_a = extract_csrf_token(inv_a_client.get(f"/cases/{case_a_id}").text)
        resp_a = _register_upload(
            inv_a_client,
            case_a_id,
            csrf=csrf_a,
            evidence_number="EV-A-1",
            content=NIST_ABC_BYTES,
        )
        assert resp_a.status_code == 303
        ev_a_id = resp_a.headers["location"].rsplit("/", 1)[-1]

        detail_a = inv_a_client.get(f"/cases/{case_a_id}/evidence/{ev_a_id}")
        assert detail_a.status_code == 200
        assert "EV-SECRET-B" not in detail_a.text
        assert "ATH-EV-B" not in detail_a.text

        # inv_a cannot upload to, download from, or verify Case B (returns 404)
        unauth_upload = _register_upload(
            inv_a_client, case_b_id, csrf=csrf_a, evidence_number="EV-UNAUTH"
        )
        assert unauth_upload.status_code == 404
        assert (
            inv_a_client.get(f"/cases/{case_b_id}/evidence/{ev_b_id}/download").status_code == 404
        )
        assert (
            inv_a_client.get(f"/api/cases/{case_b_id}/evidence/{ev_b_id}/download").status_code
            == 404
        )
        assert (
            inv_a_client.post(
                f"/cases/{case_b_id}/evidence/{ev_b_id}/verify",
                data={"csrf_token": csrf_a},
                follow_redirects=False,
            ).status_code
            == 404
        )
        assert (
            inv_a_client.post(
                f"/api/cases/{case_b_id}/evidence/{ev_b_id}/verify",
                data={"csrf_token": csrf_a},
            ).status_code
            == 404
        )

    # inv_b (unassigned to Case A) gets 404 on Case A's evidence download and verify
    with _login_as(app, "inv_b", "StrongLabPassword!2026") as inv_b_client:
        csrf_b = extract_csrf_token(inv_b_client.get("/cases").text)
        assert (
            inv_b_client.get(f"/cases/{case_a_id}/evidence/{ev_a_id}/download").status_code == 404
        )
        assert (
            inv_b_client.post(
                f"/cases/{case_a_id}/evidence/{ev_a_id}/verify",
                data={"csrf_token": csrf_b},
                follow_redirects=False,
            ).status_code
            == 404
        )


def test_modified_missing_and_storage_error_verification_preserves_original_hash(
    migrated_client: TestClient,
    isolated_settings: Settings,
) -> None:
    app = migrated_client.app
    case_a_id, _ = _seed_case_and_users(app)

    with _login_as(app, "inv_a", "StrongLabPassword!2026") as inv_client:
        csrf = extract_csrf_token(inv_client.get(f"/cases/{case_a_id}").text)
        resp = _register_upload(
            inv_client,
            case_a_id,
            csrf=csrf,
            evidence_number="EV-TAMPER",
            content=NIST_ABC_BYTES,
        )
        assert resp.status_code == 303
        evidence_id = resp.headers["location"].rsplit("/", 1)[-1]
        stored_file = isolated_settings.resolved_data_dir / "evidence" / f"{evidence_id}.bin"

        # 1. Tamper with stored bytes -> MISMATCH (original hash unchanged)
        stored_file.write_bytes(b"tampered-bytes")
        r_mismatch = inv_client.post(
            f"/api/cases/{case_a_id}/evidence/{evidence_id}/verify",
            headers={"X-CSRF-Token": csrf},
        )
        assert r_mismatch.status_code == 200
        vr_mismatch = r_mismatch.json()["verification"]
        assert vr_mismatch["status"] == VerificationStatus.MISMATCH.value
        assert vr_mismatch["expected_sha256"] == NIST_ABC_SHA256
        assert vr_mismatch["actual_sha256"] != NIST_ABC_SHA256

        # 2. Delete stored file -> MISSING
        stored_file.unlink()
        r_missing = inv_client.post(
            f"/api/cases/{case_a_id}/evidence/{evidence_id}/verify",
            headers={"X-CSRF-Token": csrf},
        )
        assert r_missing.status_code == 200
        vr_missing = r_missing.json()["verification"]
        assert vr_missing["status"] == VerificationStatus.MISSING.value
        assert vr_missing["actual_sha256"] is None

        # 3. A non-file storage target yields ERROR on every supported OS.
        stored_file.mkdir()
        r_error = inv_client.post(
            f"/api/cases/{case_a_id}/evidence/{evidence_id}/verify",
            headers={"X-CSRF-Token": csrf},
        )
        assert r_error.status_code == 200
        vr_error = r_error.json()["verification"]
        assert vr_error["status"] == VerificationStatus.ERROR.value
        assert str(isolated_settings.resolved_data_dir) not in vr_error["notes"]
        assert "Traceback" not in vr_error["notes"]

    # Confirm original immutable hash was never overwritten
    with app.state.session_factory() as db:
        ev = db.get(Evidence, evidence_id)
        assert ev is not None
        assert ev.sha256_hex == NIST_ABC_SHA256
        statuses = [
            row.status
            for row in db.scalars(
                select(VerificationResult).where(VerificationResult.evidence_id == evidence_id)
            ).all()
        ]
        assert set(statuses) == {"MISMATCH", "MISSING", "ERROR"}


def test_cleanup_after_failed_database_commit_during_registration(
    migrated_client: TestClient,
    isolated_settings: Settings,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    app = migrated_client.app
    case_a_id, _ = _seed_case_and_users(app)

    # Simulate a database failure right when audit event / commit runs after file streaming
    def _boom(*_args, **_kwargs):
        raise OperationalError("COMMIT", {}, Exception("simulated disk I/O failure"))

    monkeypatch.setattr("app.services.evidence.record_audit_event", _boom)

    with _login_as(app, "inv_a", "StrongLabPassword!2026") as inv_client:
        csrf = extract_csrf_token(inv_client.get(f"/cases/{case_a_id}").text)
        failed = _register_upload(
            inv_client,
            case_a_id,
            csrf=csrf,
            evidence_number="EV-ROLLBACK",
            content=b"should-be-cleaned-up",
        )
        assert failed.status_code == 500

    # Zero temp files, zero orphaned evidence files, zero evidence DB rows
    assert list((isolated_settings.resolved_data_dir / "tmp").iterdir()) == []
    assert list((isolated_settings.resolved_data_dir / "evidence").iterdir()) == []
    with app.state.session_factory() as db:
        assert db.scalars(select(Evidence)).all() == []


def test_metadata_escaping_prevents_xss_in_rendered_pages(
    migrated_client: TestClient,
) -> None:
    app = migrated_client.app
    case_a_id, _ = _seed_case_and_users(app)
    xss_payload = '<script>alert("xss")</script>'

    with _login_as(app, "inv_a", "StrongLabPassword!2026") as inv_client:
        csrf = extract_csrf_token(inv_client.get(f"/cases/{case_a_id}").text)
        resp = _register_upload(
            inv_client,
            case_a_id,
            csrf=csrf,
            evidence_number="EV-XSS-1",
            title=xss_payload,
            description=xss_payload,
            collection_source=xss_payload,
            current_custodian="",
            filename=f"{xss_payload}.html",
            content=b"<html><script>alert(1)</script></html>",
            content_type="text/html",
        )
        assert resp.status_code == 303
        detail_html = inv_client.get(resp.headers["location"]).text
        case_html = inv_client.get(f"/cases/{case_a_id}").text

        assert xss_payload not in detail_html
        assert xss_payload not in case_html
        assert "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;" in detail_html
