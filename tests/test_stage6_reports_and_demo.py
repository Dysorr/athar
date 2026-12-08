from __future__ import annotations

import csv
import io
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.models.user import UserRole
from app.services.accounts import create_user
from app.services.cases import assign_case_member, create_case
from app.services.reports import sanitize_csv_cell
from scripts.demo_tamper import DemoTamperError, tamper_designated_demo_fixture
from scripts.seed_demo import DemoSeedError, seed_demo_environment
from tests.conftest import extract_csrf_token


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


def test_csv_formula_injection_sanitization() -> None:
    assert sanitize_csv_cell("=CMD|' /C calc'!A0").startswith("'")
    assert sanitize_csv_cell("+1+1").startswith("'")
    assert sanitize_csv_cell("-2+3").startswith("'")
    assert sanitize_csv_cell("@SUM(A1:A2)").startswith("'")
    assert sanitize_csv_cell("  =HYPERLINK(\"http://x\")").startswith("'")
    assert sanitize_csv_cell("normal text") == "normal text"


def test_case_reports_accuracy_authorization_escaping_and_csv_safety(
    migrated_client: TestClient,
) -> None:
    app = migrated_client.app
    with app.state.session_factory() as db:
        admin = create_user(
            db,
            username="rep_admin",
            full_name="Report Admin",
            role=UserRole.ADMINISTRATOR.value,
            password="StrongLabPassword!2026",
        )
        inv_assigned = create_user(
            db,
            username="rep_inv_a",
            full_name="Report Investigator A",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )
        inv_unassigned = create_user(
            db,
            username="rep_inv_other",
            full_name="Unassigned Investigator",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )
        case = create_case(
            db,
            case_number="DEMO-SYNTH/2026 <script>",
            title="Synthetic <script>alert(1)</script> Case",
            description="SYNTHETIC case for report verification.",
            actor=admin,
        )
        assign_case_member(db, case_id=case.id, user_id=inv_assigned.id, actor=admin)
        case_id = case.id

    secret_file_payload = b"UNIQUE_RAW_FILE_PAYLOAD_NEVER_EMBED_IN_REPORT_998877"

    with (
        _login_as(app, "rep_inv_a", "StrongLabPassword!2026") as assigned_client,
        _login_as(app, "rep_inv_other", "StrongLabPassword!2026") as outsider_client,
    ):
        csrf = extract_csrf_token(assigned_client.get(f"/cases/{case_id}/evidence/new").text)
        reg = assigned_client.post(
            f"/cases/{case_id}/evidence",
            data={
                "csrf_token": csrf,
                "evidence_number": "=EV-001",
                "title": "=HYPERLINK(\"http://evil.invalid\",\"Click\") <b>bold</b>",
                "description": "+1+1 synthetic item",
                "collection_time": "2026-12-08T09:00:00",
                "collection_timezone": "UTC",
                "collection_source": "@SUM(A1:A2) synthetic source",
                "current_custodian": "Report Investigator A",
            },
            files={"file": ("raw_payload.bin", secret_file_payload, "application/octet-stream")},
            follow_redirects=False,
        )
        assert reg.status_code == 303
        ev_id = reg.headers["location"].rsplit("/", 1)[-1]

        # Run a verification
        ev_csrf = extract_csrf_token(assigned_client.get(f"/cases/{case_id}/evidence/{ev_id}").text)
        assert (
            assigned_client.post(
                f"/cases/{case_id}/evidence/{ev_id}/verify",
                data={"csrf_token": ev_csrf, "notes": "Report check"},
                follow_redirects=False,
            ).status_code
            == 303
        )

        # Authorization scoping: unassigned investigator gets 404 on ALL 4 report endpoints
        for path in (
            f"/cases/{case_id}/report",
            f"/cases/{case_id}/report.json",
            f"/cases/{case_id}/report.csv",
            f"/cases/{case_id}/report/custody.json",
        ):
            assert outsider_client.get(path).status_code == 404

        # 1. Printable HTML report — escaped, includes metadata, limitations, synthetic label
        html_resp = assigned_client.get(f"/cases/{case_id}/report")
        assert html_resp.status_code == 200
        assert "<script>alert(1)</script>" not in html_resp.text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_resp.text
        assert "SYNTHETIC DEMONSTRATION DATA" in html_resp.text
        assert "Server-Recorded Ingestion Facts" in html_resp.text
        assert "User-Supplied Collection Facts" in html_resp.text
        assert "Scope &amp; Limitations" in html_resp.text
        assert "UNIQUE_RAW_FILE_PAYLOAD_NEVER_EMBED_IN_REPORT_998877" not in html_resp.text
        assert "$argon2id$" not in html_resp.text

        # 2. Structured JSON report — complete, safe filename, no secrets or raw bytes
        json_resp = assigned_client.get(f"/cases/{case_id}/report.json")
        assert json_resp.status_code == 200
        assert json_resp.headers["x-content-type-options"] == "nosniff"
        assert "attachment; filename=\"athar-case-report-" in json_resp.headers["content-disposition"]
        assert "<script>" not in json_resp.headers["content-disposition"]
        assert "UNIQUE_RAW_FILE_PAYLOAD_NEVER_EMBED_IN_REPORT_998877" not in json_resp.text
        assert "$argon2id$" not in json_resp.text

        data = json_resp.json()
        assert data["report_version"] == "1.0"
        assert data["requested_by"]["username"] == "rep_inv_a"
        assert data["is_synthetic_demo"] is True
        assert len(data["limitations"]) >= 4
        assert len(data["evidence_inventory"]) == 1
        ev_entry = data["evidence_inventory"][0]
        assert ev_entry["latest_verification_status"] == "MATCH"
        assert ev_entry["custody_chain_verification"]["valid"] is True
        assert len(ev_entry["verification_history"]) == 1
        assert len(ev_entry["custody_events"]) >= 1

        # 3. CSV evidence inventory — formula injection neutralized
        csv_resp = assigned_client.get(f"/cases/{case_id}/report.csv")
        assert csv_resp.status_code == 200
        assert csv_resp.headers["x-content-type-options"] == "nosniff"
        rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
        assert len(rows) == 1
        assert rows[0]["evidence_number"].startswith("'=")
        assert rows[0]["title"].startswith("'=")
        assert rows[0]["user_collection_source"].startswith("'@")

        # 4. Custody events + checkpoint bundle
        cust_resp = assigned_client.get(f"/cases/{case_id}/report/custody.json")
        assert cust_resp.status_code == 200
        cust_data = cust_resp.json()
        assert len(cust_data["evidence_custody_exports"]) == 1
        item_export = cust_data["evidence_custody_exports"][0]
        assert item_export["checkpoint"]["chain_head_hash"] == ev_entry["custody_chain_verification"]["head_hash"]
        assert len(item_export["events_bundle"]["events"]) == ev_entry["custody_chain_verification"]["event_count"]


def test_seed_demo_safety_and_end_to_end_seven_step_workflow(tmp_path: Path) -> None:
    # Refuses missing path
    with pytest.raises(DemoSeedError):
        seed_demo_environment(None)

    # Refuses nonempty directory
    nonempty = tmp_path / "nonempty"
    nonempty.mkdir()
    (nonempty / "keep.txt").write_text("existing", encoding="utf-8")
    with pytest.raises(DemoSeedError, match="nonempty"):
        seed_demo_environment(str(nonempty))

    # Refuses tamper helper without --demo-mode or on unknown dir
    demo_dir = tmp_path / "disposable_demo"
    with pytest.raises(DemoTamperError, match="--demo-mode"):
        tamper_designated_demo_fixture(demo_mode=False, demo_dir_raw=str(demo_dir))
    with pytest.raises(DemoTamperError):
        tamper_designated_demo_fixture(demo_mode=True, demo_dir_raw=str(nonempty))

    # Seed fresh disposable demo directory
    seeded = seed_demo_environment(str(demo_dir))
    passwords = seeded["passwords"]
    assert isinstance(passwords, dict)
    assert len(passwords["demo_admin"]) >= 12
    assert len(passwords["demo_analyst_a"]) >= 12
    assert len(passwords["demo_analyst_b"]) >= 12

    # Boot Athar against the disposable demo directory
    demo_settings = Settings(
        env="development",
        data_dir=demo_dir,
        evidence_dir=demo_dir / "evidence",
        database_url=str(seeded["database_url"]),
    )
    demo_app = create_app(demo_settings)
    case_id = str(seeded["case_id"])
    ev1_id = str(seeded["evidence_ids"][0])

    with TestClient(demo_app) as _lifespan_client:
        with (
            _login_as(demo_app, "demo_analyst_a", passwords["demo_analyst_a"]) as analyst_a,
            _login_as(demo_app, "demo_analyst_b", passwords["demo_analyst_b"]) as analyst_b,
        ):
        # Verify no web endpoint exists for tampering
            assert analyst_a.post(f"/cases/{case_id}/evidence/{ev1_id}/tamper").status_code == 404

            # Step 2: Verify original bytes -> MATCH
            detail_a = analyst_a.get(f"/cases/{case_id}/evidence/{ev1_id}")
            assert detail_a.status_code == 200
            csrf_a = extract_csrf_token(detail_a.text)
            assert (
                analyst_a.post(
                    f"/cases/{case_id}/evidence/{ev1_id}/verify",
                    data={"csrf_token": csrf_a, "notes": "Step 2 check"},
                    follow_redirects=False,
                ).status_code
                == 303
            )
            assert "MATCH" in analyst_a.get(f"/cases/{case_id}/evidence/{ev1_id}").text

            # Step 3: Request custody transfer to demo_analyst_b
            with demo_app.state.session_factory() as db:
                from sqlalchemy import select
                from app.models.user import User

                user_b = db.scalar(select(User).where(User.username == "demo_analyst_b"))
                assert user_b is not None
                user_b_id = user_b.id

            assert (
                analyst_a.post(
                    f"/cases/{case_id}/evidence/{ev1_id}/custody/transfers",
                    data={"csrf_token": csrf_a, "to_user_id": user_b_id, "notes": "Step 3 transfer"},
                    follow_redirects=False,
                ).status_code
                == 303
            )

            # Step 4: Recipient accepts from inbox / detail
            inbox_b = analyst_b.get("/transfers")
            assert inbox_b.status_code == 200
            assert "SYNTH-EV-001" in inbox_b.text
            csrf_b = extract_csrf_token(inbox_b.text)
            with demo_app.state.session_factory() as db:
                from app.services.custody import get_pending_transfer

                pending = get_pending_transfer(db, ev1_id)
                assert pending is not None
                tr_id = pending.id
                tr_ver = pending.version

            assert (
                analyst_b.post(
                    f"/cases/{case_id}/evidence/{ev1_id}/custody/transfers/{tr_id}/accept",
                    data={"csrf_token": csrf_b, "version": str(tr_ver), "notes": "Step 4 accepted"},
                    follow_redirects=False,
                ).status_code
                == 303
            )

            # Step 5: Download case report and external checkpoint
            report_json = analyst_b.get(f"/cases/{case_id}/report.json")
            assert report_json.status_code == 200
            assert report_json.json()["is_synthetic_demo"] is True
            checkpoint_resp = analyst_b.get(f"/cases/{case_id}/evidence/{ev1_id}/custody/checkpoint")
            assert checkpoint_resp.status_code == 200

            # Step 6: Tamper designated synthetic fixture via local helper
            tamper_designated_demo_fixture(
                demo_mode=True,
                demo_dir_raw=str(demo_dir),
                evidence_number="SYNTH-EV-001",
            )

            # Step 7: Re-verify in Athar -> detects MISMATCH
            assert (
                analyst_b.post(
                    f"/cases/{case_id}/evidence/{ev1_id}/verify",
                    data={"csrf_token": csrf_b, "notes": "Step 7 post-tamper check"},
                    follow_redirects=False,
                ).status_code
                == 303
            )
            after_tamper_report = analyst_b.get(f"/cases/{case_id}/report.json").json()
            ev1_report = next(
                e for e in after_tamper_report["evidence_inventory"] if e["evidence_number"] == "SYNTH-EV-001"
            )
            assert ev1_report["latest_verification_status"] == "MISMATCH"
