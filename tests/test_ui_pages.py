from __future__ import annotations

from fastapi.testclient import TestClient

from app.models.user import UserRole
from app.services.accounts import create_user
from app.services.cases import assign_case_member, create_case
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


def test_all_ten_pages_permission_scoping_search_pagination_and_chart(
    migrated_client: TestClient,
) -> None:
    app = migrated_client.app
    with app.state.session_factory() as db:
        admin = create_user(
            db,
            username="admin_ui",
            full_name="Admin UI",
            role=UserRole.ADMINISTRATOR.value,
            password="StrongLabPassword!2026",
        )
        inv_a = create_user(
            db,
            username="inv_ui_a",
            full_name="Investigator UI A",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )
        inv_b = create_user(
            db,
            username="inv_ui_b",
            full_name="Investigator UI B",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )
        case_a = create_case(
            db,
            case_number="ATH-UI-A",
            title="Accessible UI Case",
            description="Assigned to inv_ui_a and inv_ui_b",
            actor=admin,
        )
        case_secret = create_case(
            db,
            case_number="ATH-UI-SECRET",
            title="Restricted Admin Case",
            description="Not assigned to investigators",
            actor=admin,
        )
        assign_case_member(db, case_id=case_a.id, user_id=inv_a.id, actor=admin)
        assign_case_member(db, case_id=case_a.id, user_id=inv_b.id, actor=admin)
        case_a_id = case_a.id
        case_secret_id = case_secret.id
        inv_b_id = inv_b.id

    # Page 1: Login page & subtle product description
    login_html = migrated_client.get("/login").text
    assert "Educational digital evidence integrity and custody lab." in login_html
    assert "/static/images/athar-logo-approved.png" in login_html

    with (
        _login_as(app, "admin_ui", "StrongLabPassword!2026") as admin_client,
        _login_as(app, "inv_ui_a", "StrongLabPassword!2026") as inv_a_client,
        _login_as(app, "inv_ui_b", "StrongLabPassword!2026") as inv_b_client,
    ):
        # Admin registers secret evidence in case_secret
        csrf_admin = extract_csrf_token(admin_client.get(f"/cases/{case_secret_id}/evidence/new").text)
        r_secret = admin_client.post(
            f"/cases/{case_secret_id}/evidence",
            data={
                "csrf_token": csrf_admin,
                "evidence_number": "EV-SECRET-99",
                "title": "Secret File",
                "description": "Hidden from investigators",
                "collection_time": "2026-12-08T09:00:00",
                "collection_timezone": "UTC",
                "collection_source": "Vault",
                "current_custodian": "Admin UI",
            },
            files={"file": ("secret.bin", b"secret-bytes", "application/octet-stream")},
            follow_redirects=False,
        )
        assert r_secret.status_code == 303

        # Page 5: Dedicated Evidence Registration page for inv_ui_a
        new_ev_page = inv_a_client.get(f"/cases/{case_a_id}/evidence/new")
        assert new_ev_page.status_code == 200
        csrf_a = extract_csrf_token(new_ev_page.text)

        # Register 2 evidence items in case_a; verify one, leave one never-verified
        r_ev1 = inv_a_client.post(
            f"/cases/{case_a_id}/evidence",
            data={
                "csrf_token": csrf_a,
                "evidence_number": "EV-UI-1",
                "title": "Verified Disk Log",
                "description": "Will be verified",
                "collection_time": "2026-12-08T10:00:00",
                "collection_timezone": "UTC",
                "collection_source": "Workstation",
                "current_custodian": "Investigator UI A",
            },
            files={"file": ("ev1.bin", b"verified-bytes", "application/octet-stream")},
            follow_redirects=False,
        )
        assert r_ev1.status_code == 303
        ev1_id = r_ev1.headers["location"].rsplit("/", 1)[-1]

        r_ev2 = inv_a_client.post(
            f"/cases/{case_a_id}/evidence",
            data={
                "csrf_token": csrf_a,
                "evidence_number": "EV-UI-2",
                "title": "Unverified Capture",
                "description": "Left unverified",
                "collection_time": "2026-12-08T10:15:00",
                "collection_timezone": "UTC",
                "collection_source": "Router",
                "current_custodian": "Investigator UI A",
            },
            files={"file": ("ev2.bin", b"unverified-bytes", "application/octet-stream")},
            follow_redirects=False,
        )
        assert r_ev2.status_code == 303

        # Verify EV-UI-1 and request transfer to inv_ui_b
        ev1_detail_html = inv_a_client.get(f"/cases/{case_a_id}/evidence/{ev1_id}").text
        assert "data-copy-text=" in ev1_detail_html  # Page 6: functional copy hash button
        csrf_ev1 = extract_csrf_token(ev1_detail_html)
        assert (
            inv_a_client.post(
                f"/cases/{case_a_id}/evidence/{ev1_id}/verify",
                data={"csrf_token": csrf_ev1, "notes": "Routine UI check"},
                follow_redirects=False,
            ).status_code
            == 303
        )
        assert (
            inv_a_client.post(
                f"/cases/{case_a_id}/evidence/{ev1_id}/custody/transfers",
                data={"csrf_token": csrf_ev1, "to_user_id": inv_b_id, "notes": "Handoff"},
                follow_redirects=False,
            ).status_code
            == 303
        )

        # Page 2: Dashboard — real permission-scoped counts, chart, zero secret leakage
        dash = inv_a_client.get("/dashboard")
        assert dash.status_code == 200
        assert "Latest Evidence Verification States" in dash.text
        assert "Never verified" in dash.text
        assert "EV-UI-2" in dash.text
        assert "EV-SECRET-99" not in dash.text
        assert "ATH-UI-SECRET" not in dash.text

        # Page 3 & 4: Cases list & Case detail with search
        cases_search = inv_a_client.get("/cases?q=ATH-UI-A")
        assert cases_search.status_code == 200
        assert "ATH-UI-A" in cases_search.text
        assert "ATH-UI-SECRET" not in cases_search.text

        case_detail_search = inv_a_client.get(f"/cases/{case_a_id}?q=EV-UI-1")
        assert case_detail_search.status_code == 200
        assert "EV-UI-1" in case_detail_search.text
        assert "EV-UI-2" not in case_detail_search.text

        # Page 7: Custody Transfer Inbox for recipient inv_ui_b
        inbox = inv_b_client.get("/transfers")
        assert inbox.status_code == 200
        assert "EV-UI-1" in inbox.text
        assert "Accept" in inbox.text
        assert "EV-SECRET-99" not in inbox.text

        # Page 8: Verification History with status filter
        ver_hist = inv_a_client.get("/verifications?status=MATCH")
        assert ver_hist.status_code == 200
        assert "EV-UI-1" in ver_hist.text
        assert "Routine UI check" in ver_hist.text
        assert "EV-SECRET-99" not in ver_hist.text

        # Page 9: Reports & Exports + Printable Report
        reports = inv_a_client.get("/reports?q=EV-UI-1")
        assert reports.status_code == 200
        assert "Checkpoint JSON" in reports.text
        assert "Events JSON" in reports.text
        assert "EV-SECRET-99" not in reports.text

        printable = inv_a_client.get(f"/cases/{case_a_id}/evidence/{ev1_id}/report")
        assert printable.status_code == 200
        assert "Print / Save PDF" in printable.text

        # Page 10: User administration (admin only, searchable)
        accounts = admin_client.get("/admin/accounts?q=inv_ui_a")
        assert accounts.status_code == 200
        assert "inv_ui_a" in accounts.text
        assert inv_a_client.get("/admin/accounts").status_code == 403
