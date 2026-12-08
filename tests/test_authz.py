from __future__ import annotations

from fastapi.testclient import TestClient

from app.models.evidence import Evidence
from app.models.user import UserRole
from app.services.accounts import create_user
from app.services.cases import assign_case_member, create_case
from tests.conftest import extract_csrf_token


def _login_client(app, username: str, password: str) -> TestClient:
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


def test_case_and_evidence_authorization_enforced_with_404_for_unassigned(
    migrated_client: TestClient,
) -> None:
    app = migrated_client.app
    session_factory = app.state.session_factory

    with session_factory() as db:
        admin = create_user(
            db,
            username="admin_authz",
            full_name="Admin User",
            role=UserRole.ADMINISTRATOR.value,
            password="StrongLabPassword!2026",
        )
        inv_assigned = create_user(
            db,
            username="inv_assigned",
            full_name="Assigned Investigator",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )
        inv_unassigned = create_user(
            db,
            username="inv_unassigned",
            full_name="Unassigned Investigator",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )

        case_alpha = create_case(
            db,
            case_number="ATH-2026-ALPHA",
            title="Alpha Disk Image",
            description="Assigned to inv_assigned only.",
            actor=admin,
        )
        case_beta = create_case(
            db,
            case_number="ATH-2026-BETA",
            title="Beta Network Capture",
            description="Not assigned to either investigator.",
            actor=admin,
        )
        assign_case_member(db, case_id=case_alpha.id, user_id=inv_assigned.id, actor=admin)

        evidence_alpha = Evidence(
            case_id=case_alpha.id,
            evidence_number="EV-001",
            title="Sample Log Archive",
            description="Synthetic metadata record for authorization test.",
            original_filename="auth.log",
            stored_relpath=f"evidence/{case_alpha.id}/ev-001.bin",
            content_type="text/plain",
            size_bytes=128,
            sha256_hex="a" * 64,
            collection_time_raw="2026-12-08T10:00:00+00:00",
            collection_timezone="UTC",
            collection_source="Synthetic fixture",
            collected_by_id=admin.id,
            current_custodian="Admin User",
        )
        db.add(evidence_alpha)
        db.commit()

        case_alpha_id = case_alpha.id
        case_beta_id = case_beta.id
        evidence_alpha_id = evidence_alpha.id

    # 1. Unauthenticated requests are rejected (303 on browser pages, 401 on API)
    assert migrated_client.get(f"/cases/{case_alpha_id}", follow_redirects=False).status_code == 303
    assert migrated_client.get(f"/api/cases/{case_alpha_id}").status_code == 401
    assert (
        migrated_client.get(
            f"/api/cases/{case_alpha_id}/evidence/{evidence_alpha_id}"
        ).status_code
        == 401
    )

    # 2. Assigned investigator can access assigned case & its evidence, but gets 404 on unassigned case
    with _login_client(app, "inv_assigned", "StrongLabPassword!2026") as assigned_client:
        list_resp = assigned_client.get("/api/cases")
        assert list_resp.status_code == 200
        visible_ids = [c["id"] for c in list_resp.json()["cases"]]
        assert visible_ids == [case_alpha_id]

        assert assigned_client.get(f"/cases/{case_alpha_id}").status_code == 200
        assert assigned_client.get(f"/api/cases/{case_alpha_id}").status_code == 200
        assert (
            assigned_client.get(
                f"/api/cases/{case_alpha_id}/evidence/{evidence_alpha_id}"
            ).status_code
            == 200
        )
        assert assigned_client.get(f"/api/evidence/{evidence_alpha_id}").status_code == 200

        # Direct URL request to unassigned case returns 404 (non-disclosure)
        assert assigned_client.get(f"/cases/{case_beta_id}").status_code == 404
        assert assigned_client.get(f"/api/cases/{case_beta_id}").status_code == 404

        # Investigator cannot access admin routes or create cases
        assert assigned_client.get("/admin/accounts").status_code == 403
        cases_html = assigned_client.get("/cases").text
        csrf = extract_csrf_token(cases_html)
        assert (
            assigned_client.post(
                "/cases",
                data={"case_number": "ATH-NO", "title": "Unauthorized", "csrf_token": csrf},
                follow_redirects=False,
            ).status_code
            == 403
        )

    # 3. Unassigned investigator gets empty list and 404 on direct case & evidence URLs
    with _login_client(app, "inv_unassigned", "StrongLabPassword!2026") as unassigned_client:
        assert unassigned_client.get("/api/cases").json()["cases"] == []
        assert unassigned_client.get(f"/cases/{case_alpha_id}").status_code == 404
        assert unassigned_client.get(f"/api/cases/{case_alpha_id}").status_code == 404
        assert (
            unassigned_client.get(
                f"/api/cases/{case_alpha_id}/evidence/{evidence_alpha_id}"
            ).status_code
            == 404
        )
        assert unassigned_client.get(f"/api/evidence/{evidence_alpha_id}").status_code == 404

    # 4. Administrator can access all cases, evidence, and admin accounts page
    with _login_client(app, "admin_authz", "StrongLabPassword!2026") as admin_client:
        all_ids = {c["id"] for c in admin_client.get("/api/cases").json()["cases"]}
        assert all_ids == {case_alpha_id, case_beta_id}
        assert admin_client.get(f"/cases/{case_alpha_id}").status_code == 200
        assert admin_client.get(f"/cases/{case_beta_id}").status_code == 200
        assert admin_client.get(f"/api/evidence/{evidence_alpha_id}").status_code == 200
        assert admin_client.get("/admin/accounts").status_code == 200
