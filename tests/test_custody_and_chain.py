from __future__ import annotations

import json
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app.models.audit import AuditEvent
from app.models.evidence import CustodyAction, CustodyEvent, Evidence, TransferStatus
from app.models.user import UserRole
from app.services.accounts import AccountError, create_user, disable_user
from app.services.cases import CaseServiceError, assign_case_member, create_case, remove_case_member
from app.services.custody import verify_evidence_custody_chain
from scripts.verify_custody_chain import main as cli_verify_main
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


def _seed_custody_lab(app):
    with app.state.session_factory() as db:
        admin = create_user(
            db,
            username="admin_cus",
            full_name="Admin Supervisor",
            role=UserRole.ADMINISTRATOR.value,
            password="StrongLabPassword!2026",
        )
        inv_a = create_user(
            db,
            username="inv_cus_a",
            full_name="Investigator One",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )
        inv_b = create_user(
            db,
            username="inv_cus_b",
            full_name="Investigator Two",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )
        inv_c = create_user(
            db,
            username="inv_cus_c",
            full_name="Unassigned Investigator",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )
        case = create_case(
            db,
            case_number="ATH-CUS-001",
            title="Custody Lab Case",
            description="Case for custody workflow tests.",
            actor=admin,
        )
        assign_case_member(db, case_id=case.id, user_id=inv_a.id, actor=admin)
        assign_case_member(db, case_id=case.id, user_id=inv_b.id, actor=admin)
        return {
            "admin_id": admin.id,
            "inv_a_id": inv_a.id,
            "inv_b_id": inv_b.id,
            "inv_c_id": inv_c.id,
            "case_id": case.id,
        }


def _register_sample_evidence(client: TestClient, case_id: str, label: str = "EV-CUS-1") -> str:
    csrf = extract_csrf_token(client.get(f"/cases/{case_id}").text)
    resp = client.post(
        f"/cases/{case_id}/evidence",
        data={
            "csrf_token": csrf,
            "evidence_number": label,
            "title": "Custody Fixture",
            "description": "Fixture for custody workflow",
            "collection_time": "2026-12-08T10:30:00",
            "collection_timezone": "UTC",
            "collection_source": "Lab acquisition workstation",
            "current_custodian": "Investigator One",
        },
        files={"file": ("fixture.bin", b"custody-test-bytes", "application/octet-stream")},
        follow_redirects=False,
    )
    assert resp.status_code == 303
    return resp.headers["location"].rsplit("/", 1)[-1]


def test_transfer_request_decline_cancel_accept_and_concurrency(
    migrated_client: TestClient,
) -> None:
    app = migrated_client.app
    ids = _seed_custody_lab(app)
    case_id = ids["case_id"]

    with (
        _login_as(app, "inv_cus_a", "StrongLabPassword!2026") as client_a,
        _login_as(app, "inv_cus_b", "StrongLabPassword!2026") as client_b,
        _login_as(app, "inv_cus_c", "StrongLabPassword!2026") as client_c,
    ):
        ev_id = _register_sample_evidence(client_a, case_id)
        csrf_a = extract_csrf_token(client_a.get(f"/cases/{case_id}/evidence/{ev_id}").text)
        csrf_b = extract_csrf_token(client_b.get(f"/cases/{case_id}/evidence/{ev_id}").text)
        csrf_c = extract_csrf_token(client_c.get("/cases").text)

        # Initial registration created sequence #1
        custody_init = client_a.get(f"/api/cases/{case_id}/evidence/{ev_id}/custody").json()
        assert custody_init["current_custodian_id"] == ids["inv_a_id"]
        assert custody_init["chain_verification"]["valid"] is True
        assert len(custody_init["events"]) == 1
        assert custody_init["events"][0]["action"] == CustodyAction.REGISTERED.value
        assert custody_init["events"][0]["sequence_number"] == 1

        # Self-transfer rejected (400)
        self_tr = client_a.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers",
            data={"to_user_id": ids["inv_a_id"], "csrf_token": csrf_a},
        )
        assert self_tr.status_code == 400

        # Transfer to unassigned investigator rejected (400)
        unassigned_tr = client_a.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers",
            data={"to_user_id": ids["inv_c_id"], "csrf_token": csrf_a},
        )
        assert unassigned_tr.status_code == 400

        # 1. Request transfer A -> B
        tr1_resp = client_a.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers",
            data={"to_user_id": ids["inv_b_id"], "notes": "For triage", "csrf_token": csrf_a},
        )
        assert tr1_resp.status_code == 200
        tr1 = tr1_resp.json()["transfer"]
        assert tr1["status"] == TransferStatus.PENDING.value

        # Custodian unchanged until acceptance
        mid = client_a.get(f"/api/cases/{case_id}/evidence/{ev_id}/custody").json()
        assert mid["current_custodian_id"] == ids["inv_a_id"]

        # Duplicate pending transfer blocked (409)
        dup_tr = client_a.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers",
            data={"to_user_id": ids["inv_b_id"], "csrf_token": csrf_a},
        )
        assert dup_tr.status_code == 409

        # Unauthorized acceptance by requester (403) and by unassigned investigator (404)
        assert (
            client_a.post(
                f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers/{tr1['id']}/accept",
                data={"version": tr1["version"], "csrf_token": csrf_a},
            ).status_code
            == 403
        )
        assert (
            client_c.post(
                f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers/{tr1['id']}/accept",
                data={"version": tr1["version"], "csrf_token": csrf_c},
            ).status_code
            == 404
        )

        # 2. Recipient declines -> custodian remains A
        dec_resp = client_b.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers/{tr1['id']}/decline",
            data={"version": tr1["version"], "notes": "Busy", "csrf_token": csrf_b},
        )
        assert dec_resp.status_code == 200
        assert dec_resp.json()["transfer"]["status"] == TransferStatus.DECLINED.value
        assert (
            client_a.get(f"/api/cases/{case_id}/evidence/{ev_id}/custody").json()[
                "current_custodian_id"
            ]
            == ids["inv_a_id"]
        )

        # 3. Request again and requester cancels
        tr2 = client_a.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers",
            data={"to_user_id": ids["inv_b_id"], "csrf_token": csrf_a},
        ).json()["transfer"]
        cancel_resp = client_a.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers/{tr2['id']}/cancel",
            data={"version": tr2["version"], "notes": "Withdrawn", "csrf_token": csrf_a},
        )
        assert cancel_resp.status_code == 200
        assert cancel_resp.json()["transfer"]["status"] == TransferStatus.CANCELLED.value

        # 4. Request again and recipient accepts -> custodian atomically changes to B
        tr3 = client_a.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers",
            data={"to_user_id": ids["inv_b_id"], "csrf_token": csrf_a},
        ).json()["transfer"]
        acc_resp = client_b.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers/{tr3['id']}/accept",
            data={"version": tr3["version"], "notes": "Received", "csrf_token": csrf_b},
        )
        assert acc_resp.status_code == 200
        assert acc_resp.json()["transfer"]["status"] == TransferStatus.ACCEPTED.value

        # Repeated / stale acceptance with same version rejected with 409!
        stale_acc = client_b.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers/{tr3['id']}/accept",
            data={"version": tr3["version"], "csrf_token": csrf_b},
        )
        assert stale_acc.status_code == 409

        final_state = client_b.get(f"/api/cases/{case_id}/evidence/{ev_id}/custody").json()
        assert final_state["current_custodian_id"] == ids["inv_b_id"]
        assert final_state["chain_verification"]["valid"] is True
        assert final_state["chain_verification"]["event_count"] == 7


def test_amendments_admin_override_and_custodian_removal_guards(
    migrated_client: TestClient,
) -> None:
    app = migrated_client.app
    ids = _seed_custody_lab(app)
    case_id = ids["case_id"]

    with (
        _login_as(app, "admin_cus", "StrongLabPassword!2026") as admin_client,
        _login_as(app, "inv_cus_a", "StrongLabPassword!2026") as client_a,
    ):
        ev_id = _register_sample_evidence(client_a, case_id)
        csrf_a = extract_csrf_token(client_a.get(f"/cases/{case_id}/evidence/{ev_id}").text)
        csrf_admin = extract_csrf_token(admin_client.get(f"/cases/{case_id}/evidence/{ev_id}").text)

        events = client_a.get(f"/api/cases/{case_id}/evidence/{ev_id}/custody").json()["events"]
        orig_event_id = events[0]["event_id"]

        # Investigator cannot perform admin override (403)
        assert (
            client_a.post(
                f"/api/cases/{case_id}/evidence/{ev_id}/custody/override",
                data={
                    "to_user_id": ids["inv_b_id"],
                    "reason": "Unauthorized attempt",
                    "csrf_token": csrf_a,
                },
            ).status_code
            == 403
        )

        # Amendment appends new event referring to original event without altering original
        amend_resp = client_a.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/amendments",
            data={
                "amends_event_id": orig_event_id,
                "reason": "Clarify locker number B-12",
                "notes": "Original timestamp remains accurate",
                "csrf_token": csrf_a,
            },
        )
        assert amend_resp.status_code == 200
        amend_ev = amend_resp.json()["event"]
        assert amend_ev["action"] == CustodyAction.AMENDMENT.value
        assert amend_ev["amends_event_id"] == orig_event_id

        # Cannot remove inv_a from case or disable inv_a while holding custody
        with app.state.session_factory() as db:
            admin_user = db.get(
                type(db.scalar(select(AuditEvent)) or object), ids["admin_id"]
            )  # unused
            from app.models.user import User

            admin_obj = db.get(User, ids["admin_id"])
            assert admin_obj is not None
            try:
                remove_case_member(db, case_id=case_id, user_id=ids["inv_a_id"], actor=admin_obj)
                assert False, "Expected CaseServiceError when removing current custodian"
            except CaseServiceError as exc:
                assert "hold custody" in str(exc)

            try:
                disable_user(db, target_user_id=ids["inv_a_id"], actor=admin_obj)
                assert False, "Expected AccountError when disabling current custodian"
            except AccountError as exc:
                assert "hold lab-recorded custody" in str(exc)

        # Admin override requires explicit reason (empty rejected with 400)
        assert (
            admin_client.post(
                f"/api/cases/{case_id}/evidence/{ev_id}/custody/override",
                data={"to_user_id": ids["inv_b_id"], "reason": "", "csrf_token": csrf_admin},
            ).status_code
            == 400
        )

        # Admin override with explicit reason succeeds and records distinct admin_override event
        override_resp = admin_client.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/override",
            data={
                "to_user_id": ids["inv_b_id"],
                "reason": "Investigator One rotated off case",
                "csrf_token": csrf_admin,
            },
        )
        assert override_resp.status_code == 200
        assert override_resp.json()["event"]["action"] == CustodyAction.ADMIN_OVERRIDE.value

        # Now that custody was explicitly resolved, removing inv_a from the case succeeds
        with app.state.session_factory() as db:
            from app.models.user import User

            admin_obj = db.get(User, ids["admin_id"])
            assert admin_obj is not None
            remove_case_member(db, case_id=case_id, user_id=ids["inv_a_id"], actor=admin_obj)


def test_tamper_detection_checkpoint_truncation_offline_cli_and_audit_log(
    migrated_client: TestClient,
    tmp_path: Path,
) -> None:
    app = migrated_client.app
    ids = _seed_custody_lab(app)
    case_id = ids["case_id"]

    with (
        _login_as(app, "inv_cus_a", "StrongLabPassword!2026") as client_a,
        _login_as(app, "inv_cus_b", "StrongLabPassword!2026") as client_b,
    ):
        ev_id = _register_sample_evidence(client_a, case_id)
        csrf_a = extract_csrf_token(client_a.get(f"/cases/{case_id}/evidence/{ev_id}").text)
        csrf_b = extract_csrf_token(client_b.get(f"/cases/{case_id}/evidence/{ev_id}").text)

        # Trigger download to verify download audit logging
        dl = client_a.get(f"/cases/{case_id}/evidence/{ev_id}/download")
        assert dl.status_code == 200

        # Build a 3-event chain: registered (1) -> transfer_requested (2) -> transfer_accepted (3)
        tr = client_a.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers",
            data={"to_user_id": ids["inv_b_id"], "csrf_token": csrf_a},
        ).json()["transfer"]
        client_b.post(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/transfers/{tr['id']}/accept",
            data={"version": tr["version"], "csrf_token": csrf_b},
        )

        # Export checkpoint and events JSON
        checkpoint = client_b.get(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/checkpoint"
        ).json()
        events_bundle = client_b.get(
            f"/api/cases/{case_id}/evidence/{ev_id}/custody/export"
        ).json()

        assert checkpoint["event_count"] == 3
        assert len(events_bundle["events"]) == 3

        cp_path = tmp_path / "checkpoint.json"
        ev_path = tmp_path / "events.json"
        cp_path.write_text(json.dumps(checkpoint), encoding="utf-8")
        ev_path.write_text(json.dumps(events_bundle), encoding="utf-8")

        # 1. Valid offline verification succeeds (exit 0)
        assert cli_verify_main(["--events", str(ev_path), "--checkpoint", str(cp_path)]) == 0

        # 2. Altered payload detected (exit 1)
        altered = json.loads(json.dumps(events_bundle))
        altered["events"][1]["notes"] = "TAMPERED NOTE"
        altered_path = tmp_path / "altered.json"
        altered_path.write_text(json.dumps(altered), encoding="utf-8")
        assert cli_verify_main(["--events", str(altered_path), "--checkpoint", str(cp_path)]) == 1

        # 3. Reordered events detected (exit 1)
        reordered = json.loads(json.dumps(events_bundle))
        reordered["events"][1], reordered["events"][2] = (
            reordered["events"][2],
            reordered["events"][1],
        )
        reordered_path = tmp_path / "reordered.json"
        reordered_path.write_text(json.dumps(reordered), encoding="utf-8")
        assert cli_verify_main(["--events", str(reordered_path), "--checkpoint", str(cp_path)]) == 1

        # 4. Broken link detected (exit 1)
        broken = json.loads(json.dumps(events_bundle))
        broken["events"][2]["prev_event_hash"] = "f" * 64
        broken_path = tmp_path / "broken.json"
        broken_path.write_text(json.dumps(broken), encoding="utf-8")
        assert cli_verify_main(["--events", str(broken_path), "--checkpoint", str(cp_path)]) == 1

        # 5. Truncation compared against previously saved checkpoint detected (exit 1)
        truncated = json.loads(json.dumps(events_bundle))
        truncated["events"] = truncated["events"][:2]
        truncated["event_count"] = 2
        truncated["chain_head_hash"] = truncated["events"][-1]["event_hash"]
        trunc_path = tmp_path / "truncated.json"
        trunc_path.write_text(json.dumps(truncated), encoding="utf-8")
        assert cli_verify_main(["--events", str(trunc_path), "--checkpoint", str(cp_path)]) == 1

    # 6. Direct database tamper is detected by in-app chain verification
    with app.state.session_factory() as db:
        db.execute(
            update(CustodyEvent)
            .where(CustodyEvent.evidence_id == ev_id, CustodyEvent.sequence_number == 2)
            .values(notes="DB-level tamper")
        )
        db.commit()
        ev_obj = db.get(Evidence, ev_id)
        assert ev_obj is not None
        report = verify_evidence_custody_chain(db, ev_obj)
        assert report.valid is False
        assert any("Payload hash mismatch" in err for err in report.errors)

        # 7. Audit log captured downloads, transfers, and exports without raw bytes
        audit_types = set(db.scalars(select(AuditEvent.event_type)).all())
        assert "evidence.registered" in audit_types
        assert "evidence.downloaded" in audit_types
        assert "custody.transfer_requested" in audit_types
        assert "custody.transfer_accepted" in audit_types
        assert "custody.checkpoint_exported" in audit_types
        assert "custody.events_exported" in audit_types
        all_details = " ".join(db.scalars(select(AuditEvent.detail)).all())
        assert "custody-test-bytes" not in all_details
