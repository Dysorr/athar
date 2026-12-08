from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import Settings
from app.main import create_app
from app.models.audit import AuditEvent
from app.models.base import utc_now
from app.models.user import Session, User, UserRole
from app.services.accounts import create_user, disable_user
from app.services.security import hash_token
from tests.conftest import extract_csrf_token


def _login(client: TestClient, username: str, password: str):
    page = client.get("/login")
    assert page.status_code == 200
    csrf = extract_csrf_token(page.text)
    return client.post(
        "/login",
        data={"username": username, "password": password, "csrf_token": csrf},
        follow_redirects=False,
    )


def test_login_issues_hashed_opaque_session_and_argon2id_password(
    migrated_client: TestClient,
    isolated_settings: Settings,
) -> None:
    session_factory = migrated_client.app.state.session_factory
    password = "StrongLabPassword!2026"
    with session_factory() as db:
        user = create_user(
            db,
            username="admin1",
            full_name="Lab Administrator",
            role=UserRole.ADMINISTRATOR.value,
            password=password,
        )
        assert user.password_hash.startswith("$argon2id$")
        assert password not in user.password_hash

    resp = _login(migrated_client, "admin1", password)
    assert resp.status_code == 303
    assert resp.headers["location"] == "/cases"

    set_cookie = resp.headers.get("set-cookie", "")
    assert f"{isolated_settings.session_cookie_name}=" in set_cookie
    assert "HttpOnly" in set_cookie
    assert "SameSite=lax" in set_cookie.lower() or "samesite=lax" in set_cookie.lower()

    raw_token = migrated_client.cookies.get(isolated_settings.session_cookie_name)
    assert raw_token is not None
    assert len(raw_token) >= 32

    with session_factory() as db:
        stored = db.scalar(select(Session))
        assert stored is not None
        assert stored.token_hash == hash_token(raw_token)
        assert stored.token_hash != raw_token

        # Audit events must never contain raw password or session token
        audits = db.scalars(select(AuditEvent)).all()
        for event in audits:
            assert password not in event.detail
            assert raw_token not in event.detail


def test_logout_requires_post_with_csrf_and_revokes_session(
    migrated_client: TestClient,
    isolated_settings: Settings,
) -> None:
    session_factory = migrated_client.app.state.session_factory
    with session_factory() as db:
        create_user(
            db,
            username="inv_logout",
            full_name="Logout Tester",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )

    login_resp = _login(migrated_client, "inv_logout", "StrongLabPassword!2026")
    assert login_resp.status_code == 303
    raw_token = migrated_client.cookies.get(isolated_settings.session_cookie_name)
    assert raw_token is not None

    # GET /logout must not exist / mutate state
    get_logout = migrated_client.get("/logout", follow_redirects=False)
    assert get_logout.status_code == 405

    # POST /logout without valid CSRF token is rejected with 403
    bad_logout = migrated_client.post(
        "/logout",
        data={"csrf_token": "invalid-token"},
        follow_redirects=False,
    )
    assert bad_logout.status_code == 403

    # Session still works after rejected logout
    assert migrated_client.get("/cases", follow_redirects=False).status_code == 200

    # Valid CSRF-protected POST /logout revokes session
    cases_page = migrated_client.get("/cases")
    csrf = extract_csrf_token(cases_page.text)
    ok_logout = migrated_client.post(
        "/logout",
        data={"csrf_token": csrf},
        follow_redirects=False,
    )
    assert ok_logout.status_code == 303
    assert ok_logout.headers["location"] == "/login"

    # Replaying the old session token must fail even if re-attached as a cookie
    migrated_client.cookies.set(isolated_settings.session_cookie_name, raw_token)
    after_replay = migrated_client.get("/cases", follow_redirects=False)
    assert after_replay.status_code == 303
    assert after_replay.headers["location"] == "/login"
    assert migrated_client.get("/api/cases").status_code == 401


def test_expired_session_is_rejected(
    migrated_client: TestClient,
    isolated_settings: Settings,
) -> None:
    session_factory = migrated_client.app.state.session_factory
    with session_factory() as db:
        create_user(
            db,
            username="inv_expiry",
            full_name="Expiry Tester",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )

    assert _login(migrated_client, "inv_expiry", "StrongLabPassword!2026").status_code == 303
    assert migrated_client.get("/api/cases").status_code == 200

    # Expire the session in the database
    with session_factory() as db:
        session = db.scalar(select(Session))
        assert session is not None
        session.expires_at = utc_now() - timedelta(minutes=1)
        db.commit()

    assert migrated_client.get("/api/cases").status_code == 401
    page_resp = migrated_client.get("/cases", follow_redirects=False)
    assert page_resp.status_code == 303
    assert page_resp.headers["location"] == "/login"


def test_csrf_required_on_login_and_admin_mutations(
    migrated_client: TestClient,
) -> None:
    session_factory = migrated_client.app.state.session_factory
    with session_factory() as db:
        create_user(
            db,
            username="admin_csrf",
            full_name="CSRF Admin",
            role=UserRole.ADMINISTRATOR.value,
            password="StrongLabPassword!2026",
        )

    # POST /login without CSRF token is rejected with 403
    migrated_client.get("/login")
    bad_login = migrated_client.post(
        "/login",
        data={"username": "admin_csrf", "password": "StrongLabPassword!2026", "csrf_token": "wrong"},
        follow_redirects=False,
    )
    assert bad_login.status_code == 403

    # Sign in legitimately, then try POST /cases with missing CSRF token
    assert _login(migrated_client, "admin_csrf", "StrongLabPassword!2026").status_code == 303
    bad_case = migrated_client.post(
        "/cases",
        data={"case_number": "ATH-001", "title": "No CSRF", "csrf_token": "wrong"},
        follow_redirects=False,
    )
    assert bad_case.status_code == 403


def test_persistent_login_throttling_survives_app_restart(
    migrated_client: TestClient,
    isolated_settings: Settings,
) -> None:
    session_factory = migrated_client.app.state.session_factory
    with session_factory() as db:
        create_user(
            db,
            username="throttled_user",
            full_name="Throttle Target",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )

    # isolated_settings sets login_max_attempts=3
    for _ in range(3):
        resp = _login(migrated_client, "throttled_user", "WrongPassword!123")
        assert resp.status_code == 401

    # 4th attempt is throttled (429) even with the correct password
    blocked = _login(migrated_client, "throttled_user", "StrongLabPassword!2026")
    assert blocked.status_code == 429

    # Create a brand-new FastAPI app instance against the same SQLite database to prove persistence
    restarted_app = create_app(settings=isolated_settings)
    with TestClient(restarted_app) as fresh_client:
        still_blocked = _login(fresh_client, "throttled_user", "StrongLabPassword!2026")
        assert still_blocked.status_code == 429


def test_disabled_account_revokes_sessions_and_blocks_login(
    migrated_client: TestClient,
) -> None:
    session_factory = migrated_client.app.state.session_factory
    with session_factory() as db:
        admin = create_user(
            db,
            username="admin_disabler",
            full_name="Admin Disabler",
            role=UserRole.ADMINISTRATOR.value,
            password="StrongLabPassword!2026",
        )
        inv = create_user(
            db,
            username="inv_disabled",
            full_name="Investigator Disabled",
            role=UserRole.INVESTIGATOR.value,
            password="StrongLabPassword!2026",
        )
        admin_id = admin.id
        inv_id = inv.id

    assert _login(migrated_client, "inv_disabled", "StrongLabPassword!2026").status_code == 303
    assert migrated_client.get("/api/cases").status_code == 200

    # Admin disables the investigator account
    with session_factory() as db:
        admin_obj = db.get(User, admin_id)
        assert admin_obj is not None
        disable_user(db, target_user_id=inv_id, actor=admin_obj)

        # Historical user record is preserved, never deleted
        disabled_obj = db.get(User, inv_id)
        assert disabled_obj is not None
        assert disabled_obj.is_active is False
        assert disabled_obj.disabled_at is not None

    # Existing session is immediately invalid
    assert migrated_client.get("/api/cases").status_code == 401

    # New login is rejected
    assert _login(migrated_client, "inv_disabled", "StrongLabPassword!2026").status_code == 401
