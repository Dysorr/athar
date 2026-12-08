from pathlib import Path
import json
import pytest
from pydantic import ValidationError
from app.config import Settings, STATIC_ROOT
from app.services.evidence import _parse_collection_timestamp
from scripts.verify_custody_chain import main as verify_main
from tests.test_evidence_and_verification import _seed_case_and_users, _login_as, _register_upload
from tests.conftest import extract_csrf_token
from app.services.storage import resolve_private_storage_path, UnsafeStoragePathError


def test_named_timezone_works_without_system_zone_database():
    _,_,utc=_parse_collection_timestamp('2026-12-08T12:00:00','Asia/Amman')
    assert utc.hour==9 and utc.utcoffset().total_seconds()==0


def test_database_url_cannot_place_database_in_public_static():
    with pytest.raises(ValidationError,match='static'):
        Settings(_env_file=None,database_url='sqlite:///'+(STATIC_ROOT/'leak.sqlite3').as_posix())


def test_relative_database_url_is_project_resolved():
    config=Settings(_env_file=None,database_url='sqlite:///data/custom.sqlite3')
    assert config.resolved_database_url.endswith('/data/custom.sqlite3')
    assert config.resolved_database_url!='sqlite:///data/custom.sqlite3'


@pytest.mark.parametrize('payload',[{'events':[42]}, {'events':[{'sequence_number':[]}]}])
def test_offline_verifier_rejects_malformed_input(tmp_path,payload,capsys):
    p=tmp_path/'events.json';p.write_text(json.dumps(payload))
    assert verify_main(['--events',str(p)])==1
    assert 'FAIL:' in capsys.readouterr().out


def test_registration_cannot_forge_initial_custodian(migrated_client):
    app=migrated_client.app
    cid,_=_seed_case_and_users(app)
    with _login_as(app,'inv_a','StrongLabPassword!2026') as c:
        token=extract_csrf_token(c.get(f'/cases/{cid}').text)
        r=_register_upload(c,cid,csrf=token,current_custodian='Another Person')
        assert r.status_code==400
        assert c.get(f'/api/cases/{cid}/evidence').json()['evidence']==[]
        r=_register_upload(c,cid,csrf=token)
        assert r.status_code==303
        ev=c.get('/api'+r.headers['location']).json()
        assert ev['custody']['current_custodian_label']=='Investigator Alpha'


def test_real_symlink_rejected_when_os_supports_it(isolated_settings):
    root=isolated_settings.resolved_data_dir
    root.mkdir(parents=True)
    target=root/'original';target.write_text('synthetic')
    link=root/'linked'
    try:link.symlink_to(target)
    except OSError as exc:
        if getattr(exc,'winerror',None)==1314:
            pytest.skip('Windows account lacks symlink creation privilege; real symlink check runs on Linux CI.')
        raise
    with pytest.raises(UnsafeStoragePathError):resolve_private_storage_path(isolated_settings,'linked')


def test_private_pages_not_cached_or_framed(migrated_client):
    r=migrated_client.get('/login')
    assert r.headers['cache-control']=='no-store'
    assert r.headers['x-frame-options']=='DENY'
    assert "frame-ancestors 'none'" in r.headers['content-security-policy']


def test_fresh_migrations_create_database_parent(tmp_path, monkeypatch):
    from alembic import command
    from alembic.config import Config
    from app.config import PROJECT_ROOT, clear_settings_cache
    import sqlite3
    data = tmp_path / "fresh" / "data"
    database = tmp_path / "separate" / "db" / "athar.sqlite3"
    monkeypatch.setenv("ATHAR_DATA_DIR", str(data))
    monkeypatch.setenv("ATHAR_DATABASE_URL", "sqlite:///" + database.as_posix())
    clear_settings_cache()
    try:
        command.upgrade(Config(str(PROJECT_ROOT / "alembic.ini")), "head")
        with sqlite3.connect(database) as db:
            assert db.execute("select count(*) from users").fetchone()[0] == 0
        assert (data / "evidence").is_dir()
    finally:
        clear_settings_cache()
