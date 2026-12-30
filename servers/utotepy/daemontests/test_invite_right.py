"""The invite right in the reference daemon (CONTRACT §6 **`invite`**). What only an in-process test can show: the invite a grant
mints with the invite right is stored with one use and a life of 24 hours at most, also when the request names neither. The reply
does not carry the invite's life, so the conformance suite cannot see the default."""
from datetime import datetime, timedelta, timezone
import duckdb
import pytest
from fastapi.testclient import TestClient
import utotepy.engine as engine_module
from utotepy.app import Config, create_app
from utotepy.engine import LATEST_DAEMON_SCHEMA, Engine, digest

MANIFEST = {"app": "a", "schema": 1, "migrations": [], "needs": {"docs": {"items": {"key": "{id}", "sealed": False}}}}
NS = "p/a/i"


def test_the_invite_right_stores_one_use_and_one_day(tmp_path):
    app = create_app(Config({"DS_DATA_DIR": str(tmp_path), "DS_ROOT_TOKEN": "root"}))
    c = TestClient(app, base_url="http://localhost", raise_server_exceptions=False)
    root = {"Authorization": "Bearer root"}
    assert c.post(f"/ns/{NS}/init", json=MANIFEST, headers=root).status_code == 200
    made = c.post("/grants", json={"ns": NS, "principal": {"kind": "device", "name": "d"}, "rights": ["write", "invite"]}, headers=root)
    assert made.status_code == 200, made.text
    resp = c.post("/invites", json={"ns": NS, "rights": ["read"]}, headers={"Authorization": f"Bearer {made.json()['token']}"})
    assert resp.status_code == 200, resp.text
    expires, uses = app.state.engine.one("SELECT expires, uses_left FROM invites WHERE code_hash = ?", [digest(resp.json()["code"])])
    assert uses == 1
    life = datetime.fromisoformat(expires.replace("Z", "+00:00")) - datetime.now(timezone.utc)
    assert timedelta(hours=23) < life <= timedelta(hours=24), expires
    # Control: an admin's invite with no expires keeps the 7-day default, so the check above is about the invite right.
    admin = c.post("/invites", json={"ns": NS, "rights": ["read"]}, headers=root)
    expires = app.state.engine.one("SELECT expires FROM invites WHERE code_hash = ?", [digest(admin.json()["code"])])[0]
    assert datetime.fromisoformat(expires.replace("Z", "+00:00")) - datetime.now(timezone.utc) > timedelta(days=6)


# --- daemon schema 9: the parent of an invited grant ---

PARENT_TABLES = ("grants", "invites", "codes")


def columns(engine, table):
    return {row[0] for row in engine.all("SELECT column_name FROM information_schema.columns WHERE table_name = ?", [table])}


def as_schema_8(data):
    """What a schema 8 daemon left: no parent column on grants, invites or codes, and the version row at 8."""
    engine = Engine(data)
    grant_id, token = engine.add_grant(NS, "device", "old", ["write"], [], None)
    for table in PARENT_TABLES:
        engine.run(f"ALTER TABLE {table} DROP COLUMN parent")
    engine.run("UPDATE daemon_schema SET version = 8")
    engine.con.close()
    return grant_id, token


def test_schema_9_adds_a_parent_to_grants_invites_and_codes(tmp_path):
    data = tmp_path / "data"
    grant_id, token = as_schema_8(data)
    app = create_app(Config({"DS_DATA_DIR": str(data), "DS_ROOT_TOKEN": "root"}))
    engine = app.state.engine
    assert engine.one("SELECT max(version) FROM daemon_schema")[0] == LATEST_DAEMON_SCHEMA == 9
    for table in PARENT_TABLES:
        assert "parent" in columns(engine, table), table
    assert engine.one("SELECT parent FROM grants WHERE id = ?", [grant_id])[0] is None, "a grant from before has no parent"
    c = TestClient(app, base_url="http://localhost", raise_server_exceptions=False)
    assert c.get("/whoami", headers={"Authorization": f"Bearer {token}"}).status_code == 200, "an old grant keeps working"


def test_the_parent_step_is_atomic(tmp_path, monkeypatch):
    """A crash inside the step leaves the directory at schema 8, with no parent column, so the next start runs the step again."""
    data = tmp_path / "data"
    as_schema_8(data)
    step = engine_module.DAEMON_MIGRATIONS[8]

    def crashes(engine):
        step(engine)
        raise RuntimeError("crash after the step's changes")

    monkeypatch.setattr(engine_module, "DAEMON_MIGRATIONS", [*engine_module.DAEMON_MIGRATIONS[:8], crashes])
    with pytest.raises(RuntimeError, match="crash"):
        Engine(data)
    con = duckdb.connect(str(data / "store.duckdb"))
    assert con.execute("SELECT max(version) FROM daemon_schema").fetchone()[0] == 8
    for table in PARENT_TABLES:
        found = {r[0] for r in con.execute("SELECT column_name FROM information_schema.columns WHERE table_name = ?", [table]).fetchall()}
        assert "parent" not in found, table
    con.close()
    monkeypatch.undo()
    assert Engine(data).one("SELECT max(version) FROM daemon_schema")[0] == 9


def test_a_release_from_before_parents_refuses_this_data_directory(tmp_path, monkeypatch):
    """A schema 8 daemon would not check a parent, so a child of a revoked grant would work there. It must refuse this directory."""
    Engine(tmp_path / "data").con.close()
    monkeypatch.setattr("utotepy.engine.LATEST_DAEMON_SCHEMA", 8)
    with pytest.raises(RuntimeError, match="newer"):
        Engine(tmp_path / "data")


def test_a_collection_scoped_grant_may_not_mint_invites(tmp_path):
    """Defense in depth. check_scope keeps a collections grant within read, insert and write, so no request can make one that holds
    invite. Built here through the engine, such a grant is still refused: 403, naming the limit."""
    app = create_app(Config({"DS_DATA_DIR": str(tmp_path), "DS_ROOT_TOKEN": "root"}))
    c = TestClient(app, base_url="http://localhost", raise_server_exceptions=False)
    assert c.post(f"/ns/{NS}/init", json=MANIFEST, headers={"Authorization": "Bearer root"}).status_code == 200
    with app.state.engine.tx():
        _, token = app.state.engine.add_grant(NS, "device", "scoped", ["read", "invite"], [], None, collections={"items": ["read"]})
    resp = c.post("/invites", json={"ns": NS, "rights": ["read"]}, headers={"Authorization": f"Bearer {token}"})
    assert resp.status_code == 403, resp.text
    assert "collection-scoped grant may not mint invites" in resp.json()["message"], resp.json()
