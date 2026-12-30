"""Grants with several scope entries in the reference daemon (CONTRACT §12 Scopes). What only an in-process test can show: the schema 8
step gives every existing grant one entry, so an old token keeps working; the entries alone decide access; the root grant keeps one entry
across restarts; and a user code is unique in the store."""
import json, tarfile, pathlib
import duckdb
import pytest
from fastapi.testclient import TestClient
from utotepy.app import Config, create_app
from utotepy.engine import LATEST_DAEMON_SCHEMA, Engine, digest

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
MANIFEST = {"app": "a", "schema": 1, "migrations": [], "needs": {"kv": {}, "docs": {"items": {"key": "{id}", "sealed": False}}}}
CAPS = ["kv", "docs", "blobs", "sql"]
# device_codes as schema 7 made it, with no unique user code
SCHEMA_7_DEVICE_CODES = ("CREATE TABLE device_codes (device_hash VARCHAR PRIMARY KEY, user_code VARCHAR, scope VARCHAR, jkt VARCHAR, "
                         "expires VARCHAR, approved_by VARCHAR, denied BOOLEAN, last_poll DOUBLE, interval BIGINT)")


def app_on(data):
    app = create_app(Config({"DS_DATA_DIR": str(data), "DS_ROOT_TOKEN": "root"}))
    return app, TestClient(app, base_url="http://localhost", raise_server_exceptions=False)


def as_schema_7(engine):
    """What a schema 7 daemon left: no grant_scopes table, a device_codes table with no unique user code, and the version row at 7."""
    engine.run("DROP TABLE grant_scopes")
    engine.run("DROP TABLE device_codes")
    engine.run(SCHEMA_7_DEVICE_CODES)
    engine.run("UPDATE daemon_schema SET version = 7")
    engine.con.close()


def get(c, token, path):
    return c.get(path, headers={"Authorization": f"Bearer {token}"})


def put(c, token, path, data):
    return c.put(path, json=data, headers={"Authorization": f"Bearer {token}"})


def test_existing_grants_still_work_after_the_migration(tmp_path):
    """A data directory at schema 7 opens at 8. Each grant gets exactly the one entry it had, so its token authorizes what it did,
    and no more: an ancestor grant, an instance grant, and a collections grant."""
    data = tmp_path / "data"
    engine = Engine(data)
    for ns in ("home/a/one", "home/a/two", "work/a/one"):
        engine.init(ns, MANIFEST, CAPS)
    _, writer = engine.add_grant("home/a/one", "human", "sam", ["write"], "first-use", None)
    _, reader = engine.add_grant("home", "device", "tv", ["read"], [], None)
    _, scoped = engine.add_grant("home/a/two", "device", "pad", ["read"], [], None, collections={"items": ["read"]})
    rows = engine.all("SELECT id, ns, rights FROM grants ORDER BY id")   # no root: this engine was made without the app
    as_schema_7(engine)

    app, c = app_on(data)
    engine = app.state.engine
    assert engine.one("SELECT max(version) FROM daemon_schema")[0] == LATEST_DAEMON_SCHEMA
    entries = engine.all("SELECT grant_id, ns, rights FROM grant_scopes WHERE grant_id != 'root' ORDER BY grant_id")
    assert entries == rows, "one entry per grant, equal to its ns and rights"

    assert put(c, writer, "/ns/home/a/one/docs/items/x", {"v": 1}).status_code == 200
    assert get(c, writer, "/ns/home/a/one/docs/items/x").status_code == 200
    assert get(c, writer, "/ns/home/a/two/docs/items/x").status_code == 403, "a sibling stays out of reach"
    assert get(c, reader, "/ns/home/a/one/docs/items/x").status_code == 200, "an ancestor grant reaches below"
    assert get(c, reader, "/ns/home/a/two/docs/items/none").status_code == 404
    assert put(c, reader, "/ns/home/a/one/docs/items/y", {"v": 1}).status_code == 403
    assert get(c, reader, "/ns/work/a/one/docs/items/x").status_code == 403
    assert get(c, scoped, "/ns/home/a/two/docs/items/none").status_code == 404
    assert get(c, scoped, "/ns/home/a/two/kv").status_code == 403, "a collections grant still reaches only its documents"
    me = get(c, reader, "/whoami").json()
    assert me["grants"] == [{"ns": "home", "rights": ["read"]}], me
    assert get(c, scoped, "/whoami").json()["grants"] == [{"ns": "home/a/two", "rights": ["read"], "collections": {"items": ["read"]}}]


def test_a_grant_from_the_oldest_release_still_works(tmp_path):
    """f63d94f wrote its grants with no collections and no jkt column. A grant with a known token, written in that shape, works after
    every step up to this release."""
    with tarfile.open(FIXTURES / "f63d94f.data.tgz") as tar:
        tar.extractall(tmp_path, filter="data")
    con = duckdb.connect(str(tmp_path / "data" / "store.duckdb"))
    con.execute("INSERT INTO grants VALUES ('g_old', ?, 'human', 'sam', 'home/notes', '[\"read\"]', '[]', '2026-11-04T19:04:55Z', NULL, NULL, FALSE)",
                [digest("ds_old_token")])
    con.close()
    app, c = app_on(tmp_path / "data")
    assert app.state.engine.grant_entries("g_old") == [("home/notes", ["read"])]
    assert get(c, "ds_old_token", "/ns/home/notes/one/docs/n/a").status_code == 200
    assert put(c, "ds_old_token", "/ns/home/notes/one/docs/n/a", {"v": 2}).status_code == 403


def test_the_entries_alone_decide_access(tmp_path):
    """A grant row whose entries are gone authorizes nothing, though its ns and rights columns still name a namespace (fail closed)."""
    app, c = app_on(tmp_path / "data")
    engine = app.state.engine
    engine.init("home/a/one", MANIFEST, CAPS)
    grant_id, token = engine.add_grant("home/a/one", "human", "sam", ["write"], [], None)
    assert get(c, token, "/ns/home/a/one/docs/items/none").status_code == 404
    engine.run("DELETE FROM grant_scopes WHERE grant_id = ?", [grant_id])
    assert get(c, token, "/ns/home/a/one/docs/items/none").status_code == 403
    assert get(c, token, "/whoami").json()["grants"] == []


def test_the_root_grant_keeps_one_entry_across_restarts(tmp_path):
    for _ in range(3):
        app, c = app_on(tmp_path / "data")
        assert app.state.engine.grant_entries("root") == [("", ["admin"])]
        assert get(c, "root", "/grants").status_code == 200
        app.state.engine.con.close()


def test_a_release_from_before_scope_entries_refuses_this_data_directory(tmp_path, monkeypatch):
    """A schema 7 daemon would read only grants.ns, and would not see a grant's second entry, so it must refuse this directory."""
    Engine(tmp_path / "data").con.close()
    monkeypatch.setattr("utotepy.engine.LATEST_DAEMON_SCHEMA", 7)
    with pytest.raises(RuntimeError, match="newer"):
        Engine(tmp_path / "data")


def insert_code(engine, device_hash, user_code):
    engine.run("INSERT INTO device_codes VALUES (?, ?, 'home/a/one:read', NULL, '2099-01-01T00:00:00Z', NULL, FALSE, NULL, 5)",
               [device_hash, user_code])


def test_a_user_code_is_unique_in_a_new_store(tmp_path):
    engine = Engine(tmp_path / "data")
    insert_code(engine, "d1", digest("BCDFGHJK"))
    with pytest.raises(duckdb.ConstraintException):
        insert_code(engine, "d2", digest("BCDFGHJK"))


def test_the_upgrade_makes_user_codes_unique(tmp_path):
    """A schema 7 store could hold two requests with one user code. The step removes both, because an approval could not tell them
    apart, and then the store refuses a second one."""
    engine = Engine(tmp_path / "data")
    as_schema_7(engine)
    con = duckdb.connect(str(tmp_path / "data" / "store.duckdb"))
    for device_hash, code in (("d1", "BCDFGHJK"), ("d2", "BCDFGHJK"), ("d3", "BCDFGHJL")):
        con.execute("INSERT INTO device_codes VALUES (?, ?, 'home/a/one:read', NULL, '2099-01-01T00:00:00Z', NULL, FALSE, NULL, 5)",
                    [device_hash, digest(code)])
    con.close()
    engine = Engine(tmp_path / "data")
    assert [row[0] for row in engine.all("SELECT device_hash FROM device_codes ORDER BY device_hash")] == ["d3"]
    with pytest.raises(duckdb.ConstraintException):
        insert_code(engine, "d4", digest("BCDFGHJL"))


def test_a_scope_grant_is_made_in_one_transaction(tmp_path):
    """The grant row and all of its entries, or nothing: a failure while the entries are written leaves no grant."""
    app, c = app_on(tmp_path / "data")
    engine = app.state.engine
    before = engine.one("SELECT count(*) FROM grants")[0]
    original = engine.run

    def failing(sql, params=()):
        if sql.startswith("INSERT INTO grant_scopes") and params and params[1] == "home/b/two":
            raise RuntimeError("disk full")
        return original(sql, params)

    engine.run = failing
    resp = c.post("/grants", json={"scope": "home/a/one:write home/b/two:read", "principal": {"kind": "device", "name": "d"}},
                  headers={"Authorization": "Bearer root"})
    engine.run = original
    assert resp.status_code == 500
    assert engine.one("SELECT count(*) FROM grants")[0] == before
    assert engine.one("SELECT count(*) FROM grant_scopes WHERE ns = 'home/a/one'")[0] == 0


def test_the_first_entry_is_the_first_item_sent(tmp_path):
    """§12: work/x/y is sent first, though home/a/b sorts first. The grant row, the connection string and /whoami follow the request."""
    app, c = app_on(tmp_path / "data")
    resp = c.post("/grants", json={"scope": "work/x/y:write home/a/b:read", "principal": {"kind": "device", "name": "d"}},
                  headers={"Authorization": "Bearer root"})
    reply = resp.json()
    assert resp.status_code == 200 and reply["connection_string"].endswith("/work/x/y"), reply
    engine = app.state.engine
    assert engine.one("SELECT ns, rights FROM grants WHERE id = ?", [reply["id"]]) == ("work/x/y", '["write"]')
    assert engine.grant_entries(reply["id"]) == [("work/x/y", ["write"]), ("home/a/b", ["read"])]
    assert [g["ns"] for g in get(c, reply["token"], "/whoami").json()["grants"]] == ["work/x/y", "home/a/b"]


def test_one_grant_holds_one_entry_per_namespace(tmp_path):
    engine = Engine(tmp_path / "data")
    with engine.tx():
        grant_id, _ = engine.add_grant(None, "device", "d", None, [], None, entries=[("home/a/one", ["read"])])
    with pytest.raises(duckdb.ConstraintException):
        engine.run("INSERT INTO grant_scopes (grant_id, ns, rights, pos) VALUES (?, 'home/a/one', '[\"write\"]', 1)", [grant_id])


def test_a_reuse_revocation_is_audited_under_every_entry(tmp_path):
    engine = Engine(tmp_path / "data")
    with engine.tx():
        _, token = engine.add_grant(None, "device", "d", None, [], None, entries=[("work/x/y", ["write"]), ("home/a/b", ["read"])])
    engine.revoke_reused(engine.grant_by_token(token), None)
    rows = engine.all("SELECT ns FROM audit WHERE op = 'grant.revoke_reused' ORDER BY ns")
    assert [r[0] for r in rows] == ["home/a/b", "work/x/y"]
