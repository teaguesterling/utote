"""The moved state, in process. spec/conformance/test_moved.py states the wire promises. This file holds what only the reference daemon can show:
the order against the tenant limit, the upgrade of a data directory, and one case for each route that a freeze must close."""
import asyncio, json
import httpx, pytest
from fastapi.testclient import TestClient
from utotepy.app import Config, create_app
from utotepy.engine import LATEST_DAEMON_SCHEMA, Engine

NS = "home/a/one"
ROOT = {"Authorization": "Bearer root"}
SAM = {"Tailscale-User-Login": "sam@example.com"}
RETURN = "https://app.example/page"
MANIFEST = {"app": "a", "schema": 1, "migrations": [], "needs": {"kv": {}, "docs": {"n": {"key": "{id}", "sealed": False}}, "blobs": {"p": {"prefix": "p/"}},
                                                              "sql": {"dialect": "duckdb", "init": ["sql/01.sql"], "tables": ["t"]}},
            "files": {"sql/01.sql": "CREATE TABLE t (id INTEGER)"}}


def daemon(tmp_path, **env):
    settings = {"DS_DATA_DIR": str(tmp_path / "data"), "DS_ROOT_TOKEN": "root", "DS_HUMAN_ADMINS": "sam@example.com=home", **env}
    c = TestClient(create_app(Config(settings)), base_url="http://localhost", raise_server_exceptions=False)
    assert c.post(f"/ns/{NS}/init", headers=ROOT, json=MANIFEST).status_code == 200
    return c


def url(path):
    return f"/ns/{NS}{path}"


def freeze(c):
    r = c.post(url("/moved"), headers=ROOT)
    assert r.status_code == 200, r.text


def plan(c, key, approved=False, ran=False):
    made = c.post(url("/plans"), headers=ROOT, json={"intent": "one key", "steps": [{"kv": "put", "key": key, "value": "v"}], "base_schema": 1}).json()
    if approved or ran:
        assert c.post(url(f"/plans/{made['id']}/approve"), headers=SAM, json={"sha256": made["sha256"]}).status_code == 200
    if ran:
        assert c.post(url(f"/plans/{made['id']}/run"), headers=ROOT).status_code == 200
    return made


def moved(r):
    assert r.status_code == 410, r.text
    data = r.json()
    assert data["error"] == "moved" and set(data) == {"error", "message", "hint"}, data
    assert "settings" in data["hint"] and "http" not in json.dumps(data) and "localhost" not in json.dumps(data), data


# One case for each route family. Each builds what it needs before the freeze, and returns the request to send after it.
def doc_put(c):
    return lambda: c.put(url("/docs/n/b"), headers={**ROOT, "If-Version": "0"}, json={"v": 1})
def doc_patch(c):
    c.put(url("/docs/n/a"), headers={**ROOT, "If-Version": "0"}, json={"v": 1})
    return lambda: c.patch(url("/docs/n/a"), headers={**ROOT, "If-Version": "1"}, json={"v": 2})
def doc_delete(c):
    c.put(url("/docs/n/a"), headers={**ROOT, "If-Version": "0"}, json={"v": 1})
    return lambda: c.delete(url("/docs/n/a"), headers={**ROOT, "If-Version": "1"})
def kv_put(c):
    return lambda: c.put(url("/kv/k"), headers=ROOT, json={"value": "v"})
def kv_delete(c):
    c.put(url("/kv/k"), headers=ROOT, json={"value": "v"})
    return lambda: c.delete(url("/kv/k"), headers=ROOT)
def blob_put(c):
    return lambda: c.put(url("/blobs/p/a"), headers={**ROOT, "Content-Type": "image/png"}, content=b"png")
def blob_delete(c):
    c.put(url("/blobs/p/a"), headers={**ROOT, "Content-Type": "image/png"}, content=b"png")
    return lambda: c.delete(url("/blobs/p/a"), headers=ROOT)
def sql_insert(c):
    return lambda: c.post(url("/sql"), headers=ROOT, json={"statement": "INSERT INTO t VALUES (1)"})
def sql_delete(c):
    return lambda: c.post(url("/sql"), headers=ROOT, json={"statement": "DELETE FROM t"})
def sql_drop(c):
    return lambda: c.post(url("/sql"), headers=ROOT, json={"statement": "DROP TABLE t"})
def sql_ddl(c):
    return lambda: c.post(url("/sql"), headers=ROOT, json={"statement": "CREATE TABLE u (id INTEGER)"})
def init(c):
    return lambda: c.post(url("/init"), headers=ROOT, json=MANIFEST)
def migrate(c):
    return lambda: c.post(url("/migrate"), headers=ROOT, json={**MANIFEST, "schema": 2})
def import_(c):
    archive = c.get(url("/export"), headers=ROOT).content
    return lambda: c.post(url("/import"), headers=ROOT, content=archive)
def plan_create(c):
    return lambda: c.post(url("/plans"), headers=ROOT, json={"intent": "x", "steps": [{"kv": "put", "key": "k", "value": "v"}], "base_schema": 1})
def plan_approve(c):
    made = plan(c, "a")
    return lambda: c.post(url(f"/plans/{made['id']}/approve"), headers=SAM, json={"sha256": made["sha256"]})
def plan_check(c):
    made = plan(c, "a", approved=True)
    return lambda: c.post(url(f"/plans/{made['id']}/check"), headers=ROOT)
def plan_run(c):
    made = plan(c, "a", approved=True)
    return lambda: c.post(url(f"/plans/{made['id']}/run"), headers=ROOT)
def plan_rollback(c):
    made = plan(c, "a", ran=True)
    return lambda: c.post(url(f"/plans/{made['id']}/rollback"), headers=ROOT, json={"sha256": made["sha256"]})
def grant_create(c):
    return lambda: c.post("/grants", headers=ROOT, json={"ns": NS, "principal": {"kind": "device", "name": "d"}, "rights": ["read"]})
def invite_create(c):
    return lambda: c.post("/invites", headers=ROOT, json={"ns": NS, "rights": ["read"]})
def invite_redeem(c):
    code = c.post("/invites", headers=ROOT, json={"ns": NS, "rights": ["read"]}).json()["code"]
    return lambda: c.post(f"/invites/{code}/redeem", json={"principal": {"name": "guest"}})
def connect_approve(c):
    return lambda: c.post("/connect/approve", headers=SAM, json={"app": "a", "ns": NS, "rights": ["read"], "return": RETURN})
def connect_redeem(c):
    redirect = c.post("/connect/approve", headers=SAM, json={"app": "a", "ns": NS, "rights": ["read"], "return": RETURN}).json()["redirect"]
    return lambda: c.post("/connect/redeem", headers={"Origin": "https://app.example"}, json={"code": redirect.split("#code=")[1]})


FAMILIES = [doc_put, doc_patch, doc_delete, kv_put, kv_delete, blob_put, blob_delete, sql_insert, sql_delete, sql_drop, sql_ddl, init, migrate, import_,
            plan_create, plan_approve, plan_check, plan_run, plan_rollback, grant_create, invite_create, invite_redeem, connect_approve, connect_redeem]


@pytest.mark.parametrize("family", FAMILIES, ids=lambda f: f.__name__)
def test_each_write_route_answers_410_moved(tmp_path, family):
    c = daemon(tmp_path)
    assert family(c)().status_code != 410, "control: before the freeze the request must go through, or the 410 below proves nothing"
    c = daemon(tmp_path / "again")
    send = family(c)
    freeze(c)
    moved(send())


LIMITED = [doc_put, doc_patch, kv_put, blob_put, sql_insert, plan_run]   # the routes that the tenant limit judges, bar import: a moved namespace exists, so import meets 409 before any limit


@pytest.mark.parametrize("family", LIMITED, ids=lambda f: f.__name__)
def test_a_moved_namespace_at_its_limit_answers_410_moved_and_not_413(tmp_path, family):
    """The check comes first. A person who is told the store is full would delete data from a store they are leaving."""
    c = daemon(tmp_path)
    send = family(c)
    c.app.state.engine.tenant_limit = 1   # every namespace is full
    first = send()
    assert first.status_code == 413 and first.json()["error"] == "tenant_limit", "control: the limit must refuse this request, or the 410 below proves no order"
    freeze(c)
    moved(send())


def test_the_audit_record_holds_both_moves_and_no_refused_write(tmp_path):
    c = daemon(tmp_path)
    freeze(c)
    freeze(c)
    assert c.put(url("/kv/k"), headers=ROOT, json={"value": "v"}).status_code == 410
    assert c.delete(url("/moved"), headers=ROOT).status_code == 200
    assert c.delete(url("/moved"), headers=ROOT).status_code == 200
    ops = [i["op"] for i in c.get(url("/audit"), headers=ROOT).json()["items"]]
    assert [o for o in ops if o.startswith(("ns.", "kv"))] == ["ns.moved", "ns.unmoved"], ops


def test_only_an_admin_may_set_or_clear_it(tmp_path):
    c = daemon(tmp_path)
    writer = {"Authorization": "Bearer " + c.post("/grants", headers=ROOT, json={"ns": NS, "principal": {"kind": "device", "name": "d"}, "rights": ["write"]}).json()["token"]}
    assert c.post(url("/moved"), headers=writer).status_code == 403
    freeze(c)
    assert c.delete(url("/moved"), headers=writer).status_code == 403
    assert c.get(url("/inspect"), headers=ROOT).json()["moved"] is True


def test_the_state_survives_a_restart(tmp_path):
    c = daemon(tmp_path)
    freeze(c)
    c.app.state.engine.con.close()
    c = TestClient(create_app(Config({"DS_DATA_DIR": str(tmp_path / "data"), "DS_ROOT_TOKEN": "root"})), base_url="http://localhost", raise_server_exceptions=False)
    moved(c.put(url("/kv/k"), headers=ROOT, json={"value": "v"}))
    assert c.get(url("/inspect"), headers=ROOT).json()["moved"] is True


def test_a_read_only_query_cannot_write_while_moved(tmp_path):
    """A SELECT can have effects (nextval), and root holds write, so the connection must not be one that can write."""
    c = daemon(tmp_path)
    assert c.post(url("/sql"), headers=ROOT, json={"statement": "CREATE SEQUENCE s"}).status_code == 200
    freeze(c)
    assert c.post(url("/sql"), headers=ROOT, json={"statement": "SELECT nextval('s')"}).status_code >= 400
    c.delete(url("/moved"), headers=ROOT)
    assert c.post(url("/sql"), headers=ROOT, json={"statement": "SELECT nextval('s')"}).json()["rows"] == [[1]]


def test_a_moved_namespace_can_still_be_read_exported_and_cleaned_of_access(tmp_path):
    c = daemon(tmp_path)
    made = c.post("/grants", headers=ROOT, json={"ns": NS, "principal": {"kind": "device", "name": "d"}, "rights": ["read"]}).json()
    freeze(c)
    reader = {"Authorization": f"Bearer {made['token']}"}
    assert c.get(url("/export"), headers=reader).status_code == 200
    assert c.get(url("/manifest"), headers=reader).status_code == 200
    assert c.delete(f"/grants/{made['id']}", headers=ROOT).status_code == 200
    assert c.get(url("/manifest"), headers=reader).status_code == 401


def test_clearing_a_clear_state_and_setting_a_set_state_both_succeed(tmp_path):
    c = daemon(tmp_path)
    assert c.delete(url("/moved"), headers=ROOT).json() == {"ns": NS, "moved": False}
    freeze(c)
    freeze(c)
    assert c.delete(url("/moved"), headers=ROOT).status_code == 200 and c.delete(url("/moved"), headers=ROOT).status_code == 200


# --- the upgrade ---

def test_a_data_directory_at_schema_2_upgrades_and_learns_the_state(tmp_path):
    """A release before the moved state wrote schema 2 and had no table for it. Its data must open here, with nothing frozen."""
    engine = Engine(tmp_path / "data")
    engine.init(NS, json.loads(json.dumps({k: v for k, v in MANIFEST.items() if k != "files"} | {"needs": {"kv": {}}})), ["kv", "docs", "blobs", "sql"])
    engine.run("DROP TABLE moved")
    engine.run("UPDATE daemon_schema SET version = 2")
    engine.con.close()
    engine = Engine(tmp_path / "data")
    assert LATEST_DAEMON_SCHEMA >= 3 and engine.one("SELECT max(version) FROM daemon_schema")[0] == LATEST_DAEMON_SCHEMA
    assert engine.one("SELECT count(*) FROM moved")[0] == 0 and engine.require(NS)
    engine.con.close()


def test_a_grant_for_a_node_above_a_moved_namespace_is_issued_and_its_writes_answer_410(tmp_path):
    """Only a target that is itself moved is refused. A wider grant is still issued, and the freeze stops what it writes there."""
    c = daemon(tmp_path)
    freeze(c)
    made = c.post("/grants", headers=ROOT, json={"ns": "home/a", "principal": {"kind": "device", "name": "wide"}, "rights": ["write"]})
    assert made.status_code == 200, made.text
    assert c.post("/invites", headers=ROOT, json={"ns": "home", "rights": ["read"]}).status_code == 200
    moved(c.put(url("/kv/k"), headers={"Authorization": f"Bearer {made.json()['token']}"}, json={"value": "v"}))


def test_the_moved_routes_send_no_cors_headers(tmp_path):
    """They are admin routes, and admin routes are not for a page (docs/guides/security-model.md)."""
    c = daemon(tmp_path)
    origin = "https://app.example"
    token = c.post("/grants", headers=ROOT, json={"ns": NS, "principal": {"kind": "human", "name": "p"}, "rights": ["admin"], "origins": [origin]}).json()["token"]
    headers = {"Authorization": f"Bearer {token}", "Origin": origin}
    assert c.get(url("/inspect"), headers=headers).headers.get("access-control-allow-origin") == origin, "control: a data route answers a known origin"
    for send in (c.post, c.delete):
        r = send(url("/moved"), headers=headers)
        assert r.status_code == 200 and "access-control-allow-origin" not in r.headers
    preflight = c.options(url("/moved"), headers={"Origin": origin, "Access-Control-Request-Method": "DELETE"})
    assert "access-control-allow-origin" not in preflight.headers


# --- a write that waits for its body across a freeze ---

HELD = {   # name: (method, path, extra headers, body, what to read afterwards)
    "blob_put": ("PUT", "/blobs/p/a", {"Content-Type": "image/png"}, b"png-bytes"),
    "doc_put": ("PUT", "/docs/n/a", {"If-Version": "0"}, b'{"v": 1}'),
    "doc_patch": ("PATCH", "/docs/n/seed", {"If-Version": "1"}, b'{"v": 2}'),
    "kv_put": ("PUT", "/kv/k", {}, b'{"value": "v"}'),
    "init": ("POST", "/init", {}, json.dumps({**MANIFEST, "schema": 1}).encode()),
    "migrate": ("POST", "/migrate", {}, json.dumps({**MANIFEST, "schema": 2}).encode()),
    "plan_create": ("POST", "/plans", {}, b'{"intent": "x", "steps": [{"kv": "put", "key": "k", "value": "v"}], "base_schema": 1}'),
}


def held_after_a_freeze(c, method, path, headers, payload):
    """The namespace is already frozen, and the body never finishes arriving."""
    async def go():
        release = asyncio.Event()

        async def body():
            yield payload[:1]
            await release.wait()
            yield payload[1:]

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=c.app), base_url="http://localhost") as a:
            task = asyncio.create_task(a.request(method, url(path), headers={**ROOT, **headers}, content=body()))
            try:
                return await asyncio.wait_for(asyncio.shield(task), 3)
            finally:
                release.set()
    return asyncio.run(go())


def held_across_a_freeze(c, method, path, headers, payload):
    """The request sends one byte, waits, and the namespace is frozen and exported before the rest arrives."""
    async def go():
        started, release = asyncio.Event(), asyncio.Event()

        async def body():
            yield payload[:1]
            started.set()
            await release.wait()
            yield payload[1:]

        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=c.app), base_url="http://localhost") as a:
            task = asyncio.create_task(a.request(method, url(path), headers={**ROOT, **headers}, content=body()))
            await started.wait()
            await asyncio.sleep(0.1)   # the handler has passed its first check and is reading
            assert (await a.post(url("/moved"), headers=ROOT)).status_code == 200
            assert (await a.get(url("/export"), headers=ROOT)).status_code == 200
            release.set()
            return await task
    return asyncio.run(go())


@pytest.mark.parametrize("name", list(HELD))
def test_a_write_that_waits_for_its_body_cannot_pass_a_freeze(tmp_path, name):
    """The check ran before the body arrived. A write that passed it, then waited on a slow upload across a freeze and an export,
    would land in the old store and answer 200, and the copy would lack it."""
    c = daemon(tmp_path)
    c.put(url("/docs/n/seed"), headers={**ROOT, "If-Version": "0"}, json={"v": 1})
    method, path, headers, payload = HELD[name]
    moved(held_across_a_freeze(c, method, path, headers, payload))
    assert c.get(url("/docs/n/a"), headers=ROOT).status_code == 404
    assert c.get(url("/docs/n/seed"), headers=ROOT).json()["body"] == {"v": 1}
    assert c.get(url("/kv/k"), headers=ROOT).json().get("value") is None or c.get(url("/kv/k"), headers=ROOT).status_code == 404
    assert c.get(url("/blobs/p/a"), headers=ROOT).status_code == 404
    assert c.get(url("/inspect"), headers=ROOT).json()["schema"] == 1
    assert c.get(url("/plans"), headers=ROOT).json()["items"] == []


@pytest.mark.parametrize("name", list(HELD))
def test_a_frozen_namespace_refuses_before_the_body_arrives(tmp_path, name):
    """A client that is told at once does not send a large body for nothing."""
    c = daemon(tmp_path)
    c.put(url("/docs/n/seed"), headers={**ROOT, "If-Version": "0"}, json={"v": 1})
    freeze(c)
    method, path, headers, payload = HELD[name]
    moved(held_after_a_freeze(c, method, path, headers, payload))


def test_a_plan_approval_that_waits_for_its_body_cannot_pass_a_freeze(tmp_path):
    c = daemon(tmp_path)
    made = plan(c, "a")
    moved(held_across_a_freeze(c, "POST", f"/plans/{made['id']}/approve", {**SAM, "Content-Type": "application/json"}, json.dumps({"sha256": made["sha256"]}).encode()))
    assert c.get(url(f"/plans/{made['id']}"), headers=ROOT).json()["status"] == "proposed"


def test_an_import_that_waits_for_its_body_cannot_pass_a_freeze(tmp_path):
    c = daemon(tmp_path)
    archive = c.get(url("/export"), headers=ROOT).content
    moved(held_across_a_freeze(c, "POST", "/import", {}, archive))


def test_a_sql_write_queued_behind_the_limit_count_cannot_pass_a_freeze(tmp_path, monkeypatch):
    """check_tenant is its own wait in the queue. A freeze that lands there, with an export behind it, must still stop the write."""
    c = daemon(tmp_path, DS_TENANT_MAX_MB="50")
    real = Engine.check_tenant

    def freezing(self, ns, incoming=None):
        real(self, ns, incoming)
        self.set_moved(ns, {"name": "t"}, True)
    monkeypatch.setattr(Engine, "check_tenant", freezing)
    moved(c.post(url("/sql"), headers=ROOT, json={"statement": "INSERT INTO t VALUES (1)"}))
    monkeypatch.undo()
    assert c.post(url("/sql"), headers=ROOT, json={"statement": "SELECT count(*) FROM t"}).json()["rows"] == [[0]]


@pytest.mark.parametrize("route", ["run", "check"])
def test_a_plan_queued_behind_other_work_cannot_pass_a_freeze(tmp_path, monkeypatch, route):
    c = daemon(tmp_path)
    made = plan(c, "p", approved=True)
    real = Engine.plan

    def freezing(self, ns, plan_id):
        found = real(self, ns, plan_id)
        self.set_moved(ns, {"name": "t"}, True)   # the freeze lands between the handler's check and the queue
        return found
    monkeypatch.setattr(Engine, "plan", freezing)
    moved(c.post(url(f"/plans/{made['id']}/{route}"), headers=ROOT))
    monkeypatch.undo()
    assert c.get(url("/kv/p"), headers=ROOT).status_code == 404
