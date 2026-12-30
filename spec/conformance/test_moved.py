"""CONTRACT "Moved". A namespace the owner is leaving freezes: every write answers 410 moved, and every way to copy or to remove access stays open."""
import pytest
from conftest import NS, PUBLIC_HOST, base_manifest, body, client, expect, mint, new_path, refused, token_for
from test_export import members
from test_plans import approve, propose, run
from test_security import GOOD, code_from, human, preflight

KEYS = {"error", "message", "hint"}


def freeze(n):
    return n.http.post(n.url("/moved"))


def thaw(n):
    return n.http.delete(n.url("/moved"))


def is_moved(n):
    return body(n.inspect())["moved"]


def moved(resp):
    """A 410 that leaks nothing: the three keys, a hint about settings, and no place to go (a location from the store being left would send a token to whoever it names)."""
    data = refused(resp, 410, "moved")
    assert set(data) == KEYS, data
    assert "settings" in data["hint"].lower(), data
    for text in data.values():
        assert "http" not in text.lower() and PUBLIC_HOST not in text and "://" not in text, data
    return data


def step(key):
    return [{"kv": "put", "key": key, "value": "1"}]


def agent_of(n):
    return n.as_token(token_for(n.path, ["maintain"], kind="agent", name="mover"))


def test_a_namespace_is_free_until_it_is_set_and_free_again_when_cleared(ns):
    assert is_moved(ns) is False
    assert body(freeze(ns)) == {"ns": ns.path, "moved": True}
    assert is_moved(ns) is True
    expect(freeze(ns), 200)            # setting a set state is a success, and not a second change
    assert body(thaw(ns)) == {"ns": ns.path, "moved": False}
    assert is_moved(ns) is False
    expect(thaw(ns), 200)              # so is clearing a clear one
    expect(ns.put("items", "a", {"x": 1}), 200)


def test_a_namespace_that_is_not_initialized_cannot_be_set_or_cleared(blank):
    refused(freeze(blank), 404, "not_initialized")
    refused(thaw(blank), 404, "not_initialized")


def test_only_an_admin_may_set_or_clear_it(ns):
    for rights in (["write"], ["maintain"], ["read"]):
        other = ns.as_token(token_for(ns.path, rights))
        refused(freeze(other), 403)
        refused(thaw(other), 403)
    refused(client(None).post(ns.url("/moved")), 401)
    refused(client(None).delete(ns.url("/moved")), 401)
    assert is_moved(ns) is False
    writer = ns.as_token(token_for(ns.path, ["write"]))   # a frozen namespace issues no grants
    expect(freeze(ns), 200)
    refused(thaw(writer), 403)
    assert is_moved(ns) is True


def test_moving_a_namespace_leaves_the_others_alone(ns):
    other = NS(new_path(ns.app))
    expect(other.init(base_manifest(other.app)), 200)
    expect(freeze(ns), 200)
    assert is_moved(ns) is True and is_moved(other) is False
    expect(other.put("items", "a", {}), 200)
    moved(ns.put("items", "a", {}))


def test_both_moves_are_in_the_audit_record(ns):
    expect(freeze(ns), 200)
    expect(thaw(ns), 200)
    ops = [i["op"] for i in body(ns.http.get(ns.url("/audit")))["items"]]
    assert ops.count("ns.moved") == 1 and ops.count("ns.unmoved") == 1, ops


@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
@pytest.mark.signin
def test_each_write_route_answers_410_moved(sql_ns):
    n = sql_ns
    expect(n.put("items", "a", {"x": 1}), 200)
    expect(n.put("items", "gone", {"x": 1}), 200)
    expect(n.http.put(n.kv("k"), json={"value": "v"}), 200)
    expect(n.put_blob("pics/a.png", b"png"), 200)
    archive = expect(n.http.get(n.url("/export")), 200).content
    agent = agent_of(n)
    runnable, waiting, done = (body(propose(agent, step(k))) for k in ("run", "wait", "done"))
    expect(approve(n, runnable), 200)
    expect(approve(n, done), 200)
    expect(run(agent, done), 200)
    code_for_redeem, _ = code_from(human().post("/connect/approve", json={"app": n.app, "ns": n.path, "rights": ["read"], "return": GOOD + "/app"}))
    invite = body(client().post("/invites", json={"ns": n.path, "rights": ["read"], "max_uses": 1}))
    owner = human()
    expect(freeze(n), 200)

    moved(n.init(base_manifest(n.app, sql=True)))
    moved(n.http.post(n.url("/import"), content=archive))
    moved(n.http.post(n.url("/migrate"), json=base_manifest(n.app, schema=2, sql=True)))
    moved(n.put("items", "b", {"x": 1}))
    moved(n.patch("items", "a", {"x": 2}))
    moved(n.delete("items", "gone"))
    moved(n.http.put(n.kv("k"), json={"value": "w"}))
    moved(n.http.delete(n.kv("k")))
    moved(n.put_blob("pics/b.png", b"png"))
    moved(n.http.delete(n.blob("pics/a.png")))
    for statement in ("INSERT INTO t VALUES (2, 'two')", "UPDATE t SET label = 'x'", "DELETE FROM t", "DROP TABLE t", "CREATE TABLE u (id INTEGER)"):
        moved(n.sql(statement))
    moved(propose(agent, step("new")))
    moved(agent.http.post(agent.url(f"/plans/{runnable['id']}/check")))
    moved(run(agent, runnable))
    moved(approve(n, waiting))
    moved(owner.post(n.url(f"/plans/{done['id']}/rollback"), json={"sha256": done["sha256"]}))
    moved(client().post("/grants", json={"ns": n.path, "principal": {"kind": "device", "name": "late"}, "rights": ["read"]}))
    moved(client().post("/invites", json={"ns": n.path, "rights": ["read"], "max_uses": 1}))
    moved(client(None).post(f"/invites/{invite['code']}/redeem", json={"principal": {"name": "guest"}}))
    moved(owner.post("/connect/approve", json={"app": n.app, "ns": n.path, "rights": ["read"], "return": GOOD + "/app"}))
    moved(client(None).post("/connect/redeem", json={"code": code_for_redeem}, headers={"Origin": GOOD}))

    # Nothing above changed anything.
    expect(thaw(n), 200)
    assert body(n.get("items", "a"))["body"] == {"x": 1} and body(n.get("items", "gone"))["version"] == 1
    assert body(n.http.get(n.kv("k")))["value"] == "v"
    assert body(n.sql("SELECT count(*) FROM t"))["rows"] == [[1]]
    assert body(n.http.get(n.url(f"/plans/{waiting['id']}")))["status"] == "proposed"
    assert body(n.http.get(n.url(f"/plans/{runnable['id']}")))["status"] == "approved"
    # The invite and the code were not used up by a refused redeem.
    expect(client(None).post(f"/invites/{invite['code']}/redeem", json={"principal": {"name": "guest"}}), 200)
    expect(client(None).post("/connect/redeem", json={"code": code_for_redeem}, headers={"Origin": GOOD}), 200)


def test_a_refusal_to_a_reader_is_still_403_and_not_410(ns):
    """A token without write must learn nothing about a move it cannot act on."""
    reader = ns.as_token(token_for(ns.path, ["read"]))
    expect(freeze(ns), 200)
    refused(reader.put("items", "a", {}), 403)


@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
@pytest.mark.signin
def test_every_read_stays_open(sql_ns):
    n = sql_ns
    expect(n.put("items", "a", {"x": 1}), 200)
    expect(n.http.put(n.kv("k"), json={"value": "v"}), 200)
    expect(n.put_blob("pics/a.png", b"png"), 200)
    agent = agent_of(n)
    plan = body(propose(agent, step("p")))
    expect(approve(n, plan), 200)
    expect(run(agent, plan), 200)
    expect(freeze(n), 200)
    expect(n.manifest(), 200)
    assert body(n.inspect())["moved"] is True
    assert body(n.get("items", "a"))["body"] == {"x": 1}
    expect(n.list("items"), 200)
    assert body(n.http.get(n.kv("k")))["value"] == "v"
    expect(n.http.get(n.url("/kv")), 200)
    expect(n.http.get(n.blob("pics/a.png")), 200)
    expect(n.http.get(n.url("/blobs")), 200)
    assert body(n.sql("SELECT count(*) FROM t"))["rows"] == [[1]]
    expect(n.http.get(n.url("/sql/tables")), 200)
    expect(n.http.get(n.url("/sql/tables/t.parquet")), 200)
    expect(n.http.get(n.url("/audit")), 200)
    expect(n.http.get(n.url("/plans")), 200)
    expect(n.http.get(n.url(f"/plans/{plan['id']}")), 200)
    expect(n.http.get(n.url(f"/plans/{plan['id']}/snapshot")), 200)
    expect(client(None).get("/connect", params={"app": n.app, "return": GOOD + "/app"}), 200)


def test_a_read_only_sql_query_cannot_write_while_moved(sql_ns):
    """A SELECT can have effects (nextval), and a write grant would run it on a connection that may write."""
    n = sql_ns
    expect(n.sql("CREATE SEQUENCE s"), 200)
    expect(freeze(n), 200)
    assert n.sql("SELECT nextval('s')").status_code in (400, 403, 422)
    expect(n.sql("SELECT 1"), 200)
    expect(thaw(n), 200)
    assert body(n.sql("SELECT nextval('s')"))["rows"] == [[1]], "the sequence did not move while the namespace was frozen"


def test_a_moved_namespace_can_be_exported_and_the_copy_is_not_frozen(ns):
    expect(ns.put("items", "a", {"x": 1}), 200)
    expect(freeze(ns), 200)
    archive = expect(ns.http.get(ns.url("/export")), 200).content
    assert not [name for name in members(ns.http.get(ns.url("/export"))) if "moved" in name], "an export carries no state of the store it left"
    copy = NS(new_path(ns.app))
    expect(copy.http.post(copy.url("/import"), content=archive), 200)
    assert body(copy.inspect())["moved"] is False
    expect(copy.put("items", "b", {"x": 2}), 200)
    assert body(copy.get("items", "a"))["body"] == {"x": 1}


def test_revoking_a_grant_works_while_moved(ns):
    """A freeze must not stop a person taking access away."""
    made = body(mint(ns.path, ["write"]))
    holder = ns.as_token(made["token"])
    expect(holder.put("items", "a", {}), 200)
    expect(freeze(ns), 200)
    assert body(client().delete(f"/grants/{made['id']}"))["revoked"] is True
    refused(holder.get("items", "a"), 401)
    expect(client().get("/grants", params={"ns": ns.path}), 200)


@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
def test_clearing_the_state_restores_every_write(ns):
    expect(freeze(ns), 200)
    moved(ns.put("items", "a", {}))
    expect(thaw(ns), 200)
    expect(ns.put("items", "a", {}), 200)
    expect(ns.patch("items", "a", {"y": 1}), 200)
    expect(ns.http.put(ns.kv("k"), json={"value": "v"}), 200)
    expect(ns.put_blob("pics/a.png", b"png"), 200)
    expect(ns.delete("items", "a"), 200)
    expect(mint(ns.path, ["read"]), 200)


def test_a_grant_or_invite_for_a_node_above_a_moved_namespace_is_issued_and_its_writes_answer_410(ns):
    """Only a target that is itself moved is refused. A wider token is still issued, and the freeze stops what it writes here."""
    node = ns.path.rsplit("/", 1)[0]
    expect(freeze(ns), 200)
    wide = body(client().post("/grants", json={"ns": node, "principal": {"kind": "device", "name": "wide"}, "rights": ["write"]}))
    expect(client().post("/invites", json={"ns": node, "rights": ["read"], "max_uses": 1}), 200)
    moved(ns.as_token(wide["token"]).put("items", "a", {}))


def test_the_moved_routes_send_no_cors_headers(ns):
    """They are admin routes, and admin routes are not for a page (docs/guides/security-model.md)."""
    expect(mint(ns.path, ["write"], kind="human", origins=[GOOD]), 200)
    assert preflight(ns.doc("items", "a"), GOOD).headers.get("access-control-allow-origin") == GOOD, \
        "control: the data route must answer, or silence below proves nothing"
    assert "access-control-allow-origin" not in preflight(ns.url("/moved"), GOOD).headers
