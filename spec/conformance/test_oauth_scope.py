"""Grants with several scope entries (CONTRACT §12 Scopes, §6). One grant may hold several (ns, rights) entries, given as an OAuth scope
such as `a/b/c:write d/e/f:read`. A request is allowed when one entry covers its namespace with the right it needs, and the rights of one
entry never reach the namespace of another. Each item follows the POST /grants rules, and one bad item makes no grant at all."""
import uuid
from datetime import datetime, timezone
import pytest
from conftest import NS, PROVIDER, base_manifest, body, client, expect, mint, new_path, refused
from test_plans import maintainer, propose, upgraded

DAY = 86400


def scoped(scope, kind="device", token=None, **extra):
    """POST /grants with scope in place of ns and rights."""
    payload = {"scope": scope, "principal": {"kind": kind, "name": f"p-{uuid.uuid4().hex[:8]}"}, **extra}
    return (client(token) if token else client()).post("/grants", json=payload)


def token_of(resp):
    return resp.json().get("token", "no-token-issued") if resp.status_code == 200 else "no-token-issued"


def ready(path=None):
    n = NS(path or new_path())
    expect(n.init(base_manifest(n.app)), 200)
    return n


def grant_ids():
    """Every live grant in the store, as the root admin lists it."""
    return {item["id"] for item in body(client().get("/grants"))["items"]}


def test_one_grant_covers_two_namespaces(ns):
    other, outside = ready(), ready()
    expect(other.put("items", "x", {"v": 1}), 200)
    token = token_of(scoped(f"{ns.path}:write {other.path}:read"))
    a, b, c = ns.as_token(token), other.as_token(token), outside.as_token(token)
    expect(a.put("items", "mine", {"v": 1}), 200)
    assert body(a.get("items", "mine"))["body"] == {"v": 1}
    assert body(b.get("items", "x"))["body"] == {"v": 1}
    refused(b.put("items", "y", {"v": 2}), 403, "forbidden")   # the write right of the first entry does not reach the second
    refused(b.delete("items", "x", 1), 403, "forbidden")
    refused(c.get("items", "x"), 403, "forbidden")             # no entry covers a third namespace
    refused(a.http.get(a.url("/audit")), 403, "forbidden")
    expect(other.get("items", "y"), 404)


def test_whoami_lists_every_entry(ns):
    other = ready()
    token = token_of(scoped(f"{ns.path}:write {other.path}:read"))
    me = body(client(token).get("/whoami"))
    assert isinstance(me["grants"], list), me
    assert sorted((g["ns"], tuple(g["rights"])) for g in me["grants"]) == sorted(
        [(ns.path, ("read", "write")), (other.path, ("read",))]), me


def test_the_namespace_list_gives_each_namespace_its_own_rights(ns):
    other = ready()
    token = token_of(scoped(f"{ns.path}:write {other.path}:read"))
    items = {item["ns"]: item["rights"] for item in body(client(token).get("/ns"))["items"]}
    assert items == {ns.path: ["read", "write"], other.path: ["read"]}, items


def test_scope_past_the_issuers_coverage_makes_no_grant():
    """Review Focus 4: one item outside the issuer's coverage refuses the whole scope with 400 invalid_scope. No grant is made, not even
    for the items the issuer does cover, whichever order the items come in."""
    mine, theirs = f"{PROVIDER}/app-{uuid.uuid4().hex[:10]}", f"{PROVIDER}/app-{uuid.uuid4().hex[:10]}"
    issuer = token_of(mint(mine, ["admin"], kind="human"))
    expect(client(issuer).get("/grants", params={"ns": mine}), 200)
    before, issued_before = grant_ids(), body(client(issuer).get("/grants", params={"ns": mine}))["items"]
    inside, outside = f"{mine}/i-one:write", f"{theirs}/i-two:read"
    for scope in (f"{inside} {outside}", f"{outside} {inside}", f"{inside} {mine}/i-three:read {theirs}:admin"):
        resp = scoped(scope, token=issuer)
        data = refused(resp, 400, "invalid_scope")
        assert "token" not in data, data
    assert grant_ids() == before, "no grant was made, not a partial one"
    assert body(client(issuer).get("/grants", params={"ns": mine}))["items"] == issued_before
    expect(scoped(inside, token=issuer), 200)   # the issuer may grant what it covers


@pytest.mark.parametrize("bad", [
    pytest.param("{parent}:maintain", id="maintain-on-an-ancestor"),
    pytest.param("{path}:root", id="unknown-right"),
    pytest.param("Bad/NS!:read", id="bad-namespace"),
])
def test_an_item_that_breaks_a_grant_rule_makes_no_grant(ns, bad):
    """§6a: a maintain item covers one instance. A bad item refuses the whole scope, the good item with it."""
    before = grant_ids()
    item = bad.format(parent=ns.path.rsplit("/", 1)[0], path=ns.path)
    refused(scoped(f"{ns.path}:read {item}"), 400, "invalid_scope")
    assert grant_ids() == before


def test_an_agent_scope_holds_no_admin(ns):
    """§6: an agent holds no admin, on any item."""
    other = ready()
    before = grant_ids()
    refused(scoped(f"{ns.path}:write {other.path}:admin", kind="agent"), 400, "invalid_scope")
    assert grant_ids() == before
    expect(scoped(f"{ns.path}:write {other.path}:maintain", kind="agent"), 200)


@pytest.mark.parametrize("extra", ["ns", "rights", "both", "collections"])
def test_scope_replaces_ns_and_rights_and_takes_no_collections(ns, extra):
    """Sending scope with ns or rights is 422, because the two forms could disagree. A collections grant stays single-namespace."""
    fields = {"ns": {"ns": ns.path}, "rights": {"rights": ["read"]}, "both": {"ns": ns.path, "rights": ["read"]},
              "collections": {"collections": {"items": ["read"]}}}[extra]
    before = grant_ids()
    expect(scoped(f"{ns.path}:read", **fields), 422)
    assert grant_ids() == before


def test_a_maintain_entry_keeps_the_seven_day_life(ns):
    """§6: a grant whose entry holds maintain without admin lasts 7 days, even when another entry holds admin."""
    other = ready()
    reply = body(scoped(f"{other.path}:admin {ns.path}:maintain"))
    assert reply["expires"] is not None, "an admin entry does not lift the maintain entry's capped life"
    life = (datetime.fromisoformat(reply["expires"].replace("Z", "+00:00")) - datetime.now(timezone.utc)).total_seconds()
    assert abs(life - 7 * DAY) < 120, reply
    expect(scoped(f"{other.path}:admin {ns.path}:maintain", expires="2099-01-01T00:00:00Z"), 422)


def test_a_maintain_entry_does_not_borrow_admin_from_another(ns):
    """Only the proposer, an admin of that namespace or a person may check a plan. Admin on another entry does not count."""
    other = ready()
    plan = body(propose(maintainer(ns), [], manifest=upgraded(ns)))
    token = token_of(scoped(f"{other.path}:admin {ns.path}:maintain"))
    expect(client(token).get("/whoami"), 200)
    refused(ns.as_token(token).http.post(ns.url(f"/plans/{plan['id']}/check")), 403, "forbidden")


def test_a_read_entry_stays_read_only_in_sql(sql_ns):
    """A SELECT can have effects. The write right of another entry must not lift the read-only barrier on this one."""
    other = ready()
    expect(sql_ns.http.post(sql_ns.url("/sql"), json={"statement": "CREATE SEQUENCE s", "params": []}), 200)
    reader = sql_ns.as_token(token_of(scoped(f"{other.path}:write {sql_ns.path}:read")))
    assert body(reader.sql("SELECT count(*) FROM t"))["rows"] == [[1]]
    assert reader.sql("SELECT nextval('s')").status_code != 200
    assert body(sql_ns.sql("SELECT nextval('s')"))["rows"] == [[1]], "the reader's attempt must not advance the sequence"


def test_an_admin_of_one_entry_lists_and_revokes_only_through_that_entry():
    """GET /grants on a node shows the entries under it, and names no namespace of another owner. An admin of any entry may revoke the
    grant, so an owner can cut off a token that reaches their data. An admin of no entry may not."""
    a, b, z = (f"{PROVIDER}/app-{uuid.uuid4().hex[:10]}" for _ in range(3))
    reply = body(scoped(f"{a}/one:write {b}/two:read"))
    b_admin, z_admin = token_of(mint(b, ["admin"], kind="human")), token_of(mint(z, ["admin"], kind="human"))
    listed = [item for item in body(client(b_admin).get("/grants", params={"ns": b}))["items"] if item["id"] == reply["id"]]
    assert len(listed) == 1 and listed[0]["ns"] == f"{b}/two" and listed[0]["rights"] == ["read"], listed
    assert a not in str(listed), "the listing names no namespace outside the node"
    refused(client(z_admin).delete(f"/grants/{reply['id']}"), 403, "forbidden")
    expect(client(reply["token"]).get("/whoami"), 200)
    assert body(client(b_admin).delete(f"/grants/{reply['id']}"))["revoked"] is True
    refused(client(reply["token"]).get("/whoami"), 401, "unauthenticated")


def test_a_single_namespace_grant_keeps_its_shape(ns):
    """ns and rights still work as before, and a one-item scope makes the same grant."""
    one = body(mint(ns.path, ["read", "write"]))
    two = body(scoped(f"{ns.path}:write {ns.path}:read"))
    for reply in (one, two):
        me = body(client(reply["token"]).get("/whoami"))
        assert me["grants"] == [{"ns": ns.path, "rights": ["read", "write"]}], me
        assert reply["connection_string"].endswith("/" + ns.path)
    items = {item["id"]: item for item in body(client().get("/grants", params={"ns": ns.path}))["items"]}
    assert items[one["id"]]["ns"] == items[two["id"]]["ns"] == ns.path
    assert items[one["id"]]["rights"] == items[two["id"]]["rights"] == ["read", "write"]


def test_a_preflight_reaches_every_entry(ns):
    """§0: an origin is known for /ns/{ns}/… when a grant covering {ns} lists it. The second entry counts, and an uncovered sibling does not."""
    other, sibling = ready(), ready()
    origin = f"https://scope-{uuid.uuid4().hex[:8]}.example"
    expect(scoped(f"{ns.path}:write {other.path}:read", origins=[origin]), 200)

    def preflight(n):
        return client(None).options(n.url("/docs/items/x"), headers={"Origin": origin, "Access-Control-Request-Method": "GET"})

    for n in (ns, other):
        resp = preflight(n)
        assert resp.status_code == 204 and resp.headers.get("access-control-allow-origin") == origin, (n.path, resp.status_code)
    resp = preflight(sibling)
    assert resp.status_code != 204 and "access-control-allow-origin" not in resp.headers


def test_a_repeated_item_makes_no_grant(ns):
    """The same item twice is a mistake in the request, so the scope is refused. Two rights on one namespace are one entry."""
    before = grant_ids()
    refused(scoped(f"{ns.path}:read {ns.path}:read"), 400, "invalid_scope")
    assert grant_ids() == before
    me = body(client(token_of(scoped(f"{ns.path}:read {ns.path}:write"))).get("/whoami"))
    assert me["grants"] == [{"ns": ns.path, "rights": ["read", "write"]}], me


def test_the_first_entry_is_the_first_item_of_the_request():
    """§12: connection_string names the first item of the scope as sent, not the first in sorted order. /whoami keeps that order."""
    late, early = f"{PROVIDER}/z-{uuid.uuid4().hex[:8]}/one", f"{PROVIDER}/a-{uuid.uuid4().hex[:8]}/one"
    reply = body(scoped(f"{late}:write {early}:read"))
    assert reply["connection_string"].endswith("/" + late), reply["connection_string"]
    assert [g["ns"] for g in body(client(reply["token"]).get("/whoami"))["grants"]] == [late, early]
