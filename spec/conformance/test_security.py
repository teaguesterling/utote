"""docs/guides/security-model.md. The app and the browser's other tabs are untrusted, so the server checks before it acts."""
import json
from urllib.parse import urlsplit
import httpx, pytest
from conftest import BASE, HUMAN, NS, base_manifest, body, client, expect, mint, new_path, refused, token_for

GOOD, EVIL = "https://app.example", "https://evil.example"


def bound(ns, origins, rights=("write",), kind="human"):
    return ns.as_token(body(mint(ns.path, list(rights), kind=kind, origins=origins))["token"])


def as_origin(n, origin, method="GET", col="items", key="a", **kw):
    return n.http.request(method, n.doc(col, key), headers={"Origin": origin}, **kw)


# --- origins ---

def test_refused_origin_has_no_effect(ns):
    """CORS would only hide the reply. The write must not happen."""
    holder = bound(ns, [GOOD])
    refused(as_origin(holder, EVIL, "PUT", json={"x": 1}), 403, "origin_refused")
    refused(ns.get("items", "a"), 404, "not_found")


def test_listed_origin_works_and_gets_cors(ns):
    holder = bound(ns, [GOOD])
    resp = expect(as_origin(holder, GOOD, "PUT", json={"x": 1}), 200)
    assert resp.headers["access-control-allow-origin"] == GOOD
    assert "origin" in resp.headers["vary"].lower()
    assert "access-control-allow-credentials" not in resp.headers


def test_null_origin_is_always_refused(ns):
    """Every sandboxed frame and file:// page shares the null origin."""
    refused(as_origin(bound(ns, [GOOD]), "null"), 403, "origin_refused")
    refused(as_origin(bound(ns, "first-use"), "null"), 403, "origin_refused")


def test_agent_and_device_grants_refuse_browsers_by_default(ns):
    for kind in ("agent", "device"):
        holder = ns.as_token(token_for(ns.path, ["read"], kind=kind))
        expect(holder.inspect(), 200)
        refused(holder.http.get(holder.url("/inspect"), headers={"Origin": GOOD}), 403, "origin_refused")


def test_human_grant_binds_to_its_first_origin(ns):
    grant = body(mint(ns.path, ["write"], kind="human"))
    assert grant["origins"] == "first-use"
    holder = ns.as_token(grant["token"])
    expect(as_origin(holder, GOOD, "PUT", json={}), 200)
    refused(as_origin(holder, EVIL), 403, "origin_refused")
    expect(as_origin(holder, GOOD), 200)
    item = [i for i in body(client().get("/grants", params={"ns": ns.path}))["items"] if i["id"] == grant["id"]][0]
    assert item["origins"] == [GOOD], "the grant list shows the binding"


def test_no_origin_header_is_allowed(ns):
    """Same-origin GET omits the header. curl can forge it, so refusing its absence adds nothing."""
    expect(bound(ns, [GOOD]).inspect(), 200)


def preflight(path, origin):
    return client(None).options(path, headers={
        "Origin": origin, "Access-Control-Request-Method": "PUT",
        "Access-Control-Request-Headers": "authorization,content-type,if-version"})


def test_preflight_reflects_only_known_origins_and_never_a_wildcard(ns):
    expect(mint(ns.path, ["write"], kind="human", origins=[GOOD]), 200)
    ok = preflight(ns.doc("items", "a"), GOOD)
    assert ok.headers.get("access-control-allow-origin") == GOOD
    allowed = ok.headers.get("access-control-allow-headers", "").lower()
    assert all(h in allowed for h in ("authorization", "content-type", "if-version"))
    assert "etag" in as_origin(bound(ns, [GOOD]), GOOD).headers.get("access-control-expose-headers", "").lower()
    bad = preflight(ns.doc("items", "a"), EVIL)
    assert "access-control-allow-origin" not in bad.headers


@pytest.mark.signin
def test_sensitive_routes_send_no_cors(ns):
    expect(mint(ns.path, ["write"], kind="human", origins=[GOOD]), 200)
    assert preflight(ns.doc("items", "a"), GOOD).headers.get("access-control-allow-origin") == GOOD, \
        "control: the data route must answer, or silence below proves nothing"
    # POST /invites answers an origin that a grant holding invite or admin lists (tests/test_invite_right.py). Other suite tests mint
    # admin grants on GOOD, so /invites is not in this list: its redeem route stands in, and it must stay silent.
    for path in ("/grants", "/invites/x/redeem", "/connect/approve", f"{ns.url('/plans/x/approve')}"):
        assert "access-control-allow-origin" not in preflight(path, GOOD).headers, path


# --- host, tokens, expiry ---

def test_unknown_host_is_refused(ns):
    """DNS rebinding sends the victim's browser here under the attacker's name."""
    data = body(client().get("/whoami", headers={"Host": "evil.example"}), 403)
    assert data["error"] == "bad_host"


def test_tokens_have_a_scannable_prefix(ns):
    assert body(mint(ns.path, ["read"]))["token"].startswith("ds_")


def test_default_expiry_by_class(ns):
    assert body(mint(ns.path, ["read"]))["expires"]
    assert body(mint(ns.path, ["write"]))["expires"]
    assert body(mint(ns.path, ["maintain"]))["expires"]
    assert body(mint(ns.path, ["admin"]))["expires"] is None


# --- connect ---

def human(extra=None, path_origin=True):
    c = client(None)
    c.headers.update({**HUMAN, **(extra or {})})
    return c


def approve(ns, ret=GOOD + "/app", client_=None, rights=("read", "write")):
    return (client_ or human()).post("/connect/approve", json={"app": ns.app, "ns": ns.path, "rights": list(rights), "return": ret})


def code_from(resp):
    redirect = resp.json().get("redirect", "") if resp.status_code == 200 else ""
    return urlsplit(redirect).fragment.removeprefix("code="), redirect


@pytest.mark.signin
def test_connect_needs_a_human(ns):
    """Network position is not sign-in. This is the hole that any-origin CORS would have opened."""
    refused(client(None).post("/connect/approve", json={"app": ns.app, "ns": ns.path, "rights": ["read"], "return": GOOD}), 403)
    refused(client().post("/connect/approve", json={"app": ns.app, "ns": ns.path, "rights": ["read"], "return": GOOD}), 403)


@pytest.mark.signin
def test_connect_refuses_a_cross_site_request(ns):
    refused(approve(ns, client_=human({"Sec-Fetch-Site": "cross-site"})), 403)


@pytest.mark.signin
def test_redirect_carries_a_code_and_never_a_token(ns):
    resp = expect(approve(ns), 200)
    code, redirect = code_from(resp)
    assert code and redirect.startswith(GOOD + "/app#code=")
    assert "ds_" not in redirect and "ds://" not in redirect


@pytest.mark.signin
def test_code_redeems_once_from_its_origin_and_binds_the_grant(ns):
    code, _ = code_from(approve(ns))
    anon = client(None)
    refused(anon.post("/connect/redeem", json={"code": code}, headers={"Origin": EVIL}), 403, "origin_refused")
    resp = expect(anon.post("/connect/redeem", json={"code": code}, headers={"Origin": GOOD}), 200)
    assert resp.headers.get("access-control-allow-origin") == GOOD
    grant = resp.json()
    assert grant["token"].startswith("ds_") and grant["ns"] == ns.path
    holder = ns.as_token(grant["token"])
    expect(as_origin(holder, GOOD, "PUT", json={}), 200)
    refused(as_origin(holder, EVIL), 403, "origin_refused")
    refused(anon.post("/connect/redeem", json={"code": code}, headers={"Origin": GOOD}), 410, "code_used")


# --- plans ---

STEP = ["ALTER TABLE t ADD COLUMN extra INTEGER"]


def propose(n, statements=None, base=1, **extra):
    return n.http.post(n.url("/plans"), json={"intent": "add a column", "steps": [{"sql": s} for s in (statements or STEP)], "base_schema": base, **extra})


@pytest.fixture
def agent(sql_ns):
    return sql_ns.as_token(token_for(sql_ns.path, ["maintain"], kind="agent", name="migrator"))


def approved(sql_ns, agent):
    plan = body(propose(agent))
    expect(human().post(sql_ns.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]}), 200)
    return plan


def columns(ns):
    return [c["name"] for c in body(ns.sql("SELECT * FROM t"))["columns"]]


def test_maintain_token_reads_and_nothing_else(sql_ns, agent):
    expect(agent.inspect(), 200)
    expect(agent.sql("SELECT count(*) FROM t"), 200)
    for stmt in (STEP[0], "INSERT INTO t VALUES (2, 'x')", "DROP TABLE t"):
        refused(agent.sql(stmt), 403)
    refused(agent.put("items", "a", {}), 403)
    refused(agent.http.post("/grants", json={"ns": sql_ns.path, "principal": {"kind": "agent", "name": "x"}, "rights": ["read"]}), 403)


def test_plan_echoes_exact_statements_and_classifies_them(sql_ns, agent):
    """The approver reads this, so it must be the statements themselves, not a summary."""
    plan = body(propose(agent))
    assert plan["status"] == "proposed" and plan["sha256"] and plan["classified"]
    got = body(sql_ns.http.get(sql_ns.url(f"/plans/{plan['id']}")))
    assert got["steps"] == [{"sql": STEP[0]}] and got["sha256"] == plan["sha256"] and got["proposed_by"] == "migrator"


def test_plan_refuses_statements_refused_for_every_right(agent):
    for stmt in ("COPY t TO '/tmp/x.csv'", "ATTACH '/tmp/x.db' AS x", "INSTALL httpfs", "SET threads=1"):
        assert stmt in refused(propose(agent, [stmt]), 422)["message"]


def test_unapproved_plan_does_not_run(sql_ns, agent):
    plan = body(propose(agent))
    refused(agent.http.post(agent.url(f"/plans/{plan['id']}/run")), 409, "not_approved")
    assert "extra" not in columns(sql_ns)


def test_no_token_can_approve_a_plan(sql_ns, agent):
    """A stolen admin token, or an injected agent holding one, must not approve its own plan."""
    plan = body(propose(agent))
    for who in (agent, sql_ns):
        refused(who.http.post(sql_ns.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]}), 403, "human_required")


def test_approval_binds_to_the_hash(sql_ns, agent):
    plan = body(propose(agent))
    refused(human().post(sql_ns.url(f"/plans/{plan['id']}/approve"), json={"sha256": "0" * 64}), 409, "plan_hash_mismatch")


def test_approval_refuses_a_cross_site_request(sql_ns, agent):
    plan = body(propose(agent))
    h = human({"Sec-Fetch-Site": "cross-site"})
    refused(h.post(sql_ns.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]}), 403)


def test_approved_plan_runs_once_and_the_token_can_check_the_result(sql_ns, agent):
    plan = approved(sql_ns, agent)
    assert body(agent.http.post(agent.url(f"/plans/{plan['id']}/run")))["status"] == "done"
    assert "extra" in columns(sql_ns)
    assert "extra" in columns(agent), "the agent that ran a migration must be able to verify it"
    refused(sql_ns.http.post(sql_ns.url(f"/plans/{plan['id']}/run")), 410, "plan_used")
    got = body(sql_ns.http.get(sql_ns.url(f"/plans/{plan['id']}")))
    assert got["status"] == "done" and got["approved_by"]


def test_stale_plan_is_refused(sql_ns, agent):
    """Approval covered a schema that no longer exists."""
    plan = approved(sql_ns, agent)
    m = base_manifest(sql_ns.app, schema=2, sql=True)
    m["migrations"] = [{"from": 1, "to": 2, "sql": ["migrate/2.sql"]}]
    m["files"]["migrate/2.sql"] = "CREATE TABLE z (a INTEGER)"
    expect(sql_ns.http.post(sql_ns.url("/migrate"), json=m), 200)
    refused(agent.http.post(agent.url(f"/plans/{plan['id']}/run")), 409, "schema_mismatch")
    assert "extra" not in columns(sql_ns)


def test_failed_plan_rolls_back_and_needs_new_approval(sql_ns, agent):
    plan = body(propose(agent, [STEP[0], "ALTER TABLE absent ADD COLUMN y INTEGER"]))
    expect(human().post(sql_ns.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]}), 200)
    refused(agent.http.post(agent.url(f"/plans/{plan['id']}/run")), 422)
    assert "extra" not in columns(sql_ns)
    assert body(sql_ns.http.get(sql_ns.url(f"/plans/{plan['id']}")))["status"] == "failed"
    expect(agent.inspect(), 200)
    refused(agent.http.post(agent.url(f"/plans/{plan['id']}/run")), 410, "plan_used")


def test_plan_manifest_sets_the_schema(sql_ns, agent):
    m = base_manifest(sql_ns.app, schema=2, sql=True)
    plan = body(propose(agent, manifest=m))
    expect(human().post(sql_ns.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]}), 200)
    assert body(agent.http.post(agent.url(f"/plans/{plan['id']}/run")))["schema"] == 2
    assert body(sql_ns.manifest())["schema"] == 2


def test_snapshot_needs_admin_and_holds_the_data(sql_ns, agent):
    plan = approved(sql_ns, agent)
    reader = sql_ns.as_token(token_for(sql_ns.path, ["read"]))
    expect(agent.http.post(agent.url(f"/plans/{plan['id']}/run")), 200)
    url = sql_ns.url(f"/plans/{plan['id']}/snapshot")
    refused(reader.http.get(url), 403)
    target = NS(new_path(sql_ns.app))
    expect(target.http.post(target.url("/import"), content=expect(sql_ns.http.get(url), 200).content), 200)
    assert "extra" not in columns(target), "the snapshot predates the run"


# --- audit ---

def test_audit_records_who_and_never_the_body(ns):
    writer = ns.as_token(token_for(ns.path, ["write"], name="phone-1"))
    expect(writer.put("items", "a", {"secret": "do-not-log-me"}), 200)
    resp = ns.http.get(ns.url("/audit"))
    items = body(resp)["items"]
    assert [i for i in items if i["principal"] == "phone-1" and i["key"] == "items/a"]
    assert "do-not-log-me" not in resp.text and writer.token not in resp.text
    refused(writer.http.get(ns.url("/audit")), 403)
