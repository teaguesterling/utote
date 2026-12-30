"""A relay's `manage` right and admin-tool keys (CONTRACT §11 **The manage right**). It needs RELAY_CLI, and skips on a full provider."""
import os, re, shlex, subprocess, uuid
from datetime import datetime, timedelta, timezone
import httpx
import pytest
from conftest import BASE, base_manifest, body, client, current_profile, expect, new_path, refused, token_for, NS
from test_dpop import new_key, proof, thumbprint

CLI = os.environ.get("RELAY_CLI")
SELF = f"{httpx.URL(BASE).scheme}://{httpx.URL(BASE).netloc.decode()}"
APP = "https://app.example"


@pytest.fixture(autouse=True)
def relay_with_cli():
    if current_profile() != "relay":
        pytest.skip("relay admin tests: this provider is not a relay")
    if not CLI:
        pytest.skip("relay admin tests: set RELAY_CLI")


def cli(*args):
    return subprocess.run([*shlex.split(CLI), *args], capture_output=True, text=True, timeout=60)


def tool_code(right="manage", node="", jkt=None):
    out = cli("admin-invite", right, "Owner phone", node, *([jkt] if jkt else []))
    found = re.match(re.escape(SELF) + r"/admin#code=([^&]+)&invite=1&host=", out.stdout)
    assert out.returncode == 0 and found, f"no admin link: {out.returncode} {out.stderr[:200]}"
    return found[1]


def redeem(code, key, origin=SELF):
    headers = {"Origin": origin, **({"DPoP": proof(key, "POST", "/connect/redeem")} if key else {})}
    return client(None).post("/connect/redeem", json={"code": code}, headers=headers)


class Key:
    """A key-bound grant, used from one origin."""

    def __init__(self, reply, key, origin):
        self.token, self.key, self.origin = body(reply)["token"], key, origin

    def __call__(self, method, path, **kw):
        headers = {"Authorization": f"DPoP {self.token}", "DPoP": proof(self.key, method, path.split("?")[0], self.token),
                   "Origin": self.origin, **kw.pop("headers", {})}
        return client(None).request(method, path, headers=headers, **kw)


def enrol(right="manage", node=""):
    key = new_key()
    jkt = thumbprint(key) if right == "admin" else None   # an admin link is always bound
    return Key(redeem(tool_code(right, node, jkt), key), key, SELF)


def listed(ns=""):
    return {g["id"]: g for g in body(client().get("/grants", params={"ns": ns}))["items"]}


def grant_id(name, ns):
    found = [i for i, g in listed(ns).items() if g["principal"]["name"] == name]
    assert len(found) == 1, found
    return found[0]


def days_left(expires):
    return (datetime.strptime(expires, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc) - datetime.now(timezone.utc)) / timedelta(days=1)


def account():
    return f"a-{uuid.uuid4().hex[:10]}"


def rows():
    """The number of grant rows and of code rows."""
    out = cli("dump").stdout
    return out.count('"table":"grants","row"'), out.count('"table":"codes","row"')


def root_grant(ns, rights, **extra):
    """root makes a bearer grant. Returns the reply body."""
    return body(client().post("/grants", json={"ns": ns, "principal": {"kind": "device", "name": f"g-{uuid.uuid4().hex[:8]}"}, "rights": rights, **extra}))


def made(node, app="notes"):
    """An initialized namespace under node."""
    n = NS(f"{node}/{app}/i-{uuid.uuid4().hex[:8]}")
    body(n.init(base_manifest(app)))
    return n


def ask(ns, **extra):
    return {"ns": ns, "rights": ["write"], "return": APP + "/app", **extra}


def join(maker, ns, **extra):
    """maker invites, a new device redeems. Returns (Key of the device, its GET /grants item)."""
    name = f"d-{uuid.uuid4().hex[:8]}"
    code = body(maker("POST", "/invites", json=ask(ns, name=name, **extra)))["code"]
    key = new_key()
    device = Key(redeem(code, key, APP), key, APP)
    gid = grant_id(name, ns)
    return device, listed(ns)[gid]


# --- the admin tool's key ---

def test_a_manage_key_is_bound_alone_on_the_relays_origin_for_90_days():
    node = account()
    m = enrol(node=node)
    who = body(m("GET", "/whoami"))
    assert who["bound"] is True and who["grants"] == [{"ns": node, "rights": ["manage"]}]
    g = listed(node)[grant_id("Owner phone", node)]
    assert g["origins"] == [SELF] and g["rights"] == ["manage"] and 89 < days_left(g["expires"]) <= 90


def test_the_admin_link_spends_once_needs_a_proof_and_the_relays_origin():
    code, key = tool_code(), new_key()
    refused(redeem(code, key, APP), 403, "origin_refused")
    refused(redeem(code, None), 401, "dpop_required")
    expect(redeem(code, key), 200)
    refused(redeem(code, new_key()), 410, "code_used")


def test_the_admin_link_lasts_ten_minutes_at_most():
    code = tool_code()
    out = cli("dump")
    rows = [l for l in out.stdout.splitlines() if '"table":"codes","row"' in l]
    import hashlib, json
    row = next(json.loads(l)["row"] for l in rows if hashlib.sha256(code.encode()).hexdigest() in l)
    assert 0 < days_left(row["expires"]) <= 600 / 86400


@pytest.mark.parametrize("right", ["manage", "admin"])
def test_a_link_bound_to_a_key_refuses_another_key(right):
    mine = new_key()
    code = tool_code(right, jkt=thumbprint(mine))
    refused(redeem(code, new_key()), 401, "dpop_required")
    expect(redeem(code, mine), 200)


def test_an_admin_key_reads_documents_and_lasts_90_days():
    node = account()
    n = made(node)
    a = enrol("admin", node)
    expect(a("GET", n.url("/docs/items")), 200)
    g = listed(node)[grant_id("Owner phone", node)]
    assert g["rights"] == ["admin"] and 89 < days_left(g["expires"]) <= 90


@pytest.mark.parametrize("args", [["write", "x"], ["manage", ""], ["manage", "x", "Not A Node"], ["manage", "x", "", "short"]])
def test_the_admin_tool_refuses_a_bad_request(args):
    assert tool_code()   # control: the command exists
    assert cli("admin-invite", *args).returncode != 0


@pytest.mark.parametrize("thumb", [[], [""], ["short"], ["A" * 44], ["!" * 43]],
                         ids=["missing", "empty", "short", "long", "not-base64url"])
def test_an_admin_link_needs_a_thumbprint(thumb):
    assert tool_code("admin", jkt=thumbprint(new_key()))   # control: a good thumbprint makes a link
    before = rows()
    out = cli("admin-invite", "admin", "Owner phone", "", *thumb)
    assert out.returncode != 0 and "#code=" not in out.stdout and rows() == before


def test_the_admin_tool_adds_no_right_to_a_manage_grant():
    node = account()
    path = f"{node}/notes/home"
    enrol(node=path)
    assert cli("allow-invite", grant_id("Owner phone", path)).returncode != 0
    assert listed(path)[grant_id("Owner phone", path)]["rights"] == ["manage"]


# --- no HTTP route makes manage ---

@pytest.mark.parametrize("rights", [["manage"], ["read", "manage"], ["admin", "manage"]])
def test_no_http_route_makes_a_manage_grant_or_code(rights):
    node = account()
    ns = made(node).path
    assert enrol(node=node)   # control: the right exists
    refused(client().post("/grants", json={"ns": ns, "principal": {"kind": "device", "name": "x"}, "rights": rights}), 422)
    refused(client().post("/invites", json=ask(ns, rights=rights)), 422)


# --- the allowed calls ---

def test_manage_lists_namespaces_with_allow_plain_and_grants():
    node = account()
    n = made(node)
    m = enrol(node=node)
    items = body(m("GET", "/ns"))["items"]
    assert [(i["ns"], i["allow_plain"], i["rights"]) for i in items] == [(n.path, True, ["manage"])]
    expect(m("GET", f"/grants?ns={node}"), 200)
    expect(enrol()("GET", "/grants"), 200)


def test_manage_makes_a_new_account_and_sets_plain_data():
    node = account()
    ns = f"{node}/notes/home"
    m = enrol(node=node)
    expect(m("POST", f"/ns/{ns}/init", json=base_manifest("notes")), 200)
    assert body(m("PUT", f"/ns/{ns}/settings", json={"allow_plain": True})) == {"allow_plain": True}


def test_manage_cannot_touch_an_existing_manifest_or_the_settings_of_a_namespace_with_documents():
    node = account()
    n = made(node)
    m = enrol(node=node)
    for schema in (1, 2):
        refused(m("POST", n.url("/init"), json=base_manifest(n.app, schema=schema)), 403)
    expect(n.put("items", "a", {"x": 1}), 200)
    refused(m("PUT", n.url("/settings"), json={"allow_plain": False}), 403)
    expect(n.delete("items", "a"), 200)
    refused(m("PUT", n.url("/settings"), json={"allow_plain": False}), 403)


@pytest.mark.skipif(not os.environ.get("DS_SIGNIN_HEADER"), reason="the approve row needs the connect tests' DS_SIGNIN_HEADER")
def test_every_route_with_a_manage_key_on_the_whole_relay():
    """CISO admin item 1: only the CONTRACT §11 calls succeed. One row is one call, its body and its status."""
    node = account()
    n = made(node)
    expect(n.put("items", "a", {"x": 1}), 200)
    new = f"/ns/{account()}/notes/new"
    before = {i for i, g in listed().items() if g["ns"] == ""}
    m = enrol()
    (own,) = {i for i, g in listed().items() if g["ns"] == ""} - before
    assert 89 < days_left(listed()[own]["expires"]) <= 90
    login = f"p-{uuid.uuid4().hex[:10]}"
    assert cli("signin", login, node, "on").returncode == 0   # /connect is served only with a mapped name
    grant = {"ns": n.path, "principal": {"kind": "device", "name": "x"}}
    targets = {r: root_grant(n.path, r.split("+"))["id"] for r in ("read", "write", "maintain", "admin", "read+admin")}
    enrol(node=node + "/notes")   # another manage grant
    targets["manage"] = next(i for i, g in listed(node).items() if g["ns"] == node + "/notes")
    invite = lambda ns=n.path, rights=("read",), **extra: ("POST", "/invites", ask(ns, rights=list(rights), **extra))
    calls = [(("GET", p, None), 200) for p in ("/", "/whoami", "/ns", "/grants", f"/grants?ns={node}")]
    calls += [((method, n.url(rest), {}), 403) for method, rest in
              [("GET", "/docs/items"), ("GET", "/docs/items/a"), ("PUT", "/docs/items/b"), ("PATCH", "/docs/items/a"),
               ("DELETE", "/docs/items/a"), ("GET", "/manifest"), ("GET", "/inspect"), ("GET", "/kv/a"), ("PUT", "/kv/a"),
               ("DELETE", "/kv/a"), ("GET", "/blobs/pics/a"), ("PUT", "/blobs/pics/a"), ("DELETE", "/blobs/pics/a"),
               ("GET", "/sql"), ("POST", "/sql")]]
    calls += [(("POST", n.url("/init"), base_manifest(n.app, schema=2)), 403), (("PUT", n.url("/settings"), {"allow_plain": False}), 403),
              (("POST", new + "/init", base_manifest("notes")), 200), (("PUT", new + "/settings", {"allow_plain": True}), 200)]
    calls += [((method, path, {}), 404) for method, path in
              [("GET", n.url("/plans")), ("POST", n.url("/plans")), ("POST", n.url("/migrate")), ("POST", n.url("/moved")),
               ("GET", n.url("/export")), ("POST", n.url("/import")), ("GET", n.url("/audit")), ("POST", "/oauth/device"),
               ("GET", "/.well-known/oauth-authorization-server")]]
    calls += [(("GET", "/connect", None), 401), (("GET", "/connect/redeem", None), 405), (("POST", "/connect/redeem", {}), 410),
              (("POST", "/oauth/token", {}), 400), (("POST", "/grants", {**grant, "rights": ["read"]}), 403),
              (("POST", "/grants", {**grant, "rights": ["manage"]}), 403)]
    calls += [(invite(rights=[r]), 200) for r in ("read", "write", "invite")]
    calls += [(invite(rights=r), 403) for r in (["insert"], ["maintain"], ["admin"], ["read", "admin"])]
    calls += [(invite(rights=[r]), 422) for r in ("manage", "Manage", "schema")]
    calls += [(invite(collections={"items": ["read"]}), 422), (invite(ns=""), 422), (invite(ns=node), 200), (invite(ns=node + "/notes"), 200)]
    calls += [(("DELETE", f"/grants/{targets[r]}", None), 200) for r in ("read", "write", "maintain")]
    calls += [(("DELETE", f"/grants/{targets[r]}", None), 403) for r in ("admin", "read+admin", "manage")]
    wrong = []
    for (method, path, doc), status in calls:
        got = m(method, path, **({} if doc is None else {"json": doc})).status_code
        if got != status:
            wrong.append(f"{method} {path} {doc if 'invites' in path else ''}: {got}, wanted {status}")
    assert not wrong, "\n".join(wrong)
    # root names manage: in a grant, in a scoped grant, and a signed-in person in an approval.
    refused(client().post("/grants", json={**grant, "rights": ["manage"]}), 422)
    refused(client().post("/grants", json={**grant, "rights": ["read"], "collections": {"items": ["manage"]}}), 422)
    approval = {"app": "notes", "ns": n.path, "return": APP + "/app", "rights": ["manage"], "manifest": base_manifest("notes")}
    person = client(None)
    person.headers[os.environ["DS_SIGNIN_HEADER"]] = login
    refused(person.post("/connect/approve", json=approval, headers={"Origin": SELF, "Sec-Fetch-Site": "same-origin"}), 422)
    cli("signin", login, node, "off")
    # The key's own grant is the last row: it revokes itself, and is then refused.
    expect(m("DELETE", f"/grants/{own}"), 200)
    refused(m("GET", "/ns"), 401)


@pytest.mark.parametrize("rights", [["admin"], ["maintain"], ["insert"], ["read", "admin"]])
def test_manage_invites_only_read_write_and_invite(rights):
    node = account()
    ns = made(node).path
    m = enrol(node=node)
    expect(m("POST", "/invites", json=ask(ns, rights=["read", "write", "invite"])), 200)
    refused(m("POST", "/invites", json=ask(ns, rights=rights)), 403)


def test_manage_stays_under_its_node():
    node, other = account(), account()
    made(node)
    theirs = made(other)
    theirs.grant(["write"], name="their phone")
    gid = grant_id("their phone", theirs.path)
    m = enrol(node=node)
    expect(m("GET", f"/grants?ns={node}"), 200)
    assert all(i["ns"].startswith(node + "/") for i in body(m("GET", "/ns"))["items"])
    refused(m("GET", f"/grants?ns={other}"), 403)
    refused(m("GET", "/grants"), 403)
    refused(m("DELETE", f"/grants/{gid}"), 403)
    refused(m("POST", "/invites", json=ask(theirs.path)), 403)
    refused(m("POST", f"/ns/{other}/notes/new/init", json=base_manifest("notes")), 403)
    refused(m("PUT", theirs.url("/settings"), json={"allow_plain": False}), 403)


def test_manage_revokes_a_family_grant_but_no_admin_or_manage_grant():
    node = account()
    n = made(node)
    m = enrol(node=node)
    n.grant(["write", "invite"], name="phone")
    n.grant(["admin"], name="boss")
    enrol(node=node + "/notes")
    other = [i for i, g in listed(node).items() if g["ns"] == node + "/notes"][0]
    expect(m("DELETE", f"/grants/{grant_id('phone', n.path)}"), 200)
    refused(m("DELETE", f"/grants/{grant_id('boss', n.path)}"), 403)
    refused(m("DELETE", f"/grants/{other}"), 403)
    own = [i for i, g in listed(node).items() if g["ns"] == node][0]
    expect(m("DELETE", f"/grants/{own}"), 200)
    refused(m("GET", "/ns"), 401)


# --- the maker of a grant ---

def test_post_grants_by_an_admin_key_records_the_maker():
    node = account()
    ns = made(node).path
    a = enrol("admin", node)
    maker = grant_id("Owner phone", node)
    new = body(a("POST", "/grants", json={"ns": ns, "principal": {"kind": "device", "name": "x"}, "rights": ["read"]}))
    assert listed(ns)[new["id"]].get("made_by") == maker


# --- a grant with an expiry gives no admin ---

def test_an_admin_key_with_an_expiry_gives_no_admin():
    node = account()
    ns = made(node).path
    a = enrol("admin", node)
    new = {"ns": ns, "principal": {"kind": "device", "name": "x"}}
    before = rows()
    assert before[0] and before[1]   # control: the count sees both tables
    for rights in (["admin"], ["read", "admin"]):
        refused(a("POST", "/grants", json={**new, "rights": rights}), 403)
        refused(a("POST", "/invites", json=ask(ns, rights=rights)), 403)
    assert rows() == before
    expect(a("POST", "/invites", json=ask(ns, rights=["read", "write"])), 200)
    expect(client().post("/grants", json={**new, "rights": ["admin"]}), 200)


def test_only_an_admin_with_no_expiry_gives_admin():
    node = account()
    ns = made(node).path
    new = {"ns": ns, "principal": {"kind": "device", "name": "x"}, "rights": ["admin"]}
    lasting = root_grant(node, ["admin"])
    ending = root_grant(node, ["admin"], expires="2099-01-01T00:00:00Z")
    expect(client(lasting["token"]).post("/grants", json=new), 200)
    expect(client(lasting["token"]).post("/invites", json=ask(ns, rights=["admin"])), 200)
    refused(client(ending["token"]).post("/grants", json=new), 403)
    refused(client(ending["token"]).post("/invites", json=ask(ns, rights=["admin"])), 403)


# --- revoking a maker ---

def invited(maker, ns, **extra):
    """maker makes an invite. Returns its code."""
    return body(maker("POST", "/invites", json=ask(ns, **extra)))["code"]


def bearer(token):
    return lambda method, path, **kw: client(token).request(method, path, **kw)


@pytest.mark.parametrize("how", ["http", "tool", "itself"])
@pytest.mark.parametrize("right", ["manage", "admin"])
def test_a_revoke_voids_the_makers_unused_codes_and_keeps_its_grants(right, how):
    node = account()
    ns = made(node).path
    a = enrol(right, node)
    maker = grant_id("Owner phone", node)
    device, _ = join(a, ns)
    code = invited(a, ns)
    if how == "http":
        expect(client().delete(f"/grants/{maker}"), 200)
    elif how == "tool":
        assert cli("revoke", maker).returncode == 0
    else:
        expect(a("DELETE", f"/grants/{maker}"), 200)
    refused(redeem(code, new_key(), APP), 410, "code_used")
    expect(device("GET", f"/ns/{ns}/docs/items"), 200)


@pytest.mark.parametrize("right", ["manage", "admin"])
def test_a_compromise_revoke_ends_all_that_a_tool_key_made(right):
    node = account()
    ns = made(node).path
    docs = f"/ns/{ns}/docs/items"
    a = enrol(right, node)
    maker = grant_id("Owner phone", node)
    b, b_item = join(a, ns, rights=["read", "invite"])   # made_by: a
    a_spare = invited(a, ns)
    key = new_key()
    c = Key(redeem(invited(b, ns, rights=["read"]), key, APP), key, APP)   # parent: b
    b_spare = invited(b, ns, rights=["read"])
    family = root_grant(ns, ["read"])
    for who in (b, c):
        expect(who("GET", docs), 200)
    out = cli("revoke", maker, "--made-too")
    assert out.returncode == 0, out.stderr
    for who in (a, b, c):
        refused(who("GET", docs), 401)
    for code in (a_spare, b_spare):
        refused(redeem(code, new_key(), APP), 410)
    expect(client(family["token"]).get(docs), 200)


def test_a_compromise_revoke_follows_a_chain_of_admins():
    node = account()
    ns = made(node).path
    docs = f"/ns/{ns}/docs/items"
    a = root_grant(node, ["admin"])
    b = body(bearer(a["token"])("POST", "/grants", json={"ns": node, "principal": {"kind": "device", "name": "b"}, "rights": ["admin"]}))
    key = new_key()
    c = Key(redeem(invited(bearer(b["token"]), ns), key, APP), key, APP)   # made_by: b
    spares = [invited(bearer(g["token"]), ns) for g in (a, b)]
    for who in (bearer(a["token"]), bearer(b["token"]), c):
        expect(who("GET", docs), 200)
    out = cli("revoke", a["id"], "--made-too")
    assert out.returncode == 0, out.stderr
    for who in (bearer(a["token"]), bearer(b["token"]), c):
        refused(who("GET", docs), 401)
    for code in spares:
        refused(redeem(code, new_key(), APP), 410)


def test_the_revoke_command_refuses_a_wrong_word_or_an_unknown_id():
    g = root_grant(made(account()).path, ["read"])
    assert cli("revoke", g["id"], "--made-to").returncode != 0
    assert cli("revoke", "nosuchgrant", "--made-too").returncode != 0
    expect(client(g["token"]).get("/whoami"), 200)


def test_an_invite_right_from_a_manage_invite_stops_after_one_step():
    """CISO utote-7 F7: at an account node, the invited device adds devices that cannot, and they end with it."""
    node = account()
    made(node)
    d, _ = join(enrol(node=node), node, rights=["read", "invite"])
    key = new_key()
    e = Key(redeem(invited(d, node, rights=["read"]), key, APP), key, APP)
    expect(e("GET", "/whoami"), 200)
    spare = invited(d, node, rights=["read"])
    refused(e("POST", "/invites", json=ask(node, rights=["read"])), 403)
    refused(d("POST", "/invites", json=ask(node, rights=["read", "invite"])), 403)
    expect(client().delete(f"/grants/{next(i for i, g in listed(node).items() if g.get('made_by') and 'invite' in g['rights'])}"), 200)
    refused(e("GET", "/whoami"), 401)
    refused(redeem(spare, new_key(), APP), 410)


# --- invites by admin and manage ---

def test_a_manage_invite_is_named_lasts_365_days_and_outlives_its_maker():
    node = account()
    ns = made(node).path
    m = enrol(node=node)
    maker = grant_id("Owner phone", node)
    device, g = join(m, ns)
    assert g["made_by"] == maker and "invited_by" not in g and 364 < days_left(g["expires"]) <= 365
    expect(client().delete(f"/grants/{maker}"), 200)
    expect(device("GET", f"/ns/{ns}/docs/items"), 200)


@pytest.mark.parametrize("right", ["manage", "admin"])
@pytest.mark.parametrize("days", [1, 365])
def test_grant_days_sets_the_life_of_the_new_grant(right, days):
    node = account()
    ns = made(node).path
    _, g = join(enrol(right, node), ns, grant_days=days)
    assert days - 1 < days_left(g["expires"]) <= days and g["made_by"]


@pytest.mark.parametrize("change", [{"grant_days": 0}, {"grant_days": 366}, {"grant_days": "5"}, {"grant_days": 1.5},
                                    {"grant_days": None}, {"name": ""}, {"name": "x" * 129}, {"name": 5}])
def test_a_bad_name_or_grant_days_is_422(change):
    node = account()
    ns = made(node).path
    m = enrol(node=node)
    expect(m("POST", "/invites", json=ask(ns, name="ok", grant_days=2)), 200)
    refused(m("POST", "/invites", json=ask(ns, **change)), 422)


@pytest.mark.parametrize("rights", [["admin"], ["maintain"], ["insert"]])
def test_grant_days_goes_only_with_read_write_and_invite(rights):
    ns = made(account()).path
    expect(client().post("/invites", json=ask(ns, rights=["read", "write", "invite"], grant_days=7)), 200)
    refused(client().post("/invites", json=ask(ns, rights=rights, grant_days=7)), 422)


def test_the_invite_right_takes_no_grant_days_or_name_and_shows_invited_by():
    n = made(account())
    key = new_key()
    code = body(client().post("/invites", json=ask(n.path, rights=["write", "invite"], name="owner")))["code"]
    owner = Key(redeem(code, key, APP), key, APP)
    refused(owner("POST", "/invites", json=ask(n.path, grant_days=5)), 403)
    expect(owner("POST", "/invites", json=ask(n.path, name="ignored")), 200)
    code = body(owner("POST", "/invites", json=ask(n.path, name="ignored")))["code"]
    expect(redeem(code, new_key(), APP), 200)
    child = listed(n.path)[grant_id("invited device", n.path)]
    assert child["invited_by"] == grant_id("owner", n.path) and "made_by" not in child
