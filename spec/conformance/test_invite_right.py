"""The invite right (CONTRACT §6 **`invite`**). A grant that holds `invite` may call POST /invites for the namespace of the entry that holds
it, matched exactly. The invite is single use, lasts 24 hours at most, and hands out only the caller's own rights on that entry, never
invite, maintain or admin. The right gives nothing else: no grants, no listing, no revocation. This is what lets a connected device
show a "share invite" button without holding admin.

An invited grant never outlives the grant that minted its invite: when that parent is revoked or expires, the child, its refresh, and
every invite and code the parent left open stop working.

A relay follows the same rules (§11). It needs `return` on every invite, and redeems the invite's code as an out-of-band code, so the
helpers here send `return` and redeem through POST /oauth/token on the relay profile. The tests skip only when discovery answers and
its scopes_supported has no `invite`."""
import time, uuid
from datetime import datetime, timedelta, timezone
import pytest
from conftest import NS, PROVIDER, base_manifest, body, client, expect, mint, new_path, refused, session_profile, token_for
from test_dpop import new_key, signed
from test_oauth import oauth_refusal, token_request
from test_oauth_device import device_request

HOME = "https://invite-home.example"   # every invite-right grant here lists it, so an invite's `return` may name it (§6)
ASK = {"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization,content-type"}


def discovery():
    resp = client(None).get("/.well-known/oauth-authorization-server")
    return resp.json() if resp.status_code == 200 else {}


@pytest.fixture(autouse=True)
def offers_invite():
    """Positive evidence only: a provider whose discovery lists scopes without invite skips. No reply, or no list, does not skip."""
    scopes = discovery().get("scopes_supported")
    if isinstance(scopes, list) and "invite" not in scopes:
        pytest.skip("discovery's scopes_supported has no invite")


def relay():
    return session_profile() == "relay"


def ready(path=None):
    n = NS(path or new_path())
    expect(n.init(base_manifest(n.app)), 200)
    return n


def later(**delta):
    return (datetime.now(timezone.utc) + timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def holder(ns_path, rights, kind="device", **extra):
    """A token whose grant lists HOME, so its invites may return there."""
    return token_for(ns_path, rights, kind=kind, origins=[HOME], **extra)


def invite(token, ns_path, rights=("read",), headers=None, home=HOME, **extra):
    """POST /invites. On a relay, every invite needs `return` (§11)."""
    if relay() and "return" not in extra:
        extra["return"] = home + "/app"
    return client(token).post("/invites", json={"ns": ns_path, "rights": list(rights), **extra}, headers=headers or {})


class Guest:
    """The grant an invite made. On a relay it is key-bound, so each request is signed."""

    def __init__(self, ns, token, key=None):
        self.ns, self.token, self.key = ns, token, key

    def request(self, method, path, **kw):
        return signed(self.key, self.token, method, path, **kw) if self.key else client(self.token).request(method, path, **kw)


def redeem(code):
    """Uses an invite's code once. The daemon's redeem route, or on a relay the out-of-band code at POST /oauth/token."""
    if relay():
        return token_request({"grant_type": "authorization_code", "code": code}, new_key(), origin=HOME)
    return client(None).post(f"/invites/{code}/redeem", json={"principal": {"kind": "human", "name": "guest"}})


def accept(ns, code):
    """The daemon's plain redeem: an unbound grant. On a relay, the out-of-band code at POST /oauth/token: a key-bound grant."""
    if relay():
        key = new_key()
        reply = body(token_request({"grant_type": "authorization_code", "code": code}, key, origin=HOME))
        return Guest(ns, reply["access_token"], key)
    return Guest(ns, body(redeem(code))["token"])


def spent(resp):
    """A used, expired, unknown or orphaned code: 410 invite_used on the daemon's route, 400 invalid_grant at the token endpoint."""
    if relay():
        return oauth_refusal(resp, 400, "invalid_grant")
    return refused(resp, 410, "invite_used")


def outstanding_code(token, ns):
    """An invite with `return`, used once, leaves a code for POST /oauth/token. On a relay the invite's own code is that code."""
    made = body(invite(token, ns.path, ["read", "write"], **{"return": HOME + "/app"}))
    if relay():
        return made["code"]
    redirect = body(redeem(made["code"]))["redirect"]
    return redirect.split("#code=", 1)[1].split("&", 1)[0]


def bound_child(token, ns):
    """A key-bound grant with a refresh token, made from an invite: the path a page takes. Returns (guest, refresh token)."""
    key = new_key()
    reply = body(token_request({"grant_type": "authorization_code", "code": outstanding_code(token, ns)}, key, origin=HOME))
    assert reply.get("refresh_token"), reply
    return Guest(ns, reply["access_token"], key), reply["refresh_token"], key


def refresh(refresh_token, key):
    return token_request({"grant_type": "refresh_token", "refresh_token": refresh_token}, key, origin=HOME)


# --- minting ---

def test_invite_right_mints_a_single_use_invite(ns):
    token = holder(ns.path, ["write", "invite"])
    made = body(invite(token, ns.path, ["read"], max_uses=1))
    assert made["code"] and made["url"]
    guest = accept(ns, made["code"])
    expect(guest.request("GET", ns.doc("items", "none")), 404)
    refused(guest.request("PUT", ns.doc("items", "a"), json={}), 403)   # the invite carried read, not the inviter's write
    spent(redeem(made["code"]))
    # Without max_uses the invite is still single use.
    second = body(invite(token, ns.path, ["read", "write"]))
    expect(redeem(second["code"]), 200)
    spent(redeem(second["code"]))


def test_an_agent_grant_may_hold_invite(ns):
    agent = holder(ns.path, ["write", "invite"], kind="agent")
    expect(invite(agent, ns.path, ["read"]), 200)


@pytest.mark.parametrize("asked", [["admin"], ["maintain"], ["invite"], ["write"], ["read", "write"], ["insert"]])
def test_invite_right_caps_rights(ns, asked):
    token = holder(ns.path, ["read", "invite"])
    expect(invite(token, ns.path, ["read"]), 200)   # control: the right works, so the refusal below is about the rights asked
    data = refused(invite(token, ns.path, asked), 403)
    assert "rights" in data["message"], data


def test_invite_right_caps_life_and_uses(ns):
    token = holder(ns.path, ["write", "invite"])
    expect(invite(token, ns.path, expires=later(hours=23)), 200)
    expect(invite(token, ns.path, max_uses=1), 200)
    data = refused(invite(token, ns.path, expires=later(hours=25)), 403)
    assert "24 hours" in data["message"], data
    data = refused(invite(token, ns.path, max_uses=2), 403)
    assert "single use" in data["message"], data


def test_a_bad_shape_is_422_before_any_limit(ns):
    """A body that is malformed gets 422, even when it also breaks a limit: the shape checks come before the limits (§6)."""
    token = holder(ns.path, ["read", "invite"])
    refused(invite(token, ns.path, ["write"], expires="not a time"), 422)
    refused(invite(token, ns.path, ["write"], max_uses="1"), 422)


def test_an_invite_returns_only_to_an_origin_its_minter_lists(ns):
    """§6: an invite from the invite right may name a `return` only on an origin that the minting grant lists by name."""
    token = holder(ns.path, ["write", "invite"])
    expect(invite(token, ns.path, **{"return": HOME + "/app"}), 200)
    data = refused(invite(token, ns.path, **{"return": "https://elsewhere.example/app"}), 403)
    assert "return" in data["message"], data
    unlisted = token_for(ns.path, ["write", "invite"])   # a device grant lists no origin
    refused(invite(unlisted, ns.path, **{"return": HOME + "/app"}), 403)


def test_invite_right_is_own_namespace_only(ns):
    token = holder(ns.path, ["write", "invite"])
    expect(invite(token, ns.path), 200)   # control: the own namespace mints
    other = ready()
    sibling = ready(f"{PROVIDER}/{ns.app}/i-{uuid.uuid4().hex[:10]}")
    for target in (other.path, sibling.path, f"{PROVIDER}/{ns.app}", PROVIDER):
        data = refused(invite(token, target), 403)
        assert "invite" in data["message"], data
    # An entry on an ancestor holds invite there only, not on the instances below it.
    parent = holder(f"{PROVIDER}/{ns.app}", ["write", "invite"])
    refused(invite(parent, ns.path), 403)
    expect(invite(parent, f"{PROVIDER}/{ns.app}"), 200)


def test_invite_right_follows_the_entry_that_holds_it(ns):
    """With several entries, the invite right reaches only the namespace of the entry that holds it, and that entry's rights."""
    other = ready()
    payload = {"scope": f"{ns.path}:read {ns.path}:invite {other.path}:write", "principal": {"kind": "device", "name": "two"}, "origins": [HOME]}
    token = body(client().post("/grants", json=payload))["token"]
    expect(invite(token, ns.path, ["read"]), 200)
    refused(invite(token, ns.path, ["write"]), 403)   # write is the other entry's right
    refused(invite(token, other.path, ["read"]), 403)  # the other entry holds no invite


def test_invite_right_cannot_list_or_revoke(ns):
    token = holder(ns.path, ["write", "invite"])
    target = body(mint(ns.path, ["read"]))
    caller = client(token)
    refused(caller.get("/grants", params={"ns": ns.path}), 403)
    refused(caller.delete(f"/grants/{target['id']}"), 403)
    refused(caller.post("/grants", json={"ns": ns.path, "principal": {"kind": "device", "name": "x"}, "rights": ["read"]}), 403)
    refused(caller.post(ns.url("/moved")), 403)
    expect(ns.as_token(target["token"]).inspect(), 200)   # the grant it tried to revoke still works


def test_scope_accepts_invite(ns):
    payload = {"scope": f"{ns.path}:write {ns.path}:invite", "principal": {"kind": "device", "name": "scoped"}, "origins": [HOME]}
    token = body(client().post("/grants", json=payload))["token"]
    who = body(client(token).get("/whoami"))
    assert who["grants"] == [{"ns": ns.path, "rights": ["invite", "read", "write"]}], who
    expect(invite(token, ns.path), 200)
    assert "invite" in discovery()["scopes_supported"]


def test_a_device_scope_holds_no_invite(ns):
    """Decision (Task 10): the device flow may not ask for invite. An admin grants it with POST /grants or the connect page."""
    if not discovery().get("device_authorization_endpoint"):
        pytest.skip("discovery names no device_authorization_endpoint")
    oauth_refusal(device_request(f"{ns.path}:invite"), 400, "invalid_scope")
    oauth_refusal(device_request(f"{ns.path}:write {ns.path}:invite"), 400, "invalid_scope")


# --- an invited grant never outlives its parent ---

def children_of(parent, ns):
    """Everything a parent can leave behind: a bound child with a refresh token, an outstanding code and an unused invite."""
    guest, refresh_token, key = bound_child(parent, ns)
    expect(guest.request("GET", ns.doc("items", "none")), 404)   # control: the child works while its parent does
    code = outstanding_code(parent, ns)
    unused = body(invite(parent, ns.path))["code"]
    return guest, refresh_token, key, code, unused


def all_ended(ns, guest, refresh_token, key, code, unused):
    refused(guest.request("GET", ns.doc("items", "none")), 401, "unauthenticated")
    oauth_refusal(refresh(refresh_token, key), 400, "invalid_grant")
    oauth_refusal(token_request({"grant_type": "authorization_code", "code": code}, new_key(), origin=HOME), 400, "invalid_grant")
    spent(redeem(unused))


def test_revoking_the_parent_ends_what_it_invited(ns):
    made = body(mint(ns.path, ["write", "invite"], origins=[HOME]))
    left = children_of(made["token"], ns)
    plain = None if relay() else accept(ns, body(invite(made["token"], ns.path))["code"])
    expect(client().delete(f"/grants/{made['id']}"), 200)
    all_ended(ns, *left)
    if plain:
        refused(plain.request("GET", ns.doc("items", "none")), 401, "unauthenticated")


def test_an_expired_parent_ends_what_it_invited(ns):
    ends = datetime.now(timezone.utc) + timedelta(seconds=8)
    made = body(mint(ns.path, ["write", "invite"], origins=[HOME], expires=ends.strftime("%Y-%m-%dT%H:%M:%SZ")))
    left = children_of(made["token"], ns)
    assert datetime.now(timezone.utc) < ends, "the setup took longer than the parent's life, so the control above proves less"
    time.sleep(max(0.0, (ends - datetime.now(timezone.utc)).total_seconds()) + 1.5)
    all_ended(ns, *left)


def grant_ids(ns):
    return {item["id"] for item in body(client().get("/grants", params={"ns": ns.path}))["items"]}


def test_grants_list_leaves_out_an_orphaned_child(ns):
    """A child of a revoked parent gets 401, so GET /grants leaves it out, as it leaves out a revoked grant."""
    made = body(mint(ns.path, ["write", "invite"], origins=[HOME]))
    before = grant_ids(ns)
    guest, _, _ = bound_child(made["token"], ns)
    children = grant_ids(ns) - before
    assert len(children) == 1, children   # control: the live child is listed
    expect(client().delete(f"/grants/{made['id']}"), 200)
    refused(guest.request("GET", ns.doc("items", "none")), 401, "unauthenticated")
    assert not (grant_ids(ns) & (children | {made["id"]})), "an orphaned child is still listed"


def test_an_admin_invite_stays_independent(ns):
    """Only an invite from the invite right links its grant to a parent. An admin's invite makes a grant that outlives the admin grant."""
    if relay():
        pytest.skip("a relay's admin invite is redeemed as an out-of-band code; the daemon route shows the rule")
    admin = body(mint(ns.path, ["admin"]))
    guest = accept(ns, body(invite(admin["token"], ns.path))["code"])
    expect(client().delete(f"/grants/{admin['id']}"), 200)
    expect(guest.request("GET", ns.doc("items", "none")), 404)


# --- CORS (the carried ruling) ---

def test_invite_reply_is_readable_cross_origin(ns):
    """Carried ruling: POST /invites answers CORS, as /whoami does, for an origin that a grant holding invite or admin lists."""
    mine, evil = f"https://invite-{uuid.uuid4().hex[:8]}.example", f"https://evil-{uuid.uuid4().hex[:8]}.example"
    token = body(mint(ns.path, ["write", "invite"], kind="human", origins=[mine]))["token"]
    pre = client(None).options("/invites", headers={"Origin": mine, **ASK})
    assert pre.headers.get("access-control-allow-origin") == mine, (pre.status_code, dict(pre.headers))
    resp = expect(invite(token, ns.path, headers={"Origin": mine}, home=mine), 200)
    assert resp.headers.get("access-control-allow-origin") == mine, dict(resp.headers)
    assert resp.json()["code"]
    resp = invite(token, ns.path, max_uses=2, headers={"Origin": mine}, home=mine)
    refused(resp, 403)
    assert resp.headers.get("access-control-allow-origin") == mine, "a page can read the limit it broke"
    resp = invite(token, ns.path, headers={"Origin": evil}, home=mine)
    refused(resp, 403, "origin_refused")
    assert "access-control-allow-origin" not in resp.headers
    assert "access-control-allow-origin" not in client(None).options("/invites", headers={"Origin": evil, **ASK}).headers
    # The redeem route keeps sending no CORS headers, and a grant without invite or admin does not make an origin known.
    assert "access-control-allow-origin" not in client(None).options("/invites/x/redeem", headers={"Origin": mine, **ASK}).headers
    writer_origin = f"https://writer-{uuid.uuid4().hex[:8]}.example"
    expect(mint(ns.path, ["write"], kind="human", origins=[writer_origin]), 200)
    assert "access-control-allow-origin" not in client(None).options("/invites", headers={"Origin": writer_origin, **ASK}).headers


def test_a_caller_without_invite_gets_no_readable_reply(ns):
    """The origin is known, because an invite grant lists it. A write-only grant that lists the same origin still gets no CORS headers
    on POST /invites: the ruling is about the caller's own grant."""
    shared = f"https://shared-{uuid.uuid4().hex[:8]}.example"
    expect(mint(ns.path, ["write", "invite"], kind="human", origins=[shared]), 200)
    writer = body(mint(ns.path, ["write"], kind="human", origins=[shared]))["token"]
    pre = client(None).options("/invites", headers={"Origin": shared, **ASK})
    assert pre.headers.get("access-control-allow-origin") == shared, "control: the origin is known on /invites"
    resp = invite(writer, ns.path, headers={"Origin": shared}, home=shared)
    refused(resp, 403)
    assert "access-control-allow-origin" not in resp.headers, dict(resp.headers)


def test_a_first_use_grant_may_send_an_invite_that_returns_to_its_first_origin():
    """Final review M2. The first request of a "first-use" grant binds it to that request's origin. The same request, an invite whose return
    names that origin, must not be refused because the grant 'lists' no origin yet: the store has just bound it."""
    n = ready()
    token = body(mint(n.path, ["write", "invite"], kind="human"))["token"]   # a human grant is first-use until it is bound
    made = invite(token, n.path, headers={"Origin": HOME}, **{"return": HOME + "/app"})
    assert made.status_code == 200, made.text
