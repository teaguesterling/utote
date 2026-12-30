"""A relay's invites from a phone (CONTRACT §0 Origins, §6 **`invite`**, §11).

An owner's page calls POST /invites from its own origin, and a new device redeems the code at POST /connect/redeem. This file uses that
route, because utote has no POST /oauth/token yet, so test_invite_right.py cannot redeem there. A full provider skips this file.
RELAY_CLI (such as "podman exec relay-spike-php php relay.php") turns on the admin-tool tests."""
import os, shlex, subprocess, time, uuid
from datetime import datetime, timedelta, timezone
import pytest
from conftest import body, client, current_profile, expect, mint, refused, token_for
from test_dpop import new_key, proof, signed

ASK = {"Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization,content-type,dpop"}
ACAO = "access-control-allow-origin"


@pytest.fixture(autouse=True)
def relay_only():
    if current_profile() != "relay":
        pytest.skip("relay invite tests: this provider is not a relay")


@pytest.fixture
def home():
    """A fresh origin for each test, so another test's grants never make it known."""
    return f"https://home-{uuid.uuid4().hex[:10]}.example"


def later(**delta):
    return (datetime.now(timezone.utc) + timedelta(**delta)).strftime("%Y-%m-%dT%H:%M:%SZ")


def holder(ns, home, rights=("write", "invite"), **extra):
    token = token_for(ns.path, list(rights), origins=[home], **extra)
    assert token != "no-token-issued", "no grant was issued with these rights"
    return token


def preflight(origin, path="/invites"):
    return client(None).options(path, headers={"Origin": origin, **ASK})


def ask(ns, home, **extra):
    return {"ns": ns.path, "rights": ["write"], "max_uses": 1, "return": home + "/app", **extra}


def invite(token, ns, home, **extra):
    return client(token).post("/invites", json=ask(ns, home, **extra), headers={"Origin": home})


def redeem(code, home, key):
    headers = {"Origin": home, "DPoP": proof(key, "POST", "/connect/redeem")}
    return client(None).post("/connect/redeem", json={"code": code}, headers=headers)


def bound(key, token, method, path, origin, **kw):
    headers = {"Authorization": f"DPoP {token}", "DPoP": proof(key, method, path, token), "Origin": origin}
    return client(None).request(method, path, headers=headers, **kw)


def join(token, ns, home, **extra):
    """Mints an invite with token, and redeems it on a new device. Returns (reply, key)."""
    code = body(invite(token, ns, home, **extra))["code"]
    key = new_key()
    return body(redeem(code, home, key)), key


# --- /connect: a relay serves no sign-in page (§11) ---

@pytest.mark.parametrize("path", ["/connect?app=a&return=https%3A%2F%2Fx.example%2F", "/connect?invite=nothing", "/connect/device"])
def test_connect_is_refused_as_a_route_the_relay_leaves_out(path):
    data = refused(client(None).get(path), 404, "capability_not_declared")
    assert "invite link" in data["hint"], "the hint names what does work"


# --- the preflight and the reply (§0) ---

@pytest.mark.parametrize("rights", [["write", "invite"], ["admin"]])
def test_preflight_answers_an_origin_that_an_inviting_grant_lists(ns, home, rights):
    holder(ns, home, rights)
    resp = expect(preflight(home), 204)
    assert resp.headers.get(ACAO) == home
    assert "DPoP" in resp.headers["access-control-allow-headers"]
    assert "origin" in resp.headers["vary"].lower()


def test_preflight_refuses_a_grant_without_invite(ns, home):
    holder(ns, home, ["write"])
    resp = expect(preflight(home), 403)
    assert ACAO not in resp.headers
    holder(ns, home)   # control: the same origin is known once a grant with invite lists it
    expect(preflight(home), 204)


def test_a_first_use_grant_does_not_make_an_origin_known(ns, home):
    token_for(ns.path, ["write", "invite"], origins="first-use")
    assert ACAO not in expect(preflight(home), 403).headers


def test_the_redeem_route_for_invites_still_sends_no_cors(ns, home):
    holder(ns, home)
    expect(preflight(home), 204)   # control
    assert ACAO not in expect(preflight(home, "/invites/abc/redeem"), 403).headers


def test_the_reply_has_cors_for_an_inviter(ns, home):
    resp = invite(holder(ns, home), ns, home)
    data = body(resp)
    assert resp.headers.get(ACAO) == home
    assert data["url"].startswith(f"{home}/app#code={data['code']}&invite=1&host=")


def test_a_caller_without_invite_gets_no_cors(ns, home):
    holder(ns, home)   # another grant makes the origin known
    resp = invite(holder(ns, home, ["write"]), ns, home)
    refused(resp, 403)
    assert ACAO not in resp.headers


def test_a_refused_token_gets_a_readable_401(ns, home):
    holder(ns, home)
    resp = invite("ds_not-a-token", ns, home)
    refused(resp, 401)
    assert resp.headers.get(ACAO) == home


# --- the limits of the invite right (§6) ---

@pytest.mark.parametrize("asked", [["admin"], ["maintain"], ["invite"], ["write", "invite"], ["write"], ["insert"]])
def test_an_invite_hands_out_no_more_than_the_callers_rights(ns, home, asked):
    token = holder(ns, home, ["read", "invite"])
    expect(invite(token, ns, home, rights=["read"]), 200)   # control: the right works, so the refusal is about the rights asked
    resp = invite(token, ns, home, rights=asked)
    refused(resp, 403)
    assert resp.headers.get(ACAO) == home, "an inviter's page can read why"


@pytest.mark.parametrize("change", [{"max_uses": 2}, {"expires": later(hours=25)}, {"return": "https://elsewhere.example/app"}])
def test_an_invite_is_single_use_short_and_returns_home(ns, home, change):
    token = holder(ns, home)
    expect(invite(token, ns, home, expires=later(hours=23)), 200)
    refused(invite(token, ns, home, **change), 403)


@pytest.mark.parametrize("change", [{"max_uses": "1"}, {"expires": "soon"}, {"return": "ftp://x.example/"}, {"rights": []}])
def test_a_malformed_invite_is_422_before_any_limit(ns, home, change):
    token = holder(ns, home)
    expect(invite(token, ns, home), 200)
    refused(invite(token, ns, home, **change), 422)


@pytest.mark.parametrize("target", [lambda p: p.rsplit("/", 1)[0], lambda p: p + "-sibling"])
def test_an_invite_names_exactly_the_callers_namespace(ns, home, target):
    token = holder(ns, home)
    expect(invite(token, ns, home), 200)
    other = {**ask(ns, home), "ns": target(ns.path)}
    refused(client(token).post("/invites", json=other, headers={"Origin": home}), 403)


def test_invite_gives_no_access_to_grants(ns, home):
    token = holder(ns, home)
    expect(invite(token, ns, home), 200)
    refused(client(token).get("/grants", params={"ns": ns.path}), 403)


# --- the new device (§6, §7) ---

def test_a_phone_invites_a_phone_and_the_chain_stops_there(ns, home):
    """The real path: the admin invites the owner's phone, and that phone, with its bound token, invites a second one."""
    made = body(client().post("/invites", json=ask(ns, home, rights=["write", "invite"])))
    owner_key = new_key()
    owner = body(redeem(made["code"], home, owner_key))["token"]
    expect(preflight(home), 204)
    resp = bound(owner_key, owner, "POST", "/invites", home, json=ask(ns, home))
    code = body(resp)["code"]
    assert resp.headers.get(ACAO) == home

    expect(preflight(home, "/connect/redeem"), 204)
    key = new_key()
    child = body(redeem(code, home, key))
    assert child["rights"] == ["write"] and child["ns"] == ns.path
    me = body(bound(key, child["token"], "GET", "/whoami", home))
    assert me["bound"] is True and me["grants"] == [{"ns": ns.path, "rights": ["read", "write"]}]
    refused(redeem(code, home, new_key()), 410, "code_used")
    again = bound(key, child["token"], "POST", "/invites", home, json=ask(ns, home))
    refused(again, 403)
    assert ACAO not in again.headers


def test_an_invited_grant_never_outlives_its_parent(ns, home):
    ends = later(days=2)
    token = holder(ns, home, expires=ends)
    child, key = join(token, ns, home)
    listed = body(client().get("/grants", params={"ns": ns.path}))["items"]
    assert sorted(g["expires"] for g in listed) == [ends, ends]


def test_revoking_the_parent_ends_the_child_and_its_open_codes(ns, home):
    parent = body(mint(ns.path, ["write", "invite"], origins=[home]))
    child, key = join(parent["token"], ns, home)
    expect(signed(key, child["token"], "GET", "/whoami"), 200)
    open_code = body(invite(parent["token"], ns, home))["code"]
    expect(client().delete(f"/grants/{parent['id']}"), 200)
    refused(signed(key, child["token"], "GET", "/whoami"), 401)
    refused(redeem(open_code, home, new_key()), 410, "code_used")
    assert expect(preflight(home), 204).headers.get(ACAO) == home, "a revoked grant keeps its origin known (§0)"


def test_an_expired_parent_ends_the_child(ns, home):
    token = holder(ns, home, expires=later(seconds=4))
    child, key = join(token, ns, home)
    expect(signed(key, child["token"], "GET", "/whoami"), 200)
    time.sleep(5)
    refused(signed(key, child["token"], "GET", "/whoami"), 401)


def test_an_admins_invite_is_independent(ns, home):
    admin = body(mint(ns.path, ["admin"], origins=[home]))
    child, key = join(admin["token"], ns, home)
    expect(client().delete(f"/grants/{admin['id']}"), 200)
    expect(signed(key, child["token"], "GET", "/whoami"), 200)


# --- the admin tool: how an owner's phone gets the invite right ---

def cli(*args, ok=True):
    if not os.environ.get("RELAY_CLI"):
        pytest.skip("RELAY_CLI is not set")
    done = subprocess.run([*shlex.split(os.environ["RELAY_CLI"]), *args], capture_output=True, text=True)
    assert (done.returncode == 0) == ok, done.stdout + done.stderr
    return done.stdout + done.stderr


def test_the_tool_invites_a_phone_that_can_invite(ns, home):
    link = cli("invite", ns.path, "write,invite", home + "/app", "owner phone").strip().splitlines()
    code = next(line for line in link if "#code=" in line).split("#code=", 1)[1].split("&", 1)[0]
    key = new_key()
    owner = body(redeem(code, home, key))
    assert owner["rights"] == ["write", "invite"]
    expect(bound(key, owner["token"], "POST", "/invites", home, json=ask(ns, home)), 200)


def test_the_tool_gives_invite_to_a_phone_that_already_joined(ns, home):
    grant = body(mint(ns.path, ["write"], origins=[home]))
    refused(invite(grant["token"], ns, home), 403)
    cli("allow-invite", grant["id"])
    expect(preflight(home), 204)
    expect(invite(grant["token"], ns, home), 200)


def test_the_tool_never_gives_invite_to_an_invited_grant(ns, home):
    child, key = join(holder(ns, home), ns, home)
    listed = body(client().get("/grants", params={"ns": ns.path}))["items"]
    child_id = next(g["id"] for g in listed if "invite" not in g["rights"])
    assert "invited" in cli("allow-invite", child_id, ok=False)
