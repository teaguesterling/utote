"""The device grant (CONTRACT §12 The device grant, RFC 8628). A machine with no browser asks for a scope, a signed-in admin approves the
request on the connect page, and the machine polls POST /oauth/token with a DPoP proof. Only the approval button approves, and the grant
is always key-bound. The expired_token case is in servers/utotepy/daemontests/test_device_store.py, because only an in-process test can move the expiry."""
import re, time
import pytest
from conftest import NS, PROVIDER, base_manifest, body, client, expect, new_path, refused
from test_dpop import CHALLENGE, GOOD, human, new_key, signed
from test_oauth import FORM, oauth_refusal, token_request
from test_oauth_refresh import refresh

DEVICE = "urn:ietf:params:oauth:grant-type:device_code"
ALPHABET = "BCDFGHJKLMNPQRSTVWXZ"
SHOWN = re.compile(f"[{ALPHABET}]{{4}}-[{ALPHABET}]{{4}}")
DAY = 86400


def device_request(scope, headers=None):
    return client(None).post("/oauth/device", data={} if scope is None else {"scope": scope}, headers={**FORM, **(headers or {})})


def started(scope):
    return body(device_request(scope))


def poll(device_code, key=None, origin=None):
    return token_request({"grant_type": DEVICE, "device_code": device_code}, key, origin)


def decide(user_code, action="approve", who=None, headers=None):
    return (who or human()).post("/connect/device", json={"user_code": user_code, "action": action}, headers=headers or {})


def page_for(user_code, who=None):
    return (who or human()).get("/connect", params={"user_code": user_code})


def pending(device_code, key):
    """Still waiting: nothing approved or spent it. Waits out the interval first, so the check is not itself a slow_down."""
    time.sleep(5.2)
    return poll(device_code, key).json().get("error") == "authorization_pending"


def test_discovery_offers_the_device_grant():
    meta = body(client(None).get("/.well-known/oauth-authorization-server"))
    assert DEVICE in meta["grant_types_supported"], meta
    assert meta["device_authorization_endpoint"] == meta["issuer"].rstrip("/") + "/oauth/device"


def test_a_device_request_has_the_rfc_8628_shape(ns):
    resp = device_request(f"{ns.path}:read", {"Origin": GOOD})
    reply = body(resp)
    assert "access-control-allow-origin" not in resp.headers, "POST /oauth/device sends no CORS headers (§0)"
    assert "no-store" in resp.headers.get("cache-control", "")
    assert SHOWN.fullmatch(reply["user_code"]), reply["user_code"]
    assert reply["expires_in"] == 600 and reply["interval"] == 5, reply
    assert len(reply["device_code"]) >= 32
    meta = body(client(None).get("/.well-known/oauth-authorization-server"))
    assert reply["verification_uri"].startswith(meta["issuer"]), reply
    preflight = client(None).options("/oauth/device", headers={"Origin": GOOD, "Access-Control-Request-Method": "POST"})
    assert preflight.status_code != 204 and "access-control-allow-origin" not in preflight.headers


@pytest.mark.signin
def test_device_flow_end_to_end(ns):
    key = new_key()
    scope = f"{ns.path}:write"
    request = started(scope)
    oauth_refusal(poll(request["device_code"], key), 400, "authorization_pending", request["device_code"])
    page = expect(page_for(request["user_code"]), 200)
    assert ns.path in page.text and request["user_code"] in page.text and "Approve" in page.text
    assert request["device_code"] not in page.text
    assert "default-src 'none'" in page.headers["content-security-policy"] and "frame-ancestors 'none'" in page.headers["content-security-policy"]
    assert pending(request["device_code"], key), "showing the page approves nothing"
    expect(decide(request["user_code"]), 200)
    resp = poll(request["device_code"], key, origin=GOOD)
    reply = body(resp)
    assert "access-control-allow-origin" not in resp.headers, "a device grant answers no page"
    assert "no-store" in resp.headers.get("cache-control", "")
    assert reply["token_type"] == "DPoP" and reply["access_token"].startswith("ds_")
    assert reply["scope"].split() == [f"{ns.path}:write"], reply
    assert reply["refresh_token"].startswith("dr_"), "a bound write grant gets a refresh token (§12)"
    assert abs(reply["expires_in"] - 90 * DAY) < 120
    assert reply["connection_string"].endswith("/" + ns.path)
    me = body(signed(key, reply["access_token"], "GET", "/whoami"))
    assert me["bound"] is True and me["principal"]["kind"] == "device"
    expect(client(None).get("/whoami", headers={"Authorization": "Bearer " + reply["access_token"]}), 401)
    # The request is spent: a second poll gets nothing.
    oauth_refusal(poll(request["device_code"], key), 400, "invalid_grant", request["device_code"], reply["access_token"])


@pytest.mark.signin
def test_polling_too_fast_is_slow_down(ns):
    """The rule: each poll with a good proof records its time. A poll sooner than the interval after the last one, while the request
    waits, gets slow_down, and the interval grows by 5 seconds (RFC 8628 §3.5). An approved request answers at any pace."""
    key = new_key()
    request = started(f"{ns.path}:read")
    oauth_refusal(poll(request["device_code"], key), 400, "authorization_pending")
    oauth_refusal(poll(request["device_code"], key), 400, "slow_down")
    oauth_refusal(poll(request["device_code"], key), 400, "slow_down")
    expect(decide(request["user_code"]), 200)
    body(poll(request["device_code"], key))


@pytest.mark.signin
def test_denied_is_access_denied(ns):
    key = new_key()
    request = started(f"{ns.path}:write")
    expect(decide(request["user_code"], "deny"), 200)
    oauth_refusal(poll(request["device_code"], key), 400, "access_denied", request["device_code"])
    oauth_refusal(poll(request["device_code"], key), 400, "access_denied")
    refused(decide(request["user_code"]), 410, "code_used")   # a decided request is not decided again
    oauth_refusal(poll(request["device_code"], key), 400, "access_denied")


@pytest.mark.signin
def test_device_redeem_needs_a_proof(ns):
    key = new_key()
    request = started(f"{ns.path}:write")
    expect(decide(request["user_code"]), 200)
    resp = poll(request["device_code"])
    oauth_refusal(resp, 401, "dpop_required", request["device_code"])
    assert resp.headers.get("www-authenticate") == CHALLENGE
    assert body(poll(request["device_code"], key))["token_type"] == "DPoP", "the refusal did not spend the request"


@pytest.mark.signin
def test_the_first_proof_binds_the_request_to_its_key(ns):
    """The device request takes no proof. Its first poll with a good proof binds it, so a later poll from another key gets nothing."""
    key, other = new_key(), new_key()
    request = started(f"{ns.path}:write")
    oauth_refusal(poll(request["device_code"], key), 400, "authorization_pending")
    expect(decide(request["user_code"]), 200)
    data = oauth_refusal(poll(request["device_code"], other), 401, "dpop_invalid", request["device_code"])
    assert "key" in data["message"], data
    reply = body(poll(request["device_code"], key))
    expect(signed(key, reply["access_token"], "GET", "/whoami"), 200)
    expect(signed(other, reply["access_token"], "GET", "/whoami"), 401)


@pytest.mark.signin
def test_an_unknown_device_code_is_invalid_grant():
    oauth_refusal(poll("guess-a-device-code", new_key()), 400, "invalid_grant", "guess-a-device-code")


@pytest.mark.signin
def test_loose_user_codes_match(ns):
    """Review Focus 5: case, spaces and hyphens do not count. A character outside the alphabet is invalid_request, never a lookup."""
    key = new_key()
    request = started(f"{ns.path}:write")
    shown = request["user_code"]
    plain = shown.replace("-", "")
    for loose in (shown, plain, plain.lower(), plain[:4].lower() + " " + plain[4:], " " + shown.lower() + " "):
        page = expect(page_for(loose), 200)
        assert shown in page.text and ns.path in page.text, loose
    for bad in ("A" + plain[1:], plain[:7] + "0", plain[:4] + "-" + "E" + plain[5:], "BCDF-GHJ"):
        refused(decide(bad), 400, "invalid_request")
        expect(page_for(bad), 400)
    # A well-formed code that names no request is a different refusal, so the one above is not a failed lookup.
    other = "".join(ALPHABET[(ALPHABET.index(c) + 1) % len(ALPHABET)] for c in plain)
    refused(decide(other), 410, "code_used")
    assert pending(request["device_code"], key), "no bad or other code approved this request"
    expect(decide(plain[:4].lower() + " " + plain[4:].lower()), 200)
    body(poll(request["device_code"], key))


@pytest.mark.signin
def test_user_code_page_needs_sign_in(ns):
    key = new_key()
    request = started(f"{ns.path}:write")
    page = expect(page_for(request["user_code"], client(None)), 200)
    assert "signed in" in page.text
    assert ns.path not in page.text and "Approve" not in page.text and request["user_code"] not in page.text
    refused(decide(request["user_code"], who=client(None)), 403, "human_required")
    refused(decide(request["user_code"], "deny", who=client(None)), 403, "human_required")
    refused(decide(request["user_code"], headers={"Sec-Fetch-Site": "cross-site"}), 403, "cross_site")
    refused(decide(request["user_code"], headers={"Origin": "https://evil.example"}), 403, "cross_site")
    assert pending(request["device_code"], key), "no refused approval approved it"


@pytest.mark.signin
def test_the_approver_must_cover_the_scope():
    """An admin who does not cover a request learns nothing about it: it answers as an unknown code does, and names no namespace."""
    key = new_key()
    where = new_path().replace('conf/', 'elsewhere/', 1)
    request = started(f"{where}:read")
    plain = request["user_code"].replace("-", "")
    unknown = "".join(ALPHABET[(ALPHABET.index(c) + 1) % len(ALPHABET)] for c in plain)
    for code in (request["user_code"], unknown):
        page = expect(page_for(code), 410)
        assert where not in page.text and "elsewhere" not in page.text
    for action in ("approve", "deny"):
        uncovered, missing = decide(request["user_code"], action), decide(unknown, action)
        assert refused(uncovered, 410, "code_used") == refused(missing, 410, "code_used"), "an uncovered code answers as an unknown one"
        assert "elsewhere" not in uncovered.text
    assert pending(request["device_code"], key)


@pytest.mark.parametrize("right", ["admin", "maintain"])
def test_a_device_scope_holds_no_admin_or_maintain(ns, right):
    """Admin grants come only from the connect page or the admin tool, and maintain keeps its capped life (§6a)."""
    oauth_refusal(device_request(f"{ns.path}:{right}"), 400, "invalid_scope")
    oauth_refusal(device_request(f"{ns.path}:read {ns.path}:{right}"), 400, "invalid_scope")


@pytest.mark.signin
def test_an_unknown_action_approves_nothing(ns):
    key = new_key()
    request = started(f"{ns.path}:write")
    for action in ("yes", "", None):
        expect(decide(request["user_code"], action), 422)
    assert pending(request["device_code"], key)


def test_a_device_scope_follows_the_grant_rules(ns):
    """A scope may name several namespaces (§12 Scopes). Each item follows §6 and §6a, and a bad item refuses the whole request."""
    other = new_path()
    body(device_request(f"{ns.path}:read {other}:read"))
    oauth_refusal(device_request(f"{ns.path}:read {other.rsplit('/', 1)[0]}:maintain"), 400, "invalid_scope")
    body(device_request(f"{ns.path}:read {ns.path}:write"))
    oauth_refusal(device_request(f"{ns.path.rsplit('/', 1)[0]}:maintain"), 400, "invalid_scope")
    oauth_refusal(device_request(f"{ns.path}:root"), 400, "invalid_scope")
    oauth_refusal(device_request(""), 400, "invalid_scope")
    oauth_refusal(device_request(None), 400, "invalid_scope")
    resp = client(None).post("/oauth/device", json={"scope": f"{ns.path}:read"})
    oauth_refusal(resp, 400, "invalid_request")


@pytest.mark.signin
def test_a_moved_namespace_refuses_approval_and_the_poll(ns):
    """§1a: at approval, 410 moved. At the poll, 410 moved after the proof check, as a refresh does, and the request stays usable."""
    key = new_key()
    first, second = started(f"{ns.path}:write"), started(f"{ns.path}:write")
    expect(decide(second["user_code"]), 200)
    expect(client().post(ns.url("/moved")), 200)
    try:
        assert set(refused(decide(first["user_code"]), 410, "moved")) == {"error", "message", "hint"}
        oauth_refusal(poll(second["device_code"]), 401, "dpop_required", second["device_code"])   # no proof: the move is not shown
        resp = poll(second["device_code"], key)
        assert set(refused(resp, 410, "moved")) == {"error", "message", "hint"}
        assert second["device_code"] not in resp.text
    finally:
        expect(client().delete(ns.url("/moved")), 200)
    assert body(poll(second["device_code"], key))["token_type"] == "DPoP", "the refusal did not spend the request"
    expect(decide(first["user_code"]), 200)


@pytest.mark.signin
def test_the_verification_uri_asks_a_signed_in_person_for_the_code(ns):
    request = started(f"{ns.path}:read")
    path = "/" + request["verification_uri"].split("://", 1)[1].split("/", 1)[1]
    page = expect(human().get(path), 200)
    assert "<input" in page.text and "default-src 'none'" in page.headers["content-security-policy"]
    assert "signed in" in expect(client(None).get(path), 200).text


def approved_grant(scope, key):
    """A device grant on scope, approved by the conformance admin, and its token reply."""
    request = started(scope)
    oauth_refusal(poll(request["device_code"], key), 400, "authorization_pending")
    expect(decide(request["user_code"]), 200)
    return request, poll(request["device_code"], key)


def frozen(n):
    expect(client().post(n.url("/moved")), 200)


def thawed(n):
    expect(client().delete(n.url("/moved")), 200)


@pytest.mark.signin
def test_a_device_grant_covers_several_namespaces(ns):
    """One device request, one approval, one grant with an entry for each namespace. Each entry keeps its own rights."""
    key, other = new_key(), NS(new_path())
    expect(other.init(base_manifest(other.app)), 200)
    expect(other.put("items", "x", {"v": 1}), 200)
    _, resp = approved_grant(f"{ns.path}:write {other.path}:read", key)
    reply = body(resp)
    assert sorted(reply["scope"].split()) == sorted([f"{ns.path}:write", f"{other.path}:read"]), reply
    assert reply["refresh_token"].startswith("dr_")
    token = reply["access_token"]
    expect(signed(key, token, "PUT", f"/ns/{ns.path}/docs/items/a", json={"v": 1}), 200)
    expect(signed(key, token, "GET", f"/ns/{other.path}/docs/items/x"), 200)
    refused(signed(key, token, "PUT", f"/ns/{other.path}/docs/items/y", json={"v": 1}), 403, "forbidden")
    me = body(signed(key, token, "GET", "/whoami"))
    assert sorted((g["ns"], tuple(g["rights"])) for g in me["grants"]) == sorted([(ns.path, ("read", "write")), (other.path, ("read",))])


@pytest.mark.signin
def test_an_ancestor_device_grant_sees_a_frozen_instance_below(ns):
    """An entry on an ancestor reaches every instance below it. A frozen one refuses the poll and the refresh with 410 moved (§1a),
    after the proof check, and the request and the refresh token stay usable."""
    key = new_key()
    scope = f"{PROVIDER}/{ns.app}:write"
    request = started(scope)
    oauth_refusal(poll(request["device_code"], key), 400, "authorization_pending")
    expect(decide(request["user_code"]), 200)
    frozen(ns)
    try:
        oauth_refusal(poll(request["device_code"]), 401, "dpop_required")
        assert set(refused(poll(request["device_code"], key), 410, "moved")) == {"error", "message", "hint"}
    finally:
        thawed(ns)
    reply = body(poll(request["device_code"], key))
    assert reply["scope"] == f"{scope}", reply
    frozen(ns)
    try:
        assert set(refused(refresh(reply["refresh_token"], key, origin=None), 410, "moved")) == {"error", "message", "hint"}
    finally:
        thawed(ns)
    assert body(refresh(reply["refresh_token"], key, origin=None))["access_token"] == reply["access_token"]


@pytest.mark.signin
def test_a_frozen_second_entry_refuses_the_poll_and_the_refresh(ns):
    """Any entry's namespace counts, not only the first one."""
    key, other = new_key(), NS(new_path())
    expect(other.init(base_manifest(other.app)), 200)
    first, second = sorted([ns, other], key=lambda n: n.path)
    request = started(f"{first.path}:write {second.path}:read")
    oauth_refusal(poll(request["device_code"], key), 400, "authorization_pending")
    expect(decide(request["user_code"]), 200)
    frozen(second)
    try:
        refused(poll(request["device_code"], key), 410, "moved")
    finally:
        thawed(second)
    reply = body(poll(request["device_code"], key))
    frozen(second)
    try:
        refused(refresh(reply["refresh_token"], key, origin=None), 410, "moved")
    finally:
        thawed(second)
    body(refresh(reply["refresh_token"], key, origin=None))


@pytest.mark.signin
def test_an_ancestor_request_over_a_frozen_instance_is_refused_at_approval(ns):
    """Approval checks every namespace an entry covers, as the poll does. The refused request stays undecided."""
    key = new_key()
    request = started(f"{PROVIDER}/{ns.app}:write")
    frozen(ns)
    try:
        assert set(refused(decide(request["user_code"]), 410, "moved")) == {"error", "message", "hint"}
    finally:
        thawed(ns)
    assert pending(request["device_code"], key), "the refusal decided nothing"
    expect(decide(request["user_code"]), 200)
    body(poll(request["device_code"], key))


@pytest.mark.signin
def test_the_second_entry_audits_a_refresh(ns):
    """Each namespace's audit shows what reaches it: a refresh of a grant with several entries is recorded under each."""
    key, other = new_key(), NS(new_path())
    expect(other.init(base_manifest(other.app)), 200)
    _, resp = approved_grant(f"{ns.path}:write {other.path}:read", key)
    reply = body(resp)
    body(refresh(reply["refresh_token"], key, origin=None))
    for n in (ns, other):
        ops = [item["op"] for item in body(client().get(n.url("/audit")))["items"]]
        assert "grant.refresh" in ops and "device.redeem" in ops, (n.path, ops)


@pytest.mark.signin
def test_a_device_reply_keeps_the_request_order(ns):
    """§12: the token reply's scope and connection_string follow the order of the request's scope."""
    key = new_key()
    late = f"{PROVIDER}/z-{ns.app}/one"
    _, resp = approved_grant(f"{late}:write {ns.path}:read", key)
    reply = body(resp)
    assert reply["scope"].split() == [f"{late}:write", f"{ns.path}:read"], reply
    assert reply["connection_string"].endswith("/" + late)
