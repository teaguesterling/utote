"""Refresh tokens (CONTRACT §12 Refresh tokens, §0 Origins). A refresh token extends a key-bound grant, and only the grant's key can use it.
A replaced token from the same key returns the current pair, so two tabs can refresh at once (Review Focus 1).
A replaced token from another key is a second holder: the grant is revoked."""
import time
import pytest
from conftest import body, client, expect, refused
from test_dpop import CHALLENGE, GOOD, new_key, proof, signed, thumbprint
from test_oauth import code_grant, connect_code, oauth_refusal, pkce_pair, token_request

pytestmark = pytest.mark.signin
DAY = 86400
EVIL = "https://evil.example"


def bound_reply(ns, key, rights=("read", "write")):
    verifier, challenge = pkce_pair()
    return body(code_grant(connect_code(ns, challenge, thumbprint(key), rights=rights), verifier, key))


def refresh(refresh_token, key=None, origin=GOOD, headers=None):
    return token_request({"grant_type": "refresh_token", "refresh_token": refresh_token}, key, origin, headers)


def the_grant(ns):
    """The one grant on this test's namespace, as the root admin lists it."""
    items = body(client().get("/grants", params={"ns": ns.path}))["items"]
    assert len(items) == 1, items
    return items[0]


def works(key, access_token):
    return signed(key, access_token, "GET", "/whoami").status_code == 200


def test_discovery_offers_the_refresh_grant():
    meta = body(client(None).get("/.well-known/oauth-authorization-server"))
    assert "refresh_token" in meta["grant_types_supported"], meta


def test_refresh_extends_the_grant(ns):
    key = new_key()
    first = bound_reply(ns, key)
    before = the_grant(ns)["expires"]
    time.sleep(1.2)   # expires is kept to the second
    resp = refresh(first["refresh_token"], key)
    second = body(resp)
    assert "no-store" in resp.headers.get("cache-control", "")
    assert resp.headers.get("access-control-allow-origin") == GOOD
    assert second["access_token"] == first["access_token"], "a refresh returns the same access token"
    assert second["token_type"] == "DPoP"
    assert second["refresh_token"].startswith("dr_") and len(second["refresh_token"]) == 46
    assert second["refresh_token"] != first["refresh_token"], "each refresh returns a new refresh token"
    assert second["scope"] == first["scope"] and second["connection_string"] == first["connection_string"]
    assert abs(second["expires_in"] - 90 * DAY) < 120, "the grant's original life, counted from the refresh"
    after = the_grant(ns)["expires"]
    assert after > before, (before, after)
    assert works(key, second["access_token"])
    # The replaced token no longer moves the chain on: from the same key it returns the current pair, not a third token.
    again = body(refresh(first["refresh_token"], key))
    assert again["refresh_token"] == second["refresh_token"] and again["access_token"] == first["access_token"]
    assert the_grant(ns)["expires"] == after, "a replaced token extends nothing"
    third = body(refresh(second["refresh_token"], key))
    assert third["refresh_token"] not in (first["refresh_token"], second["refresh_token"])


def test_refresh_needs_the_grants_key(ns):
    key = new_key()
    first = bound_reply(ns, key)
    rt = first["refresh_token"]
    resp = refresh(rt)
    data = oauth_refusal(resp, 401, "dpop_required", rt)
    assert resp.headers.get("www-authenticate") == CHALLENGE and data["hint"]
    resp = refresh(rt, new_key())
    data = oauth_refusal(resp, 401, "dpop_invalid", rt)
    assert "key" in data["message"], data
    assert resp.headers.get("www-authenticate") == CHALLENGE
    # Neither refusal rotated the token or harmed the grant.
    assert works(key, first["access_token"])
    second = body(refresh(rt, key))
    assert second["refresh_token"] != rt


def test_a_bad_proof_on_the_token_route_names_its_check(ns):
    key = new_key()
    rt = bound_reply(ns, key)["refresh_token"]
    stale = {"DPoP": proof(key, "POST", "/oauth/token", iat=int(time.time()) - 1000)}
    resp = token_request({"grant_type": "refresh_token", "refresh_token": rt}, headers=stale)
    assert "iat" in oauth_refusal(resp, 401, "dpop_invalid", rt)["message"]
    wrong_path = {"DPoP": proof(key, "POST", "/whoami")}
    resp = token_request({"grant_type": "refresh_token", "refresh_token": rt}, headers=wrong_path)
    assert "htu" in oauth_refusal(resp, 401, "dpop_invalid", rt)["message"]
    expect(refresh(rt, key), 200)


def test_bearer_grants_get_no_refresh_token(ns):
    verifier, challenge = pkce_pair()
    reply = body(code_grant(connect_code(ns, challenge), verifier))
    assert reply["token_type"] == "Bearer" and "refresh_token" not in reply, reply


@pytest.mark.parametrize("rights", [["read"], ["insert"], ["read", "write"]])
def test_read_insert_and_write_grants_get_one(ns, rights):
    reply = bound_reply(ns, new_key(), rights)
    assert reply["refresh_token"].startswith("dr_") and len(reply["refresh_token"]) == 46


def test_maintain_grants_get_no_refresh_token(ns):
    """A maintain grant's life stays capped at 7 days (§6a)."""
    reply = bound_reply(ns, new_key(), ["maintain"])
    assert "refresh_token" not in reply, reply
    assert abs(reply["expires_in"] - 7 * DAY) < 120


def test_admin_grant_refresh_never_adds_an_expiry(ns):
    """An admin grant does not expire, so it needs no refresh token, and no refresh can give it an expiry."""
    reply = bound_reply(ns, new_key(), ["admin"])
    assert "refresh_token" not in reply and "expires_in" not in reply, reply
    assert the_grant(ns)["expires"] is None


def test_reuse_from_another_key_revokes_the_grant(ns):
    key = new_key()
    first = bound_reply(ns, key)
    second = body(refresh(first["refresh_token"], key))
    resp = refresh(first["refresh_token"], new_key())
    oauth_refusal(resp, 400, "invalid_grant", first["refresh_token"], second["refresh_token"], first["access_token"])
    assert resp.status_code == 400 and resp.headers.get("access-control-allow-origin") == GOOD, "the page can read why"
    revoked = signed(key, first["access_token"], "GET", "/whoami")
    refused(revoked, 401, "unauthenticated")
    oauth_refusal(refresh(second["refresh_token"], key), 400, "invalid_grant", second["refresh_token"])
    oauth_refusal(refresh(first["refresh_token"], key), 400, "invalid_grant", first["refresh_token"])
    assert the_grant_or_none(ns) is None, "GET /grants lists live grants only"


def the_grant_or_none(ns):
    items = body(client().get("/grants", params={"ns": ns.path}))["items"]
    return items[0] if items else None


def test_a_bad_proof_from_another_key_on_a_replaced_token_revokes_nothing(ns):
    """Only a good proof from another key shows a second holder. A proof that fails an earlier check proves nothing."""
    key = new_key()
    first = bound_reply(ns, key)
    second = body(refresh(first["refresh_token"], key))
    stale = {"DPoP": proof(new_key(), "POST", "/oauth/token", iat=int(time.time()) - 1000)}
    resp = token_request({"grant_type": "refresh_token", "refresh_token": first["refresh_token"]}, headers=stale)
    oauth_refusal(resp, 401, "dpop_invalid", first["refresh_token"])
    oauth_refusal(refresh(first["refresh_token"]), 401, "dpop_required", first["refresh_token"])
    assert works(key, first["access_token"])
    assert body(refresh(second["refresh_token"], key))["refresh_token"] != second["refresh_token"]


def test_concurrent_refresh_from_the_same_key_keeps_the_grant(ns):
    """Review Focus 1: two tabs on one device refresh at once. The second sends the token the first just replaced."""
    key = new_key()
    first = bound_reply(ns, key)
    tab_a = body(refresh(first["refresh_token"], key))
    tab_b = body(refresh(first["refresh_token"], key))
    assert tab_b["access_token"] == tab_a["access_token"] == first["access_token"]
    assert tab_b["refresh_token"] == tab_a["refresh_token"], "the current pair"
    assert abs(tab_b["expires_in"] - 90 * DAY) < 120
    assert works(key, first["access_token"])
    # Both tabs now hold the same current token, and it still rotates. The oldest token follows the chain to the newest.
    later = body(refresh(tab_b["refresh_token"], key))
    assert later["refresh_token"] != tab_b["refresh_token"]
    assert body(refresh(first["refresh_token"], key))["refresh_token"] == later["refresh_token"]
    assert works(key, first["access_token"])


def test_an_unknown_refresh_token_is_invalid_grant(ns):
    guess = "dr_" + "x" * 43
    oauth_refusal(refresh(guess, new_key()), 400, "invalid_grant", guess)
    oauth_refusal(refresh(guess), 400, "invalid_grant", guess)   # the grant checks come first (§0)
    oauth_refusal(token_request({"grant_type": "refresh_token"}), 400, "invalid_request")


def test_a_revoked_grant_cannot_be_refreshed_back(ns):
    """DELETE /grants must hold: a refresh never revives a grant."""
    key = new_key()
    first = bound_reply(ns, key)
    expect(client().delete(f"/grants/{the_grant(ns)['id']}"), 200)
    oauth_refusal(refresh(first["refresh_token"], key), 400, "invalid_grant", first["refresh_token"])
    refused(signed(key, first["access_token"], "GET", "/whoami"), 401, "unauthenticated")


def test_refresh_answers_cors_only_for_the_grants_origins(ns):
    key = new_key()
    first = bound_reply(ns, key)
    resp = refresh(first["refresh_token"], key, origin=EVIL)
    data = refused(resp, 403, "origin_refused")
    assert set(data) == {"error", "message", "hint"}, "§12: origin_refused keeps the contract shape"
    assert "access-control-allow-origin" not in resp.headers, "another origin cannot read a refresh reply"
    assert first["refresh_token"] not in resp.text
    resp = refresh(first["refresh_token"], key, origin="null")
    refused(resp, 403, "origin_refused")
    assert "access-control-allow-origin" not in resp.headers
    # A request with no Origin, such as from a machine, is allowed (§0), and gets no CORS headers.
    resp = refresh(first["refresh_token"], key, origin=None)
    second = body(resp)
    assert "access-control-allow-origin" not in resp.headers
    assert second["access_token"] == first["access_token"]
    resp = refresh(second["refresh_token"], key)
    expect(resp, 200)
    assert resp.headers.get("access-control-allow-origin") == GOOD
    # An unknown token names no grant, so no origin is known for it.
    resp = refresh("dr_" + "y" * 43, key, origin=EVIL)
    oauth_refusal(resp, 400, "invalid_grant")
    assert "access-control-allow-origin" not in resp.headers


def test_the_preflight_cannot_see_the_grant_type(ns):
    """A preflight has no body, so it answers as for the code grant. The reply to the POST is what narrows (§0)."""
    resp = client(None).options("/oauth/token", headers={"Origin": EVIL, "Access-Control-Request-Method": "POST",
                                                         "Access-Control-Request-Headers": "content-type,dpop"})
    assert resp.status_code == 204 and resp.headers.get("access-control-allow-origin") == EVIL


def test_the_alias_issues_no_refresh_token(ns):
    """The deprecated alias keeps its old reply, so it has no field for one (§7)."""
    key = new_key()
    verifier, challenge = pkce_pair()
    code = connect_code(ns, challenge, thumbprint(key))
    headers = {"Origin": GOOD, "DPoP": proof(key, "POST", "/connect/redeem")}
    reply = body(client(None).post("/connect/redeem", json={"code": code, "code_verifier": verifier}, headers=headers))
    assert set(reply) == {"token", "connection_string", "ns", "rights"}


def test_a_moved_namespace_refuses_a_refresh(ns):
    """§1a: a frozen namespace takes no writes, and extending its grant is one. The refusal comes after the proof, so it tells a caller
    without the key nothing, and it keeps the contract shape."""
    key = new_key()
    first = bound_reply(ns, key)
    before = the_grant(ns)["expires"]
    expect(client().post(ns.url("/moved")), 200)
    try:
        oauth_refusal(refresh(first["refresh_token"]), 401, "dpop_required", first["refresh_token"])   # no proof: the move is not shown
        time.sleep(1.2)
        resp = refresh(first["refresh_token"], key)
        assert set(refused(resp, 410, "moved")) == {"error", "message", "hint"}
        assert first["refresh_token"] not in resp.text and first["access_token"] not in resp.text
        assert the_grant(ns)["expires"] == before, "the grant is not extended"
    finally:
        expect(client().delete(ns.url("/moved")), 200)
    second = body(refresh(first["refresh_token"], key))   # the refusal did not rotate the token
    assert second["refresh_token"] != first["refresh_token"]
