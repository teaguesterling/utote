"""OAuth 2.1 shapes (CONTRACT §12): discovery, and the authorization-code grant with PKCE on POST /oauth/token.
POST /connect/redeem stays as a deprecated alias, and PKCE applies there too, so the alias is not a way past it."""
import base64, hashlib, os
import pytest
from conftest import body, client, expect, refused
from test_dpop import GOOD, human, new_key, proof, signed, thumbprint

RIGHTS = ["read", "insert", "write", "maintain", "admin"]
FORM = {"Content-Type": "application/x-www-form-urlencoded"}


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def pkce_pair():
    """RFC 7636 S256, written here and not imported, so a shared bug cannot pass both sides."""
    verifier = b64(os.urandom(48))   # 64 characters of [A-Za-z0-9_-]
    return verifier, b64(hashlib.sha256(verifier.encode("ascii")).digest())


def connect_code(ns, challenge=None, jkt=None, rights=("read", "write"), method="S256"):
    extra = {**({"code_challenge": challenge, "code_challenge_method": method} if challenge else {}), **({"dpop_jkt": jkt} if jkt else {})}
    page = expect(human().get("/connect", params={"app": ns.app, "return": GOOD + "/app", **extra}), 200).text
    if challenge:
        assert challenge in page, "the connect page carries code_challenge to approve"
    form = {"app": ns.app, "ns": ns.path, "rights": list(rights), "return": GOOD + "/app", **extra}
    redirect = body(human().post("/connect/approve", json=form))["redirect"]
    return redirect.split("#code=", 1)[1]


def token_request(fields, key=None, origin=GOOD, headers=None):
    sent = {**FORM, **({"Origin": origin} if origin else {}), **({"DPoP": proof(key, "POST", "/oauth/token")} if key else {}), **(headers or {})}
    return client(None).post("/oauth/token", data=fields, headers=sent)


def code_grant(code, verifier=None, key=None, **more):
    return token_request({"grant_type": "authorization_code", "code": code, **({"code_verifier": verifier} if verifier else {}), **more}, key)


def oauth_refusal(resp, status, code, *secrets):
    """The combined shape of §12: OAuth's error and error_description, and the contract's message and hint. Nothing secret comes back."""
    data = refused(resp, status, code)
    assert data.get("error_description"), f"no error_description: {data}"
    assert data["message"] == data["error_description"], data
    for secret in secrets:
        assert secret not in resp.text, "a refusal repeated a code or a verifier"
    return data


# --- discovery ---

def test_discovery_metadata():
    resp = client(None).get("/.well-known/oauth-authorization-server", headers={"Origin": "https://anyone.example"})
    meta = body(resp)
    assert resp.headers.get("access-control-allow-origin") == "*", "public metadata: any page may read it"
    assert "access-control-allow-credentials" not in resp.headers
    assert meta["issuer"].startswith(("https://", "http://localhost", "http://127.0.0.1")), meta
    assert meta["token_endpoint"] == meta["issuer"].rstrip("/") + "/oauth/token", meta
    assert "authorization_code" in meta["grant_types_supported"], meta
    assert meta["dpop_signing_alg_values_supported"] == ["ES256"]
    assert meta["code_challenge_methods_supported"] == ["S256"], "S256 only: plain is never offered"
    assert set(RIGHTS) <= set(meta["scopes_supported"]), meta
    # A provider with no device grant leaves its endpoint out (§12), so the two go together.
    device = "urn:ietf:params:oauth:grant-type:device_code" in meta["grant_types_supported"]
    assert ("device_authorization_endpoint" in meta) == device, meta
    if device:
        assert meta["device_authorization_endpoint"] == meta["issuer"].rstrip("/") + "/oauth/device"


# --- the token endpoint ---

def test_token_endpoint_needs_form_encoding():
    resp = client(None).post("/oauth/token", json={"grant_type": "authorization_code", "code": "guess-a-code"}, headers={"Origin": GOOD})
    oauth_refusal(resp, 400, "invalid_request", "guess-a-code")


def test_unsupported_grant_type():
    oauth_refusal(token_request({"grant_type": "password", "username": "a", "password": "b"}), 400, "unsupported_grant_type")
    oauth_refusal(token_request({"code": "x"}), 400, "invalid_request")
    oauth_refusal(token_request({"grant_type": "authorization_code"}), 400, "invalid_request")


def test_a_repeated_parameter_or_bad_bytes_is_invalid_request():
    raw = client(None).post("/oauth/token", content=b"grant_type=authorization_code&code=a&code=b", headers={**FORM, "Origin": GOOD})
    oauth_refusal(raw, 400, "invalid_request")
    raw = client(None).post("/oauth/token", content=b"grant_type=authorization_code&code=%ff%fe", headers={**FORM, "Origin": GOOD})
    oauth_refusal(raw, 400, "invalid_request")


def test_an_unknown_code_is_invalid_grant():
    oauth_refusal(code_grant("guess-a-code"), 400, "invalid_grant", "guess-a-code")


@pytest.mark.signin
def test_code_with_pkce_needs_the_verifier(ns):
    verifier, challenge = pkce_pair()
    key = new_key()
    code = connect_code(ns, challenge, thumbprint(key))
    resp = code_grant(code, verifier, key)
    reply = body(resp)
    assert resp.headers.get("access-control-allow-origin") == GOOD
    assert "no-store" in resp.headers.get("cache-control", "")
    assert reply["token_type"] == "DPoP"
    assert reply["access_token"].startswith("ds_") and len(reply["access_token"]) == 46
    assert reply["connection_string"].startswith("ds://" + reply["access_token"] + "@") and reply["connection_string"].endswith("/" + ns.path)
    assert set(reply["scope"].split()) == {f"{ns.path}:read", f"{ns.path}:write"}, reply
    assert abs(reply["expires_in"] - 90 * 86400) < 120, "a write grant lasts 90 days"
    assert body(signed(key, reply["access_token"], "GET", "/whoami"))["bound"] is True


@pytest.mark.signin
def test_a_bound_code_grant_gets_a_refresh_token(ns):
    verifier, challenge = pkce_pair()
    key = new_key()
    reply = body(code_grant(connect_code(ns, challenge, thumbprint(key)), verifier, key))
    assert reply["refresh_token"].startswith("dr_") and len(reply["refresh_token"]) == 46


@pytest.mark.signin
def test_an_unbound_code_grant_is_bearer_with_no_refresh_token(ns):
    verifier, challenge = pkce_pair()
    reply = body(code_grant(connect_code(ns, challenge), verifier))
    assert reply["token_type"] == "Bearer"
    assert "refresh_token" not in reply, "a bearer grant gets no refresh token"
    assert body(client(reply["access_token"]).get("/whoami"))["bound"] is False


@pytest.mark.signin
def test_a_grant_that_never_expires_has_no_expires_in(ns):
    verifier, challenge = pkce_pair()
    reply = body(code_grant(connect_code(ns, challenge, rights=["admin"]), verifier))
    assert "expires_in" not in reply, reply


@pytest.mark.signin
def test_wrong_or_missing_verifier_does_not_spend_the_code(ns):
    """Review Focus 2: a new tab lost the verifier. The person must be able to try again from the right tab."""
    verifier, challenge = pkce_pair()
    code = connect_code(ns, challenge)
    oauth_refusal(code_grant(code), 400, "invalid_grant", code)
    wrong, _ = pkce_pair()
    oauth_refusal(code_grant(code, wrong), 400, "invalid_grant", code, wrong)
    oauth_refusal(code_grant(code, verifier[:-1]), 400, "invalid_grant", code)
    expect(code_grant(code, verifier), 200)
    oauth_refusal(code_grant(code, verifier), 400, "invalid_grant", code, verifier)   # now it is spent


@pytest.mark.signin
def test_code_without_challenge_takes_no_verifier(ns):
    verifier, _ = pkce_pair()
    code = connect_code(ns)
    oauth_refusal(code_grant(code, verifier), 400, "invalid_grant", code, verifier)   # the downgrade guard (RFC 9700)
    expect(code_grant(connect_code(ns)), 200)


@pytest.mark.signin
def test_a_downgrade_refusal_does_not_spend_the_code(ns):
    """A verifier sent for a code with no challenge is refused before the code is used, so the same code still redeems without one."""
    verifier, _ = pkce_pair()
    code = connect_code(ns)
    oauth_refusal(code_grant(code, verifier), 400, "invalid_grant", code, verifier)
    expect(code_grant(code), 200)


@pytest.mark.signin
@pytest.mark.parametrize("extra", [
    {"code_challenge": "short", "code_challenge_method": "S256"},
    {"code_challenge": "a" * 43, "code_challenge_method": "plain"},
    {"code_challenge": "a" * 43},
    {"code_challenge_method": "S256"},
    {"code_challenge": "a" * 42 + "=", "code_challenge_method": "S256"},
])
def test_approve_checks_the_challenge(ns, extra):
    """S256 only. A missing method never means plain."""
    form = {"app": ns.app, "ns": ns.path, "rights": ["read"], "return": GOOD + "/app", **extra}
    refused(human().post("/connect/approve", json=form), 422, "invalid")


@pytest.mark.signin
def test_redirect_uri_must_equal_the_return(ns):
    verifier, challenge = pkce_pair()
    code = connect_code(ns, challenge)
    oauth_refusal(code_grant(code, verifier, redirect_uri=GOOD + "/other"), 400, "invalid_grant", code, verifier)
    oauth_refusal(code_grant(code, verifier, redirect_uri=GOOD), 400, "invalid_grant", code, verifier)
    expect(code_grant(code, verifier, redirect_uri=GOOD + "/app"), 200)


@pytest.mark.signin
def test_a_code_with_dpop_jkt_needs_its_proof_on_the_token_route(ns):
    verifier, challenge = pkce_pair()
    key = new_key()
    code = connect_code(ns, challenge, thumbprint(key))
    data = oauth_refusal(code_grant(code, verifier), 401, "dpop_required", code, verifier)
    assert data["hint"]
    oauth_refusal(code_grant(code, verifier, new_key()), 401, "dpop_required", code, verifier)
    expect(code_grant(code, verifier, key), 200)


@pytest.mark.signin
def test_origin_refused_and_moved_keep_the_contract_shape(ns):
    """§12: these two carry error, message and hint, and nothing else (§1a)."""
    verifier, challenge = pkce_pair()
    code = connect_code(ns, challenge)
    resp = token_request({"grant_type": "authorization_code", "code": code, "code_verifier": verifier}, origin="https://evil.example")
    assert set(refused(resp, 403, "origin_refused")) == {"error", "message", "hint"}
    assert code not in resp.text and verifier not in resp.text
    expect(client().post(ns.url("/moved")), 200)
    resp = code_grant(code, verifier)
    assert set(refused(resp, 410, "moved")) == {"error", "message", "hint"}
    expect(client().delete(ns.url("/moved")), 200)
    expect(code_grant(code, verifier), 200)   # neither refusal spent the code


@pytest.mark.signin
def test_the_token_route_answers_cors_like_connect_redeem(ns):
    resp = client(None).options("/oauth/token", headers={"Origin": GOOD, "Access-Control-Request-Method": "POST",
                                                         "Access-Control-Request-Headers": "content-type,dpop"})
    assert resp.status_code == 204 and resp.headers.get("access-control-allow-origin") == GOOD
    assert "dpop" in resp.headers.get("access-control-allow-headers", "").lower()
    resp = code_grant("guess-a-code")
    assert resp.headers.get("access-control-allow-origin") == GOOD, "the page can read the refusal"


@pytest.mark.signin
def test_oauth_errors_carry_both_shapes(ns):
    verifier, challenge = pkce_pair()
    code = connect_code(ns, challenge)
    for resp, status, error in [
        (code_grant(code, "x" * 43), 400, "invalid_grant"),
        (code_grant("guess-a-code", verifier), 400, "invalid_grant"),
        (token_request({"grant_type": "password", "code": code}), 400, "unsupported_grant_type"),
        (client(None).post("/oauth/token", json={"grant_type": "authorization_code", "code": code}, headers={"Origin": GOOD}), 400, "invalid_request"),
    ]:
        data = oauth_refusal(resp, status, error, code, verifier, "guess-a-code")
        assert data["hint"], data


# --- the alias ---

def alias(code, verifier=None, key=None):
    headers = {"Origin": GOOD, **({"DPoP": proof(key, "POST", "/connect/redeem")} if key else {})}
    return client(None).post("/connect/redeem", json={"code": code, **({"code_verifier": verifier} if verifier is not None else {})}, headers=headers)


@pytest.mark.signin
def test_old_connect_redeem_still_works(ns):
    """Review Focus 3: an old adapter keeps its reply and its refusals."""
    code = connect_code(ns)
    reply = body(alias(code))
    assert set(reply) == {"token", "connection_string", "ns", "rights"}, reply
    assert reply["ns"] == ns.path and reply["rights"] == ["read", "write"]
    data = refused(alias(code), 410, "code_used")
    assert "error_description" not in data, "the alias keeps its old shape"
    refused(alias("guess-a-code"), 410, "code_used")


@pytest.mark.signin
def test_the_alias_is_not_a_way_past_pkce(ns):
    verifier, challenge = pkce_pair()
    code = connect_code(ns, challenge)
    refused(alias(code), 400, "invalid_grant")
    refused(alias(code, "y" * 43), 400, "invalid_grant")
    refused(alias(code, 7), 400, "invalid_grant")
    reply = body(alias(code, verifier))
    assert set(reply) == {"token", "connection_string", "ns", "rights"}
    refused(alias(connect_code(ns), verifier), 400, "invalid_grant")   # the downgrade guard holds on the alias too


@pytest.mark.signin
def test_the_alias_treats_an_empty_verifier_as_omitted(ns):
    """The token route drops a blank parameter (RFC 6749 §3.1). The alias does the same, so "" is not a verifier for the downgrade guard."""
    reply = body(alias(connect_code(ns), ""))
    assert set(reply) == {"token", "connection_string", "ns", "rights"}
    verifier, challenge = pkce_pair()
    code = connect_code(ns, challenge)
    refused(alias(code, ""), 400, "invalid_grant")   # an empty verifier is a missing one, for a code with a challenge
    expect(alias(code, verifier), 200)


@pytest.mark.signin
def test_a_code_spent_on_one_route_is_spent_on_the_other(ns):
    verifier, challenge = pkce_pair()
    code = connect_code(ns, challenge)
    expect(alias(code, verifier), 200)
    oauth_refusal(code_grant(code, verifier), 400, "invalid_grant", code)
    code = connect_code(ns, challenge)
    expect(code_grant(code, verifier), 200)
    refused(alias(code, verifier), 410, "code_used")
