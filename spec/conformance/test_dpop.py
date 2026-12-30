"""Key-bound tokens (CONTRACT §0 and §7, RFC 9449 subset). A copied token opens nothing without the key it was issued to."""
import base64, hashlib, json, os, time
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from conftest import BASE, HUMAN, NS, ROOT, base_manifest, body, client, expect, mint, new_path, refused

GOOD = "https://app.example"
REQUIRED_HINT = "This token works only with the key it was issued to. Connect this device again."
CHALLENGE = 'DPoP error="invalid_dpop_proof", algs="ES256"'
CLOCK_HINT = "This device's clock is more than 5 minutes off. Correct the clock, then try again."


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def new_key():
    return ec.generate_private_key(ec.SECP256R1())


def jwk(key):
    numbers = key.public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256", "x": b64(numbers.x.to_bytes(32, "big")), "y": b64(numbers.y.to_bytes(32, "big"))}


def thumbprint(key):
    """RFC 7638, written here and not imported, so a shared bug cannot pass both sides."""
    j = jwk(key)
    return b64(hashlib.sha256(json.dumps({"crv": j["crv"], "kty": j["kty"], "x": j["x"], "y": j["y"]}, separators=(",", ":")).encode()).digest())


def proof(key, method, path, token=None, iat=None, jti=None):
    header = {"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk(key)}
    payload = {"jti": jti or b64(os.urandom(16)), "htm": method, "htu": BASE + path, "iat": int(time.time()) if iat is None else iat}
    if token is not None:
        payload["ath"] = b64(hashlib.sha256(token.encode()).digest())
    signing = b64(json.dumps(header).encode()) + "." + b64(json.dumps(payload).encode())
    r, s = decode_dss_signature(key.sign(signing.encode(), ec.ECDSA(hashes.SHA256())))
    return signing + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def signed(key, token, method, path, **kw):
    """One request with Authorization: DPoP and one fresh proof."""
    return client(None).request(method, path, headers={"Authorization": f"DPoP {token}", "DPoP": proof(key, method, path, token)}, **kw)


def bound_grant(ns, key, rights=("write",)):
    return body(mint(ns.path, list(rights), jkt=thumbprint(key)))["token"]


def dpop_refusal(resp, code):
    data = refused(resp, 401, code)
    assert resp.headers.get("www-authenticate") == CHALLENGE, resp.headers
    return data


# --- bound grants ---

def test_a_grant_made_with_jkt_refuses_bearer(ns):
    token = bound_grant(ns, new_key())
    data = dpop_refusal(client(token).get("/whoami"), "dpop_required")
    assert data["hint"] == REQUIRED_HINT


def test_a_bound_grant_accepts_a_signed_request(ns):
    key = new_key()
    token = bound_grant(ns, key)
    who = body(signed(key, token, "GET", "/whoami"))
    assert who["bound"] is True
    expect(signed(key, token, "PUT", ns.doc("items", "a"), json={"x": 1}), 200)
    assert body(signed(key, token, "GET", ns.doc("items", "a")))["body"] == {"x": 1}
    assert body(client(body(mint(ns.path, ["read"]))["token"]).get("/whoami"))["bound"] is False


def test_a_proof_on_an_unbound_grant_is_refused(ns):
    token = body(mint(ns.path, ["read"]))["token"]
    dpop_refusal(signed(new_key(), token, "GET", "/whoami"), "dpop_invalid")
    dpop_refusal(signed(new_key(), ROOT, "GET", "/whoami"), "dpop_invalid")   # the root token is never bound


def bad_proofs(key, token, path):
    """Each case: (name, the check the message names, headers to send)."""
    auth = ("Authorization", f"DPoP {token}")
    replayed = proof(key, "GET", path, token)
    expect(client(None).get(path, headers=[auth, ("DPoP", replayed)]), 200)   # first use of this jti is fine
    other = b64(os.urandom(32))
    return {
        "wrong_key": ("key", [auth, ("DPoP", proof(new_key(), "GET", path, token))]),
        "replayed_jti": ("jti", [auth, ("DPoP", replayed)]),
        "iat_out_of_window": ("iat", [auth, ("DPoP", proof(key, "GET", path, token, iat=int(time.time()) - 1000))]),
        "wrong_ath": ("ath", [auth, ("DPoP", proof(key, "GET", path, other))]),
        "two_dpop_headers": ("format", [auth, ("DPoP", proof(key, "GET", path, token)), ("DPoP", proof(key, "GET", path, token))]),
        "no_dpop_header": ("format", [auth]),
    }


@pytest.mark.parametrize("case", ["wrong_key", "replayed_jti", "iat_out_of_window", "wrong_ath", "two_dpop_headers", "no_dpop_header"])
def test_each_bad_proof_is_dpop_invalid_and_names_the_check(ns, case):
    key = new_key()
    token = bound_grant(ns, key)
    check, headers = bad_proofs(key, token, "/whoami")[case]
    resp = client(None).get("/whoami", headers=headers)
    data = dpop_refusal(resp, "dpop_invalid")
    assert check in data["message"], data
    assert token not in resp.text
    for name, value in headers:
        if name == "DPoP":
            assert value not in resp.text and value.split(".")[2] not in resp.text


def test_an_iat_failure_tells_the_person_to_fix_the_clock(ns):
    """A clock that is off is the one proof failure a person can fix on the device, so it gets its own hint."""
    key = new_key()
    token = bound_grant(ns, key)
    resp = client(None).get("/whoami", headers={"Authorization": f"DPoP {token}", "DPoP": proof(key, "GET", "/whoami", token, iat=int(time.time()) + 400)})
    assert dpop_refusal(resp, "dpop_invalid")["hint"] == CLOCK_HINT
    other = client(None).get("/whoami", headers={"Authorization": f"DPoP {token}", "DPoP": proof(new_key(), "GET", "/whoami", token)})
    assert dpop_refusal(other, "dpop_invalid")["hint"] != CLOCK_HINT, "only the iat check names the clock"


def test_a_percent_encoded_doc_key_works_bound():
    """Review Focus 1: the client signs the encoded URL, and the server compares it decoded."""
    n = NS(new_path())
    manifest = base_manifest(n.app)
    manifest["needs"]["docs"]["free"] = {"key": "{name}", "sealed": False}
    expect(n.init(manifest), 200)
    key = new_key()
    token = bound_grant(n, key)
    path = n.doc("free", "a b é")
    assert "%20" in path and "%C3%A9" in path, path
    expect(signed(key, token, "PUT", path, json={"v": 1}), 200)
    assert body(signed(key, token, "GET", path))["body"] == {"v": 1}


# --- connect ---

def human():
    c = client(None)
    c.headers.update(HUMAN)
    return c


def connect_code(ns, jkt=None):
    query = {"app": ns.app, "return": GOOD + "/app", **({"dpop_jkt": jkt} if jkt else {})}
    page = expect(human().get("/connect", params=query), 200).text
    if jkt:
        assert jkt in page, "the connect page carries dpop_jkt to approve"
    form = {"app": ns.app, "ns": ns.path, "rights": ["read", "write"], "return": GOOD + "/app", **({"dpop_jkt": jkt} if jkt else {})}
    redirect = body(human().post("/connect/approve", json=form))["redirect"]
    return redirect.split("#code=", 1)[1]


def redeem(code, key=None):
    headers = {"Origin": GOOD, **({"DPoP": proof(key, "POST", "/connect/redeem")} if key else {})}
    return client(None).post("/connect/redeem", json={"code": code}, headers=headers)


@pytest.mark.signin
def test_a_code_started_with_dpop_jkt_needs_that_key(ns):
    key = new_key()
    code = connect_code(ns, thumbprint(key))
    data = dpop_refusal(redeem(code), "dpop_required")
    assert data["hint"] == REQUIRED_HINT
    dpop_refusal(redeem(code, new_key()), "dpop_required")
    token = body(redeem(code, key))["token"]
    assert body(signed(key, token, "GET", "/whoami"))["bound"] is True
    dpop_refusal(client(token).get("/whoami"), "dpop_required")


@pytest.mark.signin
def test_a_code_without_dpop_jkt_redeems_bearer_or_bound(ns):
    token = body(redeem(connect_code(ns)))["token"]
    assert body(client(token).get("/whoami"))["bound"] is False
    key = new_key()
    token = body(redeem(connect_code(ns), key))["token"]
    assert body(signed(key, token, "GET", "/whoami"))["bound"] is True


@pytest.mark.signin
def test_dpop_jkt_on_approve_is_checked(ns):
    form = {"app": ns.app, "ns": ns.path, "rights": ["read"], "return": GOOD + "/app", "dpop_jkt": "short"}
    refused(human().post("/connect/approve", json=form), 422, "invalid")


# --- CORS and create ---

def test_cors_preflight_allows_dpop(ns):
    expect(mint(ns.path, ["write"], kind="human", origins=[GOOD]), 200)
    resp = client(None).options(ns.doc("items", "a"), headers={
        "Origin": GOOD, "Access-Control-Request-Method": "PUT", "Access-Control-Request-Headers": "authorization,dpop"})
    assert resp.headers.get("access-control-allow-origin") == GOOD
    assert "dpop" in resp.headers.get("access-control-allow-headers", "").lower()


def test_jkt_on_grant_create_is_checked(ns):
    refused(mint(ns.path, ["read"], jkt="short"), 422, "invalid")
    refused(mint(ns.path, ["read"], jkt=7), 422, "invalid")
