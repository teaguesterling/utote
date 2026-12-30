"""The DPoP proof checker (servers/utotepy/utotepy/dpop.py), pure unit tests: no daemon. Each failed check has one test that names the check."""
import base64, hashlib, json, uuid
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from utotepy.dpop import IAT_WINDOW, REPLAY_WINDOW, ProofError, Replay, thumbprint, verify

NOW = 1_800_000_000.0
HOSTS = {"localhost", "127.0.0.1"}
TOKEN = "ds_sometoken"
MISSING = object()


def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def jwk_of(key):
    n = key.public_key().public_numbers()
    return {"kty": "EC", "crv": "P-256", "x": b64(n.x.to_bytes(32, "big")), "y": b64(n.y.to_bytes(32, "big"))}


def make_proof(key, header=None, payload=None, token=None, sign_with=None, raw_payload=None):
    """Sign a proof. header and payload map a name to a value; MISSING removes the name."""
    h = {"typ": "dpop+jwt", "alg": "ES256", "jwk": jwk_of(key)}
    p = {"htm": "GET", "htu": "http://localhost/whoami", "iat": int(NOW), "jti": uuid.uuid4().hex}
    if token is not None:
        p["ath"] = b64(hashlib.sha256(token.encode()).digest())
    for target, over in ((h, header or {}), (p, payload or {})):
        for k, v in over.items():
            if v is MISSING:
                target.pop(k, None)
            else:
                target[k] = v
    signing = b64(json.dumps(h).encode()) + "." + b64((raw_payload or json.dumps(p)).encode())
    r, s = decode_dss_signature((sign_with or key).sign(signing.encode(), ec.ECDSA(hashes.SHA256())))
    return signing + "." + b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


@pytest.fixture
def key():
    return ec.generate_private_key(ec.SECP256R1())


def check(proof, **kw):
    args = dict(method="GET", path="/whoami", hosts=HOSTS, public_host=None, token=None, now=NOW, replay=Replay())
    args.update(kw)
    return verify(proof, **args)


def fails(proof, expected, **kw):
    with pytest.raises(ProofError) as e:
        check(proof, **kw)
    assert e.value.check == expected


def test_a_good_proof_returns_the_thumbprint(key):
    got = check(make_proof(key))
    assert got == thumbprint(jwk_of(key))
    assert len(got) == 43


def test_the_ec_thumbprint_matches_an_independent_tool():
    # Computed once with Node, over the canonical JSON {"crv","kty","x","y"}:
    #   node -e 'const c=require("crypto");(async()=>{const k=c.generateKeyPairSync("ec",{namedCurve:"P-256"});
    #     const j=k.publicKey.export({format:"jwk"});const d=await c.subtle.digest("SHA-256",
    #     Buffer.from(JSON.stringify({crv:j.crv,kty:j.kty,x:j.x,y:j.y})));
    #     console.log(JSON.stringify(j),Buffer.from(d).toString("base64url"))})()'
    jwk = {"kty": "EC", "x": "hpyVxrtiZTOGQBB959QZVFESCF-fxBM3yGfj6y-JScw", "y": "jY0L9biln_hQKZylRvYX2WoSHv6jA3n3Pm4KcZqkf-Q", "crv": "P-256"}
    assert thumbprint(jwk) == "8bmJygKQp5HDIklL_tTCHgF-s5k3HOjhuoJZW7_IcO8"


def test_wrong_typ_fails(key):
    fails(make_proof(key, header={"typ": "JWT"}), "typ")


def test_alg_rs256_fails(key):
    fails(make_proof(key, header={"alg": "RS256"}), "alg")


def test_alg_none_fails(key):
    fails(make_proof(key, header={"alg": "none"}), "alg")


def test_a_jwk_with_a_private_part_fails(key):
    fails(make_proof(key, header={"jwk": {**jwk_of(key), "d": "AAAA"}}), "jwk")


def test_a_bad_signature_fails(key):
    fails(make_proof(key, sign_with=ec.generate_private_key(ec.SECP256R1())), "signature")


def test_not_three_parts_fails(key):
    fails("a.b", "format")
    fails(make_proof(key) + ".x", "format")
    fails("!!.!!.!!", "format")


def test_wrong_htm_fails(key):
    fails(make_proof(key, payload={"htm": "POST"}), "htm")


def test_htu_with_another_host_fails(key):
    fails(make_proof(key, payload={"htu": "http://evil.example/whoami"}), "htu")


def test_htu_with_http_for_a_non_localhost_host_fails(key):
    fails(make_proof(key, payload={"htu": "http://kitchen.example/whoami"}), "htu", hosts={"kitchen.example"})


def test_htu_with_a_different_path_fails(key):
    fails(make_proof(key, payload={"htu": "http://localhost/other"}), "htu")


def test_htu_with_a_query_string_fails(key):
    fails(make_proof(key, payload={"htu": "http://localhost/whoami?a=1"}), "htu")


def test_an_encoded_htu_path_matches_the_decoded_request_path(key):
    p = make_proof(key, payload={"htu": "http://localhost/ns/home/a%20b/kv"})
    assert check(p, path="/ns/home/a b/kv") == thumbprint(jwk_of(key))


def test_iat_301_seconds_old_fails(key):
    assert IAT_WINDOW == 300
    fails(make_proof(key, payload={"iat": int(NOW) - 301}), "iat")


def test_iat_301_seconds_ahead_fails(key):
    fails(make_proof(key, payload={"iat": int(NOW) + 301}), "iat")


def test_ath_missing_with_a_token_fails(key):
    fails(make_proof(key), "ath", token=TOKEN)


def test_ath_present_without_a_token_fails(key):
    fails(make_proof(key, token=TOKEN), "ath")


def test_ath_wrong_fails(key):
    fails(make_proof(key, token="other"), "ath", token=TOKEN)


def test_ath_right_passes(key):
    assert check(make_proof(key, token=TOKEN), token=TOKEN) == thumbprint(jwk_of(key))


def test_a_replayed_jti_fails(key):
    replay = Replay()
    p = make_proof(key, payload={"jti": "same"})
    check(p, replay=replay)
    fails(p, "jti", replay=replay)


def test_a_missing_jti_fails(key):
    fails(make_proof(key, payload={"jti": MISSING}), "jti")


def test_jkt_mismatch_fails(key):
    fails(make_proof(key), "key", jkt="x" * 43)


def test_jkt_match_passes(key):
    assert check(make_proof(key), jkt=thumbprint(jwk_of(key)))


def test_a_failed_proof_does_not_use_up_its_jti(key):
    replay = Replay()
    fails(make_proof(key, payload={"jti": "j1", "htm": "POST"}), "htm", replay=replay)
    assert check(make_proof(key, payload={"jti": "j1"}), replay=replay)


def test_tailscale_serve_https_public_host_is_accepted(key):
    kw = dict(hosts={"127.0.0.1"}, public_host="kitchen.tail1.ts.net")
    assert check(make_proof(key, payload={"htu": "https://kitchen.tail1.ts.net/whoami"}), **kw)
    fails(make_proof(key, payload={"htu": "http://kitchen.tail1.ts.net/whoami"}), "htu", **kw)


def test_htu_port_is_ignored_like_the_host_guard(key):
    p = make_proof(key, payload={"htu": "http://127.0.0.1:18787/whoami"})
    assert check(p, hosts={"127.0.0.1"})


def test_replay_forgets_after_the_window():
    assert REPLAY_WINDOW == 600
    r = Replay()
    assert r.fresh("a", 0)
    assert not r.fresh("a", 599)
    assert r.fresh("a", 601)


def test_replay_holds_a_jti_for_the_whole_iat_window_on_both_sides():
    """iat accepts up to 300 s either way. A proof first used at iat-300 must still be refused at iat+300, which is 600 s later."""
    r = Replay()
    assert r.fresh("a", 0)
    assert not r.fresh("a", 600)
    assert r.fresh("a", 600.001)


ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"


def test_a_nan_or_infinite_iat_fails(key):
    fails(make_proof(key, payload={"iat": float("nan")}), "format")
    fails(make_proof(key, payload={"iat": float("inf")}), "format")
    fails(make_proof(key, raw_payload='{"htm":"GET","htu":"http://localhost/whoami","iat":1e999,"jti":"a"}'), "iat")


def test_a_non_alphabet_or_standard_base64_part_fails(key):
    head, body, sig = make_proof(key).split(".")
    fails(f"{head}.{body}.{sig[:-2]}+/", "format")
    fails(f"{head}.{body}.{sig[:-2]}!!", "format")
    fails(f"{head}.{body}.{sig}=", "format")


def test_a_non_canonical_jwk_coordinate_fails(key):
    jwk = jwk_of(key)
    jwk["x"] = jwk["x"][:-1] + ALPHABET[ALPHABET.index(jwk["x"][-1]) | 1]
    fails(make_proof(key, header={"jwk": jwk}), "jwk")


def test_a_jwk_with_extra_members_fails(key):
    fails(make_proof(key, header={"jwk": {**jwk_of(key), "kid": "k1"}}), "jwk")


def test_http_on_ipv6_loopback_fails(key):
    fails(make_proof(key, payload={"htu": "http://[::1]/whoami"}), "htu", hosts={"::1"})
