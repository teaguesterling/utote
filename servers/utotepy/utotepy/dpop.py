"""DPoP proof checker (RFC 9449 subset): ES256 only, one proof per request. verify() returns the proof key's RFC 7638 thumbprint
or raises ProofError whose .check names the failed check. The replay cache runs last, so a bad proof does not use up its jti."""
import base64, hashlib, json, math, re, threading
from urllib.parse import unquote, urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

IAT_WINDOW = 300
REPLAY_WINDOW = 600
LOOPBACK = {"localhost", "127.0.0.1"}
JWK_MEMBERS = {"kty", "crv", "x", "y"}


class ProofError(Exception):
    def __init__(self, check, message=""):
        super().__init__(message or check)
        self.check = check


def _unb64(s):
    """Strict base64url: the alphabet only, and only the canonical form (no stray trailing bits)."""
    if not isinstance(s, str) or not re.fullmatch(r"[A-Za-z0-9_-]*", s) or len(s) % 4 == 1:
        raise ValueError("not base64url")
    raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    if _b64(raw) != s:
        raise ValueError("not canonical base64url")
    return raw


def _no_constant(name):
    raise ValueError("non-finite number " + name)


def _b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def thumbprint(jwk):
    canon = json.dumps({"crv": jwk["crv"], "kty": jwk["kty"], "x": jwk["x"], "y": jwk["y"]}, separators=(",", ":"))
    return _b64(hashlib.sha256(canon.encode()).digest())


class Replay:
    def __init__(self, window=REPLAY_WINDOW):
        self.window, self.seen, self.lock = window, {}, threading.Lock()

    def fresh(self, jti, now):
        with self.lock:
            self.seen = {j: t for j, t in self.seen.items() if now - t <= self.window}
            if jti in self.seen:
                return False
            self.seen[jti] = now
            return True


def _parts(proof):
    parts = proof.split(".") if isinstance(proof, str) else []
    if len(parts) != 3:
        raise ProofError("format", "a proof has three parts")
    try:
        header, payload = (json.loads(_unb64(p), parse_constant=_no_constant) for p in parts[:2])
        sig = _unb64(parts[2])
    except ValueError:
        raise ProofError("format", "the proof is not base64url JSON")
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ProofError("format", "header and payload are objects")
    return header, payload, sig, parts[0] + "." + parts[1]


def _public_key(jwk):
    if (not isinstance(jwk, dict) or set(jwk) != JWK_MEMBERS or jwk["kty"] != "EC" or jwk["crv"] != "P-256"
            or not isinstance(jwk["x"], str) or not isinstance(jwk["y"], str)):
        raise ProofError("jwk", "the key is not a public P-256 JWK")
    try:
        x, y = _unb64(jwk["x"]), _unb64(jwk["y"])
        if len(x) != 32 or len(y) != 32:
            raise ValueError("coordinate size")
        return ec.EllipticCurvePublicNumbers(int.from_bytes(x, "big"), int.from_bytes(y, "big"), ec.SECP256R1()).public_key()
    except ValueError:
        raise ProofError("jwk", "the key is not a point on P-256")


def _check_htu(htu, path, hosts, public_host):
    try:
        u = urlsplit(htu) if isinstance(htu, str) else None
        host = u.hostname if u else None
        if u:
            u.port  # a bad port raises ValueError
    except ValueError:
        raise ProofError("htu", "htu is not a URL")
    if not u or u.scheme not in ("http", "https") or not host:
        raise ProofError("htu", "htu is not a URL")
    if host not in hosts and host != public_host:
        raise ProofError("htu", "htu host is not this store")
    if u.scheme == "http" and host not in LOOPBACK:
        raise ProofError("htu", "htu must be https except on loopback")
    if u.query or u.fragment or "?" in htu or "#" in htu:
        raise ProofError("htu", "htu has no query or fragment")
    if unquote(u.path) != path:
        raise ProofError("htu", "htu path is not the request path")


def verify(proof, *, method, path, hosts, public_host, token, now, replay, jkt=None):
    header, payload, sig, signing = _parts(proof)
    if header.get("typ") != "dpop+jwt":
        raise ProofError("typ", "typ must be dpop+jwt")
    if header.get("alg") != "ES256":
        raise ProofError("alg", "only ES256 is accepted")
    jwk = header.get("jwk")
    pub = _public_key(jwk)
    if len(sig) != 64:
        raise ProofError("signature", "bad signature")
    try:
        pub.verify(encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big")), signing.encode(), ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise ProofError("signature", "bad signature")
    if payload.get("htm") != method:
        raise ProofError("htm", "htm is not the request method")
    _check_htu(payload.get("htu"), path, hosts, public_host)
    iat = payload.get("iat")
    if isinstance(iat, bool) or not isinstance(iat, (int, float)) or not math.isfinite(iat) or abs(now - iat) > IAT_WINDOW:
        raise ProofError("iat", "iat is outside the window")
    ath = payload.get("ath")
    if token is None:
        if "ath" in payload:
            raise ProofError("ath", "ath without a token")
    elif ath != _b64(hashlib.sha256(token.encode()).digest()):
        raise ProofError("ath", "ath does not match the token")
    jti = payload.get("jti")
    if not isinstance(jti, str) or not jti:
        raise ProofError("jti", "jti is required")
    thumb = thumbprint(jwk)
    if jkt is not None and thumb != jkt:
        raise ProofError("key", "the proof key is not the bound key")
    if not replay.fresh(jti, now):
        raise ProofError("jti", "jti was already used")
    return thumb
