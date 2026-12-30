"""The device grant in the reference daemon (CONTRACT §12 The device grant). What only an in-process test can show: an expired request,
the slow_down interval as it grows, the user code's normal form, the store keeping no device code, and the schema step."""
import time
from datetime import timedelta
import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from utotepy.app import Config, create_app
from utotepy.engine import LATEST_DAEMON_SCHEMA, Engine, digest, now, stamp
from utotepy.oauth import normalize_user_code
from test_dpop_proof import make_proof

OWNER = "sam@example.com"
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
HUMAN = {"Tailscale-User-Login": OWNER}
DEVICE = "urn:ietf:params:oauth:grant-type:device_code"


@pytest.mark.parametrize("text", ["BCDF-GHJK", "bcdfghjk", "bcdf ghjk", " BcDf-gHjK ", "BC-DF-GH-JK"])
def test_loose_input_has_one_normal_form(text):
    assert normalize_user_code(text) == "BCDFGHJK"


@pytest.mark.parametrize("text", [
    "ACDF-GHJK", "BCDF-GHJ0", "BCDFGHJ", "BCDFGHJKL", "", None, 12345678,
    "BCDFGHJſ",   # LATIN SMALL LETTER LONG S: str.upper() makes it S, which is in the alphabet
    "BCDFGHß",    # sharp s: str.upper() makes it SS, which would make 8 letters of 7
    "BCDFGHﬀ",    # the ff ligature: str.upper() makes it FF
    "BCDFGHJK",   # KELVIN SIGN: str.lower() makes it k
    "ＢCDFGHJK",   # FULLWIDTH B
    "BCDF\tGHJK", "BCDF_GHJK",
])
def test_a_character_outside_the_alphabet_has_no_normal_form(text):
    assert normalize_user_code(text) is None


def in_process(tmp_path):
    app = create_app(Config({"DS_DATA_DIR": str(tmp_path / "data"), "DS_ROOT_TOKEN": "root", "DS_HUMAN_ADMINS": f"{OWNER}=home"}))
    c = TestClient(app, base_url="http://localhost", raise_server_exceptions=False)
    key = ec.generate_private_key(ec.SECP256R1())
    request = c.post("/oauth/device", data={"scope": "home/a/one:write"}, headers=FORM).json()

    def poll(signer=key):
        proof = make_proof(signer, payload={"htm": "POST", "htu": "http://localhost/oauth/token", "iat": int(time.time())})
        return c.post("/oauth/token", data={"grant_type": DEVICE, "device_code": request["device_code"]}, headers={**FORM, "DPoP": proof})

    return dict(engine=app.state.engine, c=c, request=request, poll=poll, hash=digest(request["device_code"]))


def error_of(resp):
    return resp.status_code, resp.json().get("error")


def test_expired_is_expired_token(tmp_path):
    """The request lasts 600 s. Its expiry is set in the past in the store, because no route moves it and the clock is not ours to move."""
    d = in_process(tmp_path)
    assert error_of(d["poll"]()) == (400, "authorization_pending")
    d["engine"].run("UPDATE device_codes SET expires = ? WHERE device_hash = ?", [stamp(now() - timedelta(seconds=1)), d["hash"]])
    resp = d["poll"]()
    assert error_of(resp) == (400, "expired_token") and d["request"]["device_code"] not in resp.text
    user_code = d["request"]["user_code"]
    assert d["c"].get("/connect", params={"user_code": user_code}, headers=HUMAN).status_code == 410
    assert error_of(d["c"].post("/connect/device", json={"user_code": user_code, "action": "approve"}, headers=HUMAN)) == (410, "code_used")
    # An approval made before expiry does not outlive it.
    d["engine"].run("UPDATE device_codes SET approved_by = ? WHERE device_hash = ?", [OWNER, d["hash"]])
    assert error_of(d["poll"]()) == (400, "expired_token")
    assert d["engine"].one("SELECT count(*) FROM grants")[0] == 1, "only the root grant"


def test_slow_down_adds_five_seconds_each_time(tmp_path):
    d = in_process(tmp_path)
    assert error_of(d["poll"]()) == (400, "authorization_pending")
    assert error_of(d["poll"]()) == (400, "slow_down")
    assert d["engine"].one("SELECT interval FROM device_codes WHERE device_hash = ?", [d["hash"]])[0] == 10
    # 6 s after the last poll: past the first interval, inside the grown one.
    d["engine"].run("UPDATE device_codes SET last_poll = ? WHERE device_hash = ?", [time.time() - 6, d["hash"]])
    assert error_of(d["poll"]()) == (400, "slow_down")
    assert d["engine"].one("SELECT interval FROM device_codes WHERE device_hash = ?", [d["hash"]])[0] == 15
    d["engine"].run("UPDATE device_codes SET last_poll = ? WHERE device_hash = ?", [time.time() - 16, d["hash"]])
    assert error_of(d["poll"]()) == (400, "authorization_pending")
    assert d["engine"].one("SELECT interval FROM device_codes WHERE device_hash = ?", [d["hash"]])[0] == 15, "a paced poll keeps the interval"


def test_a_bad_proof_changes_nothing(tmp_path):
    """A poll whose proof fails records no time and binds no key."""
    d = in_process(tmp_path)
    resp = d["c"].post("/oauth/token", data={"grant_type": DEVICE, "device_code": d["request"]["device_code"]}, headers={**FORM, "DPoP": "x.y.z"})
    assert error_of(resp) == (401, "dpop_invalid")
    assert d["engine"].one("SELECT jkt, last_poll FROM device_codes WHERE device_hash = ?", [d["hash"]]) == (None, None)


def test_the_store_keeps_no_device_code_and_no_user_code(tmp_path):
    """A database dump shows no live code: both are kept only as hashes."""
    d = in_process(tmp_path)
    shown = d["request"]["user_code"]
    assert d["engine"].one("SELECT count(*) FROM device_codes")[0] == 1
    rows = repr(d["engine"].all("SELECT * FROM device_codes"))
    assert d["request"]["device_code"] not in rows
    for form in (shown, shown.replace("-", ""), shown.lower(), shown.replace("-", "").lower()):
        assert form not in rows, form
    assert digest(shown.replace("-", "")) in rows, "the user code is found by its hash"
    approved = d["c"].post("/connect/device", json={"user_code": shown.lower(), "action": "approve"}, headers=HUMAN)
    assert approved.status_code == 200, approved.text


def test_live_device_requests_are_capped(tmp_path, monkeypatch):
    """Past the cap, a new request is 429 busy with Retry-After (§0). Expired and decided requests do not count."""
    monkeypatch.setattr("utotepy.app.MAX_DEVICE_REQUESTS", 3)
    d = in_process(tmp_path)   # the first live request
    start = lambda: d["c"].post("/oauth/device", data={"scope": "home/a/one:read"}, headers=FORM)
    second, third = start(), start()
    assert second.status_code == 200 and third.status_code == 200
    resp = start()
    assert error_of(resp) == (429, "busy") and resp.headers.get("retry-after"), resp.text
    d["engine"].run("UPDATE device_codes SET expires = ? WHERE device_hash = ?", [stamp(now() - timedelta(seconds=1)), d["hash"]])
    assert start().status_code == 200, "an expired request does not count"
    assert start().status_code == 429
    denied = d["c"].post("/connect/device", json={"user_code": second.json()["user_code"], "action": "deny"}, headers=HUMAN)
    assert denied.status_code == 200, denied.text
    assert start().status_code == 200, "a decided request does not count"
    assert start().status_code == 429


def test_schema_7_adds_device_codes(tmp_path, monkeypatch):
    """A schema 6 daemon would not know the table, so it must refuse this data directory."""
    assert LATEST_DAEMON_SCHEMA >= 7
    engine = Engine(tmp_path / "data")
    assert engine.one("SELECT max(version) FROM daemon_schema")[0] == LATEST_DAEMON_SCHEMA
    assert engine.one("SELECT count(*) FROM information_schema.tables WHERE table_name = 'device_codes'")[0] == 1
    engine.con.close()
    monkeypatch.setattr("utotepy.engine.LATEST_DAEMON_SCHEMA", 6)
    with pytest.raises(RuntimeError, match="newer"):
        Engine(tmp_path / "data")


def test_a_schema_6_data_directory_opens_at_7(tmp_path):
    engine = Engine(tmp_path / "data")
    engine.run("DROP TABLE device_codes")
    engine.run("UPDATE daemon_schema SET version = 6")
    engine.con.close()
    engine = Engine(tmp_path / "data")
    assert engine.one("SELECT max(version) FROM daemon_schema")[0] == LATEST_DAEMON_SCHEMA
    assert engine.one("SELECT count(*) FROM device_codes")[0] == 0
