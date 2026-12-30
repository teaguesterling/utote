"""Refresh tokens in the store (CONTRACT §12 Refresh tokens). What only the reference daemon can show: the life a refresh sets stays the
grant's original life however often it runs, the store keeps no token it could hand out, and the schema step that adds the table."""
from datetime import timedelta
import pytest
from utotepy.engine import LATEST_DAEMON_SCHEMA, Engine, digest, now, parse_time, stamp

JKT = "k" * 43


def bound(engine, life):
    with engine.tx():
        grant_id, token = engine.add_grant("home/a/one", "human", "sam", ["read", "write"], ["https://app.example"],
                                           stamp(now() + life), jkt=JKT)
        refresh = engine.issue_refresh(grant_id, JKT, token)
    return grant_id, token, refresh


def expires_in(engine, grant_id):
    return (parse_time(engine.one("SELECT expires FROM grants WHERE id = ?", [grant_id])[0]) - now()).total_seconds()


def test_a_short_life_stays_short(tmp_path):
    engine = Engine(tmp_path / "data")
    grant_id, token, rt = bound(engine, timedelta(hours=1))
    access, rt2 = engine.rotate_refresh(rt)
    assert access == token and rt2 != rt
    assert abs(expires_in(engine, grant_id) - 3600) < 5
    # Make the grant look a day old. A life read again from expires minus created would now be 25 hours.
    engine.run("UPDATE grants SET created = ? WHERE id = ?", [stamp(now() - timedelta(days=1)), grant_id])
    access, rt3 = engine.rotate_refresh(rt2)
    assert access == token
    assert abs(expires_in(engine, grant_id) - 3600) < 5, "the life is the original one, and it does not grow"


def test_a_replaced_token_returns_the_current_pair_and_extends_nothing(tmp_path):
    engine = Engine(tmp_path / "data")
    grant_id, token, rt = bound(engine, timedelta(hours=1))
    _, rt2 = engine.rotate_refresh(rt)
    _, rt3 = engine.rotate_refresh(rt2)
    engine.run("UPDATE grants SET expires = ? WHERE id = ?", [stamp(now() + timedelta(minutes=10)), grant_id])
    assert engine.rotate_refresh(rt) == (token, rt3), "the chain is followed to its end"
    assert engine.rotate_refresh(rt2) == (token, rt3)
    assert abs(expires_in(engine, grant_id) - 600) < 5


def test_the_store_keeps_no_token(tmp_path):
    """Only hashes, and values sealed under a refresh token, so the store alone opens nothing."""
    engine = Engine(tmp_path / "data")
    _, token, rt = bound(engine, timedelta(hours=1))
    _, rt2 = engine.rotate_refresh(rt)
    rows = engine.all("SELECT * FROM refresh_tokens")
    assert len(rows) == 2
    text = repr(rows) + repr(engine.all("SELECT * FROM grants")) + repr(engine.all("SELECT * FROM audit"))
    for secret in (token, rt, rt2):
        assert secret not in text and secret[3:] not in text and secret[3:20] not in text
    assert {digest(rt), digest(rt2)} == {row[0] for row in engine.all("SELECT token_hash FROM refresh_tokens")}


def test_an_unknown_token_has_no_state(tmp_path):
    engine = Engine(tmp_path / "data")
    assert engine.refresh_state("dr_" + "x" * 43) is None
    _, _, rt = bound(engine, timedelta(hours=1))
    state = engine.refresh_state(rt)
    assert state["replaced"] is False and state["grant"]["jkt"] == JKT
    engine.rotate_refresh(rt)
    assert engine.refresh_state(rt)["replaced"] is True


def test_reuse_revokes_the_grant_and_every_refresh_token(tmp_path):
    engine = Engine(tmp_path / "data")
    grant_id, token, rt = bound(engine, timedelta(hours=1))
    _, rt2 = engine.rotate_refresh(rt)
    engine.revoke_reused(engine.refresh_state(rt)["grant"], None)
    assert engine.grant_by_token(token)["revoked"] is True
    assert engine.refresh_state(rt2)["revoked"] is True
    assert engine.one("SELECT op FROM audit ORDER BY seq DESC LIMIT 1")[0] == "grant.revoke_reused"


def test_schema_6_adds_refresh_tokens(tmp_path, monkeypatch):
    """A schema 5 daemon would ignore the table, so it must refuse this data directory."""
    assert LATEST_DAEMON_SCHEMA >= 6
    engine = Engine(tmp_path / "data")
    assert engine.one("SELECT max(version) FROM daemon_schema")[0] == LATEST_DAEMON_SCHEMA
    assert engine.one("SELECT count(*) FROM information_schema.tables WHERE table_name = 'refresh_tokens'")[0] == 1
    engine.con.close()
    monkeypatch.setattr("utotepy.engine.LATEST_DAEMON_SCHEMA", 5)
    with pytest.raises(RuntimeError, match="newer"):
        Engine(tmp_path / "data")


def test_a_schema_5_data_directory_opens_at_6(tmp_path):
    engine = Engine(tmp_path / "data")
    engine.run("DROP TABLE refresh_tokens")
    engine.run("UPDATE daemon_schema SET version = 5")
    engine.con.close()
    engine = Engine(tmp_path / "data")
    assert engine.one("SELECT max(version) FROM daemon_schema")[0] == LATEST_DAEMON_SCHEMA
    assert engine.refresh_state("dr_" + "x" * 43) is None


def in_process(tmp_path):
    """A daemon with one bound grant and its refresh token, made in the store, and a refresh call signed by any key."""
    import time
    from cryptography.hazmat.primitives.asymmetric import ec
    from fastapi.testclient import TestClient
    from utotepy.app import Config, create_app
    from utotepy.dpop import thumbprint
    from test_dpop_proof import jwk_of, make_proof

    app = create_app(Config({"DS_DATA_DIR": str(tmp_path / "data"), "DS_ROOT_TOKEN": "root"}))
    c = TestClient(app, base_url="http://localhost", raise_server_exceptions=False)
    engine, key = app.state.engine, ec.generate_private_key(ec.SECP256R1())
    jkt = thumbprint(jwk_of(key))
    with engine.tx():
        grant_id, token = engine.add_grant("home/a/one", "human", "sam", ["read"], ["https://app.example"], stamp(now() + timedelta(hours=1)), jkt=jkt)
        rt = engine.issue_refresh(grant_id, jkt, token)

    def refresh(signer=key):
        proof = make_proof(signer, payload={"htm": "POST", "htu": "http://localhost/oauth/token", "iat": int(time.time())})
        return c.post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": rt},
                      headers={"Content-Type": "application/x-www-form-urlencoded", "DPoP": proof})

    return dict(engine=engine, key=key, other=ec.generate_private_key(ec.SECP256R1()), grant_id=grant_id, token=token, rt=rt, refresh=refresh)


def expires_of(d):
    return d["engine"].one("SELECT expires FROM grants WHERE id = ?", [d["grant_id"]])[0]


def refused_unchanged(d, r, status, code, before):
    """Refused, no token in the reply, the grant not extended, and the refresh token not rotated."""
    assert r.status_code == status and r.json()["error"] == code, r.text
    assert d["rt"] not in r.text and d["token"] not in r.text
    assert expires_of(d) == before, "the grant is not extended"
    state = d["engine"].refresh_state(d["rt"])
    assert state is None or state["replaced"] is False, "nothing rotated"


def test_a_refresh_fails_closed_when_the_grant_has_lost_its_key(tmp_path):
    """Sealed by default: a proof checked against no key would pass for any key. A refresh row whose grant has no jkt, or another jkt,
    is refused, so no state of the store lets a refresh go through without the grant's own key."""
    d = in_process(tmp_path)
    for lost in (None, "z" * 43):
        d["engine"].run("UPDATE grants SET jkt = ? WHERE id = ?", [lost, d["grant_id"]])
        refused_unchanged(d, d["refresh"](d["other"]), 400, "invalid_grant", expires_of(d))


def test_an_expired_grant_is_not_refreshed_back(tmp_path):
    """A refresh extends a live grant. It never revives one that has expired, even with the right key."""
    d = in_process(tmp_path)
    d["engine"].run("UPDATE grants SET expires = ? WHERE id = ?", [stamp(now() - timedelta(seconds=5)), d["grant_id"]])
    refused_unchanged(d, d["refresh"](), 400, "invalid_grant", expires_of(d))


def test_a_refresh_row_whose_grant_is_gone_fails_closed(tmp_path):
    d = in_process(tmp_path)
    d["engine"].run("DELETE FROM grants WHERE id = ?", [d["grant_id"]])
    r = d["refresh"]()
    assert r.status_code == 400 and r.json()["error"] == "invalid_grant", r.text
    assert d["rt"] not in r.text and d["token"] not in r.text
    assert d["engine"].one("SELECT count(*) FROM grants")[0] <= 1, "only the root grant: nothing was made again"


def test_a_moved_namespace_refuses_a_refresh_after_the_proof(tmp_path):
    """§1a: extending a grant on a frozen namespace is a write. The refusal comes after the proof, so a caller without the key learns nothing."""
    d = in_process(tmp_path)
    d["engine"].run("INSERT INTO moved VALUES (?, ?)", ["home/a/one", stamp()])
    before = expires_of(d)
    refused_unchanged(d, d["refresh"](d["other"]), 401, "dpop_invalid", before)
    r = d["refresh"]()
    refused_unchanged(d, r, 410, "moved", before)
    assert set(r.json()) == {"error", "message", "hint"}, "the §1a shape"
