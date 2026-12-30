"""CONTRACT §0: a hint says what to change. Each case here once pointed to the wrong fix, and doctests/ sessions followed it."""
import pytest
from conftest import body, client, expect, refused
from test_security import GOOD, human


@pytest.mark.signin
def test_a_relative_manifest_path_gets_a_hint_about_the_url(ns):
    """The file is already beside the app, so telling the author to serve it there helps nothing."""
    reply = human().get("/connect", params={"app": ns.app, "return": GOOD, "manifest": "datastore.json"})
    assert "absolute" in refused(reply, 422)["hint"].lower()


def test_ddl_from_a_write_grant_points_to_the_manifest_and_not_to_more_rights(sql_ns):
    """A page must not hold admin. Asking for it is the wrong fix."""
    writer = sql_ns.as_token(body(sql_ns.grant(["write"]))["token"])
    data = refused(writer.sql("CREATE TABLE more (a INTEGER)"), 403, "forbidden")
    assert "admin" in data["message"], "the refusal still names the right"
    assert "sql.init" in data["hint"] and "Ask an admin" not in data["hint"]


def test_a_missing_right_for_dml_still_says_which_right_to_ask_for(sql_ns):
    reader = sql_ns.as_token(body(sql_ns.grant(["read"]))["token"])
    assert "write" in refused(reader.sql("INSERT INTO t VALUES (2, 'x')"), 403, "forbidden")["hint"]


def test_listing_grants_with_no_namespace_says_to_name_one(ns):
    admin = client(body(ns.grant(["admin"]))["token"])
    data = refused(admin.get("/grants"), 403, "forbidden")
    assert "ns=" in data["hint"] and ns.path in data["hint"], data


def test_a_wrong_token_is_told_apart_from_no_token():
    """A client that sent a token cannot act on a hint to send one."""
    assert "Bearer" in refused(client(None).get("/whoami"), 401, "unauthenticated")["hint"]
    wrong = refused(client("ds_not_a_real_token").get("/whoami"), 401, "unauthenticated")
    assert "Send Authorization" not in wrong["hint"] and "grant" in wrong["hint"]
