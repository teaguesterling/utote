"""CONTRACT §11 for a relay: /whoami names the profile and the account, and PUT /ns/{ns}/settings sets allow_plain. A full provider skips this file."""
import pytest
from conftest import NS, base_manifest, body, client, expect, new_path, refused, session_profile, token_for


@pytest.fixture(autouse=True)
def relay_only():
    if session_profile() != "relay":
        pytest.skip("relay profile only: a full provider has no accounts and no settings route")


def test_whoami_lists_docs_and_never_sql():
    doc = body(client().get("/whoami"))
    assert "docs" in doc["capabilities"] and "sql" not in doc["capabilities"]


def test_root_has_no_account():
    assert body(client().get("/whoami"))["account"] is None


def test_a_grant_inside_one_account_names_it(ns):
    doc = body(client(token_for(ns.path, ["read"])).get("/whoami"))
    assert isinstance(doc["account"], str) and doc["account"]
    assert doc["allow_plain"] is True   # NS.init turned it on through the settings route


def test_settings_turns_plain_collections_off_and_on(ns):
    assert body(client().put(ns.url("/settings"), json={"allow_plain": False})) == {"allow_plain": False}
    refused(ns.put("items", "a", {"x": 1}), 422, "plain_not_allowed")
    assert body(client().put(ns.url("/settings"), json={"allow_plain": True})) == {"allow_plain": True}
    expect(ns.put("items", "a", {"x": 1}), 200)


def test_settings_needs_admin(ns):
    refused(client(token_for(ns.path, ["write"])).put(ns.url("/settings"), json={"allow_plain": False}), 403)
    assert body(client(token_for(ns.path, ["read"])).get("/whoami"))["allow_plain"] is True


@pytest.mark.parametrize("payload", [{}, {"allow_plain": "yes"}, {"allow_plain": 1}, []])
def test_settings_wants_one_boolean(ns, payload):
    refused(client().put(ns.url("/settings"), json=payload), 422)


def test_settings_on_an_uninitialized_namespace_is_refused():
    n = NS(new_path())
    resp = client().put(n.url("/settings"), json={"allow_plain": True})
    assert resp.status_code in (404, 409) and resp.json().get("message"), resp.text


def test_a_list_with_where_is_not_offered(ns):
    """CONTRACT §11: a relay does not filter. A relay that ignored where would hand back every document as if it matched."""
    expect(ns.put("items", "a", {"status": "pending"}), 200)
    refused(ns.list("items", where='{"status": "pending"}'), 422, "not_offered")
