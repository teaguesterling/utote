"""CONTRACT §6-7. The app is untrusted, so the server enforces all of this."""
import pytest
import base64, time, uuid
import httpx
from conftest import BASE, NS, PUBLIC_HOST, PROVIDER, base_manifest, body, client, expect, mint, new_path, refused, token_for


def test_no_token_and_bad_token_get_401(ns):
    refused(NS(ns.path, None).get("items", "a"), 401)
    refused(NS(ns.path, "not-a-token").get("items", "a"), 401)


@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
def test_read_grant_reads_and_cannot_write(ns):
    expect(ns.put("items", "a", {"x": 1}), 200)
    reader = ns.as_token(token_for(ns.path, ["read"]))
    assert body(reader.get("items", "a"))["body"] == {"x": 1}
    for resp in (reader.put("items", "b", {}), reader.patch("items", "a", {}), reader.delete("items", "a"),
                 reader.http.put(reader.kv("k"), json={"value": "v"}), reader.put_blob("pics/a.png", b"x")):
        refused(resp, 403)


def test_refusal_names_namespace_and_right(ns):
    reader = ns.as_token(token_for(ns.path, ["read"]))
    message = refused(reader.put("items", "b", {}), 403)["message"]
    assert ns.path in message and "write" in message


def test_write_grant_implies_read_and_cannot_admin(ns):
    writer = ns.as_token(token_for(ns.path, ["write"]))
    expect(writer.put("items", "a", {}), 200)
    expect(writer.get("items", "a"), 200)
    refused(writer.init(base_manifest(ns.app)), 403)
    refused(writer.http.post("/grants", json={"ns": ns.path, "principal": {"kind": "device", "name": "x"}, "rights": ["read"]}), 403)


def test_whoami_lists_expanded_rights_and_capabilities(ns):
    me = body(NS(ns.path, token_for(ns.path, ["write"], name="phone", kind="device")).http.get("/whoami"))
    assert me["principal"]["name"] == "phone" and me["principal"]["kind"] == "device"
    assert {"kv", "docs", "blobs"} <= set(me["capabilities"])
    assert me["grants"][0]["ns"] == ns.path and set(me["grants"][0]["rights"]) == {"read", "write"}


def test_updated_by_is_the_principal(ns):
    agent = ns.as_token(token_for(ns.path, ["write"], name="planner", kind="agent"))
    expect(agent.put("items", "a", {}), 200)
    assert body(ns.get("items", "a"))["updated_by"] == "planner"


def test_grants_inherit_downward():
    app_path = f"{PROVIDER}/app-{uuid.uuid4().hex[:8]}"
    token = token_for(app_path, ["admin"])
    child = NS(f"{app_path}/inst", token)
    expect(child.init(base_manifest(child.app)), 200)
    expect(child.put("items", "a", {}), 200)
    assert body(child.get("items", "a"))["version"] == 1


def test_coverage_compares_whole_segments():
    """A string prefix check would let `app-1` reach `app-10`."""
    stem = f"app-{uuid.uuid4().hex[:8]}"
    token = token_for(f"{PROVIDER}/{stem}", ["admin"])
    refused(NS(f"{PROVIDER}/{stem}0/inst", token).inspect(), 403)


def test_grant_does_not_reach_a_sibling_or_a_parent(ns):
    token = token_for(ns.path, ["admin"])
    refused(NS(new_path(ns.app), token).inspect(), 403)
    who = client(token)
    parent = "/".join(ns.path.split("/")[:2])
    refused(who.post("/grants", json={"ns": parent, "principal": {"kind": "device", "name": "x"}, "rights": ["read"]}), 403)


def test_revocation_applies_to_the_next_request(ns):
    grant = body(mint(ns.path, ["write"]))
    holder = ns.as_token(grant["token"])
    expect(holder.put("items", "a", {}), 200)
    expect(client().delete(f"/grants/{grant['id']}"), 200)
    refused(holder.get("items", "a"), 401)


def test_expired_token_gets_401(ns):
    expires = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 3))
    holder = ns.as_token(body(mint(ns.path, ["read"], expires=expires))["token"])
    expect(holder.inspect(), 200)
    time.sleep(5)
    refused(holder.inspect(), 401)


def test_grant_list_never_shows_a_token(ns):
    grant = body(mint(ns.path, ["read"], name="listed"))
    resp = client().get("/grants", params={"ns": ns.path})
    item = [i for i in body(resp)["items"] if i["id"] == grant["id"]][0]
    assert item["principal"]["name"] == "listed" and item["ns"] == ns.path and "created" in item
    assert grant["token"] not in resp.text and "token" not in item


def test_connection_string_form(ns):
    grant = body(mint(ns.path, ["read"]))
    assert grant["connection_string"] == f"ds://{grant['token']}@{PUBLIC_HOST}/{ns.path}"


def test_invite_is_single_use_and_carries_its_rights(ns):
    invite = body(client().post("/invites", json={"ns": ns.path, "rights": ["read"], "max_uses": 1}))
    assert invite["code"] and invite["url"]
    anon = client(None)
    principal = {"principal": {"kind": "human", "name": "guest"}}
    grant = body(anon.post(f"/invites/{invite['code']}/redeem", json=principal))
    guest = ns.as_token(grant["token"])
    expect(guest.inspect(), 200)
    refused(guest.put("items", "a", {}), 403)
    refused(anon.post(f"/invites/{invite['code']}/redeem", json=principal), 410, "invite_used")


def test_invites_need_admin(ns):
    writer = client(token_for(ns.path, ["write"]))
    refused(writer.post("/invites", json={"ns": ns.path, "rights": ["read"], "max_uses": 1}), 403)


@pytest.mark.signin
def test_connect_refuses_an_unsafe_return_url():
    """The redirect hands over a token, so it must not go to a plain-HTTP or script destination."""
    anon = client(None)
    for bad in ("http://evil.example/", "javascript:alert(1)", "ftp://evil.example/", "//evil.example/"):
        assert anon.get("/connect", params={"app": "a", "return": bad}).status_code == 422, bad
    for good in ("https://app.example/", "http://localhost:3000/"):
        assert anon.get("/connect", params={"app": "a", "return": good}).status_code == 200, good
