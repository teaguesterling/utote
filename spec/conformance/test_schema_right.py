"""The schema right (CONTRACT §6 **`schema`**) and the dry run of `init` and `migrate` (§1).

A grant that holds `schema` may change the manifest of the namespace of its own entry, and only by the narrow change of §11: it may add
docs collections. It may not seal a collection: sealing stays with `admin`, because a person confirms it. Any wider change returns 403.
On a relay the change is `init` with a higher schema. On a full provider it is `migrate`. The right is key-bound, covers one instance,
and the invite right cannot hand it out.

`?dry_run=1` makes the same checks as the real call and changes nothing. It returns `{schema_from, schema_to, changes, steps}`, or the
refusal that the real call gives. The tests skip only when discovery answers and its scopes_supported has no `schema`."""
import json, uuid
import pytest
from conftest import NS, PROVIDER, base_manifest, body, client, expect, mint, new_path, refused, session_profile
from test_dpop import new_key, proof, signed, thumbprint
from test_oauth import oauth_refusal, token_request
from test_oauth_device import device_request

HOME = "https://schema-home.example"


def discovery():
    resp = client(None).get("/.well-known/oauth-authorization-server")
    return resp.json() if resp.status_code == 200 else {}


@pytest.fixture(autouse=True)
def offers_schema():
    """Positive evidence only: a provider whose discovery lists scopes without schema skips. No reply, or no list, does not skip."""
    scopes = discovery().get("scopes_supported")
    if isinstance(scopes, list) and "schema" not in scopes:
        pytest.skip("discovery's scopes_supported has no schema")


def relay():
    return session_profile() == "relay"


def ready(path=None):
    n = NS(path or new_path())
    expect(n.init(base_manifest(n.app)), 200)
    return n


class Holder:
    """A key-bound grant. Every request is signed with its key."""

    def __init__(self, ns_path, rights=("write", "schema"), kind="device", **extra):
        self.key = new_key()
        made = body(mint(ns_path, list(rights), kind=kind, jkt=thumbprint(self.key), **extra))
        self.token, self.id = made["token"], made["id"]

    def request(self, method, path, headers=None, **kw):
        sent = {"Authorization": f"DPoP {self.token}", "DPoP": proof(self.key, method, path, self.token), **(headers or {})}
        return client(None).request(method, path, headers=sent, **kw)


def manifest(ns, schema=2, *edits):
    """The base manifest at a higher schema. A full provider's migrate needs a step for each schema; a relay ignores the steps."""
    m = base_manifest(ns.app, schema=schema)
    m["migrations"] = [{"from": s, "to": s + 1} for s in range(1, schema)]
    for edit in edits:
        edit(m)
    return m


def add(name="added", sealed=False):
    def edit(m):
        m["needs"]["docs"][name] = {"key": "{id}", "sealed": sealed}
    return edit


def change(caller, ns, m, dry=False, dry_value="1"):
    """The narrow change: init with a higher schema on a relay, migrate on a full provider."""
    path = ns.url("/init" if relay() else "/migrate")
    params = {"dry_run": dry_value} if dry else None
    if caller is None:   # the root token: an admin
        return client().post(path, json=m, params=params)
    return caller.request("POST", path, json=m, params=params)


def applied(ns):
    """The applied manifest, read with the root token."""
    return body(ns.manifest())


def unchanged(ns, schema=1):
    m = applied(ns)
    assert m["schema"] == schema and "added" not in m["needs"]["docs"], m
    return m


# --- the right ---

def test_schema_right_adds_a_collection(ns):
    holder = Holder(ns.path)
    reply = expect(change(holder, ns, manifest(ns, 2, add())), 200).json()
    assert reply.get("schema") == 2, reply
    m = applied(ns)
    assert m["schema"] == 2 and m["needs"]["docs"]["added"]["sealed"] is False, m
    expect(holder.request("PUT", ns.doc("added", "a1"), json={"n": 1}), 200)
    # Adding a sealed collection is adding, not sealing.
    expect(change(holder, ns, manifest(ns, 3, add(), add("vault", sealed=True))), 200)
    assert applied(ns)["needs"]["docs"]["vault"].get("sealed", True) is True


def test_schema_right_cannot_seal(ns):
    holder = Holder(ns.path)

    def seal(m):
        m["needs"]["docs"]["other"]["sealed"] = True

    data = refused(change(holder, ns, manifest(ns, 2, add(), seal)), 403)
    assert "seal" in data["message"], data
    refused(change(holder, ns, manifest(ns, 2, add(), seal), dry=True), 403)
    assert applied(ns)["needs"]["docs"]["other"]["sealed"] is False
    unchanged(ns)


def drop(m):
    del m["needs"]["docs"]["other"]


def rename(m):
    m["needs"]["docs"]["renamed"] = m["needs"]["docs"].pop("other")


def key_pattern(m):
    m["needs"]["docs"]["items"]["key"] = "i/{id}"


def no_kv(m):
    del m["needs"]["kv"]


def views(m):
    m["views"] = {"app": {"recent": "SELECT 1"}}


def blob_limit(m):
    m["needs"]["blobs"]["pics"]["max_mb"] = 2


def title(m):
    m["title"] = "Another title"


def null_views(m):
    m["views"] = None   # a key that is new, even with a null value, is a difference (M1, as the relay)


WIDE = {drop: "needs.docs.other", rename: "needs.docs.other", key_pattern: "needs.docs.items", no_kv: "needs.kv", views: "views",
        blob_limit: "needs.blobs", title: "title", null_views: "views"}


@pytest.mark.parametrize("edit", list(WIDE), ids=lambda e: e.__name__)
def test_schema_right_refuses_a_wide_change(ns, edit):
    """Each manifest also adds a collection, so the refusal is about the wide part, not about an empty change. The message names the
    path that is wider."""
    holder = Holder(ns.path)
    data = refused(change(holder, ns, manifest(ns, 2, add(), edit)), 403)
    assert "schema" in data["message"] and WIDE[edit] in data["message"], data
    unchanged(ns)
    expect(change(holder, ns, manifest(ns, 2, add())), 200)   # control: the narrow part alone is accepted


def test_schema_right_refuses_a_new_json_schema_for_a_kept_collection(ns):
    """A full provider checks bodies against json_schema, so new schema text for a kept collection is a wide change."""
    if relay():
        pytest.skip("a relay compares collection specs, not the text of their json_schema files")
    holder = Holder(ns.path)

    def loosen(m):
        m["files"]["schemas/typed.json"] = json.dumps({"type": "object"})

    refused(change(holder, ns, manifest(ns, 2, add(), loosen)), 403)
    unchanged(ns)


def test_schema_right_runs_no_sql(sql_ns):
    """A migration step with sql runs DDL, so it is a wide change, even when needs.sql stays the same. An admin's dry run names the
    file as a sql step, and builds the SQL without keeping it."""
    if relay():
        pytest.skip("a relay has no sql")
    ns = sql_ns
    m = base_manifest(ns.app, schema=2, sql=True)
    m["needs"]["docs"]["added"] = {"key": "{id}", "sealed": False}
    m["migrations"] = [{"from": 1, "to": 2, "sql": ["sql/02.sql"]}]
    m["files"]["sql/02.sql"] = "ALTER TABLE t ADD COLUMN c INTEGER"
    holder = Holder(ns.path)
    data = refused(change(holder, ns, m), 403)
    assert "sql/02.sql" in data["message"], data
    reply = body(change(None, ns, m, dry=True))
    assert reply["steps"] == [{"op": "add_collection", "name": "added", "sealed": False}, {"op": "sql", "file": "sql/02.sql"}], reply
    assert any("sql/02.sql" in line for line in reply["changes"]), reply   # changes and steps hold the same differences (M3)
    unchanged(ns)
    tables = body(client().get(ns.url("/sql/tables")))["tables"]
    assert [c["name"] for t in tables if t["name"] == "t" for c in t["columns"]] == ["id", "label"], tables


def test_schema_right_is_own_namespace_only(ns):
    holder = Holder(ns.path)
    other = ready()
    sibling = ready(f"{PROVIDER}/{ns.app}/i-{uuid.uuid4().hex[:10]}")
    for target in (other, sibling):
        data = refused(change(holder, target, manifest(target, 2, add())), 403)
        assert "schema" in data["message"], data
        unchanged(target)
    expect(change(holder, ns, manifest(ns, 2, add())), 200)   # control
    # The right covers one instance: an entry on an ancestor cannot hold it.
    key = new_key()
    refused(mint(f"{PROVIDER}/{ns.app}", ["write", "schema"], jkt=thumbprint(key)), 422)
    refused(client().post("/grants", json={"scope": f"{PROVIDER}/{ns.app}:schema", "principal": {"kind": "device", "name": "anc"},
                                           "jkt": thumbprint(key)}), 400, "invalid_scope")


def test_schema_right_must_be_key_bound(ns):
    refused(mint(ns.path, ["write", "schema"]), 422)
    # In a scope, the rule is a scope rule (§12), so a bearer grant that asks for schema gets 400 invalid_scope.
    refused(client().post("/grants", json={"scope": f"{ns.path}:write {ns.path}:schema", "principal": {"kind": "device", "name": "s"}}),
            400, "invalid_scope")
    expect(mint(ns.path, ["write", "schema"], jkt=thumbprint(new_key())), 200)   # control
    # An admin's invite may carry schema only with return, because the plain redeem makes a bearer grant.
    refused(client().post("/invites", json={"ns": ns.path, "rights": ["write", "schema"]}), 422)


def test_a_schema_entry_also_holds_read(ns):
    """M4: schema with no read could map the manifest through refusals, so an entry with schema also holds read or write."""
    refused(mint(ns.path, ["schema"], jkt=thumbprint(new_key())), 422)
    expect(mint(ns.path, ["read", "schema"], jkt=thumbprint(new_key())), 200)   # control
    refused(client().post("/grants", json={"scope": f"{ns.path}:schema", "principal": {"kind": "device", "name": "s"},
                                           "jkt": thumbprint(new_key())}), 400, "invalid_scope")
    refused(client().post("/invites", json={"ns": ns.path, "rights": ["schema"], "return": HOME + "/app"}), 422)


def test_a_schema_code_needs_a_proof(ns):
    """An admin's invite with return leaves a code. A code that carries schema redeems only with a DPoP proof, so its grant is bound."""
    if relay():
        pytest.skip("a relay redeems every invite code with a proof (§11)")
    made = body(client().post("/invites", json={"ns": ns.path, "rights": ["write", "schema"], "return": HOME + "/app"}))
    redirect = body(client(None).post(f"/invites/{made['code']}/redeem", json={"principal": {"kind": "human", "name": "guest"}}))["redirect"]
    code = redirect.split("#code=", 1)[1].split("&", 1)[0]
    refused(token_request({"grant_type": "authorization_code", "code": code}, None, origin=HOME), 401, "dpop_required")
    key = new_key()
    reply = body(token_request({"grant_type": "authorization_code", "code": code}, key, origin=HOME))   # the refusal did not spend it
    assert reply["token_type"] == "DPoP", reply


def test_an_agent_grant_may_not_hold_schema(ns):
    """§6: an agent changes a schema through a plan that a person approves, so it holds neither admin nor schema."""
    refused(mint(ns.path, ["write", "schema"], kind="agent", jkt=thumbprint(new_key())), 422)


def test_scope_and_discovery_name_schema(ns):
    key = new_key()
    payload = {"scope": f"{ns.path}:write {ns.path}:schema", "principal": {"kind": "device", "name": "scoped"}, "jkt": thumbprint(key)}
    token = body(client().post("/grants", json=payload))["token"]
    who = body(signed(key, token, "GET", "/whoami"))
    assert who["grants"] == [{"ns": ns.path, "rights": ["read", "schema", "write"]}], who
    assert "schema" in discovery()["scopes_supported"]


def test_a_device_scope_holds_no_schema(ns):
    if not discovery().get("device_authorization_endpoint"):
        pytest.skip("discovery names no device_authorization_endpoint")
    oauth_refusal(device_request(f"{ns.path}:write {ns.path}:schema"), 400, "invalid_scope")


def test_invite_right_cannot_grant_schema(ns):
    holder = Holder(ns.path, ["write", "schema", "invite"], origins=[HOME])
    extra = {"return": HOME + "/app"} if relay() else {}
    expect(holder.request("POST", "/invites", json={"ns": ns.path, "rights": ["read"], **extra}), 200)   # control
    data = refused(holder.request("POST", "/invites", json={"ns": ns.path, "rights": ["schema"], **extra}), 403)
    assert "rights" in data["message"], data
    refused(holder.request("POST", "/invites", json={"ns": ns.path, "rights": ["write", "schema"], **extra}), 403)


def test_schema_right_cannot_create_a_namespace():
    """An uninitialized namespace is a creation, not a narrow change, so it needs admin."""
    blank = NS(new_path())
    holder = Holder(blank.path)
    refused(holder.request("POST", blank.url("/init"), json=base_manifest(blank.app)), 403)
    refused(blank.manifest(), 404, "not_initialized")


# --- the dry run ---

def test_dry_run_changes_nothing(ns):
    holder = Holder(ns.path)
    reply = body(change(holder, ns, manifest(ns, 2, add()), dry=True))
    assert reply["schema_from"] == 1 and reply["schema_to"] == 2, reply
    assert reply["steps"] == [{"op": "add_collection", "name": "added", "sealed": False}], reply
    assert reply["changes"] and all(isinstance(line, str) for line in reply["changes"]), reply
    assert any("added" in line for line in reply["changes"]), reply
    unchanged(ns)
    refused(ns.get("added", "a1"), 404, "unknown_collection")
    # An admin's dry run too, and a sealed collection added.
    reply = body(change(None, ns, manifest(ns, 2, add("vault", sealed=True)), dry=True))
    assert reply["steps"] == [{"op": "add_collection", "name": "vault", "sealed": True}], reply
    unchanged(ns)
    # Only dry_run=1 is a dry run. Another value is refused, so a client never applies a change it meant to preview.
    refused(change(holder, ns, manifest(ns, 2, add()), dry=True, dry_value="true"), 422)
    unchanged(ns)
    # The real call then applies what the dry run showed.
    expect(change(holder, ns, manifest(ns, 2, add())), 200)
    assert "added" in applied(ns)["needs"]["docs"]


def test_dry_run_of_a_seal(ns):
    """An admin's seal: a relay names it as a seal_collection step. A full provider never changes sealing in migrate (§2)."""
    def seal(m):
        m["needs"]["docs"]["other"]["sealed"] = True

    resp = change(None, ns, manifest(ns, 2, seal), dry=True)
    if relay():
        assert body(resp)["steps"] == [{"op": "seal_collection", "name": "other"}], resp.text
    else:
        refused(resp, 422)
    assert applied(ns)["needs"]["docs"]["other"]["sealed"] is False


def test_dry_run_of_a_first_init():
    blank = NS(new_path())
    reply = body(client().post(blank.url("/init"), json=base_manifest(blank.app), params={"dry_run": "1"}))
    assert reply["schema_from"] is None and reply["schema_to"] == 1, reply
    assert {"op": "add_collection", "name": "items", "sealed": False} in reply["steps"], reply
    refused(blank.manifest(), 404, "not_initialized")
    # The same schema again is a no-op, and its dry run names no step.
    expect(blank.init(base_manifest(blank.app)), 200)
    reply = body(client().post(blank.url("/init"), json=base_manifest(blank.app), params={"dry_run": "1"}))
    assert reply == {"schema_from": 1, "schema_to": 1, "changes": [], "steps": [], "skipped": []}, reply


def test_dry_run_of_a_first_init_names_its_sql_and_skipped(has_sql):
    """M3 and M7: a first init runs its init and seed files, and leaves out an optional need the provider lacks. The dry run says both."""
    if relay():
        pytest.skip("a relay has no sql")
    blank = NS(new_path())
    m = base_manifest(blank.app, sql=True)
    m["needs"]["telepathy"] = {"optional": True}
    reply = body(client().post(blank.url("/init"), json=m, params={"dry_run": "1"}))
    assert {"op": "sql", "file": "sql/01.sql"} in reply["steps"] and {"op": "sql", "file": "sql/seed.sql"} in reply["steps"], reply
    assert any("sql/01.sql" in line for line in reply["changes"]), reply
    assert reply["skipped"] == ["telepathy"], reply
    assert not any("None" in line for line in reply["changes"]), reply   # an absent value reads as (absent), not Python's None
    refused(blank.manifest(), 404, "not_initialized")


def test_discovery_lists_the_dry_run():
    """I1: a client sends dry_run only when discovery lists it. A provider that ignored the parameter would apply the change."""
    assert discovery().get("dry_run_supported") is True


def test_a_dry_run_binds_no_origin(ns):
    """M6: a dry run changes nothing, and that includes binding a "first-use" grant to the dry run's origin."""
    holder = Holder(ns.path, kind="human")
    first, second = f"https://a-{uuid.uuid4().hex[:8]}.example", f"https://b-{uuid.uuid4().hex[:8]}.example"
    path = ns.url("/init" if relay() else "/migrate")
    expect(holder.request("POST", path, json=manifest(ns, 2, add()), params={"dry_run": "1"}, headers={"Origin": first}), 200)
    expect(holder.request("GET", "/whoami", headers={"Origin": second}), 200)   # not bound to the dry run's origin
    refused(holder.request("GET", "/whoami", headers={"Origin": first}), 403, "origin_refused")   # control: a real request binds


def test_a_schema_change_is_audited(ns):
    """A device's manifest change shows in /audit: who, schema_from, schema_to and steps. A dry run writes no record."""
    holder = Holder(ns.path)
    op = "ns.init" if relay() else "ns.migrate"

    def records():
        items = body(client().get(ns.url("/audit")))["items"]
        return [i for i in items if i["op"] == op]

    expect(change(holder, ns, manifest(ns, 2, add()), dry=True), 200)
    assert records() == [], records()
    expect(change(holder, ns, manifest(ns, 2, add())), 200)
    found = records()
    assert len(found) == 1 and found[0]["grant_id"] == holder.id, found
    detail = json.loads(found[0]["key"])
    assert detail == {"schema_from": 1, "schema_to": 2, "steps": [{"op": "add_collection", "name": "added", "sealed": False}]}, detail


def test_schema_right_cannot_unseal_a_kept_collection(ns):
    holder = Holder(ns.path)
    expect(change(None, ns, manifest(ns, 2, add("vault", sealed=True))), 200)
    data = refused(change(holder, ns, manifest(ns, 3, add("vault", sealed=False))), 403)
    assert "needs.docs.vault" in data["message"], data


def test_a_dropped_name_keeps_its_sealing(ns):
    """The sealing record (§2): a schema holder may re-add a dropped name only with the sealing it had. Its add passes the narrow
    check, and the record refuses it with 422, on the dry run and the real call alike."""
    if relay():
        pytest.skip("a relay's narrow init cannot drop a collection")
    holder = Holder(ns.path)
    expect(change(None, ns, manifest(ns, 2, drop)), 200)

    def resealed(m):
        m["needs"]["docs"]["other"]["sealed"] = True

    refused(change(holder, ns, manifest(ns, 3, resealed), dry=True), 422)
    refused(change(holder, ns, manifest(ns, 3, resealed)), 422)
    assert "other" not in applied(ns)["needs"]["docs"]


def test_a_schema_dry_run_cannot_create_a_namespace():
    blank = NS(new_path())
    holder = Holder(blank.path)
    refused(holder.request("POST", blank.url("/init"), json=base_manifest(blank.app), params={"dry_run": "1"}), 403)
    refused(blank.manifest(), 404, "not_initialized")


def test_dry_run_refusal_matches_the_real_call(ns):
    holder = Holder(ns.path)
    other = ready()

    def seal(m):
        m["needs"]["docs"]["other"]["sealed"] = True

    cases = [
        ("wide", holder, ns, manifest(ns, 2, add(), drop)),
        ("seal", holder, ns, manifest(ns, 2, add(), seal)),
        ("other namespace", holder, other, manifest(other, 2, add())),
        ("bad manifest", holder, ns, {**manifest(ns, 2, add()), "needs": "nothing"}),
        ("lower schema", None, ns, manifest(ns, 0)),
    ]
    if not relay():   # a full provider's migrate needs a step for each schema it moves through
        cases.append(("no chain", holder, ns, {**manifest(ns, 2, add()), "migrations": []}))
    for label, caller, target, m in cases:
        dry = change(caller, target, m, dry=True)
        real = change(caller, target, m)
        assert dry.status_code == real.status_code and dry.status_code >= 400, (label, dry.status_code, real.status_code, real.text)
        assert dry.json()["error"] == real.json()["error"], (label, dry.text, real.text)
        unchanged(target)
    if not relay():   # a frozen namespace refuses both alike (§1a)
        expect(client().post(ns.url("/moved")), 200)
        dry, real = change(holder, ns, manifest(ns, 2, add()), dry=True), change(holder, ns, manifest(ns, 2, add()))
        refused(dry, 410, "moved")
        refused(real, 410, "moved")
        expect(client().delete(ns.url("/moved")), 200)
        unchanged(ns)
