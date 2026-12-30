"""Sealed collections and scoped grants: what a server that cannot read still enforces.

The server cannot judge a body, so these rules protect only the shape and the versions that a client's checks depend on.
"""
import pytest
from conftest import NS, base_manifest, body, client, expect, mint, new_path, refused, token_for
from test_plans import approve, maintainer, propose, rollback, run


def sealed_manifest(app):
    return {"app": app, "schema": 1, "needs": {"docs": {
        "weeks": {"key": "weeks/{id}", "clear": ["monday"]},
        "pending": {"key": "pending/{id}"},
        "plain": {"key": "{id}", "sealed": False},
    }}}


def envelope(ver, **clear):
    return {"clear": clear,
            "meta": {"ver": ver, "parents": []},
            "sealed": {"v": 1, "alg": "A256GCM", "kid": "k1", "iv": "aXY=", "ct": "Y3Q="}}


@pytest.fixture
def vault():
    n = NS(new_path())
    n.init_response = n.init(sealed_manifest(n.app))   # no assert here: a test must fail by assertion, not error in setup
    return n


# --- the manifest ---

def test_a_collection_is_sealed_unless_it_opts_out(vault):
    """Sealed is the default: forgetting the field must not store plain data."""
    refused(vault.put("pending", "pending/a", {"note": "plain text"}, if_version=0), 422)
    assert body(vault.put("plain", "a", {"note": "plain text"}))["version"] == 1


def test_sealed_collection_refuses_a_json_schema():
    """A schema the server cannot run would look like a guarantee."""
    n = NS(new_path())
    m = {"app": n.app, "schema": 1, "files": {"s.json": "{}"},
         "needs": {"docs": {"weeks": {"key": "{id}", "json_schema": "s.json"}}}}
    refused(n.init(m), 422, "invalid_manifest")


@pytest.mark.parametrize("spec", [{"key": "{id}", "sealed": "no"}, {"key": "{id}", "clear": "monday"},
                                  {"key": "{id}", "clear": ["_sealed"]}, {"key": "{id}", "clear": ["caf\u00e9"]}, {"key": "{id}", "sealed": False, "clear": ["a"]}])
def test_bad_sealed_settings_are_refused(spec):
    n = NS(new_path())
    refused(n.init({"app": n.app, "schema": 1, "needs": {"docs": {"weeks": spec}}}), 422, "invalid_manifest")


# --- writes ---

def test_sealed_write_needs_a_version(vault):
    """The envelope binds the version it creates, so an unconditional write could not be checked."""
    refused(vault.put("weeks", "weeks/a", envelope(1)), 428, "version_required")


def test_meta_reaches_a_reader_unchanged(vault):
    """Providers relay these for a client to check later."""
    expect(vault.put("weeks", "weeks/a", envelope(1), if_version=0), 200)
    chained = envelope(2)
    chained["meta"]["parents"] = ["a" * 64]
    expect(vault.put("weeks", "weeks/a", chained, if_version=1), 200)
    assert body(vault.get("weeks", "weeks/a"))["body"] == chained


def test_sealed_write_and_read_return_the_body_unchanged(vault):
    sent = envelope(1, monday="2026-11-09")
    assert body(vault.put("weeks", "weeks/a", sent, if_version=0))["version"] == 1
    got = body(vault.get("weeks", "weeks/a"))
    assert got["body"] == sent and got["version"] == 1


@pytest.mark.parametrize("bad", [
    {"monday": "x"},
    {"sealed": "text"},
    {**envelope(1), "sealed": "text"},
    {**envelope(1), "meta": "text"},
    {**envelope(1), "clear": "text"},
    {**envelope(1), "clear": 5},
    {**envelope(1), "clear": ["monday"]},
    {**envelope(1), "clear": None},
    {k: v for k, v in envelope(1).items() if k != "sealed"},
    {k: v for k, v in envelope(1).items() if k != "meta"},
    {k: v for k, v in envelope(1).items() if k != "clear"},
    {**envelope(1), "sealed": {"v": 1, "alg": "A256GCM", "kid": "k", "iv": "a"}},
    {**envelope(1), "sealed": {"v": 0, "alg": "A256GCM", "kid": "k", "iv": "a", "ct": "b"}},
    {**envelope(1), "sealed": {"v": "2", "alg": "A256GCM", "kid": "k", "iv": "a", "ct": "b"}},
    {**envelope(1), "sealed": {"v": True, "alg": "A256GCM", "kid": "k", "iv": "a", "ct": "b"}},
    envelope(1, monday=1), envelope(1, monday=1.0), envelope(1, monday=True), envelope(1, monday=None),
    envelope(1, monday=["m"]), envelope(1, monday={"m": "m"}),
    {**envelope(1), "sealed": {"v": 1, "alg": 1, "kid": "k", "iv": "a", "ct": "b"}},
    {**envelope(1), "meta": {"ver": "1", "parents": []}},
    {**envelope(1), "meta": {"ver": 1}},
    {**envelope(1), "meta": {"ver": 1, "parents": "a"}},
    {**envelope(1), "meta": {"ver": 1, "parents": [1]}},
])
def test_a_body_without_a_valid_envelope_is_refused(vault, bad):
    """This is what stops a careless client from storing plain data in a sealed collection."""
    refused(vault.put("weeks", "weeks/a", bad, if_version=0), 422, "not_sealed")


def test_nothing_readable_gets_in_beside_the_envelope(vault):
    """Anything outside `sealed` is readable, so each place that could hold plain text is closed."""
    refused(vault.put("weeks", "weeks/a", envelope(1, child="plain text"), if_version=0), 422, "not_sealed")
    refused(vault.put("weeks", "weeks/a", {**envelope(1), "child": "plain text"}, if_version=0), 422, "not_sealed")
    with_meta = envelope(1)
    with_meta["meta"]["writer"] = "a person's phone"
    refused(vault.put("weeks", "weeks/a", with_meta, if_version=0), 422, "not_sealed")


def test_envelope_version_must_be_the_one_this_write_creates(vault):
    refused(vault.put("weeks", "weeks/a", envelope(5), if_version=0), 422, "not_sealed")
    expect(vault.put("weeks", "weeks/a", envelope(1), if_version=0), 200)
    refused(vault.put("weeks", "weeks/a", envelope(3), if_version=1), 422, "not_sealed")
    assert body(vault.put("weeks", "weeks/a", envelope(2), if_version=1))["version"] == 2


def test_conflict_returns_the_current_sealed_body(vault):
    """A client merges from this reply, so it must hold the ciphertext and the version."""
    first = envelope(1)
    expect(vault.put("weeks", "weeks/a", first, if_version=0), 200)
    current = refused(vault.put("weeks", "weeks/a", envelope(1), if_version=0), 409, "conflict")["current"]
    assert current["version"] == 1 and current["body"] == first


def test_patch_is_refused_because_a_merge_would_break_the_envelope(vault):
    expect(vault.put("weeks", "weeks/a", envelope(1), if_version=0), 200)
    data = refused(vault.patch("weeks", "weeks/a", {"monday": "x"}, if_version=1), 422, "sealed_collection")
    assert "read" in data["hint"].lower()
    refused(vault.patch("pending", "pending/new", {"a": 1}), 422, "sealed_collection")


def test_plain_collection_keeps_merge_and_unconditional_write(vault):
    expect(vault.put("plain", "a", {"x": 1, "y": 2}), 200)
    assert body(vault.patch("plain", "a", {"y": None}))
    assert body(vault.get("plain", "a"))["body"] == {"x": 1}


# --- a recreated document continues its count ---

def test_create_over_a_tombstone_must_name_the_tombstone(vault):
    """`If-Version: 0` would make the client seal the wrong number, because the count continues after a delete."""
    expect(vault.put("weeks", "weeks/a", envelope(1), if_version=0), 200)
    assert body(vault.delete("weeks", "weeks/a", if_version=1))["version"] == 2
    current = refused(vault.put("weeks", "weeks/a", envelope(1), if_version=0), 409, "conflict")["current"]
    assert current == {"key": "weeks/a", "version": 2, "deleted": True}
    assert body(vault.put("weeks", "weeks/a", envelope(3), if_version=2))["version"] == 3


def test_plain_collection_still_creates_over_a_tombstone_with_zero(vault):
    expect(vault.put("plain", "a", {"x": 1}), 200)
    expect(vault.delete("plain", "a"), 200)
    assert body(vault.put("plain", "a", {"x": 2}, if_version=0))["version"] == 3
    refused(vault.put("plain", "b", {"x": 2}, if_version=1), 409, "conflict")


# --- where ---

def test_where_works_only_on_a_clear_field(vault):
    expect(vault.put("weeks", "weeks/a", envelope(1, monday="m1"), if_version=0), 200)
    expect(vault.put("weeks", "weeks/b", envelope(1, monday="m2"), if_version=0), 200)
    items = body(vault.list("weeks", where='{"monday":"m2"}'))["items"]
    assert [i["key"] for i in items] == ["weeks/b"]
    refused(vault.list("weeks", where='{"sealed":"x"}'), 422, "sealed_collection")
    refused(vault.list("weeks", where='{"other":"x"}'), 422, "sealed_collection")


def test_where_on_a_clear_field_takes_text_only(vault):
    """A clear value is always text, so a number here could never match. Saying so beats an empty list."""
    expect(vault.put("weeks", "weeks/a", envelope(1, monday="1"), if_version=0), 200)
    refused(vault.list("weeks", where='{"monday":1}'), 422, "sealed_collection")


# --- a later format ---

def later(ver=1, **change):
    return {**envelope(ver, monday="m"), "sealed": {"v": 2, "alg": "ECDH-ES+A256GCM", "kid": "k1", "iv": "aXY=", "ct": "Y3Q=", "epk": "a2V5"}, **change}


def test_a_later_format_is_stored_unchanged(vault):
    """A provider that has not been upgraded must still hold a client's newer documents. The client refuses what it cannot read."""
    sent = later(meta={"ver": 1, "parents": [], "deleted": True})
    expect(vault.put("weeks", "weeks/a", sent, if_version=0), 200)
    assert body(vault.get("weeks", "weeks/a"))["body"] == sent


@pytest.mark.parametrize("bad", [
    {**later(), "note": "plain text"},
    later(clear={"other": "x"}),
    later(clear={"monday": 1}),
    later(meta={"ver": 9, "parents": []}),
    later(meta={"parents": []}),
    later(meta=[]),
])
def test_a_later_format_cannot_expose_data_or_skip_the_version_check(vault, bad):
    """Only the inside of meta and sealed may change. What is readable, and the rollback check, stay the same for every format."""
    refused(vault.put("weeks", "weeks/a", bad, if_version=0), 422, "not_sealed")


def test_format_1_keeps_its_exact_meta(vault):
    refused(vault.put("weeks", "weeks/a", {**envelope(1), "meta": {"ver": 1, "parents": [], "deleted": True}}, if_version=0), 422, "not_sealed")


# --- plans cannot run data steps on bodies the server cannot read ---

def test_plan_refuses_a_data_step_on_a_sealed_collection(vault):
    maintain = vault.as_token(token_for(vault.path, ["maintain"]))
    steps = [{"doc": "put", "collection": "weeks", "key": "weeks/a", "if_version": 0, "body": envelope(1)}]
    resp = maintain.http.post(maintain.url("/plans"), json={"intent": "test", "steps": steps, "base_schema": 1})
    refused(resp, 422, "invalid_plan")


def test_plan_may_delete_on_a_sealed_collection(vault):
    expect(vault.put("weeks", "weeks/a", envelope(1), if_version=0), 200)
    maintain = vault.as_token(token_for(vault.path, ["maintain"]))
    steps = [{"doc": "delete", "collection": "weeks", "key": "weeks/a", "if_version": 1}]
    plan = body(maintain.http.post(maintain.url("/plans"), json={"intent": "test", "steps": steps, "base_schema": 1}))
    assert plan["id"].startswith("p_") and plan["status"] == "proposed"


def ran(n, agent, steps=(), manifest=None):
    plan = body(propose(agent, steps, 1, manifest))
    expect(approve(n, plan), 200)
    expect(run(agent, plan), 200)
    return plan


def test_rollback_leaves_sealed_documents_alone_and_names_them(vault):
    """A sealed body binds its version, and versions only go forward, so old ciphertext at a new version would never open again.
    A client with the key restores these. The rollback must say which ones."""
    for key in ("weeks/gone", "weeks/edited", "weeks/same"):
        expect(vault.put("weeks", key, envelope(1, monday="m"), if_version=0), 200)
    expect(vault.put("plain", "x", {"a": 1}), 200)
    agent = maintainer(vault)
    plan = ran(vault, agent, [{"doc": "delete", "collection": "weeks", "key": "weeks/gone", "if_version": 1},
                              {"doc": "delete", "collection": "plain", "key": "x", "if_version": 1}])
    edited = envelope(2, monday="m2")
    expect(vault.put("weeks", "weeks/edited", edited, if_version=1), 200)
    reply = body(rollback(vault, plan))
    assert reply["documents_restored"] == 1, "the plain document still goes back"
    assert reply["sealed_not_restored"] == [{"collection": "weeks", "key": "weeks/edited"}, {"collection": "weeks", "key": "weeks/gone"}]
    assert body(vault.get("plain", "x"))["body"] == {"a": 1}
    refused(vault.get("weeks", "weeks/gone"), 404)
    doc = body(vault.get("weeks", "weeks/edited"))
    assert doc["version"] == doc["body"]["meta"]["ver"] == 2 and doc["body"] == edited


def test_rollback_removes_a_sealed_collection_that_the_plan_added(vault):
    """The old manifest does not hold it. A live row there would make every later backup unrestorable."""
    manifest = sealed_manifest(vault.app)
    manifest["schema"] = 2
    manifest["needs"]["docs"]["extra"] = {"key": "{id}"}
    plan = ran(vault, maintainer(vault), manifest=manifest)
    expect(vault.put("extra", "z", envelope(1), if_version=0), 200)
    assert body(rollback(vault, plan))["sealed_not_restored"] == []
    archive = expect(vault.http.get(vault.url("/export")), 200).content
    target = NS(f"{vault.path.rsplit('/', 1)[0]}/restored-{new_path().rsplit('-', 1)[1]}")
    expect(target.http.post(target.url("/import"), content=archive, headers={"Content-Type": "application/x-tar"}), 200)


# --- scoped grants and insert ---

def planner(vault, **extra):
    collections = {"weeks": ["read"], "pending": ["insert"]}
    resp = mint(vault.path, ["insert", "read"], kind="agent", name="planner", collections=collections, **extra)
    return vault.as_token(body(resp)["token"])


def test_scoped_grant_reads_only_its_collection(vault):
    expect(vault.put("weeks", "weeks/a", envelope(1), if_version=0), 200)
    expect(vault.put("plain", "secret", {"x": 1}), 200)
    p = planner(vault)
    assert body(p.get("weeks", "weeks/a"))["version"] == 1
    refused(p.get("plain", "secret"), 403)
    refused(p.list("plain"), 403)


@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
def test_scoped_grant_reaches_nothing_outside_docs(vault):
    """kv, blobs, sql, inspect, audit and export all hold data or facts the scope does not name."""
    p = planner(vault)
    for resp in (p.http.get(p.kv("k")), p.http.get(p.blob("pics/a.png")), p.inspect(),
                 p.http.get(p.url("/audit")), p.http.get(p.url("/export")), p.sql("select 1")):
        assert resp.status_code in (403, 404) and resp.status_code != 200, resp.text
        if resp.status_code == 404:
            assert resp.json()["error"] == "capability_not_declared"


def test_scoped_grant_reads_its_own_manifest(vault):
    """Unlocking a sealed collection reads the manifest (its keyring and clear fields). It holds structure, not data."""
    p = planner(vault)
    assert body(p.manifest()) == body(vault.manifest())


def test_scoped_grant_reads_no_other_manifest(vault):
    """The manifest read follows the grant's one instance: a sibling instance stays closed."""
    sibling = NS(f"{vault.path.rsplit('/', 1)[0]}/sibling-{new_path().rsplit('-', 1)[1]}")
    expect(sibling.init(sealed_manifest(sibling.app)), 200)
    p = planner(vault)
    refused(sibling.as_token(p.token).manifest(), 403)


def test_insert_creates_and_never_replaces(vault):
    p = planner(vault)
    assert body(p.put("pending", "pending/a", envelope(1), if_version=0))["version"] == 1
    refused(p.put("pending", "pending/a", envelope(2), if_version=1), 409, "conflict")
    refused(p.put("pending", "pending/a", envelope(1), if_version=0), 409, "conflict")
    refused(p.patch("pending", "pending/a", {}), 403)
    refused(p.delete("pending", "pending/a"), 403)


def test_insert_conflict_does_not_reveal_a_body(vault):
    """An insert right holds no read. The conflict reply must not become a way to read."""
    expect(vault.put("pending", "pending/a", envelope(1), if_version=0), 200)
    p = planner(vault)
    current = refused(p.put("pending", "pending/a", envelope(2), if_version=1), 409, "conflict")["current"]
    assert current == {"key": "pending/a", "version": 1}


def test_insert_can_recreate_after_a_delete(vault):
    expect(vault.put("pending", "pending/a", envelope(1), if_version=0), 200)
    expect(vault.delete("pending", "pending/a", if_version=1), 200)
    p = planner(vault)
    current = refused(p.put("pending", "pending/a", envelope(1), if_version=0), 409, "conflict")["current"]
    assert current["version"] == 2 and current["deleted"] is True
    assert body(p.put("pending", "pending/a", envelope(3), if_version=2))["version"] == 3


def test_insert_on_a_plain_collection_needs_a_version(vault):
    resp = mint(vault.path, ["insert"], collections={"plain": ["insert"]})
    p = vault.as_token(body(resp)["token"])
    refused(p.put("plain", "a", {"x": 1}), 428, "version_required")
    assert body(p.put("plain", "a", {"x": 1}, if_version=0))["version"] == 1
    current = refused(p.put("plain", "a", {"x": 2}, if_version=1), 409, "conflict")["current"]
    assert "body" not in current


def test_insert_cannot_read(vault):
    expect(vault.put("pending", "pending/a", envelope(1), if_version=0), 200)
    p = planner(vault)
    refused(p.get("pending", "pending/a"), 403)
    refused(p.list("pending"), 403)


def test_namespace_wide_insert_works_across_collections(vault):
    p = vault.as_token(token_for(vault.path, ["insert"]))
    expect(p.put("pending", "pending/a", envelope(1), if_version=0), 200)
    expect(p.put("plain", "a", {"x": 1}, if_version=0), 200)
    refused(p.get("plain", "a"), 403)


def test_write_grant_is_not_limited_by_insert_rules(vault):
    writer = vault.as_token(token_for(vault.path, ["write"]))
    expect(writer.put("pending", "pending/a", envelope(1), if_version=0), 200)
    assert body(writer.put("pending", "pending/a", envelope(2), if_version=1))["version"] == 2


@pytest.mark.parametrize("rights,collections", [
    (["read"], {"weeks": ["read", "insert"]}),        # names a right that rights omits
    (["read", "write"], {"weeks": ["read"]}),         # rights holds one that no collection uses
    (["read"], {"weeks": ["admin"]}),                 # only document rights make sense here
    (["maintain"], {"weeks": ["maintain"]}),
    (["read"], {"weeks": []}),
    (["read"], {}),
    (["read"], {"weeks": "read"}),
    (["read"], ["weeks"]),
])
def test_bad_scopes_are_refused(vault, rights, collections):
    refused(mint(vault.path, rights, collections=collections), 422, "invalid")


def test_scope_needs_one_instance(vault):
    """Collection names belong to one app, so a scope over a wider node would mean something different per app."""
    node = vault.path.rsplit("/", 1)[0]
    refused(mint(node, ["read"], collections={"weeks": ["read"]}), 422, "invalid")


def test_grants_report_their_scope(vault):
    collections = {"weeks": ["read"], "pending": ["insert"]}
    grant_id = body(mint(vault.path, ["insert", "read"], name="p", collections=collections))["id"]
    listed = [g for g in body(client().get("/grants", params={"ns": vault.path}))["items"] if g["id"] == grant_id]
    assert listed[0]["collections"] == collections
    token = token_for(vault.path, ["insert", "read"], collections=collections)
    seen = body(client(token).get("/whoami"))["grants"]
    assert seen[0]["collections"] == collections


# --- ways around the default ---

def test_a_collection_cannot_change_between_sealed_and_plain():
    """A plain document left in a sealed collection would look sealed to everyone who reads the manifest."""
    n = NS(new_path())
    m = sealed_manifest(n.app)
    expect(n.init(m), 200)
    for name, change in (("weeks", {"key": "weeks/{id}", "sealed": False}), ("plain", {"key": "{id}"})):
        next_m = {**m, "schema": 2, "migrations": [{"from": 1, "to": 2}],
                  "needs": {"docs": {**m["needs"]["docs"], name: change}}}
        refused(n.http.post(n.url("/migrate"), json=next_m), 422, "invalid_manifest")


def test_a_plan_cannot_change_a_collection_between_sealed_and_plain(vault):
    from test_security import human
    maintain = vault.as_token(token_for(vault.path, ["maintain"]))
    m = sealed_manifest(vault.app)
    new = {**m, "schema": 2, "needs": {"docs": {**m["needs"]["docs"], "weeks": {"key": "weeks/{id}", "sealed": False}}}}
    plan = body(maintain.http.post(maintain.url("/plans"), json={"intent": "t", "steps": [], "base_schema": 1, "manifest": new}))
    expect(human().post(vault.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]}), 200)
    refused(maintain.http.post(maintain.url(f"/plans/{plan['id']}/run")), 422, "invalid_plan")
    assert "sealed" not in body(vault.manifest())["needs"]["docs"]["weeks"]


def test_an_export_round_trips_sealed_bodies_and_import_refuses_plain_ones(vault):
    import io, json, tarfile
    sent = envelope(1, monday="m")
    expect(vault.put("weeks", "weeks/a", sent, if_version=0), 200)
    archive = expect(vault.http.get(vault.url("/export")), 200).content
    target = NS(f"{vault.path.rsplit('/', 1)[0]}/restored-{new_path().rsplit('-', 1)[1]}")
    expect(target.http.post(target.url("/import"), content=archive, headers={"Content-Type": "application/x-tar"}), 200)
    assert body(target.get("weeks", "weeks/a"))["body"] == sent

    source, out = tarfile.open(fileobj=io.BytesIO(archive)), io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as changed:
        for member in source.getmembers():
            data = source.extractfile(member).read() if member.isfile() else None
            if member.isfile() and b'"sealed"' in data:
                doc = json.loads(data)
                doc["body"] = {"note": "plain text"}
                data = json.dumps(doc).encode()
                member.size = len(data)
            changed.addfile(member, io.BytesIO(data) if data is not None else None)
    other = NS(f"{vault.path.rsplit('/', 1)[0]}/forged-{new_path().rsplit('-', 1)[1]}")
    refused(other.http.post(other.url("/import"), content=out.getvalue(), headers={"Content-Type": "application/x-tar"}), 422)


# --- the namespace remembers each name's sealing ---

def _migrate_to(n, m, schema, docs):
    """Move to a manifest that holds exactly these collections, one schema step forward."""
    return n.http.post(n.url("/migrate"), json={**m, "schema": schema, "migrations": [{"from": schema - 1, "to": schema}],
                                                  "needs": {"docs": docs}})


@pytest.mark.parametrize("first, second", [({"sealed": False}, {}), ({}, {"sealed": False})])
def test_a_dropped_name_cannot_return_with_the_other_sealing(first, second):
    """An empty collection can leave the manifest. If its name came back flipped, a plain entry in a client's outbox
    could be sent as if the collection were sealed, or a sealed one read as plain."""
    n = NS(new_path())
    m = {"app": n.app, "schema": 1, "needs": {"docs": {"keep": {"key": "{id}", "sealed": False}, "c": {"key": "{id}", **first}}}}
    expect(n.init(m), 200)
    keep = {"keep": m["needs"]["docs"]["keep"]}
    expect(_migrate_to(n, m, 2, keep), 200)
    refused(_migrate_to(n, {**m, "schema": 2}, 3, {**keep, "c": {"key": "{id}", **second}}), 422, "invalid_manifest")
    expect(_migrate_to(n, {**m, "schema": 2}, 3, {**keep, "c": {"key": "{id}", **first}}), 200)   # the same sealing may return


@pytest.mark.parametrize("first, second", [({"sealed": False}, {}), ({}, {"sealed": False})])
def test_a_name_dropped_before_an_export_keeps_its_sealing_in_the_new_namespace(first, second):
    """The manifest in the archive no longer names it, so only the archive's record of sealing can carry it across."""
    n = NS(new_path())
    m = {"app": n.app, "schema": 1, "needs": {"docs": {"keep": {"key": "{id}", "sealed": False}, "c": {"key": "{id}", **first}}}}
    expect(n.init(m), 200)
    keep = {"keep": m["needs"]["docs"]["keep"]}
    expect(_migrate_to(n, m, 2, keep), 200)
    archive = expect(n.http.get(n.url("/export")), 200).content
    target = NS(f"{n.path.rsplit('/', 1)[0]}/moved-{new_path().rsplit('-', 1)[1]}")
    expect(target.http.post(target.url("/import"), content=archive, headers={"Content-Type": "application/x-tar"}), 200)
    refused(_migrate_to(target, {**m, "schema": 2}, 3, {**keep, "c": {"key": "{id}", **second}}), 422)
    expect(_migrate_to(target, {**m, "schema": 2}, 3, {**keep, "c": {"key": "{id}", **first}}), 200)   # the same sealing may return


def test_a_plan_cannot_bring_back_a_dropped_name_with_the_other_sealing(vault):
    from test_security import human
    maintain = vault.as_token(token_for(vault.path, ["maintain"]))
    m = sealed_manifest(vault.app)
    docs = m["needs"]["docs"]

    def run_plan(new_docs, schema):
        plan = body(maintain.http.post(maintain.url("/plans"), json={"intent": "t", "steps": [], "base_schema": schema - 1,
                                                                    "manifest": {**m, "schema": schema, "needs": {"docs": new_docs}}}))
        expect(human().post(vault.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]}), 200)
        return maintain.http.post(maintain.url(f"/plans/{plan['id']}/run"))

    expect(run_plan({k: v for k, v in docs.items() if k != "plain"}, 2), 200)
    refused(run_plan({**docs, "plain": {"key": "{id}"}}, 3), 422, "invalid_plan")
