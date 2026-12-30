"""The reference daemon's own promises, which are not part of the wire contract: a crash leaves a store that can still
back up and restore, and a data directory from an older release keeps working. Runs in process, with no server."""
import io, json, os, pathlib, shutil, tarfile
import pytest
from utotepy.engine import ApiError, Engine, LATEST_DAEMON_SCHEMA

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
CAPS = ["kv", "docs", "blobs", "sql"]
WHO = {"name": "t", "id": "g", "origin": None}
NS = "home/a/one"
MANIFEST = {"app": "a", "schema": 1, "migrations": [], "needs": {"docs": {"n": {"key": "{id}", "sealed": False}}, "blobs": {"p": {"prefix": "p/"}}}}


@pytest.fixture
def store(tmp_path):
    engine = Engine(tmp_path / "data")
    engine.init(NS, json.loads(json.dumps(MANIFEST)), CAPS)
    engine.blob_put(NS, engine.require(NS), "p/a", b"first", "image/png", WHO)
    yield engine
    engine.con.close()


def restart(engine):
    engine.con.close()
    return Engine(engine.dir)


def restores(engine, name="restored"):
    """A backup is worth only what its restore does."""
    engine.import_tar(f"home/a/{name}", engine.export(NS), WHO, CAPS)
    return engine.blob_list(f"home/a/{name}", "")


def blob_file(engine, key="p/a"):
    return engine.blob_root(NS) / key


# --- a crash during a blob write ---

def test_a_crash_before_the_rename_leaves_nothing_in_the_tree(store, monkeypatch):
    """The tree is exported as it stands, so a half-written file there would reach every later backup."""
    real = os.replace
    monkeypatch.setattr(os, "replace", lambda *a: (_ for _ in ()).throw(KeyboardInterrupt()))
    with pytest.raises(KeyboardInterrupt):
        store.blob_put(NS, store.require(NS), "p/b", b"partial", "image/png", WHO)
    monkeypatch.setattr(os, "replace", real)
    assert sorted(p.name for p in store.blob_root(NS).rglob("*") if p.is_file()) == ["a", "a.meta.json"]
    store = restart(store)
    assert [i["key"] for i in restores(store)] == ["p/a"]
    assert not list((store.dir / "blob-temp").iterdir()), "the next start clears what the crash left"


def test_a_temp_file_from_an_older_release_is_swept_at_the_next_start(store):
    leftover = blob_file(store).with_name("a.deadbeef.tmp")
    leftover.write_bytes(b"partial")
    store = restart(store)
    assert not leftover.exists()
    assert [i["key"] for i in restores(store)] == ["p/a"]


def test_a_real_blob_with_a_name_like_a_temp_file_is_kept(store):
    store.blob_put(NS, store.require(NS), "p/b.deadbeef.tmp", b"mine", "image/png", WHO)
    store = restart(store)
    assert store.blob_get(NS, "p/b.deadbeef.tmp")[0].read_bytes() == b"mine"


def test_a_crash_between_the_blob_and_its_sidecar_is_repaired(store):
    """The bytes moved and the sidecar did not, so the old hash would be served as the ETag and refused on import."""
    path = blob_file(store)
    meta = pathlib.Path(str(path) + ".meta.json")
    path.write_bytes(b"second")
    os.utime(path, ns=(meta.stat().st_mtime_ns + 1000, meta.stat().st_mtime_ns + 1000))
    store = restart(store)
    import hashlib
    assert store.blob_get(NS, "p/a")[1]["sha256"] == hashlib.sha256(b"second").hexdigest()
    assert store.blob_get(NS, "p/a")[1]["content_type"] == "image/png", "the repair keeps the type"
    assert restores(store)[0]["sha256"] == hashlib.sha256(b"second").hexdigest()


def test_a_blob_with_no_sidecar_is_repaired(store):
    path = blob_file(store)
    pathlib.Path(str(path) + ".meta.json").unlink()
    store = restart(store)
    assert store.blob_list(NS, "")[0]["content_type"] == "application/octet-stream"
    assert restores(store)[0]["key"] == "p/a"


def test_a_sidecar_with_no_blob_is_removed(store):
    """A crash during a delete. A listing must not fail for ever."""
    blob_file(store).unlink()
    store = restart(store)
    assert store.blob_list(NS, "") == []
    assert restores(store) == []


def test_a_sidecar_is_never_half_written(store, monkeypatch):
    real = os.replace
    calls = []
    def counted(a, b):
        calls.append(str(b))
        return real(a, b)
    monkeypatch.setattr(os, "replace", counted)
    store.blob_put(NS, store.require(NS), "p/c", b"x", "image/png", WHO)
    assert any(c.endswith("c.meta.json") for c in calls), "the sidecar moves into place whole"


# --- states that would refuse a restore are refused first ---

@pytest.mark.parametrize("change", [
    lambda needs: needs["docs"].pop("n"),
    lambda needs: needs["docs"]["n"].update(key="k/{id}"),
    lambda needs: needs.pop("blobs"),
])
def test_migrate_refuses_a_manifest_that_no_longer_describes_the_data(store, change):
    store.put_doc(NS, store.require(NS), "n", "x", {"v": 1}, None, WHO)
    manifest = json.loads(json.dumps(MANIFEST))
    manifest.update(schema=2, migrations=[{"from": 1, "to": 2}])
    change(manifest["needs"])
    with pytest.raises(ApiError) as caught:
        store.migrate(NS, manifest, CAPS)
    assert caught.value.status == 422 and caught.value.code == "invalid_manifest"
    assert restores(store), "the store still restores"


def test_a_plan_does_not_run_if_its_snapshot_would_not_restore(store):
    """Rollback depends on the snapshot, so a damaged one must be found before the plan changes anything."""
    store.put_doc(NS, store.require(NS), "n", "x", {"v": 1}, None, WHO)
    store.run("UPDATE docs SET collection = 'gone' WHERE ns = ? AND key = 'x'", [NS])
    with pytest.raises(ApiError) as caught:
        store.check_snapshot(NS, CAPS)
    assert caught.value.code == "invalid_archive"


# --- a data directory from an older release ---

@pytest.fixture
def old(tmp_path):
    with tarfile.open(FIXTURES / "f63d94f.data.tgz") as tar:
        tar.extractall(tmp_path, filter="data")
    engine = Engine(tmp_path / "data")
    yield engine
    engine.con.close()


OLD_NS = "home/notes/one"


def test_collections_from_before_sealing_stay_plain(old):
    """f63d94f wrote manifests with no flag. The default has since become sealed, and this data is not."""
    info = old.require(OLD_NS)
    assert info["manifest"]["needs"]["docs"]["n"]["sealed"] is False
    assert old.put_doc(OLD_NS, info, "n", "a", {"text": "edit"}, None, WHO)["version"] == 2
    old.patch_doc(OLD_NS, info, "n", "a", {"more": 1}, None, WHO)


def test_the_upgrade_is_recorded_and_runs_once(old):
    assert old.one("SELECT max(version) FROM daemon_schema")[0] == LATEST_DAEMON_SCHEMA
    old.put_doc(OLD_NS, old.require(OLD_NS), "n", "fresh", {"v": 1}, None, WHO)
    old = restart(old)
    assert old.one("SELECT count(*) FROM daemon_schema")[0] == 1
    assert old.get_doc(OLD_NS, "n", "fresh")["body"] == {"v": 1}


def test_a_new_store_needs_no_migration_and_stays_sealed_by_default(tmp_path):
    engine = Engine(tmp_path / "data")
    assert engine.one("SELECT max(version) FROM daemon_schema")[0] == LATEST_DAEMON_SCHEMA
    engine.init("home/b/one", {"app": "b", "schema": 1, "migrations": [], "needs": {"docs": {"s": {"key": "{id}"}}}}, CAPS)
    assert "sealed" not in engine.require("home/b/one")["manifest"]["needs"]["docs"]["s"], "the flag is added only by the upgrade"
    engine = restart(engine)
    assert "sealed" not in engine.require("home/b/one")["manifest"]["needs"]["docs"]["s"]
    engine.con.close()


def test_a_collection_already_holding_envelopes_stays_sealed(old):
    """A development store from after sealing, with no version table yet. Marking it plain would strand its documents."""
    old.run("DELETE FROM daemon_schema")
    manifest = {"app": "c", "schema": 1, "migrations": [], "needs": {"docs": {"s": {"key": "{id}"}}}}
    old.init("home/c/one", manifest, CAPS)
    envelope = {"clear": {}, "meta": {"ver": 1, "parents": []}, "sealed": {"v": 1, "alg": "A256GCM", "kid": "k", "iv": "a", "ct": "b"}}
    old.put_doc("home/c/one", old.require("home/c/one"), "s", "x", envelope, 0, WHO)
    old = restart(old)
    assert "sealed" not in old.require("home/c/one")["manifest"]["needs"]["docs"]["s"]


def test_a_store_from_a_newer_release_is_refused(tmp_path):
    """An older daemon must not write to a format it does not know."""
    engine = Engine(tmp_path / "data")
    engine.run("UPDATE daemon_schema SET version = version + 1")
    engine.con.close()
    with pytest.raises(RuntimeError, match="newer"):
        Engine(tmp_path / "data")


def test_a_release_from_before_key_binding_refuses_this_data_directory(tmp_path, monkeypatch):
    """Schema 4 adds the jkt columns. A schema 3 daemon would ignore them and accept Bearer for a bound grant."""
    engine = Engine(tmp_path / "data")
    assert engine.one("SELECT max(version) FROM daemon_schema")[0] >= 4
    engine.con.close()
    monkeypatch.setattr("utotepy.engine.LATEST_DAEMON_SCHEMA", 3)
    with pytest.raises(RuntimeError, match="newer"):
        Engine(tmp_path / "data")


def test_a_release_from_before_pkce_refuses_this_data_directory(tmp_path, monkeypatch):
    """Schema 5 adds codes.code_challenge. A schema 4 daemon would ignore it and redeem a PKCE code with no verifier."""
    engine = Engine(tmp_path / "data")
    assert engine.one("SELECT max(version) FROM daemon_schema")[0] >= 5
    columns = {row[0] for row in engine.all("SELECT column_name FROM information_schema.columns WHERE table_name = 'codes'")}
    assert {"code_challenge", "target"} <= columns, columns
    engine.con.close()
    monkeypatch.setattr("utotepy.engine.LATEST_DAEMON_SCHEMA", 4)
    with pytest.raises(RuntimeError, match="newer"):
        Engine(tmp_path / "data")


def test_a_schema_4_data_directory_gains_the_pkce_columns(tmp_path):
    engine = Engine(tmp_path / "data")
    engine.run("ALTER TABLE codes DROP COLUMN code_challenge")
    engine.run("ALTER TABLE codes DROP COLUMN target")
    engine.run("UPDATE daemon_schema SET version = 4")
    engine.con.close()
    engine = Engine(tmp_path / "data")
    assert engine.one("SELECT max(version) FROM daemon_schema")[0] >= 5
    columns = {row[0] for row in engine.all("SELECT column_name FROM information_schema.columns WHERE table_name = 'codes'")}
    assert {"code_challenge", "target"} <= columns, columns
    engine.con.close()


def test_an_export_from_an_older_release_still_imports(tmp_path):
    engine = Engine(tmp_path / "data")
    engine.import_tar("home/notes/restored", (FIXTURES / "f63d94f.export.tar").read_bytes(), WHO, CAPS)
    assert engine.get_doc("home/notes/restored", "n", "a")["body"] == {"text": "family recipe"}
    assert engine.require("home/notes/restored")["manifest"]["needs"]["docs"]["n"]["sealed"] is False
    engine.con.close()


def test_a_rollback_uses_a_snapshot_from_an_older_release(old):
    plan = json.loads((FIXTURES / "f63d94f.plan.json").read_text())
    reply = old.rollback_plan(OLD_NS, plan["id"], plan["sha256"], WHO, CAPS)
    assert reply["status"] == "rolled_back" and reply["sealed_not_restored"] == []
    with pytest.raises(ApiError):
        old.get_doc(OLD_NS, "n", "b")


def test_a_new_export_is_marked_so_its_default_stays_sealed(tmp_path):
    """Only an archive with no format marker is old. A new sealed collection must not import as plain."""
    engine = Engine(tmp_path / "data")
    engine.init("home/d/one", {"app": "d", "schema": 1, "migrations": [], "needs": {"docs": {"s": {"key": "{id}"}}}}, CAPS)
    engine.import_tar("home/d/two", engine.export("home/d/one"), WHO, CAPS)
    assert "sealed" not in engine.require("home/d/two")["manifest"]["needs"]["docs"]["s"]
    engine.con.close()


# --- the namespace remembers each collection name's sealing ---

def docs_manifest(schema, **docs):
    return {"app": "s", "schema": schema, "migrations": [{"from": schema - 1, "to": schema}] if schema > 1 else [],
            "needs": {"docs": {name: {"key": "{id}", **flags} for name, flags in docs.items()}}}


def dropped_plain(engine, ns="home/s/one"):
    """Schema 1 holds plain c and k. Schema 2 drops the empty c, so only the table still knows c was plain."""
    engine.init(ns, docs_manifest(1, c={"sealed": False}, k={"sealed": False}), CAPS)
    engine.migrate(ns, docs_manifest(2, k={"sealed": False}), CAPS)
    return ns


def test_a_store_at_schema_1_learns_its_sealing_and_refuses_a_flip(tmp_path):
    """A release that kept no table has stores with names in their manifests. The upgrade must fill the table from them."""
    engine = Engine(tmp_path / "data")
    ns = "home/s/one"
    engine.init(ns, docs_manifest(1, c={"sealed": False}, k={"sealed": False}), CAPS)
    engine.run("DROP TABLE IF EXISTS sealing")
    engine.run("UPDATE daemon_schema SET version = 1")
    engine = restart(engine)
    engine.migrate(ns, docs_manifest(2, k={"sealed": False}), CAPS)
    with pytest.raises(ApiError) as caught:
        engine.migrate(ns, docs_manifest(3, k={"sealed": False}, c={}), CAPS)
    assert caught.value.code == "invalid_manifest"
    engine.con.close()


def test_an_export_imported_into_a_new_namespace_still_refuses_a_flip(tmp_path):
    """A backup that restored the manifest only would forget the name, and the flip would pass in the copy."""
    engine = Engine(tmp_path / "data")
    ns = dropped_plain(engine)
    engine.import_tar("home/s/two", engine.export(ns), WHO, CAPS)
    with pytest.raises(ApiError) as caught:
        engine.migrate("home/s/two", docs_manifest(3, k={"sealed": False}, c={}), CAPS)
    assert caught.value.code == "invalid_manifest"
    engine.migrate("home/s/two", docs_manifest(3, k={"sealed": False}, c={"sealed": False}), CAPS)   # the same sealing may return
    engine.con.close()


def test_an_archive_that_contradicts_its_own_sealing_record_is_refused(tmp_path):
    engine = Engine(tmp_path / "data")
    ns = dropped_plain(engine)
    source, out = tarfile.open(fileobj=io.BytesIO(engine.export(ns))), io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as changed:
        for member in source.getmembers():
            data = source.extractfile(member).read()
            if member.name == "sealing.json":
                data = json.dumps({**json.loads(data), "k": True}).encode()   # the manifest says k is plain
                member.size = len(data)
            changed.addfile(member, io.BytesIO(data))
    with pytest.raises(ApiError) as caught:
        engine.import_tar("home/s/forged", out.getvalue(), WHO, CAPS)
    assert caught.value.code == "invalid_archive"
    engine.con.close()


def run_plan_with(engine, ns, manifest):
    who = {"name": "t", "id": "g", "origin": None}
    plan = engine.propose_plan(ns, engine.require(ns), {"intent": "t", "steps": [], "base_schema": engine.require(ns)["schema"], "manifest": manifest}, {**who, "id": "g"}, CAPS)
    engine.approve_plan(ns, plan["id"], plan["sha256"], "owner")
    return engine.run_plan(ns, plan["id"], who, CAPS)


def test_a_plan_remembers_the_names_in_its_manifest(tmp_path):
    """A plan can add a collection. If the table missed it, a later migrate could add that name back flipped."""
    engine = Engine(tmp_path / "data")
    ns = "home/s/one"
    engine.init(ns, docs_manifest(1, k={"sealed": False}), CAPS)
    run_plan_with(engine, ns, docs_manifest(2, k={"sealed": False}, c={"sealed": False}))
    run_plan_with(engine, ns, docs_manifest(3, k={"sealed": False}))
    with pytest.raises(ApiError) as caught:
        engine.migrate(ns, docs_manifest(4, k={"sealed": False}, c={}), CAPS)
    assert caught.value.code == "invalid_manifest"
    engine.con.close()


def test_a_snapshot_that_disagrees_with_the_namespace_table_is_refused(tmp_path):
    """A rollback restores a manifest, and a snapshot with a name flipped would put the flip back."""
    engine = Engine(tmp_path / "data")
    ns = dropped_plain(engine)
    engine.migrate(ns, docs_manifest(3, k={"sealed": False}, c={"sealed": False}), CAPS)
    source, out = tarfile.open(fileobj=io.BytesIO(engine.export(ns))), io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as changed:
        for member in source.getmembers():
            data = source.extractfile(member).read()
            if member.name in (".manifest.json", "sealing.json"):   # both say sealed, so only the table can catch it
                data = data.replace(b'"c": {"key": "{id}", "sealed": false}', b'"c": {"key": "{id}"}').replace(b'"c": false', b'"c": true')
                member.size = len(data)
            changed.addfile(member, io.BytesIO(data))
    with pytest.raises(ApiError) as caught:
        engine.check_snapshot(ns, CAPS, out.getvalue())
    assert caught.value.code == "invalid_archive"
    engine.con.close()


def test_migrate_remembers_a_name_that_it_adds(tmp_path):
    """A name that arrived in a later schema is as bound as one from init."""
    engine = Engine(tmp_path / "data")
    ns = "home/s/one"
    engine.init(ns, docs_manifest(1, k={"sealed": False}), CAPS)
    engine.migrate(ns, docs_manifest(2, k={"sealed": False}, c={"sealed": False}), CAPS)
    engine.migrate(ns, docs_manifest(3, k={"sealed": False}), CAPS)
    with pytest.raises(ApiError) as caught:
        engine.migrate(ns, docs_manifest(4, k={"sealed": False}, c={}), CAPS)
    assert caught.value.code == "invalid_manifest"
    engine.con.close()


# --- an upgrade from release 1, which kept no record: the plans table remembers what plans made current ---

PLAIN = {"sealed": False}


def as_release_1(engine):
    """Release 1 had no sealing table. Its directory reopens at daemon schema 1, and the upgrade fills the table."""
    engine.run("DELETE FROM sealing")
    engine.run("UPDATE daemon_schema SET version = 1")
    return restart(engine)


def flip_refused(engine, ns, schema, **docs):
    with pytest.raises(ApiError) as caught:
        engine.migrate(ns, docs_manifest(schema, **docs), CAPS)
    return caught.value.code == "invalid_manifest"


def test_an_upgrade_learns_a_name_that_a_plan_added_and_a_later_plan_dropped(tmp_path):
    """The current manifest no longer holds c. A device that read it as plain may still hold that answer, offline."""
    engine = Engine(tmp_path / "data")
    ns = "home/s/one"
    engine.init(ns, docs_manifest(1, k=PLAIN), CAPS)
    run_plan_with(engine, ns, docs_manifest(2, k=PLAIN, c=PLAIN))
    run_plan_with(engine, ns, docs_manifest(3, k=PLAIN))
    engine = as_release_1(engine)
    assert flip_refused(engine, ns, 4, k=PLAIN, c={})
    engine.migrate(ns, docs_manifest(4, k=PLAIN, c=PLAIN), CAPS)   # the same sealing may return
    engine.con.close()


def test_an_upgrade_learns_a_name_from_a_plan_that_was_rolled_back(tmp_path):
    """A rolled-back plan's manifest was current until the rollback, so a device may have read it."""
    engine = Engine(tmp_path / "data")
    ns = "home/s/one"
    engine.init(ns, docs_manifest(1, k=PLAIN), CAPS)
    plan = run_plan_with(engine, ns, docs_manifest(2, k=PLAIN, c=PLAIN))
    row = engine.one("SELECT id, sha256 FROM plans WHERE ns = ? AND status = 'done'", [ns])
    engine.rollback_plan(ns, row[0], row[1], WHO, CAPS)
    engine = as_release_1(engine)
    assert flip_refused(engine, ns, 2, k=PLAIN, c={})
    engine.con.close()


def test_an_upgrade_keeps_the_current_manifest_over_an_older_plan(tmp_path):
    """Release 1 let a dropped name come back flipped. The manifest that holds it now is what devices read last."""
    engine = Engine(tmp_path / "data")
    ns = "home/s/one"
    engine.init(ns, docs_manifest(1, k=PLAIN), CAPS)
    run_plan_with(engine, ns, docs_manifest(2, k=PLAIN, c=PLAIN))
    run_plan_with(engine, ns, docs_manifest(3, k=PLAIN))
    engine.run("DELETE FROM sealing")                                # release 1: nothing stops the flip
    engine.migrate(ns, docs_manifest(4, k=PLAIN, c={}), CAPS)
    engine = as_release_1(engine)
    assert flip_refused(engine, ns, 5, k=PLAIN, c=PLAIN)
    engine.migrate(ns, docs_manifest(5, k=PLAIN, c={}), CAPS)
    engine.con.close()


def test_an_upgrade_ignores_a_plan_that_never_ran(tmp_path):
    """A proposed, approved or failed plan's manifest never became current, so no device read it."""
    engine = Engine(tmp_path / "data")
    ns = "home/s/one"
    engine.init(ns, docs_manifest(1, k=PLAIN), CAPS)
    who = {"name": "t", "id": "g", "origin": None}
    for manifest in (docs_manifest(2, k=PLAIN, c=PLAIN), docs_manifest(2, k=PLAIN, d=PLAIN)):
        plan = engine.propose_plan(ns, engine.require(ns), {"intent": "t", "steps": [], "base_schema": 1, "manifest": manifest}, who, CAPS)
    engine.approve_plan(ns, plan["id"], plan["sha256"], "owner")   # d approved, c only proposed
    engine = as_release_1(engine)
    engine.migrate(ns, docs_manifest(2, k=PLAIN, c={}, d={}), CAPS)
    engine.con.close()


def test_a_format_2_archive_takes_its_sealing_from_its_manifest_and_refuses_a_flip(tmp_path):
    """Release 1 (64df4b2) wrote format 2, with the sealed default and no sealing.json. The fixture was made by the engine at that commit."""
    archive = (FIXTURES / "64df4b2.export.tar").read_bytes()
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        assert tar.extractfile(".format").read() == b"2" and "sealing.json" not in tar.getnames()
    engine = Engine(tmp_path / "data")
    ns = "home/two/restored"
    engine.import_tar(ns, archive, WHO, CAPS)
    assert engine.known_sealing(ns, {}) == {"notes": False, "spare": False, "vault": True}
    assert engine.get_doc(ns, "notes", "a")["body"] == {"text": "plain"}
    docs = {"notes": {"key": "{id}", "sealed": False}, "vault": {"key": "{id}", "clear": ["tag"]}}
    engine.migrate(ns, {"app": "two", "schema": 2, "migrations": [{"from": 1, "to": 2}], "needs": {"docs": docs}}, CAPS)   # spare is dropped
    with pytest.raises(ApiError) as caught:
        engine.migrate(ns, {"app": "two", "schema": 3, "migrations": [{"from": 2, "to": 3}], "needs": {"docs": {**docs, "spare": {"key": "{id}"}}}}, CAPS)
    assert caught.value.code == "invalid_manifest"
    engine.con.close()


def test_a_rollback_remembers_the_names_of_the_manifest_it_restores(tmp_path):
    """The restored manifest is current again, so its names are bound as if init had named them. Here the table lost c, as on an
    upgrade between the plan and its rollback, and only the rollback can put it back."""
    engine = Engine(tmp_path / "data")
    ns = "home/s/one"
    engine.init(ns, docs_manifest(1, k=PLAIN, c=PLAIN), CAPS)
    run_plan_with(engine, ns, docs_manifest(2, k=PLAIN))
    engine.run("DELETE FROM sealing WHERE ns = ? AND collection = 'c'", [ns])
    row = engine.one("SELECT id, sha256 FROM plans WHERE ns = ? AND status = 'done'", [ns])
    engine.rollback_plan(ns, row[0], row[1], WHO, CAPS)
    assert engine.known_sealing(ns, {}) == {"k": False, "c": False}
    engine.migrate(ns, docs_manifest(2, k=PLAIN), CAPS)
    assert flip_refused(engine, ns, 3, k=PLAIN, c={})
    engine.con.close()


# --- a plan's document steps follow the sealed default, as the docs routes do ---

def propose_steps(engine, ns, steps, manifest=None):
    who = {"name": "t", "id": "g", "origin": None}
    return engine.propose_plan(ns, engine.require(ns), {"intent": "t", "steps": steps, "base_schema": engine.require(ns)["schema"],
                                                       **({"manifest": manifest} if manifest else {})}, who, CAPS)


@pytest.mark.parametrize("op", ["put", "patch"])
def test_a_plan_cannot_write_a_collection_that_no_manifest_declares(tmp_path, op):
    """Undeclared is not plain, so the run refuses the step, as spec/conformance/test_plans.py expects: 404 unknown_collection, and nothing written.
    The proposal is not the place, because a conformance test proposes such a step and expects the run's refusal."""
    engine = Engine(tmp_path / "data")
    ns = "home/s/one"
    engine.init(ns, docs_manifest(1, k=PLAIN), CAPS)
    step = {"doc": op, "collection": "ghost", "key": "a", "if_version": 0, ("body" if op == "put" else "patch"): {"text": "plain"}}
    plan = propose_steps(engine, ns, [step])
    engine.approve_plan(ns, plan["id"], plan["sha256"], "owner")
    with pytest.raises(ApiError) as caught:
        engine.run_plan(ns, plan["id"], {"name": "t", "id": "g", "origin": None}, CAPS)
    assert caught.value.code == "unknown_collection"
    assert engine.one("SELECT count(*) FROM docs WHERE ns = ? AND collection = 'ghost'", [ns])[0] == 0
    engine.con.close()


@pytest.mark.parametrize("op", ["put", "patch"])
def test_a_plan_step_checks_sealing_again_when_it_runs(tmp_path, op):
    """The plan was checked against the manifest of its proposal. At run, the step meets the manifest it writes under."""
    engine = Engine(tmp_path / "data")
    ns = "home/s/one"
    engine.init(ns, docs_manifest(1, k=PLAIN), CAPS)
    step = {"doc": op, "collection": "k", "key": "a", "if_version": 0, ("body" if op == "put" else "patch"): {"text": "plain"}}
    plan = propose_steps(engine, ns, [step])
    info = engine.require(ns)
    sealed = {**info["manifest"], "needs": {"docs": {"k": {"key": "{id}"}}}}   # as if k had been sealed since: a store that forgot
    engine.run("UPDATE namespaces SET manifest = ? WHERE ns = ?", [json.dumps(sealed), ns])
    engine.run("UPDATE sealing SET sealed = TRUE WHERE ns = ? AND collection = 'k'", [ns])   # and its record agrees, so the snapshot check passes
    engine.approve_plan(ns, plan["id"], plan["sha256"], "owner")
    with pytest.raises(ApiError) as caught:
        engine.run_plan(ns, plan["id"], {"name": "t", "id": "g", "origin": None}, CAPS)
    assert caught.value.code == "invalid_plan" and "sealed" in caught.value.message, caught.value.message
    assert engine.one("SELECT count(*) FROM docs WHERE ns = ? AND collection = 'k'", [ns])[0] == 0
    engine.con.close()


def test_an_upgrade_keeps_plain_for_a_name_that_any_plan_declared_plain(tmp_path):
    """Release 1 let a dropped name come back flipped. A device that read the plain answer may hold it, so plain wins over sealed."""
    engine = Engine(tmp_path / "data")
    ns = "home/s/one"
    engine.init(ns, docs_manifest(1, k=PLAIN), CAPS)
    run_plan_with(engine, ns, docs_manifest(2, k=PLAIN, c={"sealed": True}))
    run_plan_with(engine, ns, docs_manifest(3, k=PLAIN))
    engine.run("DELETE FROM sealing")                                # release 1: nothing stops the flip
    run_plan_with(engine, ns, docs_manifest(4, k=PLAIN, c=PLAIN))
    run_plan_with(engine, ns, docs_manifest(5, k=PLAIN))
    engine = as_release_1(engine)
    assert flip_refused(engine, ns, 6, k=PLAIN, c={"sealed": True})
    engine.con.close()
