"""CONTRACT §1 and MANIFEST §3. Export is the proof that data outlives apps."""
import pytest
import io, json, tarfile
from conftest import NS, base_manifest, body, expect, new_path, refused, token_for


def members(resp):
    expect(resp, 200)
    with tarfile.open(fileobj=io.BytesIO(resp.content)) as tar:
        return {m.name.removeprefix("./"): tar.extractfile(m).read() for m in tar.getmembers() if m.isfile()}


def fill(ns):
    expect(ns.put("items", "a", {"x": 1}), 200)
    expect(ns.put("items", "a", {"x": 2}), 200)
    expect(ns.put("items", "gone", {}), 200)
    expect(ns.delete("items", "gone"), 200)
    expect(ns.put("logs", "r1/s1", {"m": "hello"}), 200)
    expect(ns.http.put(ns.kv("k"), json={"value": "v"}), 200)
    expect(ns.put_blob("pics/x/a.png", b"bytes"), 200)


def export(ns):
    return ns.http.get(ns.url("/export"))


@pytest.mark.capability("blobs")
def test_export_is_readable_without_the_app(ns):
    """Nothing here needs the app's code: JSON, plain files, a documented layout."""
    fill(ns)
    files = members(export(ns))
    doc = json.loads(files["docs/items/a.json"])
    assert doc["version"] == 2 and doc["body"] == {"x": 2} and "updated_by" in doc
    assert json.loads(files["docs/logs/r1/s1.json"])["body"] == {"m": "hello"}
    assert json.loads(files["kv.json"]) == {"k": "v"}
    assert files["blobs/pics/x/a.png"] == b"bytes"
    assert json.loads(files["blobs/pics/x/a.png.meta.json"])["content_type"] == "image/png"
    assert json.loads(files[".manifest.json"])["app"] == ns.app
    assert json.loads(files["docs/items/gone.json"])["deleted"] is True


@pytest.mark.capability("blobs")
def test_export_needs_only_read(ns):
    """No lock-in: anyone who can read the data can leave with it."""
    fill(ns)
    assert "docs/items/a.json" in members(export(ns.as_token(token_for(ns.path, ["read"]))))


@pytest.mark.capability("blobs")
def test_export_holds_no_credentials(ns):
    fill(ns)
    token = token_for(ns.path, ["read"])
    assert not any(token.encode() in content for content in members(export(ns)).values())


@pytest.mark.capability("blobs")
def test_round_trip(ns):
    fill(ns)
    target = NS(new_path(ns.app))
    expect(target.http.post(target.url("/import"), content=export(ns).content, headers={"Content-Type": "application/x-tar"}), 200)
    before, after = body(ns.inspect()), body(target.inspect())
    for field in ("app", "schema", "kv", "collections", "blobs"):
        assert after[field] == before[field], field
    got = body(target.get("items", "a"))
    assert got["version"] == 2 and got["body"] == {"x": 2}
    assert target.http.get(target.blob("pics/x/a.png")).content == b"bytes"
    refused(target.put("items", "gone", {}, if_version=1), 409, "conflict")  # tombstone versions survive


def test_round_trip_with_sql(sql_ns):
    expect(sql_ns.sql("INSERT INTO t VALUES (2, 'x')"), 200)
    target = NS(new_path(sql_ns.app))
    expect(target.http.post(target.url("/import"), content=export(sql_ns).content), 200)
    assert body(target.sql("SELECT count(*) FROM t"))["rows"] == [[2]]


@pytest.mark.capability("blobs")
def test_import_refuses_an_initialized_target(ns):
    fill(ns)
    refused(ns.http.post(ns.url("/import"), content=export(ns).content), 409, "not_empty")


def hostile_tar(blank, name, link=None):
    """A valid archive apart from one member, so only the path rule can refuse it."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as tar:
        manifest = json.dumps({"app": blank.app, "schema": 1, "needs": {"blobs": {"pics": {"prefix": "pics/"}}}}).encode()
        info = tarfile.TarInfo(".manifest.json")
        info.size = len(manifest)
        tar.addfile(info, io.BytesIO(manifest))
        info = tarfile.TarInfo(name)
        if link:
            info.type, info.linkname = tarfile.SYMTYPE, link
            tar.addfile(info)
        else:
            info.size = 2
            tar.addfile(info, io.BytesIO(b"{}"))
    return buf.getvalue()


def test_import_refuses_a_path_outside_the_namespace(blank):
    """A restored archive is untrusted input, and tar can name any path."""
    for name in ("blobs/../../../escape.json", "../../escape.json", "/tmp/ds-conformance-escape.json"):
        refused(blank.http.post(blank.url("/import"), content=hostile_tar(blank, name)), 422)
        refused(blank.manifest(), 404, "not_initialized")


def test_import_refuses_a_symlink(blank):
    refused(blank.http.post(blank.url("/import"), content=hostile_tar(blank, "blobs/pics/link", "/etc/passwd")), 422)
    refused(blank.manifest(), 404, "not_initialized")


@pytest.mark.capability("blobs")
def test_import_needs_admin(ns):
    fill(ns)
    path = new_path(ns.app)
    target = NS(path, token_for(path, ["write"]))
    refused(target.http.post(target.url("/import"), content=export(ns).content), 403)


def with_member(archive, name, doc):
    """The same archive with one more document. A provider must judge it as untrusted."""
    out = io.BytesIO()
    with tarfile.open(fileobj=io.BytesIO(archive)) as old, tarfile.open(fileobj=out, mode="w") as new:
        for member in old.getmembers():
            new.addfile(member, old.extractfile(member) if member.isfile() else None)
        info = tarfile.TarInfo(name)
        data = json.dumps(doc).encode()
        info.size = len(data)
        new.addfile(info, io.BytesIO(data))
    return out.getvalue()


def imported(ns, archive):
    target = NS(new_path(ns.app))
    return target.http.post(target.url("/import"), content=archive)


@pytest.mark.capability("blobs")
def test_a_live_document_in_an_undeclared_collection_is_refused(ns):
    """Only a tombstone may outlive its collection, because a live document would be hidden data."""
    fill(ns)
    archive = with_member(expect(export(ns), 200).content, "docs/hidden/a.json", {"version": 1, "body": {"x": 1}})
    refused(imported(ns, archive), 422)


@pytest.mark.capability("blobs")
def test_a_tombstone_may_not_enter_a_reserved_collection(ns):
    fill(ns)
    archive = with_member(expect(export(ns), 200).content, "docs/_kv/a.json", {"version": 1, "deleted": True})
    refused(imported(ns, archive), 422)


@pytest.mark.capability("blobs")
def test_a_tombstone_with_an_unusable_key_is_refused(ns):
    fill(ns)
    long_key = "k" * 300
    archive = with_member(expect(export(ns), 200).content, f"docs/gone/{long_key}.json", {"version": 1, "deleted": True})
    refused(imported(ns, archive), 422)
