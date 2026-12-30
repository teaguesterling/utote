"""CONTRACT §4."""
import pytest
import hashlib
from conftest import body, expect, raw_url, refused

pytestmark = pytest.mark.capability("blobs")

MiB = 1024 * 1024
DATA = b"\x89PNG not really"
SHA = hashlib.sha256(DATA).hexdigest()


def test_put_get_delete(ns):
    stored = body(ns.put_blob("pics/a.png", DATA))
    assert stored["key"] == "pics/a.png" and stored["bytes"] == len(DATA) and stored["sha256"] == SHA
    got = expect(ns.http.get(ns.blob("pics/a.png")), 200)
    assert got.content == DATA
    assert got.headers["content-type"].startswith("image/png")
    assert got.headers["etag"].strip('"') == SHA
    expect(ns.http.delete(ns.blob("pics/a.png")), 200)
    refused(ns.http.get(ns.blob("pics/a.png")), 404, "not_found")
    refused(ns.http.delete(ns.blob("pics/a.png")), 404)


def test_if_none_match_saves_the_transfer(ns):
    """A garage inventory list and the task-request app photos both refetch the same images."""
    expect(ns.put_blob("pics/a.png", DATA), 200)
    etag = ns.http.get(ns.blob("pics/a.png")).headers.get("etag", "absent")
    resp = expect(ns.http.get(ns.blob("pics/a.png"), headers={"If-None-Match": etag}), 304)
    assert resp.content == b""


def test_content_type_is_required(ns):
    req = ns.http.build_request("PUT", ns.blob("pics/a.png"), content=DATA)
    req.headers.pop("Content-Type", None)
    refused(ns.http.send(req), 422)


def test_key_needs_a_declared_prefix(ns):
    refused(ns.put_blob("elsewhere/a.png", DATA), 422)


def test_type_limit(ns):
    refused(ns.put_blob("pics/a.exe", DATA, "application/x-msdownload"), 415)


def test_size_limit_states_the_limit(ns):
    assert any(c.isdigit() for c in refused(ns.put_blob("pics/big.png", b"a" * (MiB + 1)), 413)["hint"])


def test_list(ns):
    expect(ns.put_blob("pics/a.png", DATA), 200)
    item = body(ns.http.get(ns.url("/blobs"), params={"prefix": "pics/"}))["items"][0]
    assert item["key"] == "pics/a.png" and item["bytes"] == len(DATA)
    assert item["sha256"] == SHA and item["content_type"] == "image/png" and item["updated_at"]


def test_sidecar_name_is_reserved(ns):
    """The flat-file layout stores metadata in <key>.meta.json."""
    refused(ns.put_blob("pics/a.meta.json", DATA), 422)


def test_file_and_directory_keys_cannot_collide(ns):
    """Export is the proof that data outlives apps, and a tree cannot hold both a and a/b."""
    expect(ns.put_blob("pics/a", DATA), 200)
    refused(ns.put_blob("pics/a/b", DATA), 409, "key_conflict")
    expect(ns.put_blob("pics/x/y", DATA), 200)
    refused(ns.put_blob("pics/x", DATA), 409, "key_conflict")


def test_dot_segments_are_refused(ns):
    """Blobs are files in the reference engine, so this is the traversal that matters most."""
    for raw in ("pics/%2e%2e/%2e%2e/secret", "pics/%2e/a", "pics/a/%2E%2E"):
        req = ns.http.build_request("PUT", raw_url(ns, f"/blobs/{raw}"), content=DATA, headers={"Content-Type": "image/png"})
        assert ns.http.send(req).status_code == 422, raw


def test_hostile_uploads_cannot_run_on_the_provider_origin(ns):
    """An SVG or HTML blob served inline would run script on the origin that holds the connect page."""
    expect(ns.put_blob("pics/x.svg", b"<svg onload='alert(1)'/>", "image/svg+xml"), 200)
    h = expect(ns.http.get(ns.blob("pics/x.svg")), 200).headers
    assert h["content-disposition"].startswith("attachment")
    assert h["x-content-type-options"] == "nosniff"
    assert "sandbox" in h["content-security-policy"]
    assert h["cross-origin-resource-policy"] == "cross-origin"
