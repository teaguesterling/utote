"""CONTRACT §1 and §11: a kv or blobs call that the manifest does not declare, or that a relay does not offer, returns
404 capability_not_declared, never not_found. A client reads not_found as "no such item" (utote.js 0.9.0, B10), so a store
that answered not_found here would let a page think it holds data it can never hold. No capability mark: a relay runs it too."""
from conftest import NS, expect, new_path, refused


def test_undeclared_kv_and_blobs_are_capability_not_declared_on_read():
    n = NS(new_path())
    expect(n.init({"app": n.app, "schema": 1, "needs": {"docs": {"items": {"key": "{id}", "sealed": False}}}}), 200)
    refused(n.http.get(n.kv("k")), 404, "capability_not_declared")
    refused(n.http.get(n.blob("pics/a.png")), 404, "capability_not_declared")
