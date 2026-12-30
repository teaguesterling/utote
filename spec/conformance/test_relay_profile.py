"""CONTRACT §1 optional needs and manifest views, and the §6 /whoami profile. A full provider answers every case here."""
import os

import pytest
from conftest import NS, base_manifest, body, client, expect, new_path, refused


def test_whoami_states_its_profile():
    """A client picks its behaviour from profile, so a provider must say which it is. DS_EXPECT_PROFILE names the server under test
    (run_conformance.sh leaves it out, for utotepy: full). Without it, a relay that forgot the field would pass as a full provider."""
    assert body(client().get("/whoami")).get("profile") == os.environ.get("DS_EXPECT_PROFILE", "full")


@pytest.mark.capability("kv")
def test_optional_need_is_applied_when_present(blank):
    manifest = base_manifest(blank.app)
    manifest["needs"]["kv"] = {"optional": True}
    resp = expect(blank.init(manifest), 200)
    assert resp.json()["skipped"] == []
    expect(blank.http.put(blank.kv("k"), json={"value": "v"}), 200)
    assert "optional" not in body(blank.manifest())["needs"]["kv"]


def test_init_returns_skipped_when_nothing_is_skipped(ns):
    assert ns.init_response.json()["skipped"] == []
    assert expect(ns.init(base_manifest(ns.app)), 200).json()["skipped"] == []


def test_optional_must_be_true_or_false(blank):
    manifest = base_manifest(blank.app)
    manifest["needs"]["kv"] = {"optional": "yes"}
    refused(blank.init(manifest), 422, "invalid_manifest")


def test_docs_collection_may_not_be_named_optional(blank):
    manifest = base_manifest(blank.app)
    manifest["needs"]["docs"]["optional"] = {"key": "{id}", "sealed": False}
    refused(blank.init(manifest), 422, "invalid_manifest")


def test_views_round_trip(blank):
    views = {"app": {"v": "SELECT 1"}}
    manifest = base_manifest(blank.app)
    manifest["views"] = views
    expect(blank.init(manifest), 200)
    assert body(blank.manifest())["views"] == views


def test_views_must_be_strings(blank):
    for views in ({"app": {"v": 1}}, {"app": "x"}, ["app"], {"app": {"bad name": "SELECT 1"}}, {"bad name": {"v": "SELECT 1"}}):
        manifest = base_manifest(blank.app)
        manifest["views"] = views
        refused(blank.init(manifest), 422, "invalid_manifest")


def test_views_schema_may_not_be_named_docs(blank):
    manifest = base_manifest(blank.app)
    for name in ("docs", "Docs"):
        manifest["views"] = {name: {"v": "SELECT 1"}}
        refused(blank.init(manifest), 422, "invalid_manifest")
