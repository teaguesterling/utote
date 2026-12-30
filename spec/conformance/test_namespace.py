"""CONTRACT §1. init, manifest, inspect, migrate."""
import pytest
import uuid
from conftest import NS, PROVIDER, base_manifest, body, client, expect, new_path, refused


def test_init_creates_a_namespace_that_reports_its_manifest(ns):
    expect(ns.init_response, 200)
    data = body(ns.manifest())
    assert data["app"] == ns.app and data["schema"] == 1 and data["initialized_at"]


def test_manifest_round_trip_keeps_unknown_fields_and_omits_files(ns):
    """Apps may add fields. File contents are transport, and must not come back on every boot."""
    data = body(ns.manifest())
    assert data["custom_field"] == "kept"
    assert "items" in data["needs"]["docs"]
    assert "files" not in data


def test_init_is_idempotent_and_preserves_data(ns):
    """A page re-running init at boot must not lose documents."""
    expect(ns.put("items", "a", {"x": 1}), 200)
    expect(ns.init(base_manifest(ns.app)), 200)
    assert body(ns.get("items", "a"))["body"] == {"x": 1}


def test_init_with_other_schema_is_refused_and_points_at_migrate(ns):
    data = refused(ns.init(base_manifest(ns.app, schema=2)), 409, "schema_mismatch")
    assert "migrate" in data["hint"]


def test_manifest_app_must_match_namespace_path(blank):
    """Otherwise a namespace could claim to belong to another app."""
    refused(blank.init(base_manifest("some-other-app")), 422)


def test_lift_manifest_with_schema_zero_is_valid():
    n = NS(new_path("habits.example.com"))
    expect(n.init({"app": "habits.example.com", "schema": 0, "needs": {"kv": {}}}), 200)
    assert body(n.manifest())["schema"] == 0


def test_manifest_404_before_init(blank):
    refused(blank.manifest(), 404, "not_initialized")


def test_inspect_before_init_is_empty_not_an_error(blank):
    """An agent orients with inspect, so it must answer on an empty namespace."""
    data = body(blank.inspect())
    assert data["app"] is None and data["schema"] is None and data["collections"] == {}
    assert data.get("moved") is False and data.get("usage", {}).get("bytes") == 0


@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
def test_inspect_counts(ns):
    expect(ns.put("items", "a", {}), 200)
    expect(ns.put("items", "b", {}), 200)
    expect(ns.delete("items", "b"), 200)
    expect(ns.http.put(ns.kv("k"), json={"value": "v"}), 200)
    expect(ns.put_blob("pics/1.png", b"12345"), 200)
    data = body(ns.inspect())
    assert data["app"] == ns.app and data["schema"] == 1
    assert data["collections"]["items"]["count"] == 1, "tombstones are not documents"
    assert data["kv"]["count"] == 1
    assert "_kv" not in data["collections"]
    assert data["blobs"]["pics"]["count"] == 1 and data["blobs"]["pics"]["bytes"] == 5
    usage = data.get("usage", {})
    assert type(usage.get("bytes")) is int and usage["bytes"] >= 5, "the blob alone holds 5 bytes"
    assert usage.get("limit_bytes", 0) is None or (type(usage.get("limit_bytes")) is int and usage["limit_bytes"] > 0), usage
    assert data.get("moved") is False


def test_writes_before_init_are_refused(blank):
    refused(blank.put("items", "a", {}), 404, "not_initialized")


def test_unknown_collection_is_refused(ns):
    refused(ns.put("nope", "a", {}), 404, "unknown_collection")


def test_reserved_collection_name_is_refused(blank):
    m = base_manifest(blank.app)
    m["needs"]["docs"]["_private"] = {"key": "{id}"}
    refused(blank.init(m), 422)


def test_bad_namespace_segment_is_refused():
    path = f"{PROVIDER}/UPPER_case/i"
    refused(NS(path).init(base_manifest("UPPER_case")), 422)


def test_init_names_a_missing_file_and_leaves_namespace_uninitialized(blank, has_sql):
    m = base_manifest(blank.app, sql=True)
    del m["files"]["sql/01.sql"]
    assert "sql/01.sql" in refused(blank.init(m), 422)["message"]
    refused(blank.manifest(), 404, "not_initialized")


def test_failed_sql_init_is_all_or_nothing(blank, has_sql):
    """The menu app's 06_history.sql really fails this way: a view over a table the store lacks."""
    m = base_manifest(blank.app, sql=True)
    m["needs"]["sql"]["init"] = ["sql/01.sql", "sql/bad.sql"]
    m["files"]["sql/bad.sql"] = "CREATE VIEW v AS SELECT * FROM table_that_is_absent"
    refused(blank.init(m), 422)
    refused(blank.manifest(), 404, "not_initialized")
    m["needs"]["sql"]["init"] = ["sql/01.sql"]
    expect(blank.init(m), 200)  # no half-made table blocks the retry


def test_list_namespaces_shows_rights(ns):
    items = body(client().get("/ns"))["items"]
    mine = [i for i in items if i["ns"] == ns.path]
    assert mine and "admin" in mine[0]["rights"] and mine[0]["app"] == ns.app


def test_migrate_runs_sql_steps_and_records_schema(sql_ns):
    m = base_manifest(sql_ns.app, schema=2, sql=True)
    m["migrations"] = [{"from": 1, "to": 2, "sql": ["migrate/2.sql"]}]
    m["files"]["migrate/2.sql"] = "ALTER TABLE t ADD COLUMN extra INTEGER"
    assert body(sql_ns.http.post(sql_ns.url("/migrate"), json=m))["schema"] == 2
    assert body(sql_ns.manifest())["schema"] == 2
    assert "extra" in [c["name"] for c in body(sql_ns.sql("SELECT * FROM t"))["columns"]]


def test_failed_migrate_keeps_old_schema_and_data(sql_ns):
    m = base_manifest(sql_ns.app, schema=2, sql=True)
    m["migrations"] = [{"from": 1, "to": 2, "sql": ["migrate/2.sql", "migrate/bad.sql"]}]
    m["files"]["migrate/2.sql"] = "ALTER TABLE t ADD COLUMN extra INTEGER"
    m["files"]["migrate/bad.sql"] = "THIS IS NOT SQL"
    refused(sql_ns.http.post(sql_ns.url("/migrate"), json=m), 422)
    assert body(sql_ns.manifest())["schema"] == 1
    assert "extra" not in [c["name"] for c in body(sql_ns.sql("SELECT * FROM t"))["columns"]]
