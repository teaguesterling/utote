"""validate_manifest: optional needs (CONTRACT §1) and views (MANIFEST.md). The daemon has every capability, so the skip path needs a short list."""
import pytest
from utotepy.engine import ApiError, validate_manifest

APP = "a"


def manifest(**more):
    return {"app": APP, "schema": 1, "needs": {"docs": {"n": {"key": "{id}", "sealed": False}}, **more}}


def test_optional_missing_need_is_skipped_and_dropped():
    m = manifest(sql={"optional": True, "dialect": "duckdb"})
    schemas, skipped = validate_manifest(m, APP, ["docs"])
    assert skipped == ["sql"] and "sql" not in m["needs"] and schemas == {}


def test_missing_need_without_optional_is_unsupported():
    with pytest.raises(ApiError) as error:
        validate_manifest(manifest(sql={"dialect": "duckdb"}), APP, ["docs"])
    assert error.value.status == 422 and error.value.code == "unsupported_capability"


def test_optional_false_is_not_optional():
    with pytest.raises(ApiError) as error:
        validate_manifest(manifest(sql={"optional": False}), APP, ["docs"])
    assert error.value.code == "unsupported_capability"


def test_optional_present_need_is_kept_and_flag_removed():
    m = manifest(sql={"optional": True, "dialect": "duckdb"})
    _, skipped = validate_manifest(m, APP, ["docs", "sql"])
    assert skipped == [] and m["needs"]["sql"] == {"dialect": "duckdb"}


def test_optional_flag_on_docs_is_not_a_collection():
    m = manifest()
    m["needs"]["docs"]["optional"] = True
    _, skipped = validate_manifest(m, APP, ["docs"])
    assert skipped == [] and list(m["needs"]["docs"]) == ["n"]


def test_optional_flag_must_be_boolean():
    with pytest.raises(ApiError) as error:
        validate_manifest(manifest(sql={"optional": 1}), APP, ["docs", "sql"])
    assert error.value.code == "invalid_manifest"


def test_migration_sql_is_dropped_when_optional_sql_is_skipped():
    """CONTRACT §1: a provider that lacks an optional need applies the rest of the manifest, migrations included."""
    m = manifest(sql={"optional": True, "init": ["i.sql"]})
    m["migrations"] = [{"from": 1, "to": 2, "sql": ["m.sql"]}]
    m["files"] = {"i.sql": "CREATE TABLE t (a INT)", "m.sql": "ALTER TABLE t ADD COLUMN b INT"}
    _, skipped = validate_manifest(m, APP, ["docs"])
    assert skipped == ["sql"] and "sql" not in m["migrations"][0] and m["migrations"][0]["to"] == 2
