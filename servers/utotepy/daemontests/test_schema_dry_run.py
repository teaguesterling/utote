"""The dry run of init (CONTRACT §1) changes nothing on disk either: a first init's SQL is built and discarded, and the namespace's
directory is not left behind (Task 10b review, M6). Only an in-process test can see the data directory."""
from utotepy.engine import Engine

NS = "home/app/one"
MANIFEST = {"app": "app", "schema": 1, "needs": {"docs": {"n": {"key": "{id}", "sealed": False}},
                                                "sql": {"dialect": "duckdb", "init": ["sql/01.sql"], "tables": ["t"]}},
            "files": {"sql/01.sql": "CREATE TABLE t (id INTEGER)"}}


def test_a_first_init_dry_run_leaves_no_directory(tmp_path):
    engine = Engine(tmp_path / "data")
    reply = engine.init(NS, MANIFEST, ["kv", "docs", "blobs", "sql"], dry_run=True)
    assert reply["schema_from"] is None and {"op": "sql", "file": "sql/01.sql"} in reply["steps"], reply
    assert engine.namespace(NS) is None
    left = sorted(p.relative_to(tmp_path).as_posix() for p in (tmp_path / "data" / "sql").rglob("*"))
    assert left == [], left
    engine.init(NS, MANIFEST, ["kv", "docs", "blobs", "sql"])   # control: the real init makes the directory and the file
    assert (tmp_path / "data" / "sql" / NS / "sql.duckdb").exists()


def test_a_first_init_dry_run_that_fails_leaves_no_directory_either(tmp_path):
    """M6 again, on the refusal paths: bad SQL in an init file, and a declared table that the SQL does not make. The cleanup must
    not depend on the dry run reaching its end."""
    import pytest
    from utotepy.engine import ApiError
    engine = Engine(tmp_path / "data")
    bad_sql = {**MANIFEST, "files": {"sql/01.sql": "CREATE TABLE ((("}}
    no_table = {**MANIFEST, "needs": {**MANIFEST["needs"], "sql": {**MANIFEST["needs"]["sql"], "tables": ["missing"]}}}
    for manifest in (bad_sql, no_table):
        with pytest.raises(ApiError):
            engine.init(NS, manifest, ["kv", "docs", "blobs", "sql"], dry_run=True)
        left = sorted(p.relative_to(tmp_path).as_posix() for p in (tmp_path / "data" / "sql").rglob("*"))
        assert left == [], left


def test_a_first_init_dry_run_shows_a_value_that_reads_schema_none_as_it_is(tmp_path):
    """M7 rewrites "schema: None" to "schema: (absent)" on the schema line only. A changed value whose text holds those words keeps them."""
    engine = Engine(tmp_path / "data")
    manifest = {"app": "app", "schema": 1, "needs": {"kv": {"note": "schema: None"}}}
    lines = engine.init(NS, manifest, ["kv"], dry_run=True)["changes"]
    assert "schema: (absent) -> 1" in lines, lines
    assert 'needs.kv.note: (absent) -> "schema: None"' in lines, lines
