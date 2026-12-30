"""CONTRACT §5. A token on a phone must not be able to read the disk or drop the schema."""
import pytest
from conftest import NS, base_manifest, body, expect, new_path, refused, token_for


def rows(resp):
    return body(resp)["rows"]


def test_select_shape_and_params(sql_ns):
    data = body(sql_ns.sql("SELECT id, label FROM t WHERE id = ?", [1]))
    assert [c["name"] for c in data["columns"]] == ["id", "label"]
    assert data["rows"] == [[1, "seeded"]] and data["row_count"] == 1 and data["truncated"] is False


def test_seed_runs_once(sql_ns):
    m = base_manifest(sql_ns.app, sql=True)
    expect(sql_ns.init(m), 200)
    assert rows(sql_ns.sql("SELECT count(*) FROM t")) == [[1]]


def test_tables_route(sql_ns):
    tables = body(sql_ns.http.get(sql_ns.url("/sql/tables")))["tables"]
    t = [x for x in tables if x["name"] == "t"][0]
    assert [c["name"] for c in t["columns"]] == ["id", "label"]
    assert "t" in body(sql_ns.inspect())["sql"]["tables"]


def test_read_token_can_query_and_cannot_write(sql_ns):
    reader = sql_ns.as_token(token_for(sql_ns.path, ["read"]))
    assert rows(reader.sql("SELECT count(*) FROM t")) == [[1]]
    for stmt in ("INSERT INTO t VALUES (2, 'x')", "UPDATE t SET id = 9", "DELETE FROM t", "DROP TABLE t"):
        refused(reader.sql(stmt), 403)
    assert rows(sql_ns.sql("SELECT count(*) FROM t")) == [[1]]


def test_write_token_has_dml_and_no_ddl(sql_ns):
    """A sensor device and a household phone both need to write without being able to destroy the schema."""
    writer = sql_ns.as_token(token_for(sql_ns.path, ["write"]))
    expect(writer.sql("INSERT INTO t VALUES (2, 'x')"), 200)
    for stmt in ("DROP TABLE t", "CREATE TABLE u (a INT)", "ALTER TABLE t ADD COLUMN z INT", "EXPLAIN ANALYZE DROP TABLE t"):
        refused(writer.sql(stmt), 403)
    assert rows(sql_ns.sql("SELECT count(*) FROM t")) == [[2]]


def test_admin_has_ddl(sql_ns):
    expect(sql_ns.sql("CREATE TABLE u (a INT)"), 200)
    assert "u" in [x["name"] for x in body(sql_ns.http.get(sql_ns.url("/sql/tables")))["tables"]]


def test_one_statement_per_call(sql_ns):
    """Otherwise a SELECT can carry a second statement past the read check."""
    refused(sql_ns.sql("SELECT 1; DROP TABLE t"), 422)
    assert rows(sql_ns.sql("SELECT count(*) FROM t")) == [[1]]


def test_external_access_is_off_even_for_admin(sql_ns):
    for stmt in ("SELECT * FROM read_csv('/etc/hostname')", "COPY t TO '/tmp/ds-conformance-leak.csv'",
                 "ATTACH '/tmp/ds-conformance-other.duckdb' AS other", "SET enable_external_access=true",
                 "SELECT * FROM read_text('https://example.com/')", "EXPORT DATABASE '/tmp/ds-conformance-export'",
                 "INSTALL httpfs", "LOAD httpfs"):
        refused(sql_ns.sql(stmt), 403)


def test_row_cap_sets_truncated(sql_ns):
    data = body(sql_ns.sql("SELECT * FROM range(10001)"))
    assert data["truncated"] is True and len(data["rows"]) == 10000


def test_instances_are_isolated(sql_ns):
    other = NS(new_path(sql_ns.app))
    expect(other.init(base_manifest(other.app, sql=True)), 200)
    expect(sql_ns.sql("INSERT INTO t VALUES (2, 'only here')"), 200)
    assert rows(other.sql("SELECT count(*) FROM t")) == [[1]]


def parquet_rows(data, tmp_path, query="SELECT count(*) FROM"):
    """Read the reply with a real reader, because a magic number proves little."""
    duckdb = pytest.importorskip("duckdb")
    path = tmp_path / "reply.parquet"
    path.write_bytes(data)
    return duckdb.connect().execute(f"{query} '{path}'").fetchall()


def test_query_as_parquet_has_no_row_cap(sql_ns, tmp_path):
    """DuckDB-Wasm in the browser reads these bytes, so whole results must arrive intact."""
    resp = expect(sql_ns.http.post(sql_ns.url("/sql"), json={"statement": "SELECT * FROM range(20000)", "format": "parquet"}), 200)
    assert resp.headers["content-type"].startswith("application/vnd.apache.parquet")
    assert parquet_rows(resp.content, tmp_path) == [(20000,)]


def test_table_as_parquet(sql_ns, tmp_path):
    reader = sql_ns.as_token(token_for(sql_ns.path, ["read"]))
    resp = expect(reader.http.get(reader.url("/sql/tables/t.parquet")), 200)
    assert parquet_rows(resp.content, tmp_path, "SELECT id, label FROM") == [(1, "seeded")]
    refused(reader.http.get(reader.url("/sql/tables/absent.parquet")), 404, "not_found")


def test_parquet_is_only_for_a_select(sql_ns):
    """A client statement must not reach a COPY, even from an admin."""
    for stmt in ("INSERT INTO t VALUES (2, 'x')", "DROP TABLE t", "SELECT 1; DROP TABLE t"):
        refused(sql_ns.http.post(sql_ns.url("/sql"), json={"statement": stmt, "format": "parquet"}), 422)
    refused(sql_ns.http.post(sql_ns.url("/sql"), json={"statement": "SELECT 1", "format": "arrow"}), 422)
    assert rows(sql_ns.sql("SELECT count(*) FROM t")) == [[1]]


def test_parquet_scratch_files_do_not_stay_readable(sql_ns):
    """Measured on DuckDB 1.5.6: client SQL can read anything in allowed_directories."""
    expect(sql_ns.http.post(sql_ns.url("/sql"), json={"statement": "SELECT 1 AS secret", "format": "parquet"}), 200)
    setting = sql_ns.sql("SELECT current_setting('allowed_directories')")
    if setting.status_code != 200:
        return  # a provider that hides the setting gives client SQL no path to read
    for directory in rows(setting)[0][0] or []:
        assert rows(sql_ns.sql(f"SELECT file FROM glob('{directory}/*')")) == []


def test_a_read_grant_leaves_no_effect_through_any_route(sql_ns):
    """A SELECT can have effects. Every engine needs a barrier for this beyond the statement allowlist."""
    expect(sql_ns.http.post(sql_ns.url("/sql"), json={"statement": "CREATE SEQUENCE s", "params": []}), 200)
    reader = sql_ns.as_token(token_for(sql_ns.path, ["read"]))
    assert reader.sql("SELECT nextval('s')").status_code != 200
    assert reader.http.post(reader.url("/sql"), json={"statement": "SELECT nextval('s')", "params": [], "format": "parquet"}).status_code != 200
    assert body(sql_ns.sql("SELECT nextval('s')"))["rows"] == [[1]], "the reader's attempts must not advance the sequence"
