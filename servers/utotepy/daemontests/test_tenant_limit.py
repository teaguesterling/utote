"""The tenant limit (DS_TENANT_MAX_MB): a provider may cap what one namespace holds. It is soft, and a delete always works.
In process, with no server. Sizes are small because the limit is in MiB and a test can set a fraction of one."""
import io, json, tarfile
import pytest
from fastapi.testclient import TestClient
from utotepy.app import Config, create_app
from utotepy.engine import Engine

NS = "home/a/one"
ROOT = {"Authorization": "Bearer root"}
SAM = "sam@example.com"
MANIFEST = {"app": "a", "schema": 1, "migrations": [], "needs": {"kv": {}, "docs": {"n": {"key": "{id}", "sealed": False}, "s": {"key": "{id}", "sealed": True}},
                                                              "blobs": {"p": {"prefix": "p/"}}}}
WITH_SQL = {**MANIFEST, "needs": {**MANIFEST["needs"], "sql": {"dialect": "duckdb", "init": ["sql/01.sql"], "tables": ["t"]}},
            "files": {"sql/01.sql": "CREATE TABLE t (id INTEGER)"}}
LIMIT_MB = "0.01"          # 10485 bytes
BIG = "x" * 6000


def daemon(tmp_path, limit=LIMIT_MB, manifest=MANIFEST, ns=NS, **env):
    settings = {"DS_DATA_DIR": str(tmp_path / "data"), "DS_ROOT_TOKEN": "root", "DS_HUMAN_ADMINS": f"{SAM}=home", **env}
    if limit is not None:
        settings["DS_TENANT_MAX_MB"] = limit
    c = TestClient(create_app(Config(settings)), base_url="http://localhost", raise_server_exceptions=False)
    assert c.post(f"/ns/{ns}/init", headers=ROOT, json=manifest).status_code == 200
    return c


def url(path, ns=NS):
    return f"/ns/{ns}{path}"


def refused(r):
    assert r.status_code == 413, r.text
    assert r.json()["error"] == "tenant_limit", r.json()
    return r.json()


def full(c):
    """Fill the namespace to 6 KB, so a 5 KB write passes the limit and a 100-byte write does not."""
    assert c.put(url("/kv/fill"), headers=ROOT, json={"value": BIG}).status_code == 200


# --- every write route that knows its size ---

def test_each_write_refuses_when_it_would_pass_the_limit(tmp_path):
    c = daemon(tmp_path)
    assert c.put(url("/docs/n/a"), headers={**ROOT, "If-Version": "0"}, json={"v": 1}).status_code == 200
    full(c)
    five_k = {"v": "y" * 5000}
    refused(c.put(url("/docs/n/b"), headers={**ROOT, "If-Version": "0"}, json=five_k))
    refused(c.patch(url("/docs/n/a"), headers={**ROOT, "If-Version": "1"}, json=five_k))
    refused(c.put(url("/kv/other"), headers=ROOT, json={"value": "z" * 5000}))
    refused(c.put(url("/blobs/p/x"), headers={**ROOT, "Content-Type": "image/png"}, content=b"b" * 5000))
    assert c.get(url("/docs/n/b"), headers=ROOT).status_code == 404 and c.get(url("/blobs/p/x"), headers=ROOT).status_code == 404
    # The check is about room, so a write that fits still goes.
    assert c.put(url("/kv/small"), headers=ROOT, json={"value": "ok"}).status_code == 200


def test_the_hint_states_the_limit_and_the_usage_in_mib(tmp_path):
    c = daemon(tmp_path)
    full(c)
    hint = refused(c.put(url("/kv/other"), headers=ROOT, json={"value": "z" * 5000}))["hint"]
    assert "0.01 MiB" in hint and "0.01" in hint and "delete" in hint.lower(), hint
    assert hint.count("MiB") >= 2, "both the limit and the usage are stated"


def test_a_delete_works_at_the_limit_and_frees_room(tmp_path):
    c = daemon(tmp_path)
    assert c.put(url("/docs/n/a"), headers={**ROOT, "If-Version": "0"}, json={"v": 1}).status_code == 200
    assert c.put(url("/blobs/p/keep"), headers={**ROOT, "Content-Type": "image/png"}, content=b"b" * 3000).status_code == 200
    full(c)
    refused(c.put(url("/kv/other"), headers=ROOT, json={"value": "z" * 5000}))
    assert c.delete(url("/kv/fill"), headers=ROOT).status_code == 200
    assert c.put(url("/kv/other"), headers=ROOT, json={"value": "z" * 5000}).status_code == 200


def test_a_delete_works_when_usage_is_already_past_the_limit(tmp_path):
    """An operator can lower the limit under a full namespace. The way out must stay open, or the data cannot be trimmed.
    Each store alone holds more than the limit, so every delete below meets a namespace that is over it."""
    c = daemon(tmp_path, limit=None)
    over = "x" * 11000
    assert c.put(url("/docs/n/a"), headers={**ROOT, "If-Version": "0"}, json={"v": over}).status_code == 200
    assert c.put(url("/blobs/p/keep"), headers={**ROOT, "Content-Type": "image/png"}, content=b"b" * 11000).status_code == 200
    assert c.put(url("/kv/fill"), headers=ROOT, json={"value": over}).status_code == 200
    c.app.state.engine.con.close()
    c = daemon(tmp_path)   # the same data directory, with the limit set
    limit = c.get(url("/inspect"), headers=ROOT).json()["usage"]["limit_bytes"]
    for route, headers in ((url("/kv/fill"), ROOT), (url("/docs/n/a"), {**ROOT, "If-Version": "1"}), (url("/blobs/p/keep"), ROOT)):
        assert c.get(url("/inspect"), headers=ROOT).json()["usage"]["bytes"] > limit
        refused(c.put(url("/kv/other"), headers=ROOT, json={"value": "z"}))
        assert c.delete(route, headers=headers).status_code == 200
    assert c.put(url("/kv/other"), headers=ROOT, json={"value": "z"}).status_code == 200


def test_usage_is_the_bytes_each_store_holds(tmp_path):
    """Document and kv bodies as stored, blob files without their sidecars, and the SQL file."""
    c = daemon(tmp_path, limit=None, manifest=WITH_SQL)
    used = lambda: c.get(url("/inspect"), headers=ROOT).json()["usage"]["bytes"]
    start = used()
    assert start >= (c.app.state.engine.sql.path(NS).stat().st_size), "the SQL file counts"
    assert c.put(url("/blobs/p/x"), headers={**ROOT, "Content-Type": "image/png"}, content=b"b" * 3000).status_code == 200
    assert used() - start == 3000
    assert c.put(url("/kv/k"), headers=ROOT, json={"value": "v" * 100}).status_code == 200
    assert used() - start == 3000 + len(json.dumps("v" * 100))


def test_a_blob_makes_room_run_out(tmp_path):
    c = daemon(tmp_path)
    assert c.put(url("/blobs/p/x"), headers={**ROOT, "Content-Type": "image/png"}, content=b"b" * 6000).status_code == 200
    refused(c.put(url("/kv/k"), headers=ROOT, json={"value": "v" * 5000}))


def test_a_deleted_document_no_longer_counts(tmp_path):
    c = daemon(tmp_path)
    assert c.put(url("/docs/n/a"), headers={**ROOT, "If-Version": "0"}, json={"v": BIG}).status_code == 200
    before = c.get(url("/inspect"), headers=ROOT).json()["usage"]["bytes"]
    assert c.delete(url("/docs/n/a"), headers={**ROOT, "If-Version": "1"}).status_code == 200
    assert c.get(url("/inspect"), headers=ROOT).json()["usage"]["bytes"] <= before - 6000


def test_a_sealed_collection_counts_what_is_stored(tmp_path):
    """The stored body is ciphertext, and its bytes are real bytes on the disk."""
    c = daemon(tmp_path)
    before = c.get(url("/inspect"), headers=ROOT).json()["usage"]["bytes"]
    envelope = {"clear": {}, "meta": {"ver": 1, "parents": []}, "sealed": {"v": 1, "alg": "A256GCM", "kid": "k1", "iv": "aXY=", "ct": "A" * 4000}}
    assert c.put(url("/docs/s/a"), headers={**ROOT, "If-Version": "0"}, json=envelope).status_code == 200
    assert c.get(url("/inspect"), headers=ROOT).json()["usage"]["bytes"] >= before + 4000


# --- the routes whose size is not known first ---

def test_sql_write_refuses_at_the_limit_and_a_query_still_reads(tmp_path):
    c = daemon(tmp_path, limit="0.1", manifest=WITH_SQL)     # the SQL file alone is over 100 KiB
    usage = c.get(url("/inspect"), headers=ROOT).json()["usage"]
    assert usage["bytes"] >= usage["limit_bytes"], usage
    refused(c.post(url("/sql"), headers=ROOT, json={"statement": "INSERT INTO t VALUES (1)"}))
    r = c.post(url("/sql"), headers=ROOT, json={"statement": "SELECT count(*) FROM t"})
    assert r.status_code == 200 and r.json()["rows"] == [[0]], r.text
    assert c.post(url("/sql"), headers=ROOT, json={"statement": "SELECT count(*) FROM t", "format": "parquet"}).status_code == 200


def sql(c, statement):
    return c.post(url("/sql"), headers=ROOT, json={"statement": statement})


def test_a_sql_delete_or_drop_works_at_the_limit(tmp_path):
    """The contract says a delete always works. A SQL DELETE and DROP are deletes, by the parser's statement type."""
    c = daemon(tmp_path, limit="0.1", manifest=WITH_SQL)
    assert c.get(url("/inspect"), headers=ROOT).json()["usage"]["bytes"] >= 104857
    refused(sql(c, "INSERT INTO t VALUES (1)"))
    assert sql(c, "DELETE FROM t WHERE id = 1").status_code == 200
    assert sql(c, "WITH x AS (SELECT 1 AS id) DELETE FROM t WHERE id IN (SELECT id FROM x)").status_code == 200   # the parser types it DELETE, and it only deletes
    assert sql(c, "DROP TABLE t").status_code == 200


def test_a_sql_write_that_is_not_a_delete_stays_judged_at_the_limit(tmp_path):
    """Only the statement type opens the way, and text that mentions DELETE does not. One statement per call, so a write cannot ride beside a delete."""
    c = daemon(tmp_path, limit="0.1", manifest=WITH_SQL)
    refused(sql(c, "WITH x AS (SELECT 1 AS id) INSERT INTO t SELECT id FROM x"))
    refused(sql(c, "INSERT INTO t VALUES (1) -- DELETE"))
    refused(sql(c, "UPDATE t SET id = 2"))
    refused(sql(c, "CREATE TABLE u (a INTEGER)"))
    two = sql(c, "DELETE FROM t; INSERT INTO t VALUES (1)")
    assert two.status_code == 422 and two.json()["error"] == "invalid_sql", two.text


def test_the_sql_count_runs_off_the_event_loop(tmp_path, monkeypatch):
    """usage() walks the blob tree, and a walk on the loop would stall every other namespace."""
    import asyncio
    seen = []
    real = Engine.check_tenant
    def watch(self, ns, incoming=None):
        try:
            asyncio.get_running_loop()
            seen.append("on the loop")
        except RuntimeError:
            seen.append("off the loop")
        return real(self, ns, incoming)
    c = daemon(tmp_path, limit="50", manifest=WITH_SQL)
    monkeypatch.setattr(Engine, "check_tenant", watch)
    assert sql(c, "INSERT INTO t VALUES (1)").status_code == 200
    assert seen == ["off the loop"]


def test_sql_write_goes_when_there_is_room(tmp_path):
    c = daemon(tmp_path, limit="50", manifest=WITH_SQL)
    assert c.post(url("/sql"), headers=ROOT, json={"statement": "INSERT INTO t VALUES (1)"}).status_code == 200


def run_empty_plan(c):
    made = c.post(url("/plans"), headers=ROOT, json={"intent": "one key", "steps": [{"kv": "put", "key": "k", "value": "v"}], "base_schema": 1})
    assert made.status_code == 200, made.text
    plan = made.json()
    person = {"Tailscale-User-Login": SAM}
    assert c.post(url(f"/plans/{plan['id']}/approve"), headers=person, json={"sha256": plan["sha256"]}).status_code == 200
    return c.post(url(f"/plans/{plan['id']}/run"), headers=ROOT)


def test_a_plan_run_refuses_at_the_limit(tmp_path):
    refused(run_empty_plan(daemon(tmp_path, limit="0.1", manifest=WITH_SQL)))


def test_a_plan_run_goes_when_there_is_room(tmp_path):
    assert run_empty_plan(daemon(tmp_path, limit="50", manifest=WITH_SQL)).status_code == 200


def archive_of(tmp_path):
    other = daemon(tmp_path / "other", limit=None)
    return other.get(url("/export"), headers=ROOT).content


def test_import_refuses_an_archive_that_would_pass_the_limit(tmp_path):
    archive = archive_of(tmp_path)
    c = daemon(tmp_path / "small", limit="0.001")
    refused(c.post(url("/import", "home/a/two"), headers=ROOT, content=archive))
    assert c.get(url("/inspect", "home/a/two"), headers=ROOT).json()["app"] is None, "nothing was written"


def test_import_goes_when_the_archive_fits(tmp_path):
    archive = archive_of(tmp_path)
    c = daemon(tmp_path / "big", limit="5")
    assert c.post(url("/import", "home/a/two"), headers=ROOT, content=archive).status_code == 200


# --- a refusal that has its own answer keeps it at the limit ---

def test_a_wrong_version_at_the_limit_is_a_conflict_not_a_tenant_limit(tmp_path):
    c = daemon(tmp_path)
    assert c.put(url("/docs/n/a"), headers={**ROOT, "If-Version": "0"}, json={"v": 1}).status_code == 200
    full(c)
    five_k = {"v": "y" * 5000}
    assert c.put(url("/docs/n/a"), headers={**ROOT, "If-Version": "7"}, json=five_k).status_code == 409
    assert c.put(url("/docs/n/new"), headers={**ROOT, "If-Version": "3"}, json=five_k).status_code == 409
    assert c.patch(url("/docs/n/a"), headers={**ROOT, "If-Version": "7"}, json=five_k).status_code == 409
    refused(c.put(url("/docs/n/a"), headers={**ROOT, "If-Version": "1"}, json=five_k))   # the right version meets the limit


def test_an_oversized_kv_value_at_the_limit_is_too_large(tmp_path):
    c = daemon(tmp_path)
    full(c)
    r = c.put(url("/kv/other"), headers=ROOT, json={"value": "z" * (1024 * 1024 + 1)})
    assert r.status_code == 413 and r.json()["error"] == "too_large", r.text


# --- the limit is off by default ---

def test_inspect_reports_usage_and_a_null_limit_when_off(tmp_path):
    c = daemon(tmp_path, limit=None)
    full(c)
    usage = c.get(url("/inspect"), headers=ROOT).json()["usage"]
    assert usage["limit_bytes"] is None and usage["bytes"] >= 6000, usage


def test_inspect_reports_the_limit_in_bytes(tmp_path):
    usage = daemon(tmp_path, limit="2").get(url("/inspect"), headers=ROOT).json()["usage"]
    assert usage["limit_bytes"] == 2 * 1048576


@pytest.mark.parametrize("off", [None, "", "0", "0.0"])
def test_no_write_pays_for_counting_when_the_limit_is_off(tmp_path, monkeypatch, off):
    """Review focus 5. If the helper counted first and compared after, every write on every daemon would walk the blob tree."""
    c = daemon(tmp_path, limit=off)
    def counted(self, ns):
        raise AssertionError("usage was counted with the limit off")
    monkeypatch.setattr(Engine, "usage", counted)
    assert c.put(url("/kv/k"), headers=ROOT, json={"value": BIG}).status_code == 200
    assert c.put(url("/docs/n/a"), headers={**ROOT, "If-Version": "0"}, json={"v": 1}).status_code == 200
    assert c.patch(url("/docs/n/a"), headers={**ROOT, "If-Version": "1"}, json={"v": 2}).status_code == 200
    assert c.put(url("/blobs/p/x"), headers={**ROOT, "Content-Type": "image/png"}, content=b"b").status_code == 200


@pytest.mark.parametrize("bad", ["abc", "-1", "nan", "inf", "10MB", "1e999"])
def test_a_limit_that_is_not_a_number_stops_the_daemon_at_start(tmp_path, bad):
    """A wrong limit that is silently off is a false safeguard."""
    with pytest.raises(RuntimeError, match="DS_TENANT_MAX_MB"):
        create_app(Config({"DS_DATA_DIR": str(tmp_path / "data"), "DS_ROOT_TOKEN": "root", "DS_TENANT_MAX_MB": bad}))


def test_a_sql_write_with_the_limit_off_takes_no_extra_queue_turn(tmp_path, monkeypatch):
    """check_tenant returns at once with no limit, but reaching it off the loop still costs a thread turn on every SQL write."""
    c = daemon(tmp_path, limit=None, manifest=WITH_SQL)
    calls = []
    monkeypatch.setattr(Engine, "check_tenant", lambda self, ns, incoming=None: calls.append(ns))
    assert sql(c, "INSERT INTO t VALUES (1)").status_code == 200
    assert calls == []
