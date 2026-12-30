"""Migrations as an app really needs them. A plan is exact steps across every store, approved by a person.

These tests come from running real migrations: most example apps have no SQL, real changes take several steps,
and a bad but successful migration must be undone without reissuing every device's token."""
import time
import pytest
from conftest import HUMAN, NS, base_manifest, body, client, expect, mint, new_path, refused, token_for
from test_security import human

pytestmark = pytest.mark.capability("plans")   # CONTRACT §11: a relay may leave plans out


def maintainer(n, rights=("maintain",), name="migrator"):
    return n.as_token(token_for(n.path, list(rights), kind="agent", name=name))


def propose(agent, steps=(), base=1, manifest=None, intent="reshape"):
    payload = {"intent": intent, "steps": list(steps), "base_schema": base}
    if manifest is not None:
        payload["manifest"] = manifest
    return agent.http.post(agent.url("/plans"), json=payload)


def approve(n, plan):
    return human().post(n.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]})


def run(agent, plan):
    return agent.http.post(agent.url(f"/plans/{plan['id']}/run"))


def check(agent, plan):
    return agent.http.post(agent.url(f"/plans/{plan['id']}/check"))


def apply(n, agent, steps=(), base=1, manifest=None):
    """Propose, approve and run, and return the run's reply."""
    plan = body(propose(agent, steps, base, manifest))
    expect(approve(n, plan), 200)
    return run(agent, plan)


def rollback(n, plan, who=None):
    return (who or human()).post(n.url(f"/plans/{plan['id']}/rollback"), json={"sha256": plan["sha256"]})


def doc(op, col, key, version, **extra):
    return {"doc": op, "collection": col, "key": key, "if_version": version, **extra}


def upgraded(n, change=None, schema=2, sql=False):
    m = base_manifest(n.app, schema=schema, sql=sql)
    if change:
        change(m)
    return m


# --- every store, and apps with no SQL ---

def test_a_document_app_with_no_sql_can_migrate(ns):
    """Four of the six example apps have no SQL. They need migrations as much as the others."""
    expect(ns.put("items", "a", {"title": "old"}), 200)
    agent = maintainer(ns)
    steps = [doc("patch", "items", "a", 1, patch={"title": None, "name": "old"})]
    assert body(apply(ns, agent, steps, manifest=upgraded(ns)))["schema"] == 2
    got = body(ns.get("items", "a"))
    assert got["body"] == {"name": "old"} and got["version"] == 2 and got["updated_by"] == "migrator"
    assert body(ns.manifest())["schema"] == 2


def test_a_plan_may_change_only_the_manifest(ns):
    assert body(apply(ns, maintainer(ns), [], manifest=upgraded(ns)))["schema"] == 2


def test_a_plan_with_no_steps_and_no_manifest_is_refused(ns):
    refused(propose(maintainer(ns), []), 422, "invalid_plan")


def test_a_kv_step_needs_a_namespace_with_kv():
    n = NS(new_path())
    expect(n.init({"app": n.app, "schema": 1, "needs": {"docs": {"items": {"key": "{id}"}}}, "migrations": []}), 200)
    refused(apply(n, maintainer(n), [{"kv": "put", "key": "k", "value": "v"}]), 404, "capability_not_declared")
    assert "k" not in str(body(n.inspect()).get("kv", {}))


def test_a_sql_step_needs_a_namespace_with_sql(ns):
    refused(propose(maintainer(ns), [{"sql": "CREATE TABLE z (a INTEGER)"}]), 422, "invalid_plan")


@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
def test_one_plan_changes_every_store_together(sql_ns):
    n = sql_ns
    expect(n.put("items", "a", {"v": 1}), 200)
    expect(n.http.put(n.url("/kv/old"), json={"value": "x"}), 200)
    expect(n.put_blob("pics/a.png", b"png-bytes"), 200)
    agent = maintainer(n)
    steps = [{"sql": "ALTER TABLE t ADD COLUMN extra INTEGER"}, {"sql": "UPDATE t SET extra = 7"},
             doc("put", "items", "b", 0, body={"v": 2}), doc("delete", "items", "a", 1),
             {"kv": "put", "key": "new", "value": "y"}, {"kv": "delete", "key": "old"},
             {"blob": "move", "from": "pics/a.png", "to": "pics/b.png"}]
    assert body(apply(n, agent, steps))["status"] == "done"
    assert body(n.sql("SELECT extra FROM t"))["rows"] == [[7]]
    assert body(n.get("items", "b"))["body"] == {"v": 2} and n.get("items", "a").status_code == 404
    assert body(n.http.get(n.url("/kv")))["items"] == {"new": "y"}
    moved = expect(n.http.get(n.blob("pics/b.png")), 200)
    assert moved.content == b"png-bytes" and moved.headers["content-type"].startswith("image/png")
    assert n.http.get(n.blob("pics/a.png")).status_code == 404


@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
def test_a_failed_step_leaves_every_store_as_it_was(sql_ns):
    n = sql_ns
    expect(n.put("items", "a", {"v": 1}), 200)
    expect(n.put_blob("pics/a.png", b"png-bytes"), 200)
    agent = maintainer(n)
    steps = [{"sql": "ALTER TABLE t ADD COLUMN extra INTEGER"}, doc("put", "items", "new", 0, body={}), {"kv": "put", "key": "k", "value": "v"},
             {"blob": "move", "from": "pics/a.png", "to": "pics/b.png"}, doc("patch", "items", "a", 99, patch={"v": 2})]
    plan = body(propose(agent, steps))
    expect(approve(n, plan), 200)
    failed = refused(run(agent, plan), 409, "conflict")
    assert "step 5" in failed["message"] and failed["current"]["version"] == 1
    assert "extra" not in [c["name"] for c in body(n.sql("SELECT * FROM t"))["columns"]]
    assert n.get("items", "new").status_code == 404 and body(n.get("items", "a"))["version"] == 1
    assert body(n.http.get(n.url("/kv")))["items"] == {}
    expect(n.http.get(n.blob("pics/a.png")), 200)
    assert n.http.get(n.blob("pics/b.png")).status_code == 404
    assert body(n.http.get(n.url(f"/plans/{plan['id']}")))["status"] == "failed"


@pytest.mark.capability("blobs")
def test_a_blob_move_cannot_overwrite_or_leave_the_declared_stores(ns):
    expect(ns.put_blob("pics/a.png", b"a"), 200)
    expect(ns.put_blob("pics/b.png", b"b"), 200)
    refused(apply(ns, maintainer(ns), [{"blob": "move", "from": "pics/a.png", "to": "pics/b.png"}]), 409, "key_conflict")
    refused(apply(ns, maintainer(ns), [{"blob": "move", "from": "pics/a.png", "to": "pics/b.png/c"}]), 409, "key_conflict")
    refused(apply(ns, maintainer(ns), [{"blob": "move", "from": "pics/a.png", "to": "elsewhere/a.png"}]), 422, "invalid_key")
    refused(apply(ns, maintainer(ns), [{"blob": "delete", "key": "pics/absent.png"}]), 404, "not_found")
    assert expect(ns.http.get(ns.blob("pics/b.png")), 200).content == b"b"


@pytest.mark.capability("blobs")
def test_a_blob_move_keeps_the_type_rule_of_its_new_prefix(ns):
    expect(ns.put_blob("pics/a.png", b"a"), 200)
    def docs_only(m):
        m["needs"]["blobs"]["files"] = {"prefix": "files/", "types": ["text/*"]}
    refused(apply(ns, maintainer(ns), [{"blob": "move", "from": "pics/a.png", "to": "files/a.png"}], manifest=upgraded(ns, docs_only)), 415)


@pytest.mark.signin
def test_an_edit_after_approval_wins_over_the_plan(ns):
    """A person edits during the wait. The exact step is now stale, so it must not overwrite that edit."""
    expect(ns.put("items", "a", {"who": "first"}), 200)
    agent = maintainer(ns)
    plan = body(propose(agent, [doc("put", "items", "a", 1, body={"who": "plan"})]))
    expect(approve(ns, plan), 200)
    expect(ns.put("items", "a", {"who": "person"}), 200)
    refused(run(agent, plan), 409, "conflict")
    assert body(ns.get("items", "a"))["body"] == {"who": "person"}


def test_doc_steps_are_validated_like_any_write(ns):
    agent = maintainer(ns)
    refused(apply(ns, agent, [doc("put", "typed", "a", 0, body={"label": 7})]), 422, "schema_violation")
    agent = maintainer(ns)
    refused(apply(ns, agent, [doc("put", "dated", "d/not-a-monday", 0, body={})]), 422, "invalid_key")
    agent = maintainer(ns)
    refused(apply(ns, agent, [doc("put", "absent", "a", 0, body={})]), 404, "unknown_collection")


def test_a_plan_cannot_exceed_the_store_limits(ns):
    agent = maintainer(ns)
    refused(apply(ns, agent, [doc("put", "items", "a", 0, body={"big": "x" * (1024 * 1024 + 1)})]), 413)
    agent = maintainer(ns)
    refused(apply(ns, agent, [{"kv": "put", "key": "k", "value": "x" * (1024 * 1024 + 1)}]), 413)


def test_plan_writes_reach_the_change_feed(ns):
    """Open pages learn about changes only through the feed, so a migration must appear in it."""
    cursor = body(ns.list("items"))["cursor"]
    expect(apply(ns, maintainer(ns), [doc("put", "items", "a", 0, body={"v": 1})]), 200)
    assert [i["key"] for i in body(ns.list("items", since=cursor))["items"]] == ["a"]


def test_each_plan_step_is_audited_to_the_agent(ns):
    agent = maintainer(ns)
    expect(apply(ns, agent, [doc("put", "items", "a", 0, body={}), {"kv": "put", "key": "k", "value": "v"}]), 200)
    rows = {(i["op"], i["key"]) for i in body(ns.http.get(ns.url("/audit")))["items"] if i["principal"] == "migrator"}
    assert {("doc.put", "items/a"), ("kv.put", "k")} <= rows


@pytest.mark.parametrize("step", [
    {"doc": "put", "collection": "items", "key": "a", "body": {}},           # no if_version: the exact state must be named
    {"doc": "put", "collection": "items", "key": "a", "if_version": "1", "body": {}},
    {"doc": "put", "collection": "items", "key": "a", "if_version": -1, "body": {}},
    {"doc": "put", "collection": "items", "key": "a", "if_version": 0, "body": "text"},
    {"doc": "put", "collection": "items", "key": "a", "if_version": 0},
    {"doc": "patch", "collection": "items", "key": "a", "if_version": 1},
    {"doc": "erase", "collection": "items", "key": "a", "if_version": 1},
    {"doc": "put", "collection": "_kv", "key": "a", "if_version": 0, "body": {}},
    {"doc": "put", "collection": "items", "key": "../x", "if_version": 0, "body": {}},
    {"doc": "put", "collection": "items", "key": "a\nb", "if_version": 0, "body": {}},
    {"kv": "put", "key": "a", "value": 7}, {"kv": "put", "key": "../a", "value": "v"}, {"kv": "erase", "key": "a"},
    {"blob": "move", "from": "../secret", "to": "pics/a"}, {"blob": "move", "from": "pics/a", "to": "../../a"},
    {"blob": "move", "from": "pics/a", "to": "pics/a.meta.json"}, {"blob": "delete", "key": "pics/a.meta.json"}, {"blob": "put", "key": "pics/a"},
    {"sql": 7}, {"sql": ""}, {"sql": "SELECT 1", "doc": "put"}, {"grant": "add"}, {}, "SELECT 1",
])
def test_malformed_steps_are_refused_when_proposed(ns, step):
    refused(propose(maintainer(ns), [step]), 422, "invalid_plan")


# --- several steps over time, and checking the result ---

def test_expand_backfill_contract_needs_one_token_and_three_approvals(sql_ns):
    """The normal way to change a live schema. A token that died after step one could never finish it."""
    n, agent = sql_ns, maintainer(sql_ns)
    assert body(apply(n, agent, [{"sql": "ALTER TABLE t ADD COLUMN title VARCHAR"}], manifest=upgraded(n, schema=2, sql=True)))["schema"] == 2
    assert body(agent.sql("SELECT count(*) FROM t WHERE title IS NULL"))["rows"] == [[1]], "the agent checks the first step"
    expect(apply(n, agent, [{"sql": "UPDATE t SET title = label"}], base=2), 200)
    assert body(apply(n, agent, [{"sql": "ALTER TABLE t DROP COLUMN label"}], base=2, manifest=upgraded(n, schema=3, sql=True)))["schema"] == 3
    assert body(agent.sql("SELECT title FROM t"))["rows"] == [["seeded"]]


def test_each_plan_needs_its_own_approval(sql_ns):
    agent = maintainer(sql_ns)
    first = body(propose(agent, [{"sql": "ALTER TABLE t ADD COLUMN a INTEGER"}]))
    second = body(propose(agent, [{"sql": "DROP TABLE t"}]))
    expect(approve(sql_ns, first), 200)
    expect(run(agent, first), 200)
    refused(run(agent, second), 409, "not_approved")
    assert body(sql_ns.sql("SELECT count(*) FROM t"))["rows"] == [[1]]


def test_a_stale_second_plan_is_refused(sql_ns):
    agent = maintainer(sql_ns)
    first = body(propose(agent, [{"sql": "SELECT 1"}], manifest=upgraded(sql_ns, schema=2, sql=True)))
    second = body(propose(agent, [{"sql": "DROP TABLE t"}]))
    for plan in (first, second):
        expect(approve(sql_ns, plan), 200)
    expect(run(agent, first), 200)
    refused(run(agent, second), 409, "schema_mismatch")


@pytest.mark.parametrize("rights, kind", [(["admin"], "human"), (["write", "maintain"], "agent"), (["maintain"], "agent")])
def test_running_a_plan_does_not_revoke_the_token(sql_ns, rights, kind):
    """An owner's admin token, and the root token, once died when they ran their own plan."""
    holder = maintainer(sql_ns, rights) if kind == "agent" else sql_ns.as_token(token_for(sql_ns.path, rights, kind=kind))
    expect(apply(sql_ns, holder, [{"sql": "ALTER TABLE t ADD COLUMN a INTEGER"}]), 200)
    expect(holder.inspect(), 200)


@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
def test_maintain_still_cannot_write_directly(sql_ns):
    """The power is in the approved plan. The token alone can only read and propose."""
    agent = maintainer(sql_ns)
    refused(agent.put("items", "a", {}), 403)
    refused(agent.http.put(agent.url("/kv/a"), json={"value": "v"}), 403)
    refused(agent.put_blob("pics/a.png", b"x"), 403)
    refused(agent.sql("INSERT INTO t VALUES (2, 'x')"), 403)
    refused(agent.sql("DROP TABLE t"), 403)


# --- a dry run ---

def test_a_check_reports_a_failure_and_changes_nothing(sql_ns):
    """A failed run costs a person's approval, so an agent must be able to find the mistake first."""
    agent = maintainer(sql_ns)
    plan = body(propose(agent, [doc("put", "items", "a", 0, body={}), {"sql": "ALTER TABLE absent ADD COLUMN y INTEGER"}]))
    refused(check(agent, plan), 422)
    assert body(sql_ns.http.get(sql_ns.url(f"/plans/{plan['id']}")))["status"] == "proposed"
    assert sql_ns.get("items", "a").status_code == 404


@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
def test_a_passing_check_changes_nothing_and_grants_nothing(sql_ns):
    expect(sql_ns.put_blob("pics/a.png", b"x"), 200)
    agent = maintainer(sql_ns)
    plan = body(propose(agent, [doc("put", "items", "a", 0, body={}), {"sql": "DROP TABLE t"}, {"kv": "put", "key": "k", "value": "v"},
                                {"blob": "delete", "key": "pics/a.png"}], manifest=upgraded(sql_ns, schema=2, sql=True, change=lambda m: m["needs"]["sql"].update(tables=[]))))
    reply = body(check(agent, plan))
    assert reply["ok"] is True and reply["steps"] == 4
    assert sql_ns.get("items", "a").status_code == 404 and body(sql_ns.http.get(sql_ns.url("/kv")))["items"] == {}
    expect(sql_ns.http.get(sql_ns.blob("pics/a.png")), 200)
    assert body(sql_ns.sql("SELECT count(*) FROM t"))["rows"] == [[1]] and body(sql_ns.manifest())["schema"] == 1
    refused(run(agent, plan), 409, "not_approved")


def test_a_stranger_cannot_check_a_plan(sql_ns):
    plan = body(propose(maintainer(sql_ns), [{"sql": "SELECT 1"}]))
    other = maintainer(sql_ns, name="other")
    refused(check(other, plan), 403)
    reader = sql_ns.as_token(token_for(sql_ns.path, ["read"]))
    refused(check(reader, plan), 403)


# --- what a real migration script contains ---

@pytest.mark.parametrize("statement", ["BEGIN; ALTER TABLE t ADD COLUMN b INTEGER; COMMIT;", "CHECKPOINT", "VACUUM", "ANALYZE",
                                       "CREATE INDEX i ON t(id)", "CREATE OR REPLACE MACRO f(x) AS x + 1", "CREATE SEQUENCE s", "CREATE VIEW v AS SELECT * FROM t"])
def test_common_migration_statements_are_allowed(sql_ns, statement):
    expect(apply(sql_ns, maintainer(sql_ns), [{"sql": statement}]), 200)


@pytest.mark.parametrize("statement", ["COPY t TO '/tmp/ds-plan-leak.csv'", "ATTACH '/tmp/ds-plan.db' AS x", "INSTALL httpfs", "LOAD httpfs", "SET threads=1",
                                       "CALL pragma_version()", "PRAGMA database_list", "SELECT * FROM read_csv('/etc/hostname')"])
def test_a_plan_is_still_inside_the_sandbox(sql_ns, statement):
    agent = maintainer(sql_ns)
    resp = propose(agent, [{"sql": statement}])
    if resp.status_code == 200:
        plan = resp.json()
        expect(approve(sql_ns, plan), 200)
        assert run(agent, plan).status_code in (403, 422)
    else:
        refused(resp, 422)


def test_begin_with_no_commit_fails_and_does_not_lose_work_silently(sql_ns):
    """Closing the connection would discard the work, and the plan would report done."""
    resp = apply(sql_ns, maintainer(sql_ns), [{"sql": "BEGIN; ALTER TABLE t ADD COLUMN lost INTEGER;"}])
    refused(resp, 422)
    assert "lost" not in [c["name"] for c in body(sql_ns.sql("SELECT * FROM t"))["columns"]]


def test_transaction_and_vacuum_stay_refused_outside_a_plan(sql_ns):
    for statement in ("BEGIN", "COMMIT", "CHECKPOINT", "VACUUM"):
        refused(sql_ns.sql(statement), 403)


def test_a_plan_outlasts_the_query_limit(sql_ns):
    """A rewrite of a large table takes longer than 10 s. Measured: UPDATE on 40M rows took 13 s and was killed."""
    agent = maintainer(sql_ns)
    plan = body(propose(agent, [{"sql": "CREATE TABLE big AS SELECT count(*) c FROM range(1000000000) r WHERE hash(r.range) % 7 = 0"}]))
    expect(approve(sql_ns, plan), 200)
    started = time.time()
    resp = agent.http.post(agent.url(f"/plans/{plan['id']}/run"), timeout=120)
    took = time.time() - started
    expect(resp, 200)
    assert took > 11, f"took {took:.1f} s, too short to prove the limit is longer. Raise the row count"


# --- what a manifest change may do ---

def drop_items(m):
    del m["needs"]["docs"]["items"]


def test_a_plan_cannot_hide_a_collection_that_holds_documents(ns):
    expect(ns.put("items", "keep", {"v": 1}), 200)
    agent = maintainer(ns)
    assert "items" in refused(apply(ns, agent, [], manifest=upgraded(ns, drop_items)), 422, "invalid_plan")["message"]
    assert body(ns.get("items", "keep"))["version"] == 1 and body(ns.manifest())["schema"] == 1


def test_a_plan_may_move_documents_out_and_then_drop_the_collection(ns):
    expect(ns.put("items", "a", {"v": 1}), 200)
    steps = [doc("put", "other", "a", 0, body={"v": 1}), doc("delete", "items", "a", 1)]
    expect(apply(ns, maintainer(ns), steps, manifest=upgraded(ns, drop_items)), 200)
    assert body(ns.get("other", "a"))["body"] == {"v": 1}


def test_a_new_schema_must_fit_the_documents_already_stored(ns):
    """Otherwise old documents can be read but never saved again."""
    expect(ns.put("items", "a", {"shape": "old"}), 200)
    def strict(m):
        m["needs"]["docs"]["items"]["json_schema"] = "schemas/items.json"
        m["files"]["schemas/items.json"] = '{"type": "object", "required": ["shape2"]}'
    agent = maintainer(ns)
    refused(apply(ns, agent, [], manifest=upgraded(ns, strict)), 422, "invalid_plan")
    agent = maintainer(ns)
    expect(apply(ns, agent, [doc("put", "items", "a", 1, body={"shape2": "new"})], manifest=upgraded(ns, strict)), 200)


def test_a_new_key_pattern_must_fit_the_documents_already_stored(ns):
    expect(ns.put("items", "a", {}), 200)
    def strict(m):
        m["needs"]["docs"]["items"]["key"] = "d/{monday}"
    refused(apply(ns, maintainer(ns), [], manifest=upgraded(ns, strict)), 422, "invalid_plan")


@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
def test_a_plan_cannot_hide_blobs_kv_or_sql(sql_ns):
    n = sql_ns
    expect(n.put_blob("pics/a.png", b"x"), 200)
    expect(n.http.put(n.url("/kv/k"), json={"value": "v"}), 200)
    for drop in ("blobs", "kv", "sql"):
        def change(m, drop=drop):
            del m["needs"][drop]
        refused(apply(n, maintainer(n), [], manifest=upgraded(n, change, sql=True)), 422, "invalid_plan")
    assert body(n.manifest())["schema"] == 1


def test_a_manifest_naming_a_missing_table_fails(sql_ns):
    def change(m):
        m["needs"]["sql"]["tables"] = ["t", "never_created"]
    refused(apply(sql_ns, maintainer(sql_ns), [], manifest=upgraded(sql_ns, change, sql=True)), 422)


def test_the_approver_sees_what_a_manifest_changes(ns):
    """A statement list of SELECT 1 once hid a blob limit raised to 100 GB."""
    def wide(m):
        m["needs"]["blobs"]["pics"].update(max_mb=100000, types=["*/*"])
        m["needs"]["docs"]["fresh"] = {"key": "{id}"}
    plan = body(propose(maintainer(ns), [], manifest=upgraded(ns, wide)))
    text = " ".join(plan["changes"])
    assert "max_mb" in text and "100000" in text and "*/*" in text and "fresh" in text
    assert body(ns.http.get(ns.url(f"/plans/{plan['id']}")))["changes"] == plan["changes"]


# --- a person reviews ---

def test_a_person_can_list_and_read_plans_with_no_token(sql_ns):
    plan = body(propose(maintainer(sql_ns), [{"sql": "ALTER TABLE t ADD COLUMN a INTEGER"}]))
    listed = body(human().get(sql_ns.url("/plans")))["items"]
    assert [p["id"] for p in listed] == [plan["id"]] and listed[0]["steps"] == [{"sql": "ALTER TABLE t ADD COLUMN a INTEGER"}]
    assert body(human().get(sql_ns.url(f"/plans/{plan['id']}")))["sha256"] == plan["sha256"]


def test_a_token_lists_plans_with_read(sql_ns):
    plan = body(propose(maintainer(sql_ns), [{"sql": "SELECT 1"}]))
    reader = sql_ns.as_token(token_for(sql_ns.path, ["read"]))
    assert plan["id"] in [p["id"] for p in body(reader.http.get(reader.url("/plans")))["items"]]


def test_plans_are_hidden_from_strangers(sql_ns):
    body(propose(maintainer(sql_ns), [{"sql": "SELECT 1"}]))
    stranger = client(None)
    stranger.headers.update({k: "someone-else@example.com" for k in HUMAN})
    refused(stranger.get(sql_ns.url("/plans")), 403)
    refused(client(None).get(sql_ns.url("/plans")), 401)
    other = NS(new_path(sql_ns.app))
    expect(other.init(base_manifest(other.app, sql=True)), 200)
    outsider = other.as_token(token_for(other.path, ["admin"]))
    refused(outsider.http.get(sql_ns.url("/plans")), 403)


@pytest.mark.signin
def test_the_review_page_shows_exact_steps_and_escapes_them(sql_ns):
    hostile = "<script>document.title='pwned'</script>"
    plan = body(propose(maintainer(sql_ns), [doc("put", "items", "a", 0, body={"x": hostile})], intent=hostile))
    page = human({"Accept": "text/html"}).get("/connect/plans")
    expect(page, 200)
    assert plan["id"] in page.text and plan["sha256"] in page.text and sql_ns.path in page.text
    assert hostile not in page.text and "&lt;script&gt;" in page.text
    assert "script-src 'nonce-" in page.headers["content-security-policy"] and "frame-ancestors 'none'" in page.headers["content-security-policy"]


@pytest.mark.signin
def test_the_review_page_shows_a_stranger_nothing(sql_ns):
    plan = body(propose(maintainer(sql_ns), [{"sql": "SELECT 1"}]))
    stranger = client(None)
    stranger.headers.update({k: "someone-else@example.com" for k in HUMAN})
    assert plan["id"] not in stranger.get("/connect/plans").text
    assert plan["id"] not in client(None).get("/connect/plans").text
    assert plan["id"] not in client().get("/connect/plans").text, "a token is not a person"


def test_a_person_can_run_an_approved_plan_with_no_token(sql_ns):
    """The person chooses when, such as with an app release."""
    plan = body(propose(maintainer(sql_ns), [{"sql": "ALTER TABLE t ADD COLUMN a INTEGER"}]))
    expect(approve(sql_ns, plan), 200)
    assert body(human().post(sql_ns.url(f"/plans/{plan['id']}/run")))["status"] == "done"
    refused(human({"Sec-Fetch-Site": "cross-site"}).post(sql_ns.url(f"/plans/{plan['id']}/run")), 403)


def test_a_person_with_no_rights_cannot_run(sql_ns):
    plan = body(propose(maintainer(sql_ns), [{"sql": "SELECT 1"}]))
    expect(approve(sql_ns, plan), 200)
    stranger = client(None)
    stranger.headers.update({k: "someone-else@example.com" for k in HUMAN})
    refused(stranger.post(sql_ns.url(f"/plans/{plan['id']}/run")), 403)


def test_a_cross_site_request_cannot_run_with_a_person_header(sql_ns):
    plan = body(propose(maintainer(sql_ns), [{"sql": "SELECT 1"}]))
    expect(approve(sql_ns, plan), 200)
    refused(human({"Origin": "https://evil.example"}).post(sql_ns.url(f"/plans/{plan['id']}/run")), 403)


# --- undo ---

def bad_migration(n):
    expect(n.put("items", "keep", {"v": 1}), 200)
    expect(n.put("items", "gone", {"v": 1}), 200)
    expect(n.http.put(n.url("/kv/k"), json={"value": "old"}), 200)
    expect(n.put_blob("pics/a.png", b"png-bytes"), 200)
    agent = maintainer(n)
    plan = body(propose(agent, [{"sql": "DELETE FROM t"}, doc("patch", "items", "keep", 1, patch={"v": 2}), doc("delete", "items", "gone", 1),
                                doc("put", "items", "new", 0, body={}), {"kv": "put", "key": "k", "value": "new"}, {"kv": "put", "key": "made-by-the-plan", "value": "x"},
                                {"blob": "move", "from": "pics/a.png", "to": "pics/b.png"}], manifest=upgraded(n, schema=2, sql=True)))
    expect(approve(n, plan), 200)
    expect(run(agent, plan), 200)
    return agent, plan


@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
def test_rollback_restores_every_store_in_place(sql_ns):
    n = sql_ns
    device = n.as_token(token_for(n.path, ["write"], name="phone"))
    agent, plan = bad_migration(n)
    reply = body(rollback(n, plan))
    assert reply["status"] == "rolled_back" and reply["schema"] == 1
    assert body(n.sql("SELECT count(*) FROM t"))["rows"] == [[1]]
    assert body(n.get("items", "keep"))["body"] == {"v": 1} and body(n.get("items", "gone"))["body"] == {"v": 1}
    assert n.get("items", "new").status_code == 404
    assert body(n.http.get(n.url("/kv")))["items"] == {"k": "old"}
    expect(n.http.get(n.blob("pics/a.png")), 200)
    assert n.http.get(n.blob("pics/b.png")).status_code == 404
    assert body(n.manifest())["schema"] == 1
    expect(device.put("items", "after", {}), 200)  # the phone needs no new token


def test_rollback_moves_versions_forward(sql_ns):
    """A version is never reused, and a reader never misses a change, even when the content goes back."""
    n = sql_ns
    cursor_holder = {}
    agent, plan = bad_migration(n)
    before = body(n.get("items", "keep"))["version"]
    cursor_holder["c"] = body(n.list("items"))["cursor"]
    expect(rollback(n, plan), 200)
    after = body(n.get("items", "keep"))
    assert after["version"] > before and after["body"] == {"v": 1}
    changed = {i["key"] for i in body(n.list("items", since=cursor_holder["c"]))["items"]}
    assert {"keep", "gone", "new"} <= changed, "pages learn about a rollback through the feed"


def test_rollback_needs_a_person_or_an_admin(sql_ns):
    n = sql_ns
    agent, plan = bad_migration(n)
    refused(rollback(n, plan, agent.http), 403)
    writer = n.as_token(token_for(n.path, ["write"]))
    refused(rollback(n, plan, writer.http), 403)
    stranger = client(None)
    stranger.headers.update({k: "someone-else@example.com" for k in HUMAN})
    refused(rollback(n, plan, stranger), 403)
    refused(rollback(n, plan, human({"Origin": "https://evil.example"})), 403)
    expect(rollback(n, plan, n.http), 200)


def test_rollback_needs_the_plan_hash(sql_ns):
    agent, plan = bad_migration(sql_ns)
    refused(human().post(sql_ns.url(f"/plans/{plan['id']}/rollback"), json={"sha256": "0" * 64}), 409, "plan_hash_mismatch")


def test_rollback_works_once_and_only_on_a_finished_plan(sql_ns):
    n = sql_ns
    agent, plan = bad_migration(n)
    expect(rollback(n, plan), 200)
    refused(rollback(n, plan), 410, "plan_used")
    other = body(propose(maintainer(n), [{"sql": "SELECT 1"}]))
    refused(rollback(n, other), 409, "not_done")


def test_only_the_latest_plan_can_roll_back(sql_ns):
    """Undoing an older plan under a newer one would restore a state the newer plan never saw."""
    n, agent = sql_ns, maintainer(sql_ns)
    first = body(propose(agent, [{"sql": "ALTER TABLE t ADD COLUMN a INTEGER"}]))
    second = body(propose(agent, [{"sql": "ALTER TABLE t ADD COLUMN b INTEGER"}]))
    for plan in (first, second):
        expect(approve(n, plan), 200)
        expect(run(agent, plan), 200)
    refused(rollback(n, first), 409, "not_latest")
    expect(rollback(n, second), 200)
    expect(rollback(n, first), 200)
    assert [c["name"] for c in body(n.sql("SELECT * FROM t"))["columns"]] == ["id", "label"]


# --- how far maintain reaches ---

@pytest.mark.parametrize("depth", [1, 2])
def test_maintain_covers_one_instance_only(ns, depth):
    """Measured: a maintain grant on the provider could export every other app's data."""
    node = "/".join(ns.path.split("/")[:depth])
    refused(mint(node, ["maintain"], kind="agent"), 422)
    refused(mint(node, ["write", "maintain"], kind="agent"), 422)
    refused(client().post("/invites", json={"ns": node, "rights": ["maintain"], "max_uses": 1}), 422)
    expect(mint(node, ["read"], kind="device"), 200)


def test_an_admin_of_the_provider_is_not_limited_by_that_rule(ns):
    node = ns.path.split("/")[0]
    holder = ns.as_token(body(mint(node, ["admin"], kind="device"))["token"])
    expect(holder.inspect(), 200)


# --- a shape change must not cost the backups ---

def renamed(n, agent):
    """Moves one document to a new collection and drops the old one, as a rename does."""
    def change(m):
        del m["needs"]["docs"]["items"]
        m["needs"]["docs"]["renamed"] = {"key": "{id}", "sealed": False}
    expect(n.put("items", "a", {"x": 1}), 200)
    expect(n.put("items", "a", {"x": 2}), 200)
    steps = [doc("put", "renamed", "a", 0, body={"x": 2}), doc("delete", "items", "a", 2)]
    expect(apply(n, agent, steps, manifest=upgraded(n, change)), 200)


def test_an_export_restores_after_a_collection_is_renamed(ns):
    """The deleted documents stay as tombstones under the old name. The store must accept its own archive."""
    renamed(ns, maintainer(ns))
    target = NS(new_path(ns.app))
    expect(target.http.post(target.url("/import"), content=expect(ns.http.get(ns.url("/export")), 200).content), 200)
    assert body(target.get("renamed", "a"))["body"] == {"x": 2}
    assert body(target.inspect())["schema"] == 2


@pytest.mark.capability("kv")
@pytest.mark.signin
def test_a_later_plan_rolls_back_after_a_collection_is_renamed(ns):
    agent = maintainer(ns)
    renamed(ns, agent)
    plan = body(propose(agent, [{"kv": "put", "key": "later", "value": "1"}], base=2))
    expect(approve(ns, plan), 200)
    expect(run(agent, plan), 200)
    assert body(rollback(ns, plan))["status"] == "rolled_back"
    refused(ns.http.get(ns.kv("later")), 404)
    assert body(ns.get("renamed", "a"))["body"] == {"x": 2}


def test_a_restored_tombstone_still_stops_a_version_being_reused(ns):
    """Bringing the old collection back on a restored instance continues the count, because a version is never reused."""
    renamed(ns, maintainer(ns))
    target = NS(new_path(ns.app))
    expect(target.http.post(target.url("/import"), content=expect(ns.http.get(ns.url("/export")), 200).content), 200)

    def back(m):
        m["needs"]["docs"]["renamed"] = {"key": "{id}", "sealed": False}
    agent = maintainer(target)
    expect(apply(target, agent, manifest=upgraded(target, back, schema=3), base=2), 200)
    assert body(target.put("items", "a", {"x": 9}, if_version=0))["version"] > 2


def test_an_export_restores_after_a_key_pattern_changes(ns):
    """A tombstone keeps the key it had, which the new pattern may not match."""
    expect(ns.put("dated", "d/2026-11-02", {"x": 1}), 200)

    def change(m):
        m["needs"]["docs"]["dated"] = {"key": "w/{monday}", "sealed": False}
    agent = maintainer(ns)
    steps = [doc("delete", "dated", "d/2026-11-02", 1), doc("put", "dated", "w/2026-11-02", 0, body={"x": 1})]
    expect(apply(ns, agent, steps, manifest=upgraded(ns, change)), 200)
    target = NS(new_path(ns.app))
    expect(target.http.post(target.url("/import"), content=expect(ns.http.get(ns.url("/export")), 200).content), 200)
    assert body(target.get("dated", "w/2026-11-02"))["body"] == {"x": 1}
