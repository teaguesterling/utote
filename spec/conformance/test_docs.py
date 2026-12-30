"""CONTRACT §2. Versioning is the heart of this: it is what stops one phone erasing another."""
from concurrent.futures import ThreadPoolExecutor
from conftest import NS, body, expect, raw_url, refused

MiB = 1024 * 1024


def test_crud_and_metadata(ns):
    created = body(ns.put("items", "a", {"x": 1}))
    assert created["key"] == "a" and created["version"] == 1 and created["updated_at"]
    got = body(ns.get("items", "a"))
    assert got["body"] == {"x": 1} and got["version"] == 1 and got["updated_by"]
    assert body(ns.put("items", "a", {"y": 2}))["version"] == 2
    assert body(ns.get("items", "a"))["body"] == {"y": 2}, "PUT replaces"
    assert body(ns.delete("items", "a"))["deleted"] is True
    refused(ns.get("items", "a"), 404, "not_found")
    refused(ns.delete("items", "a"), 404)


def test_body_must_be_an_object(ns):
    refused(ns.put("items", "a", [1, 2]), 422)
    refused(ns.put("items", "a", "text"), 422)


def test_document_size_limit(ns):
    """The task-request app thread files reach 451,851 bytes. A limit keeps a bodies=1 list bounded."""
    assert ns.put("items", "ok", {"x": "a" * 900_000}).status_code == 200
    data = refused(ns.put("items", "big", {"x": "a" * (MiB + 10)}), 413)
    assert "1" in data["hint"], "the hint states the limit"


def test_stale_put_gets_conflict_with_the_current_document(ns):
    """The client needs the other writer's data to resolve the conflict without a second read."""
    expect(ns.put("items", "a", {"who": "first"}), 200)
    expect(ns.put("items", "a", {"who": "second"}, if_version=1), 200)
    data = refused(ns.put("items", "a", {"who": "stale"}, if_version=1), 409, "conflict")
    assert data["current"]["version"] == 2 and data["current"]["body"] == {"who": "second"}
    assert body(ns.get("items", "a"))["body"] == {"who": "second"}, "a refused write changes nothing"


def test_stale_patch_and_delete_are_refused(ns):
    expect(ns.put("items", "a", {"n": 1}), 200)
    expect(ns.put("items", "a", {"n": 2}), 200)
    refused(ns.patch("items", "a", {"n": 3}, if_version=1), 409, "conflict")
    refused(ns.delete("items", "a", if_version=1), 409, "conflict")
    assert body(ns.get("items", "a"))["body"] == {"n": 2}


def test_if_version_on_a_key_never_written(ns):
    assert refused(ns.put("items", "a", {}, if_version=3), 409, "conflict")["current"] is None
    assert refused(ns.patch("items", "a", {}, if_version=3), 409, "conflict")["current"] is None


def test_invalid_if_version_is_refused_not_ignored(ns):
    """Ignoring it would turn a guarded write into an unconditional one."""
    for bad in ("abc", "-1", "1.5"):
        refused(ns.put("items", "a", {}, if_version=bad), 422)


def test_if_version_zero_is_create_only(ns):
    assert body(ns.put("items", "a", {"n": 1}, if_version=0))["version"] == 1
    assert refused(ns.put("items", "a", {"n": 2}, if_version=0), 409, "conflict")["current"]["version"] == 1


def test_versions_survive_delete_so_stale_writers_stay_stale(ns):
    """A phone holding version 1 must not pass its check against a recreated document."""
    expect(ns.put("items", "a", {"gen": 1}), 200)
    assert body(ns.delete("items", "a"))["version"] == 2
    current = refused(ns.put("items", "a", {}, if_version=1), 409, "conflict")["current"]
    assert current["deleted"] is True and current["version"] == 2
    assert body(ns.put("items", "a", {"gen": 2}, if_version=0))["version"] == 3
    refused(ns.put("items", "a", {"gen": "stale"}, if_version=1), 409, "conflict")


def test_concurrent_same_version_writes_have_one_winner(ns):
    """Two phones at the table, two executors claiming one the task-request app thread. A sequential test proves nothing."""
    expect(ns.put("items", "a", {"n": 0}), 200)
    writers = [NS(ns.path, ns.token) for _ in range(8)]
    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda iw: iw[1].put("items", "a", {"n": iw[0]}, if_version=1).status_code, enumerate(writers)))
    assert sorted(codes) == [200] + [409] * 7, codes


def test_concurrent_creates_have_one_winner(ns):
    writers = [NS(ns.path, ns.token) for _ in range(8)]
    with ThreadPoolExecutor(8) as pool:
        codes = list(pool.map(lambda w: w.put("items", "new", {}, if_version=0).status_code, writers))
    assert sorted(codes) == [200] + [409] * 7, codes


def test_patch_merges_recursively(ns):
    """the planner app sends update({items:{[key]:val}}). Top-level merge would erase the other ticks."""
    expect(ns.put("items", "a", {"items": {"milk": True}, "other": 1}), 200)
    expect(ns.patch("items", "a", {"items": {"eggs": True}}), 200)
    assert body(ns.get("items", "a"))["body"] == {"items": {"milk": True, "eggs": True}, "other": 1}


def test_patch_null_removes_a_key(ns):
    expect(ns.put("items", "a", {"keep": 1, "drop": 2, "n": {"x": 1, "y": 2}}), 200)
    expect(ns.patch("items", "a", {"drop": None, "n": {"y": None}}), 200)
    assert body(ns.get("items", "a"))["body"] == {"keep": 1, "n": {"x": 1}}


def test_patch_replaces_arrays(ns):
    """Apps must not append with PATCH. The task-request app messages are one document each for this reason."""
    expect(ns.put("items", "a", {"log": [1, 2]}), 200)
    expect(ns.patch("items", "a", {"log": [3]}), 200)
    assert body(ns.get("items", "a"))["body"] == {"log": [3]}


def test_patch_creates_if_missing_and_drops_nulls(ns):
    assert body(ns.patch("items", "a", {"x": 1, "y": None}))["version"] == 1
    assert body(ns.get("items", "a"))["body"] == {"x": 1}


def test_keys_must_match_the_pattern(ns):
    expect(ns.put("dated", "d/2026-11-02", {}), 200)
    refused(ns.put("dated", "d/not-a-date", {}), 422)
    refused(ns.put("dated", "2026-11-02", {}), 422)
    refused(ns.put("items", "has space!", {}), 422)
    refused(ns.put("items", "a/b", {}), 422)


def test_multi_placeholder_keys(ns):
    """The task-request app models a thread's messages as messages/{ref}/{seq}."""
    expect(ns.put("logs", "2026-02-03-006/001", {}), 200)
    assert body(ns.get("logs", "2026-02-03-006/001"))["key"] == "2026-02-03-006/001"
    refused(ns.put("logs", "only-one-segment", {}), 422)


def test_percent_encoded_slash_is_the_same_key(ns):
    expect(ns.put("logs", "r1/s1", {"n": 1}), 200)
    assert body(ns.http.get(ns.url("/docs/logs/r1%2Fs1")))["body"] == {"n": 1}


def test_dot_segments_are_refused(ns):
    """An earlier task-request app had a path traversal bug in its thread writer. A file engine must not repeat it.
    Each key has two segments, so it matches {ref}/{seq} and only the dot rule can refuse it."""
    for raw in ("%2e%2e/a", "a/%2E%2E", "%2e/a", "a/%2e"):
        resp = ns.http.send(ns.http.build_request("PUT", raw_url(ns, f"/docs/logs/{raw}"), json={}))
        assert resp.status_code == 422, f"{raw} -> {resp.status_code}: {resp.text[:200]}"


def test_json_schema_is_enforced_when_declared(ns):
    expect(ns.put("typed", "a", {"label": "ok", "extra": True}), 200)
    assert "label" in refused(ns.put("typed", "b", {"label": 5}), 422)["message"]


def test_list_with_prefix(ns):
    for key in ("r1/1", "r1/2", "r2/1"):
        expect(ns.put("logs", key, {}), 200)
    data = body(ns.list("logs", prefix="r1/"))
    assert [i["key"] for i in data["items"]] == ["r1/1", "r1/2"]
    assert "body" not in data["items"][0]
    assert data["has_more"] is False and data["cursor"]


def test_list_is_scoped_to_its_collection(ns):
    expect(ns.put("items", "a", {}), 200)
    expect(ns.put("other", "b", {}), 200)
    assert [i["key"] for i in body(ns.list("items"))["items"]] == ["a"]


def test_list_with_bodies(ns):
    expect(ns.put("items", "a", {"x": 1}), 200)
    assert body(ns.list("items", bodies=1))["items"][0]["body"] == {"x": 1}


def test_cursor_returns_only_later_changes_with_tombstones(ns):
    """This is the subscribe primitive. A missed delete would leave a stale row on the other phone."""
    expect(ns.put("items", "a", {}), 200)
    expect(ns.put("items", "gone", {}), 200)
    cursor = body(ns.list("items"))["cursor"]
    assert body(ns.list("items", since=cursor))["items"] == []
    expect(ns.put("items", "b", {}), 200)
    expect(ns.delete("items", "gone"), 200)
    changes = body(ns.list("items", since=cursor))
    assert [i["key"] for i in changes["items"]] == ["b", "gone"]
    assert changes["items"][1]["deleted"] is True and changes["items"][1]["version"] == 2
    assert body(ns.list("items", since=changes["cursor"]))["items"] == []


def test_list_without_since_omits_tombstones_and_since_zero_includes_them(ns):
    expect(ns.put("items", "a", {}), 200)
    expect(ns.delete("items", "a"), 200)
    assert body(ns.list("items"))["items"] == []
    assert body(ns.list("items", since=0))["items"][0]["deleted"] is True


def test_one_item_per_key_in_write_order(ns):
    expect(ns.put("items", "a", {}), 200)
    expect(ns.put("items", "b", {}), 200)
    expect(ns.put("items", "a", {"again": 1}), 200)
    items = body(ns.list("items"))["items"]
    assert [(i["key"], i["version"]) for i in items] == [("b", 1), ("a", 2)]


def test_cursor_applies_across_collections(ns):
    expect(ns.put("items", "a", {}), 200)
    cursor = body(ns.list("items"))["cursor"]
    expect(ns.put("other", "b", {}), 200)
    assert [i["key"] for i in body(ns.list("other", since=cursor))["items"]] == ["b"]
    assert body(ns.list("items", since=cursor))["items"] == []


def test_paging_visits_every_key_once(ns):
    for n in range(7):
        expect(ns.put("items", f"k{n}", {}), 200)
    seen, since = [], 0
    for _ in range(10):
        page = body(ns.list("items", since=since, limit=3))
        assert len(page["items"]) <= 3
        seen += [i["key"] for i in page["items"]]
        since = page["cursor"]
        if not page["has_more"]:
            break
    assert seen == [f"k{n}" for n in range(7)]


def test_invalid_limit_is_refused(ns):
    refused(ns.list("items", limit=0), 422)
    refused(ns.list("items", limit=1001), 422)


def test_bodies_list_stops_at_its_byte_cap_and_can_continue(ns):
    """Without this, 1,000 bodies of 450 KB is a 450 MB response on a phone."""
    for n in range(10):
        expect(ns.put("items", f"k{n}", {"x": "a" * 1_000_000}), 200)
    first = body(ns.list("items", bodies=1))
    assert 1 <= len(first["items"]) < 10 and first["has_more"] is True
    rest = body(ns.list("items", bodies=1, since=first["cursor"]))
    assert rest["items"][0]["key"] == f"k{len(first['items'])}"


def test_a_polling_reader_misses_no_concurrent_write(ns):
    """A change missed here never reaches the other phone, so two tabs would not converge."""
    expected = {f"k{w}-{n}" for w in range(4) for n in range(25)}

    def write(w):
        writer = NS(ns.path, ns.token)
        return [writer.put("items", f"k{w}-{n}", {}).status_code for n in range(25)]

    seen, since = set(), 0
    with ThreadPoolExecutor(4) as pool:
        jobs = [pool.submit(write, w) for w in range(4)]
        while not all(j.done() for j in jobs):
            page = body(ns.list("items", since=since))
            seen |= {i["key"] for i in page["items"]}
            since = page["cursor"]
    assert all(code == 200 for j in jobs for code in j.result())
    while True:
        page = body(ns.list("items", since=since))
        seen |= {i["key"] for i in page["items"]}
        since = page["cursor"]
        if not page["has_more"]:
            break
    assert seen == expected, f"missed: {sorted(expected - seen)[:5]}"


def where(ns, col, filt, **params):
    return ns.list(col, where=__import__("json").dumps(filt), **params)


def test_where_filters_on_top_level_fields(ns):
    """The task-request app executors want open threads. Status is a field, so this replaces its state folders."""
    expect(ns.put("items", "a", {"status": "pending", "n": 1, "on": True}), 200)
    expect(ns.put("items", "b", {"status": "pending", "n": 2, "on": True}), 200)
    expect(ns.put("items", "c", {"status": "done", "n": 1, "on": False}), 200)
    expect(ns.delete("items", "b"), 200)
    assert [i["key"] for i in body(where(ns, "items", {"status": "pending"}))["items"]] == ["a"]
    assert [i["key"] for i in body(where(ns, "items", {"n": 1, "on": False}))["items"]] == ["c"]
    assert body(where(ns, "items", {"status": "absent"}))["items"] == []
    assert body(where(ns, "items", {"status": "pending"}, bodies=1))["items"][0]["body"]["n"] == 1


def test_where_with_since_is_refused(ns):
    """A filtered feed never reports a document leaving the filter, so a claimed thread stays listed forever."""
    cursor = body(ns.list("items"))["cursor"]
    refused(where(ns, "items", {"status": "pending"}, since=cursor), 422)


def test_where_rejects_nested_values_and_bad_json(ns):
    refused(where(ns, "items", {"a": {"b": 1}}), 422)
    refused(where(ns, "items", {"a": [1]}), 422)
    refused(ns.list("items", where="{not json"), 422)
    refused(ns.list("items", where='["a"]'), 422)
