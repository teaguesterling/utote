"""Each example app runs its hardest real operation. See docs/guides/use-cases.md. This stops the contract fitting one app."""
import json
from concurrent.futures import ThreadPoolExecutor
import pytest
from conftest import NS, body, example, expect, new_path, refused, token_for

# The menu manifest names a file that lives in its own repo. This stands in for it.
WEEKNIGHT_FILES = {"sql/06_history.sql": "CREATE TABLE week_history (monday DATE, recipe VARCHAR)"}


# A generic claim-and-log manifest: threads are claimed with one If-Version write, messages are created once under an ordered key.
CLAIM_LOG = {"app": "claim-log", "schema": 1, "title": "Claim log", "migrations": [],
             "needs": {"docs": {"threads": {"key": "{ref}", "sealed": False}, "messages": {"key": "{ref}/{seq}", "sealed": False}}},
             "rights_hint": {"share_default": ["read", "write"]}}


def start(name, files=None):
    m = json.loads(json.dumps(CLAIM_LOG)) if name == "claim-log" else example(name)
    if files:
        m["files"] = files
    n = NS(new_path(m["app"]))
    return n, n.init(m)


def test_weeknight_two_phones_tick_different_items(has_sql):
    """Both ticks must survive, with no conflict for the user to see."""
    n, resp = start("week-planner", WEEKNIGHT_FILES)
    expect(resp, 200)
    expect(n.put("checks", "checks/2026-11-02", {"items": {}}), 200)
    expect(n.patch("checks", "checks/2026-11-02", {"items": {"milk": True}}), 200)
    expect(n.patch("checks", "checks/2026-11-02", {"items": {"eggs": True}}), 200)
    assert body(n.get("checks", "checks/2026-11-02"))["body"]["items"] == {"milk": True, "eggs": True}
    assert body(n.list("weeks", prefix="weeks/"))["items"] == []
    refused(n.put("weeks", "weeks/not-a-monday", {}), 422)


def test_claim_log_one_executor_wins_the_claim():
    n, resp = start("claim-log")
    expect(resp, 200)
    requestor = n.as_token(token_for(n.path, ["write"], name="claude-code", kind="agent"))
    assert body(requestor.put("threads", "2026-02-03-006", {"status": "pending", "intent": "stove off?"}, if_version=0))["version"] == 1
    refused(requestor.put("threads", "2026-02-03-006", {}, if_version=0), 409, "conflict")  # ref is taken
    phones = [n.as_token(token_for(n.path, ["write"], name=f"phone-{i}", kind="human")) for i in range(4)]
    with ThreadPoolExecutor(4) as pool:
        codes = list(pool.map(lambda p: p.patch("threads", "2026-02-03-006", {"status": "claimed", "executor": p.token[:4]}, if_version=1).status_code, phones))
    assert sorted(codes) == [200, 409, 409, 409], codes


def test_claim_log_messages_keep_order_and_cannot_be_overwritten():
    n, resp = start("claim-log")
    expect(resp, 200)
    for seq in ("000", "001", "002"):
        expect(n.put("messages", f"r1/{seq}", {"text": seq}, if_version=0), 200)
    refused(n.put("messages", "r1/001", {"text": "racing writer"}, if_version=0), 409, "conflict")
    assert [i["body"]["text"] for i in body(n.list("messages", prefix="r1/", bodies=1))["items"]] == ["000", "001", "002"]


def test_claim_log_executor_finds_open_threads_by_client_filter():
    """The documented pattern for a status query. If this gets awkward, field filters come next."""
    n, resp = start("claim-log")
    expect(resp, 200)
    expect(n.put("threads", "a", {"status": "pending"}), 200)
    expect(n.put("threads", "b", {"status": "completed"}), 200)
    items = body(n.list("threads", bodies=1))["items"]
    assert [i["key"] for i in items if i["body"]["status"] == "pending"] == ["a"]


@pytest.mark.capability("kv")
def test_habit_tracker_lift_with_a_hostile_key():
    n, resp = start("habit-tracker")
    expect(resp, 200)
    expect(n.http.put(n.kv("habit/run?week=1 #2"), json={"value": "[1,2]"}), 200)
    assert body(n.http.get(n.url("/kv")))["items"] == {"habit/run?week=1 #2": "[1,2]"}
    refused(n.put("anything", "a", {}), 404)


def test_sensors_device_inserts_and_cannot_drop(has_sql):
    n, resp = start("home-sensors")
    expect(resp, 200)
    device = n.as_token(token_for(n.path, ["write"], name="home-server", kind="device"))
    expect(device.sql("INSERT INTO readings VALUES (now()::TIMESTAMP, 'temp', 21.5), (now()::TIMESTAMP, 'temp', 22.5)"), 200)
    refused(device.sql("DROP TABLE readings"), 403)
    dashboard = n.as_token(token_for(n.path, ["read"], name="dashboard", kind="human"))
    assert body(dashboard.sql("SELECT sensor, avg(value) FROM readings GROUP BY sensor"))["rows"] == [["temp", 22.0]]


@pytest.mark.capability("blobs")
def test_garage_blob_then_document_with_schema():
    n, resp = start("garage-inventory")
    expect(resp, 200)
    sha = body(n.put_blob("photos/box1.jpg", b"jpeg", "image/jpeg"))["sha256"]
    expect(n.put("boxes", "box1", {"label": "camping", "photo": {"key": "photos/box1.jpg", "sha256": sha}}), 200)
    refused(n.put("boxes", "box2", {"no_label": True}), 422)
    assert body(n.inspect())["blobs"]["photos"]["count"] == 1


def test_notebook_second_reader_orients_with_no_manifest_in_hand():
    """An agent with only a token finds the namespace, its shape and its data."""
    n, resp = start("agent-notebook")
    expect(resp, 200)
    expect(n.put("notes", "storage/1", {"text": "cursor rule"}), 200)
    later = n.as_token(token_for(n.path, ["read"], name="later-agent", kind="agent"))
    assert n.path in [i["ns"] for i in body(later.http.get("/ns"))["items"]]
    assert body(later.inspect())["collections"]["notes"]["count"] == 1
    assert body(later.list("notes", prefix="storage/", bodies=1))["items"][0]["body"]["text"] == "cursor rule"
