"""CONTRACT §3. The localStorage shape, so keys and values follow localStorage's rules."""
import pytest
from conftest import NS, body, expect, new_path, refused

pytestmark = pytest.mark.capability("kv")

MiB = 1024 * 1024


def test_round_trip_and_delete(ns):
    expect(ns.http.put(ns.kv("streak"), json={"value": "12"}), 200)
    assert body(ns.http.get(ns.kv("streak")))["value"] == "12"
    expect(ns.http.delete(ns.kv("streak")), 200)
    refused(ns.http.get(ns.kv("streak")), 404, "not_found")
    refused(ns.http.delete(ns.kv("streak")), 404)


def test_last_write_wins_and_ignores_if_version(ns):
    expect(ns.http.put(ns.kv("k"), json={"value": "1"}), 200)
    expect(ns.http.put(ns.kv("k"), json={"value": "2"}, headers={"If-Version": "99"}), 200)
    assert body(ns.http.get(ns.kv("k")))["value"] == "2"


@pytest.mark.parametrize("key", ["a/b", "with space", "q?x=1", "100%", "#frag", "ключ", "日本語", "a+b"])
def test_arbitrary_localstorage_keys(ns, key):
    """A lifted app chose its keys without knowing about URLs."""
    expect(ns.http.put(ns.kv(key), json={"value": "v"}), 200)
    assert body(ns.http.get(ns.kv(key)))["value"] == "v"
    assert key in body(ns.http.get(ns.url("/kv")))["items"]


@pytest.mark.parametrize("value", [1, True, None, {"a": 1}, ["x"]])
def test_values_must_be_strings(ns, value):
    refused(ns.http.put(ns.kv("k"), json={"value": value}), 422)


def test_all_returns_every_pair(ns):
    expect(ns.http.put(ns.kv("a"), json={"value": "1"}), 200)
    expect(ns.http.put(ns.kv("b"), json={"value": "2"}), 200)
    assert body(ns.http.get(ns.url("/kv")))["items"] == {"a": "1", "b": "2"}


def test_value_limit(ns):
    refused(ns.http.put(ns.kv("k"), json={"value": "a" * (MiB + 1)}), 413)


def test_all_is_capped(ns):
    for n in range(6):
        expect(ns.http.put(ns.kv(f"k{n}"), json={"value": "a" * MiB}), 200)
    refused(ns.http.get(ns.url("/kv")), 413)


def test_kv_requires_declaration():
    n = NS(new_path())
    expect(n.init({"app": n.app, "schema": 1, "needs": {"docs": {"items": {"key": "{id}"}}}}), 200)
    refused(n.http.put(n.kv("k"), json={"value": "v"}), 404, "capability_not_declared")


def test_kv_is_not_reachable_as_a_collection(ns):
    expect(ns.http.put(ns.kv("k"), json={"value": "v"}), 200)
    assert ns.list("_kv").status_code in (404, 422)
