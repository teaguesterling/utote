"""CONTRACT §9: which tests a relay may skip, and the setup it needs. These are unit tests of the fixture logic.

/whoami is stubbed, so they run the same against any provider."""
import httpx
import pytest
import conftest


class Stub:
    """A stand-in for client(): answers GET /whoami with a fixed document."""

    def __init__(self, doc, status=200):
        self.doc, self.status_code = doc, status

    def get(self, path):
        assert path == "/whoami"
        return self

    def json(self):
        if self.doc is None:
            raise ValueError("not json")
        return self.doc


@pytest.fixture
def whoami(monkeypatch):
    def set_doc(doc, status=200):
        monkeypatch.setattr(conftest, "client", lambda *a, **k: Stub(doc, status))
    return set_doc


def skip_reason(call, *args):
    try:
        call(*args)
    except pytest.skip.Exception as skipped:
        return str(skipped)
    return None


def test_profile_missing_means_full(whoami):
    whoami({"capabilities": ["docs"]})
    assert conftest.current_profile() == "full"


def test_profile_relay_is_read_from_whoami(whoami):
    whoami({"profile": "relay"})
    assert conftest.current_profile() == "relay"


def test_profile_is_full_when_whoami_cannot_be_read(whoami):
    """No positive evidence of a relay, so no skip is earned."""
    whoami(None, status=500)
    assert conftest.current_profile() == "full"


def test_relay_without_kv_skips_kv_by_name(whoami):
    whoami({"profile": "relay", "capabilities": ["docs"]})
    assert skip_reason(conftest.skip_without_capability, "kv") == "provider declares no kv capability"


def test_relay_with_kv_does_not_skip(whoami):
    whoami({"profile": "relay", "capabilities": ["docs", "kv"]})
    assert skip_reason(conftest.skip_without_capability, "kv") is None


def test_relay_that_lists_no_capabilities_does_not_skip(whoami):
    """Positive evidence only: a missing list is not a list without kv."""
    whoami({"profile": "relay"})
    assert skip_reason(conftest.skip_without_capability, "kv") is None


def test_full_provider_that_drops_a_capability_does_not_skip(whoami):
    """§9: only a relay skips. A full provider without kv must fail the kv tests loudly."""
    whoami({"profile": "full", "capabilities": ["docs"]})
    assert skip_reason(conftest.skip_without_capability, "kv") is None
    whoami({"capabilities": ["docs"]})
    assert skip_reason(conftest.skip_without_capability, "kv") is None


def test_signin_skips_only_on_a_relay(whoami):
    whoami({"profile": "relay"})
    assert skip_reason(conftest.skip_signin) == "relay profile: no sign-in pages"
    whoami({"profile": "full"})
    assert skip_reason(conftest.skip_signin) is None
    whoami({})
    assert skip_reason(conftest.skip_signin) is None


class Recorder:
    path = "conf/app/i-1"

    def url(self, rest):
        return f"/ns/{self.path}{rest}"


class Root:
    """A stand-in for the root client that records PUTs and answers with a fixed status."""

    def __init__(self, status=200):
        self.status, self.seen = status, []

    def put(self, url, json=None):
        self.seen.append((url, json))
        return httpx.Response(self.status, json={"allow_plain": True}, request=httpx.Request("PUT", "http://x" + url))


def test_relay_namespace_turns_plain_data_on_with_the_root_token(monkeypatch):
    root = Root()
    monkeypatch.setattr(conftest, "client", lambda *a, **k: root)
    conftest.allow_plain_on_relay(Recorder(), "relay")
    assert root.seen == [("/ns/conf/app/i-1/settings", {"allow_plain": True})]


def test_relay_that_refuses_the_settings_call_fails_the_setup(monkeypatch):
    """A silent failure would turn every plain write into a confusing 422 plain_not_allowed."""
    monkeypatch.setattr(conftest, "client", lambda *a, **k: Root(403))
    with pytest.raises(AssertionError, match="settings"):
        conftest.allow_plain_on_relay(Recorder(), "relay")


def test_full_provider_never_receives_the_settings_call(monkeypatch):
    monkeypatch.setattr(conftest, "client", lambda *a, **k: pytest.fail("a full provider got a request"))
    conftest.allow_plain_on_relay(Recorder(), "full")


class Node:
    """The two methods the marker hook uses on a test item."""

    def __init__(self, *marks):
        self.marks = [m.mark for m in marks]

    def iter_markers(self, name):
        return (m for m in self.marks if m.name == name)

    def get_closest_marker(self, name):
        return next(self.iter_markers(name), None)


def test_marker_hook_skips_a_kv_test_on_a_relay_without_kv(whoami):
    whoami({"profile": "relay", "capabilities": ["docs"]})
    reason = skip_reason(conftest.apply_markers, Node(pytest.mark.capability("kv")))
    assert reason == "provider declares no kv capability"


def test_marker_hook_does_not_skip_when_profile_is_missing(whoami):
    whoami({"capabilities": ["docs"]})
    assert skip_reason(conftest.apply_markers, Node(pytest.mark.capability("kv"))) is None


def test_marker_hook_skips_signin_on_a_relay_only(whoami):
    whoami({"profile": "relay"})
    assert skip_reason(conftest.apply_markers, Node(pytest.mark.signin)) == "relay profile: no sign-in pages"
    whoami({})
    assert skip_reason(conftest.apply_markers, Node(pytest.mark.signin)) is None


def test_init_sets_allow_plain_on_a_relay_for_any_namespace(monkeypatch):
    """About 86 tests build NS(new_path()) directly, so the step lives in NS.init, not in a fixture."""
    root = Root()
    monkeypatch.setattr(conftest, "_SESSION_PROFILE", "relay")
    monkeypatch.setattr(conftest, "client", lambda *a, **k: root)
    n = conftest.NS("conf/app/i-2", token="t")
    n.http = type("H", (), {"post": lambda self, url, json=None: httpx.Response(
        200, json={}, request=httpx.Request("POST", "http://x" + url))})()
    assert n.init({"app": "app"}).status_code == 200
    assert root.seen == [("/ns/conf/app/i-2/settings", {"allow_plain": True})]


def test_init_that_fails_does_not_touch_settings(monkeypatch):
    root = Root()
    monkeypatch.setattr(conftest, "_SESSION_PROFILE", "relay")
    monkeypatch.setattr(conftest, "client", lambda *a, **k: root)
    n = conftest.NS("conf/app/i-3", token="t")
    n.http = type("H", (), {"post": lambda self, url, json=None: httpx.Response(
        422, json={}, request=httpx.Request("POST", "http://x" + url))})()
    assert n.init({"app": "app"}).status_code == 422
    assert root.seen == []


def test_session_profile_is_read_once(monkeypatch, whoami):
    monkeypatch.setattr(conftest, "_SESSION_PROFILE", None)
    whoami({"profile": "relay"})
    assert conftest.session_profile() == "relay"
    whoami({})
    assert conftest.session_profile() == "relay"


class Both:
    """One client for /whoami reads (a queue of replies) and settings PUTs (recorded)."""

    def __init__(self, *replies):
        self.replies, self.seen = iter(replies), []

    def get(self, path):
        return next(self.replies)

    def put(self, url, json=None):
        self.seen.append((url, json))
        return httpx.Response(200, json={"allow_plain": True}, request=httpx.Request("PUT", "http://x" + url))


def test_failed_first_whoami_read_is_not_cached(monkeypatch):
    """A 503 maps to "full" for that call only. Caching it would skip allow_plain for the whole session."""
    both = Both(Stub(None, status=503), Stub({"profile": "relay"}))
    monkeypatch.setattr(conftest, "_SESSION_PROFILE", None)
    monkeypatch.setattr(conftest, "client", lambda *a, **k: both)
    assert conftest.session_profile() == "full"
    assert conftest.session_profile() == "relay"


def test_second_init_sets_allow_plain_after_a_failed_first_read(monkeypatch):
    both = Both(Stub(None, status=503), Stub({"profile": "relay"}))
    monkeypatch.setattr(conftest, "_SESSION_PROFILE", None)
    monkeypatch.setattr(conftest, "client", lambda *a, **k: both)
    n = conftest.NS("conf/app/i-4", token="t")
    n.http = type("H", (), {"post": lambda self, url, json=None: httpx.Response(
        200, json={}, request=httpx.Request("POST", "http://x" + url))})()
    n.init({})
    assert both.seen == []
    n.init({})
    assert both.seen == [("/ns/conf/app/i-4/settings", {"allow_plain": True})]


def test_a_whoami_that_is_an_empty_object_is_a_successful_read(monkeypatch):
    """A 200 with a JSON object is cached, even when it is empty: that is a full provider."""
    both = Both(Stub({}), Stub({"profile": "relay"}))
    monkeypatch.setattr(conftest, "_SESSION_PROFILE", None)
    monkeypatch.setattr(conftest, "client", lambda *a, **k: both)
    assert conftest.session_profile() == "full"
    assert conftest.session_profile() == "full"


def test_fixtures_exist_for_the_suite(profile, needs_capability):
    assert profile in ("full", "relay")
    assert callable(needs_capability)


def test_base_manifest_marks_kv_and_blobs_optional():
    """A relay without them must still accept init, so their tests can skip by name."""
    needs = conftest.base_manifest("a")["needs"]
    assert needs["kv"].get("optional") is True
    assert needs["blobs"].get("optional") is True
