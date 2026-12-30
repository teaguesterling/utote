"""S7 acceptance. An unrelated app with no store code gets cross-device persistence from the extension.

Chromium only: Playwright loads an extension only there, and phones have none (HANDOFF D3). Each device is its own profile."""
import os, re, time
import httpx, pytest
from conftest import ADMIN, APP, BASE, EVIL, HOST, PROVIDER, ROOT, init_ns

pytestmark = pytest.mark.signin   # the extension signs in through /connect (§11: a relay has none)

EXTENSION = os.environ.get("DS_EXTENSION_DIR", str(ROOT / "clients/extension"))
TALLY = APP + "/tally.html"
TALLY_NS = f"{PROVIDER}/localhost-{APP.rsplit(':', 1)[1]}/main"


class Device:
    """One browser profile with the extension installed, and a person signed in to the tailnet."""

    def __init__(self, playwright, path):
        self.context = playwright.chromium.launch_persistent_context(
            str(path), headless=False, args=["--headless=new", f"--disable-extensions-except={EXTENSION}", f"--load-extension={EXTENSION}"])
        self.context.route(re.compile(re.escape(BASE) + "/connect"), lambda route: route.continue_(headers={**route.request.headers, **{k.lower(): v for k, v in ADMIN.items()}}))
        workers = self.context.service_workers or [self.context.wait_for_event("serviceworker")]
        self.worker = workers[0]
        self.id = self.worker.url.split("/")[2]

    def tab_id(self, url):
        return self.worker.evaluate("async u => (await chrome.tabs.query({})).find(t => t.url.startsWith(u)).id", url)

    def popup(self, url):
        page = self.context.new_page()
        page.goto(f"chrome-extension://{self.id}/popup.html?tab={self.tab_id(url)}")
        page.wait_for_function("document.getElementById('site').textContent.length > 0")
        return page

    def stored(self):
        return self.worker.evaluate("async () => JSON.stringify(await chrome.storage.local.get(null))")

    def close(self):
        self.context.close()


@pytest.fixture
def devices(playwright, tmp_path):
    made = []

    def make():
        made.append(Device(playwright, tmp_path / f"profile-{len(made)}"))
        return made[-1]

    yield make
    for device in made:
        device.close()


def sign_in_and_connect(device, url):
    """The whole flow a person sees: the popup, the store's own page, and back."""
    page = device.context.new_page()
    page.goto(url)
    popup = device.popup(url)
    popup.fill("#provider", HOST)
    with page.expect_navigation(url=re.compile(r"/connect\?")):
        popup.click("#signin", no_wait_after=True)
    assert "localStorage" in page.content(), "the person must see what connecting does"
    with page.expect_navigation(url=re.compile(re.escape(url.split("?")[0]))):
        page.click("button")
    return page


def wait_remote(root, ns, key, value, seconds=20):
    deadline = time.time() + seconds
    while time.time() < deadline:
        reply = root.get(f"/ns/{ns}/kv")
        if reply.status_code == 200 and reply.json()["items"].get(key) == value:
            return
        time.sleep(0.2)
    pytest.fail(f"{key} did not reach {value!r}: {root.get(f'/ns/{ns}/kv').text}")


def wait_count(page, value, seconds=15):
    page.wait_for_function("v => document.getElementById('count').textContent === v", arg=value, timeout=seconds * 1000)


def grant_string(root, ns, name="phone", rights=("write",)):
    reply = root.post("/grants", json={"ns": ns, "principal": {"kind": "human", "name": name}, "rights": list(rights)})
    assert reply.status_code == 200, reply.text
    return reply.json()


def paste(device, url, string):
    popup = device.popup(url)
    popup.fill("#string", string)
    popup.click("#use")
    popup.wait_for_selector("#on:not([hidden])")
    return popup


# --- acceptance ---

def test_an_unrelated_app_follows_a_person_to_a_second_device(root, devices):
    """HANDOFF S7: cross-device persistence with zero change to the app."""
    laptop = devices()
    page = sign_in_and_connect(laptop, TALLY)
    page.wait_for_function("!location.href.includes('code=') && !location.href.includes('ds_lift')")
    page.click("#add"); page.click("#add")
    wait_count(page, "2")
    wait_remote(root, TALLY_NS, "count", "2")

    phone = devices()
    other = sign_in_and_connect(phone, TALLY)
    wait_count(other, "2")             # the second device receives the first one's data, with no app code
    other.click("#add")
    wait_count(other, "3")
    wait_remote(root, TALLY_NS, "count", "3")

    page.reload()
    wait_count(page, "3")


def test_data_already_on_the_device_is_lifted(root, devices, ns_for_lift):
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    page.click("#add"); page.click("#add"); page.click("#add")
    paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])
    wait_remote(root, ns_for_lift, "count", "3")


def test_at_first_connection_the_store_wins_over_this_device(root, devices, ns_for_lift):
    """Otherwise a new phone with a stale local value would overwrite the household's data as it connects."""
    assert root.put(f"/ns/{ns_for_lift}/kv/count", json={"value": "9"}).status_code == 200
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    page.click("#add")
    paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])
    page.bring_to_front()
    wait_count(page, "9")
    assert root.get(f"/ns/{ns_for_lift}/kv").json()["items"]["count"] == "9"


def test_a_remote_change_reaches_an_open_page_on_the_next_load(root, devices, ns_for_lift):
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])
    assert root.put(f"/ns/{ns_for_lift}/kv/count", json={"value": "41"}).status_code == 200
    page.bring_to_front()
    page.wait_for_function("localStorage.getItem('count') === '41'", timeout=15000)
    page.reload()
    wait_count(page, "41")


def test_a_key_removed_on_one_device_is_removed_everywhere(root, devices, ns_for_lift):
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    page.evaluate("localStorage.setItem('temp', 'x')")
    paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])
    wait_remote(root, ns_for_lift, "temp", "x")
    page.bring_to_front()
    page.evaluate("localStorage.removeItem('temp')")
    deadline = time.time() + 15
    while time.time() < deadline and "temp" in root.get(f"/ns/{ns_for_lift}/kv").json()["items"]:
        time.sleep(0.2)
    assert "temp" not in root.get(f"/ns/{ns_for_lift}/kv").json()["items"]
    assert page.evaluate("localStorage.getItem('temp')") is None


# --- what the page can and cannot see ---

def test_the_page_never_sees_the_token(root, devices, ns_for_lift):
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    grant = grant_string(root, ns_for_lift)
    paste(device, TALLY, grant["connection_string"])
    page.bring_to_front()
    page.reload()
    seen = page.evaluate("""() => JSON.stringify([Object.entries(localStorage), Object.entries(sessionStorage),
        document.documentElement.outerHTML, location.href, Object.keys(window).filter(k => /token|store|ds/i.test(k))])""")
    assert grant["token"] not in seen and "ds_" not in seen.replace("ds_lift_reloaded", "")
    assert page.evaluate("typeof chrome === 'undefined' || typeof chrome.storage === 'undefined'")


def test_a_page_cannot_ask_the_extension_for_anything(root, devices, ns_for_lift):
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])
    page.bring_to_front()
    answer = page.evaluate("""id => new Promise(done => {
        try { chrome.runtime.sendMessage(id, {type: 'connection'}, r => done(String(r))); setTimeout(() => done('no reply'), 1000); }
        catch (e) { done('refused'); } })""", device.id)
    assert answer in ("refused", "no reply", "undefined")


def test_another_origin_gets_nothing(root, devices, ns_for_lift):
    """A connection belongs to one origin. The same app on a different origin is a different site."""
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])
    requests = []
    other = device.context.new_page()
    other.on("request", lambda r: requests.append(r.url))
    other.goto(EVIL + "/tally.html")
    other.click("#add")
    time.sleep(4)
    assert not [r for r in requests if BASE in r], "an unconnected site must cause no request to the store"
    assert "count" not in root.get(f"/ns/{ns_for_lift}/kv").json()["items"]


def test_a_stolen_token_does_not_work_from_another_origin(root, devices, ns_for_lift):
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    grant = grant_string(root, ns_for_lift)
    paste(device, TALLY, grant["connection_string"])
    reply = httpx.get(f"{BASE}/ns/{ns_for_lift}/kv", headers={"Authorization": f"Bearer {grant['token']}", "Origin": "http://evil.example"})
    assert reply.status_code == 403 and reply.json()["error"] == "origin_refused"


def test_a_strangers_link_does_not_connect_the_site(root, devices, ns_for_lift):
    """T14 again: a code this browser did not ask for must never connect this site to someone else's store."""
    device = devices()
    approved = httpx.post(f"{BASE}/connect/approve", headers=ADMIN, json={"app": ns_for_lift.split("/")[1], "ns": ns_for_lift, "rights": ["write"], "return": TALLY})
    assert approved.status_code == 200, approved.text
    code = approved.json()["redirect"].split("#code=")[1]
    page = device.context.new_page()
    page.goto(f"{TALLY}?ds_lift=guessed#code={code}")
    time.sleep(1)
    assert "conn:" not in device.stored()
    reply = httpx.post(f"{BASE}/connect/redeem", headers={"Origin": APP}, json={"code": code})
    assert reply.status_code == 200, "the extension must not have spent the code"


def test_unsafe_keys_are_reported_and_do_not_stop_the_rest(root, devices, ns_for_lift):
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    page.evaluate("""for (const [k, v] of [['../../grants', 'x'], ['../../../../grants', 'x'], ['a/%2e%2e/b', 'x'], ['a//b', 'y'], ['fine', 'z'], ['a?b#c', 'q']]) localStorage.setItem(k, v)""")
    requests = []
    page.on("request", lambda r: requests.append(r.url))
    popup = paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])
    wait_remote(root, ns_for_lift, "fine", "z")
    wait_remote(root, ns_for_lift, "a?b#c", "q")
    assert "../../grants" not in root.get(f"/ns/{ns_for_lift}/kv").json()["items"]
    assert not [r for r in requests if BASE in r and "/kv" not in r], f"a key reached another route: {requests}"
    popup.reload()
    popup.wait_for_function("document.getElementById('state').textContent.includes('Not stored')")
    assert "../../grants" in popup.inner_text("#state")


# The adapter's own keys on a page: ds holds the connection string with its bearer token, and ds-* and ds:* hold its state.
ADAPTER_KEYS = {"ds": "ds://ds_page_secret@localhost:1/p/a/i", "ds-rights:x": '["admin"]', "ds:p/a/i:weeks/1": "cached", "ds-outbox:x": "{}"}


def test_the_adapter_keys_never_leave_the_device(root, devices, ns_for_lift):
    """Upload would put the page's own bearer token into plain kv, where every writer of that kv can read it."""
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    page.evaluate("keys => { for (const [k, v] of Object.entries(keys)) localStorage.setItem(k, v); localStorage.setItem('dsx', 'kept'); localStorage.setItem('fine', 'z'); }", ADAPTER_KEYS)
    sent = []
    page.on("request", lambda r: sent.append((r.url, r.post_data or "")))
    paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])
    wait_remote(root, ns_for_lift, "fine", "z")
    wait_remote(root, ns_for_lift, "dsx", "kept")   # only ds itself and the two prefixes are the adapter's
    page.bring_to_front()
    page.evaluate("localStorage.setItem('ds', 'ds://ds_changed_secret@localhost:1/p/a/i'); localStorage.setItem('fine', 'y')")
    page.evaluate("window.dispatchEvent(new Event('pagehide'))")   # flush, the path a closing page takes
    wait_remote(root, ns_for_lift, "fine", "y")
    remote = root.get(f"/ns/{ns_for_lift}/kv").json()["items"]
    assert not [k for k in remote if k == "ds" or k.startswith(("ds-", "ds:"))], remote
    assert not [u for u, data in sent if "secret" in u + data or "/kv/ds" in u.replace("/kv/dsx", "")], sent


def test_a_store_cannot_write_the_adapter_keys_into_the_page(root, devices, ns_for_lift):
    """A writer to the kv could otherwise replace ds and point the page, with its data, at a store it chooses."""
    for key, value in {"ds": "ds://ds_evil@evil.example/p/a/i", "ds-rights:x": '["admin"]', "ds:p/a/i:weeks/1": "forged", "fine": "from-store"}.items():
        assert root.put(f"/ns/{ns_for_lift}/kv/{key}", json={"value": value}).status_code == 200, key
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    page.evaluate("localStorage.setItem('ds', 'ds://ds_mine@localhost:1/p/a/i')")
    paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])   # first connection, when the store wins every other key
    page.bring_to_front()
    page.wait_for_function("localStorage.getItem('fine') === 'from-store'", timeout=15000)
    assert page.evaluate("[localStorage.getItem('ds'), localStorage.getItem('ds-rights:x'), localStorage.getItem('ds:p/a/i:weeks/1')]") == ["ds://ds_mine@localhost:1/p/a/i", None, None]
    assert root.get(f"/ns/{ns_for_lift}/kv").json()["items"]["ds"] == "ds://ds_evil@evil.example/p/a/i", "the extension does not touch them in the store either"


# Store.fromLocation(host, { key }) lets an app keep its connection string under any name, so the name cannot say which value holds a token.
def test_a_connection_string_under_any_key_never_leaves_the_device(root, devices, ns_for_lift):
    """The bearer token in plain kv is the same leak whatever key the app chose for it."""
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    page.evaluate("localStorage.setItem('kitchen', 'ds://ds_page_secret@localhost:1/p/a/i'); localStorage.setItem('fine', 'z')")
    sent = []
    page.on("request", lambda r: sent.append((r.url, r.post_data or "")))
    paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])
    wait_remote(root, ns_for_lift, "fine", "z")
    page.bring_to_front()
    page.evaluate("localStorage.setItem('kitchen', 'ds://ds_changed_secret@localhost:1/p/a/i'); localStorage.setItem('fine', 'y')")
    page.evaluate("window.dispatchEvent(new Event('pagehide'))")   # flush, the path a closing page takes
    wait_remote(root, ns_for_lift, "fine", "y")
    assert "kitchen" not in root.get(f"/ns/{ns_for_lift}/kv").json()["items"]
    assert not [u for u, data in sent if "secret" in u + data or "/kv/kitchen" in u], sent


def test_a_store_cannot_write_a_connection_string_into_the_page(root, devices, ns_for_lift):
    """Under the app's own key, a forged string would point the page, with its data, at a store the writer chooses."""
    for key, value in {"kitchen": "ds://ds_evil@evil.example/p/a/i", "fine": "from-store"}.items():
        assert root.put(f"/ns/{ns_for_lift}/kv/{key}", json={"value": value}).status_code == 200, key
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])   # first connection, when the store wins every other key
    page.bring_to_front()
    page.wait_for_function("localStorage.getItem('fine') === 'from-store'", timeout=15000)
    assert page.evaluate("localStorage.getItem('kitchen')") is None


def test_a_key_from_the_store_that_could_leave_its_route_is_not_written(root, devices, ns_for_lift):
    """safeKey on the way down too: a store that is not this daemon can hold any key."""
    assert root.put(f"/ns/{ns_for_lift}/kv/fine", json={"value": "from-store"}).status_code == 200
    device = devices()

    def hostile(route):
        reply = route.fetch()
        items = {**reply.json()["items"], "../../grants": "x", "a//b": "y", "c\u0001": "z"}
        route.fulfill(response=reply, json={"items": items})
    device.context.route(re.compile(re.escape(BASE) + r"/ns/.*/kv$"), lambda route: hostile(route) if route.request.method == "GET" else route.continue_())
    page = device.context.new_page()
    page.goto(TALLY)
    paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])
    page.bring_to_front()
    page.wait_for_function("localStorage.getItem('fine') === 'from-store'", timeout=15000)
    assert page.evaluate("[localStorage.getItem('../../grants'), localStorage.getItem('a//b'), localStorage.getItem('c\u0001')]") == [None, None, None]


def test_revoking_stops_sync_and_keeps_the_data_on_the_device(root, devices, ns_for_lift):
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    grant = grant_string(root, ns_for_lift)
    paste(device, TALLY, grant["connection_string"])
    page.bring_to_front()
    page.click("#add")
    wait_remote(root, ns_for_lift, "count", "1")
    assert root.delete(f"/grants/{grant['id']}").status_code == 200
    page.click("#add")
    time.sleep(4)
    assert root.get(f"/ns/{ns_for_lift}/kv").json()["items"]["count"] == "1"
    wait_count(page, "2")
    popup = device.popup(TALLY)
    popup.wait_for_function("document.getElementById('state').textContent.includes('revoked')")


def test_a_moved_store_is_not_shown_as_synced(root, devices, ns_for_lift):
    """A 410 refuses every write. Saying "Synced" would tell the person that their data is safe in a store that has stopped taking it."""
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])
    page.bring_to_front()
    page.click("#add")
    wait_remote(root, ns_for_lift, "count", "1")
    assert root.post(f"/ns/{ns_for_lift}/moved").status_code == 200
    page.click("#add")
    time.sleep(4)
    assert root.get(f"/ns/{ns_for_lift}/kv").json()["items"]["count"] == "1"
    popup = device.popup(TALLY)
    shown = ""
    for _ in range(30):   # a string predicate cannot poll here: the popup's policy forbids eval
        popup.reload()
        popup.wait_for_selector("#state")
        shown = popup.inner_text("#state")
        if not shown.startswith("Synced"):
            break
        time.sleep(0.5)
    assert shown.startswith("moved"), shown


def popup_state(device, url):
    popup = device.popup(url)
    shown = ""
    for _ in range(30):   # a string predicate cannot poll here: the popup's policy forbids eval
        popup.reload()
        popup.wait_for_selector("#state")
        shown = popup.inner_text("#state")
        if not shown.startswith(("Synced", "waiting")):
            break
        time.sleep(0.5)
    return shown


@pytest.mark.parametrize("code, expected, wrong", [("tenant_limit", "full", "too large"), ("too_large", "too large", "full")])
def test_a_413_says_full_only_when_the_store_is_full(root, devices, ns_for_lift, code, expected, wrong):
    """too_large is one value. Telling the person that the store is full would send them to delete data for nothing."""
    device = devices()

    def refuse(route):
        if route.request.method == "PUT" and route.request.url.endswith("/kv/big"):
            route.fulfill(status=413, json={"error": code, "message": "refused", "hint": "h"})
        else:
            route.continue_()
    device.context.route(re.compile(re.escape(BASE) + r"/ns/.*/kv/.*"), refuse)
    page = device.context.new_page()
    page.goto(TALLY)
    page.evaluate("localStorage.setItem('big', 'x'); localStorage.setItem('fine', 'z')")
    paste(device, TALLY, grant_string(root, ns_for_lift)["connection_string"])
    wait_remote(root, ns_for_lift, "fine", "z")
    shown = popup_state(device, TALLY)
    assert expected in shown and wrong not in shown, shown
    if code == "too_large":
        assert "big" in shown, "say which value"


def test_stopping_sync_removes_the_token_and_keeps_the_data(root, devices, ns_for_lift):
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    page.click("#add")
    grant = grant_string(root, ns_for_lift)
    popup = paste(device, TALLY, grant["connection_string"])
    wait_remote(root, ns_for_lift, "count", "1")
    popup.click("#off")
    popup.wait_for_selector("#off-view:not([hidden])")
    assert grant["token"] not in device.stored() and "conn:" not in device.stored()
    page.bring_to_front()
    page.click("#add")
    time.sleep(4)
    assert root.get(f"/ns/{ns_for_lift}/kv").json()["items"]["count"] == "1"
    wait_count(page, "2")


def test_a_bad_string_is_refused_and_not_kept(root, devices):
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    popup = device.popup(TALLY)
    for bad in ("not a string", "ds://t@evil@host/a/b/c", "https://t@host/a/b/c"):
        popup.fill("#string", bad)
        popup.click("#use")
        popup.wait_for_function("document.getElementById('message').textContent.length > 0")
        assert "conn:" not in device.stored()


def test_it_works_on_a_page_whose_policy_forbids_the_network(root, devices, ns_for_lift):
    """A strict app must not have to loosen its own policy to get persistence."""
    device = devices()
    page = device.context.new_page()
    page.goto(APP + "/strict.html")
    paste(device, APP + "/strict.html", grant_string(root, ns_for_lift)["connection_string"])
    wait_remote(root, ns_for_lift, "strict", "kept")


# --- manifest detection ---

def badge(device, url):
    return device.worker.evaluate("async id => chrome.action.getBadgeText({tabId: id})", device.tab_id(url))


def test_an_app_that_declares_a_store_is_detected(devices):
    device = devices()
    page = device.context.new_page()
    page.goto(APP + "/declares.html")
    page.wait_for_function("document.readyState === 'complete'")
    deadline = time.time() + 5
    while time.time() < deadline and badge(device, APP + "/declares.html") != "+":
        time.sleep(0.1)
    assert badge(device, APP + "/declares.html") == "+"
    popup = device.popup(APP + "/declares.html")
    assert popup.is_visible("#declares") and not popup.is_visible("#paste")


def test_a_plain_page_shows_no_badge(devices):
    device = devices()
    page = device.context.new_page()
    page.goto(TALLY)
    time.sleep(0.5)
    assert badge(device, TALLY) == ""


def test_the_connect_button_lets_the_app_keep_its_own_token(root, devices):
    """The extension only starts the flow. The page's adapter redeems the code and holds the token."""
    device = devices()
    url = APP + "/declares.html?h=" + HOST
    page = device.context.new_page()
    page.goto(url)
    page.wait_for_function("window.ready === true")
    popup = device.popup(url)
    popup.fill("#provider", HOST)
    with page.expect_navigation(url=re.compile(r"/connect\?")):
        popup.click("#signin", no_wait_after=True)
    with page.expect_navigation(url=re.compile("/declares.html")):
        page.click("button")
    page.wait_for_function("window.ready === true && !!window.store")
    assert page.evaluate("store.ns") == f"{PROVIDER}/localhost/main"
    assert page.evaluate("store.docs('notes').set('a', {v: 1}, {ifVersion: 0})") == 1
    assert "ds_" not in device.stored().replace("ds_state", "")


@pytest.fixture
def ns_for_lift(root):
    """A kv namespace made ahead of time, for the tests that do not walk the sign-in flow."""
    import uuid
    app = f"localhost-{uuid.uuid4().hex[:8]}"
    path = f"{PROVIDER}/{app}/main"
    assert init_ns(root, path, {"app": app, "schema": 1, "needs": {"kv": {}}, "migrations": []}).status_code == 200
    return path
