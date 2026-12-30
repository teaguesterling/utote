"""The sealed client in real browsers, where WebCrypto and IndexedDB are the browser's own, against a real daemon."""
import pytest
import hashlib, json, uuid
from conftest import APP, BASE, HOST, PROVIDER, open_app, init_ns
from urllib.parse import urlencode
from test_browser import attempt, connect, grant, human

K = "weeks/2026-11-09"
MARKER = "marker-soup"
KEYS = """
    const stored = await new Promise((done, fail) => {
      const open = indexedDB.open('keys', 1);
      open.onupgradeneeded = () => open.result.createObjectStore('k');
      open.onerror = () => fail(open.error);
      open.onsuccess = () => {
        const get = open.result.transaction('k').objectStore('k').get('weeks');
        get.onsuccess = () => done(get.result);
        get.onerror = () => fail(get.error);
      };
    });
    window.key = stored;
"""
STORE_KEY = """
    window.key = await crypto.subtle.generateKey({name: 'AES-GCM', length: 256}, false, ['encrypt', 'decrypt']);
    await new Promise((done, fail) => {
      const open = indexedDB.open('keys', 1);
      open.onupgradeneeded = () => open.result.createObjectStore('k');
      open.onerror = () => fail(open.error);
      open.onsuccess = () => {
        const tx = open.result.transaction('k', 'readwrite');
        tx.objectStore('k').put(window.key, 'weeks');
        tx.oncomplete = done;
        tx.onerror = () => fail(tx.error);
      };
    });
"""
USE = "store.useKeys({weeks: {key: window.key, kid: 'k1', clear: ['monday']}}, {vault: 'v-browser'});"


def vault(root):
    app = "app-" + uuid.uuid4().hex[:8]
    path = f"{PROVIDER}/{app}/i-{uuid.uuid4().hex[:8]}"
    manifest = {"app": app, "schema": 1, "needs": {"docs": {"weeks": {"key": "weeks/{monday}", "clear": ["monday"]}}}}
    assert init_ns(root, path, manifest).status_code == 200
    return path


def test_sealed_write_read_and_reload(root, context):
    """The whole path on one device: the store and the page's storage hold no plain text, and a reload still decrypts."""
    ns = vault(root)
    ctx = context()
    page = open_app(ctx)
    sent, hosts = [], set()
    page.on("request", lambda r: (sent.append(r.post_data or ""), hosts.add(r.url.split("/")[2])))
    cs = grant(root, ns, ["write"], [APP])["connection_string"]
    connect(page, cs)
    assert attempt(page, f"{STORE_KEY} {USE} return await store.docs('weeks').set('{K}', {{monday: '2026-11-09', dinner: '{MARKER}'}});")["ok"] == 1
    assert attempt(page, f"return (await store.docs('weeks').get('{K}')).data().dinner;")["ok"] == MARKER

    stored = root.get(f"/ns/{ns}/docs/weeks/{K}").json()["body"]
    assert stored["clear"] == {"monday": "2026-11-09"} and stored["meta"]["ver"] == 1
    assert MARKER not in str(stored)
    assert any('"sealed"' in s for s in sent), "no write was captured, so the next line proves nothing"
    assert not any(MARKER in s for s in sent)
    assert hosts <= {HOST, APP.split("/")[2]}, hosts
    local = page.evaluate("JSON.stringify(Object.entries(localStorage))")
    assert "parents" in local, "nothing was cached, so the next line proves nothing"
    assert MARKER not in local

    writer = page.evaluate("localStorage.getItem('ds-writer:v-browser')")
    assert writer, "no writer id was kept"

    # The key comes back from IndexedDB after a reload, and it still refuses export.
    page.reload()
    page.wait_for_function("window.ready === true")
    connect(page, cs)
    assert attempt(page, f"{KEYS} {USE} return (await store.docs('weeks').get('{K}')).data().dinner;")["ok"] == MARKER
    assert attempt(page, "return window.key.extractable;")["ok"] is False
    assert attempt(page, "await crypto.subtle.exportKey('raw', window.key);").get("failed") is True

    # The writer id survives the reload too, and the next version names the one before it.
    assert attempt(page, f"return await store.docs('weeks').set('{K}', {{monday: '2026-11-09', dinner: 'stew'}});")["ok"] == 2
    second = root.get(f"/ns/{ns}/docs/weeks/{K}").json()["body"]["meta"]
    assert "writer" not in second and "written_at" not in second
    assert page.evaluate("localStorage.getItem('ds-writer:v-browser')") == writer, "the writer id changed on reload"
    assert second["parents"] == [hashlib.sha256(json.dumps(stored, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()]


def test_two_browsers_tick_the_same_week(root, context):
    """One document per week, with a merge in the client. Neither tick may be lost, and neither browser's copy may differ."""
    ns = vault(root)
    a, b = open_app(context()), open_app(context())
    connect(a, grant(root, ns, ["write"], [APP], name="a")["connection_string"])
    connect(b, grant(root, ns, ["write"], [APP], name="b")["connection_string"])
    raw = a.evaluate("async () => { const k = crypto.getRandomValues(new Uint8Array(32)); return Array.from(k); }")
    importing = f"window.key = await crypto.subtle.importKey('raw', new Uint8Array({raw}), 'AES-GCM', false, ['encrypt', 'decrypt']); {USE}"
    tick = lambda name: f"return await store.docs('weeks').update('{K}', d => ({{monday: '2026-11-09', ticks: {{...d?.ticks, {name}: true}}}}));"
    attempt(a, importing)
    attempt(b, importing)
    assert attempt(a, tick("milk"))["ok"] == 1
    results = a.evaluate(f"""async () => {{ const t = n => store.docs('weeks').update('{K}', d => ({{monday: '2026-11-09', ticks: {{...d?.ticks, [n]: true}}}})); return Promise.all(['eggs', 'rice', 'kale'].map(t)); }}""")
    assert sorted(results) == [2, 3, 4]
    assert attempt(b, tick("tofu"))["ok"] == 5
    assert sorted(attempt(a, f"return Object.keys((await store.docs('weeks').get('{K}')).data().ticks);")["ok"]) == ["eggs", "kale", "milk", "rice", "tofu"]
    assert "ticks" not in str(root.get(f"/ns/{ns}/docs/weeks/{K}").json()["body"])


def test_a_changed_reply_shows_as_a_failure_in_the_page(root, context):
    """The page sees seal_failed, with a code it can act on, and not a wrong dinner."""
    ns = vault(root)
    page = open_app(context())
    connect(page, grant(root, ns, ["write"], [APP])["connection_string"])
    attempt(page, f"{STORE_KEY} {USE} await store.docs('weeks').set('{K}', {{monday: '2026-11-09', dinner: '{MARKER}'}});")
    good = root.get(f"/ns/{ns}/docs/weeks/{K}").json()
    changed = {**good, "body": {**good["body"], "clear": {"monday": "2026-11-16"}}}
    page.route(f"{BASE}/ns/{ns}/docs/weeks/{K}", lambda route: route.fulfill(json=changed, headers={"Access-Control-Allow-Origin": APP}) if route.request.method == "GET" else route.continue_())
    assert attempt(page, f"return (await store.docs('weeks').get('{K}')).data();")["code"] == "seal_failed"


@pytest.mark.signin   # a store page: a relay has no /connect, /invite or sign-in pages (§11)
def test_connect_page_says_what_the_server_can_read(root, context):
    """Sealed is the default, and it reaches only documents. A person agrees to the rest on this page, so the page must name it."""
    manifest = {"app": "shown", "schema": 1, "needs": {
        "kv": {},
        "docs": {"weeks": {"key": "weeks/{monday}"}, "threads": {"key": "{ref}", "clear": ["status"]}, "open": {"key": "{id}", "sealed": False}},
        "blobs": {"photos": {"prefix": "photos/"}},
        "sql": {"dialect": "duckdb", "tables": ["week_history"]}}}
    ctx = human(context)
    ctx.route(APP + "/datastore.json", lambda route: route.fulfill(json=manifest, headers={"Access-Control-Allow-Origin": "*"}))
    page = ctx.new_page()
    page.goto(f"{BASE}/connect?" + urlencode({"app": "shown", "return": APP + "/app.html", "manifest": APP + "/datastore.json"}))
    page.wait_for_selector("#readable li")
    lines = page.locator("#readable li").all_inner_texts()
    for expected in ("week_history", "field status in threads", "The ref in the keys of threads", "The monday in the keys of weeks", "Documents in open", "kv", "Files in photos"):
        assert any(expected in line for line in lines), f"{expected!r} is not in {lines}"
    assert not any("Documents in weeks" in line for line in lines), "a sealed collection is not readable"


@pytest.mark.capability("plans")
def test_the_plan_page_warns_and_names_what_a_rollback_cannot_restore(root, context):
    """The store cannot restore a sealed document. A person who sees only "rolled_back" would believe that it had."""
    ns = f"{PROVIDER}/shown-{uuid.uuid4().hex[:8]}/one"
    app = ns.split("/")[1]
    assert init_ns(root, ns, {"app": app, "schema": 1, "needs": {"docs": {"weeks": {"key": "{id}"}}}}).status_code == 200
    body = {"clear": {}, "meta": {"ver": 1, "parents": []}, "sealed": {"v": 1, "alg": "A256GCM", "kid": "k", "iv": "aXY=", "ct": "Y3Q="}}
    assert root.put(f"/ns/{ns}/docs/weeks/gone", json=body, headers={"If-Version": "0"}).status_code == 200
    token = root.post("/grants", json={"ns": ns, "principal": {"kind": "agent", "name": "m"}, "rights": ["maintain"]}).json()["token"]
    agent = {"Authorization": f"Bearer {token}"}
    plan = root.post(f"/ns/{ns}/plans", headers=agent, json={"intent": "tidy", "base_schema": 1, "steps": [{"doc": "delete", "collection": "weeks", "key": "gone", "if_version": 1}]}).json()
    page = human(context).new_page()
    page.goto(f"{BASE}/connect/plans")
    card = page.locator("section", has_text=plan["id"])
    assert "cannot restore encrypted documents" in card.inner_text()
    card.get_by_role("button", name="Approve").click()
    page.wait_for_selector(f"section:has-text('{plan['id']}') button[data-action=run]")
    assert root.post(f"/ns/{ns}/plans/{plan['id']}/run", headers=agent).status_code == 200
    page.goto(f"{BASE}/connect/plans")
    card = page.locator("section", has_text=plan["id"])
    assert "cannot restore encrypted documents" in card.inner_text()
    card.get_by_role("button", name="Rollback").click()
    page.wait_for_selector("#m:has-text('encrypted item')")
    assert "weeks/gone" in page.inner_text("#m")
