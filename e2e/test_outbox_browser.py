"""The offline queue on a real localStorage, in real browsers. The page's own origin stays up, and only the store's origin goes
down, so a test can reload the page with no store. The promise under test: a queued write outlives the page, and reaches its store."""
import http.server, json, pathlib, re, socketserver, threading, uuid
import pytest
from conftest import APP, BASE, HOST, PROVIDER, open_app, init_ns

PATH = "/outbox.html"
DOWN = re.compile(re.escape(BASE))
MANIFEST = json.loads((pathlib.Path(__file__).parent / "apps/outbox.datastore.json").read_text())
CANARY = "canary-soup-7f3a"
QUEUE = "(args) => store.docs(args[0]).update(args[1], args[2], { offline: 'queue' })"


@pytest.fixture
def phone(root, context):
    """A browser with a store saved, which has answered once."""
    ns = f"{PROVIDER}/outbox/i-{uuid.uuid4().hex[:8]}"
    assert init_ns(root, ns, MANIFEST).status_code == 200
    r = root.post("/grants", json={"ns": ns, "principal": {"kind": "human", "name": "phone"}, "rights": ["write"], "origins": [APP]})
    assert r.status_code == 200, r.text
    ctx = context()
    page = open_app(ctx, path=PATH)
    page.evaluate("cs => localStorage.setItem('ds', cs)", r.json()["connection_string"])
    page.reload()
    page.wait_for_function("window.ready === true")
    assert page.evaluate("store.offline") is False
    return ctx, page, ns


def go_down(ctx):
    heard = []
    ctx.route(DOWN, lambda route: (heard.append(route.request.url), route.abort()))
    return heard


def test_a_queued_write_survives_a_reload_and_reaches_the_store(phone, root):
    ctx, page, ns = phone
    page.evaluate("store.docs('notes').set('notes/seed', { seed: true })")   # the manifest answers, so the device knows notes is plain
    heard = go_down(ctx)
    answer = page.evaluate(QUEUE, ["notes", "notes/shop", {"milk": True}])
    assert answer["queued"] is True and heard, "the store's origin must really be down"
    page.reload()
    page.wait_for_function("window.ready === true")
    assert page.evaluate("store.offline") is True, page.evaluate("window.bootError ?? ''")
    assert page.evaluate("store.can('write')") is True
    pending = page.evaluate("store.outbox.pending()")
    assert [(e["id"], e["col"], e["key"]) for e in pending] == [(answer["id"], "notes", "notes/shop")]
    assert "milk" not in str(pending), "pending lists no bodies"
    assert page.evaluate("store.outbox.flush()") == {"sent": 0, "failed": 0, "remaining": 1}, "the store is still down"
    assert root.get(f"/ns/{ns}/docs/notes/notes/shop").status_code == 404
    ctx.unroute(DOWN)
    assert page.evaluate("store.outbox.flush()") == {"sent": 1, "failed": 0, "remaining": 0}
    assert page.evaluate("store.outbox.pending()") == []
    assert root.get(f"/ns/{ns}/docs/notes/notes/shop").json()["body"] == {"milk": True}


def test_a_sealed_write_sits_encrypted_on_the_device(phone, root):
    ctx, page, ns = phone
    page.evaluate("""async () => {
        window.key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
        store.useKeys({ weeks: { key: window.key, kid: 'k1' } }, { vault: 'v-outbox', plain: ['notes'] });
    }""")
    go_down(ctx)
    answer = page.evaluate(QUEUE, ["weeks", "weeks/2026-11-09", {"dinner": CANARY}])
    assert answer["queued"] is True
    local = page.evaluate("JSON.stringify(Object.entries(localStorage))")
    assert answer["id"] in local, "nothing was queued, so the next line proves nothing"
    assert CANARY not in local
    ctx.unroute(DOWN)
    assert page.evaluate("store.outbox.flush()") == {"sent": 1, "failed": 0, "remaining": 0}
    assert CANARY not in str(root.get(f"/ns/{ns}/docs/weeks/weeks/2026-11-09").json()["body"])
    assert page.evaluate("store.docs('weeks').get('weeks/2026-11-09').then(s => s.data().dinner)") == CANARY


def test_two_tabs_that_flush_at_once_send_an_entry_once(phone, root):
    """The lock makes the second tab wait, and it must then see the first tab's removal. Firefox needed a pause before the release (measured)."""
    ctx, page, ns = phone
    page.evaluate("store.docs('notes').set('notes/seed', { seed: true })")
    go_down(ctx)
    page.evaluate(QUEUE, ["notes", "notes/shop", {"n": 1}])
    other = ctx.new_page()
    other.goto(APP + PATH)
    other.wait_for_function("window.ready === true")
    ctx.unroute(DOWN)
    assert page.evaluate("typeof navigator.locks.request") == "function"
    for tab in (page, other):   # started first and read after, because evaluate waits for a Promise that it is given
        tab.evaluate("void (window.flushing = store.outbox.flush())")
    sent = sorted([page.evaluate("window.flushing")["sent"], other.evaluate("window.flushing")["sent"]])
    doc = root.get(f"/ns/{ns}/docs/notes/notes/shop").json()
    assert doc["body"] == {"n": 1}
    assert page.evaluate("store.outbox.pending().length") == 0
    assert sent == [0, 1] and doc["version"] == 1


def test_a_revoked_token_is_not_called_offline(root, context):
    """A reply with no CORS header rejects as a TypeError in a browser, which is what an outage looks like. Node has no CORS, so only a browser can test this."""
    ns = f"{PROVIDER}/outbox/i-{uuid.uuid4().hex[:8]}"
    assert init_ns(root, ns, MANIFEST).status_code == 200
    g = root.post("/grants", json={"ns": ns, "principal": {"kind": "human", "name": "phone"}, "rights": ["write"], "origins": [APP]}).json()
    page = open_app(context(), path=PATH)
    page.evaluate("cs => localStorage.setItem('ds', cs)", g["connection_string"])
    page.reload()
    page.wait_for_function("window.ready === true")
    assert page.evaluate("store.offline") is False
    assert root.delete(f"/grants/{g['id']}").status_code == 200
    page.reload()
    page.wait_for_function("window.ready === true")
    assert page.evaluate("window.store === null"), "a revoked token must not read as an outage"
    assert page.evaluate("window.bootError")


class BadGateway(http.server.BaseHTTPRequestHandler):
    """A stand-in for a proxy whose store is down: a 502 with no CORS header, as examples/proxy/Caddyfile would send. It is not Caddy."""

    def answer(self):
        self.send_response(502)
        self.send_header("Content-Length", "0")
        self.end_headers()

    do_GET = do_POST = do_PUT = do_PATCH = do_OPTIONS = answer

    def log_message(self, *a):
        pass


def test_a_cross_origin_502_with_no_cors_header_reads_as_a_store_that_is_down(context):
    socketserver.TCPServer.allow_reuse_address = True
    proxy = socketserver.ThreadingTCPServer(("127.0.0.1", 18793), BadGateway)
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        page = open_app(context(), path=PATH)
        answer = page.evaluate("""async () => {
            const s = new Store(Store.parse('ds://t@localhost:18793/home/outbox/main')).useKeys({}, { vault: 'v', plain: ['notes'] });
            return s.docs('notes').update('notes/shop', { n: 1 }, { offline: 'queue' });
        }""")
        assert answer["queued"] is True
    finally:
        proxy.shutdown()
        proxy.server_close()
