"""Key-bound tokens in real browsers: the adapter keeps a key that cannot be exported in IndexedDB, and signs every request with it.
A copy of the token from localStorage opens nothing. The person's steps do not change."""
import base64, hashlib, re, uuid
from urllib.parse import parse_qs, urlsplit
import httpx, pytest
from conftest import APP, BASE, HOST, PROVIDER, RELAY, open_app, init_ns
from test_browser import attempt, grant, human, invite, accept, boot_invited, start_connect
from test_outbox_browser import MANIFEST as OUTBOX_MANIFEST, PATH as OUTBOX_PATH, QUEUE, DOWN

K = "checks/2026-11-02"
PROOF_START = base64.urlsafe_b64encode(b'{"typ":"dpop+jwt"').decode().rstrip("=")[:20]   # the first bytes of every proof this adapter signs

# The ds-keys records, without the keys: [[name, {base, ns, pair}]]. The same open as the adapter's, so this never makes an empty database.
KEYS = """async () => {
    const db = await new Promise((ok, no) => { const o = indexedDB.open('ds-keys', 1); o.onupgradeneeded = () => o.result.createObjectStore('keys'); o.onsuccess = () => ok(o.result); o.onerror = () => no(o.error); });
    const rows = await new Promise((ok, no) => {
        const tx = db.transaction('keys'), os = tx.objectStore('keys'), names = os.getAllKeys(), values = os.getAll();
        tx.oncomplete = () => ok(names.result.map((n, i) => [n, { base: values.result[i]?.base ?? null, ns: values.result[i]?.ns ?? null,
            pair: !!(values.result[i]?.keyPair?.privateKey ?? values.result[i]?.privateKey) }]));
        tx.onerror = () => no(tx.error);
    });
    db.close();
    return rows;
}"""
# The stored record for a name, as a JS expression that the code after it can use as `rec`.
RECORD = """const db = await new Promise((ok, no) => { const o = indexedDB.open('ds-keys', 1); o.onsuccess = () => ok(o.result); o.onerror = () => no(o.error); });
    const rec = await new Promise(ok => { const r = db.transaction('keys').objectStore('keys').get(NAME); r.onsuccess = () => ok(r.result); });
    db.close();"""


def ath(token):
    return base64.urlsafe_b64encode(hashlib.sha256(token.encode()).digest()).decode().rstrip("=")


def boot(page, **options):
    """The app's own boot call. Records any prompt, so a test can show there was none."""
    return page.evaluate(f"""async () => {{
        window.prompts = window.prompts ?? [];
        window.store = await Store.fromLocation('{HOST}', {{ confirmInvite: async h => {{ prompts.push(h); return false; }} }});
        return store ? store.ns : null;
    }}""")


def approve(page, url, ns):
    page.goto(url)
    page.fill("#ns", ns)
    page.get_by_role("button", name=re.compile("Connect")).click()
    page.wait_for_url(re.compile(re.escape(APP)))
    page.wait_for_function("window.ready === true")


def connect_flow(page, ns):
    """Boot with no connection, start the flow, approve it at the store, and come back. Returns the /connect URL.
    On the relay target there is no /connect page (§11): the device joins by a relay invite link, the way a tote device does, and the
    adapter redeems it with a DPoP proof (§7). The result is the same: a saved, key-bound connection. Returns the link."""
    assert boot(page) is None
    if RELAY:
        with httpx.Client(base_url=BASE, headers={"Authorization": "Bearer root"}) as admin:
            r = admin.post("/invites", json={"ns": ns, "rights": ["read", "write"], "return": APP + "/app.html"})
        assert r.status_code == 200, r.text
        link = r.json()["url"]
        page.goto(link)
        page.wait_for_function("window.ready === true")
        joined = page.evaluate("async () => { const s = await Store.fromLocation(null, { confirmInvite: async () => true }); return s ? s.ns : null; }")
        assert joined == ns
        return link
    url = start_connect(page, ns.split("/")[1])
    approve(page, url, ns)
    return url


def token_of(page):
    return page.evaluate("localStorage.getItem('ds')").split("://")[1].split("@")[0]


def whoami(page):
    return attempt(page, "return await store.req('GET', '/whoami');")["ok"]


def plain_fetch(page, token, scheme="Bearer"):
    return page.evaluate("""async ([base, token, scheme]) => {
        const r = await fetch(base + '/whoami', { headers: { Authorization: `${scheme} ${token}` } });
        return { status: r.status, error: (await r.json()).error };
    }""", [BASE, token, scheme])


def test_a_connect_makes_a_bound_grant_and_a_copied_token_is_refused(root, ns, context):
    page = open_app(human(context))
    url = connect_flow(page, ns)
    assert boot(page) == ns
    assert whoami(page)["bound"] is True
    token = token_of(page)
    assert plain_fetch(page, token) == {"status": 401, "error": "dpop_required"}
    if RELAY:   # a relay link carries no dpop_jkt: the proof at redeem binds the grant (§7), and bound and 401 above show it
        return
    # The code was tied to the key at the start of the flow, and the key is the one now kept for this token.
    jkt = parse_qs(urlsplit(url).query)["dpop_jkt"][0]
    kept = page.evaluate(f"""async () => {{ const NAME = '{ath(token)}'; {RECORD}
        const {{ thumbprintOf }} = await import('/adapter.js');
        return thumbprintOf(rec.keyPair.publicKey); }}""")
    assert kept == jkt and len(jkt) == 43


def test_the_private_key_cannot_be_exported(root, ns, context):
    page = open_app(human(context))
    connect_flow(page, ns)
    assert boot(page) == ns
    result = page.evaluate(f"""async () => {{ const NAME = '{ath(token_of(page))}'; {RECORD}
        try {{ await crypto.subtle.exportKey('jwk', rec.keyPair.privateKey); return 'exported'; }}
        catch (e) {{ return {{ threw: e.name, extractable: rec.keyPair.privateKey.extractable }}; }} }}""")
    assert result == {"threw": "InvalidAccessError", "extractable": False}


def test_a_reload_connects_with_no_prompt(root, ns, context):
    page = open_app(human(context))
    dialogs = []
    page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    connect_flow(page, ns)
    assert boot(page) == ns
    page.reload()
    page.wait_for_function("window.ready === true")
    assert boot(page) == ns
    assert whoami(page)["bound"] is True
    assert attempt(page, f"return await store.docs('checks').set('{K}', {{n: 1}});")["ok"] == 1
    assert page.evaluate("prompts") == [] and dialogs == []


def test_forget_removes_the_string_and_the_key(root, ns, context):
    page = open_app(human(context))
    connect_flow(page, ns)
    assert boot(page) == ns
    name = ath(token_of(page))
    assert name in [n for n, _ in page.evaluate(KEYS)]
    gone_at_once = page.evaluate("async () => { const done = Store.forget(); const gone = localStorage.getItem('ds') === null; await done; return gone; }")
    assert gone_at_once is True, "the string goes before the first await"
    assert [n for n, _ in page.evaluate(KEYS) if n != "pending"] == []


@pytest.mark.signin   # runs the /connect page itself (§11: a relay has none)
def test_an_offline_write_is_sent_later_with_a_fresh_proof(root, context):
    ns = f"{PROVIDER}/outbox/i-{uuid.uuid4().hex[:8]}"
    assert init_ns(root, ns, OUTBOX_MANIFEST).status_code == 200
    page = open_app(human(context), path=OUTBOX_PATH)
    assert page.evaluate("store") is None
    approve(page, page.evaluate(f"() => Store.connectUrl('{HOST}', 'outbox')"), ns)
    assert page.evaluate("store && store.ns") == ns, page.evaluate("window.bootError ?? ''")
    assert whoami(page)["bound"] is True
    page.evaluate("store.docs('notes').set('notes/seed', { seed: true })")   # the manifest answers, so the device knows notes is plain
    heard = []
    page.route(DOWN, lambda route: (heard.append(route.request.url), route.abort()))
    assert page.evaluate(QUEUE, ["notes", "notes/shop", {"milk": True}])["queued"] is True and heard
    page.reload()
    page.wait_for_function("window.ready === true")
    assert page.evaluate("store.offline") is True, page.evaluate("window.bootError ?? ''")
    page.unroute(DOWN)
    proofs = []
    page.on("request", lambda r: proofs.append(r.headers.get("dpop")) if r.method == "PATCH" else None)
    assert page.evaluate("store.outbox.flush()") == {"sent": 1, "failed": 0, "remaining": 0}
    assert len(proofs) == 1 and proofs[0] and proofs[0].startswith(PROOF_START)
    assert root.get(f"/ns/{ns}/docs/notes/notes/shop").json()["body"] == {"milk": True}


def test_a_pasted_bearer_string_beside_a_bound_connection_works(root, ns, context):
    page = open_app(human(context))
    connect_flow(page, ns)
    assert boot(page) == ns
    pasted = grant(root, ns, ["write"], [APP], kind="device", name="pasted")["connection_string"]
    result = page.evaluate("""async cs => { const other = await Store.connect(cs);
        return { bound: (await other.req('GET', '/whoami')).bound, wrote: await other.docs('checks').set('checks/2026-11-09', { n: 1 }) }; }""", pasted)
    assert result == {"bound": False, "wrote": 1}
    assert attempt(page, f"return await store.docs('checks').set('{K}', {{n: 1}});")["ok"] == 1


def test_an_invite_link_makes_a_bound_grant(root, ns, context):
    page = context().new_page()
    accept(page, invite(root, ns))
    assert boot_invited(page) == {"ns": ns, "write": False, "read": True}
    assert whoami(page)["bound"] is True
    assert plain_fetch(page, token_of(page)) == {"status": 401, "error": "dpop_required"}
    assert ath(token_of(page)) in [n for n, _ in page.evaluate(KEYS)]


@pytest.mark.skipif(RELAY, reason="a relay needs a DPoP proof on every redeem (§7 :355, owner 2026-11-11), so it has no bearer fallback")
def test_blocked_indexeddb_falls_back_to_a_bearer_grant_that_survives_reload(root, ns, context):
    ctx = human(context)
    ctx.add_init_script("Object.defineProperty(IDBFactory.prototype, 'open', { value() { throw new DOMException('blocked', 'SecurityError'); } });")
    page = open_app(ctx)
    url = connect_flow(page, ns)
    assert "dpop_jkt" not in url, "with no place to keep a key, the code is not tied to one"
    assert boot(page) == ns
    assert whoami(page)["bound"] is False
    page.reload()
    page.wait_for_function("window.ready === true")
    assert boot(page) == ns
    assert attempt(page, f"return await store.docs('checks').set('{K}', {{n: 1}});")["ok"] == 1


@pytest.mark.signin   # runs the /connect page itself (§11: a relay has none)
def test_a_second_connect_flow_wins_and_leaves_nothing_half_written(root, ns, context):
    page = open_app(human(context))
    assert boot(page) is None
    app = ns.split("/")[1]
    first, second = start_connect(page, app), start_connect(page, app)
    approve(page, first, ns)
    first_code = re.search(r"#code=([^&]+)", page.url).group(1)
    assert boot(page) is None, "the first flow's state was replaced, so its code is dropped unread"
    assert page.evaluate("localStorage.getItem('ds')") is None
    approve(page, second, ns)
    assert boot(page) == ns
    assert whoami(page)["bound"] is True
    names = sorted(n for n, _ in page.evaluate(KEYS))
    assert names == sorted(["pending", ath(token_of(page))]), names
    late = page.evaluate("""async ([base, code]) => { const r = await fetch(base + '/connect/redeem', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code }) });
        return { status: r.status, error: (await r.json()).error }; }""", [BASE, first_code])
    assert late["status"] in (401, 410) and late["error"] in ("dpop_required", "code_used"), late


@pytest.mark.signin   # runs the /connect page itself (§11: a relay has none)
def test_a_connect_that_replaces_a_connection_deletes_the_old_key(root, ns, context):
    """The replaced token stays valid for up to 90 days. Its key must not stay behind on the device to open it."""
    page = open_app(human(context))
    connect_flow(page, ns)
    assert boot(page) == ns
    old = ath(token_of(page))
    approve(page, start_connect(page, ns.split("/")[1]), ns)
    assert boot(page) == ns
    new = ath(token_of(page))
    assert new != old
    names = sorted(n for n, _ in page.evaluate(KEYS))
    assert names == sorted(["pending", new]), names


def test_no_key_or_proof_reaches_web_storage_or_a_request_body(root, ns, context):
    page = open_app(human(context))
    bodies, proofs = [], []
    page.on("request", lambda r: (bodies.append(r.post_data or ""), proofs.append(r.headers.get("dpop"))))
    connect_flow(page, ns)
    assert boot(page) == ns
    attempt(page, f"await store.docs('checks').set('{K}', {{n: 1}}); await store.docs('checks').get('{K}');")
    proofs = [p for p in proofs if p]
    assert len(proofs) >= 3, "the redeem and each request carry a proof"
    stored = page.evaluate("[...Object.values(localStorage), ...Object.values(sessionStorage)].join('\\n')")
    for where, text in (("web storage", stored), ("a request body", "\n".join(bodies))):
        assert not re.search(r'"d"\s*:\s*"', text), f"a private JWK member is in {where}"
        assert PROOF_START not in text, f"a proof is in {where}"
        assert not any(p in text for p in proofs), f"a proof is in {where}"
