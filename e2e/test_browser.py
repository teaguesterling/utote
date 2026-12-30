"""S3 acceptance, in real browsers: cross-origin use, invites, revocation, and the attacks a browser makes possible."""
import re
import httpx, pytest
from conftest import ADMIN, APP, BASE, EVIL, HOST, open_app, RELAY

K = "checks/2026-11-02"


def grant(root, ns, rights, origins, kind="human", name="phone"):
    r = root.post("/grants", json={"ns": ns, "principal": {"kind": kind, "name": name}, "rights": rights, "origins": origins})
    assert r.status_code == 200, r.text
    return r.json()


def connect(page, cs):
    page.evaluate("async cs => { window.store = await Store.connect(cs); window.db = shim(store); }", cs)


def attempt(page, code):
    """Run async code in the page. Returns its value, or the error's code and name."""
    return page.evaluate("""async code => {
        try { return { ok: await (new Function('return (async () => {' + code + '})()'))() }; }
        catch (e) { return { failed: true, code: e.code ?? null, status: e.status ?? null, name: e.name }; }
    }""", code)


def doc(root, ns, key=K):
    return root.get(f"/ns/{ns}/docs/checks/{key}")


# --- the ordinary path, across origins ---

def test_cross_origin_page_reads_and_writes(root, ns, context):
    """Preflight must really admit Authorization, Content-Type and If-Version, in the browser that enforces it."""
    page = open_app(context())
    connect(page, grant(root, ns, ["write"], [APP])["connection_string"])
    assert attempt(page, f"return await store.docs('checks').set('{K}', {{items: {{milk: true}}}});")["ok"] == 1
    assert attempt(page, f"return await store.docs('checks').update('{K}', {{items: {{eggs: true}}}});")["ok"] == 2
    assert attempt(page, f"return (await store.docs('checks').get('{K}')).data().items;")["ok"] == {"milk": True, "eggs": True}


def test_two_browsers_converge(root, ns, context):
    a, b = open_app(context()), open_app(context())
    connect(a, grant(root, ns, ["write"], [APP], name="a")["connection_string"])
    connect(b, grant(root, ns, ["write"], [APP], name="b")["connection_string"])
    b.evaluate(f"""() => {{ window.seen = []; store.docs('checks').subscribe('{K}', s => seen.push(s.exists ? s.data() : null), {{intervalMs: 100}}); }}""")
    b.wait_for_function("seen.length === 1")
    attempt(a, f"await store.docs('checks').set('{K}', {{n: 1}});")
    b.wait_for_function("seen.some(s => s && s.n === 1)")


def test_stale_write_is_refused_between_browsers(root, ns, context):
    a, b = open_app(context()), open_app(context())
    connect(a, grant(root, ns, ["write"], [APP], name="a")["connection_string"])
    connect(b, grant(root, ns, ["write"], [APP], name="b")["connection_string"])
    attempt(a, f"await db.doc('{K}').set({{who: 'first'}});")
    attempt(b, f"await db.doc('{K}').get();")
    attempt(a, f"await db.doc('{K}').set({{who: 'a'}});")
    assert attempt(b, f"await db.doc('{K}').set({{who: 'b'}});")["code"] == "conflict"
    assert doc(root, ns).json()["body"] == {"who": "a"}


@pytest.mark.capability("blobs")
def test_page_can_read_etag_and_blob_bytes(root, ns, context):
    page = open_app(context())
    connect(page, grant(root, ns, ["write"], [APP])["connection_string"])
    result = attempt(page, """
        await store.blobs.put('pics/a.png', new Blob([new Uint8Array([1,2,3])], {type: 'image/png'}));
        const r = await store.raw('GET', store.nsPath('/blobs/pics/a.png'));
        return { etag: r.headers.get('etag'), bytes: (await r.arrayBuffer()).byteLength };""")["ok"]
    assert result["bytes"] == 3 and result["etag"]


# --- invites: S3's acceptance ---

def invite(root, ns, rights=("read",), ret=APP + "/app.html"):
    r = root.post("/invites", json={"ns": ns, "rights": list(rights), "max_uses": 1, "return": ret})
    assert r.status_code == 200, r.text
    return r.json()["url"].replace(f"https://{HOST}", BASE)


def accept(page, url):
    """A full store shows its own accept page. A relay's link opens the app page directly, with the code in the fragment (§11)."""
    page.goto(url)
    if not RELAY:
        page.get_by_role("button", name=re.compile("Accept")).click()
        page.wait_for_url(re.compile(re.escape(APP)))
    page.wait_for_function("window.ready === true")


def boot_invited(page):
    """The app must ask its user before it connects to a store named by a link."""
    return page.evaluate(f"""async () => {{
        window.asked = [];
        window.store = await Store.fromLocation(null, {{ confirmInvite: async host => {{ asked.push(host); return true; }} }});
        return store ? {{ ns: store.ns, write: store.can('write'), read: store.can('read') }} : null;
    }}""")


def test_invited_browser_can_read_and_cannot_write(root, ns, context):
    assert root.put(f"/ns/{ns}/docs/checks/{K}", json={"n": 1}).status_code == 200
    page = context().new_page()
    accept(page, invite(root, ns))
    assert boot_invited(page) == {"ns": ns, "write": False, "read": True}
    assert page.evaluate("asked") == [HOST]
    assert "code=" not in page.url, "the code must leave the address bar"
    assert attempt(page, f"return (await store.docs('checks').get('{K}')).data().n;")["ok"] == 1
    refused = attempt(page, f"await store.docs('checks').set('{K}', {{n: 2}});")
    assert refused["status"] == 403 and refused["code"] == "forbidden"
    assert doc(root, ns).json()["body"] == {"n": 1}


@pytest.mark.signin   # a store page: a relay has no /connect, /invite or sign-in pages (§11)
def test_invite_page_names_the_destination_and_rights(root, ns, context):
    page = context().new_page()
    page.goto(invite(root, ns))
    text = page.inner_text("body")
    assert "localhost" in text and ns in text and "read" in text


@pytest.mark.signin   # a store page: a relay has no /connect, /invite or sign-in pages (§11)
def test_a_link_preview_does_not_spend_the_invite(root, ns, context):
    """Chat apps fetch links. Only the button may spend it."""
    url = invite(root, ns)
    for _ in range(3):
        assert httpx.get(url).status_code == 200
    page = context().new_page()
    accept(page, url)
    assert boot_invited(page)["read"] is True


def test_an_invite_works_once(root, ns, context):
    url = invite(root, ns)
    page = context().new_page()
    accept(page, url)
    second = context().new_page()
    if RELAY:   # the link opens the app page, so the app redeems: the first succeeds, the second gets code_used (§7)
        assert boot_invited(page)["read"] is True
        accept(second, url)
        assert attempt(second, "await Store.fromLocation(null, { confirmInvite: async () => true });")["code"] == "code_used"
        return
    second.goto(url)
    assert second.get_by_role("button", name=re.compile("Accept")).count() == 0
    assert "used" in second.inner_text("body").lower()


def test_an_app_that_declines_stays_unconnected(root, ns, context):
    page = context().new_page()
    accept(page, invite(root, ns))
    connected = page.evaluate("async () => (await Store.fromLocation(null, { confirmInvite: async () => false })) !== null")
    assert connected is False
    assert "code=" not in page.url


def test_an_app_with_no_invite_handler_ignores_invites(root, ns, context):
    """A stranger's link must not connect an app that never asked for invites."""
    page = context().new_page()
    accept(page, invite(root, ns))
    assert page.evaluate(f"async () => (await Store.fromLocation('{HOST}')) === null") is True


def test_revocation_applies_mid_session(root, ns, context):
    assert root.put(f"/ns/{ns}/docs/checks/{K}", json={"n": 1}).status_code == 200
    g = grant(root, ns, ["read"], [APP])
    page = open_app(context())
    connect(page, g["connection_string"])
    page.evaluate(f"""() => {{ window.errors = []; store.docs('checks').subscribe('{K}', (s, e) => {{ if (e) errors.push(e.status); }}, {{intervalMs: 100}}); }}""")
    assert attempt(page, f"return (await store.docs('checks').get('{K}')).data().n;")["ok"] == 1
    assert root.delete(f"/grants/{g['id']}").status_code == 200
    page.wait_for_function("errors.length > 0 && errors.includes(401)", timeout=5000)
    assert attempt(page, f"await store.docs('checks').get('{K}');")["status"] == 401


# --- the connect flow ---

def human(context):
    """A browser on the tailnet. tailscale serve adds identity at the proxy, so the page neither sends nor sees the header."""
    ctx = context()
    ctx.route(re.compile(re.escape(BASE)), lambda route: route.continue_(headers={**route.request.headers, **ADMIN}))
    return ctx


def start_connect(page, app_name):
    return page.evaluate(f"() => Store.connectUrl('{HOST}', '{app_name}')")


@pytest.mark.signin   # a store page: a relay has no /connect, /invite or sign-in pages (§11)
def test_connect_flow_end_to_end(root, ns, context):
    ctx = human(context)
    page = open_app(ctx)
    app = ns.split("/")[1]
    page.goto(start_connect(page, app))
    assert "localhost" in page.inner_text("body")
    page.fill("#ns", ns)
    page.get_by_role("button", name=re.compile("Connect")).click()
    page.wait_for_url(re.compile(re.escape(APP)))
    page.wait_for_function("window.ready === true")
    result = page.evaluate(f"async () => {{ window.store = await Store.fromLocation('{HOST}'); return {{ ns: store.ns, write: store.can('write') }}; }}")
    assert result == {"ns": ns, "write": True}
    assert "code=" not in page.url and "ds_state" not in page.url
    assert attempt(page, f"return await store.docs('checks').set('{K}', {{n: 1}});")["ok"] == 1


@pytest.mark.signin   # a store page: a relay has no /connect, /invite or sign-in pages (§11)
def test_connect_flow_creates_a_new_instance(root, ns, context):
    """A new instance has no manifest, so the connect page must run init."""
    app = ns.split("/")[1]
    fresh = f"{ns.rsplit('/', 1)[0]}/newone"
    page = human(context).new_page()
    manifest = {"app": app, "schema": 1, "needs": {"docs": {"checks": {"key": "checks/{monday}", "sealed": False}}}}
    resp = page.request.post(BASE + "/connect/approve", data={"app": app, "ns": fresh, "rights": ["read", "write"], "return": APP + "/app.html", "manifest": manifest}, headers=ADMIN)
    assert resp.status == 200, resp.text()
    assert root.get(f"/ns/{fresh}/manifest").json()["app"] == app


# --- attacks a real browser makes possible ---

def test_stolen_token_is_useless_in_a_hostile_page(root, ns, context):
    """The browser sends Origin, so a page elsewhere cannot use a token it stole."""
    g = grant(root, ns, ["write"], [APP])
    page = open_app(context(), EVIL)
    result = page.evaluate("""async ([base, ns, token, key]) => {
        try { const r = await fetch(`${base}/ns/${ns}/docs/checks/${key}`, { method: 'PUT', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: '{"stolen":true}' });
              return { status: r.status }; } catch (e) { return { blocked: e.name }; }
    }""", [BASE, ns, g["token"], K])
    assert "blocked" in result or result["status"] == 403, result
    assert doc(root, ns).status_code == 404, "the write must not land"


def test_simple_request_from_a_hostile_page_has_no_effect(root, ns, context):
    """A simple request skips preflight, and CORS only hides its reply. The server must refuse first."""
    g = grant(root, ns, ["write"], [APP])
    page = open_app(context(), EVIL)
    page.evaluate("""async ([base, ns, token, key]) => {
        await fetch(`${base}/ns/${ns}/docs/checks/${key}?token=${token}`, { method: 'POST', mode: 'no-cors', body: '{}' }).catch(() => null);
    }""", [BASE, ns, g["token"], K])
    assert doc(root, ns).status_code == 404


def test_hostile_page_cannot_use_a_signed_in_browser_to_connect(root, ns, context):
    """This is the hole any-origin CORS would have opened. The browser is on the tailnet, and the proxy would add identity."""
    app = ns.split("/")[1]
    page = open_app(human(context), EVIL)
    result = page.evaluate("""async ([base, body]) => {
        try { const r = await fetch(base + '/connect/approve', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body });
              return { status: r.status, text: await r.text() }; } catch (e) { return { blocked: e.name }; }
    }""", [BASE, f'{{"app":"{app}","ns":"{ns}","rights":["admin"],"return":"{EVIL}/app.html"}}'])
    assert "blocked" in result or result["status"] == 403, result


def test_hostile_form_post_cannot_approve_a_connect(root, ns, context):
    """A form post is a simple request with a navigation, so CORS plays no part. Fetch metadata must refuse it."""
    ctx = human(context)
    page = open_app(ctx, EVIL)
    app = ns.split("/")[1]
    with page.expect_navigation():
        page.evaluate("""([base, app, ns]) => {
            const f = document.createElement('form');
            f.method = 'POST'; f.enctype = 'text/plain'; f.action = base + '/connect/approve';
            const i = document.createElement('input');
            i.name = JSON.stringify({ app, ns, rights: ['admin'], return: 'https://evil.example/', x: '' }).slice(0, -2) + '"';
            i.value = '"}';
            f.append(i); document.body.append(f); f.submit();
        }""", [BASE, app, ns])
    assert "#code=" not in page.url and "redirect" not in page.content()


@pytest.mark.signin   # a store page: a relay has no /connect, /invite or sign-in pages (§11)
def test_connect_page_cannot_be_framed(root, ns, context, browser):
    """A hidden frame could trick a click on the connect button."""
    ctx = human(context)
    page = open_app(ctx, EVIL)
    policies = []
    page.on("response", lambda r: policies.append(r.headers.get("content-security-policy", "")) if "/connect" in r.url else None)
    page.evaluate("""base => new Promise(done => {
        const f = document.createElement('iframe'); f.id = 'victim';
        f.src = base + '/connect?app=a&return=' + encodeURIComponent('http://localhost/x');
        f.onload = done; setTimeout(done, 2000); document.body.append(f);
    })""", BASE)
    assert policies and all("frame-ancestors 'none'" in p for p in policies), policies
    if browser.browser_type.name == "chromium":   # Playwright hangs inspecting a blocked frame in Firefox, so there this test checks the header
        assert page.frame_locator("#victim").get_by_role("button").count() == 0


@pytest.mark.capability("blobs")
def test_blob_opened_directly_does_not_run(root, ns, context):
    """A signed-in user opens a hostile SVG. It must not run script on the provider's origin."""
    g = grant(root, ns, ["write"], [], kind="device")
    assert httpx.put(f"{BASE}/ns/{ns}/blobs/pics/x.svg", content=b"<svg xmlns='http://www.w3.org/2000/svg' onload='window.pwned=1'/>",
                     headers={"Authorization": f"Bearer {g['token']}", "Content-Type": "image/svg+xml"}).status_code == 200
    ctx = context(extra_http_headers={"Authorization": f"Bearer {g['token']}"})
    page = ctx.new_page()
    try:
        page.goto(f"{BASE}/ns/{ns}/blobs/pics/x.svg")
    except Exception:
        return  # a download aborts the navigation, which is the desired result
    assert page.evaluate("window.pwned") is None


@pytest.mark.signin   # a store page: a relay has no /connect, /invite or sign-in pages (§11)
def test_token_never_reaches_a_url_in_either_flow(root, ns, context):
    page = context().new_page()
    urls = []
    page.on("request", lambda r: urls.append(r.url))
    accept(page, invite(root, ns))
    boot_invited(page)
    token = page.evaluate("store.token")
    assert token.startswith("ds_")
    assert not any(token in u for u in urls), "a token appeared in a URL"
