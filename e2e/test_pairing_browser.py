"""Accounts in the ring form (v2), in real browsers: rekey, what a device keeps, pairing by a link, and a household (spec 2026-12-21-rekey-and-pairing).
Each phone is a browser profile with its own storage. IndexedDB, WebCrypto and Web Locks are the browser's, where the node tests have stand-ins.
Every test ends with a look at all that left the pages: no request, no console line and no Web Storage may have a secret, a code or a key."""
import base64, json, re
from urllib.parse import parse_qs, quote, quote_plus, unquote, unquote_plus
import pytest
import conftest
from conftest import APP, HOST, RELAY, open_app, relay_kept
from test_browser import attempt, grant, human
from test_dpop_browser import approve as approve_connect, whoami
from test_share_browser import ok
from test_unlock_browser import COLLECTIONS, chromium, make_ns, page_for   # chromium is a fixture

PASSWORD, NEW, HERS = "correct horse battery staple", "a brand new password 2026", "her own long password"
UNLOCK = "const reasons = [], ui = { askSecret: async ({ reason }) => { reasons.push(reason); return window.creds; } };" + COLLECTIONS
CODE = r"^DSD(-[0-9A-HJKMNP-TV-Z]{4}){3}$"
# Every key and secret of the account that the page has unlocked: the private key, the root key, each collection key, the Secret Keys and the roster key.
LOOT = """const me = U.held(store), { readRing } = await import('/ring.js'), { data } = await readRing(me.ring.ks, me.account, me.v2);
    return [(await crypto.subtle.exportKey('jwk', me.privateKey)).d, me.v2.root, ...data.sk.map(e => e.sk), ...(data.roster?.key ? [data.roster.key] : []), ...Object.values(data.keys).flatMap(e => Object.values(e.all))];"""


def plain(text):
    """The text as it is, and as it reads once its percent, form and JSON quoting is undone, in any order and more than once."""
    undo = (unquote, unquote_plus, lambda t: re.sub(r"\\(?:u([0-9a-fA-F]{4})|(.))", lambda m: chr(int(m[1], 16)) if m[1] else m[2], t))
    seen = new = {text}
    for _ in range(6):
        new = {u(t) for t in new for u in undo} - seen
        seen = seen | new
    return seen


class Watch:
    """All that the pages send, print and store, and the secrets that may be in none of it."""
    def __init__(self):
        self.sent, self.printed, self.pages, self.secrets = [], [], [], {PASSWORD, NEW, HERS}
        self.codes = set()   # invites: the page has to send one, but a relay keeps only its hash

    def page(self, page):
        self.pages.append(page)
        page.on("request", lambda r: self.sent.append((f"{r.method} {r.url.split('?')[0].split('#')[0]}", r.url, json.dumps(r.headers), r.post_data or "")))
        page.on("console", lambda m: self.printed.append(m.text))
        page.on("pageerror", lambda e: self.printed.append(str(e)))
        return page

    def add(self, *texts):
        assert all(isinstance(t, str) and len(t) > 7 for t in texts), "that is no secret"
        self.secrets.update(texts)

    def loot(self, *pages):
        for page in pages:
            self.add(*ok(page, LOOT))

    def link(self, link):
        """A pairing link: the whole fragment, and the pairing secret in it."""
        fragment = link.split("#")[1]
        data = json.loads(base64.urlsafe_b64decode(fragment.removeprefix("ds-pair.") + "==="))
        self.add(fragment, data["secret"])
        if data.get("invite"):
            self.codes.add(data["invite"])

    def forms(self):
        for text in self.secrets:
            yield text
            if re.fullmatch(r"[A-Za-z0-9+/_-]{43}=?", text):   # 32 bytes: in each usual spelling
                raw = base64.urlsafe_b64decode(text.rstrip("=").replace("+", "-").replace("/", "_") + "=")
                yield from (base64.b64encode(raw).decode().rstrip("="), base64.urlsafe_b64encode(raw).decode().rstrip("="), raw.hex())
            elif text.startswith("DS"):
                yield text.replace("-", "")

    def check(self, relay=RELAY):
        forms = list(self.forms())
        says = lambda text, secrets=forms: any(f in t for t in plain(text) for f in secrets)
        assert len(self.secrets) > 6 and any("authorization" in headers.lower() and body for _, _, headers, body in self.sent), "nothing was watched, so the next lines prove nothing"
        for name, *parts in self.sent:
            assert not any(says(part) for part in parts), f"a secret is in the request {name}"
        assert not any(says(line) for line in self.printed), "a secret is in the console"
        for page in self.pages:
            for area in ("localStorage", "sessionStorage"):
                text = page.evaluate(f"JSON.stringify(Object.entries({area}))")
                assert not says(text), f"a secret is in {area}"
        if relay:
            kept = relay_kept()
            assert "INSERT INTO `docs`" in kept["rows"] and "ring/" in kept["rows"] and "Development Server" in kept["log"], "nothing of the relay was read, so the next line proves nothing"
            for where, text in kept.items():
                assert not says(text, [*forms, *self.codes]), f"a secret or an invite is in the relay's {where}"


@pytest.fixture
def watch():
    w = Watch()
    yield w
    w.check()


class StoredPage:
    """A page that keeps one text in Web Storage, for the test of the check itself."""
    def __init__(self, text):
        self.text = text

    def evaluate(self, js):
        return json.dumps([["k", self.text]], separators=(",", ":"))


KEY = base64.b64encode(bytes([251, 255, 190] * 10 + [251, 239])).decode()   # 32 bytes whose base64 has both + and /, and a =
PLANTS = {
    "as it is": lambda t: t,
    "percent": lambda t: quote(t, safe=""),
    "form, with a plus for a space": lambda t: quote_plus(t),
    "percent, in small letters": lambda t: re.sub("%..", lambda m: m[0].lower(), quote(t, safe="")),
    "percent, twice": lambda t: quote(quote(t, safe=""), safe=""),
    "JSON, with each character escaped": lambda t: "".join(f"\\u{ord(c):04x}" for c in t),
    "JSON, with a slash escaped, in a URL": lambda t: quote(t.replace("/", "\\/"), safe=""),
    "JSON in JSON": lambda t: json.dumps(json.dumps({"p": t.replace("/", "\\/")})),
}
SPELLED = {"the password": PASSWORD, "a key": KEY, "a key, with no padding": KEY.rstrip("="), "a key in base64url": KEY.replace("+", "-").replace("/", "_"), "a key in base64url, with no padding": KEY.replace("+", "-").replace("/", "_").rstrip("=")}


def checked(url="http://store/", headers="", body="", printed="", kept="nothing"):
    """The verdict of the check on one request, one console line and one Web Storage value."""
    w = Watch()
    w.add(KEY, "DS1-ABCD-EFGH-JKMN", "DSD-ABCD-EFGH-JKMN", "a pairing secret")
    w.sent = [("PUT /docs", "http://store/docs?after=%20", '{"authorization": "DPoP abc"}', '{"sealed": 1}'), ("GET /", url, headers, body)]
    w.printed, w.pages = [printed], [StoredPage(kept)]
    w.check(relay=False)


@pytest.mark.parametrize("secret", SPELLED)
@pytest.mark.parametrize("how", PLANTS)
def test_the_check_finds_a_secret_in_each_spelling(how, secret):
    text = PLANTS[how](SPELLED[secret])
    checked()   # with no secret in it the same check passes
    for place in ({"url": f"http://store/?q={text}"}, {"headers": json.dumps({"x-note": text})}, {"body": f"a=b&p={text}"}, {"printed": f"it is {text}"}, {"kept": text}):
        with pytest.raises(AssertionError, match="a secret is in"):
            checked(**place)


@pytest.fixture
def served(monkeypatch):
    """What the app's own server gets: each request line with its headers. A fragment must not be in it."""
    lines = []
    monkeypatch.setattr(conftest.Static, "log_message", lambda self, *a: lines.append(f"{self.requestline}\n{self.headers}"))
    return lines


def connect(page, cs):
    page.evaluate("async cs => { window.store = await Store.connect(window.cs = cs); }", cs)


def phone(watch, context, root=None, ns=None, late=False):
    """A new browser profile on the test page. With `ns` it has a grant of its own. `late`: its clock can be moved, in ms, with window.skew."""
    ctx = context()
    if late:
        ctx.add_init_script("{ const now = Date.now; Date.now = () => now() + (window.skew ?? 0); }")   # before unlock.js reads Date.now
    page = watch.page(open_app(ctx, path="/unlock.html"))
    if ns:
        connect(page, grant(root, ns, ["write"], [APP])["connection_string"])
    return page


def set_up(page, watch, password=PASSWORD, collections="{ weeks: { clear: ['monday'] } }"):
    creds = ok(page, f"const r = await U.setUp(store, {{ collections: {collections}, password: {json.dumps(password)} }});"
                     f"return window.creds = {{ account: r.account, password: {json.dumps(password)}, secretKey: r.kit.secretKey }};")
    assert ok(page, "return U.held(store).v2 !== null;"), "a new account is not in the ring form"
    return creds


def reload(page, creds):
    """The person closes the app and opens it again: the keys in memory are gone. A connection that the page keeps is opened from there."""
    cs = page.evaluate("window.cs")
    page.reload()
    page.wait_for_function("window.ready === true")
    if page.evaluate("localStorage.getItem('ds') !== null"):
        page.evaluate("async () => { window.store = await Store.fromLocation(); window.cs = localStorage.getItem('ds'); }")
    else:
        connect(page, cs)
    page.evaluate("creds => { window.creds = creds; }", creds)


def unlock(page, options=""):
    return ok(page, f"{UNLOCK} const r = await U.unlock(store, {{ collections, ui{options} }}); await U.__test.finishing; return {{ ...r, reasons }};")


def write(page, day, dinner):
    assert ok(page, f"await store.docs('weeks').set('weeks/{day}', {{ monday: '{day}', dinner: {json.dumps(dinner)} }}); return 1;") == 1


def dinner(page, day="2026-11-09"):
    return ok(page, f"return (await store.docs('weeks').get('weeks/{day}')).data().dinner;")


def show(page, watch, kind, invite=""):
    r = ok(page, f"return await U.startPairing(store, {{ appUrl: {json.dumps(APP + '/unlock.html')}, kind: {json.dumps(kind)}, invite: {json.dumps(invite)} }});")
    watch.link(r["link"])
    return r


def shown(page):
    page.wait_for_function("document.getElementById('shown').textContent !== ''")
    return page.inner_text("#shown")


def paste(page, text):
    page.fill("#link", text)
    page.click("#pairing button")
    return shown(page)


QUESTION = f"Connect to the store at {HOST}?"


def answers(page, yes):
    """The person's answer to each question that the page asks. Returns the list of the questions, as they come."""
    asked = []
    page.on("dialog", lambda d: (asked.append(d.message), d.accept() if yes else d.dismiss()))
    return asked


def approve(page, watch, code, collections=None):
    """The person compares the code on both screens, and says yes to what the page shows. Returns the entry."""
    waiting = ok(page, "return await U.pendingPairings(store);")
    assert [r["code"] for r in waiting] == [code], "both screens show the same code"
    assert re.match(CODE, code), code
    watch.add(code)
    [r] = waiting
    options = {"code": r["code"], "version": r["version"], **({"collections": collections} if collections else {})}
    if r.get("listed"):
        options["again"] = {"account": r["account"], "collections": [c["name"] for c in r["listed"]], "newKey": r["newKey"]}
    assert ok(page, f"return await U.approvePairing(store, {json.dumps(r['id'])}, {json.dumps(options)});") == {"code": code}
    return r


def finish(page, password=None):
    typed = f"password: {json.dumps(password)}, " if password else ""
    return ok(page, f"{COLLECTIONS} const r = await U.finishPairing(store, {{ {typed}collections }}); await U.__test.finishing; return r;")


def kept(page):
    """What a pairing left on this phone: the ids of its secrets, and its note in the store of the devices."""
    return ok(page, """const keys = (db, store) => new Promise((done, fail) => { const open = indexedDB.open(db, 1);
        open.onupgradeneeded = () => open.result.createObjectStore(store);
        open.onerror = () => fail(open.error);
        open.onsuccess = () => { const all = open.result.transaction(store).objectStore(store).getAllKeys(); all.onsuccess = () => { open.result.close(); done(all.result); }; }; });
      return { secrets: (await keys('ds-pair', 'secrets')).length, notes: (await keys('ds-unlock', 'devices')).filter(k => k.startsWith('pairing|')).length };""")


NOTHING = {"secrets": 0, "notes": 0}


def invited(root, ns, rights=("write",)):
    """The code for the store that a page can redeem by itself. A relay's invite is that code (CONTRACT §11). On a full store a person accepts
    the invite on the store's own page first, and gets the code there (§6). The test says yes in that person's place."""
    r = root.post("/invites", json={"ns": ns, "rights": list(rights), "max_uses": 1, "return": APP + "/unlock.html"})
    assert r.status_code == 200, r.text
    if RELAY:
        return r.json()["code"]
    r = root.post(f"/invites/{r.json()['code']}/redeem", json={"principal": {"kind": "human", "name": "second phone"}})
    assert r.status_code == 200, r.text
    return parse_qs(r.json()["redirect"].split("#")[1])["code"][0]


# --- One phone ---

def test_a_new_account_survives_reloads_and_a_rekey(root, context, watch):
    page = phone(watch, context, root, make_ns(root))
    creds = set_up(page, watch)
    write(page, "2026-11-09", "marker-soup")
    # The device's own seal: the next unlock asks for the password alone, so a wrong Secret Key does no harm.
    reload(page, {**creds, "secretKey": "not read"})
    assert unlock(page) == {"account": creds["account"], "method": "approved", "reasons": ["approved"]}
    assert dinner(page) == "marker-soup"
    # A kept copy: no question at all.
    ok(page, "await U.keepOnDevice(store); return 1;")
    reload(page, creds)
    assert unlock(page) == {"account": creds["account"], "method": "device", "reasons": []}
    watch.loot(page)

    done = ok(page, f"""let shown; const r = await U.rekey(store, {{ password: {json.dumps(PASSWORD)}, newPassword: {json.dumps(NEW)}, confirmKit: async kit => {{ shown = kit; return true; }} }});
        await U.__test.finishing; return {{ inForce: r.inForce, kit: r.kit, same: shown.secretKey === r.kit.secretKey }};""")
    assert done["inForce"] == "new" and done["same"], done
    assert ok(page, "return (await U.rekeyStatus(store)).left;") == 0
    write(page, "2026-11-16", "after the rekey")
    new = {"account": creds["account"], "password": NEW, "secretKey": done["kit"]["secretKey"]}
    # The kept copy holds the old keys, and does not open. The seal that rekey made does.
    reload(page, new)
    assert unlock(page) == {"account": creds["account"], "method": "approved", "reasons": ["approved"]}
    assert (dinner(page), dinner(page, "2026-11-16")) == ("marker-soup", "after the rekey")
    # With typed secrets the new kit opens the account, and the old one does not.
    reload(page, new)
    assert unlock(page, ", accept: []")["method"] == "password"
    reload(page, creds)
    refused = attempt(page, f"{UNLOCK} return await U.unlock(store, {{ collections, ui, accept: [] }});")
    assert refused.get("code") == "wrong_secret", refused
    page.evaluate("creds => { window.creds = creds; }", new)
    assert unlock(page)["method"] == "approved"
    watch.loot(page)


def test_a_passkey_unlocks_a_new_account_and_not_after_a_rekey(root, context, chromium, watch):
    page, cdp, aid = page_for(context, root, None)
    watch.page(page)
    connect(page, grant(root, make_ns(root), ["write"], [APP])["connection_string"])
    creds = set_up(page, watch)
    write(page, "2026-11-09", "marker-soup")
    ok(page, "await U.addPasskey(store, { name: 'phone' }); return 1;")
    reload(page, creds)
    assert unlock(page) == {"account": creds["account"], "method": "passkey", "reasons": []}
    assert dinner(page) == "marker-soup"
    watch.loot(page)
    kit = ok(page, f"const r = await U.rekey(store, {{ password: {json.dumps(PASSWORD)}, newPassword: {json.dumps(NEW)}, confirmKit: async () => true }}); await U.__test.finishing; return r.kit;")
    new = {"account": creds["account"], "password": NEW, "secretKey": kit["secretKey"]}
    reload(page, new)
    assert unlock(page, ", accept: ['passkey']") == {"account": creds["account"], "method": "password", "reasons": ["passkey_failed"]}
    ok(page, "await U.addPasskey(store, { name: 'phone' }); return 1;")
    reload(page, new)
    assert unlock(page) == {"account": creds["account"], "method": "passkey", "reasons": []}
    assert dinner(page) == "marker-soup"
    watch.loot(page)


# --- A second phone of the same account ---

def test_a_second_phone_pairs_with_a_pasted_link(root, context, watch):
    ns = make_ns(root)
    one, two = phone(watch, context, root, ns), phone(watch, context)
    creds = set_up(one, watch)
    write(one, "2026-11-09", "marker-soup")
    link = show(one, watch, "device", invited(root, ns))["link"]
    asked = answers(two, yes=True)
    code = paste(two, f"Open this on the new phone: {link}\nSent from my phone")
    assert asked == [QUESTION]
    assert two.input_value("#link") == "", "the link stays in the field"
    assert (kept(one), kept(two)) == ({"secrets": 1, "notes": 0}, {"secrets": 1, "notes": 1}), "what the end of this test must not find"
    early = attempt(two, f"{COLLECTIONS} return await U.finishPairing(store, {{ password: {json.dumps(PASSWORD)}, collections }});")
    assert early.get("code") == "no_grant", early
    # The person closes the app on the first phone before the approval: its secret is in IndexedDB.
    reload(one, creds)
    unlock(one)
    assert approve(one, watch, code)["label"] == "Pixel 8"
    # And on the second phone before the end.
    reload(two, None)
    wrong = attempt(two, f"{COLLECTIONS} return await U.finishPairing(store, {{ password: 'not the password', collections }});")
    assert wrong.get("code") == "wrong_secret", wrong
    assert finish(two, PASSWORD) == {"account": creds["account"], "method": "approved"}
    assert dinner(two) == "marker-soup"
    write(two, "2026-11-16", "from the second phone")
    assert dinner(one, "2026-11-16") == "from the second phone"
    assert kept(one) == kept(two) == NOTHING
    # From now on the second phone asks for the password alone.
    reload(two, {"password": PASSWORD})
    assert unlock(two) == {"account": creds["account"], "method": "approved", "reasons": ["approved"]}
    assert [(d["label"], d["approved"]) for d in ok(one, "return await U.devices(store);")] == [("", True), ("Pixel 8", True)]
    watch.loot(one, two)


def test_an_opened_link_leaves_the_address_and_reaches_no_server(root, context, watch, served):
    ns = make_ns(root)
    one = phone(watch, context, root, ns)
    creds = set_up(one, watch)
    link = show(one, watch, "device", invited(root, ns))["link"]
    two = watch.page(context().new_page())   # the camera opens the link in a browser that has never seen the app
    served.clear()
    asked = answers(two, yes=True)
    two.goto(link)
    code = shown(two)
    assert asked == [QUESTION]
    assert two.url == APP + "/unlock.html"
    assert two.evaluate("[location.href, document.referrer, history.length].join(' ')").count("ds-pair") == 0
    approve(one, watch, code)
    assert finish(two, PASSWORD)["account"] == creds["account"]
    assert any(line.startswith("GET /unlock.html") for line in served), "nothing was served, so the next line proves nothing"
    assert not any("ds-pair" in line for line in served)
    # The link was good for one use.
    three = phone(watch, context, root, ns)
    assert paste(three, link) == "refused: pair_expired"
    watch.loot(one, two)


def test_a_link_opened_in_a_tab_that_shows_the_app_goes_on_as_an_opened_one(root, context, watch, served):
    """Only the fragment of the address changes then, so the page does not load again. The secret must go off the address all the same."""
    ns = make_ns(root)
    one, two = phone(watch, context, root, ns), phone(watch, context)
    creds = set_up(one, watch)
    link = show(one, watch, "device", invited(root, ns))["link"]
    two.evaluate("window.same = true")
    served.clear()
    asked = answers(two, yes=True)
    two.goto(link)
    code = shown(two)
    assert two.evaluate("window.same") is True, "the page loaded again, so this is not the case that the test is for"
    assert asked == [QUESTION]
    assert two.url == APP + "/unlock.html"
    approve(one, watch, code)
    assert finish(two, PASSWORD)["account"] == creds["account"]
    two.go_back()
    two.go_forward()
    assert "ds-pair" not in two.url, "the history of the tab keeps the secret"
    assert not any("ds-pair" in line for line in served)
    watch.loot(one, two)


def test_a_phone_that_has_only_the_link_gets_in_with_a_key_and_is_still_in_after_a_restart(root, context, watch):
    """Scan, and you are in. A relay gives a grant only to a device that signs the redeem with a key of its own (CONTRACT §11). A full store
    asks the same for an invite with the schema right (§6), so there this test meets the same refusal."""
    ns = make_ns(root)
    one = phone(watch, context, root, ns)
    creds = set_up(one, watch)
    link = show(one, watch, "device", invited(root, ns, ["write"] if RELAY else ["write", "schema"]))["link"]
    two = watch.page(context().new_page())
    asked = answers(two, yes=True)
    two.goto(link)
    approve(one, watch, shown(two))
    assert asked == [QUESTION]
    assert finish(two, PASSWORD)["account"] == creds["account"]
    write(two, "2026-11-09", "soup")
    [headers] = [headers for name, _, headers, _ in watch.sent if name.endswith("/oauth/token")]
    assert "dpop" in json.loads(headers)
    # The person closes the app and opens it again, by its plain address. The browser has the key, so the store still knows this phone.
    two.goto(APP + "/unlock.html")
    reload(two, {"password": PASSWORD})
    assert unlock(two)["method"] == "approved"
    assert dinner(two) == "soup"
    watch.loot(one, two)


# --- Links from somebody else, and links that are not for pairing ---

def invite_link(root, ns):
    return f"{APP}/unlock.html#code={invited(root, ns)}&invite=1&host={HOST}"


def saved(page):
    """The connection that the browser keeps, and the names of the keys that it keeps for its connections."""
    return page.evaluate("""async () => { const db = await new Promise((ok, no) => { const o = indexedDB.open('ds-keys', 1); o.onsuccess = () => ok(o.result); o.onerror = () => no(o.error); });
        const names = await new Promise(ok => { const r = db.transaction('keys').objectStore('keys').getAllKeys(); r.onsuccess = () => ok(r.result); });
        db.close(); return [localStorage.getItem('ds'), names.filter(n => n !== 'pending')]; }""")


def connected(ctx):
    """The person opens the app by its plain address: the ns that it is connected to, by a grant that works and is bound to a kept key. Else None."""
    page = open_app(ctx, path="/unlock.html")
    if page.evaluate("async () => { window.store = await Store.fromLocation(); return store && store.ns; }") is None:
        return None
    assert whoami(page)["bound"] is True
    return page.evaluate("async () => { await store.docs('weeks').list('weeks/'); return store.ns; }")


@pytest.mark.parametrize("way", ["opened", "opened in a tab that shows the app", "pasted"])
def test_a_link_from_somebody_else_connects_only_after_a_yes(root, context, watch, way):
    mine, his, ctx = make_ns(root), make_ns(root), context()
    page = ctx.new_page()
    asked = answers(page, yes=True)
    page.goto(invite_link(root, mine))
    assert shown(page) == "connected" and asked == [QUESTION]
    before = saved(page)
    assert len(before[1]) == 1
    other = phone(watch, context, root, his)
    set_up(other, watch)
    link = show(other, watch, "device", invited(root, his))["link"]
    spent = lambda: len([name for name, *_ in watch.sent if name.endswith("/oauth/token")])

    def follow(yes):
        page = watch.page(ctx.new_page())
        asked = answers(page, yes)
        if way == "opened":
            page.goto(link)
            said = shown(page)
        else:
            page.goto(APP + "/unlock.html")
            page.wait_for_function("window.ready === true")
            if way == "pasted":
                said = paste(page, link)
            else:
                page.goto(link)
                said = shown(page)
        assert asked == [f"{QUESTION} This replaces your connection to {HOST}."]
        return page, said
    page, said = follow(yes=False)
    assert said == "refused: not connected"
    assert saved(page) == before and spent() == 0, "no changes nothing, and does not use up the invite"
    page.reload()
    page.wait_for_function("window.ready === true")
    assert saved(page) == before and "#" not in page.url
    assert connected(ctx) == mine
    page, said = follow(yes=True)
    assert re.match(CODE, said), said
    watch.add(said)
    assert spent() == 1 and saved(page) != before
    assert connected(ctx) == his
    watch.loot(other)


def test_an_ordinary_invite_link_asks_too_and_works_on_this_page(root, context):
    ns, ctx = make_ns(root), context()
    link = invite_link(root, ns)
    page = ctx.new_page()
    asked = answers(page, yes=False)
    page.goto(link)
    assert shown(page) == "refused: not connected" and asked == [QUESTION]
    assert "code=" not in page.url and connected(ctx) is None
    page = ctx.new_page()   # the person opens it again, and says yes
    asked = answers(page, yes=True)
    page.goto(link)
    assert shown(page) == "connected" and asked == [QUESTION]
    assert "code=" not in page.url and connected(ctx) == ns


def test_a_pairing_link_on_an_address_with_the_state_of_a_connect_flow_still_asks(root, context, watch):
    """fromLocation asks nothing if the state in the address is the one that this tab made. A person can come back from the store with no code, and then paste a link."""
    his = make_ns(root)
    other = phone(watch, context, root, his)
    set_up(other, watch)
    link = show(other, watch, "device", invited(root, his))["link"]
    ctx = context()
    page = watch.page(open_app(ctx, path="/unlock.html"))
    state = page.evaluate(f"() => {{ Store.connectUrl('{HOST}', 'app'); return sessionStorage.getItem('ds_state'); }}")
    page.goto(f"{APP}/unlock.html?ds_state={state}")
    page.wait_for_function("window.ready === true")
    asked = answers(page, yes=False)
    assert paste(page, link) == "refused: not connected" and asked == [QUESTION]
    assert connected(ctx) is None
    watch.loot(other)


@pytest.mark.signin   # the store's /connect page
def test_the_return_from_the_stores_own_page_is_not_taken_off(root, context):
    ns, ctx = make_ns(root), human(context)
    page = open_app(ctx, path="/unlock.html")
    asked = answers(page, yes=False)
    approve_connect(page, page.evaluate(f"() => Store.connectUrl('{HOST}', '{ns.split('/')[1]}')"), ns)
    assert shown(page) == "connected" and asked == []   # this tab asked for it, so there is no question
    assert "code=" not in page.url and connected(ctx) == ns


def test_a_code_that_is_15_minutes_old_is_no_use_on_either_phone(root, context, watch):
    ns = make_ns(root)
    one, two, three = phone(watch, context, root, ns, late=True), phone(watch, context, root, ns), phone(watch, context, root, ns, late=True)
    set_up(one, watch)
    link = show(one, watch, "device")["link"]
    # A phone that asked in time, and a person who looks 15 minutes later.
    code = paste(two, link)
    [r] = ok(one, "return await U.pendingPairings(store);")
    assert r["code"] == code
    watch.add(code)
    one.evaluate("window.skew = 15 * 60 * 1000 + 1000")
    late = attempt(one, f"return await U.approvePairing(store, {json.dumps(r['id'])}, {{ code: {json.dumps(code)}, version: {r['version']} }});")
    assert late.get("code") == "pair_expired", late
    assert ok(one, "return await U.pendingPairings(store);") == []
    assert kept(one) == NOTHING
    # A phone that scans it 15 minutes later.
    three.evaluate("window.skew = 15 * 60 * 1000 + 1000")
    assert paste(three, link) == "refused: pair_expired"
    assert kept(three) == NOTHING
    watch.loot(one)


# --- A household ---

def test_a_member_pairs_again_after_a_rekey_and_after_a_restart(root, context, watch):
    ns = make_ns(root)
    his, hers = phone(watch, context, root, ns), phone(watch, context, root, ns)
    he, she = set_up(his, watch), set_up(hers, watch, HERS, "{}")
    write(his, "2026-11-09", "his soup")

    def pair():
        code = paste(hers, show(his, watch, "member")["link"])
        entry = approve(his, watch, code, ["weeks"])
        assert finish(hers)["method"] == "member"
        assert kept(his) == kept(hers) == NOTHING
        return entry
    assert pair()["listed"] is None
    assert dinner(hers) == "his soup"
    write(hers, "2026-11-16", "her curry")
    assert dinner(his, "2026-11-16") == "her curry"
    watch.loot(his, hers)

    # He replaces his keys. She goes on reading and writing, and is told to pair again.
    kit = ok(his, f"const r = await U.rekey(store, {{ password: {json.dumps(PASSWORD)}, newPassword: {json.dumps(NEW)}, confirmKit: async () => true }}); await U.__test.finishing; return r.kit;")
    he = {**he, "password": NEW, "secretKey": kit["secretKey"]}
    assert ok(his, "return await U.rekeyStatus(store);")["waitingFor"] == [she["account"]]
    reload(hers, she)
    assert unlock(hers)["notice"] == "pair_needed"
    write(hers, "2026-11-23", "before she paired again")
    assert dinner(his, "2026-11-23") == "before she paired again"
    entry = pair()
    assert (entry["account"], [c["name"] for c in entry["listed"]], entry["newKey"]) == (she["account"], ["weeks"], False)
    reload(his, he)
    unlock(his)
    status = ok(his, "return await U.rekeyStatus(store);")
    assert (status["waitingFor"], status["oldKeys"], status["left"], status["moving"]) == ([], [], 0, False), status
    assert [m["paired"] for m in ok(his, "return await U.members(store);")] == [True, True]
    reload(hers, she)
    assert "notice" not in unlock(hers)
    assert [dinner(hers, d) for d in ("2026-11-09", "2026-11-16", "2026-11-23")] == ["his soup", "her curry", "before she paired again"]
    watch.loot(his, hers)

    # He starts the household again. She cannot read what is new until she pairs again.
    assert ok(his, "return await U.restartHousehold(store);") == {"collections": ["weeks"], "before": [she["account"]]}
    write(his, "2026-11-30", "after the restart")
    reload(hers, she)
    assert unlock(hers)["notice"] == "pair_needed"
    assert dinner(hers) == "his soup"
    closed = attempt(hers, "return (await store.docs('weeks').get('weeks/2026-11-30')).data();")
    assert closed.get("code") == "seal_failed", closed
    assert pair()["listed"] is None
    assert dinner(hers, "2026-11-30") == "after the restart"
    write(hers, "2026-12-07", "she is in again")
    reload(his, he)
    unlock(his)
    assert dinner(his, "2026-12-07") == "she is in again"
    watch.loot(his, hers)
