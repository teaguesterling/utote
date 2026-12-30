"""The device copy and the passkey, in Chromium with a virtual authenticator (CDP). Firefox and WebKit have no such authenticator."""
import json, uuid
import pytest
from conftest import APP, PROVIDER, open_app, init_ns
from test_browser import attempt, grant

PASSWORD = "correct horse battery staple"
OPTIONS = {"protocol": "ctap2", "ctap2Version": "ctap2_1", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True, "isUserVerified": True}
# What the app's ui does: it records why it was asked, and answers with the person's account, password and Secret Key.
UI = "window.reasons ??= []; const ui = { askSecret: async ({ reason }) => { window.reasons.push(reason); return window.creds; } };"
COLLECTIONS = "const collections = { weeks: { clear: ['monday'] } };"
# The device copies. The store of the page also holds the key of this device (kind devkey, since 0.13.0), which is no copy of the person's key.
DEVICES = """
    const devices = await new Promise((done, fail) => {
      const open = indexedDB.open('ds-unlock', 1);
      open.onupgradeneeded = () => open.result.createObjectStore('devices');
      open.onerror = () => fail(open.error);
      open.onsuccess = () => {
        const all = open.result.transaction('devices').objectStore('devices').getAll();
        all.onsuccess = () => done(all.result.filter(e => e.kind !== 'devkey'));
        all.onerror = () => fail(all.error);
      };
    });
"""


@pytest.fixture
def chromium(browser):
    if browser.browser_type.name != "chromium":
        pytest.skip("a CDP virtual authenticator exists only in Chromium")


def make_ns(root):
    app = "app-" + uuid.uuid4().hex[:8]
    path = f"{PROVIDER}/{app}/i-{uuid.uuid4().hex[:8]}"
    manifest = {"app": app, "schema": 1, "needs": {"docs": {"weeks": {"key": "weeks/{monday}", "clear": ["monday"]}, "keyring": {"key": "{kind}/{who}/{what}", "clear": ["pub", "epk"]}}}}
    assert init_ns(root, path, manifest).status_code == 200
    return path


def page_for(context, root, ns, prf=True):
    """A new browser profile with its own virtual authenticator, on the unlock test page, connected to the store."""
    ctx = context()
    page = open_app(ctx, path="/unlock.html")
    cdp = ctx.new_cdp_session(page)
    cdp.send("WebAuthn.enable")
    aid = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {**OPTIONS, "hasPrf": prf}})["authenticatorId"]
    return page, cdp, aid


def connect(page, cs):
    page.evaluate("async cs => { window.store = await Store.connect(cs); }", cs)


def first_run(root, context, ns):
    page, cdp, aid = page_for(context, root, ns)
    cs = grant(root, ns, ["write"], [APP])["connection_string"]
    connect(page, cs)
    page.evaluate("U.__test.format = 1")   # an account in the older form: this device has no seal of its own yet, so a failed copy asks for both secrets (v2: test_pairing_browser.py)
    kit = attempt(page, f"{COLLECTIONS} const r = await U.setUp(store, {{ collections, password: {json.dumps(PASSWORD)} }});"
                        f"window.creds = {{ account: r.account, password: {json.dumps(PASSWORD)}, secretKey: r.kit.secretKey }}; return window.creds;")["ok"]
    assert attempt(page, "await store.docs('weeks').set('weeks/2026-11-09', { monday: '2026-11-09', dinner: 'marker-soup' }); return 1;")["ok"] == 1
    return page, cdp, aid, cs, kit


def reload(page, cs, kit):
    page.reload()
    page.wait_for_function("window.ready === true")
    connect(page, cs)
    page.evaluate("kit => { window.creds = kit; window.reasons = []; }", kit)


def dinner(page):
    return attempt(page, "return (await store.docs('weeks').get('weeks/2026-11-09')).data().dinner;")["ok"]


def test_after_addpasskey_a_reload_unlocks_with_the_passkey(root, context, chromium):
    ns = make_ns(root)
    page, cdp, aid, cs, kit = first_run(root, context, ns)
    assert attempt(page, "await U.addPasskey(store, { name: 'phone' }); return 1;")["ok"] == 1
    reload(page, cs, kit)
    done = attempt(page, f"{UI} {COLLECTIONS} const r = await U.unlock(store, {{ collections, ui }}); return {{ r, reasons: window.reasons, held: U.held(store).account }};")
    assert done["ok"]["r"] == {"account": kit["account"], "method": "passkey"}, done
    assert done["ok"]["reasons"] == [], "askSecret was called, so the passkey did not unlock"
    assert dinner(page) == "marker-soup"
    # The unlocked device can add another passkey, so the private key is still held in memory.
    assert attempt(page, "await U.addPasskey(store); return 1;")["ok"] == 1


def test_a_synced_passkey_on_a_new_profile_has_no_device_copy_and_asks(root, context, chromium):
    ns = make_ns(root)
    page, cdp, aid, cs, kit = first_run(root, context, ns)
    assert attempt(page, "await U.addPasskey(store); return 1;")["ok"] == 1
    credentials = cdp.send("WebAuthn.getCredentials", {"authenticatorId": aid})["credentials"]
    assert len(credentials) == 1
    other, other_cdp, other_aid = page_for(context, root, ns)
    other_cdp.send("WebAuthn.addCredential", {"authenticatorId": other_aid, "credential": credentials[0]})
    assert len(other_cdp.send("WebAuthn.getCredentials", {"authenticatorId": other_aid})["credentials"]) == 1, "the passkey did not sync, so the next lines prove nothing"
    connect(other, cs)
    other.evaluate("kit => { window.creds = kit; window.reasons = []; window.gets = 0; const g = navigator.credentials.get.bind(navigator.credentials); navigator.credentials.get = (...a) => { window.gets++; return g(...a); }; }", kit)
    done = attempt(other, f"{UI} {COLLECTIONS} const r = await U.unlock(store, {{ collections, ui }}); return {{ r, reasons: window.reasons }};")
    assert done["ok"]["reasons"] == ["new_device"] and done["ok"]["r"]["method"] == "password", done
    assert attempt(other, f"{DEVICES} return devices.length;")["ok"] == 0
    assert other.evaluate("window.gets") == 0, "the passkey was asked on a device with no device copy"


def test_a_removed_passkey_falls_back_with_passkey_failed_and_keeps_the_device_copy(root, context, chromium):
    ns = make_ns(root)
    page, cdp, aid, cs, kit = first_run(root, context, ns)
    assert attempt(page, "await U.addPasskey(store); return 1;")["ok"] == 1
    for c in cdp.send("WebAuthn.getCredentials", {"authenticatorId": aid})["credentials"]:
        cdp.send("WebAuthn.removeCredential", {"authenticatorId": aid, "credentialId": c["credentialId"]})
    reload(page, cs, kit)
    done = attempt(page, f"{UI} {COLLECTIONS} const r = await U.unlock(store, {{ collections, ui }}); return {{ r, reasons: window.reasons }};")
    assert done["ok"]["reasons"] == ["passkey_failed"] and done["ok"]["r"]["method"] == "password", done
    assert dinner(page) == "marker-soup"
    assert attempt(page, f"{DEVICES} return devices.length;")["ok"] == 1, "the fallback deleted the device copy"


def test_an_authenticator_without_prf_makes_addpasskey_throw_and_store_nothing(root, context, chromium):
    ns = make_ns(root)
    page, cdp, aid = page_for(context, root, ns, prf=False)
    cs = grant(root, ns, ["write"], [APP])["connection_string"]
    connect(page, cs)
    assert attempt(page, f"{COLLECTIONS} await U.setUp(store, {{ collections, password: {json.dumps(PASSWORD)} }}); return 1;")["ok"] == 1
    failed = attempt(page, "await U.addPasskey(store); return 'stored';")
    assert failed.get("failed") and failed["code"] == "no_prf", failed
    assert attempt(page, f"{DEVICES} return devices.length;")["ok"] == 0


def test_the_device_copy_is_in_indexeddb_only_and_no_request_carries_it(root, context, chromium):
    ns = make_ns(root)
    page, cdp, aid, cs, kit = first_run(root, context, ns)
    sent = []
    page.on("request", lambda r: sent.append((r.url, r.post_data or "")))
    private = attempt(page, "return (await crypto.subtle.exportKey('jwk', U.held(store).privateKey)).d;")["ok"]
    assert attempt(page, "await U.addPasskey(store); return 1;")["ok"] == 1
    reload(page, cs, kit)
    attempt(page, f"{UI} {COLLECTIONS} await U.unlock(store, {{ collections, ui }}); await store.docs('weeks').set('weeks/2026-11-16', {{ monday: '2026-11-16', dinner: 'again' }}); return 1;")
    entry = attempt(page, f"{DEVICES} return devices[0];")["ok"]
    assert entry["wrapped"] and entry["credentialId"] and entry["salt"], entry
    assert any(body for _, body in sent), "no request was captured, so the next lines prove nothing"
    for url, body in sent:
        assert entry["wrapped"] not in body + url and private not in body + url, url
    for area in ("localStorage", "sessionStorage"):
        text = page.evaluate(f"JSON.stringify(Object.entries({area}))")
        assert entry["wrapped"] not in text and private not in text and entry["credentialId"] not in text, area


TAMPER = """
    await new Promise((done, fail) => {
      const open = indexedDB.open('ds-unlock', 1);
      open.onerror = () => fail(open.error);
      open.onsuccess = () => {
        const tx = open.result.transaction('devices', 'readwrite'), os = tx.objectStore('devices');
        const all = os.openCursor();
        all.onsuccess = () => { const c = all.result; c.update({ ...c.value, %s }); };
        tx.oncomplete = done; tx.onerror = () => fail(tx.error);
      };
    });
"""


@pytest.mark.parametrize("change", ["vault: 'someone-elses-vault'", "account: 'AAAAAAAAAAAAAAAAAAAAAA'", "rp: 'example.test'", "credentialId: btoa('x'.repeat(16))", "salt: btoa('x'.repeat(32))"])
def test_a_changed_device_copy_field_falls_back_with_passkey_failed_and_keeps_the_copy(root, context, chromium, change):
    """None of these may unlock silently. vault and account are caught by the AAD check on the wrap. rp, credentialId and salt fail EARLIER, at the
    passkey step (a foreign rp is a SecurityError on localhost, an unknown credential id is refused, a different salt gives a different PRF answer),
    so this test does not show that the AAD covers rp or credentialId."""
    ns = make_ns(root)
    page, cdp, aid, cs, kit = first_run(root, context, ns)
    assert attempt(page, "await U.addPasskey(store); return 1;")["ok"] == 1
    assert attempt(page, TAMPER % change + " return 1;")["ok"] == 1
    before = attempt(page, f"{DEVICES} return devices[0];")["ok"]
    reload(page, cs, kit)
    done = attempt(page, f"{UI} {COLLECTIONS} const r = await U.unlock(store, {{ collections, ui }}); return {{ r, reasons: window.reasons }};")
    assert done["ok"]["reasons"] == ["passkey_failed"] and done["ok"]["r"]["method"] == "password", done
    assert dinner(page) == "marker-soup"
    assert attempt(page, f"{DEVICES} return devices;")["ok"] == [before], "the fallback changed or deleted the device copy"
