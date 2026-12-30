"""A store inside the page needs no token, so key-bound tokens leave it alone: no key, no ds-keys, no request, and part 1's unlock still works."""
import json
import pytest
from conftest import BASE, open_app
from test_browser import attempt
from test_unlock_browser import COLLECTIONS, OPTIONS, PASSWORD, UI, dinner

pytestmark = pytest.mark.usefixtures("servers")


def page_for(context, passkey=False):
    ctx = context()
    page = open_app(ctx, path="/serverless.html")
    aid = None
    if passkey:
        cdp = ctx.new_cdp_session(page)
        cdp.send("WebAuthn.enable")
        aid = cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {**OPTIONS, "hasPrf": True}})["authenticatorId"]
    return page


def first_run(page):
    page.evaluate("async () => { await open_store(); }")
    kit = attempt(page, f"{COLLECTIONS} const r = await U.setUp(store, {{ collections, password: {json.dumps(PASSWORD)} }});"
                        f"window.creds = {{ account: r.account, password: {json.dumps(PASSWORD)}, secretKey: r.kit.secretKey }}; return window.creds;")["ok"]
    assert attempt(page, "await store.docs('weeks').set('weeks/2026-11-09', { monday: '2026-11-09', dinner: 'marker-soup' }); return 1;")["ok"] == 1
    return kit


def reload(page, kit):
    page.reload()
    page.wait_for_function("window.ready === true")
    page.evaluate("async kit => { await open_store(); window.creds = kit; window.reasons = []; }", kit)


def watch(page):
    """Every request the page makes from now on, with its resource type."""
    sent = []
    page.on("request", lambda r: sent.append((r.resource_type, r.url)))
    return sent


def test_setup_then_unlock_with_password_and_secret_key_opens_a_sealed_collection(context):
    page = page_for(context)
    page.evaluate("U.__test.format = 1")   # the older form: a v2 account's own device asks for the password alone, and this test is about both secrets
    sent = watch(page)
    kit = first_run(page)
    reload(page, kit)
    done = attempt(page, f"{UI} {COLLECTIONS} const r = await U.unlock(store, {{ collections, ui }}); return {{ r, reasons: window.reasons }};")
    assert done["ok"]["r"]["method"] == "password", done
    assert dinner(page) == "marker-soup"
    # No request carries a store call: the page's own files came before the watch or are navigations.
    assert [s for s in sent if s[0] in ("fetch", "xhr", "websocket", "eventsource", "ping")] == []
    assert [u for _, u in sent if u.startswith(BASE)] == [], "a request went to the daemon"


def test_no_ds_keys_database_exists_after_the_whole_flow(context):
    page = page_for(context)
    kit = first_run(page)
    reload(page, kit)
    names = page.evaluate("async () => (await indexedDB.databases()).map(d => d.name)")
    assert "serverless-test" in names, f"the store's own database is missing, so the list says little: {names}"
    assert "ds-keys" not in names, names
    for area in ("localStorage", "sessionStorage"):
        assert "ds-keys" not in page.evaluate(f"JSON.stringify(Object.entries({area}))")


def test_a_reload_unlocks_with_the_passkey_and_still_has_no_ds_keys(context, browser):
    if browser.browser_type.name != "chromium":
        pytest.skip("a CDP virtual authenticator exists only in Chromium")
    page = page_for(context, passkey=True)
    kit = first_run(page)
    assert attempt(page, "await U.addPasskey(store, { name: 'phone' }); return 1;")["ok"] == 1
    reload(page, kit)
    done = attempt(page, f"{UI} {COLLECTIONS} const r = await U.unlock(store, {{ collections, ui }}); return {{ r, reasons: window.reasons }};")
    assert done["ok"]["r"]["method"] == "passkey" and done["ok"]["reasons"] == [], done
    assert dinner(page) == "marker-soup"
    assert "ds-keys" not in page.evaluate("async () => (await indexedDB.databases()).map(d => d.name)")
