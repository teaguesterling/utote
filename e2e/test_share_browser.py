"""Share with a person, in two browser profiles: a granter's and a new member's, each with its own storage, as two phones are.
The spec's test 13 (the share-with-a-person design), against a local store, never a live one.
The password path only, so it runs in Chromium, Firefox and WebKit. Written before the code: it fails until unlock.js has the share functions."""
import json, re
from conftest import APP, open_app
from test_browser import attempt, grant
from test_unlock_browser import make_ns

PASSWORD, HER_PASSWORD = "correct horse battery staple", "a different long password"
COLLECTIONS = "const collections = { weeks: { clear: ['monday'] } };"
UI = "const ui = { askSecret: async () => window.creds };"
JOIN = r"^DSJ(-[0-9A-HJKMNP-TV-Z]{4}){6}$"


def ok(page, code):
    """attempt, and its value; a refusal fails the test with the page's error, not a KeyError."""
    r = attempt(page, code)
    assert "ok" in r, r
    return r["ok"]


def phone(context, root, ns):
    """A new browser profile on the unlock test page, connected to the store with its own device grant."""
    page = open_app(context(), path="/unlock.html")
    cs = grant(root, ns, ["write"], [APP])["connection_string"]
    page.evaluate("async cs => { window.cs = cs; window.store = await Store.connect(cs); }", cs)
    page.evaluate("U.__test.format = 1")   # joinCode and grant are for accounts in the older form (v2: test_pairing_browser.py)
    return page


def set_up(page, password, collections="{}"):
    return attempt(page, f"const r = await U.setUp(store, {{ collections: {collections}, password: {json.dumps(password)} }});"
                         f"window.creds = {{ account: r.account, password: {json.dumps(password)}, secretKey: r.kit.secretKey }}; return window.creds;")["ok"]


def reload_and_unlock(page):
    """The page as the person opens it again: a fresh load, keys gone, then unlock with her own password and Secret Key."""
    creds = page.evaluate("window.creds")
    page.reload()
    page.wait_for_function("window.ready === true")
    page.evaluate("async kit => { window.creds = kit; window.store = await Store.connect(localStorage.getItem('e2e-cs') ?? window.cs ?? ''); }", creds)
    return attempt(page, f"{UI} {COLLECTIONS} return await U.unlock(store, {{ collections, ui }});")


def household(root, context):
    ns = make_ns(root)
    granter, member = phone(context, root, ns), phone(context, root, ns)
    for p in (granter, member):   # the connection string survives the reload, as a real page keeps it
        p.evaluate("() => localStorage.setItem('e2e-cs', window.cs)")
    set_up(granter, PASSWORD, "{ weeks: { clear: ['monday'] } }")
    assert ok(granter, "await store.docs('weeks').set('weeks/2026-11-16', { monday: '2026-11-16', dinner: 'his soup' }); return 1;") == 1
    set_up(member, HER_PASSWORD)
    return ns, granter, member


def test_two_phones_join_one_household_and_read_each_others_dinners(root, context):
    ns, granter, member = household(root, context)

    # Before the other phone acts, her page can tell "waiting" apart from a wrong password.
    early = attempt(member, f"{UI} {COLLECTIONS} return await U.unlock(store, {{ collections, ui }});")
    assert early.get("code") == "no_wrap", early

    join = ok(member, "return await U.joinCode(store);")
    assert re.match(JOIN, join), join
    fingerprint = ok(granter, f"return (await U.grant(store, {json.dumps(join)}, {{ collections: ['weeks'] }})).fingerprint;")
    assert re.match(JOIN, fingerprint), fingerprint
    accepted = ok(member, f"return await U.acceptGrants(store, {{ from: {json.dumps(fingerprint)} }});")
    assert "weeks" in accepted["collections"]

    assert "ok" in reload_and_unlock(member), "she unlocks with her own password and Secret Key"
    assert ok(member, "return (await store.docs('weeks').get('weeks/2026-11-16')).data().dinner;") == "his soup"
    assert ok(member, "await store.docs('weeks').set('weeks/2026-11-23', { monday: '2026-11-23', dinner: 'her curry' }); return 1;") == 1

    assert "ok" in reload_and_unlock(granter)
    assert ok(granter, "return (await store.docs('weeks').get('weeks/2026-11-23')).data().dinner;") == "her curry"
    names = ok(granter, "return (await U.members(store)).map(m => m.fingerprint).sort();")
    assert names == sorted([join, fingerprint])


def test_a_mistyped_join_code_grants_nothing(root, context):
    ns, granter, member = household(root, context)
    join = ok(member, "return await U.joinCode(store);")
    wrong = join[:-1] + ("1" if join[-1] == "0" else "0")
    refused = attempt(granter, f"return await U.grant(store, {json.dumps(wrong)}, {{ collections: ['weeks'] }});")
    assert refused.get("code") == "pub_mismatch", refused
    nothing = attempt(member, f"return await U.acceptGrants(store, {{ from: 'DSJ-0000-0000-0000-0000-0000-0000' }});")
    assert nothing.get("code") == "no_grant", nothing


def test_a_rotation_on_her_phone_reaches_his(root, context):
    ns, granter, member = household(root, context)
    join = ok(member, "return await U.joinCode(store);")
    fingerprint = ok(granter, f"return (await U.grant(store, {json.dumps(join)}, {{ collections: ['weeks'] }})).fingerprint;")
    ok(member, f"return await U.acceptGrants(store, {{ from: {json.dumps(fingerprint)} }});")
    assert "ok" in reload_and_unlock(member)
    assert ok(member, "return await U.rotate(store, 'weeks');") == "k2"
    assert ok(member, "await store.docs('weeks').set('weeks/2026-11-30', { monday: '2026-11-30', dinner: 'under her k2' }); return 1;") == 1
    assert "ok" in reload_and_unlock(granter)
    assert ok(granter, "return (await store.docs('weeks').get('weeks/2026-11-30')).data().dinner;") == "under her k2"
