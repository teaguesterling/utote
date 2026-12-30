"""The adapter on the OAuth routes, in real browsers (CONTRACT §12, "The adapter"): the connect flow with PKCE through POST /oauth/token,
the refresh token kept beside the key in IndexedDB and never in Web Storage, a refresh, two tabs that refresh at once, and an
older store that has only POST /connect/redeem."""
import pytest
import base64, hashlib, re
from urllib.parse import parse_qs, urlsplit
from conftest import BASE, open_app
from test_browser import attempt, human
from test_dpop_browser import RECORD, approve, ath, boot, connect_flow, token_of

pytestmark = pytest.mark.signin   # OAuth runs from the /connect pages, which a relay leaves out (§11)

DAY = 86400e3
REFRESH = re.compile(r"^dr_[A-Za-z0-9_-]{43}$")


def s256(text):
    return base64.urlsafe_b64encode(hashlib.sha256(text.encode()).digest()).decode().rstrip("=")


def kept(page):
    """The parts of this token's ds-keys record that a test may see: never the key."""
    return page.evaluate(f"""async () => {{ const NAME = '{ath(token_of(page))}'; {RECORD}
        return {{ refresh: rec.refresh ?? null, issued: rec.issued ?? null, expires: rec.expires ?? null, pair: !!rec.keyPair?.privateKey }}; }}""")


def web_storage(page):
    return page.evaluate("[...Object.entries(localStorage), ...Object.entries(sessionStorage)].flat().join('\\n')")


def record_requests(page):
    seen = []
    page.on("request", lambda r: seen.append({"url": r.url, "method": r.method, "headers": r.headers, "body": r.post_data or ""}))
    return seen


def test_the_connect_flow_uses_pkce_and_the_token_endpoint(root, ns, context):
    page = open_app(human(context))
    seen = record_requests(page)
    url = connect_flow(page, ns)
    query = parse_qs(urlsplit(url).query)
    assert query["code_challenge_method"] == ["S256"]
    challenge = query["code_challenge"][0]
    assert boot(page) == ns   # the page load after the redirect redeems the code
    redeems = [r for r in seen if r["url"] == f"{BASE}/oauth/token" and r["method"] == "POST"]
    assert len(redeems) == 1, [r["url"] for r in seen]
    form = parse_qs(redeems[0]["body"])
    assert form["grant_type"] == ["authorization_code"]
    assert s256(form["code_verifier"][0]) == challenge
    assert redeems[0]["headers"].get("dpop") and "authorization" not in redeems[0]["headers"]
    assert not any(r["url"].endswith("/connect/redeem") for r in seen)
    assert not any("dr_" in r["url"] for r in seen), "a refresh token in a URL"
    assert attempt(page, "return (await store.req('GET', '/whoami')).bound;")["ok"] is True
    record = kept(page)
    assert REFRESH.match(record["refresh"]) and record["pair"] is True
    assert abs(record["expires"] - record["issued"] - 90 * DAY) < 60e3
    stored = web_storage(page)
    assert "dr_" not in stored, "a refresh token in Web Storage"
    assert form["code_verifier"][0] not in stored, "the verifier outlived the redeem"


def test_a_reload_connects_with_no_prompt(root, ns, context):
    page = open_app(human(context))
    dialogs = []
    page.on("dialog", lambda d: (dialogs.append(d.message), d.dismiss()))
    connect_flow(page, ns)
    assert boot(page) == ns
    page.reload()
    page.wait_for_function("window.ready === true")
    assert boot(page) == ns
    assert attempt(page, "return (await store.req('GET', '/whoami')).bound;")["ok"] is True
    assert page.evaluate("prompts") == [] and dialogs == []
    assert "dr_" not in web_storage(page)


def test_a_refresh_extends_the_grant_and_keeps_the_token(root, ns, context):
    page = open_app(human(context))
    connect_flow(page, ns)
    assert boot(page) == ns
    before, token = kept(page), token_of(page)
    seen = record_requests(page)
    half = before["issued"] + 0.5 * (before["expires"] - before["issued"])
    late = before["issued"] + 0.95 * (before["expires"] - before["issued"])
    assert attempt(page, f"return await store.refreshIfDue({half});")["ok"] is False
    assert attempt(page, f"return await store.refreshIfDue({late});")["ok"] is True
    refreshes = [r for r in seen if r["url"] == f"{BASE}/oauth/token" and r["method"] == "POST"]
    assert len(refreshes) == 1
    assert parse_qs(refreshes[0]["body"])["grant_type"] == ["refresh_token"]
    assert refreshes[0]["headers"].get("dpop") and "authorization" not in refreshes[0]["headers"], "never Bearer beside DPoP"
    after = kept(page)
    assert REFRESH.match(after["refresh"]) and after["refresh"] != before["refresh"]
    # expires_in has 1-second resolution (servers/utotepy/utotepy/app.py rounds down), so a refresh within a second of issue can read up to 999 ms earlier.
    assert after["expires"] >= before["expires"] - 1000 and after["pair"] is True
    assert token_of(page) == token
    assert not any("dr_" in r["url"] for r in seen), "a refresh token in a URL"
    assert attempt(page, "return (await store.req('GET', '/whoami')).bound;")["ok"] is True
    assert "dr_" not in web_storage(page)


def test_two_tabs_refresh_at_once_and_both_keep_working(root, ns, context):
    ctx = human(context)
    a = open_app(ctx)
    connect_flow(a, ns)
    assert boot(a) == ns
    b = open_app(ctx)
    assert boot(b) == ns
    late = DAY * 365   # past the last tenth of any life the daemon gives
    start = "() => { window.refreshed = store.refreshIfDue(Date.now() + %d).then(v => ({ ok: v }), e => ({ code: e.code ?? e.name })); }" % late
    a.evaluate(start)
    b.evaluate(start)
    results = [a.evaluate("refreshed"), b.evaluate("refreshed")]
    assert all("ok" in r for r in results), results
    for page in (a, b):
        assert attempt(page, "return (await store.req('GET', '/whoami')).bound;")["ok"] is True
        assert attempt(page, f"return await store.refreshIfDue(Date.now() + {late});")["ok"] is True, "the grant is not revoked"


def test_an_older_store_connects_through_connect_redeem(root, ns, context):
    page = open_app(human(context))
    seen = record_requests(page)
    # What a browser sees of a store from before OAuth: neither route has CORS, so fetch rejects for both.
    page.route("**/oauth/token", lambda route: route.abort())
    page.route("**/.well-known/oauth-authorization-server", lambda route: route.abort())
    connect_flow(page, ns)
    assert boot(page) == ns, page.evaluate("window.bootError ?? ''")
    assert attempt(page, "return (await store.req('GET', '/whoami')).bound;")["ok"] is True
    assert any(r["url"] == f"{BASE}/connect/redeem" and r["method"] == "POST" for r in seen)
    assert kept(page)["refresh"] is None
    assert "dr_" not in web_storage(page)


def test_a_connect_started_before_page_load_still_connects(root, ns, context):
    """connectUrl cannot wait for the challenge. Before fromLocation has run, it sends none, and the redeem sends no verifier."""
    page = open_app(human(context))
    url = page.evaluate(f"() => Store.connectUrl('{BASE.split('://')[1]}', '{ns.split('/')[1]}')")
    assert "code_challenge" not in url
    approve(page, url, ns)
    assert boot(page) == ns
    assert attempt(page, "return (await store.req('GET', '/whoami')).bound;")["ok"] is True


def test_an_unreadable_refresh_refusal_is_reported_and_not_retried(root, ns, context):
    """The store sends no CORS headers on an unknown refresh token (CONTRACT §0), so the browser cannot read the refusal."""
    page = open_app(human(context))
    connect_flow(page, ns)
    assert boot(page) == ns
    page.evaluate(f"""async () => {{ const NAME = '{ath(token_of(page))}'; {RECORD}
        const again = await new Promise((ok, no) => {{ const o = indexedDB.open('ds-keys', 1); o.onsuccess = () => ok(o.result); o.onerror = () => no(o.error); }});
        await new Promise((ok, no) => {{
            const tx = again.transaction('keys', 'readwrite');
            tx.objectStore('keys').put({{ ...rec, refresh: 'dr_' + 'A'.repeat(43), issued: Date.now() - 89 * 864e5, expires: Date.now() + 864e5 }}, NAME);
            tx.oncomplete = ok; tx.onerror = () => no(tx.error);
        }});
        again.close(); }}""")
    seen = record_requests(page)
    result = page.evaluate("""async () => { window.later = await Store.connect(localStorage.getItem('ds'));
        return { code: later.refreshError?.code ?? null, hint: later.refreshError?.hint ?? '' }; }""")
    assert result["code"] == "refresh_unreadable", result
    assert re.search(r"connect this device again", result["hint"], re.I)
    asked = sum(r["url"] == f"{BASE}/oauth/token" and r["method"] == "POST" for r in seen)
    assert asked == 1, "the probe in connect tried once"
    assert attempt(page, "return (await later.req('GET', '/whoami')).bound;")["ok"] is True
    assert sum(r["url"] == f"{BASE}/oauth/token" and r["method"] == "POST" for r in seen) == asked, "no refresh before every request"
