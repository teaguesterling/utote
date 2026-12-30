"""Where the data lives is the person's choice, in real browsers against two real stores. The promise under test: an app
never connects to a store that the person did not pick, so a cleared browser cannot start writing to the wrong one."""
import os, pathlib, re, shutil, subprocess, sys, tempfile, time, uuid
from urllib.parse import urlsplit
import httpx, pytest
from conftest import ADMIN, APP, BASE, HOST, PROVIDER, ROOT

pytestmark = pytest.mark.signin   # the choice page leads to each store's own /connect page (§11: a relay has none)

OTHER_PORT = 18792
OTHER_HOST = f"localhost:{OTHER_PORT}"
OTHER = f"http://{OTHER_HOST}"
PAGE = f"{APP}/choice.html"
STORES = (HOST, OTHER_HOST)


@pytest.fixture(scope="module")
def other_store(servers):
    data = tempfile.mkdtemp()
    env = {**os.environ, "DS_DATA_DIR": data, "DS_ROOT_TOKEN": "root", "DS_PORT": str(OTHER_PORT),
           "DS_HUMAN_ADMINS": f"owner@example.com={PROVIDER}", "PYTHONDONTWRITEBYTECODE": "1"}
    daemon = subprocess.Popen([sys.executable, "-m", "utotepy"], cwd=ROOT, env=env)
    for _ in range(300):
        try:
            httpx.get(OTHER + "/whoami")
            break
        except httpx.TransportError:
            time.sleep(0.1)
    yield
    daemon.terminate()
    daemon.wait(timeout=10)
    shutil.rmtree(data, ignore_errors=True)


@pytest.fixture
def person(context, other_store):
    """A signed-in browser. The proxy adds the name, so the page neither sends nor sees the header. Records which store hears each request."""
    ctx = context()
    for base in (BASE, OTHER):
        ctx.route(re.compile(re.escape(base)), lambda route: route.continue_(headers={**route.request.headers, **ADMIN}))
    heard = []
    ctx.on("request", lambda r: heard.append(urlsplit(r.url).netloc) if urlsplit(r.url).netloc in STORES else None)
    return ctx, heard


def visit(ctx, url=PAGE):
    page = ctx.new_page()
    page.goto(url)
    page.wait_for_selector("body[data-settled]")
    return page


def connect_on_store_page(page):
    """Fill the store's own connect page, and return the namespace."""
    ns = f"{PROVIDER}/choice/i-{uuid.uuid4().hex[:8]}"
    page.wait_for_selector("#ns")
    page.fill("#ns", ns)
    page.get_by_role("button", name=re.compile("Connect")).click()
    page.wait_for_url(re.compile(re.escape(PAGE)))
    page.wait_for_selector("#app:not([hidden])")
    return ns


def has_note(base, ns, text):
    r = httpx.get(f"{base}/ns/{ns}/docs/notes/first", headers={"Authorization": "Bearer root"})
    return r.status_code == 200 and r.json()["body"] == {"text": text}


def test_a_first_visit_asks_and_no_store_hears_anything(person):
    ctx, heard = person
    page = visit(ctx)
    assert page.is_visible("#use-default") and HOST in page.inner_text("#use-default")
    assert not page.is_visible("#app")
    assert heard == []


def test_the_default_store_takes_one_tap_then_its_own_connect_page(person):
    ctx, _ = person
    page = visit(ctx)
    page.click("#use-default")
    ns = connect_on_store_page(page)
    assert HOST in page.inner_text("#where")
    page.click("#add")
    page.wait_for_selector("#saved")
    assert has_note(BASE, ns, "hello")


def test_data_goes_only_to_the_store_the_person_picked(person):
    ctx, heard = person
    page = visit(ctx)
    page.fill("#other-host", OTHER_HOST)
    page.click("#use-other")
    ns = connect_on_store_page(page)
    assert OTHER_HOST in page.inner_text("#where")
    page.click("#add")
    page.wait_for_selector("#saved")
    assert has_note(OTHER, ns, "hello")
    assert not has_note(BASE, ns, "hello")
    assert HOST not in heard, "the default store must hear nothing"
    heard.clear()
    page.reload()
    page.wait_for_selector("#app:not([hidden])")
    assert OTHER_HOST in page.inner_text("#where")
    assert HOST not in heard, "a later visit stays on the chosen store"


def test_a_cleared_browser_asks_again_and_writes_nothing(person):
    ctx, heard = person
    page = visit(ctx)
    page.fill("#other-host", OTHER_HOST)
    page.click("#use-other")
    connect_on_store_page(page)
    page.evaluate("localStorage.clear()")
    heard.clear()
    page.reload()
    page.wait_for_selector("body[data-settled]")
    assert page.is_visible("#use-default") and not page.is_visible("#app")
    assert heard == [], "neither store hears anything until a tap"


def test_a_host_in_the_link_changes_nothing(person):
    """Otherwise a stranger's link could point this app at the stranger's store."""
    ctx, heard = person
    page = visit(ctx, f"{PAGE}?host={OTHER_HOST}&store={OTHER_HOST}")
    assert HOST in page.inner_text("#use-default")
    assert page.input_value("#other-host") == ""
    assert heard == []


def test_a_bad_address_shows_a_message_and_goes_nowhere(person):
    ctx, heard = person
    page = visit(ctx)
    page.fill("#other-host", "evil.example/connect?x=")
    page.click("#use-other")
    page.wait_for_function("document.getElementById('message').textContent.length > 0")
    assert page.url == PAGE and heard == []


def test_a_store_that_cannot_be_reached_is_named_and_the_default_stays_out(person):
    """A saved store being down is no reason to start writing somewhere else."""
    ctx, heard = person
    page = visit(ctx)
    page.evaluate("localStorage.setItem('ds', 'ds://token@localhost:1/home/choice/gone')")
    page.reload()
    page.wait_for_selector("body[data-settled]")
    assert "localhost:1" in page.inner_text("#message")
    assert not page.is_visible("#app")
    assert heard == []


def test_forgetting_returns_to_the_choice_and_says_the_data_stays(person):
    ctx, _ = person
    page = visit(ctx)
    page.click("#use-default")
    ns = connect_on_store_page(page)
    page.click("#add")
    page.wait_for_selector("#saved")
    page.click("#forget")
    page.wait_for_selector("#use-default:visible")
    assert page.evaluate("localStorage.getItem('ds')") is None
    assert has_note(BASE, ns, "hello"), "leaving a store on this device deletes nothing there"


def settle_on(page, saved):
    page.evaluate(f"localStorage.setItem('ds', {saved!r})")
    page.reload()
    page.wait_for_selector("body[data-settled]")


def test_a_saved_store_being_down_offers_no_other_store(person):
    """Down is not gone: the person stays on that store, and no other one is offered."""
    ctx, heard = person
    page = visit(ctx)
    settle_on(page, "ds://token@localhost:1/home/choice/gone")
    assert not page.is_visible("#use-default")
    assert not page.is_visible("#other")
    assert page.is_visible("#retry") and page.is_visible("#leave")
    assert heard == []
    assert page.evaluate("localStorage.getItem('ds')").endswith("@localhost:1/home/choice/gone")


def test_a_revoked_token_gets_the_same_panel_as_an_outage(person):
    # a real store, a token it does not know: 401
    ctx, heard = person
    page = visit(ctx)
    settle_on(page, f"ds://no_such_token@{HOST}/home/choice/main")
    assert page.is_visible("#leave") and not page.is_visible("#use-default")


def test_leaving_a_down_store_is_a_separate_tap_and_only_then_asks(person):
    ctx, heard = person
    page = visit(ctx)
    settle_on(page, "ds://token@localhost:1/home/choice/gone")
    page.click("#leave")
    assert page.is_visible("#use-default")
    assert "still in that store" in page.inner_text("#message")
    assert heard == []


def test_trying_again_reaches_the_saved_store_when_it_is_back(person):
    ctx, heard = person
    page = visit(ctx)
    page.click("#use-default")
    connect_on_store_page(page)   # a real token, bound to this app's origin
    saved = page.evaluate("localStorage.getItem('ds')")
    down = lambda route: route.abort()
    pattern = re.compile(re.escape(BASE + "/whoami"))
    ctx.route(pattern, down)   # registered after the proxy, so it answers first
    settle_on(page, saved)
    assert page.is_visible("#retry") and not page.is_visible("#use-default")
    ctx.unroute(pattern, down)   # the store is back
    page.click("#retry")
    page.wait_for_selector("#app:not([hidden])")
    assert HOST in page.inner_text("#where")
    assert not page.is_visible("#use-default")
    assert page.evaluate("localStorage.getItem('ds')") == saved
