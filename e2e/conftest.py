"""Real browsers against a real daemon. App origin http://localhost:<port>; hostile origin http://127.0.0.1:<port>, a different site."""
import functools, http.server, os, pathlib, shutil, socketserver, subprocess, sys, tempfile, threading, time, uuid
import httpx, pytest
from playwright.sync_api import sync_playwright

ROOT = pathlib.Path(__file__).resolve().parent.parent
DAEMON_PORT, STATIC_PORT = 18790, 18791
HOST = f"localhost:{DAEMON_PORT}"
BASE = f"http://{HOST}"
APP = f"http://localhost:{STATIC_PORT}"
EVIL = f"http://127.0.0.1:{STATIC_PORT}"
ADMIN = {"Tailscale-User-Login": "owner@example.com"}
PROVIDER = "home"


class Static(http.server.SimpleHTTPRequestHandler):
    extensions_map = {**http.server.SimpleHTTPRequestHandler.extensions_map, ".js": "text/javascript"}

    def translate_path(self, path):
        name = path.split("?")[0].lstrip("/")
        base = pathlib.PurePosixPath(name).name
        if name == "addons/sql-server.js":   # the utote.js sql add-on, at its own path only (B8): supper.html imports /addons/sql-server.js
            return str(ROOT / "clients/utote.js" / name)
        if base in ("adapter.js", "firestore-shim.js", "household.js", "local-provider.js", "pairing.js", "ring.js", "unlock.js"):   # utote.js, by name, at any path (demo.js imports ../clients/utote.js/)
            return str(ROOT / "clients/utote.js" / base)
        if name in ("demo.js", "demo.html"):
            return str(ROOT / "examples" / name)
        other = ROOT / "e2e/apps" / pathlib.PurePosixPath(name).name
        return str(other if name and other.is_file() else ROOT / "e2e/app.html")

    def end_headers(self):
        if self.path.endswith(".json"):   # the store's connect page fetches a manifest from the app's origin
            self.send_header("Access-Control-Allow-Origin", "*")
        super().end_headers()

    def log_message(self, *a):
        pass


def pytest_configure(config):
    config.addinivalue_line("markers", "capability(name): needs a capability a relay may lack; skips only on a relay that lacks it")
    config.addinivalue_line("markers", "signin: needs the /connect sign-in pages; skips on a relay")


RELAY = os.environ.get("E2E_SERVER", "utotepy") == "relay"   # E2E_SERVER=relay runs the same browsers against a local utote.php
RELAY_SCRIPT = ROOT / "servers/utote.php/run-local.sh"


RELAY_POD = "relay-e2e"


def _relay(cmd):
    env = {**os.environ, "PORT": str(DAEMON_PORT), "POD": RELAY_POD, "ROOT_TOKEN": "root", "PUBLIC_HOST": HOST}
    subprocess.run(["bash", str(RELAY_SCRIPT), cmd], env=env, check=True, stdout=subprocess.DEVNULL)


def relay_kept():
    """All that the relay keeps: every row of its database, and what its server printed. Backslashes are taken out: they are only the dump's quoting."""
    def said(*cmd):
        r = subprocess.run(["podman", *cmd], check=True, capture_output=True, text=True, errors="replace")
        return (r.stdout + r.stderr).replace("\\", "")
    return {"rows": said("exec", RELAY_POD + "-db", "mariadb-dump", "-urelay", "-prelay-local", "--skip-extended-insert", "relay"), "log": said("logs", RELAY_POD + "-php")}


def _static():
    socketserver.TCPServer.allow_reuse_address = True
    site = socketserver.ThreadingTCPServer(("127.0.0.1", STATIC_PORT), Static)
    threading.Thread(target=site.serve_forever, daemon=True).start()
    return site


@pytest.fixture(autouse=True)
def relay_markers(request):
    """CONTRACT §11: a relay leaves out sql, plans and the /connect sign-in pages, and lists what it offers. On the relay target a test
    marked capability(name) skips when the relay does not list name, and a test marked signin always skips, by name in the report."""
    if not RELAY:
        return
    for mark in request.node.iter_markers("capability"):
        have = httpx.get(BASE + "/whoami", headers={"Authorization": "Bearer root"}).json().get("capabilities", [])
        missing = [c for c in mark.args if c not in have]
        if missing:
            pytest.skip(f"relay profile: no {', '.join(missing)}")
    if request.node.get_closest_marker("signin"):
        pytest.skip("relay profile: no sign-in pages")


@pytest.fixture(scope="session")
def servers():
    if RELAY:
        _relay("up")
        site = _static()
        yield
        site.shutdown()
        site.server_close()
        _relay("down")
        return
    data = tempfile.mkdtemp()
    env = {**os.environ, "DS_DATA_DIR": data, "DS_ROOT_TOKEN": "root", "DS_PORT": str(DAEMON_PORT),
           "DS_HUMAN_ADMINS": f"owner@example.com={PROVIDER}", "PYTHONDONTWRITEBYTECODE": "1"}
    daemon = subprocess.Popen([sys.executable, "-m", "utotepy"], cwd=ROOT, env=env)
    for _ in range(100):
        try:
            httpx.get(BASE + "/whoami")
            break
        except httpx.TransportError:
            time.sleep(0.1)
    site = _static()
    yield
    site.shutdown()
    site.server_close()
    daemon.terminate()
    shutil.rmtree(data, ignore_errors=True)


@pytest.fixture(scope="session")
def root(servers):
    return httpx.Client(base_url=BASE, headers={"Authorization": "Bearer root"})


@pytest.fixture(scope="session")
def playwright():
    """One for the whole run, because Playwright's sync API allows only one at a time."""
    with sync_playwright() as p:
        yield p


@pytest.fixture(scope="session", params=os.environ.get("E2E_BROWSERS", "chromium,firefox,webkit").split(","))
def browser(request, servers, playwright):
    instance = getattr(playwright, request.param).launch()
    yield instance
    instance.close()


def init_ns(root, path, manifest):
    """init, and on the relay target turn plain collections on: a relay starts with them off (§11), and these tests write plain ones."""
    resp = root.post(f"/ns/{path}/init", json=manifest)
    if RELAY and resp.status_code == 200:
        assert root.put(f"/ns/{path}/settings", json={"allow_plain": True}).status_code == 200
    return resp


@pytest.fixture
def ns(root):
    app = "app-" + uuid.uuid4().hex[:8]
    path = f"{PROVIDER}/{app}/i-{uuid.uuid4().hex[:8]}"
    manifest = {"app": app, "schema": 1, "needs": {"kv": {}, "docs": {"checks": {"key": "checks/{monday}", "sealed": False}}, "blobs": {"pics": {"prefix": "pics/"}}}}
    assert init_ns(root, path, manifest).status_code == 200
    return path


@pytest.fixture
def context(browser):
    """A separate person's browser, with its own storage."""
    made = []

    def make(**kw):
        made.append(browser.new_context(**kw))
        return made[-1]

    yield make
    for c in made:
        c.close()


def open_app(ctx, origin=APP, path="/app.html"):
    page = ctx.new_page()
    page.goto(origin + path)
    page.wait_for_function("window.ready === true")
    return page
