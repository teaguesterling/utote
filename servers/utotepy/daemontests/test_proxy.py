"""The login proxy that docs/guides/developers.md tells an operator to run, measured with real Caddy, the real Caddyfile, a real
daemon and a small login service. The daemon's own checks are in test_signin.py. These check the route list: a route on
the wrong side of it either locks out a person with an invite, or lets a client name itself. Caddy missing is a failure."""
import http.server, os, pathlib, shutil, subprocess, sys, threading, time
import httpx, pytest

ROOT = pathlib.Path(__file__).resolve().parents[3]
FIRST_PORT = int(os.environ.get("DS_PROXY_PORT_BASE", 18795))   # three ports in a row: a second job on the machine sets its own base
PROXY_PORT, DAEMON_PORT, LOGIN_PORT = FIRST_PORT, FIRST_PORT + 1, FIRST_PORT + 2
BASE = f"http://localhost:{PROXY_PORT}"
OWNER, HEADER, SECRET = "sam@example.com", "X-Forwarded-Email", "proxy-secret-for-tests"
RETURN = "https://app.example/page"
ROOT_TOKEN = {"Authorization": "Bearer root"}
SIGNED_IN = {"Cookie": "session=sam"}
FORGED = {HEADER: OWNER, "X-DS-Proxy-Secret": SECRET}


class Login(http.server.BaseHTTPRequestHandler):
    """Stands in for oauth2-proxy or a similar service: yes with a name for a known session, and no for anyone else."""
    def do_GET(self):
        known = "session=sam" in self.headers.get("Cookie", "")
        self.send_response(200 if known else 401)
        if known:
            self.send_header(HEADER, OWNER)
        self.send_header("X-Who", "login-service")
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


def wait_for(url):
    for _ in range(300):
        try:
            return httpx.get(url, timeout=1)
        except httpx.TransportError:
            time.sleep(0.1)
    raise AssertionError(f"{url} did not start")


@pytest.fixture(scope="module")
def store(tmp_path_factory):
    caddy = shutil.which("caddy")
    assert caddy, "Caddy is not installed, so the proxy's route list has not been measured"
    login = http.server.ThreadingHTTPServer(("127.0.0.1", LOGIN_PORT), Login)
    threading.Thread(target=login.serve_forever, daemon=True).start()
    env = {**os.environ, "DS_DATA_DIR": str(tmp_path_factory.mktemp("data")), "DS_ROOT_TOKEN": "root", "DS_PORT": str(DAEMON_PORT),
           "DS_HUMAN_ADMINS": f"{OWNER}=home", "DS_HUMAN_HEADER": HEADER, "DS_HUMAN_SECRET": SECRET,
           "STORE_SITE": BASE, "DS_UPSTREAM": f"127.0.0.1:{DAEMON_PORT}", "LOGIN_SERVICE": f"127.0.0.1:{LOGIN_PORT}", "PYTHONDONTWRITEBYTECODE": "1"}
    daemon = subprocess.Popen([sys.executable, "-m", "utotepy"], cwd=ROOT, env=env)
    proxy = subprocess.Popen([caddy, "run", "--adapter", "caddyfile", "--config", os.environ.get("DS_TEST_CADDYFILE", str(ROOT / "examples/proxy/Caddyfile"))], env=env,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_for(f"http://127.0.0.1:{DAEMON_PORT}/whoami")
        wait_for(f"{BASE}/whoami")
        manifest = {"app": "a", "schema": 1, "migrations": [], "needs": {"docs": {"n": {"key": "{id}", "sealed": False}}}}
        assert httpx.post(f"{BASE}/ns/home/a/one/init", headers=ROOT_TOKEN, json=manifest).status_code < 300
        yield
    finally:
        for process in (proxy, daemon):
            process.terminate()
            process.wait(timeout=10)
        login.shutdown()


def approve(headers):
    return httpx.post(f"{BASE}/connect/approve", headers=headers, json={"app": "a", "return": RETURN, "ns": "home/a/one", "rights": ["read"]})


PERSON_ROUTES = [("GET", f"/connect?app=a&return={RETURN}"), ("GET", "/connect/plans"), ("POST", "/connect/approve"),
                 ("GET", "/ns/home/a/one/plans"), ("POST", "/ns/home/a/one/plans/p1/approve"), ("POST", "/ns/home/a/one/plans/p1/rollback")]


@pytest.mark.parametrize("method,path", PERSON_ROUTES)
def test_with_no_session_the_login_service_answers(store, method, path):
    r = httpx.request(method, BASE + path)
    assert r.status_code == 401 and r.headers.get("x-who") == "login-service"


@pytest.mark.parametrize("method,path", PERSON_ROUTES)
def test_a_client_cannot_sign_itself_in_on_a_person_route(store, method, path):
    r = httpx.request(method, BASE + path, headers=FORGED)
    assert r.status_code == 401 and r.headers.get("x-who") == "login-service"


def test_a_session_signs_the_person_in(store):
    assert "Namespace" in httpx.get(f"{BASE}/connect?app=a&return={RETURN}", headers=SIGNED_IN).text
    assert RETURN + "#code=" in approve(SIGNED_IN).json()["redirect"]
    assert httpx.get(f"{BASE}/ns/home/a/one/plans", headers=SIGNED_IN).status_code == 200


def test_a_session_cannot_claim_another_name(store):
    """The name comes from the login service. A name the client sends must be gone before the daemon reads it."""
    other = {**SIGNED_IN, HEADER: "stranger@example.com", "X-DS-Proxy-Secret": "wrong"}
    assert approve(other).status_code == 200
    stranger = httpx.get(f"{BASE}/connect?app=a&return={RETURN}", headers=other).text
    assert "home/a/main" in stranger, "the guess comes from the signed-in person's own node"


@pytest.mark.parametrize("path", ["/whoami", "/ns/home/a/one/docs/n", "/connect/redeem"])
def test_forged_headers_on_an_open_route_prove_nothing(store, path):
    """If the proxy added its secret on these routes, a client's own name would be believed."""
    r = httpx.post(BASE + path, headers=FORGED, json={"code": "x"}) if path.endswith("redeem") else httpx.get(BASE + path, headers=FORGED)
    assert r.status_code in (401, 410), r.text


def test_forged_headers_with_a_token_do_not_make_a_person(store):
    r = httpx.post(f"{BASE}/ns/home/a/one/plans/p1/approve", headers={**ROOT_TOKEN, **FORGED}, json={"sha256": "x"})
    assert r.status_code == 403 and r.json()["error"] == "human_required"


def test_a_query_that_skips_the_login_does_not_make_a_person(store):
    """invite=x skips the login on these paths, so nothing else may vouch for a client there."""
    r = httpx.post(f"{BASE}/connect/approve?invite=x", headers=FORGED, json={"app": "a", "return": RETURN, "ns": "home/a/one", "rights": ["read"]})
    assert r.status_code == 403 and r.json()["error"] == "human_required"
    assert "Plans" not in httpx.get(f"{BASE}/connect/plans?invite=x", headers=FORGED).text.split("</title>")[0]


def test_a_token_client_needs_no_session(store):
    """An agent proposes and reads plans with a token, and it has no browser to log in with."""
    assert httpx.get(f"{BASE}/whoami", headers=ROOT_TOKEN).status_code == 200
    assert httpx.get(f"{BASE}/ns/home/a/one/plans", headers=ROOT_TOKEN).status_code == 200


def test_a_person_with_an_invite_needs_no_login(store):
    """An invited person has no account here, and the invite is what admits them."""
    made = httpx.post(f"{BASE}/invites", headers=ROOT_TOKEN, json={"ns": "home/a/one", "rights": ["read"]})
    assert made.status_code < 300, made.text
    code = made.json()["url"].split("invite=")[1]
    page = httpx.get(f"{BASE}/connect?invite={code}")
    assert page.status_code == 200 and "login-service" not in page.headers.get("x-who", "")
    redeemed = httpx.post(f"{BASE}/invites/{code}/redeem", json={"principal": {"kind": "human", "name": "guest"}})
    assert redeemed.status_code < 300, redeemed.text


def test_an_app_can_redeem_its_code_with_no_login(store):
    """The app's page does this from its own origin, so a login redirect here would end every connect."""
    code = approve(SIGNED_IN).json()["redirect"].split("#code=")[1]
    wrong = httpx.post(f"{BASE}/connect/redeem", json={"code": "unknown"}, headers={"Origin": "https://app.example"})
    assert wrong.status_code == 410 and wrong.headers.get("x-who") != "login-service"
    right = httpx.post(f"{BASE}/connect/redeem", json={"code": code}, headers={"Origin": "https://app.example"})
    assert right.status_code == 200 and right.json()["connection_string"].startswith("ds://")
    assert right.headers.get("access-control-allow-origin") == "https://app.example"


def test_a_browser_preflight_reaches_the_daemon(store):
    r = httpx.options(f"{BASE}/ns/home/a/one/plans", headers={"Origin": "https://app.example", "Access-Control-Request-Method": "GET"})
    assert r.headers.get("x-who") != "login-service"
