"""Fixtures. Setup never asserts, so an unimplemented provider fails inside the test body."""
import json, os, pathlib, uuid
from urllib.parse import quote
import httpx, pytest

BASE = os.environ.get("DS_BASE_URL")
ROOT = os.environ.get("DS_ROOT_TOKEN")
PROVIDER = os.environ.get("DS_PROVIDER", "conf")
PUBLIC_HOST = os.environ.get("DS_PUBLIC_HOST") or httpx.URL(BASE or "http://unset").netloc.decode()
HUMAN = json.loads(os.environ.get("DS_HUMAN_HEADERS") or '{"Tailscale-User-Login": "conformance@example.com"}')
EXAMPLES = pathlib.Path(__file__).resolve().parents[2] / "examples"
collect_ignore = ["doctests"]   # agent-run doc tests, not conformance; their results/ hold whole environments


def pytest_configure(config):
    config.addinivalue_line("markers", "capability(name): needs a capability a relay may lack; skips only on a relay that lacks it")
    config.addinivalue_line("markers", "signin: needs the /connect sign-in pages; skips on a relay")
    if not BASE or not ROOT:
        pytest.exit("DS_BASE_URL and DS_ROOT_TOKEN are required (see spec/conformance/README.md)", returncode=2)


SERVER_ERRORS = []


def _note_server_error(resp):
    if resp.status_code >= 500:
        SERVER_ERRORS.append(f"{resp.request.method} {resp.request.url.path} -> {resp.status_code}")


def client(token=ROOT):
    headers = {"Authorization": f"Bearer {token}"} if token else {}
    return httpx.Client(base_url=BASE, headers=headers, timeout=30, event_hooks={"response": [_note_server_error]})


@pytest.fixture(autouse=True)
def provider_survives():
    """Every test in the suite is also a negative test: no input earns a 5xx, and the provider still answers afterwards."""
    SERVER_ERRORS.clear()
    yield
    assert not SERVER_ERRORS, f"server errors: {SERVER_ERRORS}"
    try:
        httpx.get(BASE + "/whoami", timeout=10)
    except httpx.TransportError as error:
        pytest.fail(f"the provider stopped answering: {error!r}")


def expect(resp, status):
    """Assert a status and show the request and body when it differs."""
    assert resp.status_code == status, (
        f"{resp.request.method} {resp.request.url.path} -> {resp.status_code}, wanted {status}: {resp.text[:300]}")
    return resp


def body(resp, status=200):
    expect(resp, status)
    return resp.json()


def refused(resp, status, code=None):
    """A refusal must be legible: it names the reason and the thing to change, not only a status."""
    data = body(resp, status)
    assert data.get("message"), f"refusal has no message: {data}"
    assert "hint" in data, f"refusal has no hint: {data}"
    if code:
        assert data.get("error") == code, f"wanted error {code}: {data}"
    return data


def key_path(key):
    return quote(key, safe="/")


class NS:
    """One namespace reached with one token."""

    def __init__(self, path, token=ROOT):
        self.path, self.token, self.http = path, token, client(token)
        self.app = path.split("/")[1]

    def as_token(self, token):
        return NS(self.path, token)

    def url(self, rest):
        return f"/ns/{self.path}{rest}"

    def init(self, manifest):
        resp = self.http.post(self.url("/init"), json=manifest)
        if resp.status_code == 200:
            allow_plain_on_relay(self, session_profile())
        return resp

    def manifest(self):
        return self.http.get(self.url("/manifest"))

    def inspect(self):
        return self.http.get(self.url("/inspect"))

    def doc(self, col, key):
        return self.url(f"/docs/{col}/{key_path(key)}")

    def get(self, col, key):
        return self.http.get(self.doc(col, key))

    def put(self, col, key, data, if_version=None):
        return self.http.put(self.doc(col, key), json=data, headers=_iv(if_version))

    def patch(self, col, key, data, if_version=None):
        return self.http.patch(self.doc(col, key), json=data, headers=_iv(if_version))

    def delete(self, col, key, if_version=None):
        return self.http.delete(self.doc(col, key), headers=_iv(if_version))

    def list(self, col, **params):
        return self.http.get(self.url(f"/docs/{col}"), params=params)

    def kv(self, key):
        return self.url(f"/kv/{key_path(key)}")

    def blob(self, key):
        return self.url(f"/blobs/{key_path(key)}")

    def put_blob(self, key, data, content_type="image/png"):
        return self.http.put(self.blob(key), content=data, headers={"Content-Type": content_type})

    def sql(self, statement, params=()):
        return self.http.post(self.url("/sql"), json={"statement": statement, "params": list(params)})

    def grant(self, rights, ns=None, name=None, kind="device", **extra):
        return mint(ns or self.path, rights, name, kind, **extra)


def raw_url(ns, rest):
    """Keep percent-encoded dots. httpx collapses literal . and .. before sending, so those cannot reach a server."""
    base = ns.http.base_url
    return base.copy_with(raw_path=base.raw_path.rstrip(b"/") + ns.url(rest).encode())


def _iv(version):
    return {} if version is None else {"If-Version": str(version)}


def mint(ns, rights, name=None, kind="device", **extra):
    payload = {"ns": ns, "principal": {"kind": kind, "name": name or f"p-{uuid.uuid4().hex[:8]}"}, "rights": rights}
    return client().post("/grants", json={**payload, **extra})


def token_for(ns_path, rights, **kw):
    """A token, or a value that makes the test fail by assertion at its next request."""
    resp = mint(ns_path, rights, **kw)
    return resp.json().get("token", "no-token-issued") if resp.status_code == 200 else "no-token-issued"


def new_path(app=None):
    app = app or f"app-{uuid.uuid4().hex[:10]}"
    return f"{PROVIDER}/{app}/i-{uuid.uuid4().hex[:10]}"


def base_manifest(app, schema=1, sql=False):
    """A deliberately generic app. It is not any of the examples."""
    needs = {
        "kv": {"optional": True},
        "docs": {
            "items": {"key": "{id}", "sealed": False},
            "logs": {"key": "{ref}/{seq}", "sealed": False},
            "dated": {"key": "d/{monday}", "sealed": False},
            "typed": {"key": "{id}", "json_schema": "schemas/typed.json", "sealed": False},
            "other": {"key": "{id}", "sealed": False},
        },
        "blobs": {"optional": True, "pics": {"prefix": "pics/", "max_mb": 1, "types": ["image/*"]}},
    }
    files = {"schemas/typed.json": json.dumps(
        {"type": "object", "required": ["label"], "properties": {"label": {"type": "string"}}})}
    if sql:
        needs["sql"] = {"dialect": "duckdb", "init": ["sql/01.sql"], "tables": ["t"], "seed": ["sql/seed.sql"]}
        files["sql/01.sql"] = "CREATE TABLE t (id INTEGER, label VARCHAR)"
        files["sql/seed.sql"] = "INSERT INTO t VALUES (1, 'seeded')"
    return {"app": app, "schema": schema, "title": "Conformance", "needs": needs, "migrations": [],
            "custom_field": "kept", "files": files}


@pytest.fixture
def blank():
    return NS(new_path())


def _read_whoami():
    """The /whoami document, or None when the read failed: a non-200, or a body that is not a JSON object."""
    resp = client().get("/whoami")
    if resp.status_code != 200:
        return None
    try:
        doc = resp.json()
    except ValueError:
        return None
    return doc if isinstance(doc, dict) else None


def _whoami():
    """The /whoami document, or {} when it cannot be read. {} earns no skip."""
    doc = _read_whoami()
    return {} if doc is None else doc


def current_profile():
    """"relay" or "full". A missing value means full (CONTRACT §11)."""
    return "relay" if _whoami().get("profile") == "relay" else "full"


def skip_without_capability(name):
    """Skip only for a relay whose /whoami positively lists capabilities without name (CONTRACT §9).

    A full provider that drops a capability must fail the tests, not skip them."""
    doc = _whoami()
    if doc.get("profile") == "relay" and "capabilities" in doc and name not in doc["capabilities"]:
        pytest.skip(f"provider declares no {name} capability")


def skip_signin():
    if current_profile() == "relay":
        pytest.skip("relay profile: no sign-in pages")


_SESSION_PROFILE = None


def session_profile():
    """The profile, read once per session. NS.init asks on every call, and the daemon should not be asked each time."""
    global _SESSION_PROFILE
    if _SESSION_PROFILE is None:
        doc = _read_whoami()
        if doc is None:
            return "full"  # a failed read is not cached: the next init asks again
        _SESSION_PROFILE = "relay" if doc.get("profile") == "relay" else "full"
    return _SESSION_PROFILE


def allow_plain_on_relay(n, profile):
    """The suite's collections are plain, and a relay starts with allow_plain off (CONTRACT §9, §11).

    NS.init calls this, so every namespace the suite builds gets the setting, not only the `ns` fixture's."""
    if profile == "relay":
        expect(client().put(n.url("/settings"), json={"allow_plain": True}), 200)


@pytest.fixture
def profile():
    return current_profile()


@pytest.fixture
def needs_capability():
    return skip_without_capability


def apply_markers(node):
    """@pytest.mark.capability("kv") and @pytest.mark.signin are the markers CONTRACT §9 asks for."""
    for mark in node.iter_markers("capability"):
        skip_without_capability(*mark.args)
    if node.get_closest_marker("signin"):
        skip_signin()


@pytest.fixture(autouse=True)
def _relay_markers(request):
    apply_markers(request.node)


@pytest.fixture
def ns():
    n = NS(new_path())
    n.init_response = n.init(base_manifest(n.app))
    return n


@pytest.fixture
def has_sql():
    """Skip only on positive evidence that the provider has no sql."""
    resp = client().get("/whoami")
    if resp.status_code == 200 and "capabilities" in resp.json() and "sql" not in resp.json()["capabilities"]:
        pytest.skip("provider declares no sql capability")


@pytest.fixture
def sql_ns(has_sql):
    n = NS(new_path())
    n.init_response = n.init(base_manifest(n.app, sql=True))
    return n


def example(name):
    return json.loads((EXAMPLES / f"{name}.datastore.json").read_text())
