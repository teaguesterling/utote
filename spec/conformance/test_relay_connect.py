"""A relay's connect page: a person signs in at the web server, and approves an app (CONTRACT §11 **The connect page**, §12).

It needs a test server that stands in for the web server's sign-in: DS_SIGNIN_HEADER names the request header whose value the server
treats as the verified user name (servers/utote.php/e2e/signin-router.php), and RELAY_CLI runs the admin tool. Without them, and on a
full provider, this file skips."""
import os, re, shlex, subprocess, uuid
from urllib.parse import urlsplit
import httpx
import pytest
from conftest import BASE, body, client, current_profile, expect, new_path, refused, NS, base_manifest
from test_dpop import new_key, proof, thumbprint
from test_oauth import pkce_pair as pkce

HEADER = os.environ.get("DS_SIGNIN_HEADER")
CLI = os.environ.get("RELAY_CLI")
ACAO = "access-control-allow-origin"
SELF = f"{httpx.URL(BASE).scheme}://{httpx.URL(BASE).netloc.decode()}"


@pytest.fixture(autouse=True)
def relay_with_signin():
    if current_profile() != "relay":
        pytest.skip("relay connect tests: this provider is not a relay")
    if not HEADER or not CLI:
        pytest.skip("relay connect tests: set DS_SIGNIN_HEADER and RELAY_CLI")


def cli(*args):
    """The admin tool. Setup never asserts, so a relay without the command fails inside the test body."""
    return subprocess.run([*shlex.split(CLI), *args], capture_output=True, text=True, timeout=60)


@pytest.fixture
def people():
    """Maps a fresh login to a fresh account (a provider segment), and unmaps each one after the test."""
    made = []

    def person(node=None):
        login, node = f"p-{uuid.uuid4().hex[:10]}", node or f"a-{uuid.uuid4().hex[:10]}"
        cli("signin", login, node, "on")
        made.append((login, node))
        return login, node
    yield person
    for login, node in made:
        cli("signin", login, node, "off")


@pytest.fixture
def app():
    return f"app-{uuid.uuid4().hex[:8]}"


@pytest.fixture
def home():
    return f"https://home-{uuid.uuid4().hex[:10]}.example"


def as_person(login, **headers):
    c = client(None)
    if login is not None:
        c.headers[HEADER] = login
    c.headers.update({k.replace("_", "-"): v for k, v in headers.items()})
    return c


def page(login, app, home, /, **extra):
    return as_person(login).get("/connect", params={"app": app, "return": home + "/app", **extra}, headers={"Sec-Fetch-Site": "cross-site"})


def approval(ns, home, rights=("read", "write"), manifest=True, **extra):
    app = ns.split("/")[1]
    return {"app": app, "ns": ns, "rights": list(rights), "return": home + "/app?ds_state=s1",
            **({"manifest": base_manifest(app)} if manifest else {}), **extra}


def approve(login, doc, headers=None):
    return as_person(login).post("/connect/approve", json=doc, headers={"Origin": SELF, "Sec-Fetch-Site": "same-origin", **(headers or {})})


def code_of(resp, home):
    redirect = body(resp)["redirect"]
    assert redirect.startswith(home + "/app?ds_state=s1#code="), redirect
    return urlsplit(redirect).fragment.removeprefix("code=")


def token(code, home, key, **form):
    headers = {"Origin": home, **({"DPoP": proof(key, "POST", "/oauth/token")} if key else {})}
    return client(None).post("/oauth/token", data={"grant_type": "authorization_code", "code": code, **form}, headers=headers)


def alias(code, home, key, **extra):
    headers = {"Origin": home, "DPoP": proof(key, "POST", "/connect/redeem")}
    return client(None).post("/connect/redeem", json={"code": code, **extra}, headers=headers)


def uninitialized(ns):
    refused(client().get(f"/ns/{ns}/manifest"), 404, "not_initialized")


# --- (a) no signed-in person ---

def test_connect_with_no_signed_in_person_is_401_and_shows_no_page(people, app, home):
    people()
    reply = page(None, app, home)
    refused(reply, 401, "unauthenticated")
    assert "<" not in reply.text, "no page"


def test_approve_with_no_signed_in_person_is_401_and_makes_nothing(people, app, home):
    _, node = people()
    ns = f"{node}/{app}/main"
    refused(approve(None, approval(ns, home)), 401, "unauthenticated")
    uninitialized(ns)


@pytest.mark.parametrize("headers", [{"Authorization": "Basic {basic}"}, {"Remote-User": "{login}"}, {"Redirect-Remote-User": "{login}"}])
def test_a_name_the_client_sends_is_not_a_sign_in(people, app, home, headers):
    """PHP fills PHP_AUTH_USER from any Basic header, verified or not. Only the web server's verified name counts."""
    import base64
    login, _ = people()
    values = {"basic": base64.b64encode(f"{login}:made-up".encode()).decode(), "login": login}
    sent = {k: v.format(**values) for k, v in headers.items()}
    refused(client(None).get("/connect", params={"app": app, "return": home + "/app"}, headers=sent), 401, "unauthenticated")


def test_the_name_after_a_rewrite_counts(people, app, home):
    login, _ = people()
    c = client(None)
    c.headers["X-Test-Redirect-Remote-User"] = login
    expect(c.get("/connect", params={"app": app, "return": home + "/app"}), 200)


# --- (b) the page and the approval ---

def test_the_page_names_the_app_the_origin_and_the_rights_and_has_one_button(people, app, home):
    login, node = people()
    reply = expect(page(login, app, home), 200)
    assert reply.headers["content-type"].startswith("text/html")
    for text in (app, home, login, f"{node}/{app}/main", "read and write"):
        assert text in reply.text, text
    assert len(re.findall(r"<button\b", reply.text)) == 1
    csp = reply.headers["content-security-policy"]
    assert "frame-ancestors 'none'" in csp and "default-src 'none'" in csp
    assert reply.headers["referrer-policy"] == "no-referrer" and reply.headers["cache-control"] == "no-store"


def test_the_page_offers_the_instances_that_exist(people, app, home):
    login, node = people()
    ns = f"{node}/{app}/household"
    body(client().post(f"/ns/{ns}/init", json=base_manifest(app)))
    assert f'value="{ns}"' in expect(page(login, app, home), 200).text


def test_the_page_escapes_what_the_link_says(people, app, home):
    login, _ = people()
    manifest = home + "/m.json?x=</script><script>alert(1)</script>"
    reply = expect(page(login, app, home, manifest=manifest, code_challenge="</script><b>"), 200)
    assert "<script>alert" not in reply.text
    assert "</script><b>" not in reply.text


@pytest.mark.parametrize("params", [{"return": "http://far.example/"}, {"app": "Not An App"}, {"manifest": "https://other.example/m.json"}])
def test_the_page_refuses_a_bad_link(people, app, home, params):
    login, _ = people()
    refused(page(login, app, home, **params), 422)


def test_approve_gives_a_code_bound_to_the_challenge_and_the_origin(people, app, home):
    login, node = people()
    ns = f"{node}/{app}/main"
    verifier, challenge = pkce()
    code = code_of(approve(login, approval(ns, home, code_challenge=challenge, code_challenge_method="S256")), home)
    key = new_key()
    refused(token(code, "https://other.example", key, code_verifier=verifier), 403, "origin_refused")
    refused(token(code, home, key, code_verifier=pkce()[0]), 400, "invalid_grant")
    refused(token(code, home, key), 400, "invalid_grant")
    reply = token(code, home, key, code_verifier=verifier)   # none of the refusals spent the code
    data = body(reply)
    assert reply.headers.get(ACAO) == home
    assert data["token_type"] == "DPoP" and data["ns"] == ns and data["scope"] == f"{ns}:read {ns}:write"
    assert data["connection_string"].startswith(f"ds://{data['access_token']}@") and data["expires_in"] > 0
    t = data["access_token"]
    path = f"/ns/{ns}/manifest"
    headers = {"Authorization": f"DPoP {t}", "DPoP": proof(key, "GET", path, t), "Origin": home}
    body(client(None).get(path, headers=headers))
    who = client(None).get("/whoami", headers={"Authorization": f"DPoP {t}", "DPoP": proof(key, "GET", "/whoami", t), "Origin": "https://other.example"})
    refused(who, 403, "origin_refused")


def test_a_connected_device_may_invite_only_when_the_person_asks(people, app, home):
    login, node = people()
    ns = f"{node}/{app}/main"
    data = body(token(code_of(approve(login, approval(ns, home, ["read", "write", "invite"])), home), home, new_key()))
    assert data["scope"].split() == [f"{ns}:read", f"{ns}:write", f"{ns}:invite"]


@pytest.mark.parametrize("rights", [["admin"], ["write", "maintain"], ["write", "schema"], ["insert"], ["invite"], [], "write"])
def test_approve_offers_only_read_write_and_invite(people, app, home, rights):
    login, node = people()
    ns = f"{node}/{app}/main"
    doc = {**approval(ns, home), "rights": rights}
    refused(approve(login, doc), 422)
    uninitialized(ns)


@pytest.mark.parametrize("change", [{"dpop_jkt": "short"}, {"code_challenge": "short", "code_challenge_method": "S256"},
                                    {"code_challenge": "A" * 43, "code_challenge_method": "plain"}, {"return": "http://far.example/"}])
def test_approve_refuses_a_bad_field_and_makes_nothing(people, app, home, change):
    login, node = people()
    ns = f"{node}/{app}/main"
    refused(approve(login, {**approval(ns, home), **change}), 422)
    uninitialized(ns)


def test_a_code_for_a_key_takes_only_that_key(people, app, home):
    login, node = people()
    key = new_key()
    code = code_of(approve(login, approval(f"{node}/{app}/main", home, dpop_jkt=thumbprint(key))), home)
    refused(token(code, home, None), 401, "dpop_required")
    refused(token(code, home, new_key()), 401, "dpop_required")
    body(token(code, home, key))


# --- (c) one redeem ---

def test_the_code_redeems_once_at_the_token_endpoint(people, app, home):
    login, node = people()
    code = code_of(approve(login, approval(f"{node}/{app}/main", home)), home)
    body(token(code, home, new_key()))
    again = refused(token(code, home, new_key()), 400, "invalid_grant")
    assert again["error_description"] == again["message"] and code not in str(again)
    refused(alias(code, home, new_key()), 410, "code_used")


def test_the_alias_checks_the_verifier_and_redeems_once(people, app, home):
    login, node = people()
    verifier, challenge = pkce()
    code = code_of(approve(login, approval(f"{node}/{app}/main", home, code_challenge=challenge, code_challenge_method="S256")), home)
    refused(alias(code, home, new_key()), 400, "invalid_grant")
    body(alias(code, home, new_key(), code_verifier=verifier))
    refused(alias(code, home, new_key(), code_verifier=verifier), 410, "code_used")
    refused(token(code, home, new_key(), code_verifier=verifier), 400, "invalid_grant")


def test_a_verifier_for_a_code_with_no_challenge_is_refused(people, app, home):
    login, node = people()
    code = code_of(approve(login, approval(f"{node}/{app}/main", home)), home)
    refused(token(code, home, new_key(), code_verifier=pkce()[0]), 400, "invalid_grant")
    body(token(code, home, new_key(), redirect_uri=home + "/app?ds_state=s1"))


def test_a_redirect_uri_must_be_the_return(people, app, home):
    login, node = people()
    code = code_of(approve(login, approval(f"{node}/{app}/main", home)), home)
    refused(token(code, home, new_key(), redirect_uri=home + "/other"), 400, "invalid_grant")
    body(token(code, home, new_key()))


def test_an_invite_code_redeems_at_the_token_endpoint(people, app, home):
    login, node = people()
    ns = f"{node}/{app}/main"
    body(client().post(f"/ns/{ns}/init", json=base_manifest(app)))
    out = cli("invite", ns, "write", home + "/app")
    code = re.search(r"#code=([^&]+)&", out.stdout).group(1)
    refused(token(code, home, None), 401, "dpop_required")
    assert body(token(code, home, new_key()))["scope"] == f"{ns}:write"


def test_the_token_endpoint_takes_a_form_and_one_grant_type(home):
    json_body = client(None).post("/oauth/token", json={"grant_type": "authorization_code", "code": "x"}, headers={"Origin": home})
    refused(json_body, 400, "invalid_request")
    other = client(None).post("/oauth/token", data={"grant_type": "refresh_token", "refresh_token": "x"}, headers={"Origin": home})
    refused(other, 400, "unsupported_grant_type")
    assert other.headers.get(ACAO) == home
    expect(client(None).options("/oauth/token", headers={"Origin": home, "Access-Control-Request-Method": "POST"}), 204)


# --- (d) a fresh namespace, only under the person's account ---

def test_a_fresh_namespace_is_made_only_under_the_persons_account(people, app, home):
    mine, node = people()
    _, theirs = people()
    for ns in (f"{theirs}/{app}/main", f"{node}x/{app}/main"):
        refused(approve(mine, approval(ns, home)), 403, "forbidden")
        uninitialized(ns)
    ns = f"{node}/{app}/main"
    code_of(approve(mine, approval(ns, home)), home)
    assert body(client().get(f"/ns/{ns}/manifest"))["app"] == app


def test_a_person_mapped_to_one_instance_makes_no_other(people, app, home):
    node = f"a-{uuid.uuid4().hex[:10]}/{app}/one"
    login, _ = people(node)
    refused(approve(login, approval(node.rsplit("/", 1)[0] + "/two", home)), 403, "forbidden")
    code_of(approve(login, approval(node, home)), home)


def test_the_namespace_must_be_the_apps_and_a_new_one_needs_a_manifest(people, app, home):
    login, node = people()
    other = {**approval(f"{node}/other/main", home), "app": app}
    refused(approve(login, other), 422)
    uninitialized(f"{node}/other/main")
    ns = f"{node}/{app}/main"
    refused(approve(login, approval(ns, home, manifest=False)), 422)
    uninitialized(ns)
    body(client().post(f"/ns/{ns}/init", json=base_manifest(app)))
    code_of(approve(login, approval(ns, home, manifest=False)), home)   # an instance that exists needs none


def add_a_collection(m):
    m["needs"]["docs"]["added"] = {"key": "{id}", "sealed": False}


def seal_a_collection(m):
    m["needs"]["docs"]["other"]["sealed"] = True


def drop_a_collection(m):
    del m["needs"]["docs"]["other"]


@pytest.mark.parametrize("schema,change", [(2, add_a_collection), (1000000, add_a_collection), (2, seal_a_collection),
                                           (2, drop_a_collection), (1, add_a_collection)])
def test_an_approval_runs_init_only_for_a_new_instance(people, app, home, schema, change):
    """The page says "read and write", so an approval must not change a store that exists: any origin can name any app (CONTRACT §7
    "The page runs `init` if the instance is new", §11)."""
    login, node = people()
    ns = f"{node}/{app}/main"
    code_of(approve(login, approval(ns, home)), home)
    before = body(client().get(f"/ns/{ns}/manifest"))
    assert before["schema"] == 1 and before["needs"]["docs"] == base_manifest(app)["needs"]["docs"], "a new instance takes the manifest"
    other = base_manifest(app, schema)
    change(other)
    reply = approve(login, {**approval(ns, home), "manifest": other})
    assert body(client().get(f"/ns/{ns}/manifest")) == before
    data = body(token(code_of(reply, home), home, new_key()))
    assert data["scope"] == f"{ns}:read {ns}:write", "the app still gets its grant, on the manifest as it is"


# --- (e) a person mapped to no account ---

def test_a_person_mapped_to_no_account_gets_403(people, app, home):
    people()
    stranger = "p-stranger"
    refused(page(stranger, app, home), 403, "forbidden")
    ns = f"a-{uuid.uuid4().hex[:10]}/{app}/main"
    refused(approve(stranger, approval(ns, home)), 403, "forbidden")
    uninitialized(ns)


def test_unmapping_a_person_ends_their_approvals(people, app, home):
    login, node = people()
    people()   # the page stays served
    cli("signin", login, node, "off")
    refused(approve(login, approval(f"{node}/{app}/main", home)), 403, "forbidden")


# --- (f) cross-site requests ---

@pytest.mark.parametrize("headers,status,code", [
    ({"Origin": "https://evil.example", "Sec-Fetch-Site": "cross-site"}, 403, "cross_site"),
    ({"Origin": "https://evil.example", "Sec-Fetch-Site": "same-origin"}, 403, "cross_site"),
    ({"Sec-Fetch-Site": "same-site"}, 403, "cross_site"),
    ({"Origin": "null"}, 403, "cross_site"),
    ({"Content-Type": "text/plain"}, 415, "unsupported_media_type")])
def test_approve_refuses_a_cross_site_post(people, app, home, headers, status, code):
    login, node = people()
    ns = f"{node}/{app}/main"
    reply = approve(login, approval(ns, home), headers)
    refused(reply, status, code)
    assert ACAO not in reply.headers
    uninitialized(ns)


def test_a_preflight_to_approve_is_refused(people, home):
    people()
    reply = client(None).options("/connect/approve", headers={"Origin": home, "Access-Control-Request-Method": "POST"})
    assert expect(reply, 403) and ACAO not in reply.headers


# --- served or not: the probe an app uses (GET /connect/redeem) ---

def test_a_served_connect_page_answers_405_to_a_get_of_redeem(people, home):
    people()
    reply = client(None).get("/connect/redeem", headers={"Origin": home})
    refused(reply, 405)
    assert reply.headers.get(ACAO) == home


def test_a_relay_with_nobody_mapped_serves_no_connect_page(app, home):
    for line in cli("signins").stdout.splitlines():
        cli("signin", *line.split()[:2], "off")
    assert cli("signins").stdout.strip() == "", "the list is empty"
    probe = client(None).get("/connect/redeem", headers={"Origin": home})
    refused(probe, 404, "capability_not_declared")
    assert probe.headers.get(ACAO) == home
    for reply in (page(None, app, home), page("p-anyone", app, home), approve("p-anyone", approval(f"a-x/{app}/main", home))):
        refused(reply, 404, "capability_not_declared")


@pytest.mark.parametrize("path", ["/connect?invite=nothing", "/connect?user_code=BDFH-JKLM", "/connect/plans", "/connect/device"])
def test_the_other_sign_in_pages_stay_left_out(people, path):
    login, _ = people()
    refused(as_person(login).get(path), 404, "capability_not_declared")


@pytest.mark.parametrize("args", [["someone", "Bad Node", "on"], ["someone", "a/b/c/d", "on"], ["", "a-node", "on"], ["someone", "a-node", "maybe"]])
def test_the_admin_tool_refuses_a_bad_mapping(args):
    run = cli("signin", *args)
    assert run.returncode != 0 and "signin" in run.stderr
