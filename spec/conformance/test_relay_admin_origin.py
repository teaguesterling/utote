"""A relay's admin page on another origin (CONTRACT §11 **The admin origin**), the POST /grants lock, and the CSP of its pages.
The origin tests need DS_ADMIN_ORIGIN, equal to the relay's admin_origin setting. The lock test needs RELAY_SQL, a command that reads
SQL on stdin and prints bare rows."""
import os, re, shlex, subprocess, time, uuid
import httpx
import pytest
from conftest import body, client, current_profile, expect, refused
from test_dpop import new_key, thumbprint
from test_relay_admin import APP, CLI, SELF, Key, account, ask, cli, made, redeem

ADMIN = os.environ.get("DS_ADMIN_ORIGIN")
SQL = os.environ.get("RELAY_SQL")


@pytest.fixture(autouse=True)
def relay_only():
    if current_profile() != "relay":
        pytest.skip("this provider is not a relay")


@pytest.fixture
def page():
    if not (ADMIN and CLI):
        pytest.skip("set DS_ADMIN_ORIGIN and RELAY_CLI")


def sql(text):
    return subprocess.run(shlex.split(SQL), input=text, capture_output=True, text=True, timeout=30, check=True).stdout.strip()


def enrol(right="manage", node=""):
    key = new_key()
    out = cli("admin-invite", right, "Owner phone", node, *([thumbprint(key)] if right == "admin" else []))
    found = re.match(re.escape(ADMIN) + r"/#code=([^&]+)&invite=1&host=", out.stdout)
    assert out.returncode == 0 and found, f"no link on the admin origin: {out.returncode} {out.stderr[:200]}"
    refused(redeem(found[1], key, SELF), 403, "origin_refused")
    return Key(redeem(found[1], key, ADMIN), key, ADMIN)


def preflight(path, method, origin):
    return client(None).options(path, headers={"Origin": origin, "Access-Control-Request-Method": method})


def acao(reply):
    return reply.headers.get("access-control-allow-origin")


def grant(origins, rights=("admin",), ns=None):
    return body(client().post("/grants", json={"ns": ns or account(), "principal": {"kind": "device", "name": f"g-{uuid.uuid4().hex[:8]}"},
                                               "rights": list(rights), "origins": origins}))


def test_no_cors_on_grants_before_an_admin_key_lists_the_origin(page):
    if not SQL or sql(f"SELECT COUNT(*) FROM grants WHERE origins LIKE '%{httpx.URL(ADMIN).host}%';") != "0":
        pytest.skip("needs RELAY_SQL and a database with no admin key yet")
    refused_preflight = preflight("/grants", "GET", ADMIN)
    assert refused_preflight.status_code == 403 and acao(refused_preflight) is None


@pytest.mark.parametrize("right", ["manage", "admin"])
def test_an_admin_key_lists_the_admin_origin_and_reads_and_revokes_from_it(page, right):
    node = account()
    key = enrol(right, node)
    target = grant([], ["read"], node)["id"]
    for path, method in (("/grants", "GET"), (f"/grants/{target}", "DELETE")):
        p = preflight(path, method, ADMIN)
        assert (p.status_code, acao(p)) == (204, ADMIN)
        assert p.headers["access-control-allow-methods"] == method   # no other method rides on this preflight (utote-9b, fix 3)
    listing = key("GET", f"/grants?ns={node}", params={"ns": node})
    assert acao(expect(listing, 200) or listing) == ADMIN
    assert [g["origins"] for g in listing.json()["items"] if g["principal"]["name"] == "Owner phone"] == [[ADMIN]]
    gone = key("DELETE", f"/grants/{target}")
    assert (gone.status_code, acao(gone)) == (200, ADMIN)
    client().delete(f"/grants/{[g['id'] for g in listing.json()['items'] if g['principal']['name'] == 'Owner phone'][0]}")
    after = key("GET", f"/grants?ns={node}", params={"ns": node})
    assert (after.status_code, acao(after)) == (401, ADMIN)   # a revoked key's page can read why


def test_grants_cors_covers_no_other_origin_and_no_other_method(page):
    enrol(node=account())
    other = "https://other.example"
    grant([other])   # an admin grant that lists some other origin by name
    for path, method, origin in (("/grants", "GET", other), ("/grants/x", "DELETE", other), ("/grants", "GET", "null"),
                                 ("/grants", "POST", ADMIN), ("/grants", "DELETE", ADMIN), ("/grants/x", "GET", ADMIN)):
        p = preflight(path, method, origin)
        assert (p.status_code, acao(p)) == (403, None), (path, method, origin)
    admin = enrol("admin", account())
    minted = admin("POST", "/grants", json={})
    assert acao(minted) is None


def test_grants_refuses_a_write_that_comes_from_the_admin_origin(page):
    """utote-10 finding 1. A browser sends POST with no preflight check of the method, so the relay itself refuses."""
    node = account()
    admin = grant([ADMIN], ["admin"], node)
    name = f"ridden-{uuid.uuid4().hex[:8]}"
    new = {"ns": node, "principal": {"kind": "device", "name": name}, "rights": ["read"]}
    for method, path in (("POST", "/grants"), ("PUT", "/grants"), ("PATCH", f"/grants/{admin['id']}"), ("POST", f"/grants/{admin['id']}")):
        r = client(admin["token"]).request(method, path, json=new, headers={"Origin": ADMIN})
        refused(r, 403, "forbidden")
        assert acao(r) is None
    names = lambda: [g["principal"]["name"] for g in body(client().get("/grants", params={"ns": node}))["items"]]
    assert name not in names()
    expect(client(admin["token"]).post("/grants", json=new), 200)   # the control: no Origin
    assert names().count(name) == 1


def test_a_manage_key_invites_from_the_admin_origin(page):
    node = account()
    m = enrol(node=node)
    p = preflight("/invites", "POST", ADMIN)
    assert (p.status_code, acao(p)) == (204, ADMIN)
    r = m("POST", "/invites", json=ask(made(node).path))
    assert (r.status_code, acao(r)) == (200, ADMIN)


def test_a_grant_in_flight_does_not_outlive_a_revoke_of_its_maker():
    """CISO F-a. Another transaction revokes the maker and stays open while the maker asks for a grant."""
    if not SQL:
        pytest.skip("set RELAY_SQL")
    node = account()
    admin = grant([], ["admin"], node)
    holder = subprocess.Popen(shlex.split(SQL), stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, text=True)
    holder.stdin.write(f"BEGIN; UPDATE grants SET revoked = 1 WHERE id = '{admin['id']}'; SELECT SLEEP(3); COMMIT;\n")
    holder.stdin.close()
    time.sleep(1)
    assert holder.poll() is None
    started = time.monotonic()
    reply = client(admin["token"]).post("/grants", json={"ns": node, "principal": {"kind": "device", "name": "late"}, "rights": ["read"]})
    waited = time.monotonic() - started
    assert holder.wait(10) == 0
    refused(reply, 401, "unauthenticated")
    assert waited > 1, waited
    assert sql(f"SELECT COUNT(*) FROM grants WHERE made_by = '{admin['id']}';") == "0"


@pytest.mark.parametrize("method", ["GET", "HEAD"])
def test_the_page_at_the_root_has_a_strict_csp(method):
    r = client(None).request(method, "/")
    assert r.headers["content-type"].startswith("text/html")
    csp = {d.split()[0]: d.split()[1:] for d in r.headers.get("content-security-policy", "").split(";") if d.strip()}
    for directive in ("default-src", "frame-ancestors", "base-uri", "form-action"):
        assert csp.get(directive) == ["'none'"], (directive, csp)
    assert "script-src" not in csp and not any("unsafe" in v or v == "*" for values in csp.values() for v in values)
    assert r.headers["x-frame-options"] == "DENY"
    if method == "GET":
        nonce = next(v for v in csp["style-src"] if v.startswith("'nonce-"))[7:-1]
        assert re.findall(r"<style[^>]*>", r.text) == [f'<style nonce="{nonce}">'] and not re.search(r"<script|\sstyle=|\son\w+=", r.text)
