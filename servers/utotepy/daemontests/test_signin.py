"""Sign-in without Tailscale. A login proxy vouches for a person, and the daemon believes it only with a secret that the
proxy adds. Without the secret, anyone who reaches the daemon could name themselves. In process, with no server."""
import pytest
from fastapi.testclient import TestClient
from utotepy.app import Config, create_app

OWNER = "sam@example.com"
RETURN = "https://app.example/page"
SECRET = "proxy-secret-for-tests"


def client(tmp_path, **env):
    settings = {"DS_DATA_DIR": str(tmp_path / "data"), "DS_ROOT_TOKEN": "root", "DS_HUMAN_ADMINS": f"{OWNER}=home", **env}
    return TestClient(create_app(Config(settings)), base_url="http://localhost", raise_server_exceptions=False)


@pytest.fixture
def proxied(tmp_path):
    return client(tmp_path, DS_HUMAN_HEADER="X-Forwarded-Email", DS_HUMAN_SECRET=SECRET)


def approve(c, headers):
    return c.post("/connect/approve", headers=headers, json={"app": "a", "return": RETURN, "ns": "home/a/one", "rights": ["read"]})


def plan_route_as_person(c, headers):
    """A person needs no token here, so this is the route where a forged name would be believed."""
    return c.get("/ns/home/a/one/plans", headers=headers)


NOT_A_PERSON = [
    pytest.param({"X-Forwarded-Email": OWNER}, id="login header alone"),
    pytest.param({"X-Forwarded-Email": OWNER, "X-DS-Proxy-Secret": "wrong"}, id="wrong secret"),
    pytest.param({"X-Forwarded-Email": OWNER, "X-DS-Proxy-Secret": ""}, id="empty secret"),
    pytest.param({"X-Forwarded-Email": OWNER, "X-DS-Proxy-Secret": "sécret".encode("utf-8")}, id="bytes that are not ascii"),
    pytest.param({"X-DS-Proxy-Secret": SECRET}, id="secret with no login"),
]


@pytest.mark.parametrize("headers", NOT_A_PERSON)
def test_without_the_secret_nobody_is_a_person(proxied, headers):
    r = approve(proxied, headers)
    assert (r.status_code, r.json()["error"]) == (403, "human_required")
    for path in (f"/connect?app=a&return={RETURN}", "/connect/plans"):
        page = proxied.get(path, headers=headers)
        assert page.status_code == 200 and "Namespace" not in page.text and "Plans" not in page.text.split("</title>")[0]
        assert "signed in" in page.text


@pytest.mark.parametrize("headers", NOT_A_PERSON)
def test_a_forged_name_gets_no_plan_access(proxied, headers):
    assert plan_route_as_person(proxied, headers).status_code == 401


def test_with_the_secret_the_named_person_signs_in(proxied):
    headers = {"X-Forwarded-Email": OWNER, "X-DS-Proxy-Secret": SECRET}
    assert "Namespace" in proxied.get(f"/connect?app=a&return={RETURN}", headers=headers).text
    r = approve(proxied, headers)
    assert r.status_code == 200 and r.json()["redirect"].startswith(RETURN + "#code=")


def test_the_secret_does_not_make_a_stranger_an_admin(proxied):
    r = approve(proxied, {"X-Forwarded-Email": "stranger@example.com", "X-DS-Proxy-Secret": SECRET})
    assert (r.status_code, r.json()["error"]) == (403, "forbidden")


def test_a_token_still_works_without_any_person(proxied):
    assert proxied.get("/whoami", headers={"Authorization": "Bearer root"}).status_code == 200


@pytest.mark.parametrize("env", [
    pytest.param({"DS_HUMAN_HEADER": "X-Forwarded-Email"}, id="a proxy header with no secret"),
    pytest.param({"DS_PUBLIC_HOST": "store.example.com"}, id="a public host with no secret"),
    pytest.param({"DS_PUBLIC_HOST": "notts.net"}, id="a name that only ends like a tailnet"),
    pytest.param({"DS_HOSTS": "localhost,store.example.com"}, id="a public host allowed, with no public name set"),
    pytest.param({"DS_PUBLIC_HOST": "localhost.example.com"}, id="a name that only starts like localhost"),
])
def test_a_store_that_could_believe_a_forged_name_will_not_start(tmp_path, env):
    with pytest.raises(RuntimeError, match="DS_HUMAN_SECRET"):
        client(tmp_path, **env)


@pytest.mark.parametrize("env", [
    pytest.param({}, id="home defaults"),
    pytest.param({"DS_PUBLIC_HOST": "store.tail1234.ts.net"}, id="a tailnet name"),
    pytest.param({"DS_PUBLIC_HOST": "localhost:8787"}, id="localhost"),
    pytest.param({"DS_PUBLIC_HOST": "127.0.0.1:8787"}, id="the loopback address"),
])
def test_a_home_store_needs_no_new_setting(tmp_path, env):
    headers = {"Tailscale-User-Login": OWNER}
    assert approve(client(tmp_path, **env), headers).status_code == 200


def test_a_store_with_no_people_listed_needs_no_secret(tmp_path):
    """It has no sign-in to forge: only tokens reach it."""
    c = client(tmp_path, DS_HUMAN_ADMINS="", DS_PUBLIC_HOST="store.example.com")
    assert c.get("/whoami", headers={"Authorization": "Bearer root"}).status_code == 200
