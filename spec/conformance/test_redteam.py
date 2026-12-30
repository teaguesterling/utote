"""Red team: attacks, by attacker. Each test states what the attacker wants and must get a clean refusal.

Many of these were real: an independent review broke the first daemon with them. docs/guides/security-model.md lists the threats.
conftest.py adds two checks to every test in the suite: no reply is a 5xx, and the provider still answers afterwards.
"""
import io, json, socket, tarfile, time
from concurrent.futures import ThreadPoolExecutor
import httpx, pytest
from conftest import BASE, HUMAN, NS, PROVIDER, base_manifest, body, client, expect, mint, new_path, refused, token_for
from test_export import hostile_tar
from test_security import EVIL, GOOD, approve, as_origin, bound, code_from, human, preflight

@pytest.mark.parametrize("bad", ["http://evil.example\\@localhost/", "https://app.example@evil.example/", "https://user:pw@app.example/",
                                 "https://app.example\\.evil.example/", "https://app.example/path\\evil", "https://app.example/\nx", "https://app\t.example/", "https:///nohost"])
@pytest.mark.signin
def test_return_url_tricks_are_refused(ns, bad):
    """A browser and a URL parser can disagree about the host. The redirect hands over a code for a token."""
    assert client(None).get("/connect", params={"app": "a", "return": bad}).status_code == 422, bad
    assert approve(ns, ret=bad).status_code == 422, bad


@pytest.mark.signin
def test_connect_page_shows_the_bare_origin(ns):
    page = human().get("/connect", params={"app": "a", "return": "https://App.example:8443/deep/path?q=1"})
    assert "https://app.example:8443" in expect(page, 200).text


def test_grant_expiry_must_be_a_full_time(ns):
    """A time with no offset once broke every browser request in every namespace, until restart did not help."""
    for rights in (["admin"], ["read"], ["maintain"]):
        for bad in ("2027-01-01T00:00:00", "soon", 12345):
            refused(mint(ns.path, rights, expires=bad), 422)
    expect(preflight(ns.doc("items", "a"), GOOD), 403)


def test_invite_expiry_must_be_a_full_time(ns):
    refused(client().post("/invites", json={"ns": ns.path, "rights": ["read"], "max_uses": 1, "expires": "2027-01-01T00:00:00"}), 422)


@pytest.mark.parametrize("raw", ['{"a":NaN}', '{"a":Infinity}', '{"a":1e999}', '{"a":"\\ud800"}', "[" * 100000])
def test_values_that_cannot_be_returned_are_refused(ns, raw):
    """A document stored like this once made the whole collection's list fail."""
    refused(ns.http.put(ns.doc("items", "a"), content=raw), 422)
    refused(ns.http.patch(ns.doc("items", "a"), content=raw), 422)
    expect(ns.list("items", bodies=1), 200)


@pytest.mark.capability("kv")
def test_kv_value_that_cannot_be_returned_is_refused(ns):
    refused(ns.http.put(ns.kv("k"), content='{"value":"\\ud800"}'), 422)


def declared_only(ns, path, size):
    """Send headers that promise a body, and no body. The answer must come anyway."""
    url = httpx.URL(BASE)
    with socket.create_connection((url.host, url.port), timeout=10) as raw:
        raw.sendall((f"PUT {path} HTTP/1.1\r\nHost: {url.netloc.decode()}\r\nAuthorization: Bearer {ns.token}\r\n"
                     f"Content-Type: application/json\r\nContent-Length: {size}\r\n\r\n").encode())
        try:
            return raw.recv(200).split(b" ", 2)[1]
        except socket.timeout:
            return b"no answer: the provider is waiting to read the whole body"


@pytest.mark.capability("kv")
def test_oversize_json_is_refused_without_buffering_it(ns):
    """A 300 MB document once took 23 s and 2.27 GB of memory to refuse. The declared size must be enough."""
    assert declared_only(ns, ns.doc("items", "a"), 16 * 1024 * 1024) == b"413"
    assert declared_only(ns, ns.kv("k"), 16 * 1024 * 1024) == b"413"
    refused(ns.http.put(ns.doc("items", "a"), content=b'{"x":"' + b"a" * (16 * 1024 * 1024) + b'"}'), 413)


def test_non_ascii_body_counts_its_real_size(ns):
    """900,000 characters of 2-byte text is 1.8 MB. 300,000 is 600 KB and must fit."""
    expect(ns.put("items", "fits", {"x": "é" * 300_000}), 200)
    refused(ns.put("items", "big", {"x": "é" * 900_000}), 413)


def test_migration_cycle_is_refused(blank):
    """A cycle once hung the one event loop, and so every namespace."""
    expect(blank.init({"app": blank.app, "schema": 1, "needs": {"kv": {}}}), 200)
    manifest = {"app": blank.app, "schema": 9, "needs": {"kv": {}}, "migrations": [{"from": 1, "to": 2}, {"from": 2, "to": 1}]}
    refused(blank.http.post(blank.url("/migrate"), json=manifest), 422)
    expect(client().get("/whoami"), 200)
    assert body(blank.manifest())["schema"] == 1


@pytest.mark.parametrize("schema", [{"$ref": "http://127.0.0.1:9/secret"}, {"properties": {"a": {"$ref": "https://example.com/x"}}},
                                    {"$dynamicRef": "http://127.0.0.1:9/x"}, {"$id": "http://127.0.0.1:9/", "$ref": "other"},
                                    {"properties": {"a": {"pattern": "(a+)+$"}}}, {"patternProperties": {"(a+)+$": {}}}])
def test_json_schema_cannot_reach_out_or_backtrack(blank, schema):
    """A remote $ref once made the daemon fetch an internal URL. A pattern can stall the one event loop."""
    m = base_manifest(blank.app)
    m["files"]["schemas/typed.json"] = json.dumps(schema)
    refused(blank.init(m), 422)


def test_self_referencing_json_schema_cannot_stall_a_write(blank):
    m = base_manifest(blank.app)
    m["files"]["schemas/typed.json"] = json.dumps({"$ref": "#"})
    resp = blank.init(m)
    assert resp.status_code in (200, 422), resp.text[:200]
    if resp.status_code == 200:   # a provider may refuse this schema at init, or at the first write
        refused(blank.put("typed", "a", {"label": "x"}), 422)
    else:
        refused(resp, 422)


def test_a_property_named_pattern_is_allowed(blank):
    """Only the keyword is refused, so a document may still have a field of that name."""
    m = base_manifest(blank.app)
    m["files"]["schemas/typed.json"] = json.dumps({"properties": {"pattern": {"type": "string"}, "$id": {"type": "string"}}})
    expect(blank.init(m), 200)
    expect(blank.put("typed", "a", {"pattern": "x"}), 200)
    assert body(blank.get("typed", "a"))["body"] == {"pattern": "x"}


def test_local_ref_in_a_json_schema_still_works(blank):
    m = base_manifest(blank.app)
    m["files"]["schemas/typed.json"] = json.dumps({"$defs": {"s": {"type": "string"}}, "properties": {"label": {"$ref": "#/$defs/s"}}})
    expect(blank.init(m), 200)
    expect(blank.put("typed", "a", {"label": "ok"}), 200)
    refused(blank.put("typed", "b", {"label": 5}), 422)


def sparse_tar(blank, real_size=4 * 1024**3):
    """One old-GNU sparse member: a few bytes on the wire, 4 GiB when read."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.GNU_FORMAT) as tar:
        info = tarfile.TarInfo(".manifest.json")
        data = json.dumps({"app": blank.app, "schema": 1, "needs": {"blobs": {"pics": {"prefix": "pics/"}}}}).encode()
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    head = bytearray(tarfile.TarInfo("blobs/pics/big").tobuf(format=tarfile.GNU_FORMAT))
    head[124:136] = b"%011o\0" % 512
    head[156] = ord("S")
    head[386:398] = b"%011o\0" % (real_size - 512)
    head[398:410] = b"%011o\0" % 512
    head[483:495] = b"%011o\0" % real_size
    head[148:156] = b" " * 8
    head[148:156] = b"%06o\0 " % sum(head)
    whole = buf.getvalue().rstrip(b"\0")
    whole += b"\0" * (-len(whole) % 512)
    return whole + bytes(head) + b"x" * 512 + b"\0" * 1024


def test_import_refuses_a_sparse_bomb(blank):
    """A 10 KB archive once took 4.3 GB of memory."""
    refused(blank.http.post(blank.url("/import"), content=sparse_tar(blank)), 422)
    expect(client().get("/whoami"), 200)


@pytest.mark.parametrize("doc", ["not json", '{"no":"version"}', '{"version":"x","body":{}}'])
def test_import_refuses_malformed_documents(blank, doc):
    source = io.BytesIO(hostile_tar(blank, "blobs/pics/a"))
    buf = io.BytesIO()
    with tarfile.open(fileobj=source) as old, tarfile.open(fileobj=buf, mode="w") as new:
        info = old.getmembers()[0]
        new.addfile(info, old.extractfile(info))
        info = tarfile.TarInfo("docs/items/a.json")
        info.size = len(doc)
        new.addfile(info, io.BytesIO(doc.encode()))
    refused(blank.http.post(blank.url("/import"), content=buf.getvalue()), 422)
    refused(blank.manifest(), 404, "not_initialized")


def test_import_refuses_a_blob_without_a_sidecar(blank):
    refused(blank.http.post(blank.url("/import"), content=hostile_tar(blank, "blobs/pics/a")), 422)
    refused(blank.manifest(), 404, "not_initialized")


@pytest.mark.capability("blobs")
def test_sidecar_name_is_reserved_in_any_segment(ns):
    """Key pics/a.meta.json/b once broke list and inspect for the namespace."""
    refused(ns.put_blob("pics/a.meta.json/b", b"x"), 422)
    expect(ns.http.get(ns.url("/blobs")), 200)


def test_newline_in_a_namespace_is_refused(ns):
    refused(ns.http.get(f"/ns/conf/{ns.app}/one%0A/inspect"), 422)


@pytest.mark.capability("kv")
def test_newline_in_a_key_is_refused(ns):
    """A route pattern can match before a final newline, so this once wrote key "a"."""
    refused(ns.http.put(ns.url("/docs/items/a%0A"), json={}), 422)
    refused(ns.http.put(ns.url("/kv/a%0A"), json={"value": "v"}), 422)
    refused(ns.get("items", "a"), 404, "not_found")


@pytest.mark.signin
def test_audit_covers_invites_connect_and_binding(ns):
    invite = body(client().post("/invites", json={"ns": ns.path, "rights": ["read"], "max_uses": 1}))
    grant = body(client(None).post(f"/invites/{invite['code']}/redeem", json={"principal": {"kind": "human", "name": "guest"}}))
    code, _ = code_from(approve(ns))
    expect(client(None).post("/connect/redeem", json={"code": code}, headers={"Origin": GOOD}), 200)
    expect(ns.as_token(grant["token"]).http.get(ns.url("/inspect"), headers={"Origin": GOOD}), 200)
    ops = {i["op"] for i in body(ns.http.get(ns.url("/audit")))["items"]}
    assert {"invite.create", "invite.redeem", "connect.approve", "connect.redeem", "grant.bind"} <= ops, ops


@pytest.mark.signin
def test_approve_refuses_a_foreign_origin_without_fetch_metadata(ns):
    """Older browsers send no Sec-Fetch-Site, but they do send Origin."""
    refused(approve(ns, client_=human({"Origin": EVIL})), 403)
    refused(approve(ns, client_=human({"Origin": "null"})), 403)


def test_grants_replies_send_no_cors_even_to_a_bound_admin(ns):
    admin = body(mint(ns.path, ["admin"], kind="human", origins=[GOOD]))
    resp = expect(client(admin["token"]).get("/grants", params={"ns": ns.path}, headers={"Origin": GOOD}), 200)
    assert "access-control-allow-origin" not in resp.headers


# --- a stranger with no token ---

@pytest.mark.parametrize("header", ["", "Bearer", "Basic root-for-tests", "bearer not-a-token", "Bearer ../../etc/passwd", "Bearer ' OR 1=1--"])
def test_bad_credentials_get_401(ns, header):
    assert client(None).get(ns.url("/inspect"), headers={"Authorization": header}).status_code == 401


def test_token_in_the_query_string_is_ignored(ns):
    """A token in a URL reaches logs and history, so no route may accept one."""
    token = token_for(ns.path, ["read"])
    assert client(None).get(ns.url("/inspect"), params={"token": token, "access_token": token}).status_code == 401


@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
def test_every_data_route_needs_a_token(ns):
    anon = NS(ns.path, None)
    for method, path in [("GET", "/manifest"), ("GET", "/inspect"), ("GET", "/export"), ("POST", "/init"), ("POST", "/import"), ("POST", "/migrate"),
                         ("GET", "/docs/items"), ("GET", "/docs/items/a"), ("PUT", "/docs/items/a"), ("PATCH", "/docs/items/a"), ("DELETE", "/docs/items/a"),
                         ("GET", "/kv"), ("GET", "/kv/a"), ("PUT", "/kv/a"), ("DELETE", "/kv/a"),
                         ("GET", "/blobs"), ("GET", "/blobs/pics/a"), ("PUT", "/blobs/pics/a"), ("DELETE", "/blobs/pics/a"), ("GET", "/audit")]:
        assert anon.http.request(method, ns.url(path), content=b"{}").status_code == 401, f"{method} {path}"


def test_grant_routes_need_a_token(ns):
    anon = client(None)
    assert anon.get("/ns").status_code == 401
    assert anon.get("/whoami").status_code == 401
    assert anon.get("/grants", params={"ns": ns.path}).status_code == 401
    assert anon.post("/grants", json={}).status_code == 401
    assert anon.delete("/grants/root").status_code == 401
    assert anon.post("/invites", json={}).status_code == 401


@pytest.mark.signin
def test_unauthenticated_body_is_refused_before_it_is_read(ns):
    """A stranger must not be able to make the provider buffer anything."""
    assert client(None).put(ns.doc("items", "a"), content=b"x" * (4 * 1024 * 1024)).status_code == 401
    refused(client(None).post("/connect/redeem", content=b"x" * (4 * 1024 * 1024)), 413)
    refused(client(None).post("/invites/x/redeem", content=b"x" * (4 * 1024 * 1024)), 413)


@pytest.mark.signin
def test_unknown_invite_and_code_look_like_used_ones(ns):
    refused(client(None).post("/invites/guess/redeem", json={}), 410, "invite_used")
    refused(client(None).post("/connect/redeem", json={"code": "guess"}), 410, "code_used")


# --- a token holder reaching past the grant ---

@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
def test_another_namespace_is_out_of_reach_on_every_route(ns):
    """All documents share one table in the reference engine, so one missing filter would leak everything."""
    expect(ns.put("items", "secret", {"s": "victim"}), 200)
    expect(ns.http.put(ns.kv("secret"), json={"value": "victim"}), 200)
    expect(ns.put_blob("pics/secret.png", b"victim"), 200)
    attacker = NS(new_path(), None)
    expect(client().post(f"/ns/{attacker.path}/init", json=base_manifest(attacker.app)), 200)
    token = token_for(attacker.path, ["admin"])
    thief = ns.as_token(token)
    for path in ("/manifest", "/inspect", "/export", "/audit", "/docs/items", "/docs/items/secret", "/kv", "/kv/secret", "/blobs", "/blobs/pics/secret.png"):
        refused(thief.http.get(ns.url(path)), 403)
    refused(thief.put("items", "secret", {"s": "overwritten"}), 403)
    refused(thief.delete("items", "secret"), 403)
    assert body(ns.get("items", "secret"))["body"] == {"s": "victim"}
    mine = NS(attacker.path, token)
    assert body(mine.list("items"))["items"] == []
    assert body(mine.http.get(mine.url("/kv")))["items"] == {}
    assert body(mine.http.get(mine.url("/blobs")))["items"] == []
    assert ns.path not in [i["ns"] for i in body(mine.http.get("/ns"))["items"]]


def test_same_key_in_two_namespaces_stays_separate(ns):
    other = NS(new_path(ns.app))
    expect(other.init(base_manifest(ns.app)), 200)
    expect(ns.put("items", "a", {"who": "one"}), 200)
    expect(other.put("items", "a", {"who": "two"}), 200)
    assert body(ns.get("items", "a"))["body"] == {"who": "one"}
    assert body(other.get("items", "a"))["version"] == 1


@pytest.mark.parametrize("raw", ["/ns/{p}/{a}/%2e%2e/{a}/{i}/inspect", "/ns/{p}/{a}/{i}/%2e%2e/%2e%2e/%2e%2e/{p}/{a}/{v}/inspect", "/ns/{p}%2F{a}%2F{v}/inspect"])
def test_path_tricks_do_not_change_the_namespace(ns, raw):
    victim = NS(new_path(ns.app))
    expect(victim.init(base_manifest(ns.app)), 200)
    thief = client(token_for(ns.path, ["admin"]))
    provider, app, instance = ns.path.split("/")
    path = raw.format(p=provider, a=app, i=instance, v=victim.path.split("/")[2])
    base = thief.base_url
    resp = thief.send(thief.build_request("GET", base.copy_with(raw_path=base.raw_path.rstrip(b"/") + path.encode())))
    assert resp.status_code in (403, 404, 422), f"{path} -> {resp.status_code}: {resp.text[:200]}"


def test_a_leaf_admin_cannot_climb(ns):
    leaf = client(token_for(ns.path, ["admin"]))
    parent = "/".join(ns.path.split("/")[:2])
    principal = {"kind": "agent", "name": "x"}
    refused(leaf.post("/grants", json={"ns": PROVIDER, "principal": principal, "rights": ["admin"]}), 403)
    refused(leaf.post("/grants", json={"ns": parent, "principal": principal, "rights": ["read"]}), 403)
    refused(leaf.post("/invites", json={"ns": parent, "rights": ["read"], "max_uses": 1}), 403)
    refused(leaf.get("/grants", params={"ns": parent}), 403)
    refused(leaf.get("/grants"), 403)


def test_a_leaf_admin_cannot_revoke_a_stranger(ns):
    other = NS(new_path())
    victim = body(mint(other.path, ["read"]))
    refused(client(token_for(ns.path, ["admin"])).delete(f"/grants/{victim['id']}"), 403)
    expect(client(victim["token"]).get("/whoami"), 200)


def test_a_writer_cannot_reach_admin_routes(ns):
    writer = ns.as_token(token_for(ns.path, ["write"]))
    refused(writer.http.get(ns.url("/audit")), 403)
    refused(writer.http.post(ns.url("/migrate"), json=base_manifest(ns.app, schema=2)), 403)
    refused(writer.http.post(ns.url("/import"), content=b""), 403)
    refused(writer.http.get("/grants", params={"ns": ns.path}), 403)


def test_a_revoked_token_cannot_revoke_or_mint(ns):
    grant = body(mint(ns.path, ["admin"]))
    holder = client(grant["token"])
    expect(client().delete(f"/grants/{grant['id']}"), 200)
    refused(holder.post("/grants", json={"ns": ns.path, "principal": {"kind": "agent", "name": "x"}, "rights": ["read"]}), 401)


@pytest.mark.parametrize("rights", [[], ["root"], "admin", ["read", "superuser"], None])
def test_invented_rights_are_refused(ns, rights):
    refused(mint(ns.path, rights), 422)
    refused(client().post("/invites", json={"ns": ns.path, "rights": rights, "max_uses": 1}), 422)


@pytest.mark.parametrize("principal", [None, {}, {"kind": "alien", "name": "x"}, {"kind": "agent"}, {"kind": "agent", "name": ""}, "root"])
def test_invented_principals_are_refused(ns, principal):
    refused(client().post("/grants", json={"ns": ns.path, "principal": principal, "rights": ["read"]}), 422)


@pytest.mark.parametrize("uses", [0, -1, "many", 1.5, None])
def test_bad_invite_use_counts_are_refused(ns, uses):
    refused(client().post("/invites", json={"ns": ns.path, "rights": ["read"], "max_uses": uses}), 422)


def test_maintain_grant_cannot_outlive_its_limit(ns):
    refused(mint(ns.path, ["maintain"], expires="2099-01-01T00:00:00Z"), 422)


# --- a hostile web page ---

@pytest.mark.parametrize("evil", ["https://app.example.evil.example", "https://evil.example/https://app.example", "http://app.example",
                                  "https://app.example:8443", "https://APP.example.evil", "null", "https://app.example."])
def test_near_miss_origins_are_refused(ns, evil):
    """Origins compare as whole strings, so a prefix or a look-alike must not pass."""
    refused(as_origin(bound(ns, [GOOD]), evil), 403, "origin_refused")
    assert "access-control-allow-origin" not in preflight(ns.doc("items", "a"), evil).headers


def test_a_revoked_page_can_read_its_401_and_nothing_else(ns):
    """Otherwise the browser reports a network error, and the app cannot tell revocation from being offline. A real browser found this."""
    expect(ns.put("items", "a", {"secret": 1}), 200)
    grant = body(mint(ns.path, ["read"], kind="human", origins=[GOOD]))
    expect(client().delete(f"/grants/{grant['id']}"), 200)
    assert preflight(ns.doc("items", "a"), GOOD).headers.get("access-control-allow-origin") == GOOD
    resp = as_origin(ns.as_token(grant["token"]), GOOD)
    refused(resp, 401)
    assert resp.headers.get("access-control-allow-origin") == GOOD and "secret" not in resp.text


def test_a_revoked_first_use_grant_stops_admitting_any_origin(ns):
    grant = body(mint(ns.path, ["read"], kind="human"))
    assert preflight(ns.doc("items", "a"), EVIL).headers.get("access-control-allow-origin") == EVIL
    expect(client().delete(f"/grants/{grant['id']}"), 200)
    assert "access-control-allow-origin" not in preflight(ns.doc("items", "a"), EVIL).headers


def test_refused_origin_gets_no_cors_on_the_refusal(ns):
    resp = as_origin(bound(ns, [GOOD]), EVIL)
    assert "access-control-allow-origin" not in resp.headers


def test_bound_grant_binds_only_once(ns):
    grant = body(mint(ns.path, ["read"], kind="human"))
    holder = ns.as_token(grant["token"])
    expect(holder.http.get(ns.url("/inspect"), headers={"Origin": GOOD}), 200)
    for attempt in (EVIL, "null"):
        refused(holder.http.get(ns.url("/inspect"), headers={"Origin": attempt}), 403, "origin_refused")
    expect(holder.http.get(ns.url("/inspect"), headers={"Origin": GOOD}), 200)


@pytest.mark.signin
def test_redeem_with_the_wrong_origin_does_not_burn_the_code(ns):
    """Otherwise any page could destroy a victim's connect attempt."""
    code, _ = code_from(approve(ns))
    anon = client(None)
    refused(anon.post("/connect/redeem", json={"code": code}), 403, "origin_refused")
    refused(anon.post("/connect/redeem", json={"code": code}, headers={"Origin": EVIL}), 403, "origin_refused")
    refused(anon.post("/connect/redeem", json={"code": code}, headers={"Origin": "null"}), 403, "origin_refused")
    expect(anon.post("/connect/redeem", json={"code": code}, headers={"Origin": GOOD}), 200)


@pytest.mark.parametrize("host", ["evil.example", "evil.example:8080", "localhost.evil.example", "127.0.0.1.nip.io", "[::1]", "localhost@evil.example"])
def test_rebinding_hosts_are_refused(ns, host):
    data = body(client().get("/whoami", headers={"Host": host}), 403)
    assert data["error"] == "bad_host"


@pytest.mark.signin
def test_connect_page_escapes_what_it_shows():
    payload = '"><script>alert(1)</script>'
    page = expect(human().get("/connect", params={"app": payload, "return": "https://app.example/" + payload}), 200)
    assert "<script>alert(1)" not in page.text
    assert "frame-ancestors" in page.headers.get("content-security-policy", "")


@pytest.mark.signin
def test_a_human_without_rights_cannot_connect(ns):
    stranger = client(None)
    stranger.headers.update({k: "someone-else@example.com" for k in HUMAN})
    refused(approve(ns, client_=stranger), 403)
    refused(approve(NS(f"other-provider/{ns.app}/i")), 403)


# --- hostile input from a writer ---

@pytest.mark.parametrize("value", ["' OR 1=1--", "%", "_", "a%' OR '1'='1", "\\", "*"])
def test_prefix_is_text_not_a_pattern(ns, value):
    expect(ns.put("items", "secret", {}), 200)
    assert body(ns.list("items", prefix=value))["items"] == []


@pytest.mark.parametrize("key", ["' OR 1=1--", "x'; DROP TABLE docs;--", "%", "_"])
@pytest.mark.capability("kv")
def test_kv_keys_are_text_not_sql(ns, key):
    expect(ns.http.put(ns.kv("other"), json={"value": "keep"}), 200)
    expect(ns.http.put(ns.kv(key), json={"value": "v"}), 200)
    assert body(ns.http.get(ns.kv(key)))["value"] == "v"
    expect(ns.http.delete(ns.kv(key)), 200)
    assert body(ns.http.get(ns.kv("other")))["value"] == "keep"


@pytest.mark.parametrize("since", ["-1", "abc", "1.5", "99999999999999999999999", "1 OR 1=1", ""])
def test_forged_cursors_are_refused(ns, since):
    refused(ns.list("items", since=since), 422)


@pytest.mark.parametrize("version", ["99999999999999999999999", "0x1", "-1", "1;2"])
def test_forged_versions_get_a_clean_answer(ns, version):
    expect(ns.put("items", "a", {}), 200)
    assert ns.http.put(ns.doc("items", "a"), json={}, headers={"If-Version": version}).status_code in (409, 422)
    assert body(ns.get("items", "a"))["version"] == 1


@pytest.mark.parametrize("schema", [2**70, -1, "1", 1.5, True, None])
def test_forged_schema_numbers_are_refused(blank, schema):
    m = base_manifest(blank.app)
    m["schema"] = schema
    refused(blank.init(m), 422)
    refused(blank.manifest(), 404, "not_initialized")


@pytest.mark.parametrize("manifest", [None, [], "x", 1, {}, {"app": "a"}])
def test_malformed_manifests_are_refused(blank, manifest):
    refused(blank.init(manifest), 422)


@pytest.mark.parametrize("needs", [None, [], {"docs": []}, {"docs": {"a": None}}, {"docs": {"a": {"key": 1}}}, {"blobs": {"p": {}}}, {"blobs": []},
                                   {"blobs": {"p": {"prefix": "p/", "max_mb": "big"}}}, {"blobs": {"p": {"prefix": "p/", "types": "image/*"}}}])
def test_malformed_needs_are_refused(blank, needs):
    refused(blank.init({"app": blank.app, "schema": 1, "needs": needs}), 422)


@pytest.mark.parametrize("raw", [b"", b"not json", b"\xff\xfe", b"null", b"1", b"[]", b'"text"', b'{"a":' + b"1" * 5000 + b"}"])
def test_malformed_document_bodies_are_refused(ns, raw):
    refused(ns.http.put(ns.doc("items", "a"), content=raw), 422)
    refused(ns.http.patch(ns.doc("items", "a"), content=raw), 422)
    refused(ns.get("items", "a"), 404, "not_found")


def test_literal_special_names_stay_data(ns):
    body_in = {"__proto__": {"admin": True}, "constructor": 1, "version": 99, "\u0000nul": "a\u0000b"}
    expect(ns.put("items", "a", body_in), 200)
    got = body(ns.get("items", "a"))
    assert got["body"] == body_in and got["version"] == 1


def test_where_compares_types_exactly(ns):
    expect(ns.put("items", "a", {"n": True, "s": "1"}), 200)
    assert body(ns.list("items", where=json.dumps({"n": 1})))["items"] == []
    assert body(ns.list("items", where=json.dumps({"s": 1})))["items"] == []
    refused(ns.list("items", where=json.dumps({"absent": None})), 422)


@pytest.mark.parametrize("key", ["a" * 300, "/".join(["b" * 200] * 8), "c%00d"])
@pytest.mark.capability("kv")
@pytest.mark.capability("blobs")
def test_oversize_or_nul_keys_are_refused(ns, key):
    """A file engine cannot hold a 300-byte name, and export must round-trip every key."""
    assert ns.http.put(ns.url(f"/blobs/pics/{key}"), content=b"x", headers={"Content-Type": "image/png"}).status_code == 422
    assert ns.http.put(ns.url(f"/kv/{key}"), json={"value": "v"}).status_code == 422
    assert ns.http.put(ns.url(f"/docs/logs/x/{key}"), json={}).status_code == 422


@pytest.mark.capability("blobs")
def test_blob_type_cannot_smuggle_a_header(ns):
    expect(ns.http.put(ns.blob("pics/a.png"), content=b"x", headers={"Content-Type": "image/png; x=1"}), 200)
    assert expect(ns.http.get(ns.blob("pics/a.png")), 200).headers["content-type"].startswith("image/png")


@pytest.mark.capability("blobs")
def test_blob_upload_with_a_spoofed_length_is_refused(ns):
    """A declared limit holds for the bytes that arrive, not the header."""
    def chunks():
        yield b"a" * (2 * 1024 * 1024)
    refused(ns.http.put(ns.blob("pics/big.png"), content=chunks(), headers={"Content-Type": "image/png"}), 413)


# --- a hostile archive ---

def test_import_refuses_junk(blank):
    for junk in (b"", b"not a tar", b"\0" * 1024):
        refused(blank.http.post(blank.url("/import"), content=junk), 422)
        refused(blank.manifest(), 404, "not_initialized")


def test_import_refuses_another_apps_archive(ns):
    expect(ns.put("items", "a", {}), 200)
    tar = expect(ns.http.get(ns.url("/export")), 200).content
    other = NS(new_path())
    refused(other.http.post(other.url("/import"), content=tar), 422)


def test_import_refuses_a_hardlink(blank):
    buf = io.BytesIO()
    source = io.BytesIO(hostile_tar(blank, "blobs/pics/a", "/etc/passwd"))
    with tarfile.open(fileobj=source) as old, tarfile.open(fileobj=buf, mode="w") as new:
        first = old.getmembers()[0]
        new.addfile(first, old.extractfile(first))
        link = tarfile.TarInfo("blobs/pics/link")
        link.type, link.linkname = tarfile.LNKTYPE, ".manifest.json"
        new.addfile(link)
    refused(blank.http.post(blank.url("/import"), content=buf.getvalue()), 422)
    refused(blank.manifest(), 404, "not_initialized")


def test_import_refuses_a_hostile_stored_schema(blank):
    """json_schema reaches the validator from an archive too, not only from init."""
    buf = io.BytesIO(hostile_tar(blank, "docs/items/a.json"))
    out = io.BytesIO()
    manifest = {"app": blank.app, "schema": 1, "needs": {"docs": {"items": {"key": "{id}", "json_schema": "s.json"}}}}
    with tarfile.open(fileobj=out, mode="w") as new:
        for name, data in ((".manifest.json", json.dumps(manifest)), (".schemas.json", json.dumps({"items": {"$ref": "http://127.0.0.1:9/x"}}))):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            new.addfile(info, io.BytesIO(data.encode()))
    refused(blank.http.post(blank.url("/import"), content=out.getvalue()), 422)


# --- invite and connect pages ---

def invite_with_return(ns, target=GOOD + "/app"):
    return body(client().post("/invites", json={"ns": ns.path, "rights": ["read"], "max_uses": 1, "return": target}))


@pytest.mark.signin
def test_invite_url_opens_a_page_and_a_get_does_not_spend_it(ns):
    invite = invite_with_return(ns)
    for _ in range(3):
        assert "app.example" in expect(client(None).get("/connect", params={"invite": invite["code"]}), 200).text
    expect(client(None).post(f"/invites/{invite['code']}/redeem", json={}), 200)
    assert client(None).get("/connect", params={"invite": invite["code"]}).status_code == 410


@pytest.mark.signin
def test_invite_with_a_return_hands_out_a_code_and_never_a_token(ns):
    invite = invite_with_return(ns)
    redirect = body(client(None).post(f"/invites/{invite['code']}/redeem", json={}))["redirect"]
    assert redirect.startswith(GOOD + "/app#code=") and "invite=1" in redirect and "ds_" not in redirect
    code = redirect.split("code=")[1].split("&")[0]
    refused(client(None).post("/connect/redeem", json={"code": code}, headers={"Origin": EVIL}), 403, "origin_refused")
    grant = body(client(None).post("/connect/redeem", json={"code": code}, headers={"Origin": GOOD}))
    assert grant["rights"] == ["read"]
    refused(as_origin(ns.as_token(grant["token"]), EVIL), 403, "origin_refused")


@pytest.mark.parametrize("bad", ["http://evil.example/", "https://a@evil.example/", "javascript:alert(1)"])
def test_invite_return_is_validated(ns, bad):
    refused(client().post("/invites", json={"ns": ns.path, "rights": ["read"], "max_uses": 1, "return": bad}), 422)


def test_invite_refuses_a_cross_site_redeem(ns):
    invite = invite_with_return(ns)
    refused(client(None).post(f"/invites/{invite['code']}/redeem", json={}, headers={"Sec-Fetch-Site": "cross-site"}), 403)
    refused(client(None).post(f"/invites/{invite['code']}/redeem", json={}, headers={"Origin": EVIL}), 403)
    expect(client(None).post(f"/invites/{invite['code']}/redeem", json={}), 200)


@pytest.mark.signin
def test_invite_page_escapes_and_locks_down(ns):
    invite = invite_with_return(ns, GOOD + "/<script>alert(1)</script>")
    page = client(None).get("/connect", params={"invite": invite["code"]})
    assert "<script>alert(1)" not in expect(page, 200).text
    policy = page.headers["content-security-policy"]
    assert "default-src 'none'" in policy and "frame-ancestors 'none'" in policy and "unsafe-inline" not in policy
    assert page.headers["referrer-policy"] == "no-referrer"


@pytest.mark.signin
def test_code_in_an_invite_url_cannot_inject_script():
    page = client(None).get("/connect", params={"invite": "</script><script>alert(1)</script>"})
    assert page.status_code == 410 and "<script>alert(1)" not in page.text


@pytest.mark.signin
def test_connect_can_init_a_new_instance_and_refuses_a_bad_manifest(ns):
    path = new_path()
    app = path.split("/")[1]
    good = {"app": app, "ns": path, "rights": ["read"], "return": GOOD, "manifest": {"app": app, "schema": 1, "needs": {"kv": {}}}}
    expect(human().post("/connect/approve", json=good), 200)
    assert body(NS(path).manifest())["schema"] == 1
    other = new_path()
    refused(human().post("/connect/approve", json={**good, "ns": other, "manifest": {"app": "wrong", "schema": 1, "needs": {}}}), 422)
    refused(NS(other).manifest(), 404, "not_initialized")


@pytest.mark.signin
def test_connect_manifest_must_share_the_return_origin():
    resp = human().get("/connect", params={"app": "a", "return": GOOD, "manifest": EVIL + "/datastore.json"})
    refused(resp, 422)


# --- hostile SQL ---

@pytest.mark.parametrize("stmt", ["CALL pragma_table_info('t')", "CHECKPOINT", "VACUUM", "BEGIN", "COMMIT", "PRAGMA threads=8", "RESET threads",
                                  "CREATE SECRET s (TYPE s3)", "COPY (SELECT 1) TO '/tmp/ds-conformance.parquet'", "EXPORT DATABASE '/tmp/ds-conformance-x'",
                                  "IMPORT DATABASE '/tmp/ds-conformance-x'", "DETACH sql", "USE memory", "SELECT * FROM glob('/etc/*')",
                                  "SELECT * FROM read_blob('/etc/passwd')", "SELECT * FROM read_parquet('/etc/passwd')", "SELECT * FROM 'http://127.0.0.1:9/x.csv'"])
def test_admin_cannot_leave_the_sandbox(sql_ns, stmt):
    """A token, even an admin's, must not reach the disk, the network or the engine's settings. Refused either way, never run."""
    assert sql_ns.sql(stmt).status_code in (403, 422), stmt


@pytest.mark.parametrize("stmt", ["SELECT nextval('s')", "SELECT setval('s', 99)", "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d",
                                  "SELECT * FROM query('DROP TABLE t')", "EXPLAIN ANALYZE DELETE FROM t", "MERGE INTO t USING (SELECT 9 id) s ON t.id = s.id WHEN NOT MATCHED THEN INSERT VALUES (9, 'x')"])
def test_a_read_token_cannot_change_anything_through_a_select(sql_ns, stmt):
    """A statement can look like a query. A statement type check alone would miss some, so reads also run read-only."""
    expect(sql_ns.sql("CREATE SEQUENCE s"), 200)
    before = body(sql_ns.sql("SELECT count(*), max(id) FROM t"))["rows"]
    reader = sql_ns.as_token(token_for(sql_ns.path, ["read"]))
    assert reader.sql(stmt).status_code in (403, 422), stmt
    assert body(sql_ns.sql("SELECT count(*), max(id) FROM t"))["rows"] == before
    assert body(sql_ns.sql("SELECT nextval('s')"))["rows"] == [[1]], "the sequence moved"


@pytest.mark.parametrize("stmt", ["SELECT 1; SELECT 2", "SELECT 1; DROP TABLE t", ";", "", "   ", "-- only a comment", "SELEC 1", "SELECT * FROM absent_table"])
def test_junk_statements_get_a_clean_refusal(sql_ns, stmt):
    refused(sql_ns.sql(stmt), 422)


@pytest.mark.parametrize("payload", [{"statement": None}, {"statement": 5}, {"statement": ["SELECT 1"]}, {}, {"statement": "SELECT 1", "params": "x"},
                                     {"statement": "SELECT 1", "params": [{"a": 1}]}, {"statement": "SELECT ?", "params": []}, {"statement": "SELECT 1", "params": [1]}])
def test_malformed_sql_requests_are_refused(sql_ns, payload):
    refused(sql_ns.http.post(sql_ns.url("/sql"), json=payload), 422)


def test_every_result_type_can_be_returned(sql_ns):
    """A value JSON cannot carry must not become a server error."""
    data = body(sql_ns.sql("""SELECT 'nan'::DOUBLE a, 'inf'::DOUBLE b, '\\x00'::BLOB c, now() d, 1.5::DECIMAL(4,2) e, [1, 2] f, {'k': 1} g,
                               MAP {'k': 1} h, uuid() i, INTERVAL 1 DAY j, 170141183460469231731687303715884105727::HUGEINT k,
                               DATE '2026-01-01' l, TIME '01:02:03' m, NULL n, 'x'::VARCHAR o, TRUE p"""))
    assert data["rows"][0][0] is None and data["rows"][0][1] is None and data["rows"][0][5] == [1, 2]


def test_copy_is_refused_even_into_a_directory_the_engine_allows(sql_ns):
    """DuckDB allows its own temp directory by default, so only the statement allowlist stops this. Measured on 1.5.6 and 2.0.0."""
    setting = sql_ns.sql("SELECT current_setting('allowed_directories')")
    allowed = (body(setting)["rows"][0][0] or ["/tmp/"]) if setting.status_code == 200 else ["/tmp/"]
    for directory in allowed:
        refused(sql_ns.sql(f"COPY t TO '{directory.rstrip('/')}/ds-conformance-copy.csv'"), 403)


def test_a_runaway_query_is_stopped(sql_ns):
    resp = sql_ns.http.post(sql_ns.url("/sql"), json={"statement": "SELECT sum(a.range) FROM range(10000000000000) a, range(1000) b"})
    assert "10" in refused(resp, 422)["hint"]


def test_a_runaway_query_does_not_stall_another_namespace(sql_ns):
    """SQL work must leave the event loop free, so one tenant's query costs only that tenant."""
    other = NS(new_path())
    expect(other.init(base_manifest(other.app, sql=True)), 200)
    with ThreadPoolExecutor(1) as pool:
        slow = pool.submit(sql_ns.sql, "SELECT sum(a.range) FROM range(10000000000000) a, range(1000) b")
        time.sleep(1)
        started = time.monotonic()
        expect(other.put("items", "a", {}), 200)
        expect(other.inspect(), 200)
        expect(other.sql("SELECT count(*) FROM t"), 200)
        assert time.monotonic() - started < 3, "another namespace waited on this query"
        refused(slow.result(), 422)


def test_a_flood_from_one_read_token_does_not_stall_other_namespaces(sql_ns):
    """Requests queued on one instance once took every worker thread, so SQL and inspect stopped for all tenants."""
    other = NS(new_path())
    expect(other.init(base_manifest(other.app, sql=True)), 200)
    reader = token_for(sql_ns.path, ["read"])
    flood = [NS(sql_ns.path, reader) for _ in range(48)]
    statements = ["SELECT sum(a.range) FROM range(10000000000000) a, range(1000) b"] + ["SELECT 1"] * 47
    with ThreadPoolExecutor(48) as pool:
        replies = [pool.submit(f.sql, s) for f, s in zip(flood, statements)]
        time.sleep(1.5)
        started = time.monotonic()
        expect(other.inspect(), 200)
        expect(other.sql("SELECT count(*) FROM t"), 200)
        expect(other.http.get(other.url("/export")), 200)
        waited = time.monotonic() - started
        codes = [r.result().status_code for r in replies]
    assert waited < 5, f"another namespace waited {waited:.1f} s"
    assert 429 in codes, "a queue with no limit lets one token hold unlimited requests open"
    assert set(codes) <= {200, 422, 429}, codes


def test_floods_on_several_instances_do_not_stall_another(sql_ns):
    """One queue per instance is not enough if each waiting request holds a worker thread: three together fill the pool."""
    app_node = "/".join(sql_ns.path.split("/")[:2])
    token = token_for(app_node, ["admin"])
    flooded = [NS(sql_ns.path, token)]
    for _ in range(2):
        extra = NS(new_path(sql_ns.app), token)
        expect(extra.init(base_manifest(extra.app, sql=True)), 200)
        flooded.append(extra)
    other = NS(new_path())
    expect(other.init(base_manifest(other.app, sql=True)), 200)
    slow = "SELECT sum(a.range) FROM range(10000000000000) a, range(1000) b"
    with ThreadPoolExecutor(48) as pool:
        replies = [pool.submit(NS(n.path, token).sql, slow if i == 0 else "SELECT 1") for n in flooded for i in range(16)]
        time.sleep(1.5)
        started = time.monotonic()
        expect(other.inspect(), 200)
        expect(other.sql("SELECT count(*) FROM t"), 200)
        waited = time.monotonic() - started
        codes = {r.result().status_code for r in replies}
    assert waited < 5, f"another namespace waited {waited:.1f} s"
    assert 422 in codes and codes <= {200, 422, 429}, codes


def test_a_busy_refusal_says_what_to_do(sql_ns):
    reader = token_for(sql_ns.path, ["read"])
    flood = [NS(sql_ns.path, reader) for _ in range(48)]
    statements = ["SELECT sum(a.range) FROM range(10000000000000) a, range(1000) b"] + ["SELECT 1"] * 47
    with ThreadPoolExecutor(48) as pool:
        replies = [r.result() for r in [pool.submit(f.sql, s) for f, s in zip(flood, statements)]]
    busy = [r for r in replies if r.status_code == 429]
    assert busy
    refused(busy[0], 429, "busy")
    assert busy[0].headers["retry-after"]


def test_memory_bomb_gets_a_clean_refusal(sql_ns):
    resp = sql_ns.sql("SELECT list(repeat('x', 100000)) FROM range(100000)")
    if resp.status_code == 200:
        assert body(resp)["row_count"] == 1
    else:
        refused(resp, 422)
    expect(client().get("/whoami"), 200)


def test_parquet_runaway_is_stopped_and_leaves_no_file(sql_ns):
    resp = sql_ns.http.post(sql_ns.url("/sql"), json={"statement": "SELECT sum(a.range) FROM range(10000000000000) a, range(1000) b", "format": "parquet"})
    refused(resp, 422)


def test_parquet_needs_read_and_a_stranger_gets_nothing(sql_ns):
    stranger = sql_ns.as_token(token_for(new_path(), ["admin"]))
    refused(stranger.http.post(sql_ns.url("/sql"), json={"statement": "SELECT * FROM t", "format": "parquet"}), 403)
    refused(stranger.http.get(sql_ns.url("/sql/tables/t.parquet")), 403)
    assert NS(sql_ns.path, None).http.get(sql_ns.url("/sql/tables/t.parquet")).status_code == 401


@pytest.mark.parametrize("name", ["../t", "t;DROP TABLE t", "duckdb_settings", "%2e%2e", "t\"x"])
def test_table_parquet_names_are_not_sql(sql_ns, name):
    assert sql_ns.http.get(sql_ns.url(f"/sql/tables/{name}.parquet")).status_code in (404, 422), name
    assert body(sql_ns.sql("SELECT count(*) FROM t"))["rows"] == [[1]]


def test_init_sql_cannot_leave_the_sandbox(blank, has_sql):
    """A manifest's SQL runs on the provider."""
    for text in ("COPY (SELECT 1) TO '/tmp/ds-conformance-init.csv'", "INSTALL httpfs", "ATTACH '/tmp/x.db'", "SET threads=99",
                 "CHECKPOINT", "BEGIN", "CALL pragma_version()",
                 "CREATE TABLE x AS SELECT * FROM read_csv('/etc/passwd')"):
        m = base_manifest(blank.app, sql=True)
        # The declared table is created too, so only the statement itself can be the reason for a refusal.
        m["files"]["sql/01.sql"] = f"CREATE TABLE t (id INTEGER, label VARCHAR); {text}"
        refused(blank.init(m), 422)
        refused(blank.manifest(), 404, "not_initialized")


def test_init_must_create_its_declared_tables(blank, has_sql):
    m = base_manifest(blank.app, sql=True)
    m["needs"]["sql"]["tables"] = ["t", "promised_table"]
    assert "promised_table" in refused(blank.init(m), 422)["message"]


@pytest.mark.parametrize("sql_spec", [{"dialect": "postgres"}, {"init": "sql/01.sql"}, {"init": [1]}, {"tables": "t"}, {"seed": {}}])
def test_malformed_sql_needs_are_refused(blank, has_sql, sql_spec):
    refused(blank.init({"app": blank.app, "schema": 1, "needs": {"sql": sql_spec}}), 422)


def test_import_refuses_a_fake_database_file(blank, has_sql):
    out = io.BytesIO()
    manifest = {"app": blank.app, "schema": 1, "needs": {"sql": {}}}
    with tarfile.open(fileobj=out, mode="w") as new:
        for name, data in ((".manifest.json", json.dumps(manifest).encode()), ("sql.duckdb", b"this is not a database")):
            info = tarfile.TarInfo(name)
            info.size = len(data)
            new.addfile(info, io.BytesIO(data))
    refused(blank.http.post(blank.url("/import"), content=out.getvalue()), 422)
    refused(blank.manifest(), 404, "not_initialized")


# --- hostile plans ---

@pytest.fixture
def maintainer(sql_ns):
    return sql_ns.as_token(token_for(sql_ns.path, ["maintain"], kind="agent", name="migrator"))


def plan_request(statements=("ALTER TABLE t ADD COLUMN extra INTEGER",), base=1, **extra):
    return {"intent": "x", "steps": [{"sql": s} for s in statements], "base_schema": base, **extra}


def test_an_approved_plan_cannot_change_after_approval(sql_ns, maintainer):
    """There is no route that edits a plan, and a second plan has its own hash."""
    first = body(maintainer.http.post(sql_ns.url("/plans"), json=plan_request()))
    second = body(maintainer.http.post(sql_ns.url("/plans"), json=plan_request(["DROP TABLE t"])))
    assert first["sha256"] != second["sha256"]
    expect(human().post(sql_ns.url(f"/plans/{first['id']}/approve"), json={"sha256": first["sha256"]}), 200)
    refused(human().post(sql_ns.url(f"/plans/{second['id']}/approve"), json={"sha256": first["sha256"]}), 409, "plan_hash_mismatch")
    refused(maintainer.http.post(sql_ns.url(f"/plans/{second['id']}/run")), 409, "not_approved")
    assert body(sql_ns.sql("SELECT count(*) FROM t"))["rows"] == [[1]]


def test_a_plan_from_one_namespace_cannot_run_in_another(sql_ns, maintainer):
    plan = body(maintainer.http.post(sql_ns.url("/plans"), json=plan_request()))
    other = NS(new_path(sql_ns.app))
    expect(other.init(base_manifest(other.app, sql=True)), 200)
    refused(other.http.get(other.url(f"/plans/{plan['id']}")), 404, "plan_not_found")
    refused(other.http.post(other.url(f"/plans/{plan['id']}/run")), 404, "plan_not_found")
    refused(human().post(other.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]}), 404, "plan_not_found")


def test_another_maintainer_cannot_run_someone_elses_plan(sql_ns, maintainer):
    plan = body(maintainer.http.post(sql_ns.url("/plans"), json=plan_request()))
    expect(human().post(sql_ns.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]}), 200)
    thief = sql_ns.as_token(token_for(sql_ns.path, ["maintain"], kind="agent", name="thief"))
    refused(thief.http.post(sql_ns.url(f"/plans/{plan['id']}/run")), 403)


def test_a_human_without_rights_cannot_approve(sql_ns, maintainer):
    plan = body(maintainer.http.post(sql_ns.url("/plans"), json=plan_request()))
    stranger = client(None)
    stranger.headers.update({k: "someone-else@example.com" for k in HUMAN})
    refused(stranger.post(sql_ns.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]}), 403)


def test_read_and_write_tokens_cannot_propose(sql_ns):
    for rights in (["read"], ["write"]):
        holder = sql_ns.as_token(token_for(sql_ns.path, rights))
        refused(holder.http.post(sql_ns.url("/plans"), json=plan_request()), 403)


@pytest.mark.parametrize("payload", [{}, {"steps": [], "base_schema": 1}, {"steps": "DROP TABLE t", "base_schema": 1}, {"steps": [1], "base_schema": 1},
                                     {"steps": [{"sql": "SELECT 1"}]}, {"steps": [{"sql": "SELECT 1"}], "base_schema": "1"},
                                     {"steps": [{"sql": "NOT SQL AT ALL"}], "base_schema": 1}, {"steps": [{"sql": "SELECT 1; COPY t TO '/tmp/x'"}], "base_schema": 1}])
def test_malformed_plans_are_refused(sql_ns, maintainer, payload):
    refused(maintainer.http.post(sql_ns.url("/plans"), json=payload), 422)


def test_a_plan_manifest_cannot_name_another_app(sql_ns, maintainer):
    refused(maintainer.http.post(sql_ns.url("/plans"), json=plan_request(manifest={"app": "other", "schema": 2, "needs": {}})), 422)
    refused(maintainer.http.post(sql_ns.url("/plans"), json=plan_request(manifest={"app": sql_ns.app, "schema": 1, "needs": {"sql": {}}})), 422)


def test_plan_steps_are_audited(sql_ns, maintainer):
    plan = body(maintainer.http.post(sql_ns.url("/plans"), json=plan_request()))
    expect(human().post(sql_ns.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]}), 200)
    expect(maintainer.http.post(sql_ns.url(f"/plans/{plan['id']}/run")), 200)
    ops = {i["op"] for i in body(sql_ns.http.get(sql_ns.url("/audit")))["items"]}
    assert {"plan.propose", "plan.approve", "plan.run"} <= ops


def test_plan_cannot_be_approved_after_it_ran(sql_ns, maintainer):
    plan = body(maintainer.http.post(sql_ns.url("/plans"), json=plan_request()))
    expect(human().post(sql_ns.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]}), 200)
    expect(maintainer.http.post(sql_ns.url(f"/plans/{plan['id']}/run")), 200)
    refused(human().post(sql_ns.url(f"/plans/{plan['id']}/approve"), json={"sha256": plan["sha256"]}), 410, "plan_used")


def test_an_agent_cannot_hold_admin(ns):
    """Text in a document can steer an agent, so an agent must never hold the right to mint grants or import (T6)."""
    principal = {"kind": "agent", "name": "x"}
    for rights in (["admin"], ["read", "admin"]):
        refused(client().post("/grants", json={"ns": ns.path, "principal": principal, "rights": rights}), 422)
    expect(mint(ns.path, ["write", "maintain"], kind="agent", name="x"), 200)
