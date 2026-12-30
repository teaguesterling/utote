"""HTTP: CONTRACT.md routes, with authentication and origin checks ahead of every effect.

Handlers read the request body first and then do blocking engine work. The daemon runs as one process.
"""
import asyncio, html, json, math, os, re, secrets, time
from datetime import timedelta
from urllib.parse import urlsplit

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response
from starlette.exceptions import HTTPException

from . import oauth
from .dpop import ProofError, Replay, verify
from .sql import right_needed
from .engine import EXPANSION, MAX_INT, ApiError, Engine, check_key, clean_expiry, covers, digest, expired, now, parse_time, safe_return, stamp, tenant_limit_bytes, valid_ns

CAPABILITIES = ["kv", "docs", "blobs", "sql"]
PARQUET = "application/vnd.apache.parquet"
MAX_QUEUE = 16  # requests one instance may have running or waiting
MAX_DEVICE_REQUESTS = 100  # live (unexpired, undecided) device requests per daemon: POST /oauth/device takes no token
SMALL = 64 * 1024  # routes that take a short JSON object, some of them before any token
JSON_BODY = 8 * 1024 * 1024  # far above the 1 MiB limit on a value, far below the overall limit
BLOB_HEADERS = {"Content-Disposition": "attachment", "X-Content-Type-Options": "nosniff",
                "Content-Security-Policy": "sandbox", "Cross-Origin-Resource-Policy": "cross-origin"}
PLAN_APPROVE = re.compile(r"^/ns/[^/]+/[^/]+/[^/]+/plans/[^/]+/(approve|rollback)$")
NS_PATH = re.compile(r"^/ns/([^/]+/[^/]+/[^/]+)(/|$)")
MOVED_PATH = re.compile(r"^/ns/[^/]+/[^/]+/[^/]+/moved$")
JKT = re.compile(r"[A-Za-z0-9_-]{43}")   # an RFC 7638 thumbprint: base64url SHA-256, no padding
DPOP_CHALLENGE = {"WWW-Authenticate": 'DPoP error="invalid_dpop_proof", algs="ES256"'}
DPOP_REQUIRED_HINT = "This token works only with the key it was issued to. Connect this device again."
DPOP_CLOCK_HINT = "This device's clock is more than 5 minutes off. Correct the clock, then try again."
DISCOVERY = "/.well-known/oauth-authorization-server"
CODE_ROUTES = ("/connect/redeem", "/oauth/token")   # both spend a connect code, and both answer CORS for any origin (CONTRACT §0)


TAILNET_HEADER = "Tailscale-User-Login"


def could_be_forged(config):
    """Sign-in rests on a header. On a tailnet, tailscale serve sets it and only that path reaches the daemon. Anywhere else,
    the daemon needs a secret from the proxy, or a client that reaches it could name any person."""
    if not config.human_admins or config.human_secret:
        return False
    names = {name.rsplit(":", 1)[0].lower() for name in {*config.hosts, config.public_host or "localhost"}}
    home = all(name in ("localhost", "127.0.0.1") or name.endswith(".ts.net") for name in names)
    return config.human_header != TAILNET_HEADER or not home


class Config:
    def __init__(self, env=os.environ):
        self.data_dir = env.get("DS_DATA_DIR", "./data")
        self.root_token = env.get("DS_ROOT_TOKEN")
        self.root_ns = env.get("DS_ROOT_NS", "")
        self.hosts = {h.strip() for h in env.get("DS_HOSTS", "localhost,127.0.0.1").split(",") if h.strip()}
        self.public_host = env.get("DS_PUBLIC_HOST")
        self.sql_engine = env.get("DS_SQL_ENGINE", "duckdb")
        self.max_body = int(env.get("DS_MAX_BODY", 1024 * 1024 * 1024))
        self.tenant_limit = tenant_limit_bytes(env.get("DS_TENANT_MAX_MB"))
        self.human_header = env.get("DS_HUMAN_HEADER", TAILNET_HEADER)
        self.human_secret = env.get("DS_HUMAN_SECRET", "").encode()
        # login=node pairs: which human administers which namespace node
        self.human_admins = [p.split("=", 1) for p in env.get("DS_HUMAN_ADMINS", "").split(",") if "=" in p]


def sensitive(path):
    """Routes that send no CORS headers (CONTRACT §0)."""
    if path in ("/connect/redeem", "/invites"):   # POST /invites answers origins that an invite or admin grant lists (origin_known)
        return False
    return path.startswith(("/grants", "/invites", "/connect")) or bool(PLAN_APPROVE.match(path)) or bool(MOVED_PATH.match(path))


def create_app(config=None):
    config = config or Config()
    if could_be_forged(config):
        raise RuntimeError("Set DS_HUMAN_SECRET, and have the login proxy send it as X-DS-Proxy-Secret on routes that need a person. Without it, a client that reaches this store could name any person.")
    if config.sql_engine == "quack":
        from .sql_remote import QuackSqlEngine
        engine = Engine(config.data_dir, QuackSqlEngine, config.tenant_limit)
    else:
        engine = Engine(config.data_dir, tenant_limit=config.tenant_limit)
    if config.root_token:
        with engine.tx():
            engine.add_grant(config.root_ns, "device", "root", ["admin"], [], None, token=config.root_token, grant_id="root")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, redirect_slashes=False)
    app.state.engine = engine
    # What a proof's htu may name: lowercase host names, no port. Never the Host header (CONTRACT §0, key-bound tokens).
    proof_hosts = {urlsplit("//" + h).hostname for h in config.hosts} - {None}
    proof_public_host = urlsplit("//" + config.public_host).hostname if config.public_host else None
    replay = Replay()   # seen jti values, in memory: the daemon runs as one process

    # --- work that may run for seconds ---

    queues = {}

    async def off_loop(fn, ns, *args):
        """SQL can run for 10 s. Requests wait here in the event loop, where waiting costs no thread, so one
        instance holds at most one worker thread and a flood on it cannot starve the others."""
        entry = queues.setdefault(ns, {"lock": asyncio.Lock(), "waiting": 0})
        if entry["waiting"] >= MAX_QUEUE:
            raise ApiError(429, "busy", f"{ns} has {MAX_QUEUE} requests running or waiting", "Retry after a few seconds.")
        entry["waiting"] += 1
        try:
            async with entry["lock"]:
                return await asyncio.to_thread(fn, ns, *args)
        finally:
            entry["waiting"] -= 1

    def unless_moved(fn):
        """The check runs where the work runs, in the instance's queue. A freeze, then an export, may land while this request waits for a turn,
        and the export is queued behind the turn that this request already holds, so a write cannot be acknowledged and then missing from the copy."""
        def work(ns, *args):
            engine.check_moved(ns)
            return fn(ns, *args)
        return work

    def queued_query(ns, text, params, read_only, writes):
        if writes:
            engine.check_moved(ns)
        return engine.sql.query(ns, text, params, read_only or engine.is_moved(ns))   # a moved namespace is read-only for every grant

    # --- refusals ---

    def refusal(error):
        headers = {**({"Retry-After": "5"} if error.status == 429 else {}), **error.headers} or None
        return JSONResponse({"error": error.code, "message": error.message, "hint": error.hint, **error.extra}, error.status, headers=headers)

    @app.exception_handler(ApiError)
    async def on_api_error(_, error):
        return refusal(error)

    @app.exception_handler(HTTPException)
    async def on_http_error(_, error):
        return refusal(ApiError(error.status_code, "not_found" if error.status_code == 404 else "invalid",
                                str(error.detail), "Check the method and path against CONTRACT.md."))

    # --- host and CORS, ahead of everything ---

    def origin_known(path, origin):
        if origin == "null" or sensitive(path):
            return False
        if path in CODE_ROUTES:
            return True
        if path == "/invites":   # a grant that may mint invites, and lists the origin by name: first-use is not enough
            return any(isinstance(g["origins"], list) and origin in g["origins"] and any({"invite", "admin"} & set(held) for _, held in g["entries"])
                       for g in engine.origin_grants())
        match = NS_PATH.match(path)
        if not match and path not in ("/whoami", "/ns"):
            return False
        for grant in engine.origin_grants():
            if match and not any(covers(node, match.group(1)) for node, _ in grant["entries"]):
                continue
            usable = not grant["revoked"] and not (grant["expires"] and expired(grant["expires"]))
            if (grant["origins"] == "first-use" and usable) or (isinstance(grant["origins"], list) and origin in grant["origins"]):
                return True
        return False

    def cors_headers(origin):
        return {"Access-Control-Allow-Origin": origin, "Access-Control-Expose-Headers": "ETag"}

    @app.middleware("http")
    async def guard(request, call_next):
        host = request.headers.get("host", "").rsplit(":", 1)[0]
        if host not in config.hosts:
            return refusal(ApiError(403, "bad_host", f"this provider does not answer for {host!r}", "Use the provider's configured host."))
        origin, path = request.headers.get("origin"), request.url.path
        if any(ord(c) < 32 or ord(c) == 127 for c in request.scope["path"]):
            # A route pattern's $ matches before a final newline, so "a%0A" would otherwise act on key "a".
            return refusal(ApiError(422, "invalid_key", "the path holds a control character", "Remove it."))
        if request.method == "OPTIONS" and origin and "access-control-request-method" in request.headers:
            if path == DISCOVERY:   # public metadata (CONTRACT §0): any page may read it, with no credentials
                return Response(status_code=204, headers={"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET",
                                                          "Access-Control-Max-Age": "300"})
            if not origin_known(path, origin):
                return Response(status_code=403, headers={"Vary": "Origin"})
            return Response(status_code=204, headers={
                **cors_headers(origin), "Vary": "Origin", "Access-Control-Allow-Methods": "GET, PUT, PATCH, POST, DELETE",
                "Access-Control-Allow-Headers": "Authorization, Content-Type, If-Version, DPoP", "Access-Control-Max-Age": "300"})
        response = await call_next(request)
        if origin:
            response.headers["Vary"] = "Origin"
            # A route that set cors_decided chose for itself: the refresh_token grant answers only its grant's origins (CONTRACT §0).
            known = not getattr(request.state, "cors_decided", False) and origin_known(path, origin)
            if not sensitive(path) and (getattr(request.state, "cors_origin", None) == origin or known):
                response.headers.update(cors_headers(origin))
        return response

    # --- who is asking ---

    def proof_key(request, token, jkt):
        """The one DPoP header, checked by servers/utotepy/utotepy/dpop.py. Returns the proof key's thumbprint, or raises ProofError."""
        proofs = request.headers.getlist("dpop")
        if len(proofs) != 1:
            raise ProofError("format", "send exactly one DPoP header")
        return verify(proofs[0], method=request.method, path=request.scope["path"], hosts=proof_hosts, public_host=proof_public_host,
                      token=token, now=time.time(), replay=replay, jkt=jkt)

    def dpop_invalid(check):
        hint = DPOP_CLOCK_HINT if check == "iat" else "Sign a new proof for each request, with the key this grant is bound to."
        return ApiError(401, "dpop_invalid", f"the DPoP proof failed the {check} check", hint, headers=DPOP_CHALLENGE)

    def dpop_required():
        return ApiError(401, "dpop_required", "this grant needs a DPoP proof from its key", DPOP_REQUIRED_HINT, headers=DPOP_CHALLENGE)

    def authenticate(request, bind=True):
        """bind=False: a dry run, which changes nothing, so it does not bind a "first-use" grant to its origin (CONTRACT §1)."""
        header = request.headers.get("authorization", "")
        dpop = header.lower().startswith("dpop ")
        token = header[7:] if header.lower().startswith("bearer ") else header[5:] if dpop else None
        grant = engine.grant_by_token(token) if token else None
        if not grant:
            if token:
                raise ApiError(401, "unauthenticated", "this token is not valid", "Check that it was copied whole and belongs to this store. An admin can issue a new grant.")
            raise ApiError(401, "unauthenticated", "no token was sent", "Send Authorization: Bearer <token>.")
        if grant["revoked"]:
            raise ApiError(401, "unauthenticated", "this token was revoked", "Ask an admin for a new grant.")
        if grant["expires"] and expired(grant["expires"]):
            raise ApiError(401, "unauthenticated", "this token has expired", "Ask an admin for a new grant.")
        if not engine.parent_live(grant["parent"]):   # §6 invite: an invited grant ends with the grant that minted its invite
            raise ApiError(401, "unauthenticated", "the grant that made this token's invite is revoked or expired", "Ask for a new invite.")
        # Key binding, ahead of the origin check: that check can write, and a request with a bad proof writes nothing.
        if grant["jkt"] and not dpop:
            raise dpop_required()
        if dpop or request.headers.getlist("dpop"):
            if not grant["jkt"]:
                raise ApiError(401, "dpop_invalid", "this grant is not bound to a key, so it takes no DPoP proof",
                               "Send Authorization: Bearer <token>, and no DPoP header.", headers=DPOP_CHALLENGE)
            try:
                proof_key(request, token, grant["jkt"])
            except ProofError as error:
                raise dpop_invalid(error.check)
        origin = request.headers.get("origin")
        if origin:
            allowed = grant["origins"]
            if origin == "null" or allowed == [] or (isinstance(allowed, list) and origin not in allowed):
                raise ApiError(403, "origin_refused", f"this grant does not accept origin {origin}",
                               "Connect the app from its own origin, or ask an admin for a grant.")
            if allowed == "first-use" and bind:
                with engine.tx():
                    engine.run("UPDATE grants SET origins = ? WHERE id = ?", [json.dumps([origin]), grant["id"]])
                    for node, _ in grant["entries"]:
                        engine.audit(node, {**grant, "origin": origin}, "grant.bind", grant["id"])
                grant = {**grant, "origins": [origin]}   # this request now holds the origin it just bound
            request.state.cors_origin = origin
        engine.touch(grant)
        return {**grant, "origin": origin}

    def rights_on(grant, ns):
        """The rights of the entries that cover ns (CONTRACT §12 Scopes). One entry's rights never reach another entry's namespace."""
        return sorted({r for node, held in grant["entries"] if covers(node, ns) for r in held})

    def holds(grant, ns, right, collection=None):
        """One entry must cover ns with the right. A scoped grant reaches only the collections it names, and nothing outside documents."""
        scope = grant.get("collections")
        if scope is None:
            return any(right in EXPANSION[r] for r in rights_on(grant, ns))
        rights = scope.get(collection, [])
        return bool(rights_on(grant, ns)) and covers(grant["ns"], ns) and any(right in EXPANSION[r] for r in rights)

    def allow(grant, ns, right, hint=None, collection=None):
        if not holds(grant, ns, right, collection):
            where = f"{ns}/{collection}" if collection else ns
            raise ApiError(403, "forbidden", f"this grant does not hold {right} on {where}", hint or f"Ask an admin for {right} on {where}.")

    def namespace_of(request):
        p = request.path_params
        ns = f"{p['provider']}/{p['app']}/{p['instance']}"
        if not valid_ns(ns, 3):
            raise ApiError(422, "invalid_namespace", f"{ns!r} is not a namespace", "Each segment matches [a-z0-9][a-z0-9._-]{0,63}.")
        return ns

    def access(request, right):
        """The grant comes back with only its rights on ns, so a route that reads grant["rights"] sees no other entry's rights."""
        ns = namespace_of(request)
        grant = authenticate(request)
        allow(grant, ns, right)
        return ns, {**grant, "rights": rights_on(grant, ns)}

    def same_site_only(request):
        site = request.headers.get("sec-fetch-site")
        if site not in (None, "same-origin", "none"):
            raise ApiError(403, "cross_site", "this route refuses cross-site requests", "Open the provider's own page.")
        origin = request.headers.get("origin")
        if origin and urlsplit(origin).netloc != request.headers.get("host"):
            raise ApiError(403, "cross_site", "this route refuses requests from other origins", "Open the provider's own page.")

    def signed_in(request):
        """The only reader of the login header."""
        if config.human_secret and not secrets.compare_digest(request.headers.get("x-ds-proxy-secret", "").encode("latin-1"), config.human_secret):
            return None
        return request.headers.get(config.human_header)

    def json_only(request):
        """A cross-site form can send text/plain with no preflight, and a browser that sends no Origin and no Sec-Fetch-Site passes same_site_only.
        A body that is not application/json cannot be sent cross-site without a preflight, so the human-only POSTs refuse it."""
        if request.headers.get("content-type", "").split(";")[0].strip().lower() != "application/json":
            raise ApiError(415, "unsupported_media_type", "this route takes a body of type application/json", "Send the body with Content-Type: application/json.")

    def human(request):
        same_site_only(request)
        login = signed_in(request)
        if not login:
            raise ApiError(403, "human_required", "this route needs a signed-in human, and a token is not enough",
                           "Open this page in a browser, and sign in to the store's login.")
        return login

    def human_admin(login, ns):
        if not any(who == login and covers(node, ns) for who, node in config.human_admins):
            raise ApiError(403, "forbidden", f"{login} does not administer {ns}", "Add the login to DS_HUMAN_ADMINS.")

    async def read_body(request, limit=None):
        """Bounded, because a client chooses how much it sends. Callers authenticate first where a token is required."""
        limit = limit or config.max_body
        too_large = ApiError(413, "too_large", "the request body is over the limit", f"The limit is {limit} bytes.")
        if int(request.headers.get("content-length") or 0) > limit:
            raise too_large
        chunks, size = [], 0
        async for chunk in request.stream():
            size += len(chunk)
            if size > limit:
                raise too_large
            chunks.append(chunk)
        return b"".join(chunks)

    def parse_json(raw):
        """Refuses anything that could be stored but not returned: NaN, overflow, lone surrogates, huge integers, deep nesting."""
        def refuse(constant):
            raise ValueError(f"{constant} is not JSON")

        def finite(text):
            number = float(text)
            if not math.isfinite(number):
                raise ValueError(f"{text} overflows")
            return number

        try:
            value = json.loads(raw, parse_constant=refuse, parse_float=finite)
            json.dumps(value, ensure_ascii=False).encode()
            return value
        except (ValueError, RecursionError) as error:
            raise ApiError(422, "invalid", f"the body is not usable JSON: {str(error)[:120]}", "Send a JSON object.")

    def parse_object(raw):
        body = parse_json(raw)
        if not isinstance(body, dict):
            raise ApiError(422, "invalid", "the body must be a JSON object", "Send a JSON object.")
        return body

    async def object_body(request, limit=None):
        return parse_object(await read_body(request, limit))

    def if_version(request):
        value = request.headers.get("if-version")
        if value is None:
            return None
        if not re.fullmatch(r"[0-9]{1,18}", value):
            raise ApiError(422, "invalid", f"If-Version {value!r} is not a whole number", "Send the version you read, or 0 to create.")
        return int(value)

    def declared(info, capability):
        if capability not in info["manifest"].get("needs", {}):
            raise ApiError(404, "capability_not_declared", f"the manifest does not declare {capability}", "Add it, then migrate.")

    # --- namespace ---

    BASE = "/ns/{provider}/{app}/{instance}"

    def schema_access(request):
        """init and migrate (CONTRACT §1, §6 schema). admin on ns, or the schema right on an entry whose ns is exactly ns. Returns
        (ns, narrow, dry_run). narrow is True for the schema right, which allows only the narrow change. Only dry_run=1 is a dry run,
        and any other value is refused, so a client never applies a change it meant to preview."""
        ns = namespace_of(request)
        value = request.query_params.get("dry_run")
        grant = authenticate(request, bind=value != "1")
        if value not in (None, "0", "1"):
            raise ApiError(422, "invalid", f"dry_run {value[:20]!r} is not 1 or 0", "Send dry_run=1 for a dry run, or leave it out.")
        if holds(grant, ns, "admin"):
            return ns, False, value == "1", grant
        if any(node == ns and "schema" in held for node, held in grant["entries"]):
            return ns, True, value == "1", grant
        if any("schema" in held for _, held in grant["entries"]):
            raise ApiError(403, "forbidden", f"this grant holds schema only on the namespace of its own entry, and {ns} is not it",
                           "Change the namespace of the entry that holds schema, or ask an admin.")
        allow(grant, ns, "admin")

    @app.post(BASE + "/init")
    async def init(request: Request):
        ns, narrow, dry_run, _ = schema_access(request)
        engine.check_moved(ns)
        info = await off_loop(unless_moved(engine.init), ns, parse_json(await read_body(request, JSON_BODY * 8)), CAPABILITIES, narrow, dry_run)
        if dry_run:
            return info
        return {"app": info["app"], "schema": info["schema"], "skipped": info["skipped"]}

    @app.get(BASE + "/manifest")
    async def manifest(request: Request):
        # A collections grant reads its own instance's manifest (CONTRACT §6): unlock needs the keyring and clear fields. Structure, not data.
        ns, grant = namespace_of(request), authenticate(request)
        if not (grant.get("collections") and any(node == ns and held for node, held in grant["entries"])):
            allow(grant, ns, "read")
        info = engine.require(ns)
        return {**info["manifest"], "initialized_at": info["initialized_at"]}

    @app.get(BASE + "/inspect")
    async def inspect(request: Request):
        ns, _ = access(request, "read")
        return await off_loop(engine.inspect, ns)

    @app.get(BASE + "/export")
    async def export(request: Request):
        ns, _ = access(request, "read")
        return Response(await off_loop(engine.export, ns), media_type="application/x-tar")

    @app.post(BASE + "/import")
    async def import_(request: Request):
        ns, grant = access(request, "admin")
        engine.check_moved(ns)
        await off_loop(unless_moved(engine.import_tar), ns, await read_body(request), grant, CAPABILITIES)
        return {"ns": ns}

    @app.post(BASE + "/migrate")
    async def migrate(request: Request):
        ns, narrow, dry_run, grant = schema_access(request)
        engine.check_moved(ns)
        done = await off_loop(unless_moved(engine.migrate), ns, parse_json(await read_body(request, JSON_BODY * 8)), CAPABILITIES, narrow, dry_run,
                              grant)
        return done if dry_run else {"schema": done}

    # The home's half of a move (CONTRACT "Moved"). Both are open in either state, so a move can be abandoned, and setting twice is a success.
    @app.post(BASE + "/moved")
    async def set_moved(request: Request):
        ns, grant = access(request, "admin")
        engine.set_moved(ns, grant, True)
        return {"ns": ns, "moved": True}

    @app.delete(BASE + "/moved")
    async def clear_moved(request: Request):
        ns, grant = access(request, "admin")
        engine.set_moved(ns, grant, False)
        return {"ns": ns, "moved": False}

    @app.get("/ns")
    async def list_namespaces(request: Request):
        grant = authenticate(request)
        rows = engine.all("SELECT ns, app, schema FROM namespaces ORDER BY ns")
        held = {n: rights_on(grant, n) for n, _, _ in rows}
        return {"items": [dict(ns=n, app=a, schema=s, rights=sorted(set().union(*(EXPANSION[r] for r in held[n])))) for n, a, s in rows if held[n]]}

    @app.get(BASE + "/audit")
    async def audit(request: Request):
        ns, _ = access(request, "admin")
        since, limit = request.query_params.get("since", "0"), request.query_params.get("limit", "1000")
        if not since.isdecimal() or int(since) >= MAX_INT or not limit.isdecimal() or len(limit) > 4 or not 1 <= int(limit) <= 1000:
            raise ApiError(422, "invalid", "since and limit must be whole numbers, with limit from 1 to 1000", "Fix the query.")
        rows = engine.all("SELECT seq, ts, principal, grant_id, origin, op, key, status FROM audit WHERE ns = ? AND seq > ? ORDER BY seq LIMIT ?",
                          [ns, int(since), int(limit) + 1])
        more, rows = len(rows) > int(limit), rows[:int(limit)]
        items = [dict(at=r[1], principal=r[2], grant_id=r[3], origin=r[4], op=r[5], key=r[6], status=r[7]) for r in rows]
        return {"items": items, "cursor": str(rows[-1][0] if rows else since), "has_more": more}

    # --- docs ---

    def docs_context(request, right, key=None, also=None):
        ns = namespace_of(request)
        grant = authenticate(request)
        col = request.path_params["collection"]
        if not (also and holds(grant, ns, also, col)):
            allow(grant, ns, right, collection=col)
        info = engine.require(ns)
        spec = engine.collection(info, col)
        if key is not None:
            engine.check_doc_key(spec, key)
        return ns, grant, info, col

    @app.get(BASE + "/docs/{collection}/{key:path}")
    async def get_doc(request: Request, key: str):
        ns, _, _, col = docs_context(request, "read", key)
        return engine.get_doc(ns, col, key)

    @app.put(BASE + "/docs/{collection}/{key:path}")
    async def put_doc(request: Request, key: str):
        ns, grant, info, col = docs_context(request, "write", key, also="insert")
        engine.check_moved(ns)
        insert_only = not holds(grant, ns, "write", col)
        data = await object_body(request, JSON_BODY)
        engine.check_moved(ns)   # again, because a freeze can land while the body arrives. No await between this and the write.
        return engine.put_doc(ns, info, col, key, data, if_version(request), grant, insert_only)

    @app.patch(BASE + "/docs/{collection}/{key:path}")
    async def patch_doc(request: Request, key: str):
        ns, grant, info, col = docs_context(request, "write", key)
        engine.check_moved(ns)
        data = await object_body(request, JSON_BODY)
        engine.check_moved(ns)
        return engine.patch_doc(ns, info, col, key, data, if_version(request), grant)

    @app.delete(BASE + "/docs/{collection}/{key:path}")
    async def delete_doc(request: Request, key: str):
        ns, grant, _, col = docs_context(request, "write", key)
        engine.check_moved(ns)
        return engine.delete_doc(ns, col, key, if_version(request), grant)

    @app.get(BASE + "/docs/{collection}")
    async def list_docs(request: Request):
        ns, _, info, col = docs_context(request, "read")
        q = request.query_params
        limit = q.get("limit", "1000")
        if not limit.isdecimal() or len(limit) > 4 or not 1 <= int(limit) <= 1000:
            raise ApiError(422, "invalid", f"limit {limit!r} is not from 1 to 1000", "Send a limit from 1 to 1000.")
        since = q.get("since")
        if since is not None and (not since.isdecimal() or int(since) >= MAX_INT):
            raise ApiError(422, "invalid", f"cursor {since!r} is not valid", "Pass a cursor from an earlier list, or 0.")
        where = None
        if "where" in q:
            if since is not None:
                raise ApiError(422, "invalid", "where cannot be combined with since",
                               "A filtered feed never reports a document leaving the filter. Poll the filtered list.")
            try:
                where = json.loads(q["where"])
            except json.JSONDecodeError:
                raise ApiError(422, "invalid", "where is not JSON", 'Send a JSON object, such as {"status":"pending"}.')
            if not isinstance(where, dict) or not all(isinstance(v, (str, int, float, bool)) for v in where.values()):
                raise ApiError(422, "invalid", "where must map top-level fields to strings, numbers or booleans", "Remove nested values.")
        return engine.list_docs(ns, info, col, q.get("prefix", ""), int(since) if since is not None else None,
                                int(limit), q.get("bodies") == "1", where)

    # --- kv ---

    def kv_context(request, right, key=None):
        ns, grant = access(request, right)
        declared(engine.require(ns), "kv")
        if key is not None:
            check_key(key)
        return ns, grant

    @app.get(BASE + "/kv")
    async def kv_all(request: Request):
        ns, _ = kv_context(request, "read")
        return {"items": engine.kv_all(ns)}

    @app.get(BASE + "/kv/{key:path}")
    async def kv_get(request: Request, key: str):
        ns, _ = kv_context(request, "read", key)
        return {"value": engine.kv_get(ns, key)}

    @app.put(BASE + "/kv/{key:path}")
    async def kv_put(request: Request, key: str):
        ns, grant = kv_context(request, "write", key)
        engine.check_moved(ns)
        value = (await object_body(request, JSON_BODY)).get("value")
        if not isinstance(value, str):
            raise ApiError(422, "invalid", "a kv value must be a string", "Send {\"value\": \"…\"}.")
        engine.check_moved(ns)   # again, because a freeze can land while the body arrives
        engine.kv_put(ns, key, value, grant)
        return {"key": key}

    @app.delete(BASE + "/kv/{key:path}")
    async def kv_delete(request: Request, key: str):
        ns, grant = kv_context(request, "write", key)
        engine.check_moved(ns)
        engine.kv_delete(ns, key, grant)
        return {"key": key}

    # --- blobs ---

    def blob_context(request, right):
        ns, grant = access(request, right)
        info = engine.require(ns)
        declared(info, "blobs")
        return ns, grant, info

    @app.get(BASE + "/blobs")
    async def blob_list(request: Request):
        ns, _, _ = blob_context(request, "read")
        return {"items": engine.blob_list(ns, request.query_params.get("prefix", ""))}

    @app.put(BASE + "/blobs/{key:path}")
    async def blob_put(request: Request, key: str):
        ns, grant, info = blob_context(request, "write")
        engine.check_moved(ns)
        content_type = request.headers.get("content-type")
        if not content_type:
            raise ApiError(422, "invalid", "a blob needs a Content-Type", "Send the file's type.")
        data = await read_body(request, engine.blob_limit(info, key))
        engine.check_moved(ns)   # again, because a freeze can land while the upload arrives
        return engine.blob_put(ns, info, key, data, content_type, grant)

    @app.get(BASE + "/blobs/{key:path}")
    async def blob_get(request: Request, key: str):
        ns, _, _ = blob_context(request, "read")
        path, meta = engine.blob_get(ns, key)
        etag = f'"{meta["sha256"]}"'
        if request.headers.get("if-none-match") == etag:
            return Response(status_code=304, headers={"ETag": etag, **BLOB_HEADERS})
        return Response(path.read_bytes(), media_type=meta["content_type"], headers={"ETag": etag, **BLOB_HEADERS})

    @app.delete(BASE + "/blobs/{key:path}")
    async def blob_delete(request: Request, key: str):
        ns, grant, _ = blob_context(request, "write")
        engine.check_moved(ns)
        engine.blob_delete(ns, key, grant)
        return {"key": key}

    # --- sql ---

    def sql_context(request, right):
        ns, grant = access(request, right)
        declared(engine.require(ns), "sql")
        return ns, grant

    @app.post(BASE + "/sql")
    async def run_sql(request: Request):
        ns, grant = sql_context(request, "read")
        body = await object_body(request, JSON_BODY)
        statement, params, format_ = body.get("statement"), body.get("params", []), body.get("format")
        sql = engine.sql
        if format_ not in (None, "json", "parquet"):
            raise ApiError(422, "invalid_sql", f"format {format_!r} is not offered", "Use json or parquet.")
        sql.check_params(params)
        kind, text = sql.one_statement(statement)
        needed = right_needed(kind, text)
        if format_ == "parquet":
            if kind != "SELECT":
                raise ApiError(422, "invalid_sql", "parquet is for a single SELECT", "Send a SELECT.")
            return Response(await off_loop(sql.query_parquet, ns, text, params), media_type=PARQUET)
        if not needed:
            raise ApiError(403, "forbidden", f"{kind} is refused for every right on {ns}", "Plans and queries use only SELECT, DML and DDL.")
        ddl = needed == "admin" and kind != "EXPLAIN"
        allow(grant, ns, needed, "Put tables in the manifest's sql.init, or propose a plan. An app or agent should not hold admin." if ddl else None)
        if needed != "read":
            engine.check_moved(ns)   # every write, a DELETE and a DROP too: the tenant exception below is for room, and a frozen store has none to give
        # Read-only follows the grant and not the statement, because a SELECT can have effects (nextval). queued_query adds the moved namespace.
        read_only = not any("write" in EXPANSION[r] for r in grant["rights"])
        if engine.tenant_limit and needed != "read" and kind not in ("DELETE", "DROP"):
            # A SELECT must work at the limit, and so must a delete (CONTRACT §0). The parser's type decides, never the text.
            # Off the loop, because usage walks the blob tree. With no limit, not at all: the turn alone would cost every SQL write a thread.
            await off_loop(engine.check_tenant, ns)
        result = await off_loop(queued_query, ns, text, params, read_only, needed != "read")
        if needed != "read":
            engine.audit(ns, grant, f"sql.{kind.lower()}")
        return result

    @app.get(BASE + "/sql/tables")
    async def sql_tables(request: Request):
        ns, _ = sql_context(request, "read")
        return {"tables": await off_loop(engine.sql.tables, ns)}

    @app.get(BASE + "/sql/tables/{name}.parquet")
    async def sql_table_parquet(request: Request, name: str):
        ns, _ = sql_context(request, "read")
        return Response(await off_loop(engine.sql.table_parquet, ns, name), media_type=PARQUET)

    # --- plans ---

    @app.post(BASE + "/plans")
    async def propose(request: Request):
        ns, grant = access(request, "maintain")
        engine.check_moved(ns)   # a plan on a frozen store could never run
        info = engine.require(ns)
        return await off_loop(unless_moved(engine.propose_plan), ns, info, await object_body(request, JSON_BODY * 8), grant, CAPABILITIES)

    def public_plan(plan):
        return {k: v for k, v in plan.items() if k not in ("proposer_grant", "ran")}

    def token_or_person(request, right):
        """A person signed in by the proxy needs no token to review a plan. The checks on human() stop a hostile page."""
        if signed_in(request) and "authorization" not in request.headers:
            ns = namespace_of(request)
            login = human(request)
            human_admin(login, ns)
            return ns, {"name": login, "id": None, "origin": request.headers.get("origin"), "person": True}
        return access(request, right)

    def proposer_or_better(grant, plan, ns):
        if not grant.get("person") and grant["id"] != plan["proposer_grant"] and "admin" not in grant["rights"]:
            raise ApiError(403, "forbidden", f"only the proposer, an admin or a person may do this to a plan on {ns}", "Use the token that proposed it.")

    @app.get(BASE + "/plans")
    async def list_plans(request: Request):
        ns, _ = token_or_person(request, "read")
        return {"items": [public_plan(p) for p in engine.plans(ns)]}

    @app.get(BASE + "/plans/{plan_id}")
    async def read_plan(request: Request, plan_id: str):
        ns, _ = token_or_person(request, "read")
        return public_plan(engine.plan(ns, plan_id))

    @app.post(BASE + "/plans/{plan_id}/approve")
    async def approve_plan(request: Request, plan_id: str):
        login = human(request)
        json_only(request)
        ns = namespace_of(request)
        human_admin(login, ns)
        engine.check_moved(ns)
        sha = (await object_body(request, SMALL)).get("sha256")
        engine.check_moved(ns)   # again, because a freeze can land while the body arrives
        return engine.approve_plan(ns, plan_id, sha, login)

    @app.post(BASE + "/plans/{plan_id}/check")
    async def check_plan(request: Request, plan_id: str):
        ns, grant = token_or_person(request, "maintain")
        engine.check_moved(ns)
        proposer_or_better(grant, engine.plan(ns, plan_id), ns)
        return await off_loop(unless_moved(engine.check_plan), ns, plan_id, grant)

    @app.post(BASE + "/plans/{plan_id}/run")
    async def run_plan(request: Request, plan_id: str):
        ns, grant = token_or_person(request, "maintain")
        engine.check_moved(ns)
        proposer_or_better(grant, engine.plan(ns, plan_id), ns)
        return await off_loop(unless_moved(engine.run_plan), ns, plan_id, grant, CAPABILITIES)

    @app.post(BASE + "/plans/{plan_id}/rollback")
    async def rollback_plan(request: Request, plan_id: str):
        ns, grant = token_or_person(request, "admin")
        engine.check_moved(ns)
        sha = (await object_body(request, SMALL)).get("sha256")
        return await off_loop(unless_moved(engine.rollback_plan), ns, plan_id, sha, grant, CAPABILITIES)

    @app.get(BASE + "/plans/{plan_id}/snapshot")
    async def plan_snapshot(request: Request, plan_id: str):
        ns, _ = access(request, "admin")
        engine.plan(ns, plan_id)
        path = engine.plan_snapshot_path(plan_id)
        if not path.exists():
            raise ApiError(404, "not_found", "this plan has no snapshot yet", "A snapshot is taken when the plan runs.")
        return Response(path.read_bytes(), media_type="application/x-tar")

    # --- grants ---

    def public_host(request):
        return config.public_host or request.headers.get("host")

    def connection_string(request, token, ns):
        return f"ds://{token}@{public_host(request)}/{ns}"

    def check_rights(rights):
        if not isinstance(rights, list) or not rights or not set(rights) <= set(EXPANSION):
            raise ApiError(422, "invalid", f"rights {rights!r} are not valid", f"Use some of: {', '.join(EXPANSION)}.")

    def check_scope(collections, rights, ns):
        if not isinstance(collections, dict) or not collections or not all(
                isinstance(name, str) and isinstance(named, list) and named and set(named) <= {"read", "insert", "write"}
                for name, named in collections.items()):
            raise ApiError(422, "invalid", "collections must map each collection to some of read, insert and write",
                           'Send, for example, {"weeks": ["read"], "pending": ["insert"]}.')
        if set().union(*collections.values()) != set(rights):
            raise ApiError(422, "invalid", "rights must be exactly the rights that collections names", "Make the two lists agree.")
        if not valid_ns(ns, 3):
            raise ApiError(422, "invalid", "a grant with collections covers one instance", f"Name one instance under {ns}.")

    def check_maintain_reach(rights, ns):
        """Measured: a maintain grant on a provider could export every other app's data."""
        if "maintain" in rights and "admin" not in rights and not valid_ns(ns, 3):
            raise ApiError(422, "invalid", "a maintain grant covers one instance", "Name provider/app/instance.")
        if "schema" in rights and not valid_ns(ns, 3):   # §6 schema: one instance, matched exactly at use
            raise ApiError(422, "invalid", "a schema grant covers one instance", "Name provider/app/instance.")

    def check_schema_reads(rights):
        """§6 schema: a schema grant also holds read, because its refusals would otherwise map a manifest that it cannot read."""
        if "schema" in rights and not reads(rights):
            raise ApiError(422, "invalid", "a schema grant also holds read", "Add read or write to rights.")

    def reads(rights):
        return any("read" in EXPANSION[r] for r in rights)

    def default_expiry(rights, given, entries=None):
        """§6. With several entries, one with maintain and no admin keeps the 7-day cap, and only a grant that is admin in every entry
        does not expire."""
        entries = entries or [(None, rights)]
        maintain = any("maintain" in held and "admin" not in held for _, held in entries)
        if given is not None:
            given = clean_expiry(given)
            if maintain and given > stamp(now() + timedelta(days=7)):
                raise ApiError(422, "invalid", "a maintain grant may not last over 7 days", "Name a nearer expiry.")
            return given
        if all("admin" in held for _, held in entries):
            return None
        return stamp(now() + timedelta(days=7 if maintain else 90))

    def check_jkt(value, name):
        if value is not None and not (isinstance(value, str) and JKT.fullmatch(value)):
            raise ApiError(422, "invalid", f"{name} must be a key thumbprint: 43 characters of base64url",
                           f"Send the RFC 7638 thumbprint of the public key, or leave {name} out.")
        return value

    def check_challenge(challenge, method):
        """PKCE (CONTRACT §12): S256 only, and a missing method never means plain."""
        if challenge is None and method is None:
            return None
        if not (isinstance(challenge, str) and oauth.CHALLENGE.fullmatch(challenge)) or method != "S256":
            raise ApiError(422, "invalid", "code_challenge must be 43 characters of base64url, with code_challenge_method S256",
                           "Send the base64url SHA-256 of the verifier, with no padding, and code_challenge_method=S256. Or send neither.")
        return challenge

    def check_principal(principal, default_kind=None):
        if not isinstance(principal, dict) or principal.get("kind", default_kind) not in ("human", "device", "agent") or \
                not isinstance(principal.get("name"), str) or not 0 < len(principal["name"]) <= 128:
            raise ApiError(422, "invalid", "principal needs a kind and a name of 1 to 128 characters", "kind is human, device or agent.")

    def scope_entries(grant, text, kind, body_jkt=None):
        """§12 Scopes: each item follows the POST /grants rules of §6 and §6a. One bad item refuses the whole scope with 400 invalid_scope,
        before anything is written, so no grant is made, not even for the other items."""
        entries = oauth.parse_scope(text)
        for ns, rights in entries:
            if not holds(grant, ns, "admin"):
                why = f"this grant does not hold admin on {ns}, so it cannot grant an item there"
            elif not valid_ns(ns, 3) and "maintain" in rights and "admin" not in rights:
                why = f"a maintain item covers one instance, and {ns} is not one"
            elif not valid_ns(ns, 3) and "schema" in rights:
                why = f"a schema item covers one instance, and {ns} is not one"
            elif "schema" in rights and not reads(rights):
                why = f"a schema item also needs read on {ns}"
            elif "schema" in rights and not body_jkt:
                why = "a grant with schema must be key-bound, and this request sends no jkt"
            elif kind == "agent" and {"admin", "schema"} & set(rights):
                why = "an agent grant may not hold admin or schema"
            else:
                continue
            raise ApiError(400, "invalid_scope", why, "Change or remove that item. No grant was made.")
        return entries

    @app.post("/grants")
    async def create_grant(request: Request):
        grant = authenticate(request)
        body = await object_body(request, SMALL)
        principal = body.get("principal")
        collections = body.get("collections")
        if "scope" in body:
            if {"ns", "rights", "collections"} & set(body):
                raise ApiError(422, "invalid", "scope replaces ns and rights, and a grant with collections names one ns",
                               "Send scope alone, or ns and rights. A grant with collections uses ns and rights.")
            check_principal(principal)
            entries = scope_entries(grant, body["scope"], principal["kind"], body.get("jkt"))
            for node, _ in entries:
                engine.check_moved(node)
        else:
            ns = body.get("ns", "")
            if not isinstance(ns, str) or not valid_ns(ns):
                raise ApiError(422, "invalid_namespace", f"{ns!r} is not a namespace node", "Each segment matches [a-z0-9][a-z0-9._-]{0,63}.")
            allow(grant, ns, "admin")
            engine.check_moved(ns)
            check_principal(principal)
            check_rights(body.get("rights"))
            check_maintain_reach(body["rights"], ns)
            check_schema_reads(body["rights"])
            if "collections" in body:
                check_scope(collections, body["rights"], ns)
            if principal["kind"] == "agent" and "admin" in body["rights"]:
                raise ApiError(422, "invalid", "an agent grant may not hold admin", "Use write, or maintain for a plan a human approves.")
            if principal["kind"] == "agent" and "schema" in body["rights"]:
                raise ApiError(422, "invalid", "an agent grant may not hold schema", "Use maintain, for a plan that a human approves.")
            entries = [(ns, body["rights"])]
        origins = body.get("origins", "first-use" if principal["kind"] == "human" else [])
        if origins != "first-use" and not (isinstance(origins, list) and all(isinstance(o, str) for o in origins)):
            raise ApiError(422, "invalid", "origins must be a list or \"first-use\"", "Name each origin, such as https://app.example.")
        expires = default_expiry(None, body.get("expires"), entries)
        jkt = check_jkt(body.get("jkt"), "jkt")
        if not jkt and any("schema" in held for _, held in entries):   # §6 schema: key-bound only
            raise ApiError(422, "invalid", "a grant with schema must be key-bound", "Send jkt, the thumbprint of the device's key.")
        with engine.tx():
            grant_id, token = engine.add_grant(None, principal["kind"], principal["name"], None, origins, expires, collections=collections, jkt=jkt,
                                               entries=entries)
            entries = engine.grant_entries(grant_id)
            for node, _ in entries:   # each namespace's audit shows that a grant now reaches it
                engine.audit(node, grant, "grant.create", grant_id)
        return dict(id=grant_id, token=token, connection_string=connection_string(request, token, entries[0][0]), expires=expires, origins=origins)

    @app.get("/grants")
    async def list_grants(request: Request):
        grant = authenticate(request)
        ns = request.query_params.get("ns", "")
        if not ns and grant["ns"]:
            raise ApiError(403, "forbidden", "with no ns, this lists the whole store, and this grant does not cover it", f"Add ?ns={grant['ns']}.")
        allow(grant, ns, "admin")
        return {"items": engine.list_grants(ns)}

    @app.delete("/grants/{grant_id}")
    async def revoke(request: Request, grant_id: str):
        grant = authenticate(request)
        row = engine.one("SELECT ns FROM grants WHERE id = ?", [grant_id])
        if not row:
            raise ApiError(404, "not_found", f"no grant {grant_id}", "GET /grants lists grants.")
        # An admin of any entry may revoke, so an owner can cut off a token that reaches their data. Revoking only removes access.
        nodes = [node for node, _ in engine.grant_entries(grant_id)] or [row[0]]
        if not any(holds(grant, node, "admin") for node in nodes):
            allow(grant, row[0], "admin")
        with engine.tx():
            engine.run("UPDATE grants SET revoked = TRUE WHERE id = ?", [grant_id])
            for node in nodes:
                engine.audit(node, grant, "grant.revoke", grant_id)
        return {"id": grant_id, "revoked": True}

    INVITE_LIFE = timedelta(hours=24)

    def invite_limits(own, rights, uses, expires, target, origins, collections):
        """§6 invite: single use, 24 hours at most, only the entry's own rights without invite, maintain or admin, and a return only to
        an origin the minting grant lists by name. Each breach returns 403 and names the limit. expires is already a clean time."""
        if collections:   # defense in depth: check_scope keeps a collections grant within read, insert and write today
            raise ApiError(403, "forbidden", "a collection-scoped grant may not mint invites", "Ask an admin to send the invite.")
        given = (EXPANSION[r] for r in own)
        allowed = set().union(*given) - {"invite", "maintain", "admin", "schema"}
        if not set(rights) <= allowed:
            raise ApiError(403, "forbidden", f"an invite from the invite right carries rights from {sorted(allowed)} only, not {rights!r}",
                           "Ask for some of this grant's own rights, without invite, maintain, admin or schema.")
        if uses != 1:
            raise ApiError(403, "forbidden", "an invite from the invite right is single use", "Send max_uses 1, or leave it out.")
        if expires is not None and parse_time(expires) > now() + INVITE_LIFE:
            raise ApiError(403, "forbidden", "an invite from the invite right lasts 24 hours at most", "Name a nearer expiry, or leave it out.")
        if target is not None and not (isinstance(origins, list) and safe_return(target) in origins):
            raise ApiError(403, "forbidden", "an invite from the invite right may return only to an origin that this grant lists",
                           "Name a return on one of this grant's origins, or leave return out for an invite to paste.")

    @app.post("/invites")
    async def create_invite(request: Request):
        grant = authenticate(request)
        if not any({"invite", "admin"} & set(held) for _, held in grant["entries"]):
            request.state.cors_origin = None   # the carried ruling: only a grant that may mint invites gets a readable reply
            request.state.cors_decided = True   # so another grant that lists this origin does not make the reply readable
        body = await object_body(request, SMALL)
        ns = body.get("ns", "")
        if not isinstance(ns, str) or not valid_ns(ns):
            raise ApiError(422, "invalid_namespace", f"{ns!r} is not a namespace node", "Each segment matches [a-z0-9][a-z0-9._-]{0,63}.")
        # The invite right holds on the namespace of its own entry, matched exactly: not an ancestor, a child or a sibling.
        admin = holds(grant, ns, "admin")
        own = None if admin else next((held for node, held in grant["entries"] if node == ns and "invite" in held), None)
        if own is None and not admin:
            if any("invite" in held for _, held in grant["entries"]):
                raise ApiError(403, "forbidden", f"this grant holds invite only on the namespace of its own entry, and {ns} is not it",
                               "Name the namespace of the entry that holds invite, or ask an admin.")
            allow(grant, ns, "admin")
        engine.check_moved(ns)
        check_rights(body.get("rights"))
        check_maintain_reach(body["rights"], ns)
        uses = body.get("max_uses", 1)
        if type(uses) is not int or not 1 <= uses <= 1000:
            raise ApiError(422, "invalid", f"max_uses {uses!r} is not from 1 to 1000", "Send a whole number.")
        target = body.get("return")
        if target is not None and not safe_return(target):
            raise ApiError(422, "invalid", "return is not safe", "return must be https://, or http://localhost.")
        given = clean_expiry(body["expires"]) if body.get("expires") is not None else None   # a shape check: 422 before any limit
        if own is None:   # the invite right never hands out schema: invite_limits refuses it with 403
            check_schema_reads(body["rights"])
        if own is None and "schema" in body["rights"] and target is None:   # the plain redeem makes a bearer grant (§6 schema)
            raise ApiError(422, "invalid", "an invite with schema needs return, because a grant with schema must be key-bound",
                           "Send return. The app then redeems the code with a DPoP proof.")
        if own is not None:
            invite_limits(own, body["rights"], uses, given, target, grant["origins"], grant.get("collections"))
        code = secrets.token_urlsafe(16)
        life = timedelta(days=7) if own is None else INVITE_LIFE
        expires = given or stamp(now() + life)
        with engine.tx():
            engine.run("INSERT INTO invites (code_hash, ns, rights, expires, uses_left, target, parent) VALUES (?, ?, ?, ?, ?, ?, ?)",
                       [digest(code), ns, json.dumps(body["rights"]), expires, uses, target, None if own is None else grant["id"]])
            engine.audit(ns, grant, "invite.create")
        return {"code": code, "url": f"{'http' if re.fullmatch(r'(localhost|127[.]0[.]0[.]1)(:[0-9]+)?', public_host(request)) else 'https'}://{public_host(request)}/connect?invite={code}"}

    def live_invite(code):
        row = engine.one("SELECT ns, rights, expires, uses_left, target, parent FROM invites WHERE code_hash = ?", [digest(code)])
        if not row or row[3] < 1 or expired(row[2]) or not engine.parent_live(row[5]):   # an orphaned invite reads as used
            raise ApiError(410, "invite_used", "this invite is used, expired or unknown", "Ask for a new invite.")
        return row

    @app.post("/invites/{code}/redeem")
    async def redeem_invite(request: Request, code: str):
        same_site_only(request)
        body = await object_body(request, SMALL)
        row = live_invite(code)
        engine.check_moved(row[0])   # before the invite is used, so the guest can use it at the store that holds the data
        principal = body.get("principal") or {"name": "guest"}
        check_principal(principal, "human")
        rights = json.loads(row[1])
        who = {"name": principal["name"], "origin": request.headers.get("origin")}
        if row[4]:   # the invite names an app, so the guest goes there with a code, and the token stays out of the page
            connect_code = secrets.token_urlsafe(32)
            with engine.tx():
                engine.run("UPDATE invites SET uses_left = uses_left - 1 WHERE code_hash = ?", [digest(code)])
                engine.run("INSERT INTO codes (code_hash, ns, rights, origin, human, expires, used, target, parent) VALUES (?, ?, ?, ?, ?, ?, FALSE, ?, ?)",
                           [digest(connect_code), row[0], row[1], safe_return(row[4]), principal["name"], stamp(now() + timedelta(minutes=5)),
                            row[4].split('#')[0], row[5]])
                engine.audit(row[0], who, "invite.redeem")
            return {"redirect": f"{row[4].split('#')[0]}#code={connect_code}&invite=1&host={public_host(request)}"}
        with engine.tx():
            engine.run("UPDATE invites SET uses_left = uses_left - 1 WHERE code_hash = ?", [digest(code)])
            grant_id, token = engine.add_grant(row[0], "human", principal["name"], rights, "first-use", default_expiry(rights, None), parent=row[5])
            engine.audit(row[0], {**who, "id": grant_id}, "invite.redeem")
        return dict(id=grant_id, token=token, connection_string=connection_string(request, token, row[0]))

    @app.get("/whoami")
    async def whoami(request: Request):
        grant = authenticate(request)
        scoped = {"collections": grant["collections"]} if grant.get("collections") else {}
        return dict(principal=dict(kind=grant["kind"], name=grant["name"]), profile="full", capabilities=CAPABILITIES, bound=bool(grant["jkt"]),
                    grants=[dict(ns=node, rights=sorted(set().union(*(EXPANSION[r] for r in held))), **scoped) for node, held in grant["entries"]])

    # --- connect ---

    def page(title, body_html, script="", connect_src="'self'", status=200):
        """Pages that hand out access: nothing loads from elsewhere, and nothing can frame them."""
        nonce = secrets.token_urlsafe(16)
        return HTMLResponse(f"""<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title><style nonce="{nonce}">body{{font:16px/1.5 system-ui;max-width:32rem;margin:2rem auto;padding:0 1rem}}
input{{font:inherit;width:100%}}button{{font:inherit;padding:.5em 1em}}#m{{color:#a33}}</style>
<h1>{html.escape(title)}</h1>{body_html}<p id=m role=alert></p><script nonce="{nonce}">{script}</script>""", status, headers={
            "Content-Security-Policy": f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; connect-src {connect_src}; "
                                       "form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
            "X-Frame-Options": "DENY", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store"})

    SUBMIT = """async function send(url, body) {
  const m = document.getElementById('m'); m.textContent = '';
  const r = await fetch(url, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
  const j = await r.json();
  if (!r.ok) { m.textContent = j.message + ' ' + j.hint; return null; }
  return j;
}"""

    READABLE = """function showReadable(m) {
  const needs = m?.needs ?? {}, lines = [];
  for (const [col, spec] of Object.entries(needs.docs ?? {})) {
    if (spec.sealed === false) { lines.push(`Documents in ${col}`); continue; }
    for (const field of spec.clear ?? []) lines.push(`The field ${field} in ${col}`);
    for (const [, part] of String(spec.key ?? '').matchAll(/\\{([^}]+)\\}/g)) lines.push(`The ${part} in the keys of ${col}`);
  }
  if (needs.kv) lines.push('All kv keys and values');
  for (const name of Object.keys(needs.blobs ?? {})) lines.push(`Files in ${name}`);
  for (const table of needs.sql?.tables ?? []) lines.push(`The SQL table ${table}`);
  if (!lines.length) return;
  const box = document.getElementById('readable');
  box.querySelector('ul').append(...lines.map(text => { const li = document.createElement('li'); li.textContent = text; return li; }));
  box.hidden = false;
}
"""

    def invite_page(code):
        try:
            row = live_invite(code)
        except ApiError:
            return page("Invite used", "<p>This invite is used, expired or unknown. Ask for a new one.</p>", status=410)
        rights = html.escape(", ".join(json.loads(row[1])))
        where = f"This opens <b>{html.escape(safe_return(row[4]))}</b> and hands it the access." if row[4] else \
            "This shows a connection string for you to paste into an app."
        return page("You have an invite", f"""<p>Access: <b>{rights}</b> on <code>{html.escape(row[0])}</code>.</p><p>{where}</p>
<form id=f><label>A name for this device, such as Phone <input id=name required maxlength=128 value=guest></label><p>The store's host and everyone who can read this data see this name.</p><p><button>Accept invite</button></p></form><pre id=out></pre>""",
                    SUBMIT + f"""document.getElementById('f').onsubmit = async e => {{ e.preventDefault();
  const j = await send({json.dumps('/invites/' + code + '/redeem').replace('<', chr(92) + 'u003c')}, {{principal: {{kind: 'human', name: document.getElementById('name').value}}}});
  if (j && j.redirect) location = j.redirect; else if (j) document.getElementById('out').textContent = j.connection_string; }};""")

    def plan_card(plan, latest):
        ns, url = plan["ns"], f"/ns/{plan['ns']}/plans/{plan['id']}"
        steps = html.escape(json.dumps(plan["steps"], indent=1, ensure_ascii=False))
        changes = "".join(f"<li>{html.escape(line)}</li>" for line in plan["changes"]) or "<li>none</li>"
        actions = {"proposed": ["check", "approve"], "approved": ["check", "run"], "done": ["rollback"] if plan["ran"] == latest else []}.get(plan["status"], [])
        buttons = "".join(f'<button data-action="{a}" data-url="{html.escape(url, quote=True)}/{a}" data-sha="{plan["sha256"]}">{a.capitalize()}</button> ' for a in actions)
        docs = (engine.namespace(ns) or {}).get("manifest", {}).get("needs", {}).get("docs", {})
        warning = "<p><b>Rollback cannot restore encrypted documents.</b> If this plan is rolled back, they stay as they are, and a device that holds the key must restore them.</p>" \
            if any(a in actions for a in ("approve", "rollback")) and any(s.get("sealed", True) for s in docs.values()) else ""
        return f"""<section><h2>{html.escape(ns)} <small>{html.escape(plan['status'])}</small></h2>
<p>From <b>{html.escape(plan['proposed_by'])}</b>, for schema {plan['base_schema']}, expires {plan['expires']}.</p>
<p>The proposer says, and nothing has checked this:</p><blockquote>{html.escape(plan['intent'])}</blockquote>
<p>Manifest changes:</p><ul>{changes}</ul><p>Exact steps:</p><pre>{steps}</pre>
<p><code>{plan['id']}</code><br><code>{plan['sha256']}</code></p>{warning}<p>{buttons}</p></section>"""

    SIGN_IN = "<p>You are not signed in. Open this page through the store's login.</p>"

    def device_request_for(login, text):
        """The live, undecided device request that a user code names, for an admin who covers every scope item (CONTRACT §12).
        A code with a character outside the alphabet is refused before any lookup, so it never matches another request."""
        code = oauth.normalize_user_code(text)
        if code is None:
            raise ApiError(400, "invalid_request", f"this is not a user code: a user code has 8 letters from {oauth.USER_CODE_ALPHABET}",
                           "Type the code the device shows, such as BDFH-JKLM.")
        row = engine.one("SELECT device_hash, scope, expires, approved_by, denied FROM device_codes WHERE user_code = ?", [digest(code)])
        entries = oauth.parse_scope(row[1]) if row else []
        covered = all(any(who == login and covers(node, ns) for who, node in config.human_admins) for ns, _ in entries)
        # An uncovered request answers as an unknown one, so a signed-in admin cannot map a code to another namespace.
        if not row or expired(row[2]) or row[3] is not None or row[4] or not covered:
            raise ApiError(410, "code_used", "this code is used, expired or unknown", "Start the device request again on the device.")
        engine.check_moved_within([ns for ns, _ in entries])   # every namespace an entry covers, as the poll checks
        return code, row[0], entries

    def device_page(request, text):
        """Shows a device request. Only its button approves, so a link preview or a reload decides nothing."""
        login = signed_in(request)
        if not login:
            return page("Sign in", SIGN_IN)
        try:
            code, _, entries = device_request_for(login, text)
        except ApiError as error:
            return page("Device request", f"<p>{html.escape(error.message)}.</p><p>{html.escape(error.hint)}</p>", status=error.status)
        shown = oauth.show_user_code(code)
        items = "".join(f"<li><b>{html.escape(', '.join(rights))}</b> on <code>{html.escape(ns)}</code></li>" for ns, rights in entries)
        return page("Connect a device", f"""<p>A device asks for this access:</p><ul>{items}</ul>
<p>Approve only if the device shows the code <b>{shown}</b>.</p><p><button id=approve>Approve</button> <button id=deny>Deny</button></p>""",
                    SUBMIT + f"""const code = {json.dumps(shown)};
for (const action of ['approve', 'deny']) document.getElementById(action).onclick = async () => {{
  const j = await send('/connect/device', {{user_code: code, action}});
  if (j) document.getElementById('m').textContent = j.approved ? 'Approved. The device can continue.' : 'Denied.'; }};""")

    @app.get("/connect/device")
    async def device_entry(request: Request):
        """The verification_uri: a person types the code the device shows. The CSP blocks form posts, so the script navigates."""
        if not signed_in(request):
            return page("Sign in", SIGN_IN)
        return page("Connect a device", """<form id=f><label>The code the device shows <input id=code required autocomplete=off></label>
<p><button>Next</button></p></form>""", """document.getElementById('f').onsubmit = e => { e.preventDefault();
  location = '/connect?user_code=' + encodeURIComponent(document.getElementById('code').value); };""")

    @app.post("/connect/device")
    async def connect_device(request: Request):
        login = human(request)
        json_only(request)
        body = await object_body(request, SMALL)
        action = body.get("action")
        if action not in ("approve", "deny"):
            raise ApiError(422, "invalid", "action must be approve or deny", "Press Approve or Deny on the page.")
        code, device_hash, entries = device_request_for(login, body.get("user_code"))
        with engine.tx():
            engine.run("UPDATE device_codes SET approved_by = ?, denied = ? WHERE device_hash = ?",
                       [login if action == "approve" else None, action == "deny", device_hash])
            for ns, _ in entries:
                engine.audit(ns, {"name": login, "origin": request.headers.get("origin")}, f"device.{action}")
        return {"user_code": oauth.show_user_code(code), "approved": action == "approve"}

    @app.get("/connect/plans")
    async def plans_page(request: Request):
        """Where a person reads what an agent proposed. Without this, approval means trusting a hash the agent supplied."""
        login = signed_in(request)
        if not login:
            return page("Sign in", "<p>You are not signed in. Open this page through the store's login.</p>")
        nodes = [node for who, node in config.human_admins if who == login]
        mine = [p for p in engine.plans() if any(covers(node, p["ns"]) for node in nodes)]
        cards = "".join(plan_card(p, engine.latest_ran(p["ns"])) for p in mine) or "<p>No plans.</p>"
        return page("Plans", cards, SUBMIT + """
for (const b of document.querySelectorAll('button[data-action]')) b.onclick = async () => {
  const j = await send(b.dataset.url, {sha256: b.dataset.sha});
  if (j && b.dataset.action === 'check') document.getElementById('m').textContent = 'Check passed.';
  else if (j && j.sealed_not_restored && j.sealed_not_restored.length) document.getElementById('m').textContent =
    'Rolled back, except ' + j.sealed_not_restored.length + ' encrypted item(s), which the store cannot restore: ' + j.sealed_not_restored.map(d => d.collection + '/' + d.key).join(', ') + '. A device with the key must restore them.';
  else if (j) location.reload(); };""")

    @app.get("/connect")
    async def connect_page(request: Request):
        q = request.query_params
        if q.get("invite"):
            return invite_page(q["invite"])
        if "user_code" in q:
            return device_page(request, q["user_code"])
        origin = safe_return(q.get("return"))
        if not q.get("app") or not origin:
            raise ApiError(422, "invalid", "app and a safe return URL are required", "return must be https://, or http://localhost.")
        login = signed_in(request)
        if not login:
            return page("Sign in", "<p>You are not signed in. Open this page through the store's login.</p>")
        manifest_url = q.get("manifest")
        if manifest_url and safe_return(manifest_url) != origin:
            raise ApiError(422, "invalid", "the manifest must be an absolute URL on the origin of return", "Pass an absolute URL, such as new URL('datastore.json', location.href).href.")
        node = next((n for who, n in config.human_admins if who == login), "")
        guess = "/".join(p for p in (node, q["app"], "main") if p) if len(node.split("/")) == 1 else node
        lift = q.get("lift") == "1" and not manifest_url  # an app with no store code: its localStorage becomes kv
        data = json.dumps({"app": q["app"], "return": q["return"], "manifest": manifest_url, "lift": lift,
                           "dpop_jkt": q.get("dpop_jkt"), "code_challenge": q.get("code_challenge"),
                           "code_challenge_method": q.get("code_challenge_method")}).replace("<", "\\u003c")
        what = "<p>This keeps that site's localStorage in your store, so it follows you to other devices.</p>" if lift else ""
        return page(f"Connect {q['app']}", f"""<p>This hands access to your data to <b>{html.escape(origin)}</b>.</p>{what}
<div id=readable hidden><p>The server that holds this store can read:</p><ul></ul></div>
<form id=f><label>Namespace <input id=ns required value="{html.escape(guess, quote=True)}"></label>
<p><label><input type=checkbox id=w checked> Allow writes</label></p><p><button>Connect to {html.escape(origin)}</button></p></form>""",
                    SUBMIT + READABLE + f"""const c = {data};
const lifted = {{app: c.app, schema: 1, title: c.app, needs: {{kv: {{}}}}, migrations: []}};
const loaded = c.manifest ? fetch(c.manifest).then(r => r.json()) : Promise.resolve(c.lift ? lifted : null);
loaded.then(showReadable, () => {{}});
document.getElementById('f').onsubmit = async e => {{ e.preventDefault();
  const body = {{app: c.app, return: c.return, ns: document.getElementById('ns').value, rights: document.getElementById('w').checked ? ['read', 'write'] : ['read']}};
  if (c.dpop_jkt) body.dpop_jkt = c.dpop_jkt;
  if (c.code_challenge) body.code_challenge = c.code_challenge;
  if (c.code_challenge_method) body.code_challenge_method = c.code_challenge_method;
  const manifest = await loaded;
  if (manifest) body.manifest = manifest;
  const j = await send('/connect/approve', body); if (j) location = j.redirect; }};""",
                    connect_src=f"'self' {origin}" if manifest_url else "'self'")

    @app.post("/connect/approve")
    async def connect_approve(request: Request):
        login = human(request)
        json_only(request)
        body = await object_body(request, JSON_BODY)
        ns, target = body.get("ns", ""), body.get("return")
        origin = safe_return(target)
        if not origin:
            raise ApiError(422, "invalid", "return is not safe", "return must be https://, or http://localhost.")
        if not valid_ns(ns, 3):
            raise ApiError(422, "invalid_namespace", f"{ns!r} is not a namespace", "Use provider/app/instance.")
        human_admin(login, ns)
        engine.check_moved(ns)
        check_rights(body.get("rights"))
        jkt = check_jkt(body.get("dpop_jkt"), "dpop_jkt")
        challenge = check_challenge(body.get("code_challenge"), body.get("code_challenge_method"))
        if body.get("manifest") is not None:
            await off_loop(unless_moved(engine.init), ns, body["manifest"], CAPABILITIES)
        code = secrets.token_urlsafe(32)
        with engine.tx():
            engine.run("INSERT INTO codes (code_hash, ns, rights, origin, human, expires, used, jkt, code_challenge, target) "
                       "VALUES (?, ?, ?, ?, ?, ?, FALSE, ?, ?, ?)",
                       [digest(code), ns, json.dumps(body["rights"]), origin, login, stamp(now() + timedelta(minutes=5)), jkt, challenge,
                        target.split('#')[0]])
            engine.audit(ns, {"name": login, "origin": request.headers.get("origin")}, "connect.approve")
        return {"redirect": f"{target.split('#')[0]}#code={code}"}

    def base_url(request):
        host = public_host(request)
        return f"{'http' if re.fullmatch(r'(localhost|127[.]0[.]0[.]1)(:[0-9]+)?', host) else 'https'}://{host}"

    def invalid_grant(message, hint):
        return oauth.error(400, "invalid_grant", message, hint)

    def gets_refresh(jkt, rights, expires):
        """§12: a bound grant whose highest right is read, insert or write. maintain keeps its capped life, and admin does not expire."""
        return bool(jkt) and expires is not None and not ({"admin", "maintain"} & set(rights))

    def redeem_code(request, code, verifier, *, redirect_uri=None, oauth_grant=False):
        """Spends a connect code, for POST /oauth/token and its deprecated alias POST /connect/redeem (CONTRACT §7, §12).
        Every check comes before the code is used, so a refused request leaves it for the next try. There is no await from the
        lookup to the spend, so two requests cannot both spend one code."""
        row = engine.one("SELECT ns, rights, origin, human, expires, used, jkt, code_challenge, target, parent FROM codes WHERE code_hash = ?", [digest(code)])
        if not row or row[5] or expired(row[4]) or not engine.parent_live(row[9]):   # an orphaned code reads as used
            if oauth_grant:
                raise invalid_grant("this code is used, expired or unknown", "Start the connect flow again.")
            raise ApiError(410, "code_used", "this code is used, expired or unknown", "Start the connect flow again.")
        origin = request.headers.get("origin")
        if origin != row[2]:
            raise ApiError(403, "origin_refused", "this code belongs to another origin", "Redeem it from the page it was sent to.")
        request.state.cors_origin = origin   # set first, so the page can read a 410
        engine.check_moved(row[0])   # before the code is used
        # A code started with dpop_jkt needs a proof from that key. Any good proof binds the new grant. All before the code is used.
        jkt, proofs = None, request.headers.getlist("dpop")
        if row[6] or proofs:
            try:
                jkt = proof_key(request, None, row[6])
            except ProofError as error:
                if row[6] and (not proofs or error.check == "key"):
                    raise dpop_required()
                raise dpop_invalid(error.check)
        # PKCE (§12), on both routes, so the alias is not a way past it.
        if row[7] is None:
            if verifier is not None:   # the downgrade guard (RFC 9700)
                raise invalid_grant("this code has no PKCE challenge, so it takes no code_verifier",
                                    "Send the request without code_verifier, or start the connect flow again with a code_challenge.")
        elif not oauth.pkce_ok(verifier, row[7]):
            raise invalid_grant("the code_verifier is missing or does not match this code's challenge",
                                "Send the code_verifier kept by the tab that started the connect flow. The code is still usable.")
        if redirect_uri is not None and redirect_uri != row[8]:
            raise invalid_grant("redirect_uri is not the return URL this code was issued for",
                                "Send the return URL of the connect flow exactly, or leave redirect_uri out.")
        rights, expires = json.loads(row[1]), default_expiry(json.loads(row[1]), None)
        if jkt is None and "schema" in rights:   # §6 schema: key-bound only, so the code needs a proof. Before the code is used.
            raise dpop_required()
        with engine.tx():
            engine.run("UPDATE codes SET used = TRUE WHERE code_hash = ?", [digest(code)])
            grant_id, token = engine.add_grant(row[0], "human", row[3], rights, [origin], expires, jkt=jkt, parent=row[9])
            # Only through /oauth/token: the alias keeps its old reply, which has no field for it (§7).
            refresh = engine.issue_refresh(grant_id, jkt, token) if oauth_grant and gets_refresh(jkt, rights, expires) else None
            engine.audit(row[0], {"id": grant_id, "name": row[3], "origin": origin}, "connect.redeem")
        return dict(token=token, ns=row[0], rights=rights, jkt=jkt, expires=expires, grant_id=grant_id, refresh=refresh, entries=[(row[0], rights)])

    def refresh_grant(request, refresh_token):
        """The refresh_token grant (CONTRACT §12). The order: the grant checks, then Origin, then the proof (§0). No await from the lookup
        to the rotation, so two requests with one token see one rotation. Returns the token reply's fields."""
        request.state.cors_decided = True   # no CORS headers unless Origin is one of this grant's origins
        state = engine.refresh_state(refresh_token)
        if not state:
            raise invalid_grant("this refresh token is unknown", "Connect this device again.")
        grant, origin = state["grant"], request.headers.get("origin")
        listed = origin != "null" and isinstance(grant["origins"], list) and origin in grant["origins"]
        if listed:   # a revoked or expired grant keeps its origins known, so its page can read why (§0)
            request.state.cors_origin = origin
        # Fail closed: a proof checked against no key passes for any key, so the grant and the token must name the same key.
        unbound = not grant["jkt"] or grant["jkt"] != state["jkt"]
        if unbound or state["revoked"] or grant["revoked"] or not grant["expires"] or expired(grant["expires"]) or not engine.parent_live(grant["parent"]):
            raise invalid_grant("this refresh token's grant is revoked or expired", "Connect this device again.")
        if origin is not None and not listed:
            raise ApiError(403, "origin_refused", f"this grant does not accept origin {origin}", "Refresh from the page this grant was made for.")
        if not request.headers.getlist("dpop"):
            raise dpop_required()
        try:
            proof_key(request, None, grant["jkt"])
        except ProofError as error:
            if error.check != "key":
                raise dpop_invalid(error.check)
            if state["replaced"]:   # a good proof from another key on a replaced token: two holders
                engine.revoke_reused(grant, origin)   # committed before the refusal, so the revocation stands
                raise invalid_grant("this refresh token was replaced, and it came back from another key, so the grant is revoked",
                                    "Connect this device again.")
            raise dpop_invalid("key")
        # §1a: extending a grant is a write, on every namespace an entry covers, below an ancestor too. After the proof, so a caller
        # without the key learns nothing.
        engine.check_moved_within([grant["ns"]] + [node for node, _ in grant["entries"]])
        access, refresh = engine.rotate_refresh(refresh_token)
        for node, _ in grant["entries"]:
            engine.audit(node, {**grant, "origin": origin}, "grant.refresh", grant["id"])
        grant = engine.grant_by_token(access)
        return dict(token=access, ns=grant["ns"], rights=grant["rights"], jkt=grant["jkt"], expires=grant["expires"], refresh=refresh,
                    entries=grant["entries"])

    DEVICE_LIFE, DEVICE_INTERVAL, SLOW_DOWN = 600, 5, 5   # seconds (CONTRACT §12, RFC 8628 §3.5)

    def device_scope(text):
        """One or more namespaces (§12 Scopes). No admin, which comes only from the connect page or the admin tool,
        and no maintain, which keeps its capped life (§6a). No invite either: only this flow refuses it, and an admin grants it with
        POST /grants or the connect page (CONTRACT §12)."""
        entries = oauth.parse_scope(text)
        if any({"admin", "maintain"} & set(rights) for _, rights in entries):
            raise oauth.error(400, "invalid_scope", "a device request may not ask for admin or maintain",
                              "Ask for read, insert or write. An admin grant comes from the connect page or the admin tool.")
        if any("invite" in rights for _, rights in entries):
            raise oauth.error(400, "invalid_scope", "a device request may not ask for invite",
                              "Ask for read, insert or write. A grant with invite comes from the connect page or an admin.")
        if any("schema" in rights for _, rights in entries):   # §6 schema: an admin or the admin tool issues it
            raise oauth.error(400, "invalid_scope", "a device request may not ask for schema",
                              "Ask for read, insert or write. A grant with schema comes from an admin.")
        return entries

    @app.post("/oauth/device")
    async def oauth_device(request: Request):
        """Starts a device request (RFC 8628 §3.1). It takes no token and no proof. It sends no CORS headers (§0): origin_known is False here."""
        try:
            form = oauth.parse_form(request.headers.get("content-type"), await read_body(request, SMALL))
            entries = device_scope(form.get("scope"))
        except ApiError as error:
            raise oauth.combined(error)
        device_code = secrets.token_urlsafe(32)
        with engine.tx():
            engine.run("DELETE FROM device_codes WHERE expires < ?", [stamp(now() - timedelta(seconds=DEVICE_LIFE))])
            live = engine.one("SELECT count(*) FROM device_codes WHERE expires > ? AND approved_by IS NULL AND NOT denied", [stamp()])[0]
            if live >= MAX_DEVICE_REQUESTS:
                raise oauth.combined(ApiError(429, "busy", f"this store has {MAX_DEVICE_REQUESTS} device requests waiting",
                                              "Retry after a few minutes, when older requests have expired."))
            taken = {row[0] for row in engine.all("SELECT user_code FROM device_codes")}
            user_code = next(code for code in iter(oauth.new_user_code, None) if digest(code) not in taken)
            engine.run("INSERT INTO device_codes VALUES (?, ?, ?, NULL, ?, NULL, FALSE, NULL, ?)",
                       [digest(device_code), digest(user_code), oauth.format_scope(entries), stamp(now() + timedelta(seconds=DEVICE_LIFE)), DEVICE_INTERVAL])
        base, shown = base_url(request), oauth.show_user_code(user_code)
        return JSONResponse({"device_code": device_code, "user_code": shown, "verification_uri": base + "/connect/device",
                             "verification_uri_complete": f"{base}/connect?user_code={shown}", "expires_in": DEVICE_LIFE, "interval": DEVICE_INTERVAL},
                            headers={"Cache-Control": "no-store", "Pragma": "no-cache"})

    def device_grant(request, device_code):
        """The device_code grant (CONTRACT §12, RFC 8628 §3.4). The order: the request checks, the proof, the move, then the request's state.
        The first good proof binds the request to its key. Slow_down: a poll sooner than interval after the last one, while the request waits,
        adds SLOW_DOWN to the interval. No await from the lookup to the spend, so two polls cannot both make a grant."""
        request.state.cors_decided = True   # a device grant answers no page: no CORS headers
        where = digest(device_code)
        row = engine.one("SELECT scope, jkt, expires, approved_by, denied, last_poll, interval FROM device_codes WHERE device_hash = ?", [where])
        if not row:
            raise invalid_grant("this device code is used or unknown", "Start the device request again.")
        scope, jkt, expires_at, approved_by, denied, last_poll, interval = row
        if expired(expires_at):
            raise oauth.error(400, "expired_token", "this device request has expired", "Start the device request again.")
        if not request.headers.getlist("dpop"):
            raise dpop_required()
        try:
            key = proof_key(request, None, jkt)
        except ProofError as error:
            raise dpop_invalid(error.check)
        if not key or (jkt and key != jkt):   # fail closed: the grant is always bound, and only to the request's key
            raise dpop_invalid("key")
        entries = oauth.parse_scope(scope)
        engine.check_moved_within([node for node, _ in entries])   # §1a, after the proof, as a refresh does. The request stays usable.
        if denied:
            raise oauth.error(400, "access_denied", "the person who was asked denied this device request", "Ask again, if this was a mistake.")
        if approved_by is None:
            moment = time.time()
            fast = last_poll is not None and moment - last_poll < interval
            engine.run("UPDATE device_codes SET jkt = ?, last_poll = ?, interval = ? WHERE device_hash = ?",
                       [key, moment, interval + SLOW_DOWN if fast else interval, where])
            if fast:
                raise oauth.error(400, "slow_down", f"this device polls faster than every {interval} seconds",
                                  f"Wait {interval + SLOW_DOWN} seconds between polls from now on.")
            raise oauth.error(400, "authorization_pending", "nobody has approved this device request yet",
                              "Keep polling at the interval, while a person approves the code on the connect page.")
        expires = default_expiry(None, None, entries)
        highest = {r for _, held in entries for r in held}   # gets_refresh weighs every entry's rights
        with engine.tx():
            engine.run("DELETE FROM device_codes WHERE device_hash = ?", [where])
            grant_id, token = engine.add_grant(None, "device", approved_by, None, [], expires, jkt=key, entries=entries)
            refresh = engine.issue_refresh(grant_id, key, token) if gets_refresh(key, highest, expires) else None
            entries = engine.grant_entries(grant_id)
            for node, _ in entries:
                engine.audit(node, {"id": grant_id, "name": approved_by, "origin": request.headers.get("origin")}, "device.redeem")
        return dict(token=token, ns=entries[0][0], rights=entries[0][1], jkt=key, expires=expires, refresh=refresh, entries=entries)

    @app.post("/connect/redeem")
    async def connect_redeem(request: Request):
        """Deprecated alias of the authorization_code grant. It keeps its reply and its refusals (CONTRACT §7)."""
        body = await object_body(request, SMALL)
        verifier = body.get("code_verifier")
        done = redeem_code(request, str(body.get("code", "")), None if verifier == "" else verifier)   # "" is omitted, as on the token route
        return dict(token=done["token"], connection_string=connection_string(request, done["token"], done["ns"]), ns=done["ns"], rights=done["rights"])

    @app.post("/oauth/token")
    async def oauth_token(request: Request):
        try:
            form = oauth.parse_form(request.headers.get("content-type"), await read_body(request, SMALL))
            grant_type = form.get("grant_type")
            if grant_type is None:
                raise oauth.error(400, "invalid_request", "grant_type is required", "Send grant_type=authorization_code.")
            if grant_type == "refresh_token":
                if "refresh_token" not in form:
                    raise oauth.error(400, "invalid_request", "refresh_token is required", "Send the refresh token kept beside this device's key.")
                done = refresh_grant(request, form["refresh_token"])
            elif grant_type == oauth.DEVICE_GRANT:
                if "device_code" not in form:
                    raise oauth.error(400, "invalid_request", "device_code is required", "Send the device_code from POST /oauth/device.")
                done = device_grant(request, form["device_code"])
            elif grant_type == "authorization_code":
                if "code" not in form:
                    raise oauth.error(400, "invalid_request", "code is required", "Send the code from the connect flow.")
                done = redeem_code(request, form["code"], form.get("code_verifier"), redirect_uri=form.get("redirect_uri"), oauth_grant=True)
            else:
                raise oauth.error(400, "unsupported_grant_type", "this provider does not offer that grant_type",
                                  "Use one of the grant_types_supported in /.well-known/oauth-authorization-server.")
        except ApiError as error:
            raise oauth.combined(error)
        reply = {"access_token": done["token"], "token_type": "DPoP" if done["jkt"] else "Bearer"}
        if done["expires"]:
            reply["expires_in"] = max(0, int((parse_time(done["expires"]) - now()).total_seconds()))
        if done["refresh"]:
            reply["refresh_token"] = done["refresh"]
        reply.update(scope=oauth.format_scope(done["entries"]), connection_string=connection_string(request, done["token"], done["ns"]))
        return JSONResponse(reply, headers={"Cache-Control": "no-store", "Pragma": "no-cache"})   # RFC 6749 §5.1

    @app.get(DISCOVERY)
    async def discovery(request: Request):
        """RFC 8414 metadata (CONTRACT §12)."""
        issuer = base_url(request)
        return JSONResponse({"issuer": issuer, "token_endpoint": issuer + "/oauth/token", "device_authorization_endpoint": issuer + "/oauth/device",
                             "grant_types_supported": ["authorization_code", "refresh_token", oauth.DEVICE_GRANT],
                             "dpop_signing_alg_values_supported": ["ES256"], "code_challenge_methods_supported": ["S256"],
                             "scopes_supported": ["read", "insert", "write", "maintain", "admin", "invite", "schema"],
                             "dry_run_supported": True},
                            headers={"Access-Control-Allow-Origin": "*"})

    return app
