"""Storage: one DuckDB file for documents, grants and audit; a directory tree for blobs.

Every write runs under one lock. Household scale: HANDOFF §5 says to document this, not engineer around it.
"""
import fnmatch, hashlib, hmac, io, json, math, os, pathlib, re, secrets, shutil, tarfile, threading
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

import duckdb
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
import jsonschema
from referencing import Registry
from referencing.exceptions import Unresolvable

from .errors import ApiError
from .sql import SqlEngine, plan_allows, right_needed, statement_types

MiB = 1024 * 1024
DOC_LIMIT = MiB
KV_LIMIT = MiB
KV_ALL_LIMIT = 5 * MiB
BODIES_LIMIT = 8 * MiB
MAX_INT = 2**62
SEGMENT = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
LATEST_DAEMON_SCHEMA = 9   # the shape of this daemon's own data directory. Add a step to DAEMON_MIGRATIONS when it changes.
PLACEHOLDERS = {"monday": r"\d{4}-\d{2}-\d{2}", "id": r"[A-Za-z0-9_-]{1,64}"}
EXPANSION = {"read": {"read"}, "insert": {"insert"}, "write": {"read", "write"}, "maintain": {"read", "maintain"},
             "admin": {"read", "write", "maintain", "admin"}, "invite": {"invite"},   # invite: POST /invites under limits (CONTRACT §6)
             "schema": {"schema"}}   # schema: the narrow manifest change on one instance, key-bound (CONTRACT §6)

DEVICE_CODES = ("(device_hash VARCHAR PRIMARY KEY, user_code VARCHAR UNIQUE, scope VARCHAR, jkt VARCHAR, expires VARCHAR, approved_by VARCHAR, "
                "denied BOOLEAN, last_poll DOUBLE, interval BIGINT)")

SCHEMA = """
CREATE TABLE IF NOT EXISTS daemon_schema (version BIGINT);
CREATE TABLE IF NOT EXISTS namespaces (ns VARCHAR PRIMARY KEY, app VARCHAR, schema BIGINT, manifest VARCHAR,
    schemas VARCHAR, initialized_at VARCHAR, seq BIGINT);
CREATE TABLE IF NOT EXISTS docs (ns VARCHAR, collection VARCHAR, key VARCHAR, version BIGINT, body VARCHAR,
    deleted BOOLEAN, updated_at VARCHAR, updated_by VARCHAR, seq BIGINT, PRIMARY KEY (ns, collection, key));
CREATE TABLE IF NOT EXISTS grants (id VARCHAR PRIMARY KEY, token_hash VARCHAR, kind VARCHAR, name VARCHAR, ns VARCHAR,
    rights VARCHAR, origins VARCHAR, created VARCHAR, expires VARCHAR, last_used VARCHAR, revoked BOOLEAN, collections VARCHAR, jkt VARCHAR,
    parent VARCHAR);
ALTER TABLE grants ADD COLUMN IF NOT EXISTS collections VARCHAR;
ALTER TABLE grants ADD COLUMN IF NOT EXISTS jkt VARCHAR;
-- parent (grants, invites, codes): the grant whose invite right made this one (CONTRACT §6 invite). NULL for an admin's invite and every other grant.
CREATE TABLE IF NOT EXISTS invites (code_hash VARCHAR PRIMARY KEY, ns VARCHAR, rights VARCHAR, expires VARCHAR, uses_left BIGINT, target VARCHAR,
    parent VARCHAR);
CREATE TABLE IF NOT EXISTS codes (code_hash VARCHAR PRIMARY KEY, ns VARCHAR, rights VARCHAR, origin VARCHAR, human VARCHAR,
    expires VARCHAR, used BOOLEAN, jkt VARCHAR, code_challenge VARCHAR, target VARCHAR, parent VARCHAR);
ALTER TABLE codes ADD COLUMN IF NOT EXISTS jkt VARCHAR;
ALTER TABLE codes ADD COLUMN IF NOT EXISTS code_challenge VARCHAR;
ALTER TABLE codes ADD COLUMN IF NOT EXISTS target VARCHAR;
CREATE TABLE IF NOT EXISTS plans (id VARCHAR PRIMARY KEY, ns VARCHAR, intent VARCHAR, steps VARCHAR, manifest VARCHAR,
    base_schema BIGINT, sha256 VARCHAR, status VARCHAR, proposed_by VARCHAR, proposer_grant VARCHAR, approved_by VARCHAR,
    created VARCHAR, expires VARCHAR, changes VARCHAR, ran BIGINT);
CREATE TABLE IF NOT EXISTS sealing (ns VARCHAR, collection VARCHAR, sealed BOOLEAN, PRIMARY KEY (ns, collection));
CREATE TABLE IF NOT EXISTS moved (ns VARCHAR PRIMARY KEY, since VARCHAR);
CREATE TABLE IF NOT EXISTS swaps (ns VARCHAR, work VARCHAR);
CREATE TABLE IF NOT EXISTS blob_journal (ns VARCHAR, ops VARCHAR);
-- Refresh tokens (CONTRACT §12): only the hash finds a row. access and replaced_by are sealed under the row's own token (seal()),
-- so only a holder of that token can open them. life is the grant's original life in seconds, which each refresh counts again from now.
CREATE TABLE IF NOT EXISTS refresh_tokens (token_hash VARCHAR PRIMARY KEY, grant_id VARCHAR, jkt VARCHAR, created VARCHAR,
    replaced_by VARCHAR, revoked BOOLEAN, access VARCHAR, life BIGINT);
-- Device requests (CONTRACT §12 The device grant): the device code and the user code only by their hashes, so a dump shows no live code. jkt is the key of the first good poll. last_poll is epoch seconds; interval grows on slow_down.
CREATE TABLE IF NOT EXISTS device_codes {DEVICE_CODES};
-- A grant's entries (CONTRACT §12 Scopes): each is one (ns, rights), with rights a JSON list. They alone decide what the grant reaches.
-- pos is the item's place in the request (§12). grants.ns and grants.rights hold the first entry, so a single-entry reader still finds them there.
CREATE TABLE IF NOT EXISTS grant_scopes (grant_id VARCHAR, ns VARCHAR, rights VARCHAR, pos BIGINT, PRIMARY KEY (grant_id, ns));
CREATE SEQUENCE IF NOT EXISTS audit_seq;
CREATE TABLE IF NOT EXISTS audit (seq BIGINT, ns VARCHAR, ts VARCHAR, principal VARCHAR, grant_id VARCHAR, origin VARCHAR,
    op VARCHAR, key VARCHAR, status BIGINT);
""".replace("{DEVICE_CODES}", DEVICE_CODES)


def tenant_limit_bytes(text):
    """DS_TENANT_MAX_MB, in MiB. Unset, empty or 0 is off. Anything else that is not a non-negative number stops the daemon at
    start, because a wrong limit that is silently off would be a false safeguard."""
    if text is None or not text.strip():
        return 0
    try:
        megabytes = float(text)
    except ValueError:
        megabytes = -1
    if not (math.isfinite(megabytes) and megabytes >= 0):
        raise RuntimeError(f"DS_TENANT_MAX_MB={text!r} is not a number of MiB, 0 or more. Use 0, or leave it unset, for no limit.")
    return max(1, int(megabytes * MiB)) if megabytes else 0


def now():
    return datetime.now(timezone.utc)


def stamp(moment=None):
    return (moment or now()).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(text):
    try:
        moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        raise ApiError(422, "invalid", f"not an RFC 3339 time: {text!r}", "Use a form such as 2027-01-31T00:00:00Z.")
    if moment.tzinfo is None:
        raise ApiError(422, "invalid", f"time has no offset: {text!r}", "Use a form such as 2027-01-31T00:00:00Z.")
    return moment


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def _wrap_key(token):
    """Not digest(token): that is the row's lookup key, and the store holds it. A separate derivation keeps the store unable to open a seal."""
    return hmac.new(token.encode(), b"ds refresh wrap v1", hashlib.sha256).digest()


def seal(token, label, secret):
    """secret, encrypted under a key that only the holder of token can derive. label names the field, so one seal cannot pose as another."""
    nonce = secrets.token_bytes(12)
    return (nonce + AESGCM(_wrap_key(token)).encrypt(nonce, secret.encode(), label.encode())).hex()


def unseal(token, label, sealed):
    raw = bytes.fromhex(sealed)
    return AESGCM(_wrap_key(token)).decrypt(raw[:12], raw[12:], label.encode()).decode()


def format_scope(entries):
    """CONTRACT §12 Scopes: space-separated <ns>:<right> items."""
    return " ".join(f"{ns}:{right}" for ns, rights in entries for right in rights)


def covers(grant_ns, target):
    """Compare whole segments, so `app-1` does not reach `app-10`."""
    have, want = grant_ns.split("/") if grant_ns else [], target.split("/")
    return want[:len(have)] == have


def valid_ns(path, depth=None):
    parts = path.split("/")
    return (depth is None or len(parts) == depth) and len(parts) <= 3 and all(SEGMENT.fullmatch(p) for p in parts)


def check_key(key):
    segments = key.split("/")
    if not key or any(ord(c) < 32 or ord(c) == 127 for c in key) or any(s in ("", ".", "..") for s in segments):
        raise ApiError(422, "invalid_key", f"key {key[:80]!r} is empty, has a control character, or has an empty, '.' or '..' segment",
                       "Use a key with named segments.")
    if len(key.encode()) > 1024 or any(len(s.encode()) > 200 for s in segments):
        raise ApiError(422, "invalid_key", "key is too long", "The limits are 1024 bytes for a key and 200 bytes for a segment.")


def key_regex(pattern):
    out, last = [], 0
    for match in re.finditer(r"\{(\w+)\}", pattern):
        out += [re.escape(pattern[last:match.start()]), PLACEHOLDERS.get(match.group(1), "[^/]+")]
        last = match.end()
    return re.compile("".join(out) + re.escape(pattern[last:]))


def expired(text):
    try:
        return parse_time(text) <= now()
    except ApiError:
        return True  # an unreadable expiry must not break anyone else's request


def clean_expiry(text):
    """Refuses anything but a full time, so no grant holds a value that later reads cannot parse."""
    if not isinstance(text, str):
        raise ApiError(422, "invalid", f"expires {text!r} is not a time", "Use a form such as 2027-01-31T00:00:00Z.")
    return stamp(parse_time(text).astimezone(timezone.utc))


def safe_schema(schema, path, in_properties=False):
    """A json_schema must not reach out of the document or backtrack, because validation blocks the daemon."""
    def bad(what):
        return ApiError(422, "invalid_manifest", f"{path}: {what} is not allowed in a json_schema", "Use local references and no patterns.")

    if isinstance(schema, list):
        for item in schema:
            safe_schema(item, path)
    elif isinstance(schema, dict):
        for name, value in schema.items():
            if not in_properties:
                if name in ("$ref", "$dynamicRef", "$recursiveRef") and (not isinstance(value, str) or not value.startswith("#")):
                    raise bad(f"reference {value!r}")
                if name in ("$id", "id", "pattern", "patternProperties", "$anchor", "$dynamicAnchor"):
                    raise bad(name)
            safe_schema(value, path, name == "properties" and not in_properties)


def merge_patch(target, patch):
    """RFC 7386."""
    if not isinstance(patch, dict):
        return patch
    out = dict(target) if isinstance(target, dict) else {}
    for name, value in patch.items():
        if value is None:
            out.pop(name, None)
        else:
            out[name] = merge_patch(out.get(name), value)
    return out


ARCHIVE_FORMAT = b"3"   # 2 added the sealed default, and an archive with no .format is from before it. 3 adds sealing.json, the name of every collection the namespace has held.


def mark_unflagged_plain(engine):
    """Manifests from before sealing have no flag, and no flag now means sealed. Their documents are plain, so say so.
    A collection that already holds envelopes is from a development store made after sealing, and it stays sealed."""
    for ns, encoded in engine.all("SELECT ns, manifest FROM namespaces"):
        manifest = json.loads(encoded)
        docs = manifest.get("needs", {}).get("docs", {})
        for col, spec in docs.items():
            if "sealed" not in spec:
                bodies = engine.all("SELECT body FROM docs WHERE ns = ? AND collection = ? AND NOT deleted", [ns, col])
                if not any({"meta", "sealed"} <= set(json.loads(row[0])) for row in bodies):
                    spec["sealed"] = False
        engine.run("UPDATE namespaces SET manifest = ? WHERE ns = ?", [json.dumps(manifest), ns])


def remember_current_sealing(engine):
    """Release 1 kept no record, so the manifests are all the memory there is. The current manifests go first, because the first
    record of a name wins and a device read those last. Then each plan's manifest that became current, oldest first: a plan that ran,
    whether or not it was rolled back later. That recovers a name a later plan dropped. A name dropped by migrate cannot be recovered.
    Among plans, plain goes first: release 1 let a dropped name come back flipped, and a device that read plain may still hold it."""
    for ns, encoded in engine.all("SELECT ns, manifest FROM namespaces"):
        engine.remember_sealing(ns, json.loads(encoded).get("needs", {}).get("docs", {}))
    plans = engine.all("SELECT ns, manifest FROM plans WHERE status IN ('done', 'rolled_back') ORDER BY ran, created")
    for sealed in (False, True):
        for ns, encoded in plans:
            docs = (json.loads(encoded or "null") or {}).get("needs", {}).get("docs", {})
            # A plan from before the sealed default has no flag, and then no flag meant plain. Only a flag says what a device was told.
            engine.remember_sealing(ns, {col: spec for col, spec in docs.items()
                                         if isinstance(spec, dict) and "sealed" in spec and is_sealed(spec) == sealed})


def add_moved_state(engine):
    """The moved table is made with the others, and a store from before it holds no frozen namespace. The step is the version bump:
    a release from before the state would open this directory and write to a namespace that is frozen, so it must refuse it."""


def add_key_binding(engine):
    """The jkt columns are made with the others, and a store from before them holds no bound grant. The step is the version bump:
    a release from before key binding would open this directory and accept Bearer for a bound grant, so it must refuse it."""


def add_pkce(engine):
    """codes.code_challenge and codes.target are made with the others, and a code lasts minutes, so nothing is filled in. The step is the
    version bump: a release from before PKCE would open this directory and redeem a code that has a challenge with no verifier."""


def add_refresh_tokens(engine):
    """The refresh_tokens table is made with the others, and a store from before it holds no refresh token. The step is the version bump:
    a release from before refresh tokens would open this directory and leave a replaced token's reuse unnoticed, so it must refuse it."""


def add_device_codes(engine):
    """The device_codes table is made with the others, and a store from before it holds no device request. The step is the version bump:
    a release from before the device grant would open this directory and keep a request it cannot answer, so it must refuse it."""


def add_grant_scopes(engine):
    """Each grant gets the one entry it had, revoked ones too, so every old token reaches what it did and no more. A user code becomes
    unique: two requests that share one are both removed, because an approval could not tell them apart. They last 10 minutes.
    A release from before entries would read only grants.ns and miss a second entry, so it must refuse this directory."""
    engine.run("INSERT INTO grant_scopes SELECT id, ns, rights, 0 FROM grants WHERE id NOT IN (SELECT grant_id FROM grant_scopes)")
    # A copy, because DuckDB builds an index over rows deleted earlier in the same transaction. The copy has the new table's constraint.
    engine.run(f"CREATE TABLE device_codes_8 {DEVICE_CODES}")
    engine.run("INSERT INTO device_codes_8 SELECT * FROM device_codes WHERE user_code NOT IN "
               "(SELECT user_code FROM device_codes GROUP BY user_code HAVING count(*) > 1)")
    engine.run("DROP TABLE device_codes")
    engine.run("ALTER TABLE device_codes_8 RENAME TO device_codes")


def add_invite_parents(engine):
    """An invited grant ends with the grant whose invite right made it (CONTRACT §6 invite). Every grant, invite and code from before
    has no parent, which is right: only the invite right sets one. A release from before parents would let the child of a revoked
    grant work, so it must refuse this directory. The columns come in this step, so a crash leaves schema 8 whole."""
    for table in ("grants", "invites", "codes"):
        engine.run(f"ALTER TABLE {table} ADD COLUMN IF NOT EXISTS parent VARCHAR")


DAEMON_MIGRATIONS = [mark_unflagged_plain, remember_current_sealing, add_moved_state, add_key_binding, add_pkce, add_refresh_tokens,
                     add_device_codes, add_grant_scopes, add_invite_parents]


class Engine:
    def __init__(self, data_dir, sql_engine=SqlEngine, tenant_limit=0):
        self.tenant_limit = tenant_limit   # bytes per namespace; 0 is off
        self.dir = pathlib.Path(data_dir)
        self.dir.mkdir(parents=True, exist_ok=True)
        self.con = duckdb.connect(str(self.dir / "store.duckdb"))
        existed = self.con.execute("SELECT count(*) FROM information_schema.tables WHERE table_name = 'namespaces'").fetchone()[0] > 0
        self.con.execute(SCHEMA)
        self.lock = threading.RLock()
        self.upgrade_daemon(existed)
        self.sql = sql_engine(self.dir)
        self.recover_swaps()
        self.repair_blobs()

    def upgrade_daemon(self, existed):
        """Ordered steps, each recorded, so a data directory from any release opens on this one."""
        version = self.one("SELECT max(version) FROM daemon_schema")[0]
        if version is None:
            version = 0 if existed else LATEST_DAEMON_SCHEMA
        if version > LATEST_DAEMON_SCHEMA:
            raise RuntimeError(f"this data directory is at daemon schema {version}, newer than this release ({LATEST_DAEMON_SCHEMA}). Upgrade the daemon.")
        with self.tx():
            for step in range(version, LATEST_DAEMON_SCHEMA):
                DAEMON_MIGRATIONS[step](self)
            self.run("DELETE FROM daemon_schema")
            self.run("INSERT INTO daemon_schema VALUES (?)", [LATEST_DAEMON_SCHEMA])

    def repair_blobs(self):
        """A crash can stop between a blob and its sidecar. A backup is exported from this tree, so it must always be whole."""
        temp = self.dir / "blob-temp"
        shutil.rmtree(temp, ignore_errors=True)
        temp.mkdir(parents=True)
        tree = self.dir / "blobs"
        for path in sorted(tree.rglob("*")) if tree.exists() else []:
            if not path.is_file() or any(part.endswith(".restore") for part in path.parts):
                continue
            if path.name.endswith(".meta.json"):
                if not pathlib.Path(str(path)[:-len(".meta.json")]).exists():
                    path.unlink()
                continue
            sidecar = pathlib.Path(str(path) + ".meta.json")
            try:
                meta = json.loads(sidecar.read_text())
            except (OSError, ValueError):
                meta = None
            if meta is None and re.fullmatch(r".+\.[0-9a-f]{8}\.tmp", path.name):
                path.unlink()   # an older release wrote its temp files here
            elif meta is None or path.stat().st_mtime_ns > sidecar.stat().st_mtime_ns:
                sha = hashlib.sha256(path.read_bytes()).hexdigest()
                if meta is None or meta.get("sha256") != sha:
                    self._write_sidecar(path, dict(content_type=(meta or {}).get("content_type", "application/octet-stream"), sha256=sha, updated_at=stamp()))

    def _write_durably(self, target, data):
        """A temp file outside the tree, synced, then moved in whole."""
        temp = self.dir / "blob-temp" / secrets.token_hex(8)
        with open(temp, "wb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, target)

    def _write_sidecar(self, path, meta):
        self._write_durably(pathlib.Path(str(path) + ".meta.json"), json.dumps(meta).encode())

    # --- plumbing ---

    @contextmanager
    def tx(self):
        with self.lock:
            self.con.begin()
            try:
                yield
            except BaseException:
                self.con.rollback()
                raise
            self.con.commit()

    def one(self, sql, params=()):
        with self.lock:
            return self.con.execute(sql, list(params)).fetchone()

    def all(self, sql, params=()):
        with self.lock:
            return self.con.execute(sql, list(params)).fetchall()

    def run(self, sql, params=()):
        with self.lock:
            self.con.execute(sql, list(params))

    def journal_swap(self, ns, work):
        """Call inside the transaction that records the change. The SQL file moves only after that commit, so a
        crash between the two leaves a journal row, and the next start finishes the move."""
        self.run("INSERT INTO swaps VALUES (?, ?)", [ns, str(work)])

    def finish_swap(self, ns, work):
        self.sql.swap_in(ns, work)
        self.run("DELETE FROM swaps WHERE work = ?", [str(work)])

    def recover_swaps(self):
        for ns, work in self.all("SELECT ns, work FROM swaps"):
            if pathlib.Path(work).exists():
                self.sql.swap_in(ns, work)
            self.run("DELETE FROM swaps WHERE work = ?", [work])
        for ns, ops in self.all("SELECT ns, ops FROM blob_journal"):
            self.finish_blob_ops(ns, ops)
        if self.sql.root.exists():
            for stray in list(self.sql.root.rglob("*.building")) + list(self.sql.root.rglob("*.building.wal")):
                stray.unlink(missing_ok=True)   # work no commit ever named

    def finish_blob_ops(self, ns, encoded):
        """Runs after the commit that recorded these operations. Each one can repeat, so a crash only means running them again."""
        root = self.blob_root(ns).resolve()
        for op in json.loads(encoded):
            if op[0] == "restore":
                if pathlib.Path(op[1]).exists():
                    shutil.rmtree(root, ignore_errors=True)
                    root.parent.mkdir(parents=True, exist_ok=True)
                    os.replace(op[1], root)
                continue
            source = root / op[1]
            if op[0] == "move" and source.exists():
                target = root / op[2]
                target.parent.mkdir(parents=True, exist_ok=True)
                os.replace(source, target)
                os.replace(str(source) + ".meta.json", str(target) + ".meta.json")
            elif op[0] == "delete":
                source.unlink(missing_ok=True)
                pathlib.Path(str(source) + ".meta.json").unlink(missing_ok=True)
            parent = source.parent
            while parent != root and parent.exists() and not any(parent.iterdir()):
                parent.rmdir()
                parent = parent.parent
        self.run("DELETE FROM blob_journal WHERE ns = ? AND ops = ?", [ns, encoded])

    # --- the tenant limit (CONTRACT §0). Soft: a write is judged on usage when it arrives, and a delete is never judged. ---

    def usage(self, ns):
        """What one namespace holds now: live document and kv bodies as stored (a sealed body is ciphertext), blob files and the SQL file."""
        total = int(self.one("SELECT coalesce(sum(strlen(body)), 0) FROM docs WHERE ns = ? AND NOT deleted", [ns])[0])
        root = self.blob_root(ns)
        for path in root.rglob("*") if root.exists() else []:
            try:
                if path.is_file() and not path.name.endswith(".meta.json"):
                    total += path.stat().st_size
            except FileNotFoundError:   # a blob deleted while we count
                pass
        return total + (self.sql.path(ns).stat().st_size if self.sql.exists(ns) else 0)

    def check_tenant(self, ns, incoming=None):
        """The one place that refuses a write for room. `incoming` is the body that is about to be stored, as bytes, text or a JSON value,
        or None where its size is not known (SQL, a plan): then the namespace must have room for at least one byte.
        With no limit set this returns before it counts anything, so a daemon that uses no limit pays nothing."""
        if not self.tenant_limit:
            return
        if incoming is None:
            size = 1
        elif isinstance(incoming, bytes):
            size = len(incoming)
        else:
            size = len((incoming if isinstance(incoming, str) else json.dumps(incoming, ensure_ascii=False)).encode())
        used = self.usage(ns)
        if used + size > self.tenant_limit:
            raise ApiError(413, "tenant_limit", f"{ns} is at its tenant limit",
                           f"It holds {used / MiB:.2f} MiB of its {self.tenant_limit / MiB:.2f} MiB limit. Delete data to make room. A delete always works.")

    # --- the moved state (CONTRACT "Moved"). It is the home's half of a move: the namespace is frozen, and no location is stored or sent. ---

    def check_moved(self, ns):
        """Refuses a write. A grant or invite for a node above a frozen namespace is still issued, and what its token writes there is refused.
        It runs before check_tenant, because a person told that a store is full would delete data from a store they are leaving."""
        if self.is_moved(ns):
            raise ApiError(410, "moved", "this store has moved to another one, and it no longer takes writes",
                           "Open the app's store settings, and connect to the store that holds this data now.")

    def check_moved_within(self, nodes):
        """check_moved for every namespace that one of nodes covers. An entry on an ancestor reaches each instance below it, so a frozen
        one refuses too. For a refresh and a device poll, which extend or make a grant; issuing above a frozen node stays allowed."""
        for (moved,) in self.all("SELECT ns FROM moved ORDER BY ns"):
            if any(covers(node, moved) for node in nodes):
                self.check_moved(moved)

    def is_moved(self, ns):
        return bool(self.one("SELECT 1 FROM moved WHERE ns = ?", [ns]))

    def set_moved(self, ns, who, moved):
        """True sets and False clears. Doing either twice is a success that changes nothing, and so adds no audit record."""
        self.require(ns)
        with self.tx():
            if moved and not self.is_moved(ns):
                self.run("INSERT INTO moved VALUES (?, ?)", [ns, stamp()])
                self.audit(ns, who, "ns.moved")
            elif not moved and self.is_moved(ns):
                self.run("DELETE FROM moved WHERE ns = ?", [ns])
                self.audit(ns, who, "ns.unmoved")

    def next_seq(self, ns):
        self.run("UPDATE namespaces SET seq = seq + 1 WHERE ns = ?", [ns])
        return self.one("SELECT seq FROM namespaces WHERE ns = ?", [ns])[0]

    def blob_root(self, ns):
        return self.dir / "blobs" / ns

    def audit(self, ns, who, op, key=None, status=200):
        self.run("INSERT INTO audit VALUES (nextval('audit_seq'), ?, ?, ?, ?, ?, ?, ?, ?)",
                 [ns, stamp(), who.get("name"), who.get("id"), who.get("origin"), op, key, status])

    # --- grants ---

    def add_grant(self, ns, kind, name, rights, origins, expires, token=None, grant_id=None, collections=None, jkt=None, entries=None, parent=None):
        """jkt binds the grant to one key: then only a DPoP proof from that key opens it. entries, a list of (ns, rights), replaces ns and
        rights for a grant that covers several namespaces (CONTRACT §12 Scopes), one entry per namespace, in the request's order. The row's
        ns and rights hold the first entry. Call inside a transaction, so the row and its entries are made together."""
        token = token or "ds_" + secrets.token_urlsafe(32)
        grant_id = grant_id or "g_" + secrets.token_urlsafe(12)
        entries = [(node, sorted(set(held))) for node, held in (entries or [(ns, rights)])]
        ns, rights = entries[0]
        if jkt is None and any("schema" in held for _, held in entries):   # a backstop: each route refuses this first (CONTRACT §6 schema)
            raise ApiError(422, "invalid", "a grant with schema must be key-bound", "Send jkt, the thumbprint of the device's key.")
        # The root grant is made again at each start. An upsert, not a delete and an insert of one key in one transaction.
        for (node,) in self.all("SELECT ns FROM grant_scopes WHERE grant_id = ?", [grant_id]):
            if node not in {n for n, _ in entries}:
                self.run("DELETE FROM grant_scopes WHERE grant_id = ? AND ns = ?", [grant_id, node])
        for pos, (node, held) in enumerate(entries):
            self.run("INSERT INTO grant_scopes VALUES (?, ?, ?, ?) ON CONFLICT (grant_id, ns) DO UPDATE SET rights = excluded.rights, pos = excluded.pos",
                     [grant_id, node, json.dumps(held), pos])
        self.run("INSERT OR REPLACE INTO grants (id, token_hash, kind, name, ns, rights, origins, created, expires, last_used, revoked, collections, jkt, parent) "
                 "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, FALSE, ?, ?, ?)",
                 [grant_id, digest(token), kind, name, ns, json.dumps(sorted(rights)), json.dumps(origins), stamp(), expires,
                  json.dumps(collections) if collections else None, jkt, parent])
        return grant_id, token

    def grant_by_token(self, token):
        row = self.one("SELECT id, kind, name, ns, rights, origins, expires, last_used, revoked, collections, jkt, parent FROM grants WHERE token_hash = ?",
                       [digest(token)])
        return self._grant(row) if row else None

    def grant_entries(self, grant_id):
        """[(ns, rights)] in the request's order. A grant with none reaches nothing."""
        return [(node, json.loads(held)) for node, held in self.all("SELECT ns, rights FROM grant_scopes WHERE grant_id = ? ORDER BY pos, ns", [grant_id])]

    def _all_entries(self):
        out = {}
        for grant_id, node, held in self.all("SELECT grant_id, ns, rights FROM grant_scopes ORDER BY grant_id, pos, ns"):
            out.setdefault(grant_id, []).append((node, json.loads(held)))
        return out

    def _grant(self, row, entries=None):
        return dict(entries=self.grant_entries(row[0]) if entries is None else entries,
                    id=row[0], kind=row[1], name=row[2], ns=row[3], rights=json.loads(row[4]), origins=json.loads(row[5]),
                    expires=row[6], last_used=row[7], revoked=row[8], collections=json.loads(row[9]) if row[9] else None, jkt=row[10], parent=row[11])

    def parent_live(self, parent):
        """True when the grant that made this one's invite is neither revoked nor expired. No parent is live; a missing parent is not."""
        if parent is None:
            return True
        row = self.one("SELECT revoked, expires FROM grants WHERE id = ?", [parent])
        return bool(row) and not row[0] and not (row[1] and expired(row[1]))

    # --- refresh tokens (CONTRACT §12). The caller checks the DPoP proof and the origin; these keep the chain. ---

    def issue_refresh(self, grant_id, jkt, access_token):
        """Call inside the transaction that makes the grant. The life is fixed here, from the grant's expires and created, so it never grows."""
        created, expires = self.one("SELECT created, expires FROM grants WHERE id = ?", [grant_id])
        life = round((parse_time(expires) - parse_time(created)).total_seconds())
        return self._add_refresh(grant_id, jkt, access_token, life)

    def _add_refresh(self, grant_id, jkt, access_token, life):
        token = "dr_" + secrets.token_urlsafe(32)
        self.run("INSERT INTO refresh_tokens VALUES (?, ?, ?, ?, NULL, FALSE, ?, ?)",
                 [digest(token), grant_id, jkt, stamp(), seal(token, "access", access_token), life])
        return token

    def refresh_state(self, token):
        """None for an unknown token. Otherwise its grant, whether it was replaced, and whether it was revoked. Never a token."""
        row = self.one("SELECT r.replaced_by IS NOT NULL, r.revoked, r.jkt, g.id, g.kind, g.name, g.ns, g.rights, g.origins, g.expires, g.last_used, "
                       "g.revoked, g.collections, g.jkt, g.parent FROM refresh_tokens r JOIN grants g ON g.id = r.grant_id WHERE r.token_hash = ?",
                       [digest(token)])
        return dict(replaced=row[0], revoked=row[1], jkt=row[2], grant=self._grant(row[3:])) if row else None

    def rotate_refresh(self, token):
        """Returns (access token, refresh token). The current token is replaced, and the grant's life starts again from now.
        A replaced token follows the chain and returns the current pair, and changes nothing: two tabs on one device then agree.
        It checks nothing itself. The caller must first refuse an unknown token, a revoked or expired grant, a grant whose jkt is not the
        token's, a moved namespace, and any request without a good DPoP proof from the grant's key (servers/utotepy/utotepy/app.py refresh_grant)."""
        with self.tx():
            row = self.one("SELECT grant_id, jkt, replaced_by, access, life FROM refresh_tokens WHERE token_hash = ?", [digest(token)])
            if row[2] is None:
                access = unseal(token, "access", row[3])
                new = self._add_refresh(row[0], row[1], access, row[4])
                self.run("UPDATE refresh_tokens SET replaced_by = ? WHERE token_hash = ?", [seal(token, "next", new), digest(token)])
                self.run("UPDATE grants SET expires = ? WHERE id = ?", [stamp(now() + timedelta(seconds=row[4])), row[0]])
                return access, new
            while row[2] is not None:
                token = unseal(token, "next", row[2])
                row = self.one("SELECT grant_id, jkt, replaced_by, access, life FROM refresh_tokens WHERE token_hash = ?", [digest(token)])
            return unseal(token, "access", row[3]), token

    def revoke_reused(self, grant, origin):
        """A replaced refresh token came back from another key: two holders. The grant and all its refresh tokens end (OAuth 2.1 §4.3.1)."""
        with self.tx():
            self.run("UPDATE grants SET revoked = TRUE WHERE id = ?", [grant["id"]])
            self.run("UPDATE refresh_tokens SET revoked = TRUE WHERE grant_id = ?", [grant["id"]])
            for node, _ in grant["entries"] or [(grant["ns"], None)]:
                self.audit(node, {**grant, "origin": origin}, "grant.revoke_reused", grant["id"])

    def touch(self, grant):
        """At most once a minute, so a read does not always write."""
        if not grant["last_used"] or now() - parse_time(grant["last_used"]) > timedelta(minutes=1):
            self.run("UPDATE grants SET last_used = ? WHERE id = ?", [stamp(), grant["id"]])

    def origin_grants(self):
        """Every grant, revoked and expired ones too. Their pages must be able to read the 401 they get.
        A page with no token still gets nothing, so this admits a reply and not any data."""
        entries = self._all_entries()
        return [self._grant(r, entries.get(r[0], [])) for r in self.all("SELECT id, kind, name, ns, rights, origins, expires, last_used, revoked, collections, jkt, parent FROM grants")]

    def list_grants(self, ns):
        """Each grant with an entry under ns. It shows only those entries, so the listing names no namespace outside the node: ns and rights
        are the first of them, and scope lists them all when there are several."""
        rows = self.all("SELECT id, kind, name, ns, rights, origins, created, expires, last_used, collections, parent FROM grants WHERE NOT revoked")
        entries, out = self._all_entries(), []
        for r in rows:
            if not self.parent_live(r[10]):   # an orphaned child gets 401, so it is left out, as a revoked grant is
                continue
            under = [(node, held) for node, held in entries.get(r[0], []) if covers(ns, node)]
            if under:
                out.append(dict(id=r[0], principal=dict(kind=r[1], name=r[2]), ns=under[0][0], rights=under[0][1], origins=json.loads(r[5]),
                                created=r[6], expires=r[7], last_used=r[8], **({"collections": json.loads(r[9])} if r[9] else {}),
                                **({"scope": format_scope(under)} if len(under) > 1 else {})))
        return out

    # --- namespace ---

    def namespace(self, ns):
        row = self.one("SELECT app, schema, manifest, schemas, initialized_at, seq FROM namespaces WHERE ns = ?", [ns])
        if not row:
            return None
        return dict(app=row[0], schema=row[1], manifest=json.loads(row[2]), schemas=json.loads(row[3]),
                    initialized_at=row[4], seq=row[5])

    def require(self, ns):
        info = self.namespace(ns)
        if not info:
            raise ApiError(404, "not_initialized", f"{ns} has no manifest", f"POST /ns/{ns}/init with the app's manifest.")
        return info

    def init(self, ns, manifest, capabilities, narrow=False, dry_run=False):
        """narrow: the caller holds the schema right and not admin (CONTRACT §6), so it may not create a namespace.
        dry_run: the same checks, SQL included, and no change in the namespace, on disk too. It returns the dry-run reply (§1)."""
        app = ns.split("/")[1]
        schemas, skipped = validate_manifest(manifest, app, capabilities)
        current = self.namespace(ns)
        if current:
            if current["schema"] != manifest["schema"]:
                raise ApiError(409, "schema_mismatch", f"{ns} holds schema {current['schema']}, not {manifest['schema']}",
                               f"POST /ns/{ns}/migrate to change the schema.")
            if dry_run:
                return dict(schema_from=current["schema"], schema_to=current["schema"], changes=[], steps=[], skipped=skipped)
            return {**current, "skipped": skipped}
        if narrow:
            raise ApiError(403, "forbidden", f"the schema right changes an initialized namespace only, and {ns} has no manifest",
                           "Ask an admin to run the first init.")
        stored = {k: v for k, v in manifest.items() if k != "files"}
        spec = manifest["needs"].get("sql")
        with self.sql.lock(ns):
            work, paths = None, []
            # A dry run leaves no directory behind: these are the levels that the build would make (M6).
            place = self.sql.path(ns).parent if dry_run and hasattr(self.sql, "path") else None
            fresh = [d for d in (place, *place.parents) if not d.exists()] if place else []
            try:   # the directory goes in a finally, so a bad init file or a missing table leaves none behind either (M6)
                if spec is not None:
                    files = manifest.get("files") or {}
                    paths = spec.get("init", []) + spec.get("seed", [])
                    work = self.sql.build(ns, [(p, files[p]) for p in paths], from_current=False)
                    try:
                        self.sql.check_tables(ns, work, spec.get("tables", []))
                    except ApiError:
                        self.sql.discard(work)
                        raise
                if dry_run:
                    if work:
                        self.sql.discard(work)
                    changes, steps = manifest_steps(dict(schema=None, manifest={"app": app}, schemas={}), stored, schemas)
                    changes += [f"sql: runs {p}" for p in paths]
                    steps += [dict(op="sql", file=p) for p in paths]
                    return dict(schema_from=None, schema_to=manifest["schema"], changes=changes, steps=steps, skipped=skipped)
            finally:
                if dry_run:
                    for level in fresh:   # deepest first
                        try:
                            level.rmdir()
                        except OSError:
                            break
            with self.tx():
                self.run("INSERT INTO namespaces VALUES (?, ?, ?, ?, ?, ?, 0)",
                         [ns, app, manifest["schema"], json.dumps(stored), json.dumps(schemas), stamp()])
                self.remember_sealing(ns, manifest["needs"].get("docs", {}))
                if work:
                    self.journal_swap(ns, work)
            if work:
                self.finish_swap(ns, work)
        return {**self.namespace(ns), "skipped": skipped}

    def inspect(self, ns):
        info = self.namespace(ns)
        if not info:
            return dict(app=None, schema=None, kv=dict(count=0), collections={}, blobs={}, sql=dict(tables=[]),
                        usage=dict(bytes=0, limit_bytes=self.tenant_limit or None), moved=False)
        needs = info["manifest"].get("needs", {})
        counts = dict(self.all("SELECT collection, count(*) FROM docs WHERE ns = ? AND NOT deleted GROUP BY collection", [ns]))
        blobs = {}
        items = self.blob_list(ns, "")
        for name, spec in needs.get("blobs", {}).items():
            held = [i for i in items if i["key"].startswith(spec["prefix"])]
            blobs[name] = dict(count=len(held), bytes=sum(i["bytes"] for i in held))
        return dict(app=info["app"], schema=info["schema"], kv=dict(count=counts.get("_kv", 0)),
                    collections={c: dict(count=counts.get(c, 0)) for c in needs.get("docs", {})},
                    blobs=blobs, sql=dict(tables=[t["name"] for t in self.sql.tables(ns)]),
                    usage=dict(bytes=self.usage(ns), limit_bytes=self.tenant_limit or None),
                    moved=self.is_moved(ns))   # usage is counted here for a read, never for a write when the limit is off

    def migrate(self, ns, manifest, capabilities, narrow=False, dry_run=False, who=None):
        """narrow: the caller holds the schema right and not admin, so only the narrow change passes (CONTRACT §6, §11): added docs
        collections, and no SQL. Each other change returns 403 before the checks that admin also meets. dry_run: the same checks, SQL
        included, and no change. It returns the dry-run reply (§1). who: the caller, for the audit record of a schema-right change."""
        info = self.require(ns)
        schemas, skipped = validate_manifest(manifest, ns.split("/")[1], capabilities)
        changes, shown = manifest_steps(info, manifest, schemas)
        if narrow:
            check_narrow(shown)
        check_sealing_kept(self.known_sealing(ns, info["manifest"].get("needs", {}).get("docs", {})), manifest["needs"].get("docs", {}),
                           lambda why, hint: ApiError(422, "invalid_manifest", why, hint))
        try:
            self._check_manifest_change(ns, info, dict(manifest=manifest, schemas=schemas), set(), [])
        except ApiError as error:   # the archive reader refuses these, so a backup taken after this call could not restore
            raise ApiError(422, "invalid_manifest", error.message, error.hint)
        steps, at, chain = {m["from"]: m for m in manifest.get("migrations", [])}, info["schema"], []
        if manifest["schema"] <= at:
            raise ApiError(422, "invalid_manifest", f"schema {manifest['schema']} does not move forward from {at}", "Name a higher schema.")
        while at != manifest["schema"]:   # every step moves forward, so this ends
            step = steps.get(at)
            if not step or step["to"] > manifest["schema"]:
                raise ApiError(422, "invalid_manifest", f"no migration step from schema {at}", "Add the step to migrations.")
            chain.append(step)
            at = step["to"]
        files = manifest.get("files") or {}
        batches = [(p, files[p]) for step in chain for p in step.get("sql", [])]
        shown += [dict(op="sql", file=p) for p, _ in batches]
        if narrow:
            check_narrow(shown)
        changes += [f"sql: runs {p}" for p, _ in batches]   # changes and steps hold the same differences (M3)
        stored = {k: v for k, v in manifest.items() if k != "files"}
        with self.sql.lock(ns):
            work = self.sql.build(ns, batches) if batches else None
            if dry_run:
                if work:
                    self.sql.discard(work)
                return dict(schema_from=info["schema"], schema_to=manifest["schema"], changes=changes, steps=shown, skipped=skipped)
            with self.tx():
                self.run("UPDATE namespaces SET schema = ?, manifest = ?, schemas = ? WHERE ns = ?",
                         [manifest["schema"], json.dumps(stored), json.dumps(schemas), ns])
                if narrow:   # a device's manifest change shows in /audit (CONTRACT §6 schema)
                    self.audit(ns, who or {}, "ns.migrate", json.dumps(dict(schema_from=info["schema"], schema_to=manifest["schema"], steps=shown)))
                self.remember_sealing(ns, manifest["needs"].get("docs", {}))
                if work:
                    self.journal_swap(ns, work)
            if work:
                self.finish_swap(ns, work)
        return manifest["schema"]

    def remember_sealing(self, ns, docs):
        """A name keeps the sealing it first had, even once it leaves the manifest. A client may still hold an entry made under it."""
        for col, spec in docs.items():
            self.run("INSERT INTO sealing VALUES (?, ?, ?) ON CONFLICT DO NOTHING", [ns, col, is_sealed(spec)])

    def known_sealing(self, ns, current_docs):
        """The table wins over the manifest. The manifest only fills a name that the table lacks."""
        return {**{col: is_sealed(spec) for col, spec in current_docs.items()},
                **dict(self.all("SELECT collection, sealed FROM sealing WHERE ns = ?", [ns]))}

    # --- docs ---

    def collection(self, info, col):
        spec = info["manifest"].get("needs", {}).get("docs", {}).get(col)
        if not spec:
            raise ApiError(404, "unknown_collection", f"no collection {col!r} in the manifest", "Declare it, then migrate.")
        return spec

    def check_doc_key(self, spec, key):
        check_key(key)
        if not key_regex(spec["key"]).fullmatch(key):
            raise ApiError(422, "invalid_key", f"key {key!r} does not match {spec['key']!r}", "Use a key of that form.")

    def _row(self, ns, col, key):
        row = self.one("SELECT version, body, deleted, updated_at, updated_by FROM docs WHERE ns = ? AND collection = ? AND key = ?",
                       [ns, col, key])
        return dict(version=row[0], body=row[1], deleted=row[2], updated_at=row[3], updated_by=row[4]) if row else None

    def _check_version(self, key, row, if_version, sealed=False, insert_only=False):
        if if_version is None:
            return
        live = row and not row["deleted"]
        if sealed:   # the envelope binds the version it creates, so a client must know the count that a delete left
            matches = row["version"] == if_version if row else if_version == 0
        else:
            matches = (if_version == 0 and not live) or (if_version > 0 and live and row["version"] == if_version)
        if matches and not (insert_only and live):
            return
        current = None
        if row:
            current = dict(key=key, version=row["version"], deleted=True) if row["deleted"] else \
                dict(key=key, version=row["version"]) if insert_only else \
                dict(key=key, version=row["version"], body=json.loads(row["body"]), updated_at=row["updated_at"], updated_by=row["updated_by"])
        raise ApiError(409, "conflict", f"{key} is not at version {if_version}", "Read current, resolve, and write with its version.",
                       current=current)

    def _write(self, ns, col, key, body, who, row, op):
        encoded = json.dumps(body, ensure_ascii=False)
        if len(encoded.encode()) > DOC_LIMIT:
            raise ApiError(413, "too_large", "document is over the limit", "The limit is 1 MiB (1048576 bytes). Move large values to blobs.")
        version, at = (row["version"] if row else 0) + 1, stamp()
        self.run("INSERT OR REPLACE INTO docs VALUES (?, ?, ?, ?, ?, FALSE, ?, ?, ?)",
                 [ns, col, key, version, encoded, at, who["name"], self.next_seq(ns)])
        self.audit(ns, who, op, f"{col}/{key}")
        return dict(key=key, version=version, updated_at=at)

    def validate_body(self, info, col, body):
        schema = info["schemas"].get(col)
        if schema:
            try:
                error = next(jsonschema.Draft202012Validator(schema, registry=Registry()).iter_errors(body), None)
            except (Unresolvable, RecursionError) as failure:
                raise ApiError(422, "schema_violation", f"the collection's json_schema cannot run: {failure}", "Fix the schema, then migrate.")
            if error:
                field = ".".join(str(p) for p in error.absolute_path) or "(document)"
                raise ApiError(422, "schema_violation", f"{field}: {error.message}", "Change that field to match the collection's json_schema.")

    def get_doc(self, ns, col, key):
        row = self._row(ns, col, key)
        if not row or row["deleted"]:
            raise ApiError(404, "not_found", f"no document {key!r}", "List the collection to find keys.")
        return dict(key=key, version=row["version"], body=json.loads(row["body"]), updated_at=row["updated_at"], updated_by=row["updated_by"])

    def put_doc(self, ns, info, col, key, body, if_version, who, insert_only=False):
        spec = self.collection(info, col)
        sealed = is_sealed(spec)
        if if_version is None and (sealed or insert_only):
            why = "a sealed write binds the version it creates" if sealed else "an insert right only creates"
            raise ApiError(428, "version_required", f"{why}, so this write needs If-Version",
                           "Read the document. Send its version, or 0 if it was never written.")
        if sealed:
            check_envelope(spec, body, if_version + 1)
        self.validate_body(info, col, body)
        with self.tx():
            row = self._row(ns, col, key)
            self._check_version(key, row, if_version, sealed, insert_only)
            self.check_tenant(ns, body)   # after the version check, so a wrong If-Version keeps its own answer at the limit
            return self._write(ns, col, key, body, who, row, "doc.put")

    def patch_doc(self, ns, info, col, key, patch, if_version, who):
        if is_sealed(self.collection(info, col)):
            raise ApiError(422, "sealed_collection", f"the server cannot merge into sealed collection {col}",
                           "Read the document, decrypt it, merge, encrypt it, and PUT it with If-Version.")
        with self.tx():
            row = self._row(ns, col, key)
            self._check_version(key, row, if_version)
            self.check_tenant(ns, patch)
            live = row and not row["deleted"]
            body = merge_patch(json.loads(row["body"]) if live else {}, patch)
            self.validate_body(info, col, body)
            return self._write(ns, col, key, body, who, row, "doc.patch")

    def delete_doc(self, ns, col, key, if_version, who):
        with self.tx():
            row = self._row(ns, col, key)
            self._check_version(key, row, if_version)
            return self._delete(ns, col, key, row, who)

    def _delete(self, ns, col, key, row, who):
        if not row or row["deleted"]:
            raise ApiError(404, "not_found", f"no document {key!r}", "List the collection to find keys.")
        version = row["version"] + 1
        self.run("INSERT OR REPLACE INTO docs VALUES (?, ?, ?, ?, NULL, TRUE, ?, ?, ?)",
                 [ns, col, key, version, stamp(), who["name"], self.next_seq(ns)])
        self.audit(ns, who, "doc.delete", f"{col}/{key}")
        return dict(key=key, version=version, deleted=True)

    def list_docs(self, ns, info, col, prefix, since, limit, bodies, where):
        spec = self.collection(info, col)
        if where is not None and is_sealed(spec) and not set(where) <= set(spec.get("clear", [])):
            raise ApiError(422, "sealed_collection", f"where may name only clear fields of sealed collection {col}",
                           f"Fetch the documents and filter in the client, or name one of: {', '.join(spec.get('clear', [])) or '(none)'}.")
        if where is not None and is_sealed(spec) and not all(isinstance(v, str) for v in where.values()):
            raise ApiError(422, "sealed_collection", f"where on sealed collection {col} takes text only", "A clear value is always text. Send the value as text.")
        sql = "SELECT key, version, updated_at, deleted, body, seq FROM docs WHERE ns = ? AND collection = ?"
        params = [ns, col]
        if prefix:
            sql, params = sql + " AND starts_with(key, ?)", params + [prefix]
        if since is None:
            sql += " AND NOT deleted"
        else:
            sql, params = sql + " AND seq > ?", params + [since]
        items, spent, more, last = [], 0, False, None
        for key, version, at, deleted, body, seq in self.all(sql + " ORDER BY seq", params):
            if where is not None:
                decoded = json.loads(body) if body else {}
                if is_sealed(spec):
                    decoded = decoded.get("clear", {})
                if deleted or not all(decoded.get(k, _ABSENT) == v and type(decoded.get(k)) is type(v) for k, v in where.items()):
                    continue
            if len(items) == limit:
                more = True
                break
            if deleted:
                items.append(dict(key=key, version=version, deleted=True))
            else:
                item = dict(key=key, version=version, updated_at=at)
                if bodies:
                    spent += len(body)
                    if spent > BODIES_LIMIT and items:
                        more = True
                        break
                    item["body"] = json.loads(body)
                items.append(item)
            last = seq
        cursor = last if more else self.namespace(ns)["seq"]
        return dict(items=items, cursor=str(cursor), has_more=more)

    # --- kv ---

    def kv_get(self, ns, key):
        row = self._row(ns, "_kv", key)
        if not row or row["deleted"]:
            raise ApiError(404, "not_found", f"no key {key!r}", "GET /kv lists every key.")
        return json.loads(row["body"])

    def kv_put(self, ns, key, value, who):
        self.check_kv_size(value)
        self.check_tenant(ns, value)   # after the size check, so an oversized value keeps its own answer at the limit
        with self.tx():
            self._kv_put(ns, key, value, who)

    def check_kv_size(self, value):
        if len(value.encode()) > KV_LIMIT:
            raise ApiError(413, "too_large", "value is over the limit", "The limit is 1 MiB (1048576 bytes).")

    def _kv_put(self, ns, key, value, who):
        self.check_kv_size(value)
        self.run("INSERT OR REPLACE INTO docs VALUES (?, '_kv', ?, 1, ?, FALSE, ?, ?, ?)",
                 [ns, key, json.dumps(value, ensure_ascii=False), stamp(), who["name"], self.next_seq(ns)])
        self.audit(ns, who, "kv.put", key)

    def kv_delete(self, ns, key, who):
        with self.tx():
            self._kv_delete(ns, key, who)

    def _kv_delete(self, ns, key, who):
        if not self._row(ns, "_kv", key):
            raise ApiError(404, "not_found", f"no key {key!r}", "GET /kv lists every key.")
        self.run("DELETE FROM docs WHERE ns = ? AND collection = '_kv' AND key = ?", [ns, key])
        self.audit(ns, who, "kv.delete", key)

    def kv_all(self, ns):
        rows = self.all("SELECT key, body FROM docs WHERE ns = ? AND collection = '_kv' ORDER BY key", [ns])
        if sum(len(k) + len(b) for k, b in rows) > KV_ALL_LIMIT:
            raise ApiError(413, "too_large", "kv holds more than the list cap", "The cap is 5 MiB. Read keys one at a time.")
        return {k: json.loads(b) for k, b in rows}

    # --- blobs ---

    def blob_spec(self, info, key):
        for spec in info["manifest"]["needs"]["blobs"].values():
            if key.startswith(spec["prefix"]):
                return spec
        raise ApiError(422, "invalid_key", f"key {key!r} has no declared prefix", "Use a prefix from the manifest's blobs.")

    def blob_limit(self, info, key):
        """The most this key's store accepts. Refuses before the bytes are read. A declared limit is the only one."""
        self.blob_path("", key)
        spec = self.blob_spec(info, key)
        return (spec["max_mb"] * MiB) if "max_mb" in spec else None

    def blob_path(self, ns, key):
        check_key(key)
        if any(s.endswith(".meta.json") for s in key.split("/")):
            raise ApiError(422, "invalid_key", "segments ending in .meta.json are reserved", "Choose another name.")
        root = self.blob_root(ns).resolve()
        path = (root / key).resolve()
        if root not in path.parents:
            raise ApiError(422, "invalid_key", f"key {key!r} leaves the namespace", "Use a key with named segments.")
        return path

    def blob_put(self, ns, info, key, data, content_type, who):
        path = self.blob_path(ns, key)
        spec = self.blob_spec(info, key)
        kind = content_type.split(";")[0].strip()
        if spec.get("types") and not any(fnmatch.fnmatch(kind, t) for t in spec["types"]):
            raise ApiError(415, "type_refused", f"type {kind} is not allowed here", f"Allowed: {', '.join(spec['types'])}.")
        if "max_mb" in spec and len(data) > spec["max_mb"] * MiB:
            raise ApiError(413, "too_large", "blob is over the limit", f"The limit is {spec['max_mb']} MB.")
        self.check_tenant(ns, data)
        root = self.blob_root(ns).resolve()
        with self.lock:
            if path.is_dir() or any(p.is_file() for p in path.parents if root in p.parents):
                raise ApiError(409, "key_conflict", f"{key} collides with another key as file and directory",
                               "A tree cannot hold both a and a/b. Choose another key.")
            path.parent.mkdir(parents=True, exist_ok=True)
            sha = hashlib.sha256(data).hexdigest()
            self._write_durably(path, data)
            self._write_sidecar(path, dict(content_type=kind, sha256=sha, updated_at=stamp()))
            self.audit(ns, who, "blob.put", key)
        return dict(key=key, bytes=len(data), sha256=sha)

    def blob_get(self, ns, key):
        path = self.blob_path(ns, key)
        if not path.is_file():
            raise ApiError(404, "not_found", f"no blob {key!r}", "GET /blobs lists keys.")
        return path, json.loads(pathlib.Path(str(path) + ".meta.json").read_text())

    def blob_delete(self, ns, key, who):
        path, _ = self.blob_get(ns, key)
        root = self.blob_root(ns).resolve()
        with self.lock:
            path.unlink()
            pathlib.Path(str(path) + ".meta.json").unlink()
            parent = path.parent
            while parent != root and not any(parent.iterdir()):
                parent.rmdir()
                parent = parent.parent
            self.audit(ns, who, "blob.delete", key)

    def blob_list(self, ns, prefix):
        root = self.blob_root(ns)
        items = []
        for path in sorted(root.rglob("*.meta.json")) if root.exists() else []:
            key = path.relative_to(root).as_posix()[:-len(".meta.json")]
            if key.startswith(prefix):
                meta = json.loads(path.read_text())
                items.append(dict(key=key, bytes=(root / key).stat().st_size, sha256=meta["sha256"],
                                  content_type=meta["content_type"], updated_at=meta["updated_at"]))
        return items

    # --- plans ---

    def plan_digest(self, ns, steps, manifest, base_schema):
        return hashlib.sha256(json.dumps([ns, steps, manifest, base_schema], sort_keys=True).encode()).hexdigest()

    def _check_step(self, number, step, classified):
        """Shape only, so a proposal is cheap. The state a step depends on is checked when it runs or is checked."""
        def bad(why):
            raise ApiError(422, "invalid_plan", f"step {number}: {why}", "CONTRACT.md §6a lists the steps a plan may hold.")

        def key_of(value):
            if not isinstance(value, str):
                bad("a key must be text")
            try:
                check_key(value)
            except ApiError as error:
                bad(error.message)
            return value

        if not isinstance(step, dict) or len([k for k in ("sql", "doc", "kv", "blob") if k in step]) != 1:
            bad("a step is exactly one of sql, doc, kv or blob")
        if "sql" in step:
            if not isinstance(step["sql"], str) or not step["sql"].strip():
                bad("sql must be text")
            for kind, statement in statement_types(step["sql"]):
                if not plan_allows(kind, statement):
                    raise ApiError(422, "invalid_plan", f"step {number}: {kind} is refused for every right: {step['sql']}", "Plans hold only queries, DML and DDL.")
                classified.append(dict(step=number, kind="sql", type=kind, statement=statement))
        elif "doc" in step:
            op, version, col = step["doc"], step.get("if_version"), step.get("collection")
            if op not in ("put", "patch", "delete"):
                bad(f"doc must be put, patch or delete, not {op!r}")
            if type(version) is not int or not 0 <= version < MAX_INT:
                bad("if_version is required: 0 creates, n needs the document at version n")
            if not isinstance(col, str) or not col or col.startswith("_"):
                bad("collection must name a declared collection")
            key_of(step.get("key"))
            field = {"put": "body", "patch": "patch"}.get(op)
            if field and not isinstance(step.get(field), dict):
                bad(f"{op} needs an object in {field}")
            classified.append(dict(step=number, kind="doc", type=op, collection=col, key=step["key"], if_version=version))
        elif "kv" in step:
            if step["kv"] not in ("put", "delete"):
                bad(f"kv must be put or delete, not {step['kv']!r}")
            key_of(step.get("key"))
            if step["kv"] == "put" and not isinstance(step.get("value"), str):
                bad("kv put needs a text value")
            classified.append(dict(step=number, kind="kv", type=step["kv"], key=step["key"]))
        else:
            names = {"move": ("from", "to"), "delete": ("key",)}.get(step["blob"]) if isinstance(step["blob"], str) else None
            if not names:
                bad(f"blob must be move or delete, not {step['blob']!r}")
            for name in names:
                try:
                    self.blob_path("", key_of(step.get(name)))
                except ApiError as error:
                    bad(error.message)
            classified.append(dict(step=number, kind="blob", type=step["blob"], **{n: step[n] for n in names}))

    def propose_plan(self, ns, info, body, who, capabilities):
        steps, base = body.get("steps"), body.get("base_schema")
        if not isinstance(steps, list) or (not steps and body.get("manifest") is None):
            raise ApiError(422, "invalid_plan", "steps must be a list, and a plan needs steps or a manifest", "Send the exact steps.")
        if type(base) is not int:
            raise ApiError(422, "invalid_plan", "base_schema must be an integer", "Send the schema this plan was written against.")
        classified = []
        for number, step in enumerate(steps, 1):
            self._check_step(number, step, classified)
        manifest = body.get("manifest")
        schemas, changes = None, []
        if manifest is not None:
            schemas, _ = validate_manifest(manifest, ns.split("/")[1], capabilities)
        declared = (manifest or info["manifest"]).get("needs", {}).get("docs", {})
        for step in steps:
            # Undeclared is not plain: it passes here, and the run refuses it as unknown_collection, so nothing is written.
            target = declared.get(step["collection"]) if step.get("doc") in ("put", "patch") else None
            if target is not None and is_sealed(target):
                raise ApiError(422, "invalid_plan", f"the server cannot write sealed collection {step['collection']}",
                               "A client with the key does the data work. A plan may delete documents in a sealed collection.")
        if manifest is not None:
            if manifest["schema"] <= base:
                raise ApiError(422, "invalid_plan", "the manifest's schema must be above base_schema", "Name a higher schema.")
            manifest = {**{k: v for k, v in manifest.items() if k != "files"}, "_schemas": schemas}
            changes = manifest_changes(info, manifest, schemas)
        if any("sql" in s for s in steps) and "sql" not in (manifest or info["manifest"]).get("needs", {}):
            raise ApiError(422, "invalid_plan", "this namespace declares no sql", "Declare sql in the plan's manifest, or leave out sql steps.")
        plan_id = "p_" + secrets.token_urlsafe(12)
        sha = self.plan_digest(ns, steps, manifest, base)
        expires = stamp(now() + timedelta(days=7))
        with self.tx():
            self.run("INSERT INTO plans VALUES (?, ?, ?, ?, ?, ?, ?, 'proposed', ?, ?, NULL, ?, ?, ?, NULL)",
                     [plan_id, ns, str(body.get("intent", ""))[:2000], json.dumps(steps), json.dumps(manifest), base, sha,
                      who["name"], who["id"], stamp(), expires, json.dumps(changes)])
            self.audit(ns, who, "plan.propose", plan_id)
        return dict(id=plan_id, sha256=sha, status="proposed", classified=classified, changes=changes, expires=expires)

    PLAN_COLUMNS = "id, intent, steps, manifest, base_schema, sha256, status, proposed_by, proposer_grant, approved_by, created, expires, changes, ran, ns"

    def _plan_row(self, row):
        return dict(id=row[0], intent=row[1], steps=json.loads(row[2]), manifest=json.loads(row[3]), base_schema=row[4], sha256=row[5],
                    status=row[6], proposed_by=row[7], proposer_grant=row[8], approved_by=row[9], created=row[10], expires=row[11],
                    changes=json.loads(row[12]), ran=row[13], ns=row[14])

    def plan(self, ns, plan_id):
        row = self.one(f"SELECT {self.PLAN_COLUMNS} FROM plans WHERE ns = ? AND id = ?", [ns, plan_id])
        if not row:
            raise ApiError(404, "plan_not_found", f"no plan {plan_id} on {ns}", "Propose a plan first.")
        return self._plan_row(row)

    def plans(self, ns=None):
        """Newest first."""
        where, params = (" WHERE ns = ?", [ns]) if ns else ("", [])
        return [self._plan_row(r) for r in self.all(f"SELECT {self.PLAN_COLUMNS} FROM plans{where} ORDER BY created DESC, id", params)]

    def latest_ran(self, ns):
        return self.one("SELECT max(ran) FROM plans WHERE ns = ? AND status = 'done'", [ns])[0]

    def approve_plan(self, ns, plan_id, sha, login):
        plan = self.plan(ns, plan_id)
        if plan["status"] not in ("proposed", "approved"):
            raise ApiError(410, "plan_used", f"plan {plan_id} is {plan['status']}", "Propose a new plan.")
        if sha != plan["sha256"]:
            raise ApiError(409, "plan_hash_mismatch", "this hash is not the plan's hash", "Read the plan again, and approve what it says.")
        with self.tx():
            self.run("UPDATE plans SET status = 'approved', approved_by = ? WHERE id = ?", [login, plan_id])
            self.audit(ns, {"name": login}, "plan.approve", plan_id)
        return dict(id=plan_id, status="approved")

    def plan_snapshot_path(self, plan_id):
        return self.dir / "snapshots" / f"{plan_id}.tar"

    def _doc_step(self, ns, new, step, who):
        col, key, op, version = step["collection"], step["key"], step["doc"], step["if_version"]
        spec = new["manifest"].get("needs", {}).get("docs", {}).get(col)
        row = self._row(ns, col, key)
        if not spec and not (op == "delete" and row):
            raise ApiError(404, "unknown_collection", f"no collection {col!r} in the manifest", "Declare it in the plan's manifest.")
        self._check_version(key, row, version)
        if op == "delete":
            return self._delete(ns, col, key, row, who)
        # Again here, as the docs routes check: the proposal was judged under its own manifest, and this step writes under this one.
        # A plan never holds an envelope, because only a client with the key can make one, so a sealed collection takes no put or patch.
        if is_sealed(spec):
            raise ApiError(422, "invalid_plan", f"the server cannot write sealed collection {col}",
                           "A client with the key does the data work. A plan may delete documents in a sealed collection.")
        self.check_doc_key(spec, key)
        live = row and not row["deleted"]
        body = step["body"] if op == "put" else merge_patch(json.loads(row["body"]) if live else {}, step["patch"])
        self.validate_body(new, col, body)
        return self._write(ns, col, key, body, who, row, f"doc.{op}")

    def _blob_step(self, ns, new, step, who, gone, added):
        """Checks one blob step against the state the earlier steps leave. The bytes move only after the commit."""
        if "blobs" not in new["manifest"].get("needs", {}):
            raise ApiError(404, "capability_not_declared", "the manifest does not declare blobs", "Declare blobs in the plan's manifest.")

        def present(key):
            return key in added or (self.blob_path(ns, key).is_file() and key not in gone)

        source = step.get("from") or step.get("key")
        if not present(source):
            raise ApiError(404, "not_found", f"no blob {source!r}", "GET /blobs lists keys.")
        meta = added.pop(source, None) or json.loads(pathlib.Path(str(self.blob_path(ns, source)) + ".meta.json").read_text())
        gone.add(source)
        if step["blob"] == "delete":
            self.audit(ns, who, "blob.delete", source)
            return ["delete", source]
        target = step["to"]
        spec = self.blob_spec(new, target)
        if spec.get("types") and not any(fnmatch.fnmatch(meta["content_type"], t) for t in spec["types"]):
            raise ApiError(415, "type_refused", f"type {meta['content_type']} is not allowed at {target}", f"Allowed: {', '.join(spec['types'])}.")
        path = self.blob_path(ns, target)
        root = self.blob_root(ns).resolve()
        if present(target) or path.is_dir() or any(p.is_file() and p.relative_to(root).as_posix() not in gone for p in path.parents if root in p.parents):
            raise ApiError(409, "key_conflict", f"{target} is taken, or collides with another key", "Choose another key.")
        added[target] = meta
        self.audit(ns, who, "blob.move", f"{source} -> {target}")
        return ["move", source, target]

    def _check_manifest_change(self, ns, old, new, gone, added):
        """Data outlives the app: a new manifest must describe what is stored once the steps are done."""
        def bad(why, hint):
            raise ApiError(422, "invalid_plan", why, hint)

        before, after = old["manifest"].get("needs", {}), new["manifest"].get("needs", {})
        if "sql" in before and "sql" not in after:
            bad("this manifest drops sql, and the tables would remain hidden", "Keep needs.sql.")
        if "kv" in before and "kv" not in after and self.kv_all(ns):
            bad("this manifest drops kv, and keys remain", "Delete those keys in the same plan.")
        old_docs, new_docs = before.get("docs", {}), after.get("docs", {})
        check_sealing_kept(self.known_sealing(ns, old_docs), new_docs, lambda why, hint: ApiError(422, "invalid_plan", why, hint))
        for col in old_docs:
            if col not in new_docs:
                count = self.one("SELECT count(*) FROM docs WHERE ns = ? AND collection = ? AND NOT deleted", [ns, col])[0]
                if count:
                    bad(f"this manifest drops collection {col}, which holds {count} documents", "Move or delete them in the same plan.")
        for col, spec in new_docs.items():
            if spec != old_docs.get(col) or new["schemas"].get(col) != old["schemas"].get(col):
                for key, encoded in self.all("SELECT key, body FROM docs WHERE ns = ? AND collection = ? AND NOT deleted", [ns, col]):
                    try:
                        self.check_doc_key(spec, key)
                        self.validate_body(new, col, json.loads(encoded))
                    except ApiError as error:
                        bad(f"{col}/{key} would not fit the new manifest: {error.message}", "Reshape it in the same plan.")
        root = self.blob_root(ns).resolve()
        stored = {p.relative_to(root).as_posix() for p in root.rglob("*") if p.is_file() and not p.name.endswith(".meta.json")} if root.exists() else set()
        prefixes = [s["prefix"] for s in after.get("blobs", {}).values()]
        for key in (stored - gone) | set(added):
            if not any(key.startswith(prefix) for prefix in prefixes):
                bad(f"blob {key} would have no declared prefix", "Move or delete it in the same plan.")

    def _apply(self, ns, plan, info, who, commit):
        """All stores or none. SQL changes a private copy, documents and kv change in one transaction, and the file and
        the blobs move only after that transaction commits, from a journal that a crash cannot lose."""
        manifest = plan["manifest"]
        new = info
        if manifest:
            stored = {k: v for k, v in manifest.items() if k != "_schemas"}
            new = {**info, "manifest": stored, "schemas": manifest["_schemas"]}
        needs = new["manifest"].get("needs", {})
        statements = [(f"step {i}", s["sql"]) for i, s in enumerate(plan["steps"], 1) if "sql" in s]
        work = self.sql.build(ns, statements, plan=True) if statements or ("sql" in needs and not self.sql.exists(ns)) else None
        try:
            if manifest and needs.get("sql", {}).get("tables"):
                self.sql.check_tables(ns, work or self.sql.path(ns), needs["sql"]["tables"], "the plan")
            gone, added, ops = set(), {}, []
            author = dict(name=plan["proposed_by"], id=plan["proposer_grant"], origin=who.get("origin"))
            with self.tx():
                for number, step in enumerate(plan["steps"], 1):
                    try:
                        if "doc" in step:
                            self._doc_step(ns, new, step, author)
                        elif "kv" in step:
                            if "kv" not in needs:
                                raise ApiError(404, "capability_not_declared", "the manifest does not declare kv", "Declare kv in the plan's manifest.")
                            self._kv_put(ns, step["key"], step["value"], author) if step["kv"] == "put" else self._kv_delete(ns, step["key"], author)
                        elif "blob" in step:
                            ops.append(self._blob_step(ns, new, step, author, gone, added))
                    except ApiError as error:
                        raise ApiError(error.status, error.code, f"step {number}: {error.message}", error.hint, **error.extra)
                if manifest:
                    self._check_manifest_change(ns, info, new, gone, added)
                if not commit:
                    raise _DryRun()
                if manifest:
                    self.run("UPDATE namespaces SET schema = ?, manifest = ?, schemas = ? WHERE ns = ?",
                             [manifest["schema"], json.dumps(new["manifest"]), json.dumps(new["schemas"]), ns])
                    self.remember_sealing(ns, needs.get("docs", {}))
                self.run("UPDATE plans SET status = 'done', ran = nextval('audit_seq') WHERE id = ?", [plan["id"]])
                self.audit(ns, who, "plan.run", plan["id"])
                if work:
                    self.journal_swap(ns, work)
                if ops:
                    self.run("INSERT INTO blob_journal VALUES (?, ?)", [ns, json.dumps(ops)])
        except BaseException:
            if work:
                self.sql.discard(work)
            raise
        if work:
            self.finish_swap(ns, work)
        if ops:
            self.finish_blob_ops(ns, json.dumps(ops))
        return manifest["schema"] if manifest else info["schema"]

    def _runnable(self, ns, plan, statuses):
        info = self.require(ns)
        if plan["status"] in ("done", "failed", "rolled_back"):
            raise ApiError(410, "plan_used", f"plan {plan['id']} is {plan['status']}", "Propose a new plan.")
        if plan["status"] not in statuses:
            raise ApiError(409, "not_approved", f"plan {plan['id']} has no approval", "A signed-in human must approve its hash.")
        if expired(plan["expires"]):
            raise ApiError(410, "plan_used", f"plan {plan['id']} has expired", "Propose a new plan.")
        if info["schema"] != plan["base_schema"]:
            raise ApiError(409, "schema_mismatch", f"{ns} is at schema {info['schema']}, and this plan expects {plan['base_schema']}",
                           "Propose a new plan against the current schema.")
        return info

    def check_plan(self, ns, plan_id, who):
        """A dry run. It needs no approval, and it spends none."""
        with self.sql.lock(ns):
            plan = self.plan(ns, plan_id)
            info = self._runnable(ns, plan, ("proposed", "approved"))
            try:
                self._apply(ns, plan, info, who, commit=False)
            except _DryRun:
                pass
        return dict(ok=True, steps=len(plan["steps"]), changes=plan["changes"])

    def check_snapshot(self, ns, capabilities, data=None):
        """Rollback depends on the snapshot, so a damaged one is found before the plan changes anything."""
        files = {}
        with tarfile.open(fileobj=io.BytesIO(self.export(ns) if data is None else data), mode="r:") as tar:
            for member in tar.getmembers():
                if member.isfile():
                    files[member.name] = tar.extractfile(member).read()
        self._read_archive(ns, files, capabilities, lambda m: ApiError(422, "invalid_archive", f"this plan could not roll back: {m}", "Nothing changed. Repair the stored data, then run the plan."))

    def run_plan(self, ns, plan_id, who, capabilities):
        with self.sql.lock(ns):
            plan = self.plan(ns, plan_id)
            info = self._runnable(ns, plan, ("approved",))
            self.check_tenant(ns)
            snapshot = self.plan_snapshot_path(plan_id)
            snapshot.parent.mkdir(parents=True, exist_ok=True)
            data = self.export(ns)
            self.check_snapshot(ns, capabilities, data)
            snapshot.write_bytes(data)
            try:
                schema = self._apply(ns, plan, info, who, commit=True)
            except ApiError:
                with self.tx():
                    self.run("UPDATE plans SET status = 'failed' WHERE id = ?", [plan_id])
                    self.audit(ns, who, "plan.fail", plan_id, 422)
                raise
        return dict(status="done", schema=schema)

    def rollback_plan(self, ns, plan_id, sha, who, capabilities):
        """Puts every store back as the snapshot has it. Content goes back and versions go forward, so no version is reused
        and open pages see the change in their feed. Later writes are kept in a second snapshot.
        Sealed documents stay as they are, because a sealed body binds its version: old ciphertext at a new version never opens.
        The reply names the ones that differ, for a client with the key."""
        with self.sql.lock(ns):
            plan = self.plan(ns, plan_id)
            if plan["status"] == "rolled_back":
                raise ApiError(410, "plan_used", f"plan {plan_id} is already rolled back", "Propose a new plan.")
            if plan["status"] != "done":
                raise ApiError(409, "not_done", f"plan {plan_id} is {plan['status']}, so there is nothing to undo", "Only a finished plan can roll back.")
            if sha != plan["sha256"]:
                raise ApiError(409, "plan_hash_mismatch", "this hash is not the plan's hash", "Read the plan again.")
            if self.latest_ran(ns) != plan["ran"]:
                raise ApiError(409, "not_latest", "a newer plan has run since this one", "Roll back the newer plan first.")
            self.plan_snapshot_path(f"{plan_id}.before-rollback").write_bytes(self.export(ns))
            files = {}
            with tarfile.open(self.plan_snapshot_path(plan_id), mode="r:") as tar:
                for member in tar.getmembers():
                    files[member.name] = tar.extractfile(member).read()
            manifest, schemas, _, _, kv, docs, blobs, _ = self._read_archive(ns, files, capabilities, lambda m: ApiError(422, "invalid_archive", m, "The snapshot is damaged."))
            wanted = {(d[0], d[1]): (None if d[4] else json.loads(d[3])) for d in docs}
            root = self.blob_root(ns).resolve()
            restore = root.with_name(f"{root.name}.{secrets.token_hex(6)}.restore")
            restore.mkdir(parents=True)
            for name, content in blobs.items():
                path = restore / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(content)
            work = None
            if "sql.duckdb" in files:
                work = self.sql.restore_work(ns, files["sql.duckdb"])
            ops = json.dumps([["restore", str(restore)]])
            changed, left = 0, []
            kept = {col for col, spec in manifest.get("needs", {}).get("docs", {}).items() if is_sealed(spec)}
            with self.tx():
                for col, key, _, _, deleted in self.all("SELECT collection, key, version, body, deleted FROM docs WHERE ns = ? AND collection <> '_kv'", [ns]):
                    row, body = self._row(ns, col, key), wanted.get((col, key))
                    if col in kept:
                        if (None if deleted else json.loads(row["body"])) != body:
                            left.append(dict(collection=col, key=key))
                    elif body is None:
                        if not deleted:
                            self._delete(ns, col, key, row, who)
                            changed += 1
                    elif deleted or json.loads(row["body"]) != body:
                        self._write(ns, col, key, body, who, row, "doc.restore")
                        changed += 1
                self.run("DELETE FROM docs WHERE ns = ? AND collection = '_kv'", [ns])
                for key, value in kv.items():
                    self._kv_put(ns, key, value, who)
                self.run("UPDATE namespaces SET schema = ?, manifest = ?, schemas = ? WHERE ns = ?",
                         [manifest["schema"], json.dumps(manifest), json.dumps(schemas), ns])
                self.remember_sealing(ns, manifest.get("needs", {}).get("docs", {}))   # current again, so bound like any current name
                self.run("UPDATE plans SET status = 'rolled_back' WHERE id = ?", [plan_id])
                self.audit(ns, who, "plan.rollback", plan_id)
                if work:
                    self.journal_swap(ns, work)
                self.run("INSERT INTO blob_journal VALUES (?, ?)", [ns, ops])
            if work:
                self.finish_swap(ns, work)
            else:
                self.sql.discard(self.sql.path(ns))
            self.finish_blob_ops(ns, ops)
        return dict(status="rolled_back", schema=manifest["schema"], documents_restored=changed,
                    sealed_not_restored=sorted(left, key=lambda d: (d["collection"], d["key"])))

    # --- export and import ---

    def export(self, ns):
        info = self.require(ns)
        buffer = io.BytesIO()

        def add(tar, name, data):
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            tar.addfile(entry, io.BytesIO(data))

        rows = self.all("SELECT collection, key, version, body, deleted, updated_at, updated_by, seq FROM docs WHERE ns = ?", [ns])
        with tarfile.open(fileobj=buffer, mode="w") as tar:
            add(tar, ".format", ARCHIVE_FORMAT)
            add(tar, ".manifest.json", json.dumps({**info["manifest"], "initialized_at": info["initialized_at"]}).encode())
            add(tar, ".schemas.json", json.dumps(info["schemas"]).encode())
            add(tar, "sealing.json", json.dumps(self.known_sealing(ns, info["manifest"].get("needs", {}).get("docs", {}))).encode())
            add(tar, ".cursor", str(info["seq"]).encode())
            kv = {}
            for col, key, version, body, deleted, at, by, seq in rows:
                if col == "_kv":
                    kv[key] = json.loads(body)
                    continue
                doc = dict(version=version, updated_at=at, updated_by=by, seq=seq)
                doc.update(deleted=True) if deleted else doc.update(body=json.loads(body))
                add(tar, f"docs/{col}/{key}.json", json.dumps(doc).encode())
            add(tar, "kv.json", json.dumps(kv).encode())
            database = self.sql.read_file(ns)
            if database is not None:
                add(tar, "sql.duckdb", database)
            root = self.blob_root(ns)
            for path in sorted(root.rglob("*")) if root.exists() else []:
                if path.is_file():
                    add(tar, "blobs/" + path.relative_to(root).as_posix(), path.read_bytes())
        return buffer.getvalue()

    def import_tar(self, ns, data, who, capabilities):
        """An archive is untrusted. Everything is checked before anything is written."""
        def bad(message):
            return ApiError(422, "invalid_archive", message, "Use an unmodified export.")

        if self.namespace(ns):
            raise ApiError(409, "not_empty", f"{ns} is already initialized", "Import into a new namespace.")
        self.check_tenant(ns, data)
        files = {}
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as tar:
                for member in tar.getmembers():
                    name = member.name.removeprefix("./")
                    if member.isdir():
                        continue
                    # Only plain files. A sparse member can claim gigabytes from a few bytes.
                    if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.sparse is not None or \
                            name.startswith("/") or any(s in ("", ".", "..") for s in name.split("/")):
                        raise bad(f"archive member {member.name!r} is not allowed")
                    files[name] = tar.extractfile(member).read()
        except (tarfile.TarError, EOFError, OSError, ValueError) as error:
            raise bad(f"not a readable tar archive: {error}")
        try:
            plan = self._read_archive(ns, files, capabilities, bad)
        except (json.JSONDecodeError, UnicodeDecodeError, KeyError, TypeError, AttributeError, ValueError) as error:
            raise bad(f"archive content is malformed: {error!r}")
        manifest, schemas, initialized_at, cursor, kv, docs, blobs, sealing = plan
        root = self.blob_root(ns)
        database = self.sql.adopt_file(ns, files["sql.duckdb"]) if "sql.duckdb" in files else None
        with self.tx():
            if database:
                self.journal_swap(ns, database)
            self.run("INSERT INTO namespaces VALUES (?, ?, ?, ?, ?, ?, ?)",
                     [ns, manifest["app"], manifest["schema"], json.dumps(manifest), json.dumps(schemas), initialized_at, cursor])
            for col, sealed in sealing.items():
                self.run("INSERT INTO sealing VALUES (?, ?, ?)", [ns, col, sealed])
            for key, value in kv.items():
                self.run("INSERT INTO docs VALUES (?, '_kv', ?, 1, ?, FALSE, ?, ?, ?)",
                         [ns, key, json.dumps(value, ensure_ascii=False), stamp(), who["name"], cursor])
            for row in docs:
                self.run("INSERT INTO docs VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)", [ns, *row])
            for name, content in blobs.items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(content)
            self.audit(ns, who, "ns.import")
        if database:
            self.finish_swap(ns, database)

    def _read_archive(self, ns, files, capabilities, bad):
        if ".manifest.json" not in files:
            raise bad("archive has no .manifest.json")
        manifest = json.loads(files[".manifest.json"])
        if not isinstance(manifest, dict):
            raise bad(".manifest.json is not an object")
        initialized_at = manifest.pop("initialized_at", stamp())
        if ".format" not in files and isinstance(manifest.get("needs"), dict) and isinstance(manifest["needs"].get("docs"), dict):
            for spec in manifest["needs"]["docs"].values():   # from before sealing, when no flag meant plain. A client still refuses a plain body it expected sealed.
                if isinstance(spec, dict):
                    spec.setdefault("sealed", False)
        validate_manifest(manifest, ns.split("/")[1], capabilities, check_files=False)   # an archive holds the applied manifest, so nothing is skipped
        schemas = json.loads(files.get(".schemas.json", b"{}"))
        safe_schema(schemas, ".schemas.json")
        cursor = int(files.get(".cursor", b"0"))
        if not 0 <= cursor < MAX_INT:
            raise bad(".cursor is out of range")
        kv = json.loads(files.get("kv.json", b"{}"))
        if not isinstance(kv, dict) or not all(isinstance(v, str) for v in kv.values()):
            raise bad("kv.json must map keys to strings")
        for key in kv:
            check_key(key)
        needs = manifest["needs"]
        docs, blobs = [], {}
        for name, content in files.items():
            if name.startswith("docs/"):
                if not name.endswith(".json") or name.count("/") < 2:
                    raise bad(f"unexpected document path {name}")
                _, col, key = name[:-len(".json")].split("/", 2)
                doc = json.loads(content)
                deleted = doc.get("deleted") is True
                if deleted:
                    # A tombstone outlives a renamed collection or a changed key pattern, and it keeps a version from being reused.
                    if col.startswith("_") or not SEGMENT.fullmatch(col.lower()):
                        raise bad(f"collection name {col!r} is not allowed")
                    check_key(key)
                else:
                    spec = needs.get("docs", {}).get(col)
                    if not spec:
                        raise bad(f"collection {col!r} is not in the manifest")
                    self.check_doc_key(spec, key)
                version, seq = doc["version"], doc.get("seq", cursor)
                if type(version) is not int or not 1 <= version < MAX_INT or type(seq) is not int or not 0 <= seq <= cursor:
                    raise bad(f"{name} has an invalid version or sequence")
                if not deleted and not isinstance(doc["body"], dict):
                    raise bad(f"{name} has no object body")
                if not deleted and is_sealed(spec):
                    try:
                        check_envelope(spec, doc["body"], version)
                    except ApiError as error:
                        raise bad(f"{name}: {error.message}")
                docs.append([col, key, version, None if deleted else json.dumps(doc["body"], ensure_ascii=False), deleted,
                             doc.get("updated_at"), doc.get("updated_by"), seq])
            elif name.startswith("blobs/"):
                blobs[name.removeprefix("blobs/")] = content
        for name in list(blobs):
            if name.endswith(".meta.json"):
                continue
            self.blob_path(ns, name)
            if not any(name.startswith(s["prefix"]) for s in needs.get("blobs", {}).values()):
                raise bad(f"blob {name} has no declared prefix")
            meta = json.loads(blobs.get(name + ".meta.json", b"null"))
            if not isinstance(meta, dict) or not isinstance(meta.get("content_type"), str) or \
                    meta.get("sha256") != hashlib.sha256(blobs[name]).hexdigest() or not isinstance(meta.get("updated_at"), str):
                raise bad(f"blob {name} has no valid sidecar")
        for name in blobs:
            if name.endswith(".meta.json") and name[:-len(".meta.json")] not in blobs:
                raise bad(f"sidecar {name} has no blob")
        if ("sql.duckdb" in files) != ("sql" in needs):
            raise bad("sql.duckdb and needs.sql must come together")
        return manifest, schemas, initialized_at, cursor, kv, docs, blobs, self._archive_sealing(ns, files, needs, bad)

    def _archive_sealing(self, ns, files, needs, bad):
        """The record of every name this namespace has held. The manifest and the namespace's own table must agree with it."""
        record = json.loads(files.get("sealing.json", b"{}"))   # an older archive has none, and its manifest is all there is
        if not isinstance(record, dict) or not all(type(v) is bool and not k.startswith("_") and SEGMENT.fullmatch(k.lower()) for k, v in record.items()):
            raise bad("sealing.json must map collection names to true or false")
        known = dict(self.all("SELECT collection, sealed FROM sealing WHERE ns = ?", [ns]))
        for col, spec in needs.get("docs", {}).items():
            record.setdefault(col, is_sealed(spec))
            if record[col] != is_sealed(spec):
                raise bad(f"collection {col} is {'sealed' if record[col] else 'plain'} in sealing.json and {'sealed' if is_sealed(spec) else 'plain'} in the manifest")
        for col, sealed in known.items():
            if col in record and record[col] != sealed:
                raise bad(f"collection {col} was {'sealed' if sealed else 'plain'} in this namespace, and the archive says the other")
        return record


_ABSENT = object()


class _DryRun(Exception):
    """Rolls back the transaction of a plan check."""


def manifest_changes(info, manifest, schemas):
    """Plain lines for the approver. A statement list says nothing about a limit raised in a manifest."""
    def flat(value, path):
        if isinstance(value, dict) and value:
            return {k: v for name, part in value.items() for k, v in flat(part, f"{path}.{name}").items()}
        return {path: json.dumps(value, sort_keys=True)}

    before = {**flat(info["manifest"].get("needs", {}), "needs"), **flat(info["schemas"], "json_schema")}
    after = {**flat(manifest.get("needs", {}), "needs"), **flat(schemas, "json_schema")}
    lines = [f"schema: {info['schema']} -> {manifest['schema']}"]
    for path in sorted(before.keys() | after.keys()):
        if before.get(path) != after.get(path):
            lines.append(f"{path}: {before.get(path, '(absent)')} -> {after.get(path, '(removed)')}")
    return lines


def manifest_steps(info, manifest, schemas):
    """The dry-run reply's changes and steps (CONTRACT §1). changes holds plain lines for a person. steps holds the same in structured
    form: add_collection, seal_collection, and change for any other difference, so a page that reads steps sees every difference."""
    old, new = info["manifest"], manifest
    changes = manifest_changes(info, new, schemas)
    if info["schema"] is None:   # a first init: every value is new, and an absent one reads (absent), not None (M7)
        changes = [line.replace("schema: None", "schema: (absent)", 1) if line.startswith("schema: None") else line
                   for line in changes if not line.startswith("needs: {}")]
    top = sorted(k for k in old.keys() | new.keys() if k not in ("schema", "needs", "migrations", "files"))
    steps, lines = [], []
    for key in top:
        if (key in old) != (key in new) or old.get(key) != new.get(key):   # a new key with a null value is a difference too (M1)
            lines.append(f"{key}: {json.dumps(old.get(key, '(absent)'), sort_keys=True)} -> {json.dumps(new.get(key, '(removed)'), sort_keys=True)}")
            steps.append(dict(op="change", path=key))
    before, after = old.get("needs", {}), new.get("needs", {})
    for cap in sorted((before.keys() | after.keys()) - {"docs"}):
        if before.get(cap) != after.get(cap):
            steps.append(dict(op="change", path=f"needs.{cap}"))
    old_docs, new_docs = before.get("docs", {}), after.get("docs", {})
    for col in sorted(old_docs.keys() | new_docs.keys()):
        was, will = old_docs.get(col), new_docs.get(col)
        if was is None:
            steps.append(dict(op="add_collection", name=col, sealed=is_sealed(will)))
        elif will is None:
            steps.append(dict(op="change", path=f"needs.docs.{col}"))
        elif was != will or info["schemas"].get(col) != schemas.get(col):
            def trimmed(spec, *gone):
                return {k: v for k, v in spec.items() if k not in gone}
            # As the relay's narrow change: a seal may add clear, and must drop json_schema (§11).
            seal = not is_sealed(was) and is_sealed(will) and trimmed(was, "sealed", "json_schema") == trimmed(will, "sealed", "clear")
            steps.append(dict(op="seal_collection", name=col) if seal else dict(op="change", path=f"needs.docs.{col}"))
    return changes + lines, steps


def check_narrow(steps):
    """The schema right (CONTRACT §6): only added docs collections. A seal needs admin, because a person confirms it. Returns 403 naming
    the first step that is wider."""
    for step in steps:
        if step["op"] == "add_collection":
            continue
        if step["op"] == "seal_collection":
            raise ApiError(403, "forbidden", f"the schema right may not seal a collection, and this change seals {step['name']}",
                           "Ask an admin to seal it. A person confirms each seal.")
        what = f"it changes {step['path']}" if step["op"] == "change" else f"it runs the sql file {step['file']}"
        raise ApiError(403, "forbidden", f"the schema right allows only added docs collections, and {what}",
                       "Make the manifest differ only by added collections, or ask an admin to migrate.")


def is_sealed(spec):
    """Sealed is the default, so a forgotten field cannot store plain data."""
    return spec.get("sealed", True)


def check_sealing(name, spec, bad):
    sealed, clear = spec.get("sealed", True), spec.get("clear")
    if type(sealed) is not bool:
        raise bad(f"collection {name!r}: sealed must be true or false")
    if clear is not None and (not sealed or not isinstance(clear, list) or
                              not all(isinstance(f, str) and f and f.isascii() and not f.startswith("_") for f in clear)):
        raise bad(f"collection {name!r}: clear must be a list of field names, on a sealed collection",
                  "Name top-level fields, in ASCII. Names beginning with _ are reserved.")
    if sealed and spec.get("json_schema"):
        raise bad(f"collection {name!r} is sealed, and the server cannot check a json_schema",
                  'The client checks the body. To have the server check it, set "sealed": false.')


def check_sealing_kept(known, new_docs, bad):
    """Plain documents in a sealed collection would look sealed, and sealed ones in a plain collection cannot be merged.
    known holds every name the namespace has had, so a name that left the manifest cannot come back flipped."""
    for col, spec in new_docs.items():
        if col in known and is_sealed(spec) != known[col]:
            raise bad(f"collection {col} cannot change between sealed and plain", "Add a new collection, and move the documents with a client that holds the key.")


def check_envelope(spec, body, version):
    """Shape only: the server holds no key. The client checks the real binding when it decrypts.
    What is readable and the version check apply to every format. Only format 1 fixes the inside of meta and sealed, so an older provider can hold a newer client's documents."""
    clear, meta, sealed = body.get("clear"), body.get("meta"), body.get("sealed")
    extra = sorted(set(body) - {"clear", "meta", "sealed"})
    if extra:
        problem = f"field {extra[0]!r} would be readable: a body holds only clear, meta and sealed"
    elif not isinstance(clear, dict) or not isinstance(meta, dict) or not isinstance(sealed, dict):
        problem = "the body needs clear, meta and sealed as objects"
    elif set(clear) - set(spec.get("clear", [])):
        problem = f"field {sorted(set(clear) - set(spec.get('clear', [])))[0]!r} would be readable, and it is not declared in clear"
    elif not all(isinstance(value, str) for value in clear.values()):
        problem = "clear values must be text"
    elif meta.get("ver") != version or type(meta.get("ver")) is not int:
        problem = f"meta.ver must be {version}, the version this write creates"
    elif type(sealed.get("v")) is not int or sealed["v"] < 1:
        problem = "sealed.v must be a positive integer"
    elif sealed["v"] > 1:
        return
    elif set(meta) != {"ver", "parents"}:
        problem = "meta holds exactly ver and parents, and all else belongs in sealed"
    elif not all(isinstance(sealed.get(f), str) and sealed[f] for f in ("alg", "kid", "iv", "ct")):
        problem = "sealed needs alg, kid, iv and ct as text"
    elif not isinstance(meta["parents"], list) or not all(isinstance(p, str) for p in meta["parents"]):
        problem = "meta.parents must be a list of hashes"
    else:
        return
    raise ApiError(422, "not_sealed", f"this collection is sealed: {problem}", "Encrypt the body in the client. Only fields named in clear may stay readable.")


def validate_manifest(manifest, app, capabilities, check_files=True):
    """Returns (the parsed json_schema of each collection, the optional needs this provider lacks).
    It edits the manifest to the applied form: the "optional" flags are gone, and so are the skipped needs."""
    def bad(message, hint="Fix the manifest."):
        return ApiError(422, "invalid_manifest", message, hint)

    if not isinstance(manifest, dict):
        raise bad("manifest is not an object")
    if manifest.get("app") != app:
        raise bad(f"manifest app {manifest.get('app')!r} is not the namespace's app {app!r}", f"Set app to {app!r}.")
    schema = manifest.get("schema")
    if type(schema) is not int or not 0 <= schema < MAX_INT:
        raise bad("schema must be an integer of 0 or more")
    needs = manifest.get("needs")
    if not isinstance(needs, dict):
        raise bad("needs must be an object")
    skipped = []
    for capability, spec in list(needs.items()):
        flag = spec.get("optional", False) if isinstance(spec, dict) else False
        if capability in ("docs", "blobs") and isinstance(flag, dict):
            raise bad(f"{capability} may not hold a collection named 'optional', because the name is the optional flag", "Rename the collection.")
        if type(flag) is not bool:
            raise bad(f"needs.{capability}.optional must be true or false")
        if capability not in capabilities and flag:
            skipped.append(capability)
            del needs[capability]
            continue
        if capability not in capabilities:
            raise ApiError(422, "unsupported_capability", f"this provider has no {capability} capability",
                           f"Use a provider with {capability}, or remove it from needs.")
        if not isinstance(spec, dict):
            raise bad(f"needs.{capability} must be an object")
        spec.pop("optional", None)
    views = manifest.get("views")
    if views is not None:
        if not isinstance(views, dict):
            raise bad("views must be an object of schema names")
        for schema_name, group in views.items():
            if schema_name.lower() == "docs":
                raise bad("a views schema may not be named docs, because docs holds the raw collections", "Pick another schema name, such as app.")
            if schema_name.startswith("_") or not SEGMENT.fullmatch(schema_name.lower()):
                raise bad(f"views schema name {schema_name!r} is not allowed")
            if not isinstance(group, dict):
                raise bad(f"views.{schema_name} must be an object of view names")
            for view_name, select in group.items():
                if view_name.startswith("_") or not SEGMENT.fullmatch(view_name.lower()):
                    raise bad(f"view name {view_name!r} is not allowed")
                if not isinstance(select, str):
                    raise bad(f"views.{schema_name}.{view_name} must be one string")
    files = manifest.get("files") or {}
    if not isinstance(files, dict):
        raise bad("files must be an object")
    schemas = {}
    for name, spec in needs.get("docs", {}).items():
        if name.startswith("_") or not SEGMENT.fullmatch(name.lower()):
            raise bad(f"collection name {name!r} is not allowed", "Names beginning with _ are reserved.")
        if not isinstance(spec, dict) or not isinstance(spec.get("key"), str) or not spec["key"]:
            raise bad(f"collection {name!r} needs a key pattern")
        check_sealing(name, spec, bad)
        if spec.get("json_schema") and check_files:
            path = spec["json_schema"]
            if path not in files:
                raise bad(f"file {path} is named but not in files", f"Add {path} to files.")
            try:
                schemas[name] = json.loads(files[path])
                safe_schema(schemas[name], path)
                jsonschema.Draft202012Validator.check_schema(schemas[name])
            except (json.JSONDecodeError, TypeError, jsonschema.SchemaError) as error:
                raise bad(f"file {path} is not a valid JSON Schema: {error}")
    for name, spec in needs.get("blobs", {}).items():
        if not isinstance(spec, dict) or not isinstance(spec.get("prefix"), str) or not spec["prefix"]:
            raise bad(f"blob store {name!r} needs a prefix")
        limit = spec.get("max_mb", 1)
        if type(limit) not in (int, float) or not 0 < limit < 1_000_000:
            raise bad(f"blob store {name!r} has an invalid max_mb")
        types = spec.get("types", [])
        if not isinstance(types, list) or not all(isinstance(t, str) for t in types):
            raise bad(f"blob store {name!r} needs types as a list")
    def text_list(value, what):
        if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
            raise bad(f"{what} must be a list of text")

    def named(paths):
        if not check_files:
            return
        for path in paths:
            if not isinstance(files.get(path), str):
                raise bad(f"file {path} is named but not in files", f"Add {path} to files.")

    spec = needs.get("sql")
    if spec is not None:
        if spec.get("dialect", "duckdb") != "duckdb":
            raise bad("this provider's sql dialect is duckdb")
        for field in ("init", "seed", "tables"):
            text_list(spec.get(field, []), f"needs.sql.{field}")
        named(spec.get("init", []) + spec.get("seed", []))
    migrations = manifest.get("migrations", [])
    if not isinstance(migrations, list):
        raise bad("migrations must be a list")
    for step in migrations:
        if not isinstance(step, dict) or type(step.get("from")) is not int or type(step.get("to")) is not int or step["to"] <= step["from"]:
            raise bad(f"migration step {step!r} must move schema forward", "Each step needs integer from and to, with to above from.")
        if "sql" in skipped:
            step.pop("sql", None)   # the sql capability is skipped, so the step's sql is not checked and not applied
        text_list(step.get("sql", []), "a migration's sql")
        if step.get("sql") and spec is None:
            raise bad("a migration names sql, but needs has no sql")
        named(step.get("sql", []))
    return schemas, skipped


def safe_return(url):
    """Returns the normal form of the origin, or None. The redirect hands over a code for a token.
    A browser and this parser can disagree about the host, so anything unusual is refused."""
    if not isinstance(url, str) or "\\" in url or any(ord(c) <= 32 or ord(c) == 127 for c in url):
        return None
    try:
        parts = urlsplit(url)
        host, port = parts.hostname, parts.port
    except ValueError:
        return None
    if not host or "@" in parts.netloc or not re.fullmatch(r"[a-z0-9.-]+", host):
        return None
    if parts.scheme == "https":
        return f"https://{host}" + (f":{port}" if port not in (None, 443) else "")
    if parts.scheme == "http" and host == "localhost":
        return f"http://{host}" + (f":{port}" if port not in (None, 80) else "")
    return None
