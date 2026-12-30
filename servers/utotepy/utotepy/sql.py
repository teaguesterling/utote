"""The sql capability: one DuckDB file per instance, one locked-down connection per request.

Measured facts this design rests on (see docs/guides/security-model.md §6):
- A read-only and a read-write connection cannot overlap in one process, so a per-instance lock keeps them apart.
- The lock on configuration is permanent, and allowed_directories must be set after connect.
- read_only protects the database and not the disk, so clients are refused COPY and the daemon writes parquet itself.
- Client SQL can read anything in allowed_directories, so scratch is a new empty directory for one request.
"""
import base64, datetime, decimal, math, os, pathlib, re, shutil, tempfile, threading, uuid

import duckdb

from .errors import ApiError

TIMEOUT_SECONDS = 10
PLAN_TIMEOUT_SECONDS = 600  # a person approved these exact statements, and rewriting a large table takes minutes
PLAN_MEMORY = "4GB"
ROW_CAP = 10_000
PARQUET_CAP = 64 * 1024 * 1024
READ = {"SELECT"}
WRITE = {"INSERT", "UPDATE", "DELETE", "MERGE_INTO"}
DDL = {"CREATE", "DROP", "ALTER", "EXPLAIN"}
PLANNABLE = READ | WRITE | (DDL - {"EXPLAIN"})
PLAN_ONLY = {"TRANSACTION", "VACUUM"}  # real migration scripts use these, and a copy makes them harmless
TABLE_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")


def statement_types(text):
    """Returns (type, statement text) for each statement. Parsing runs nothing."""
    con = duckdb.connect(":memory:")
    try:
        return [(str(s.type).split(".")[-1], s.query) for s in con.extract_statements(text)]
    except duckdb.Error as error:
        raise ApiError(422, "invalid_sql", f"the statement does not parse: {str(error)[:300]}", "Fix the SQL.")
    finally:
        con.close()


def right_needed(kind, text=""):
    """Allowlist. Anything not named here is refused for every right, admin included."""
    if kind in READ:
        return "read"
    if kind in WRITE:
        return "write"
    if kind in DDL and not re.search(r"\bSECRET\b", text, re.I):
        return "admin"
    return None


def plan_allows(kind, statement):
    """What a plan may hold: the allowlist minus EXPLAIN, plus what a migration script needs on its private copy."""
    if kind == "CALL":
        return bool(re.fullmatch(r"\s*CHECKPOINT\s*;?\s*", statement, re.I))
    return kind in PLAN_ONLY or (kind in PLANNABLE and bool(right_needed(kind, statement)))


def plain(value):
    """A value JSON can carry. Non-finite numbers have no JSON form."""
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, (bytes, bytearray, memoryview)):
        return base64.b64encode(bytes(value)).decode()
    if isinstance(value, decimal.Decimal):
        return float(value) if value.is_finite() else None
    if isinstance(value, (datetime.datetime, datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, (datetime.timedelta, uuid.UUID)):
        return str(value)
    if isinstance(value, (list, tuple)):
        return [plain(v) for v in value]
    if isinstance(value, dict):
        return {str(k): plain(v) for k, v in value.items()}
    return value


class SqlEngine:
    def __init__(self, data_dir):
        self.root = pathlib.Path(data_dir) / "sql"
        self.scratch = pathlib.Path(data_dir) / "scratch"
        self.locks, self.guard = {}, threading.Lock()

    def lock(self, ns):
        with self.guard:
            return self.locks.setdefault(ns, threading.RLock())

    def path(self, ns):
        return self.root / ns / "sql.duckdb"

    def exists(self, ns):
        return self.path(ns).exists()

    def connect(self, path, read_only, allowed=None, memory="256MB"):
        con = duckdb.connect(str(path), read_only=read_only)
        settings = [f"SET allowed_directories=['{allowed}']"] if allowed else []
        settings += ["SET enable_external_access=false", "SET autoinstall_known_extensions=false",
                     "SET autoload_known_extensions=false", f"SET memory_limit='{memory}'", "SET threads=2",
                     "SET lock_configuration=true"]
        for setting in settings:
            con.execute(setting)
        return con

    def guarded(self, con, work, timeout=TIMEOUT_SECONDS):
        """Runs work under the timeout, and maps engine errors to refusals. Never lets one become a 500."""
        timer = threading.Timer(timeout, con.interrupt)
        timer.start()
        try:
            return work()
        except duckdb.InterruptException:
            raise ApiError(422, "timeout", "the statement ran too long", f"The limit is {timeout} s.")
        except duckdb.PermissionException as error:
            raise ApiError(403, "forbidden", f"external access is off: {str(error)[:200]}", "Query only this namespace's tables.")
        except duckdb.Error as error:
            raise ApiError(422, "invalid_sql", f"the statement failed: {str(error)[:300]}", "Fix the SQL.")
        finally:
            timer.cancel()

    def one_statement(self, statement):
        if not isinstance(statement, str) or not statement.strip():
            raise ApiError(422, "invalid_sql", "statement must be text", "Send {statement, params}.")
        parsed = statement_types(statement)
        if len(parsed) != 1:
            raise ApiError(422, "invalid_sql", "send one statement per call", "Split the statements.")
        return parsed[0]

    def check_params(self, params):
        if not isinstance(params, list) or not all(p is None or isinstance(p, (str, int, float, bool)) for p in params):
            raise ApiError(422, "invalid_sql", "params must be a list of scalars", "Send params as a list.")

    def query(self, ns, statement, params, need_read_only):
        with self.lock(ns):
            con = self.connect(self.path(ns), need_read_only)
            try:
                def work():
                    cursor = con.execute(statement, params)
                    rows = cursor.fetchmany(ROW_CAP + 1)
                    return [dict(name=d[0], type=str(d[1])) for d in cursor.description], rows
                columns, rows = self.guarded(con, work)
            finally:
                con.close()
        return dict(columns=columns, rows=[[plain(v) for v in row] for row in rows[:ROW_CAP]],
                    row_count=min(len(rows), ROW_CAP), truncated=len(rows) > ROW_CAP)

    def _to_parquet(self, ns, relation_of):
        self.scratch.mkdir(parents=True, exist_ok=True)
        place = pathlib.Path(tempfile.mkdtemp(dir=self.scratch))
        try:
            with self.lock(ns):
                con = self.connect(self.path(ns), True, allowed=place)
                try:
                    target = place / "result.parquet"
                    self.guarded(con, lambda: relation_of(con).write_parquet(str(target)))
                finally:
                    con.close()
            if target.stat().st_size > PARQUET_CAP:
                raise ApiError(413, "too_large", "the result is over the limit", f"The limit is {PARQUET_CAP} bytes. Narrow the query.")
            return target.read_bytes()
        finally:
            shutil.rmtree(place, ignore_errors=True)

    def query_parquet(self, ns, statement, params):
        return self._to_parquet(ns, lambda con: con.sql(statement, params=params) if params else con.sql(statement))

    def table_parquet(self, ns, name):
        if not TABLE_NAME.fullmatch(name) or name not in [t["name"] for t in self.tables(ns)]:
            raise ApiError(404, "not_found", f"no table {name!r}", "GET /sql/tables lists tables.")
        return self._to_parquet(ns, lambda con: con.table(name))

    def tables(self, ns):
        if not self.exists(ns):
            return []
        with self.lock(ns):
            con = self.connect(self.path(ns), True)
            try:
                rows = con.execute("SELECT table_name, column_name, data_type FROM duckdb_columns() "
                                   "WHERE NOT internal ORDER BY table_name, column_index").fetchall()
            finally:
                con.close()
        out = {}
        for table, column, kind in rows:
            out.setdefault(table, []).append(dict(name=column, type=kind))
        return [dict(name=t, columns=c) for t, c in out.items()]

    # --- whole-file changes: on a copy, swapped in only if everything succeeds ---

    def build(self, ns, batches, from_current=True, plan=False):
        """Runs batches of (label, sql text) on a copy. Returns the copy's path. Raises 422 naming the batch that failed."""
        target = self.path(ns)
        target.parent.mkdir(parents=True, exist_ok=True)
        work = target.with_name(f"sql.{uuid.uuid4().hex}.building")
        if from_current and target.exists():
            shutil.copy2(target, work)
        try:
            con = self.connect(work, False, memory=PLAN_MEMORY) if plan else self.connect(work, False)
            try:
                for label, text in batches:
                    open_transaction = False
                    for kind, statement in statement_types(text):
                        if not (plan_allows(kind, statement) if plan else right_needed(kind, statement)):
                            raise ApiError(422, "invalid_sql", f"{label}: {kind} is not allowed: {statement[:120]}", "Use only DDL and DML.")
                        if kind == "TRANSACTION":
                            open_transaction = bool(re.match(r"\s*(BEGIN|START)", statement, re.I))
                        try:
                            self.guarded(con, lambda: con.execute(statement), PLAN_TIMEOUT_SECONDS if plan else TIMEOUT_SECONDS)
                        except ApiError as error:
                            raise ApiError(422, "invalid_sql", f"{label}: {error.message}", "Fix that file or statement.")
                    if open_transaction:  # closing the connection would silently discard this work
                        raise ApiError(422, "invalid_sql", f"{label}: BEGIN has no COMMIT", "Commit in the same step, or leave out BEGIN.")
            finally:
                con.close()
        except BaseException:
            self.discard(work)
            raise
        return work

    def swap_in(self, ns, work):
        os.replace(work, self.path(ns))

    def discard(self, work):
        pathlib.Path(work).unlink(missing_ok=True)
        pathlib.Path(str(work) + ".wal").unlink(missing_ok=True)

    def check_tables(self, ns, work, wanted, label="init"):
        con = self.connect(work, True)
        try:
            have = {r[0] for r in con.execute("SELECT table_name FROM duckdb_tables() UNION SELECT view_name FROM duckdb_views()").fetchall()}
        finally:
            con.close()
        missing = [t for t in wanted if t not in have]
        if missing:
            raise ApiError(422, "invalid_manifest", f"{label} did not create: {', '.join(missing)}", "Fix needs.sql.tables or the sql files.")

    def read_file(self, ns):
        with self.lock(ns):
            return self.path(ns).read_bytes() if self.exists(ns) else None

    def restore_work(self, ns, data):
        """A snapshot this daemon wrote itself, ready to swap in."""
        work = self.path(ns).with_name(f"sql.{uuid.uuid4().hex}.building")
        work.write_bytes(data)
        return work

    def adopt_file(self, ns, data):
        """An archive's database file is untrusted, so it opens under the same lockdown before it is kept."""
        target = self.path(ns)
        target.parent.mkdir(parents=True, exist_ok=True)
        work = target.with_name(f"sql.{uuid.uuid4().hex}.building")
        work.write_bytes(data)
        try:
            con = self.connect(work, True)
            try:
                self.guarded(con, lambda: con.execute("SELECT count(*) FROM duckdb_tables()").fetchall())
            finally:
                con.close()
        except (duckdb.Error, ApiError) as error:
            self.discard(work)
            raise ApiError(422, "invalid_archive", f"sql.duckdb does not open: {str(error)[:200]}", "Use an unmodified export.")
        return work
