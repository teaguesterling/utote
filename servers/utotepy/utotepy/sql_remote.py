"""The sql capability on a remote engine, proxied over Quack (DS_SQL_ENGINE=quack). The first engine that is not a local file.

It keeps the daemon's checks, and replaces what depended on a local file. Measured on DuckDB 2.0.0:
- CONNECT sends a session's statements to the server, so client SQL never runs on the daemon. Locking the client's
  configuration would also stop its HTTP, so the sandbox is the server's. servers/utotepy/utotepy/quack_standin.py sets it up.
- Bound parameters do not cross. PREPARE and EXECUTE do, with values rendered as quoted literals.
- ATTACH READ_ONLY does not stop writes through CONNECT, so a read grant uses a read-only transaction instead.
- Interrupting the client does not stop the remote query, so a timeout restarts the server. Each instance has its own.
- There is no file to copy, so a build is one transaction, and committing it is the swap. A crash between the store's
  commit and this commit loses the SQL half of a change: unlike a local file, this has no journal that can finish it.
"""
import os, pathlib, re, secrets, shutil, socket, subprocess, sys, tempfile, threading, time

import duckdb

from .errors import ApiError
from .sql import PLAN_TIMEOUT_SECONDS, ROW_CAP, TIMEOUT_SECONDS, SqlEngine, plain, plan_allows, right_needed, statement_types

STANDIN = pathlib.Path(__file__).with_name("quack_standin.py")
SKIPPED_IN_A_TRANSACTION = {"TRANSACTION", "VACUUM", "CALL"}   # a build is already one transaction, and the server maintains its own file


def literal(value):
    """A value as SQL text. Only used inside EXECUTE arguments, where it can only ever be one value."""
    if value is None:
        return "NULL"
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, (int, float)):
        return repr(value)
    if "\x00" in value:
        raise ApiError(422, "invalid_sql", "a parameter holds a NUL byte", "Remove it.")
    return "'" + value.replace("'", "''") + "'"


def prepared(statement, params):
    """The statements that run `statement` with `params`."""
    if not params:
        return [statement]
    return [f"PREPARE ds_statement AS {statement.rstrip().rstrip(';')}", "EXECUTE ds_statement(" + ", ".join(literal(p) for p in params) + ")"]


class Work:
    """Stands where a local engine has the path of a built copy."""

    def __init__(self, kind, ns, con=None, file=None):
        self.kind, self.ns, self.con, self.file = kind, ns, con, file
        self.name = f"quack:{secrets.token_hex(8)}"

    def __str__(self):
        return self.name


class QuackSqlEngine(SqlEngine):
    def __init__(self, data_dir):
        super().__init__(data_dir)
        self.extensions = pathlib.Path(data_dir) / "quack-extensions"
        self.servers, self.servers_guard = {}, threading.Lock()
        self.port = 20000 + os.getpid() % 5000
        install = duckdb.connect(":memory:")
        install.execute(f"SET extension_directory='{self.extensions}'")
        install.execute("INSTALL quack")
        install.close()

    # --- the server for one instance ---

    def _server(self, ns):
        with self.servers_guard:
            entry = self.servers.get(ns)
            if entry and entry["process"].poll() is None:
                return entry
            self.path(ns).parent.mkdir(parents=True, exist_ok=True)
            port = self._next_port()
            token = secrets.token_urlsafe(24)
            process = subprocess.Popen([sys.executable, "-I", str(STANDIN), str(self.path(ns)), str(port), str(self.extensions)],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
            process.stdin.write(token + "\n")
            process.stdin.flush()
            if process.stdout.readline().strip() != "ready":
                raise ApiError(503, "engine_unavailable", f"the SQL engine for {ns} did not start", "Try again shortly.")
            self.servers[ns] = dict(process=process, port=port, token=token)
            return self.servers[ns]

    def _next_port(self):
        """Measured: an ephemeral port released by a probe was taken by another instance's server before this one bound
        it, and clients then reached the wrong server (the token refused them). So ports come from our own range, below
        the ephemeral ones, and each is used once by this daemon."""
        while True:
            self.port += 1
            with socket.socket() as probe:
                try:
                    probe.bind(("127.0.0.1", self.port))
                    return self.port
                except OSError:
                    continue

    def _stop(self, ns):
        with self.servers_guard:
            entry = self.servers.pop(ns, None)
        if entry:
            entry["process"].kill()
            entry["process"].wait()

    def close(self):
        for ns in list(self.servers):
            self._stop(ns)

    def _client(self):
        con = duckdb.connect(":memory:")
        con.execute(f"SET extension_directory='{self.extensions}'")
        con.execute("LOAD quack")
        return con

    def _session(self, ns):
        """After CONNECT, every statement on this connection runs on the server."""
        entry = self._server(ns)
        con = self._client()
        try:
            con.execute(f"ATTACH 'quack:localhost:{entry['port']}' AS remote (TOKEN '{entry['token']}')")
            con.execute("CONNECT remote")
        except duckdb.Error:
            con.close()
            self._stop(ns)    # the next request starts it again
            raise ApiError(503, "engine_unavailable", f"the SQL engine for {ns} did not answer", "Try again shortly.")
        return con

    def connect(self, path, read_only, allowed=None, memory=None):
        raise NotImplementedError("this engine has no local connection")

    # --- limits: the query must really stop, so the timer restarts this instance's server ---

    def _guarded(self, ns, work, timeout=TIMEOUT_SECONDS):
        fired = threading.Event()

        def fire():
            fired.set()
            self._stop(ns)

        timer = threading.Timer(timeout, fire)
        timer.start()
        try:
            return work()
        except duckdb.PermissionException as error:
            raise ApiError(403, "forbidden", f"external access is off: {str(error)[:200]}", "Query only this namespace's tables.")
        except duckdb.Error as error:
            if fired.is_set():
                raise ApiError(422, "timeout", "the statement ran too long", f"The limit is {timeout} s.")
            if "Authorization failed" in str(error):
                raise ApiError(403, "forbidden", "this function is refused for every right", "Query only this namespace's tables.")
            raise ApiError(422, "invalid_sql", f"the statement failed: {str(error)[:300]}", "Fix the SQL.")
        finally:
            timer.cancel()

    # --- what clients call ---

    def query(self, ns, statement, params, need_read_only):
        with self.lock(ns):
            con = self._session(ns)
            try:
                def work():
                    if need_read_only:
                        con.execute("BEGIN TRANSACTION READ ONLY")
                    cursor = None
                    for part in prepared(statement, params):
                        cursor = con.execute(part)
                    rows = cursor.fetchmany(ROW_CAP + 1)
                    columns = [dict(name=d[0], type=str(d[1])) for d in cursor.description]
                    if need_read_only:
                        con.execute("ROLLBACK")
                    return columns, rows
                columns, rows = self._guarded(ns, work)
            finally:
                con.close()
        return dict(columns=columns, rows=[[plain(v) for v in row] for row in rows[:ROW_CAP]],
                    row_count=min(len(rows), ROW_CAP), truncated=len(rows) > ROW_CAP)

    def _copy_parquet(self, ns, remote_text):
        """The file is written here, by the daemon. Only quack_query's text reaches the server."""
        self.scratch.mkdir(parents=True, exist_ok=True)
        place = pathlib.Path(tempfile.mkdtemp(dir=self.scratch))
        try:
            with self.lock(ns):
                entry = self._server(ns)
                con = self._client()
                try:
                    target = place / "result.parquet"
                    self._guarded(ns, lambda: con.execute(
                        f"COPY (SELECT * FROM quack_query('quack:localhost:{entry['port']}', {literal(remote_text)}, token='{entry['token']}')) "
                        f"TO {literal(str(target))} (FORMAT parquet)"))
                finally:
                    con.close()
            from .sql import PARQUET_CAP
            if target.stat().st_size > PARQUET_CAP:
                raise ApiError(413, "too_large", "the result is over the limit", f"The limit is {PARQUET_CAP} bytes. Narrow the query.")
            return target.read_bytes()
        finally:
            shutil.rmtree(place, ignore_errors=True)

    def query_parquet(self, ns, statement, params):
        # A SELECT can have effects (nextval), so this needs the same barrier as any read. The session ends with the
        # request, and that discards the transaction.
        return self._copy_parquet(ns, "; ".join(["BEGIN TRANSACTION READ ONLY", *prepared(statement, params)]))

    def table_parquet(self, ns, name):
        from .sql import TABLE_NAME
        if not TABLE_NAME.fullmatch(name) or name not in [t["name"] for t in self.tables(ns)]:
            raise ApiError(404, "not_found", f"no table {name!r}", "GET /sql/tables lists tables.")
        return self._copy_parquet(ns, f'SELECT * FROM "{name}"')

    def tables(self, ns):
        if not self.exists(ns):
            return []
        with self.lock(ns):
            con = self._session(ns)
            try:
                rows = con.execute("SELECT table_name, column_name, data_type FROM duckdb_columns() WHERE NOT internal ORDER BY table_name, column_index").fetchall()
            finally:
                con.close()
        out = {}
        for table, column, kind in rows:
            out.setdefault(table, []).append(dict(name=column, type=kind))
        return [dict(name=t, columns=c) for t, c in out.items()]

    # --- whole changes: one transaction, kept open until the store has committed ---

    def build(self, ns, batches, from_current=True, plan=False):
        created = not self.exists(ns)
        if not from_current and not created:
            raise ApiError(409, "not_empty", f"{ns} already holds SQL", "Use a plan.")
        con = self._session(ns)
        work = Work("transaction", ns, con=con)
        work.created = created
        try:
            con.execute("BEGIN TRANSACTION")
            for label, text in batches:
                left_open = False
                for kind, statement in statement_types(text):
                    if not (plan_allows(kind, statement) if plan else right_needed(kind, statement)):
                        raise ApiError(422, "invalid_sql", f"{label}: {kind} is not allowed: {statement[:120]}", "Use only DDL and DML.")
                    if kind == "TRANSACTION":
                        left_open = bool(re.match(r"\s*(BEGIN|START)", statement, re.I))
                    if plan and kind in SKIPPED_IN_A_TRANSACTION:
                        continue
                    try:
                        self._guarded(ns, lambda: con.execute(statement), PLAN_TIMEOUT_SECONDS if plan else TIMEOUT_SECONDS)
                    except ApiError as error:
                        raise ApiError(422, "invalid_sql", f"{label}: {error.message}", "Fix that file or statement.")
                if left_open:
                    raise ApiError(422, "invalid_sql", f"{label}: BEGIN has no COMMIT", "Commit in the same step, or leave out BEGIN.")
        except BaseException:
            self.discard(work)
            raise
        return work

    def swap_in(self, ns, work):
        if isinstance(work, Work) and work.kind == "transaction":
            work.con.execute("COMMIT")
            work.con.close()
        elif isinstance(work, Work):                      # a whole database from an archive or a snapshot
            self._stop(ns)
            self.path(ns).parent.mkdir(parents=True, exist_ok=True)
            pathlib.Path(str(self.path(ns)) + ".wal").unlink(missing_ok=True)
            work.file.replace(self.path(ns))
        # A journal row from before a crash names a transaction that died with its client. Nothing can finish it.

    def discard(self, work):
        if isinstance(work, Work) and work.kind == "transaction":
            try:
                work.con.execute("ROLLBACK")
                work.con.close()
            except duckdb.Error:
                pass
            if getattr(work, "created", False):
                self._forget(work.ns)
        elif isinstance(work, Work):
            work.file.unlink(missing_ok=True)
        else:                                             # the instance's own path
            for ns, _ in list(self.servers.items()):
                if self.path(ns) == pathlib.Path(work):
                    self._forget(ns)

    def _forget(self, ns):
        self._stop(ns)
        self.path(ns).unlink(missing_ok=True)
        pathlib.Path(str(self.path(ns)) + ".wal").unlink(missing_ok=True)

    def check_tables(self, ns, work, wanted, label="init"):
        con = work.con if isinstance(work, Work) else self._session(ns)
        try:
            have = {r[0] for r in con.execute("SELECT table_name FROM duckdb_tables() UNION SELECT view_name FROM duckdb_views()").fetchall()}
        finally:
            if not isinstance(work, Work):
                con.close()
        missing = [t for t in wanted if t not in have]
        if missing:
            raise ApiError(422, "invalid_manifest", f"{label} did not create: {', '.join(missing)}", "Fix needs.sql.tables or the sql files.")

    # --- moving a whole database, for export, import and rollback ---

    def read_file(self, ns):
        """A real copy made through the protocol, so this also works on a server with no shared disk."""
        with self.lock(ns):
            if not self.exists(ns):
                return None
            self.scratch.mkdir(parents=True, exist_ok=True)
            place = pathlib.Path(tempfile.mkdtemp(dir=self.scratch))
            try:
                entry = self._server(ns)
                con = self._client()
                try:
                    con.execute(f"ATTACH 'quack:localhost:{entry['port']}' AS remote (TOKEN '{entry['token']}')")
                    con.execute(f"ATTACH {literal(str(place / 'copy.duckdb'))} AS copy")
                    con.execute("COPY FROM DATABASE remote TO copy")
                    con.execute("DETACH copy")
                finally:
                    con.close()
                return (place / "copy.duckdb").read_bytes()
            finally:
                shutil.rmtree(place, ignore_errors=True)

    def restore_work(self, ns, data):
        self.scratch.mkdir(parents=True, exist_ok=True)
        file = pathlib.Path(tempfile.mkdtemp(dir=self.scratch)) / "restore.duckdb"
        file.write_bytes(data)
        return Work("file", ns, file=file)

    def adopt_file(self, ns, data):
        """Opens an untrusted file with the local lockdown first, as the local engine does."""
        work = self.restore_work(ns, data)
        try:
            probe = SqlEngine.connect(self, work.file, True)
            try:
                SqlEngine.guarded(self, probe, lambda: probe.execute("SELECT count(*) FROM duckdb_tables()").fetchall())
            finally:
                probe.close()
        except (duckdb.Error, ApiError) as error:
            work.file.unlink(missing_ok=True)
            raise ApiError(422, "invalid_archive", f"sql.duckdb does not open: {str(error)[:200]}", "Use an unmodified export.")
        return work
