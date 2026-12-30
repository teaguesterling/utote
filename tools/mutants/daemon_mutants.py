"""Does servers/utotepy/daemontests/ notice a broken promise of the reference daemon? It breaks one at a time on a copy, and names the test that caught it.
Runs one mutant at a time, and needs no server, so a load test cannot claim the catch. Usage: python tools/mutants/daemon_mutants.py [--part K/N] [name-part ...]
--part K/N runs the K-th of N interleaved parts (both lists, in order, baseline in every part), so a full run can be N jobs. About 4 minutes a mutant, MUTANT_JOBS (default 4) at once, each with its own three ports from DS_PROXY_PORT_BASE up. Each mutant runs its target file (tools/mutants/mutant_targets.py) first, and all of daemontests after a miss.
A mutant is caught, SURVIVED, STALE (its text is not there exactly once) or INCONCLUSIVE (the suite hit its time limit). Only caught is a pass."""
import os, pathlib, shutil, subprocess, sys, tempfile
import queue
from concurrent.futures import ThreadPoolExecutor
import mutant_targets
from mutant_support import (Baselines, DEFAULT_PROXY_BASE, TimedOut, limit, narrow_then_full, ports, pytest_state, run_limited, test_command,
                            workers)

ROOT = pathlib.Path(__file__).resolve().parents[2]
PY = ROOT / ".venv/bin/python"
MUTANTS = [
 ("baseline_unchanged", "class Engine:", "class Engine:"),
 ("temp_in_the_tree", 'temp = self.dir / "blob-temp" / secrets.token_hex(8)', 'temp = target.with_name(target.name + "." + secrets.token_hex(4) + ".tmp")'),
 ("no_repair_at_start", "        self.repair_blobs()\n", ""),
 ("dry_run_leaves_a_directory", "                        level.rmdir()\n", "                        pass\n"),
 ("temp_dir_not_cleared", '        shutil.rmtree(temp, ignore_errors=True)\n        temp.mkdir(parents=True)', '        temp.mkdir(parents=True, exist_ok=True)'),
 ("old_temp_kept", "path.unlink()   # an older release wrote its temp files here", "pass"),
 ("any_tmp_name_removed", 'if meta is None and re.fullmatch(r".+\\.[0-9a-f]{8}\\.tmp", path.name):', 'if re.fullmatch(r".+\\.[0-9a-f]{8}\\.tmp", path.name):'),
 ("stale_sidecar_kept", 'elif meta is None or path.stat().st_mtime_ns > sidecar.stat().st_mtime_ns:', 'elif meta is None:'),
 ("repair_loses_type", '(meta or {}).get("content_type", "application/octet-stream")', '"application/octet-stream"'),
 ("orphan_sidecar_kept", '                if not pathlib.Path(str(path)[:-len(".meta.json")]).exists():\n                    path.unlink()\n', ''),
 ("sidecar_not_atomic", 'self._write_durably(pathlib.Path(str(path) + ".meta.json"), json.dumps(meta).encode())', 'pathlib.Path(str(path) + ".meta.json").write_text(json.dumps(meta))'),
 ("migrate_unchecked", "self._check_manifest_change(ns, info, dict(manifest=manifest, schemas=schemas), set(), [])", "pass"),
 ("snapshot_unchecked", "        self._read_archive(ns, files, capabilities, lambda m: ApiError(422, \"invalid_archive\", f\"this plan", "        (lambda *a: None)(ns, files, capabilities, lambda m: ApiError(422, \"invalid_archive\", f\"this plan"),
 ("old_stores_not_upgraded", "version = 0 if existed else LATEST_DAEMON_SCHEMA", "version = LATEST_DAEMON_SCHEMA"),
 ("newer_store_opened", "if version > LATEST_DAEMON_SCHEMA:", "if False:"),
 ("version_row_grows", '            self.run("DELETE FROM daemon_schema")\n', ''),
 ("envelopes_marked_plain", 'if not any({"meta", "sealed"} <= set(json.loads(row[0])) for row in bodies):', 'if True:'),
 ("old_archive_reads_sealed", 'if ".format" not in files and isinstance', 'if False and isinstance'),
 ("sealing_forgotten_by_migrate", "                self.remember_sealing(ns, manifest[\"needs\"].get(\"docs\", {}))\n                if work:\n                    self.journal_swap(ns, work)\n            if work:\n                self.finish_swap(ns, work)\n        return manifest[\"schema\"]", "                if work:\n                    self.journal_swap(ns, work)\n            if work:\n                self.finish_swap(ns, work)\n        return manifest[\"schema\"]"),
 ("sealing_forgotten_by_init", "json.dumps(stored), json.dumps(schemas), stamp()])\n                self.remember_sealing(ns, manifest[\"needs\"].get(\"docs\", {}))\n", "json.dumps(stored), json.dumps(schemas), stamp()])\n"),
 ("sealing_forgotten_by_a_plan", "                    self.remember_sealing(ns, needs.get(\"docs\", {}))\n", ""),
 ("sealing_not_upgraded", "DAEMON_MIGRATIONS = [mark_unflagged_plain, remember_current_sealing, add_moved_state, add_key_binding, add_pkce", "DAEMON_MIGRATIONS = [mark_unflagged_plain, lambda engine: None, add_moved_state, add_key_binding, add_pkce"),
 ("manifest_beats_the_table", "        return {**{col: is_sealed(spec) for col, spec in current_docs.items()},\n                **dict(self.all(\"SELECT collection, sealed FROM sealing WHERE ns = ?\", [ns]))}", "        return {col: is_sealed(spec) for col, spec in current_docs.items()}"),
 ('sealing_plans_not_read', '    plans = engine.all("SELECT ns, manifest FROM plans WHERE status IN (\'done\', \'rolled_back\') ORDER BY ran, created")\n', '    plans = []\n'),
 ("sealing_plans_done_only", "WHERE status IN ('done', 'rolled_back') ORDER BY ran", "WHERE status = 'done' ORDER BY ran"),
 ("sealing_plans_any_status", "FROM plans WHERE status IN ('done', 'rolled_back') ORDER BY ran", "FROM plans ORDER BY ran"),
 ('sealing_plans_beat_current', '    for ns, encoded in engine.all("SELECT ns, manifest FROM namespaces"):\n        engine.remember_sealing(ns, json.loads(encoded).get("needs", {}).get("docs", {}))\n    plans = engine.all("SELECT ns, manifest FROM plans WHERE status IN (\'done\', \'rolled_back\') ORDER BY ran, created")\n', '    plans = engine.all("SELECT ns, manifest FROM plans WHERE status IN (\'done\', \'rolled_back\') ORDER BY ran, created")\n'),
 ('sealing_plans_oldest_wins', ' and is_sealed(spec) == sealed})', '})'),
 ("sealing_forgotten_by_rollback", "                self.remember_sealing(ns, manifest.get(\"needs\", {}).get(\"docs\", {}))   # current again", "                pass   # current again"),
 ("plan_undeclared_is_written", "        if not spec and not (op == \"delete\" and row):\n            raise ApiError(404, \"unknown_collection\"", "        if False:\n            raise ApiError(404, \"unknown_collection\""),
 ("plan_step_skips_sealing", "        if is_sealed(spec):\n            raise ApiError(422, \"invalid_plan\", f\"the server cannot write sealed collection {col}\",", "        if False:\n            raise ApiError(422, \"invalid_plan\", f\"the server cannot write sealed collection {col}\","),
 ("export_drops_the_record", "            add(tar, \"sealing.json\",", "            (lambda *a: None)(tar, \"sealing.json\","),
 ("import_drops_the_record", "            for col, sealed in sealing.items():\n                self.run(\"INSERT INTO sealing VALUES (?, ?, ?)\", [ns, col, sealed])\n", ""),
 ("archive_record_not_compared", "            if record[col] != is_sealed(spec):\n", "            if False:\n"),
 ("table_not_compared_on_import", "            if col in record and record[col] != sealed:\n", "            if False:\n"),
 ("new_archive_reads_plain", 'if ".format" not in files and isinstance', 'if isinstance'),
 ("tenant_counted_when_off", "        if not self.tenant_limit:\n            return\n        if incoming is None:", "        if incoming is None:"),
 ("tenant_unit_is_a_million", "int(megabytes * MiB)", "int(megabytes * 1000000)"),
 ("tenant_bad_limit_reads_as_off", "    if not (math.isfinite(megabytes) and megabytes >= 0):", "    if False:"),
 ("tenant_sql_file_not_counted", "+ (self.sql.path(ns).stat().st_size if self.sql.exists(ns) else 0)", "+ 0"),
 ("tenant_blobs_not_counted", "for path in root.rglob(\"*\") if root.exists() else []:\n            try:\n                if path.is_file()", "for path in []:\n            try:\n                if path.is_file()"),
 ("tenant_sidecars_counted", " and not path.name.endswith(\".meta.json\"):\n                    total", ":\n                    total"),
 ("tenant_doc_put_not_judged", "            self.check_tenant(ns, body)   # after the version check, so a wrong If-Version keeps its own answer at the limit\n", ""),
 ("tenant_doc_patch_not_judged", "            self.check_tenant(ns, patch)\n", ""),
 ("tenant_kv_put_not_judged", "        self.check_tenant(ns, value)   # after the size check, so an oversized value keeps its own answer at the limit\n", ""),
 ("tenant_doc_put_judged_before_the_version", "        self.validate_body(info, col, body)\n        with self.tx():\n            row = self._row(ns, col, key)\n            self._check_version(key, row, if_version, sealed, insert_only)\n            self.check_tenant(ns, body)   # after the version check, so a wrong If-Version keeps its own answer at the limit\n",
  "        self.validate_body(info, col, body)\n        self.check_tenant(ns, body)\n        with self.tx():\n            row = self._row(ns, col, key)\n            self._check_version(key, row, if_version, sealed, insert_only)\n"),
 ("tenant_kv_put_judged_before_the_size", "        self.check_kv_size(value)\n        self.check_tenant(ns, value)   # after the size check, so an oversized value keeps its own answer at the limit\n", "        self.check_tenant(ns, value)\n        self.check_kv_size(value)\n"),
 ("tenant_blob_put_not_judged", "        self.check_tenant(ns, data)\n        root = ", "        root = "),
 ("tenant_import_not_judged", "        self.check_tenant(ns, data)\n        files = {}", "        files = {}"),
 ("tenant_plan_run_not_judged", "            self.check_tenant(ns)\n            snapshot", "            snapshot"),
 ("tenant_doc_delete_judged", "    def delete_doc(self, ns, col, key, if_version, who):\n        with self.tx():", "    def delete_doc(self, ns, col, key, if_version, who):\n        self.check_tenant(ns)\n        with self.tx():"),
 ("tenant_blob_delete_judged", "    def blob_delete(self, ns, key, who):\n        path, _ = self.blob_get(ns, key)", "    def blob_delete(self, ns, key, who):\n        self.check_tenant(ns)\n        path, _ = self.blob_get(ns, key)"),
 ("tenant_kv_delete_judged", "    def kv_delete(self, ns, key, who):\n        with self.tx():", "    def kv_delete(self, ns, key, who):\n        self.check_tenant(ns)\n        with self.tx():"),
 ("moved_not_upgraded", "DAEMON_MIGRATIONS = [mark_unflagged_plain, remember_current_sealing, add_moved_state, add_key_binding, add_pkce", "DAEMON_MIGRATIONS = [mark_unflagged_plain, remember_current_sealing, add_key_binding, add_pkce"),   # the step is a bare version bump, so a no-op in its place would change nothing: drop it
 ("moved_check_never_refuses", "        if self.is_moved(ns):\n            raise ApiError(410,", "        if False:\n            raise ApiError(410,"),
 ("moved_check_matches_a_node", "        if self.is_moved(ns):\n            raise ApiError(410,", "        if any(covers(ns, row[0]) for row in self.all(\"SELECT ns FROM moved\")):\n            raise ApiError(410,"),
 ("moved_clear_is_a_noop", "                self.run(\"DELETE FROM moved WHERE ns = ?\", [ns])\n", "                pass\n"),
 ("moved_set_is_a_noop", "                self.run(\"INSERT INTO moved VALUES (?, ?)\", [ns, stamp()])\n", "                pass\n"),
 ("moved_set_not_audited", "                self.audit(ns, who, \"ns.moved\")\n", ""),
 ("moved_clear_not_audited", "                self.audit(ns, who, \"ns.unmoved\")\n", ""),
 ("moved_set_audited_every_time", "            if moved and not self.is_moved(ns):", "            if moved:"),
 ("moved_inspect_hides_it", "moved=self.is_moved(ns))   # usage", "moved=False)   # usage"),
 ("moved_hint_names_a_place", "\"Open the app's store settings, and connect to the store that holds this data now.\"", "\"Open the app's store settings. The data is at http://new.example now.\""),
 ("moved_error_adds_a_key", "raise ApiError(410, \"moved\", \"this store has moved to another one, and it no longer takes writes\",", "raise ApiError(410, \"moved\", \"this store has moved to another one, and it no longer takes writes\", location=\"elsewhere\", hint="),
]
# Sign-in lives in app.py and the Caddyfile. A Caddyfile mutant reaches test_proxy through DS_TEST_CADDYFILE.
APP = "servers/utotepy/utotepy/app.py"
CADDY = "examples/proxy/Caddyfile"


def unchecked(name, before, after, check="engine.check_moved(ns)"):
    """The route with its moved check removed. `before` and `after` are the lines around the check, so the text is found exactly once."""
    return (name, APP, f"{before}\n        {check}\n{after}", f"{before}\n{after}")


MOVED_ROUTES = [
 # Docs, kv and blobs check twice: before the body, so a client sends nothing for a refused write, and after it, so a freeze that landed meanwhile still refuses.
 unchecked("moved_doc_put_not_checked_before_the_body", '        ns, grant, info, col = docs_context(request, "write", key, also="insert")', "        insert_only ="),
 unchecked("moved_doc_patch_not_checked_before_the_body", '        ns, grant, info, col = docs_context(request, "write", key)', "        data = await object_body(request, JSON_BODY)\n        engine.check_moved(ns)\n        return engine.patch_doc"),
 unchecked("moved_kv_put_not_checked_before_the_body", '        ns, grant = kv_context(request, "write", key)', "        value ="),
 unchecked("moved_blob_put_not_checked_before_the_body", '        ns, grant, info = blob_context(request, "write")', "        content_type ="),
 ("moved_doc_put_not_checked_after_the_body", APP, "        engine.check_moved(ns)   # again, because a freeze can land while the body arrives. No await between this and the write.\n", ""),
 ("moved_doc_patch_not_checked_after_the_body", APP, "        engine.check_moved(ns)\n        return engine.patch_doc", "        return engine.patch_doc"),
 ("moved_kv_put_not_checked_after_the_body", APP, "        engine.check_moved(ns)   # again, because a freeze can land while the body arrives\n        engine.kv_put", "        engine.kv_put"),
 ("moved_blob_put_not_checked_after_the_body", APP, "        engine.check_moved(ns)   # again, because a freeze can land while the upload arrives\n", ""),
 unchecked("moved_doc_delete_open", '        ns, grant, _, col = docs_context(request, "write", key)', "        return engine.delete_doc"),
 unchecked("moved_kv_delete_open", '        ns, grant = kv_context(request, "write", key)', "        engine.kv_delete"),
 unchecked("moved_blob_delete_open", '        ns, grant, _ = blob_context(request, "write")', "        engine.blob_delete"),
 # init, import, migrate and the plan routes check twice too: at the door, and in the queue where the work runs.
 ("moved_init_open", APP, "        engine.check_moved(ns)\n        info = await off_loop(unless_moved(engine.init)", "        info = await off_loop(engine.init"),
 ("moved_import_open", APP, "        engine.check_moved(ns)\n        await off_loop(unless_moved(engine.import_tar)", "        await off_loop(engine.import_tar"),
 ("moved_migrate_open", APP, "        engine.check_moved(ns)\n        done = await off_loop(unless_moved(engine.migrate)", "        done = await off_loop(engine.migrate"),
 ("moved_not_checked_in_the_queue", APP, "        def work(ns, *args):\n            engine.check_moved(ns)\n", "        def work(ns, *args):\n"),
 ("moved_sql_write_open", APP, ('if needed != "read":\n            engine.check_moved(ns)', "        if writes:\n            engine.check_moved(ns)"), ('if False:\n            engine.check_moved(ns)', "        if False:\n            engine.check_moved(ns)")),
 ("moved_sql_not_checked_in_the_queue", APP, "        if writes:\n            engine.check_moved(ns)", "        if False:\n            engine.check_moved(ns)"),
 # The only change is the order: the early check goes, so the queue's check runs after the tenant count.
 ("moved_sql_checked_after_the_tenant_check", APP, 'if needed != "read":\n            engine.check_moved(ns)', 'if False:\n            engine.check_moved(ns)'),
 ("moved_sql_delete_and_drop_pass", APP, ('if needed != "read":\n            engine.check_moved(ns)', 'read_only, needed != "read")'), ('if needed != "read" and kind not in ("DELETE", "DROP"):\n            engine.check_moved(ns)', 'read_only, needed != "read" and kind not in ("DELETE", "DROP"))')),
 ("moved_sql_select_may_write", APP, "read_only or engine.is_moved(ns))", "read_only)"),
 ("moved_kv_put_checked_after_the_tenant_check", APP, ('        ns, grant = kv_context(request, "write", key)\n        engine.check_moved(ns)\n        value =', "        engine.check_moved(ns)   # again, because a freeze can land while the body arrives\n        engine.kv_put"),
  ('        ns, grant = kv_context(request, "write", key)\n        value =', "        engine.check_tenant(ns, value)\n        engine.check_moved(ns)\n        engine.kv_put")),
 ("moved_plan_create_open", APP, "        engine.check_moved(ns)   # a plan on a frozen store could never run\n        info = engine.require(ns)\n        return await off_loop(unless_moved(engine.propose_plan)", "        info = engine.require(ns)\n        return await off_loop(engine.propose_plan"),
 ("moved_plan_approve_open", APP, ("        human_admin(login, ns)\n        engine.check_moved(ns)\n        sha =", "        engine.check_moved(ns)   # again, because a freeze can land while the body arrives\n        return engine.approve_plan"), ("        human_admin(login, ns)\n        sha =", "        return engine.approve_plan")),
 ("moved_plan_approve_not_checked_after_the_body", APP, "        engine.check_moved(ns)   # again, because a freeze can land while the body arrives\n        return engine.approve_plan", "        return engine.approve_plan"),
 ("moved_plan_check_open", APP, "        engine.check_moved(ns)\n        proposer_or_better(grant, engine.plan(ns, plan_id), ns)\n        return await off_loop(unless_moved(engine.check_plan)", "        proposer_or_better(grant, engine.plan(ns, plan_id), ns)\n        return await off_loop(engine.check_plan"),
 ("moved_plan_run_open", APP, "        engine.check_moved(ns)\n        proposer_or_better(grant, engine.plan(ns, plan_id), ns)\n        return await off_loop(unless_moved(engine.run_plan)", "        proposer_or_better(grant, engine.plan(ns, plan_id), ns)\n        return await off_loop(engine.run_plan"),
 ("moved_plan_rollback_open", APP, "        engine.check_moved(ns)\n        sha = (await object_body(request, SMALL)).get(\"sha256\")\n        return await off_loop(unless_moved(engine.rollback_plan)", "        sha = (await object_body(request, SMALL)).get(\"sha256\")\n        return await off_loop(engine.rollback_plan"),
 ("moved_grant_open", APP, ('            allow(grant, ns, "admin")\n            engine.check_moved(ns)\n            check_principal(principal)', '            for node, _ in entries:\n                engine.check_moved(node)\n        else:'),
  ('            allow(grant, ns, "admin")\n            check_principal(principal)', '            for node, _ in entries:\n                pass\n        else:')),
 unchecked("moved_invite_open", '        allow(grant, ns, "admin")', '        check_rights(body.get("rights"))\n        check_maintain_reach(body["rights"], ns)\n        uses'),
 ("moved_invite_redeem_open", APP, "        engine.check_moved(row[0])   # before the invite is used, so the guest can use it at the store that holds the data\n", ""),
 unchecked("moved_connect_approve_open", "        human_admin(login, ns)", '        check_rights(body.get("rights"))\n        jkt = check_jkt(body.get("dpop_jkt"), "dpop_jkt")'),
 ("moved_connect_redeem_open", APP, "        engine.check_moved(row[0])   # before the code is used\n", ""),
 ("moved_set_needs_no_admin", APP, 'async def set_moved(request: Request):\n        ns, grant = access(request, "admin")', 'async def set_moved(request: Request):\n        ns, grant = access(request, "read")'),
 ("moved_clear_needs_no_admin", APP, 'async def clear_moved(request: Request):\n        ns, grant = access(request, "admin")', 'async def clear_moved(request: Request):\n        ns, grant = access(request, "read")'),
 ("moved_route_sends_cors", APP, " or bool(MOVED_PATH.match(path))", ""),
]
ELSEWHERE = MOVED_ROUTES + [
 ("secret_not_checked", APP, 'if config.human_secret and not secrets.compare_digest(', 'if False and not secrets.compare_digest('),
 ("no_refusal_to_start", APP, "    if could_be_forged(config):\n", "    if False:\n"),
 ("any_header_passes_the_start_check", APP, "return config.human_header != TAILNET_HEADER or not home", "return not home"),
 ("any_host_passes_the_start_check", APP, "return config.human_header != TAILNET_HEADER or not home", "return config.human_header != TAILNET_HEADER"),
 ("allowed_hosts_not_checked", APP, '{*config.hosts, config.public_host or "localhost"}', '{config.public_host or "localhost"}'),
 ("tailnet_suffix_loose", APP, 'name.endswith(".ts.net")', 'name.endswith("ts.net")'),
 ("tenant_sql_write_not_judged", APP, 'if engine.tenant_limit and needed != "read" and kind not in ("DELETE", "DROP"):', 'if False:'),
 ("tenant_sql_delete_judged", APP, 'if engine.tenant_limit and needed != "read" and kind not in ("DELETE", "DROP"):', 'if needed != "read":'),
 ("tenant_sql_delete_found_by_text", APP, 'kind not in ("DELETE", "DROP"):', 'not text.lstrip().upper().startswith(("DELETE", "DROP")):'),
 ("tenant_sql_turn_when_off", APP, 'if engine.tenant_limit and needed != "read"', 'if needed != "read"'),
 ("tenant_sql_count_on_the_loop", APP, "await off_loop(engine.check_tenant, ns)", "engine.check_tenant(ns)"),
 ("tenant_sql_read_judged", APP, 'if engine.tenant_limit and needed != "read" and kind not in ("DELETE", "DROP"):', 'if True:'),
 ("invite_from_collections_grant", APP, "        if collections:   # defense in depth: check_scope keeps a collections grant within read, insert and write today\n", "        if False:\n"),
 ("plan_route_trusts_header", APP, 'if signed_in(request) and "authorization" not in request.headers:', 'if request.headers.get(config.human_header) and "authorization" not in request.headers:'),
# Removing one layer alone changes nothing a client can do (measured 2026-11-04: those single mutants survive), because the other layer holds.
# Each mutant below removes a whole defence, and each must be caught.
 ("no_header_removed", CADDY, "\t\trequest_header -{$DS_HUMAN_HEADER}\n\t\trequest_header -X-DS-Proxy-Secret\n", ""),
 ("name_kept_and_secret_everywhere", CADDY, ("\t\trequest_header -{$DS_HUMAN_HEADER}\n", "\t\trequest_header @person_page X-DS-Proxy-Secret {$DS_HUMAN_SECRET}\n"), ("", "\t\trequest_header X-DS-Proxy-Secret {$DS_HUMAN_SECRET}\n")),
 ("invite_needs_login", CADDY, "\t\tnot query invite=*\n", ""),
 ("token_needs_login", CADDY, "\t\tnot header Authorization *\n", ""),
 ("preflight_needs_login", CADDY, "\t\tnot method OPTIONS\n", ""),
 ("connect_page_open", CADDY, "\t\tforward_auth @person_page {$LOGIN_SERVICE} {\n\t\t\turi /verify\n\t\t\tcopy_headers {$DS_HUMAN_HEADER}\n\t\t}\n", ""),
 ("plan_route_open", CADDY, "\t\tforward_auth @person_plan {$LOGIN_SERVICE} {\n\t\t\turi /verify\n\t\t\tcopy_headers {$DS_HUMAN_HEADER}\n\t\t}\n", ""),
 ("redeem_needs_login", CADDY, "\t\tpath /connect /connect/plans /connect/approve\n", "\t\tpath /connect*\n"),
]


TALLY = dict(caught=0, SURVIVED=0, STALE=0, INCONCLUSIVE=0)


def say(state, name, detail=""):
    TALLY[state] += 1
    print(f"{state:13}{name}" + (f": {detail}" if detail else ""))


def baseline_run(files, proxy_port):
    """The target files on unmutated code. True when they pass. A target that fails here cannot produce a catch."""
    env = {**os.environ, "PYTHONPATH": str(ROOT), "DS_PROXY_PORT_BASE": str(proxy_port), "DS_TEST_CADDYFILE": str(ROOT / CADDY)}
    try:
        r = run_limited(test_command([PY, "-m", "pytest", *files, "-q", "-rfE", "--no-header", "-p", "no:cacheprovider", "--tb=no"]), limit(900), cwd=ROOT, env=env)
    except TimedOut:
        return False
    return pytest_state(r.stdout, r.returncode)[0] == "SURVIVED"


def prepare(work, target, old, new, source):
    """Copy the package to work/utotepy and write the mutant into the copy: engine.py when target is None, app.py when target is APP,
    otherwise the Caddyfile at work/Caddyfile. Returns the path written. The copy shadows the install through PYTHONPATH=work."""
    shutil.copytree(ROOT / "servers/utotepy/utotepy", work / "utotepy", ignore=shutil.ignore_patterns("__pycache__"))
    if target is None:
        path = work / "utotepy/engine.py"
        path.write_text(source.replace(old, new))
        return path
    changed = source
    for o, n in zip(*((old, new) if isinstance(old, tuple) else ((old,), (new,)))):
        changed = changed.replace(o, n)
    (work / "Caddyfile").write_text((ROOT / CADDY).read_text())
    path = work / "utotepy" / pathlib.Path(target).name if target == APP else work / "Caddyfile"
    path.write_text(changed)
    return path


def job(item, proxy_port, baselines):
    """One mutant on its own copy. Returns (state, detail, how). Its target files run first, and the whole of daemontests after a miss, so a
    narrow target cannot invent a survivor. proxy_port: the first of three ports for servers/utotepy/daemontests/test_proxy.py, one set per worker.
    Raises TimedOut."""
    name, target, old, new, source = item
    with tempfile.TemporaryDirectory() as tmp:
        work = pathlib.Path(tmp)
        prepare(work, target, old, new, source)
        env = {**os.environ, "PYTHONPATH": str(work), "DS_PROXY_PORT_BASE": str(proxy_port)}
        if target is None:   # a mutant of engine.py: the whole suite sees it
            files = mutant_targets.DAEMON.get(name)
            narrow_files = [str(ROOT / f) for f in files] if files else None
        else:
            env["DS_TEST_CADDYFILE"] = str(work / "Caddyfile")
            narrow_files = [str(ROOT / "servers/utotepy/daemontests" / f) for f in (("test_signin.py", "test_tenant_limit.py", "test_moved.py", "test_invite_right.py") if target == APP else ("test_proxy.py",))]

        def suite(files):
            r = run_limited(test_command([PY, "-m", "pytest", *files, "-q", "-rfE", "--no-header", "-p", "no:cacheprovider", "--tb=no"]), limit(900), cwd=work, env=env)
            state, detail = pytest_state(r.stdout, r.returncode)   # a setup ERROR is not a catch, and nothing run is not a pass
            return ("INCONCLUSIVE" if state == "NO RUN" else state), detail, r
        narrow = (lambda: suite(narrow_files)) if narrow_files else None
        (state, detail, r), how = narrow_then_full(narrow, lambda: suite([str(ROOT / "servers/utotepy/daemontests")]),
                                                   narrow_ok=baselines.ok(narrow_files) if narrow_files else True)
        return state, detail, how, r


def main():
    wanted, part = sys.argv[1:], None
    if wanted[:1] == ["--part"]:
        k, n = map(int, wanted[1].split("/"))
        assert 1 <= k <= n, "--part K/N needs 1 <= K <= N"
        part, wanted = (k - 1, n), wanted[2:]
    engine = (ROOT / "servers/utotepy/utotepy/engine.py").read_text()
    items, bad = [], []
    for number, (name, old, new) in enumerate(MUTANTS):
        if name != "baseline_unchanged" and ((wanted and not any(w in name for w in wanted)) or (part and number % part[1] != part[0])):
            continue
        if engine.count(old) != 1:
            say("STALE", name, f"the text occurs {engine.count(old)} times")
            bad.append(name)
        else:
            items.append((name, None, old, new, engine))
    for number, (name, target, old, new) in enumerate(ELSEWHERE, len(MUTANTS)):
        if (wanted and not any(w in name for w in wanted)) or (part and number % part[1] != part[0]):
            continue
        source = (ROOT / target).read_text()
        if any(source.count(o) != 1 for o in (old if isinstance(old, tuple) else (old,))):
            say("STALE", name, "a text does not occur exactly once")
            bad.append(name)
        else:
            items.append((name, target, old, new, source))
    slots = queue.Queue()
    all_ports = ports(int(os.environ.get("DS_PROXY_PORT_BASE") or DEFAULT_PROXY_BASE), workers(4) + 1, stride=3)   # the last set is for the baselines
    for port in all_ports[:-1]:
        slots.put(port)
    baselines = Baselines(lambda files: baseline_run(list(files), all_ports[-1]))

    def one(item):
        port = slots.get()
        try:
            return item[0], job(item, port, baselines)
        except TimedOut as error:
            return item[0], error
        finally:
            slots.put(port)

    # The unchanged copy first and alone: if it fails, no other answer means anything.
    for item in [m for m in items if m[0] == "baseline_unchanged"]:
        name, got = one(item)
        if isinstance(got, TimedOut):
            say("INCONCLUSIVE", name, str(got))
            return 2
        if got[0] != "SURVIVED":   # the unchanged copy must pass: its tests ran and none failed
            print("BROKEN COPY:", got[3].stdout[-400:])
            return 2
        print("baseline  the unchanged copy passes")
    rest = [m for m in items if m[0] != "baseline_unchanged"]
    with ThreadPoolExecutor(workers(4)) as pool:
        results = list(pool.map(one, rest))
    for name, got in results:
        if isinstance(got, TimedOut):
            say("INCONCLUSIVE", name, str(got))
            bad.append(name)
        elif got[0] == "caught":
            say("caught", name, f"{got[1]} ({got[2]})")
        elif got[0] == "INCONCLUSIVE":
            say("INCONCLUSIVE", name, got[1])
            bad.append(name)
        else:
            say("SURVIVED", name)
            bad.append(name)
    if not any(TALLY.values()):   # no result is not a pass
        print("no mutant matched, so nothing was tested")
        return 2
    print(f"{TALLY['caught']} caught, {TALLY['SURVIVED']} survived, {TALLY['STALE']} stale, {TALLY['INCONCLUSIVE']} inconclusive" + (f". Not caught: {bad}" if bad else ""))
    return 1 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
