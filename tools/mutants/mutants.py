"""Does the suite notice a broken daemon? Each mutant breaks one promise and must make the suite fail.
A surviving mutant means a promise that no test protects. Usage: python tools/mutants/mutants.py [--part K/N] [name-part ...]
--part K/N runs the K-th of N interleaved parts of the list, so a full run can be N jobs.
A mutant is caught, SURVIVED, STALE (its text is gone) or INCONCLUSIVE (the suite hit its time limit, or no daemon answered). Only caught counts as a pass; LAYERED hides a SURVIVED mutant only.
A run takes MUTANT_JOBS+1 consecutive ports (default 14 workers, and one for the baselines) from MUTANT_PORT_BASE (default 19000): two jobs on one machine need bases at least that far apart, and none may touch 18790-18793 (the browser tests). A mutant whose daemon never answers is INCONCLUSIVE, a catch needs a FAILED test (not a setup ERROR), and a target file that fails on unmutated code is not trusted. See tools/mutants/mutant_support.py."""
import os, pathlib, shutil, signal, subprocess, sys, tempfile, time, urllib.request
import mutant_targets
from mutant_support import (Baselines, DEFAULT_CONFORMANCE_BASE, TimedOut, daemon_ready, limit, narrow_then_full, pytest_state, ports, run_limited,
                            tally, test_command, workers)

ROOT = pathlib.Path(__file__).resolve().parents[2]
PY = ROOT / ".venv/bin/python"
MUTANTS = [
 ("clear_name_any", "engine.py", "isinstance(f, str) and f and f.isascii() and not", "isinstance(f, str) and f and not"),
 ("clear_value_any", "engine.py", "elif not all(isinstance(value, str) for value in clear.values()):", "elif False:"),
 ("later_format_refused", "engine.py", "elif sealed[\"v\"] > 1:\n        return\n", "elif sealed[\"v\"] > 1:\n        problem = \"no\"\n"),
 ("later_format_skips_version", "engine.py", "elif meta.get(\"ver\") != version or type(meta.get(\"ver\")) is not int:", "elif sealed.get(\"v\") == 1 and (meta.get(\"ver\") != version or type(meta.get(\"ver\")) is not int):"),
 ("later_format_skips_clear", "engine.py", "elif set(clear) - set(spec.get(\"clear\", [])):", "elif sealed.get(\"v\") == 1 and set(clear) - set(spec.get(\"clear\", [])):"),
 ("format_v_any", "engine.py", "elif type(sealed.get(\"v\")) is not int or sealed[\"v\"] < 1:", "elif False:"),
 ("where_number_on_sealed", "engine.py", "if where is not None and is_sealed(spec) and not all(isinstance(v, str) for v in where.values()):", "if False:"),
 ("rollback_restores_sealed", "engine.py", "kept = {col for col, spec in manifest.get(\"needs\", {}).get(\"docs\", {}).items() if is_sealed(spec)}", "kept = set()"),
 ("rollback_names_nothing", "engine.py", "left.append(dict(collection=col, key=key))", "pass"),
 ("rollback_keeps_added_collection", "engine.py", "kept = {col for col, spec in manifest.get(\"needs\", {}).get(\"docs\", {}).items() if is_sealed(spec)}", "kept = {row[0] for row in self.all(\"SELECT DISTINCT collection FROM docs WHERE ns = ? AND body LIKE '%\\\"sealed\\\"%'\", [ns])}"),
 ("sealed_default_off", "engine.py", "    return spec.get(\"sealed\", True)\n", "    return spec.get(\"sealed\", False)\n"),
 ("envelope_unchecked", "engine.py", "check_envelope(spec, body, if_version + 1)", "pass"),
 ("where_reads_top_level", "engine.py", "if is_sealed(spec):\n                    decoded = decoded.get(\"clear\", {})", "if False:\n                    decoded = {}"),
 ("envelope_extra_top_level", "engine.py", "if extra:\n        problem = f\"field {extra[0]!r} would be readable: a body", "if False:\n        problem = f\"field {extra[0]!r} would be readable: a body"),
 ("envelope_clear_undeclared", "engine.py", "elif set(clear) - set(spec.get(\"clear\", [])):", "elif False:"),
 ("envelope_meta_extra", "engine.py", "elif set(meta) != {\"ver\", \"parents\"}:", "elif not {\"ver\", \"parents\"} <= set(meta):"),
 ("envelope_ver_unchecked", "engine.py", "elif meta.get(\"ver\") != version or type(meta.get(\"ver\")) is not int:", "elif False:"),
 ("envelope_parents_unchecked", "engine.py", "elif not isinstance(meta[\"parents\"], list) or not all(isinstance(p, str) for p in meta[\"parents\"]):", "elif False:"),
 ("sealed_version_optional", "engine.py", "if if_version is None and (sealed or insert_only):", "if False:"),
 ("sealed_patch_allowed", "engine.py", "if is_sealed(self.collection(info, col)):\n            raise ApiError(422, \"sealed_collection\", f\"the server cannot merge", "if False:\n            raise ApiError(422, \"sealed_collection\", f\"the server cannot merge"),
 ("sealed_zero_over_tombstone", "engine.py", "matches = row[\"version\"] == if_version if row else if_version == 0", "matches = (row[\"version\"] == if_version if row else if_version == 0) or (if_version == 0 and not live)"),
 ("insert_replaces", "engine.py", "if matches and not (insert_only and live):", "if matches:"),
 ("insert_conflict_shows_body", "engine.py", "dict(key=key, version=row[\"version\"]) if insert_only else \\\n", "\\\n"),
 ("envelope_extra_field_allowed", "engine.py", "    if extra:\n", "    if False:\n"),
 ("envelope_fields_unchecked", "engine.py", "elif not all(isinstance(sealed.get(f), str) and sealed[f] for f in (\"alg\", \"kid\", \"iv\", \"ct\")):", "elif False:"),
 ("sealed_where_any_field", "engine.py", "if where is not None and is_sealed(spec) and not set(where) <= set(spec.get(\"clear\", [])):", "if False:"),
 ("scope_ignored", "app.py", "scope = grant.get(\"collections\")\n        if scope is None:\n            return any(", "scope = None\n        if scope is None:\n            return any("),
 ("scope_outside_docs", "app.py", "scope.get(collection, [])", "(scope.get(collection) or grant[\"rights\"])"),
 ("sealing_can_flip", "engine.py", "if col in known and is_sealed(spec) != known[col]:", "if False:"),
 ("plan_writes_sealed", "engine.py", "if target is not None and is_sealed(target):", "if False and is_sealed(target):"),
 ("import_allows_plain_in_sealed", "engine.py", "if not deleted and is_sealed(spec):", "if False:"),
 ("sealed_schema_allowed", "engine.py", "if sealed and spec.get(\"json_schema\"):", "if False:"),
 ("scope_any_node", "app.py", "if not valid_ns(ns, 3):\n            raise ApiError(422, \"invalid\", \"a grant with collections", "if False:\n            raise ApiError(422, \"invalid\", \"a grant with collections"),
 ("scope_rights_disagree", "app.py", "if set().union(*collections.values()) != set(rights):", "if False:"),
 ("if_version_ignored", "engine.py", "        if if_version is None:\n            return\n        live =", "        return\n        live ="),
 ("delete_resets_version", "engine.py", "version = row[\"version\"] + 1\n        self.run(\"INSERT OR REPLACE INTO docs VALUES (?, ?, ?, ?, NULL", "version = 0\n        self.run(\"INSERT OR REPLACE INTO docs VALUES (?, ?, ?, ?, NULL"),
 ("patch_is_shallow", "engine.py", "out[name] = merge_patch(out.get(name), value)", "out[name] = value"),
 ("dot_segments_allowed", "engine.py", "or any(s in (\"\", \".\", \"..\") for s in segments):", ":"),
 ("coverage_by_string_prefix", "engine.py", "return want[:len(have)] == have", "return target.startswith(grant_ns)"),
 ("doc_limit_removed", "engine.py", "if len(encoded.encode()) > DOC_LIMIT:", "if False:"),
 ("where_with_since_allowed", "app.py", "            if since is not None:\n                raise ApiError(422, \"invalid\", \"where cannot", "            if False:\n                raise ApiError(422, \"invalid\", \"where cannot"),
 ("host_check_removed", "app.py", "if host not in config.hosts:", "if False:"),
 ("origin_check_removed", "app.py", "if origin == \"null\" or allowed == [] or (isinstance(allowed, list) and origin not in allowed):", "if False:"),
 ("null_origin_allowed", "app.py", "if origin == \"null\" or allowed == []", "if allowed == []"),
 ("first_use_never_binds", "app.py", "if allowed == \"first-use\" and bind:", "if False:"),
 ("cors_any_origin", "app.py", "if origin == \"null\" or sensitive(path):\n            return False", "return True"),
 ("rights_unchecked", "app.py", "if not holds(grant, ns, right, collection):", "if False:"),
 ("revoked_token_works", "app.py", "if grant[\"revoked\"]:", "if False:"),
 ("expired_token_works", "app.py", "if grant[\"expires\"] and expired(grant[\"expires\"]):", "if False:"),
 ("connect_trusts_network", "app.py", "login = human(request)", "login = request.headers.get(config.human_header) or 'conformance@example.com'"),
 ("connect_allows_cross_site", "app.py", "if site not in (None, \"same-origin\", \"none\"):", "if False:"),
 ("code_reusable", "app.py", "if not row or row[5] or expired(row[4]) or not engine.parent_live(row[9]):", "if not row or expired(row[4]) or not engine.parent_live(row[9]):"),
 ("code_any_origin", "app.py", "if origin != row[2]:", "if False:"),
 ("unsafe_return_allowed", "engine.py", "if parts.scheme == \"http\" and host == \"localhost\":", "if parts.scheme == \"http\":"),
 ("blob_served_inline", "app.py", "\"Content-Disposition\": \"attachment\", ", ""),
 ("invite_reusable", "app.py", "if not row or row[3] < 1 or", "if not row or"),
 ("import_trusts_paths", "engine.py", "name.startswith(\"/\") or any(s in (\"\", \".\", \"..\") for s in name.split(\"/\")):", "False:"),
 ("import_allows_links", "engine.py", "if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or member.sparse is not None or \\\n", "if "),
 ("return_allows_userinfo", "engine.py", "if not host or \"@\" in parts.netloc or", "if not host or"),
 ("return_allows_backslash", "engine.py", "\"\\\\\" in url or ", ""),
 ("remote_ref_allowed", "engine.py", "(not isinstance(value, str) or not value.startswith(\"#\"))", "False"),
 ("pattern_allowed", "engine.py", "if name in (\"$id\", \"id\", \"pattern\", \"patternProperties\", \"$anchor\", \"$dynamicAnchor\"):", "if False:"),
 ("migration_cycle_allowed", "engine.py", "or step[\"to\"] <= step[\"from\"]:", "or False:"),
 ("naive_expiry_allowed", "engine.py", "return stamp(parse_time(text).astimezone(timezone.utc))", "return text"),
 ("nan_accepted", "app.py", "json.loads(raw, parse_constant=refuse, parse_float=finite)", "json.loads(raw)"),
 ("surrogate_accepted", "app.py", "json.dumps(value, ensure_ascii=False).encode()\n", "pass\n"),
 ("json_body_unbounded", "app.py", "data = await object_body(request, JSON_BODY)\n        engine.check_moved(ns)   # again", "data = await object_body(request)\n        engine.check_moved(ns)   # again"),
 ("newline_in_path", "app.py", "if any(ord(c) < 32 or ord(c) == 127 for c in request.scope[\"path\"]):", "if False:"),
 ("sidecar_segment_allowed", "engine.py", "any(s.endswith(\".meta.json\") for s in key.split(\"/\"))", "key.endswith(\".meta.json\")"),
 ("key_length_unbounded", "engine.py", "if len(key.encode()) > 1024 or any(len(s.encode()) > 200 for s in segments):", "if False:"),
 ("foreign_origin_approves", "app.py", "if origin and urlsplit(origin).netloc != request.headers.get(\"host\"):", "if False:"),
 ("grants_send_cors", "app.py", "if not sensitive(path) and (getattr", "if (getattr"),
 ("cursor_unbounded", "app.py", "(not since.isdecimal() or int(since) >= MAX_INT)", "(not since.isdecimal())"),
 ("archive_needs_no_sidecar", "engine.py", "if not isinstance(meta, dict) or not isinstance(meta.get(\"content_type\"), str) or \\\n                    meta.get(\"sha256\") != hashlib.sha256(blobs[name]).hexdigest() or not isinstance(meta.get(\"updated_at\"), str):", "if False:"),
 ("invite_get_spends_it", "app.py", "        rights = html.escape(\", \".join(json.loads(row[1])))\n", "        rights = html.escape(\", \".join(json.loads(row[1])))\n        engine.run(\"UPDATE invites SET uses_left = 0 WHERE code_hash = ?\", [digest(code)])\n"),
 ("invite_return_unchecked", "app.py", "if target is not None and not safe_return(target):", "if False:"),
 ("invite_redeem_cross_site", "app.py", "        same_site_only(request)\n        body = await object_body(request, SMALL)\n        row = live_invite", "        body = await object_body(request, SMALL)\n        row = live_invite"),
 ("invite_page_unescaped", "app.py", "html.escape(safe_return(row[4]))", "row[4]"),
 ("csp_allows_inline", "app.py", "script-src 'nonce-{nonce}'", "script-src 'unsafe-inline'"),
 ("connect_manifest_any_origin", "app.py", "if manifest_url and safe_return(manifest_url) != origin:", "if False:"),
 ("revoked_page_gets_network_error", "engine.py", "revoked, collections, jkt, parent FROM grants\")]", "revoked, collections, jkt, parent FROM grants WHERE NOT revoked\")]"),
 ("dpop_jti_unchecked", "dpop.py", "if not replay.fresh(jti, now):", "if False:"),
 ("dpop_iat_unchecked", "dpop.py", " or abs(now - iat) > IAT_WINDOW:", ":"),
 ("dpop_jkt_not_compared", "dpop.py", "if jkt is not None and thumb != jkt:", "if False:"),
 ("dpop_bearer_on_bound", "app.py", "if grant[\"jkt\"] and not dpop:", "if False:"),
 ("revoked_first_use_admits_any", "app.py", "(grant[\"origins\"] == \"first-use\" and usable)", "grant[\"origins\"] == \"first-use\""),
 ("sql_ddl_for_writers", "sql.py", "if kind in WRITE:\n        return \"write\"", "if kind in WRITE or kind in DDL:\n        return \"write\""),
 ("sql_reads_read_write", "app.py", "read_only = not any(\"write\" in EXPANSION[r] for r in grant[\"rights\"])", "read_only = False"),
 ("sql_copy_allowed", "sql.py", "    if kind in READ:\n        return \"read\"", "    if kind == \"COPY\":\n        return \"admin\"\n    if kind in READ:\n        return \"read\""),
 ("sql_many_statements", "sql.py", "if len(parsed) != 1:", "if False:"),
 ("sql_external_on", "sql.py", "\"SET enable_external_access=false\", ", ""),
 ("sql_autoload_on", "sql.py", "\"SET autoload_known_extensions=false\", ", ""),
 ("sql_config_unlocked", "sql.py", "\"SET lock_configuration=true\"", "\"SET threads=2\""),
 ("sql_no_timeout", "sql.py", "timer = threading.Timer(timeout, con.interrupt)", "timer = threading.Timer(3600, con.interrupt)"),
 ("sql_no_row_cap", "sql.py", "cursor.fetchmany(ROW_CAP + 1)", "cursor.fetchall()"),
 ("sql_blocks_event_loop", "app.py", "return await asyncio.to_thread(fn, ns, *args)", "return fn(ns, *args)"),
 ("no_per_instance_queue", "app.py", "            async with entry[\"lock\"]:\n                return await", "            if True:\n                return await"),
 ("queue_unbounded", "app.py", "if entry[\"waiting\"] >= MAX_QUEUE:", "if False:"),
 ("parquet_any_statement", "app.py", "if kind != \"SELECT\":\n                raise ApiError(422, \"invalid_sql\", \"parquet", "if False:\n                raise ApiError(422, \"invalid_sql\", \"parquet"),
 ("parquet_scratch_kept", "sql.py", "            shutil.rmtree(place, ignore_errors=True)", "            pass"),
 ("agent_may_hold_admin", "app.py", "if principal[\"kind\"] == \"agent\" and \"admin\" in body[\"rights\"]:", "if False:"),
 ("mcp_admin_can_start", "mcp_server.py", "if \"admin\" in rights:\n        return \"the grant holds admin", "if False:\n        return \"the grant holds admin"),
 ("mcp_any_kind_can_start", "mcp_server.py", "if me.get(\"principal\", {}).get(\"kind\") != \"agent\":", "if False:"),
 ("mcp_no_coverage_check", "mcp_server.py", "if not rights:\n        return f\"the grant does not cover", "if False:\n        return f\"the grant does not cover"),
 ("mcp_coverage_by_string_prefix", "mcp_server.py", "return ns.split(\"/\")[:len(have)] == have", "return ns.startswith(grant_ns)"),
 ("mcp_no_data_marking", "mcp_server.py", "return json.dumps({\"notice\": NOTICE, **payload})", "return json.dumps(payload)"),
 ("mcp_invisible_text_passes", "mcp_server.py", "json.dumps({\"notice\": NOTICE, **payload})", "json.dumps({\"notice\": NOTICE, **payload}, ensure_ascii=False)"),
 ("mcp_store_content_in_instructions", "mcp_server.py", "MCPServer(\"datastore\", instructions=INSTRUCTIONS,", "MCPServer(\"datastore\", instructions=INSTRUCTIONS + str(me),"),
 ("mcp_keys_unguarded", "mcp_server.py", "if not name or name in (\".\", \"..\") or \"/\" in name or any(ord(c) < 32 or ord(c) == 127 for c in name):", "if False:"),
 ("mcp_keys_unencoded", "mcp_server.py", "return quote(name, safe=\"\")", "return name"),
 ("export_drops_sealing_record", "engine.py", "            add(tar, \"sealing.json\",", "            (lambda *a: None)(tar, \"sealing.json\","),
 ("mcp_blind_put", "mcp_server.py", "async def docs_put(collection: str, key: str, body: dict, if_version: int) -> str:", "async def docs_put(collection: str, key: str, body: dict, if_version: int | None = None) -> str:\n            if if_version is None:\n                return await call(\"PUT\", doc_url(collection, key), json=body)"),
 ("mcp_sealed_put_sent", "mcp_server.py", "url = doc_url(collection, key)\n            await refuse_unless_plain(collection, \"write\")\n            return await call(\"PUT\"", "url = doc_url(collection, key)\n            return await call(\"PUT\""),
 ("mcp_sealed_patch_sent", "mcp_server.py", "url = doc_url(collection, key)\n            await refuse_unless_plain(collection, \"write\")\n            return await call(\"PATCH\"", "url = doc_url(collection, key)\n            return await call(\"PATCH\""),
 ("mcp_sealed_where_sent", "mcp_server.py", "if where is not None:\n            await refuse_unless_plain(collection, \"filter\")", "if False:\n            await refuse_unless_plain(collection, \"filter\")"),
 ("mcp_absent_is_plain", "mcp_server.py", "return isinstance(spec, dict) and spec.get(\"sealed\") is False, None", "return spec is None or spec.get(\"sealed\") is False, None"),
 ("mcp_manifest_error_is_plain", "mcp_server.py", "return None, json.loads(str(error))[\"refused\"]", "return True, None"),
 ("mcp_sealed_body_unmarked", "mcp_server.py", "return encode({\"data\": data} if answer else {\"data\": data, \"sealed\": True, \"note\": SEALED_NOTE})", "return encode({\"data\": data})"),
 ("mcp_write_tools_for_all", "mcp_server.py", "if \"write\" in rights:", "if True:"),
 ("tombstone_refused_outside_manifest", "engine.py", "                if deleted:\n                    # A tombstone outlives", "                if False:\n                    # A tombstone outlives"),
 ("archive_live_doc_anywhere", "engine.py", "                if deleted:\n                    # A tombstone outlives", "                if True:\n                    # A tombstone outlives"),
 ("tombstone_enters_reserved", "engine.py", "if col.startswith(\"_\") or not SEGMENT.fullmatch(col.lower()):\n                        raise bad", "if False:\n                        raise bad"),
 ("tombstone_key_unchecked", "engine.py", "                    check_key(key)\n                else:\n                    spec =", "                else:\n                    spec ="),
 ("hint_wrong_token_says_send", "app.py", "            if token:\n                raise ApiError(401, \"unauthenticated\", \"this token is not valid\"", "            if False:\n                raise ApiError(401, \"unauthenticated\", \"this token is not valid\""),
 ("hint_ddl_asks_for_admin", "app.py", "if ddl else None)", "if False else None)"),
 ("hint_grants_empty_namespace", "app.py", "if not ns and grant[\"ns\"]:", "if False:"),
 ("hint_manifest_serve_beside", "app.py", "\"Pass an absolute URL, such as new URL('datastore.json', location.href).href.\"", "\"Serve datastore.json beside the app.\""),
 ("mcp_plan_tools_for_all", "mcp_server.py", "if \"maintain\" in rights:", "if True:"),
 ("mcp_plain_http_everywhere", "mcp_server.py", "(\"http://\" if re.fullmatch(r\"(localhost|127\\.0\\.0\\.1)(:\\d+)?\", host) else \"https://\")", "\"http://\""),
 ("mcp_localhost_by_prefix", "mcp_server.py", "re.fullmatch(r\"(localhost|127\\.0\\.0\\.1)(:\\d+)?\", host)", "host.startswith((\"localhost\", \"127.0.0.1\"))"),
 ("mcp_error_repeats_string", "mcp_server.py", "raise ValueError(\"DS_CONNECTION must be ds://<token>@<host>/<provider>/<app>/<instance>\")", "raise ValueError(f\"DS_CONNECTION must be ds://<token>@<host>/<provider>/<app>/<instance>, not {text}\")"),
 ("mcp_refusal_reads_as_success", "mcp_server.py", "raise refusal({\"status\": reply.status_code, **data, **extra})", "return encode({\"data\": data})"),
 ("mcp_follows_redirects", "mcp_server.py", "follow_redirects=False,", "follow_redirects=True,"),
 ("mcp_trusts_proxy_env", "mcp_server.py", "follow_redirects=False, trust_env=False)", "follow_redirects=False, trust_env=True)"),
 ("mcp_startup_trusts_proxy_env", "mcp_server.py", "timeout=30, trust_env=False)\n    except", "timeout=30, trust_env=True)\n    except"),
 ("init_not_atomic", "sql.py", "work = target.with_name(f\"sql.{uuid.uuid4().hex}.building\")\n        if from_current", "work = target\n        if False and from_current"),
 ("init_allows_any_statement", "sql.py", "if not (plan_allows(kind, statement) if plan else right_needed(kind, statement)):", "if False:"),
 ("init_ignores_tables", "sql.py", "if missing:\n            raise", "if False:\n            raise"),
 ("plan_runs_unapproved", "engine.py", "if plan[\"status\"] not in statuses:", "if False:"),
 ("plan_reruns", "engine.py", "if plan[\"status\"] in (\"done\", \"failed\", \"rolled_back\"):", "if False:"),
 ("plan_revokes_its_token", "engine.py", "self.audit(ns, who, \"plan.run\", plan[\"id\"])", "self.audit(ns, who, \"plan.run\", plan[\"id\"]); self.run(\"UPDATE grants SET revoked = TRUE WHERE id = ?\", [plan[\"proposer_grant\"]])"),
 ("plan_any_namespace", "engine.py", "FROM plans WHERE ns = ? AND id = ?\", [ns, plan_id])", "FROM plans WHERE id = ?\", [plan_id])"),
 ("plan_allows_copy", "engine.py", "if not plan_allows(kind, statement):", "if False:"),
 ("plan_any_maintainer_runs", "app.py", "if not grant.get(\"person\") and grant[\"id\"] != plan[\"proposer_grant\"] and \"admin\" not in grant[\"rights\"]:", "if False:"),
 ("plan_doc_ignores_version", "engine.py", "self._check_version(key, row, version)\n        if op == \"delete\":", "if op == \"delete\":"),
 ("plan_doc_unvalidated", "engine.py", "self.validate_body(new, col, body)\n        return self._write(ns, col, key, body, who, row, f\"doc.{op}\")", "return self._write(ns, col, key, body, who, row, f\"doc.{op}\")"),
 ("plan_doc_key_unchecked", "engine.py", "self.check_doc_key(spec, key)\n        live = row", "live = row"),
 ("plan_version_optional", "engine.py", "if type(version) is not int or not 0 <= version < MAX_INT:", "if False:"),
 ("plan_steps_unchecked", "engine.py", "if not isinstance(step, dict) or len([k for k in (\"sql\", \"doc\", \"kv\", \"blob\") if k in step]) != 1:", "if not isinstance(step, dict):"),
 ("plan_kv_any_capability", "engine.py", "if \"kv\" not in needs:", "if False:"),
 ("plan_blob_overwrites", "engine.py", "if present(target) or path.is_dir() or", "if False and"),
 ("plan_blob_any_type", "engine.py", "if spec.get(\"types\") and not any(fnmatch.fnmatch(meta[\"content_type\"], t) for t in spec[\"types\"]):", "if False:"),
 ("plan_no_manifest_check", "engine.py", "self._check_manifest_change(ns, info, new, gone, added)", "pass"),
 ("plan_hides_collection", "engine.py", "                if count:\n", "                if False:\n"),
 ("plan_old_docs_unchecked", "engine.py", "if spec != old_docs.get(col) or new[\"schemas\"].get(col) != old[\"schemas\"].get(col):", "if False:"),
 ("plan_hides_blobs", "engine.py", "if not any(key.startswith(prefix) for prefix in prefixes):", "if False:"),
 ("plan_hides_sql", "engine.py", "if \"sql\" in before and \"sql\" not in after:", "if False:"),
 ("plan_hides_kv", "engine.py", "if \"kv\" in before and \"kv\" not in after and self.kv_all(ns):", "if False:"),
 ("plan_tables_unchecked", "engine.py", "if manifest and needs.get(\"sql\", {}).get(\"tables\"):", "if False:"),
 ("plan_dry_run_commits", "engine.py", "if not commit:\n                    raise _DryRun()", "pass"),
 ("plan_failure_not_recorded", "engine.py", "self.run(\"UPDATE plans SET status = 'failed' WHERE id = ?\", [plan_id])", "pass"),
 ("plan_keeps_query_limit", "sql.py", "PLAN_TIMEOUT_SECONDS if plan else TIMEOUT_SECONDS", "TIMEOUT_SECONDS"),
 ("plan_loses_open_transaction", "sql.py", "if open_transaction:", "if False:"),
 ("plan_call_allowed", "sql.py", "return bool(re.fullmatch(r\"\\s*CHECKPOINT\\s*;?\\s*\", statement, re.I))", "return True"),
 ("plan_hides_changes", "engine.py", "changes = manifest_changes(info, manifest, schemas)", "pass"),
 ("plan_anyone_reads", "app.py", "            human_admin(login, ns)\n            return ns, {\"name\": login", "            return ns, {\"name\": login"),
 ("plan_person_any_site", "app.py", "            login = human(request)\n            human_admin(login, ns)\n            return ns, {\"name\": login", "            login = request.headers.get(config.human_header)\n            human_admin(login, ns)\n            return ns, {\"name\": login"),
 ("plan_page_unescaped_steps", "app.py", "steps = html.escape(json.dumps(plan[\"steps\"], indent=1, ensure_ascii=False))", "steps = json.dumps(plan[\"steps\"], indent=1, ensure_ascii=False)"),
 ("plan_page_unescaped_intent", "app.py", "<blockquote>{html.escape(plan['intent'])}</blockquote>", "<blockquote>{plan['intent']}</blockquote>"),
 ("plan_page_shows_all", "app.py", "if any(covers(node, p[\"ns\"]) for node in nodes)]", "]"),
 ("plan_page_trusts_token", "app.py", "        login = signed_in(request)\n        if not login:\n            return page(\"Sign in\", \"<p>You are not signed in. Open this page through the store's login.</p>\")\n        nodes =", "        login = request.headers.get(config.human_header) or config.human_admins[0][0]\n        nodes ="),
 ("maintain_any_node", "app.py", "and \"admin\" not in rights and not valid_ns(ns, 3):", "and False:"),
 ("rollback_for_maintain", "app.py", "ns, grant = token_or_person(request, \"admin\")", "ns, grant = token_or_person(request, \"maintain\")"),
 ("rollback_any_plan", "engine.py", "if self.latest_ran(ns) != plan[\"ran\"]:", "if False:"),
 ("rollback_twice", "engine.py", "if plan[\"status\"] == \"rolled_back\":", "if False:"),
 ("rollback_unfinished", "engine.py", "if plan[\"status\"] != \"done\":\n                raise ApiError(409, \"not_done\"", "if False:\n                raise ApiError(409, \"not_done\""),
 ("rollback_hash_unchecked", "engine.py", "if sha != plan[\"sha256\"]:\n                raise ApiError(409, \"plan_hash_mismatch\", \"this hash is not the plan's hash\", \"Read the plan again.\")", "if False:\n                pass"),
 ("rollback_keeps_docs", "engine.py", "self._write(ns, col, key, body, who, row, \"doc.restore\")", "pass"),
 ("rollback_keeps_new_docs", "engine.py", "                            self._delete(ns, col, key, row, who)\n                            changed += 1", "                            changed += 1"),
 ("rollback_keeps_kv", "engine.py", "self.run(\"DELETE FROM docs WHERE ns = ? AND collection = '_kv'\", [ns])\n                for key, value", "for key, value"),
 ("rollback_keeps_schema", "engine.py", "                self.run(\"UPDATE namespaces SET schema = ?, manifest = ?, schemas = ? WHERE ns = ?\",\n                         [manifest[\"schema\"], json.dumps(manifest), json.dumps(schemas), ns])", "                pass"),
 ("rollback_keeps_sql", "engine.py", "                if work:\n                    self.journal_swap(ns, work)\n                self.run(\"INSERT INTO blob_journal VALUES (?, ?)\", [ns, ops])\n            if work:\n                self.finish_swap(ns, work)", "                work = None\n                self.run(\"INSERT INTO blob_journal VALUES (?, ?)\", [ns, ops])\n            if work:\n                pass"),
 ("rollback_keeps_blobs", "engine.py", "            self.finish_blob_ops(ns, ops)\n        return dict(status=\"rolled_back\"", "        return dict(status=\"rolled_back\""),
 ("blob_journal_lost", "engine.py", "        for ns, ops in self.all(\"SELECT ns, ops FROM blob_journal\"):\n            self.finish_blob_ops(ns, ops)\n", ""),
 ("plan_ignores_schema", "engine.py", "if info[\"schema\"] != plan[\"base_schema\"]:", "if False:"),
 ("plan_hash_unchecked", "engine.py", "if sha != plan[\"sha256\"]:", "if False:"),
 ("plan_token_approves", "app.py", "login = human(request)\n        json_only(request)\n        ns = namespace_of(request)", "login = request.headers.get(config.human_header) or 'x'\n        json_only(request)\n        ns = namespace_of(request)"),
 ("plan_any_human_approves", "app.py", "        human_admin(login, ns)\n        engine.check_moved(ns)\n        sha =", "        engine.check_moved(ns)\n        sha ="),
 ("plan_no_snapshot", "engine.py", "snapshot.write_bytes(data)", "snapshot.write_bytes(b'')"),
 ("maintain_can_write", "engine.py", "\"maintain\": {\"read\", \"maintain\"}", "\"maintain\": {\"read\", \"write\", \"maintain\"}"),
 ("import_trusts_database", "sql.py", "self.guarded(con, lambda: con.execute(\"SELECT count(*) FROM duckdb_tables()\").fetchall())", "pass"),
 ("audit_misses_bind", "app.py", "engine.audit(node, {**grant, \"origin\": origin}, \"grant.bind\", grant[\"id\"])", "pass"),
 ("invite_right_unlimited", "app.py", "invite_limits(own, body[\"rights\"], uses, given, target, grant[\"origins\"], grant.get(\"collections\"))", "pass"),
 ("invite_right_reaches_below", "app.py", "if node == ns and \"invite\" in held), None)", "if covers(node, ns) and \"invite\" in held), None)"),
 ("invite_cors_for_any_caller", "app.py", "            request.state.cors_origin = None   # the carried ruling: only a grant that may mint invites gets a readable reply\n            request.state.cors_decided = True   # so another grant that lists this origin does not make the reply readable\n", "            pass\n"),
 ("audit_logs_nothing","engine.py", "self.run(\"INSERT INTO audit VALUES", "pass; (\"INSERT INTO audit VALUES"),
 ("dry_run_binds_origin", "app.py", "if allowed == \"first-use\" and bind:", "if allowed == \"first-use\":"),
 ("schema_without_read", "app.py", "        if \"schema\" in rights and not reads(rights):\n            raise ApiError(422", "        if False:\n            raise ApiError(422"),
 ("schema_scope_bearer", "app.py", "elif \"schema\" in rights and not body_jkt:", "elif False:"),
 ("schema_change_unaudited", "engine.py", "if narrow:   # a device's manifest change shows in /audit", "if False:   # a device's manifest change shows in /audit"),
 ("manifest_null_key_ignored", "engine.py", "if (key in old) != (key in new) or old.get(key) != new.get(key):", "if old.get(key) != new.get(key):"),
 ("dry_run_unlisted", "app.py", "\"dry_run_supported\": True", "\"dry_run_supported\": False"),
 ("schema_right_runs_sql", "engine.py", "        shown += [dict(op=\"sql\", file=p) for p, _ in batches]\n        if narrow:\n            check_narrow(shown)\n", "        shown += [dict(op=\"sql\", file=p) for p, _ in batches]\n"),
 # The OAuth checks (CONTRACT §12): each removes one.
 ("oauth_pkce_unchecked", "app.py", "elif not oauth.pkce_ok(verifier, row[7]):", "elif False:"),
 ("oauth_failed_pkce_spends_code", "app.py", "elif not oauth.pkce_ok(verifier, row[7]):\n            raise invalid_grant(", "elif not oauth.pkce_ok(verifier, row[7]):\n            engine.run(\"UPDATE codes SET used = TRUE WHERE code_hash = ?\", [digest(code)])\n            raise invalid_grant("),
 ("refresh_without_proof", "app.py", "        if not request.headers.getlist(\"dpop\"):\n            raise dpop_required()\n        try:\n            proof_key(request, None, grant[\"jkt\"])", "        try:\n            pass"),
 ("refresh_reuse_not_revoked", "app.py", "engine.revoke_reused(grant, origin)   # committed before the refusal, so the revocation stands", "pass"),
 ("device_without_proof", "app.py", "        if not request.headers.getlist(\"dpop\"):\n            raise dpop_required()\n        try:\n            key = proof_key(request, None, jkt)\n        except ProofError as error:\n            raise dpop_invalid(error.check)\n        if not key or (jkt and key != jkt):   # fail closed: the grant is always bound, and only to the request's key\n            raise dpop_invalid(\"key\")\n", "        key = jkt or \"A\" * 43\n"),
 ("scope_partial_grant", "app.py", "            raise ApiError(400, \"invalid_scope\", why, \"Change or remove that item. No grant was made.\")\n        return entries", "            scope_entries.dropped = getattr(scope_entries, \"dropped\", []) + [(ns, rights)]\n        dropped, scope_entries.dropped = getattr(scope_entries, \"dropped\", []), []\n        return [e for e in entries if e not in dropped]"),
 # A grant that an invite made ends with its parent (CONTRACT §6 invite). The four places that read a parent.
 ("parent_authenticate", "app.py", "if not engine.parent_live(grant[\"parent\"]):   # §6 invite", "if False:   # §6 invite"),
 ("parent_refresh", "app.py", " or not engine.parent_live(grant[\"parent\"]):\n            raise invalid_grant(", ":\n            raise invalid_grant("),
 ("parent_invite_redeem", "app.py", " or expired(row[2]) or not engine.parent_live(row[5]):", " or expired(row[2]):"),
 ("parent_code_redeem", "app.py", " or expired(row[4]) or not engine.parent_live(row[9]):", " or expired(row[4]):"),
 ("schema_right_any_change", "engine.py", "        if step[\"op\"] == \"add_collection\":\n            continue\n", "        if True:\n            continue\n"),
]

# Breaking one of these leaves the client's view unchanged, because a second barrier still refuses. Each is checked by
# reading, and its survival is expected. A mutant here that gets caught is fine too.
LAYERED = {
    "blob_journal_lost": "only a restart can show this, so spec/conformance/durability.py checks it",
    "sql_autoload_on": "external access off blocks loading first",
    "sql_config_unlocked": "the statement allowlist refuses SET first",
    "sql_no_row_cap": "the reply is still cut to the cap, so only memory use changes, and the 256 MB limit bounds that",
    "parquet_any_statement": "the read-only connection refuses the write, so the status is the same",
    "parquet_scratch_kept": "each request gets a new directory, so nothing stays readable. spec/conformance/durability.py checks the disk",
    "import_trusts_database": "opening a fake file already fails, before this query",
}


def start(work, port):
    """A daemon from the copy in `work`, on its own port. Returns (daemon, env), or (None, env) when it never answered."""
    env = {**os.environ, "DS_DATA_DIR": str(work / "data"), "DS_ROOT_TOKEN": "root-for-tests", "DS_PORT": str(port),
           "DS_HUMAN_ADMINS": "conformance@example.com=conf", "DS_BASE_URL": f"http://127.0.0.1:{port}", "DS_PROVIDER": "conf",
           "PYTHONPATH": str(work), "PYTHONDONTWRITEBYTECODE": "1"}
    if daemon_up(port):   # another process holds the port: its answers would stand in for ours
        return None, env
    daemon = subprocess.Popen([PY, "-m", "utotepy"], cwd=work, env=env, stderr=subprocess.DEVNULL)
    if not daemon_ready(daemon, f"http://127.0.0.1:{port}/whoami", seconds=60):
        daemon.send_signal(signal.SIGKILL)
        return None, env
    return daemon, env


def daemon_up(port):
    try:
        urllib.request.urlopen(f"http://127.0.0.1:{port}/whoami", timeout=1)
        return True
    except urllib.error.HTTPError:
        return True
    except OSError:
        return False


def pytest_run(paths, work, env, mcp=False):
    result = run_limited(test_command([PY, "-m", "pytest", *paths, "-q", "-x", "-rfE", "--no-header", "-p", "no:cacheprovider", "--tb=no"]),
                         limit(1200), cwd=work if mcp else ROOT, env=env)
    return pytest_state(result.stdout, result.returncode)


def baseline(files, port):
    """The target files on unmutated code, with their own daemon. True when they pass. A target that fails here cannot produce a catch."""
    work = pathlib.Path(tempfile.mkdtemp())
    daemon = None
    try:
        shutil.copytree(ROOT / "servers/utotepy/utotepy", work / "utotepy")
        daemon, env = start(work, port)
        if daemon is None:
            return False
        try:
            return pytest_run(list(files), work, env)[0] == "SURVIVED"
        except TimedOut:
            return False
    finally:
        if daemon is not None:
            daemon.send_signal(signal.SIGKILL)
        shutil.rmtree(work, ignore_errors=True)


def run(name, filename, old, new, port, baselines):
    work = pathlib.Path(tempfile.mkdtemp())
    shutil.copytree(ROOT / "servers/utotepy/utotepy", work / "utotepy")
    path = work / "utotepy" / filename
    text = path.read_text()
    if text.count(old) < 1:
        shutil.rmtree(work, ignore_errors=True)
        return name, "STALE", "the text to break is no longer in the file"
    path.write_text(text.replace(old, new, 1))
    daemon, env = start(work, port)
    try:
        if daemon is None:   # no daemon, so every test would fail: that is no evidence about the mutant
            return name, "INCONCLUSIVE", f"no daemon of its own answered on port {port}"
        # The MCP tests start the server from the working directory, so they run from the mutated copy.
        mcp = filename == "mcp_server.py"
        suite = lambda paths: pytest_run(paths, work, env, mcp)
        # The test file that should catch it first, and the whole suite only after a miss, so a narrow target cannot invent a survivor.
        files = None if mcp or name not in mutant_targets.CONFORMANCE else [str(ROOT / f) for f in mutant_targets.CONFORMANCE[name]]
        narrow = (lambda: suite(files)) if files else None
        (state, detail), how = narrow_then_full(narrow, lambda: suite([str(ROOT / ("servers/utotepy/mcptests" if mcp else "spec/conformance"))]), narrow_ok=baselines.ok(files) if files else True)
        return name, state, f"{detail} ({how})"
    except TimedOut as error:   # no signal: a hung suite may be the mutant's doing or a slow machine, and the run cannot tell which
        return name, "INCONCLUSIVE", str(error)
    finally:
        if daemon is not None:
            daemon.send_signal(signal.SIGKILL)
        shutil.rmtree(work, ignore_errors=True)


import queue
from concurrent.futures import ThreadPoolExecutor
args, part = sys.argv[1:], None
if args[:1] == ["--part"]:
    k, n = map(int, args[1].split("/"))
    assert 1 <= k <= n, "--part K/N needs 1 <= K <= N"
    part, args = (k - 1, n), args[2:]
chosen = [m for i, m in enumerate(MUTANTS) if (not part or i % part[1] == part[0]) and (not args or any(a in m[0] for a in args))]
if not chosen:   # no result is not a pass
    sys.exit("no mutant matched, so nothing was tested")
WORKERS = workers(14)   # MUTANT_JOBS: 14 conformance suites on a few cores time out their own fixtures (measured), so a job with 4 cores sets 4
all_ports = ports(int(os.environ.get("MUTANT_PORT_BASE") or DEFAULT_CONFORMANCE_BASE), WORKERS + 1)   # the last one is for the baselines
slots = queue.Queue()
for port in all_ports[:WORKERS]:
    slots.put(port)
baselines = Baselines(lambda files: baseline(files, all_ports[WORKERS]))   # Baselines runs one at a time, so one port is enough


def one(mutant):
    port = slots.get()
    try:
        return run(*mutant, port, baselines)
    finally:
        slots.put(port)


with ThreadPoolExecutor(WORKERS) as pool:
    results = list(pool.map(one, chosen))
for name, state, detail in results:
    if state == "SURVIVED" and name in LAYERED:
        state, detail = "layered", LAYERED[name]
    print(f"{state:10} {name:28} {detail}")
summary = tally(results, LAYERED)
print(f"{summary['caught']} caught, {summary['layered']} layered, {summary['SURVIVED']} survived, {summary['STALE']} stale, {summary['INCONCLUSIVE']} inconclusive, of {len(results)}")
sys.exit(1 if summary["failing"] else 0)
