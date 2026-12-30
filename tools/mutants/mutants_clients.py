"""The same question as mutants.py, for the code that runs outside the daemon: the adapter, the unlock layer and the extension.
One at a time, because the browser tests use fixed ports. Usage: .venv/bin/python tools/mutants/mutants_clients.py [name-part ...]
Each node-suite mutant runs its target files (tools/mutants/mutant_targets.py) first, and the whole suite after a miss. MUTANT_JOBS (default 4) run at once.
A mutant is caught, SURVIVED, STALE (its text is gone) or INCONCLUSIVE (the run hit its time limit). Only caught is a pass.
A run takes MUTANT_JOBS+1 consecutive ports from DS_ADAPTER_PORT (default 18700; the last one is for the baselines), and none may touch 18790-18793. The browser mutants (unlock_device_*, ext_*) use those e2e/ ports, so they run one at a time, and one job of them per machine.
Every target (node files, or the e2e file of the browser lane) is run once on unmutated code, and a target that fails there cannot produce a catch. After a miss, the whole node suite or the whole of e2e/ runs."""
import os, pathlib, shutil, subprocess, sys, tempfile
import queue
from concurrent.futures import ThreadPoolExecutor
import mutant_targets
from adapter_mutants import judge
from mutant_support import (Baselines, DEFAULT_ADAPTER_BASE, TimedOut, limit, narrow_then_full, ports, pytest_state, run_limited, test_command,
                            workers)

ROOT = pathlib.Path(__file__).resolve().parents[2]
PY = ROOT / ".venv/bin/python"
ADAPTER = [
 ("adapter_dot_segments", "if (!part || part === '.' || part === '..' || part.includes('/') ||", "if (!part ||"),
 ("adapter_empty_segments", "if (!part || part === '.'", "if (part === '.'"),
 ("adapter_collection_unchecked", "url = key => S.nsPath(`/docs/${segment(col)}/${path(key)}`)", "url = key => S.nsPath(`/docs/${col}/${path(key)}`)"),
 ("adapter_proof_without_ath", "  if (token !== undefined) payload.ath = await sha256(token);\n", ""),
 ("adapter_htu_keeps_query", "htu: u.origin + u.pathname", "htu: u.href"),
 ("adapter_key_extractable", "{ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']", "{ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']"),
 ("adapter_signs_with_transport", "this.key = transport ? undefined : key;", "this.key = key;"),
 ("adapter_no_pkce", "pkce = verifier ? { code_verifier: verifier } : {}", "pkce = {}"),
 ("adapter_subscribe_marks_merged_write", "if (held !== undefined && r.version === held + 1) S.written.set", "S.written.set"),
 ("adapter_subscribe_marks_blind_patch", "if (held !== undefined && r.version === held + 1) S.written.set", "if (held === undefined || r.version === held + 1) S.written.set"),
 ("adapter_sealed_subscribe_marks_merged_write", "sealedWrite(key, next, state.version, held !== undefined && state.version === held)", "sealedWrite(key, next, state.version, true)"),
 ("adapter_sealed_subscribe_marks_fresh_read", "sealedWrite(key, next, state.version, held !== undefined && state.version === held)", "sealedWrite(key, next, state.version, held === undefined || state.version === held)"),
 ("adapter_discovery_no_timeout", "setTimeout(() => done(null), REFRESH_WAIT_MS)", "setTimeout(() => {}, REFRESH_WAIT_MS)"),
 ("adapter_discovery_timeout_takes_alias", "setTimeout(() => done(null), REFRESH_WAIT_MS)", "setTimeout(() => done(false), REFRESH_WAIT_MS)"),
 ("adapter_discovery_any_error_is_older", "if (r.status === 404) return false;", "if (!r.ok) return false;"),
 ("adapter_discovery_unreadable_is_older", "e instanceof TypeError && e.status === undefined ? false : null", "false"),
 ("pin_ignores_plain_flip", "if (theirs && (theirs.sealed !== false) !== sealed) {", "if (false) {"),
 ("pin_ignores_rollback", "if (schema < floor) {", "if (false) {"),
 ("pin_floor_not_kept_in_memory", "const floor = this.schemaSeen = Math.max(this.schemaSeen, stored)", "const floor = stored"),
 ("pin_floor_forgotten_on_mismatch", "const floor = this.schemaSeen = Math.max(this.schemaSeen, stored)", "const floor = Math.max(this.schemaSeen, stored)"),
 ("pin_invalid_schema_passes", "typeof schema !== 'number' || !Number.isFinite(schema) ||", "false ||"),
 ("pin_invalid_docs_passes", " || !served?.needs?.docs || typeof served.needs.docs !== 'object') {", ") {"),
 ("pin_no_recheck_when_unchecked", "if (this.unchecked && !url.endsWith('/manifest'))", "if (false)"),
 ("pin_clears_block_before_check", "this.pinned = pinned; this.keyed = true;", "this.pinned = pinned; this.keyed = true; this.blocked.clear();"),
 ("invalid_manifest_not_sticky", "this.blocked.set('*', e); this.unchecked = true; throw e;   // stands until", "this.unchecked = true; throw e;   // stands until"),
 ("pin_failed_read_counts_as_checked", "this.unchecked = true; return { checked: false,", "return { checked: false,"),
 ("adapter_refresh_token_in_localstorage", "      storage()?.setItem(key, cs);\n      redeemed = { cs, key: keyPair, kept };", "      keep('ds-refresh', refresh);\n      storage()?.setItem(key, cs);\n      redeemed = { cs, key: keyPair, kept };"),
]
UNLOCK = [
 ("unlock_setup_no_pin_check", "  if (app.pinned) app.pinAgrees(Object.keys(collections), plain);   // before any write", "  //"),
 ("unlock_unlock_no_pin_check", "  if (app.pinned) app.pinAgrees(Object.keys(collections), plain);   // before a person", "  //"),
 ("unlock_store_copy_first", "  for (const [name, spec] of Object.entries(collections)) {\n    const raw", "  await create(store, personKey(account), storeSeal(unlockKey, account), { v: 1, private: await crypto.subtle.exportKey('jwk', person.privateKey), vault, pub: toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', person.publicKey))) });\n  for (const [name, spec] of Object.entries(collections)) {\n    const raw"),
 ("unlock_if_version_dropped", "{ 'If-Version': String(version) }", "{}"),
 ("unlock_no_keyring_after_ui", "  await needKeyring(ks);   // before ui: a person is never asked for a secret that cannot be used\n", ""),
 ("unlock_device_copy_to_store", "  await idb('readwrite', os => os.put({ ...entry,", "  await store.req('POST', store.nsPath('/device-leak'), { body: { wrapped: toBase64(new Uint8Array(wrapped)) } }).catch(() => {});\n  await idb('readwrite', os => os.put({ ...entry,"),
 ("unlock_device_fallback_deletes", "      reason = 'passkey_failed';\n", "      reason = 'passkey_failed'; await forgetDevice(app);\n"),
 ("unlock_wrap_tag_unchecked", "if (!genuine) throw", "if (false) throw"),
 ("unlock_floor_ignored", "if (got < seen) throw rollback(label, got, seen);", "if (false) throw rollback(label, got, seen);"),
 ("unlock_get_before_input_check", "  const { account } = checkInput(asked.account, asked.password, asked.secretKey);   // before the request: a typo is reported as a typo, not as an unknown account\n", "  const account = asked.account;\n"),
 ("unlock_setup_writes_before_account_check", "  try { await ks.req('GET', docUrl(ks, personKey(account))); throw accountExists(); } catch (e) { if (!missingItem(e)) throw e; }", ""),
# B1 (2026-11-11): the unlock layer's exported list stays complete and frozen.
 ("unlock_errors_drops_no_wrap", "'no_wrap', 'orphan_wrap'", "'orphan_wrap'"),
 ("unlock_errors_not_frozen", "export const UNLOCK_ERRORS = Object.freeze([", "export const UNLOCK_ERRORS = (["),
]
V2 = [   # accounts in the ring form (0.15.0): (name, file, old, new). Their targets name the tests by title too, because three of the files take 6 to 40 minutes.
 ("v2_older_form_is_default", "unlock.js", "now: Date.now, format: 2,", "now: Date.now, format: 1,"),
 # rekey: the ring is on the store before the commit, the person has the kit, and what is deleted was collected and is on `todo`
 ("v2_commit_does_not_wait_for_ring", "unlock.js", "  await createRing(ks, account, v2, data);\n  stopAfter('ring');", "  createRing(ks, account, v2, data).catch(() => {});\n  stopAfter('ring');"),
 ("v2_commit_without_kit", "unlock.js", "    if (kept) try {\n      await needSameHouse", "    try {\n      await needSameHouse"),
 ("v2_old_ring_deleted_first", "unlock.js", "    for (const d of wraps.filter(kept)) if (!await deleteAt(d)) changed = true;\n    if (moved && !await deleteMoved(me, data, moved, kept)) changed = true;\n    if (!changed) for (const d of rings.filter(kept)) if (!await deleteAt(d)) changed = true;\n", "    for (const d of [...rings, ...wraps].filter(kept)) if (!await deleteAt(d)) changed = true;\n    if (moved && !await deleteMoved(me, data, moved, kept)) changed = true;\n"),
 ("v2_deletes_though_ring_refused", "unlock.js", "    return missing.some(k => holdsKey(now, k)) ? now : null;\n  });", "    return missing.some(k => holdsKey(now, k)) ? now : null;\n  }).catch(() => {});"),
 ("v2_cleanup_deletes_what_is_live", "unlock.js", "for (const t of data.todo) if (isLeftover", "for (const t of [...data.todo, ...await madeByOldKeys(me)]) if (isLeftover"),
 ("v2_todo_drops_a_hidden_ring", "unlock.js", " : data.todo.find(t => t?.key === key)", " : undefined"),
 ("v2_todo_without_old_grants", "unlock.js", "const todo = [...data.todo.filter(t => !docs.some(d => d.key === t?.key)), ...docs];", "const todo = data.todo;"),
 # floors
 ("v2_replaced_generation_not_marked", "unlock.js", "    if (old && old.gen !== v2.gen) raiseFloor(ks, replacedFloor(account, old.gen), 1);\n", ""),
 ("v2_link_floor_ignored", "unlock.js", "  if (found.version < floors.person) throw linkRollback(copyFloor(account), found.version, floors.person);\n", ""),
 ("v2_roster_floor_ignored", "household.js", "if (data.n < atLeast)", "if (false)"),
 # a household: confirmShared, split, stays and alone, and the grant's second secret
 ("v2_confirm_shared_answer_ignored", "unlock.js", "if (!answer.includes(name)) {", "if (false) {"),
 ("v2_confirm_shared_not_asked", "unlock.js", "  if (typeof confirmShared !== 'function') throw bad(", "  if (typeof confirmShared !== 'function') return; if (false) throw bad("),
 ("v2_no_split_after_a_mark", "unlock.js", "marked && old.house && Object.hasOwn(old.house.newest, name) ? splitOff(entry) : withNewKey(entry)", "withNewKey(entry)"),
 ("v2_no_split_when_unnamed", "unlock.js", "data.keys[name] = splitOff(entry);", "data.keys[name] = withNewKey(entry);"),
 ("v2_restart_sets_no_stays", "unlock.js", "shared: true, stays: gen };", "shared: true };"),
 ("v2_alone_not_sealed_again", "unlock.js", "stays !== undefined && !alone.includes(kid)", "stays !== undefined"),
 ("v2_grant_without_roster_key", "household.js", "await grantPsk(fromBase64(roster.key), account), {", "new Uint8Array(32), {"),
 # pairing: the code that the person compared, the time limits, the secret of the link
 ("v2_pairing_code_not_compared", "unlock.js", "seen.version !== version || await pairCode(seen.pub) !== code", "seen.version !== version"),
 ("v2_pairing_changed_before_write", "unlock.js", "  if (request?.version !== version || request.pub !== seen.pub) throw moved();\n", ""),
 ("v2_pairing_link_has_no_end", "pairing.js", "  if (now > data.until) throw", "  if (false) throw"),
 ("v2_pairing_secret_has_no_end", "pairing.js", "  if (now > entry.until) {", "  if (false) {"),
 ("v2_pairing_life_of_an_hour", "unlock.js", "const PAIR = '_pair', PAIR_LIFE = 15 *", "const PAIR = '_pair', PAIR_LIFE = 60 *"),
 ("v2_pairing_secret_not_mixed", "unlock.js", "mixedKey(bits, s, {", "mixedKey(bits, new Uint8Array(32), {"),
 # the live person copy, before a call that would act for keys that were replaced
 ("v2_check_ignores_replaced_mark", "unlock.js", "    if (isReplaced(me.ring.ks, me.account, me.v2?.gen)) throw lock(store, me);\n", ""),
 ("v2_pack_on_replaced_keys", "unlock.js", "  needUnreplaced(me);   // somebody can write the old person copy back, and its published key is then the one that this tab holds\n", ""),
 ("v2_restart_on_replaced_keys", "unlock.js", "    await presentCopy(me);   // a phone on replaced keys must not change the household\n    let last", "    let last"),
 ("v2_add_collections_on_replaced_keys", "unlock.js", "  if (me.house) await presentCopy(me); else await needInForce(me);   // as in share", "  // as in share"),
 # an owner of the older form and a new member: each refusal names rekey as the way out
 ("v2_start_pairing_hint_without_rekey", "unlock.js", "needPairing(store, 'startPairing', kind === 'member' ?", "needPairing(store, 'startPairing', kind === 'nobody' ?"),
 ("v2_start_pairing_hint_for_a_device_too", "unlock.js", "needPairing(store, 'startPairing', kind === 'member' ?", "needPairing(store, 'startPairing', kind ?"),
 ("v2_accept_grants_hint_without_rekey", "unlock.js", "needV1(store, 'acceptGrants', MEMBER_BY_CODE)", "needV1(store, 'acceptGrants')"),
 ("v2_share_hint_without_rekey", "unlock.js", "Join it first with its join code and grant. If it is a new account, which has no join code, this account of the older form runs rekey first, and then shows it a pairing code with startPairing.", "Join it first with its join code and grant."),
]
SHIM = [   # clients/utote.js/firestore-shim.js, an add-on since 0.4.0 (B4)
 ("shim_drops_options", "set: (body, options) => d.set(key, body, options),", "set: body => d.set(key, body),"),
 ("shim_no_cached", "    cached: key => store.docs(collection(key)).cached(key),\n", ""),
 ("shim_cached_wrong_collection", "cached: key => store.docs(collection(key))", "cached: key => store.docs('checks')"),
 ("shim_cached_wrong_key", ".cached(key),", ".cached(collection(key)),"),
 ("shim_snapshot_drops_change", "(e ? err && err(e) : cb(s))", "(e ? err && err(e) : undefined)"),
]
SQL = [   # clients/utote.js/addons/sql-server.js, an add-on since 0.7.0 (B8)
 ("sql_query_drops_params", "{ body: { statement, params } });", "{ body: { statement, params: [] } });"),
 ("sql_parquet_drops_format", ", format: 'parquet' } })", " } })"),
 ("sql_table_drops_suffix", "}.parquet`))", "}`))"),
 ("sql_falls_back", "{ body: { statement, params } });", "{ body: { statement, params } }).catch(e => { if (e.code === 'capability_not_declared') return { columns: [], rows: [], row_count: 0, truncated: false }; throw e; });"),
]
EXTENSION = [
 ("ext_unsafe_keys_sent", "content.js", "key.length > 0 && !/[\\u0000-\\u001f\\u007f]/.test(key) && key.split('/').every(s => s && s !== '.' && s !== '..')", "true"),
 ("ext_adapter_keys_read", "content.js", "if (!adapterKey(k) && !connectionValue(v)) out[k] = v;", "if (!connectionValue(v)) out[k] = v;"),
 ("ext_connection_values_read", "content.js", "if (!adapterKey(k) && !connectionValue(v)) out[k] = v;", "if (!adapterKey(k)) out[k] = v;"),
 ("ext_connection_values_merged", "content.js", "      if ([localStorage.getItem(key), r, b].some(connectionValue)) continue;", ""),
 ("ext_adapter_keys_merged", "content.js", "      if (adapterKey(key)) continue;\n", ""),
 ("ext_adapter_dash_keys", "content.js", "key === 'ds' || key.startsWith('ds-') || key.startsWith('ds:')", "key === 'ds' || key.startsWith('ds:')"),
 ("ext_unsafe_keys_written", "content.js", "if (!safeKey(key)) { unsyncable[key] = 'unsafe key'; continue; }", "if (false) { unsyncable[key] = 'unsafe key'; continue; }"),
 ("ext_state_unchecked", "background.js", "return pending && pending.state === message.state ? pending : null;", "return { host: 'localhost:18790', state: message.state };"),
 ("ext_any_origin_gets_a_token", "background.js", "connection: (_, sender) => load(`conn:${sender.origin}`),", "connection: async () => Object.entries(await chrome.storage.local.get(null)).find(([k]) => k.startsWith('conn:'))?.[1],"),
 ("ext_token_reaches_the_page", "content.js", "connection = await ask({ type: 'connection' });", "connection = await ask({ type: 'connection' }); if (connection) document.documentElement.dataset.c = connection.token;"),
 ("ext_requests_on_any_site", "content.js", "    if (connection) {\n      await sync({ first: redeemed, boot: true });", "    fetch('http://localhost:18790/whoami').catch(() => {});\n    if (connection) {\n      await sync({ first: redeemed, boot: true });"),
 ("ext_device_wins_at_first_connection", "content.js", "? first || l === b : l === b", "? l === b : l === b"),
 ("ext_never_pulls", "content.js", "if (remoteWins || (first && l === undefined)) {", "if (false) {"),
 ("ext_disconnect_keeps_token", "background.js", "await chrome.storage.local.remove([`conn:${origin}`, `base:${origin}`, `status:${origin}`, `pending:${origin}`]);", ""),
 ("ext_ignores_revocation", "content.js", "if (reply.status === 401 || reply.status === 403) return stop('refused', (await reply.json()).message);", "if (reply.status === 401 || reply.status === 403) return;"),
 ("ext_badge_never_set", "content.js", "kind: declared ? 'manifest' : 'lift'", "kind: 'lift'"),
 ("ext_moved_shown_as_synced", "content.js", "const moved = refused(e => e.status === 410), full", "const moved = [], full"),
 ("ext_any_413_full", "content.js", "full = refused(e => e.code === 'tenant_limit')", "full = refused(e => e.status === 413)"),
 ("ext_full_shown_as_synced", "content.js", "full = refused(e => e.code === 'tenant_limit')", "full = []"),
 ("ext_413_code_dropped", "content.js", "code: (await done.json().catch(() => ({}))).error ?? null }", "code: null }"),
]


def e2e_run(files, cwd, env):
    """One pytest run of the browser tests. Returns (state, detail). A setup error, a usage error or an empty run is not a catch."""
    done = run_limited(test_command([str(PY), "-m", "pytest", *files, "-q", "-x", "-rfE", "--no-header", "-p", "no:cacheprovider", "--tb=no"]),
                       limit(500), cwd=cwd, env={**os.environ, "E2E_BROWSERS": "chromium", "PYTHONDONTWRITEBYTECODE": "1", **env})
    state, detail = pytest_state(done.stdout, done.returncode)
    return ("INCONCLUSIVE" if state == "NO RUN" else state), detail


def node_outcome(path, old, new, work, name, port, baselines, extra=None):
    """The node suite on a mutated copy. The mutant's target files first (tools/mutants/mutant_targets.py), the whole suite after a miss. A run that
    only the timing tests fail is tried once more, then it is inconclusive (adapter_mutants.TIMING)."""
    text = path.read_text()
    if old not in text:
        return "STALE"
    path.write_text(text.replace(old, new, 1))

    def run(files):
        env = {**os.environ, "DS_ADAPTER_PORT": str(port), **(extra or {}), **({"ADAPTER_TESTS": " ".join(files)} if files else {})}
        for _ in range(2):
            done = run_limited(test_command("clients/utote.js/test/run_adapter.sh"), limit(900 if files else 5400), cwd=work, env=env, shell=True)   # the whole suite takes about an hour since 0.15.0
            state, detail = judge(done.stdout, done.returncode)
            if state != "FLAKY":
                break
        return {"FLAKY": "INCONCLUSIVE", "NO RUN": "SURVIVED"}.get(state, state), detail
    narrow = (lambda: run(mutant_targets.CLIENTS[name])) if name in mutant_targets.CLIENTS else None
    try:
        (state, _), _how = narrow_then_full(narrow, lambda: run(None), narrow_ok=baselines.ok(mutant_targets.CLIENTS[name]) if narrow else True)
    except TimedOut:
        return "INCONCLUSIVE"
    return state


def node_tree(parts):
    """A throwaway copy with what the node suite reads: the given directories, plus docs/ and spec/ always (sealed.test.mjs and
    unlock.test.mjs read the app guide and the contract; without them those tests fail on every copy, which reads as a catch)."""
    work = pathlib.Path(tempfile.mkdtemp())
    for part in dict.fromkeys((*parts, "docs")):
        shutil.copytree(ROOT / part, work / part, ignore=shutil.ignore_patterns("__pycache__", "hub-spike"))
    shutil.copytree(ROOT / "spec", work / "spec", ignore=shutil.ignore_patterns("__pycache__", "results"))
    (work / ".venv").symlink_to(ROOT / ".venv")
    return work


def node_item(name, old, new, parts, filename, port, baselines):
    """Build a throwaway copy with what the node suite reads, mutate it, and run it. parts: the directories to copy."""
    work = node_tree(parts)
    try:
        return node_outcome(work / "clients/utote.js" / filename, old, new, work, name, port, baselines, {"PYTHONDONTWRITEBYTECODE": "1"})
    finally:
        shutil.rmtree(work, ignore_errors=True)


def browser_item(name, filename, old, new, kind, baselines):
    """A browser mutant: its e2e file first, then all of e2e/ after a miss (the extension and unlock code are read by other tests too)."""
    work = pathlib.Path(tempfile.mkdtemp())
    try:
        if kind == "unlock":   # these live in the browser test, which needs Chromium's virtual authenticator
            for part in ("clients", "examples", "servers", "docs", "e2e"):
                shutil.copytree(ROOT / part, work / part, ignore=shutil.ignore_patterns("__pycache__", "hub-spike"))
            shutil.copytree(ROOT / "spec", work / "spec", ignore=shutil.ignore_patterns("__pycache__", "results"))
            (work / ".venv").symlink_to(ROOT / ".venv")
            path, cwd, env, target = work / "clients/utote.js/unlock.js", work, {}, "e2e/test_unlock_browser.py"
        else:
            shutil.copytree(ROOT / "clients/extension", work / "extension")
            path, cwd, env, target = work / "extension" / filename, ROOT, {"DS_EXTENSION_DIR": str(work / "extension")}, "e2e/test_extension.py"
        text = path.read_text()
        if old not in text:
            return "STALE"
        path.write_text(text.replace(old, new, 1))
        (state, _), _how = narrow_then_full(lambda: e2e_run([target], cwd, env), lambda: e2e_run(["e2e"], cwd, env), narrow_ok=baselines.ok((kind, target)))
        return state
    except TimedOut:   # no signal either way
        return "INCONCLUSIVE"
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    wanted = sys.argv[1:]
    pick = lambda items, at=0: [m for m in items if not wanted or any(w in m[at] for w in wanted)]
    adapter, unlock, v2, shim, sql, extension = pick(ADAPTER), pick(UNLOCK), pick(V2), pick(SHIM), pick(SQL), pick(EXTENSION)
    all_ports = ports(int(os.environ.get("DS_ADAPTER_PORT") or DEFAULT_ADAPTER_BASE), workers(4) + 1)   # the last port is for the baselines
    slots = queue.Queue()
    for port in all_ports[:-1]:
        slots.put(port)

    def node_baseline(files):
        """The node target files on the unmutated tree. Passing, or failing only the timing tests, is a pass."""
        try:
            done = run_limited(test_command("clients/utote.js/test/run_adapter.sh"), limit(900), cwd=ROOT, shell=True,
                               env={**os.environ, "DS_ADAPTER_PORT": str(all_ports[-1]), "ADAPTER_TESTS": " ".join(files)})
        except TimedOut:
            return False
        return judge(done.stdout, done.returncode)[0] in ("SURVIVED", "FLAKY")
    node_baselines = Baselines(node_baseline)

    def browser_baseline(key):
        kind, target = key
        env = {} if kind == "unlock" else {"DS_EXTENSION_DIR": str(ROOT / "clients/extension")}
        try:
            return e2e_run([target], ROOT, env)[0] == "SURVIVED"
        except TimedOut:
            return False
    browser_baselines = Baselines(browser_baseline)

    def node(item):
        name, old, new, parts, filename = item
        port = slots.get()
        try:
            return name, node_item(name, old, new, parts, filename, port, node_baselines)
        finally:
            slots.put(port)

    node_jobs = [(n, o, w, ("clients", "servers"), "adapter.js") for n, o, w in adapter] + \
                [(n, o, w, ("clients", "servers", "docs"), "unlock.js") for n, o, w in unlock if not n.startswith("unlock_device_")] + \
                [(n, o, w, ("clients", "servers"), f) for n, f, o, w in v2] + \
                [(n, o, w, ("clients", "servers"), "firestore-shim.js") for n, o, w in shim] + \
                [(n, o, w, ("clients", "servers"), "addons/sql-server.js") for n, o, w in sql]
    browser_jobs = [(n, "unlock.js", o, w, "unlock") for n, o, w in unlock if n.startswith("unlock_device_")] + \
                   [(n, f, o, w, "extension") for n, f, o, w in extension]
    # The node jobs run in parallel, each on its own daemon port. The browser jobs share the ports 18790 to 18793, so they run one at a time,
    # beside the node jobs.
    with ThreadPoolExecutor(workers(4) + 1) as pool:
        browser = pool.submit(lambda: [(j[0], browser_item(*j, browser_baselines)) for j in browser_jobs])
        done = dict(pool.map(node, node_jobs))
        done.update(dict(browser.result()))
    order = [m[0] for m in adapter] + [m[0] for m in unlock] + [m[0] for m in v2] + [m[0] for m in shim] + [m[0] for m in sql] + [m[0] for m in extension]
    results = [(name, done[name]) for name in order]
    for name, state in results:
        print(f"{state:10} {name}")
    unexplained = [r for r in results if r[1] != "caught"]
    count = lambda state: sum(1 for r in results if r[1] == state)
    print(f"{count('caught')} caught, {count('SURVIVED')} survived, {count('STALE')} stale, {count('INCONCLUSIVE')} inconclusive, of {len(results)}")
    return 1 if unexplained or not results else 0   # no result is not a pass


if __name__ == "__main__":
    sys.exit(main())
