"""Does the adapter's suite notice a broken seal? Each mutant breaks one promise in clients/utote.js/adapter.js and must make
clients/utote.js/test/run_adapter.sh fail. It runs on a copy, so a killed run leaves the real file alone. Usage: python tools/mutants/adapter_mutants.py [--slice NAME] [name-part ...]
Each mutant runs its target file from tools/mutants/mutant_targets.py first, and the whole suite only after a miss. MUTANT_JOBS (default 4) mutants run at once, each on its own daemon port, and one more port serves the target baselines: a run takes MUTANT_JOBS+1 consecutive ports from DS_ADAPTER_PORT (default 18700). Two jobs need bases at least that far apart, and none may touch 18790-18793. A target that fails on the unmutated adapter is not trusted.
A full run is about 170 mutants at about 110 s each, so it runs in slices, one job each, each with its own DS_ADAPTER_PORT:
  srun -n 1 -c 4 --mem=8G -p batch -t 120 /usr/bin/env DS_ADAPTER_PORT=18811 .venv/bin/python tools/mutants/adapter_mutants.py --slice outbox-a   (and outbox-b, outbox-c, early, early-b, mid, late, each with a base 5 or more above the last)
A mutant is caught, SURVIVED, STALE or INCONCLUSIVE (the run hit its time limit). Only caught is a pass. DS_ADAPTER_PORT moves the daemon port."""
import os, pathlib, re, shutil, subprocess, sys, tempfile
import queue
from concurrent.futures import ThreadPoolExecutor
import mutant_targets
from mutant_support import Baselines, DEFAULT_ADAPTER_BASE, TimedOut, limit, narrow_then_full, ports, run_limited, test_command, workers

ROOT = pathlib.Path(__file__).resolve().parents[2]
MUTANTS = [
 ("plain_update_takes_fn", "if (typeof partial === 'function') throw failure(422, { error: 'invalid_body', message: `${col} is not sealed", "if (false) throw failure(422, { error: 'invalid_body', message: `${col} is not sealed"),
 ("older_keys_ignored", "e.kid === seal.kid ? seal.key : Object.hasOwn(older, e.kid) ? older[e.kid] : null", "e.kid === seal.kid ? seal.key : null"),
 ("older_any_property", "Object.hasOwn(older, e.kid) ? older[e.kid] : null", "older[e.kid] ?? null"),
 ("older_key_always_current", "}, key, fromBase64(e.ct))", "}, seal.key, fromBase64(e.ct))"),
 ("list_one_bad_fails_all", "if (e.code !== 'seal_failed' && e.code !== 'rollback') throw e;", "throw e;"),
 ("list_rollback_fails_all", "if (e.code !== 'seal_failed' && e.code !== 'rollback') throw e;", "if (e.code !== 'seal_failed') throw e;"),
 ("list_hides_any_error", "if (e.code !== 'seal_failed' && e.code !== 'rollback') throw e;", ""),
 ("list_bad_item_reads_empty", "error: e, data: () => { throw e; } });", "error: e, data: () => null });"),
 ("list_bad_item_no_error", "version: i.version, error: e, data:", "version: i.version, data:"),
 ("list_keeps_duplicates", "if (i.version < (top.get(i.key) ?? 0)) continue;\n            top.set(i.key, i.version);", "top.set(i.key, i.version);"),
 ("list_sealed_missing_stays", "if (s.exists) out.set(i.key, { key: i.key, version: s.version, data: s.data }); else out.delete(i.key);", "if (s.exists) out.set(i.key, { key: i.key, version: s.version, data: s.data });"),
 ("list_ignores_late_tombstone", "if (i.deleted) { out.delete(i.key); continue; }", "if (i.deleted) continue;"),
 ("where_truncation_hidden", "if (page.has_more && where) throw failure(413,", "if (false) throw failure(413,"),
 ("update_retries_named_version", "if (e.code !== 'conflict' || tries <= 1 || ifVersion !== undefined) throw e;", "if (e.code !== 'conflict' || tries <= 1) throw e;"),
 ("update_ignores_stale_version", "if (ifVersion !== undefined && state.version !== ifVersion) throw failure(409", "if (false) throw failure(409"),
 ("plain_update_retries_named_version", "if (e.code !== 'conflict' || ifVersion !== undefined) throw e;", "if (e.code !== 'conflict') throw e;"),
 ("set_conflict_advances_version", "const r = await S.req('PUT', target, { body, headers: guard(key, ifVersion) });", "const r = await S.req('PUT', target, { body, headers: guard(key, ifVersion) }).catch(e => { if (e.code === 'conflict') S.versions.set(id(key), e.current?.version ?? 0); throw e; });"),
 ("sealed_conflict_advances_version", "if (e.current?.body) e.current.body = await opened", "S.versions.set(id(key), e.current?.version ?? 0); if (e.current?.body) e.current.body = await opened"),
 ("no_refusal_after_usekeys", "if (this.keyed) { if (!this.plainNames.has(col)) throw refuse(); return; }", "if (this.keyed) return;"),
 ("no_refusal_without_usekeys", "if (!this.plainChecked.get(col)) throw refuse();", ""),
 ("plain_write_no_guard", "const target = url(key);   // a bad key is refused before anything is asked of the server\n        await S.refuseUnsealed(col);", "const target = url(key);"),
 ("plain_patch_no_guard", "const target = url(key);\n        await S.refuseUnsealed(col);", "const target = url(key);"),
 ("guard_before_key_check", "const target = url(key);   // a bad key is refused before anything is asked of the server\n        await S.refuseUnsealed(col);", "await S.refuseUnsealed(col);\n        const target = url(key);"),
 ("handle_keeps_old_seal", "const sealOf = () => S.seals.get(col), highKey =", "const early = S.seals.get(col), sealOf = () => early, highKey ="),
 ("redeem_at_default", "await redeemHere(chosen ?? host, verifier)", "await redeemHere(host, verifier)"),
 ("redeem_no_fallback", "await redeemHere(chosen ?? host, verifier)", "await redeemHere(chosen, verifier)"),
 ("redeem_fallback_always", "    if (await discovers(base) !== false) throw e;   // modern, or too slow to tell: the person retries\n", ""),
 ("redeem_fallback_never", "if (e.status !== 404 && !unreachable(e)) throw e;   // a refusal", "throw e;   // a refusal"),
 ("redeem_fallback_on_slow_discovery", "if (await discovers(base) !== false) throw e;", "if (await discovers(base) === true) throw e;"),
 ("refresh_trusts_any_token", "if (data.access_token !== S.token || typeof data.refresh_token !== 'string') {", "if (false) {"),
 ("choice_outlives_redirect", "globalThis.sessionStorage.removeItem('ds_state_host');", ""),
 ("connect_any_host", "if (!Store.validHost(host)) throw failure(422, { error: 'invalid_host'", "if (false) throw failure(422, { error: 'invalid_host'"),
 ("where_trusts_any_host", "return Store.validHost(host) ? host : null;", "return host;"),
 ("where_throws", "const { host } = Store.parse(storage()?.getItem(key) ?? ''); return Store.validHost(host) ? host : null; } catch { return null; }", "const { host } = Store.parse(storage()?.getItem(key) ?? ''); return Store.validHost(host) ? host : null; } catch (e) { throw e; }"),
 ("code_ignores_target", "(globalThis.sessionStorage.getItem('ds_state_for') ?? key) !== key) {", "false) {"),
 ("old_tab_needs_target", "(globalThis.sessionStorage.getItem('ds_state_for') ?? key) !== key", "globalThis.sessionStorage.getItem('ds_state_for') !== key"),
 ("invite_hides_replaced", "confirmInvite(fragment.get('host'), { replaces: Store.where({ key }) })", "confirmInvite(fragment.get('host'))"),
 ("forget_ignores_key", "static async forget({ key = 'ds' } = {}) {", "static async forget() { const key = 'ds';"),
 ("host_any_port", "(+m[3] >= 1 && +m[3] <= 65535)", "true"),
 ("host_unanchored", "/^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:(\\d{1,5}))?$/i", "/[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:(\\d{1,5}))?/i"),
 ("outbox_sends_to_any_store", ".filter(k => k?.startsWith(prefix)).sort()\n      .map(k => JSON.parse(shelf.getItem(k))).filter(e => e.base === this.base && e.ns === this.ns);", ".filter(k => k?.startsWith(`${kind}:`)).sort()\n      .map(k => JSON.parse(shelf.getItem(k)));"),
 ("outbox_trusts_prefix", ".filter(e => e.base === this.base && e.ns === this.ns);", ";"),
 ("outbox_drops_refused", "try { storage().setItem(S.outboxName('ds-outbox-failed', e.id), JSON.stringify({ ...e, error: { status: err.status ?? null, code: err.code ?? err.name, message: err.message } })); } catch { break; }", ""),
 ("outbox_plain_for_sealed", "      if (seal) {\n        const iv = new Uint8Array(12);", "      if (false) {\n        const iv = new Uint8Array(12);"),
 ("outbox_queues_refusals", "try { return await direct(key, partial); } catch (e) { if (!unreachable(e)) throw e; }", "try { return await direct(key, partial); } catch (e) { }"),
 ("outbox_queues_unknown_plain", "if (!seal && !S.knownPlain(col)) throw failure(422,", "if (false) throw failure(422,"),
 ("outbox_plain_on_silence", "if (unreachable(e) && storage()?.getItem(said) === '1') return null;", "if (unreachable(e)) { keep(said, '1'); return null; }"),
 ("outbox_restores_old_cache", "        throw e.status === 403 ? refuse() : e;   // a grant that cannot read the manifest must name its collections in useKeys\n      });\n      if (!answer) return;", "        return null;\n      });\n      if (!answer) { this.plainChecked.set(col, true); return; }"),
 ("outbox_silence_cached_as_plain", "if (!answer) return;", "if (!answer) { this.plainChecked.set(col, true); return; }"),
 ("outbox_silence_sends", "throw e.status === 403 ? refuse() : e;   // a grant", "if (unreachable(e)) throw e; return null;   // a grant"),
 ("outbox_http_manifest_falls_through", "throw e.status === 403 ? refuse() : e;   // a grant", "if (e.status) return null; throw e;   // a grant"),
 ("outbox_403_not_refused", "throw e.status === 403 ? refuse() : e;   // a grant", "throw e;   // a grant"),
 ("outbox_any_error_refused", "throw e.status === 403 ? refuse() : e;   // a grant", "throw refuse();   // a grant"),
 ("outbox_silence_ignores_evidence", "if (unreachable(e) && storage()?.getItem(said) === '1') return null;\n", ""),
 ("outbox_evidence_on_http_error", "if (unreachable(e) && storage()?.getItem(said) === '1') return null;", "if (storage()?.getItem(said) === '1') return null;"),
 ("outbox_uninitialized_proceeds", "throw e.status === 403 ? refuse() : e;   // a grant", "if (e.code === 'not_initialized') return null; throw e.status === 403 ? refuse() : e;   // a grant"),
 ("outbox_absent_counts_as_plain", "const plain = m?.needs?.docs?.[col]?.sealed === false;", "const found = m?.needs?.docs?.[col], plain = !found || found.sealed === false;"),
 ("outbox_any_answer_is_plain", "this.plainChecked.set(col, answer.plain);", "this.plainChecked.set(col, true);"),
 ("outbox_plain_answer_forgets_nothing", "if (plain) keep(said, '1'); else storage()?.removeItem(said);", "if (plain) keep(said, '1');"),
 ("outbox_plain_not_kept", "if (plain) keep(said, '1'); else storage()?.removeItem(said);", ""),
 ("outbox_retries_moved", "const temporary = e => e.status === 429 || (e.status >= 500", "const temporary = e => e.status === 429 || e.status === 410 || (e.status >= 500"),
 ("outbox_passes_queue", "if (!waiting.some(e => e.col === col && e.key === key)) {", "if (true) {"),
 ("outbox_clock_only", "Math.max(Date.now(), lastQueued + 1, ...waiting.map(e => parseInt(e.id, 10) + 1))", "Date.now()"),
 ("outbox_no_binding", "additionalData: outboxBinding(ns, e) }", "}"),
 ("outbox_full_is_silent", "try { storage().setItem(S.outboxName('ds-outbox', entry.id), JSON.stringify(entry)); } catch {\n        throw failure(507, { error: 'outbox_full',", "keep(S.outboxName('ds-outbox', entry.id), JSON.stringify(entry)); if (false) {\n        throw failure(507, { error: 'outbox_full',"),
 ("outbox_late_entry_passes", "if (patch === null) { held.add(doc); continue; }", "if (patch === null) continue;"),
 ("outbox_unknown_kid_fails", "if (!key) return null;\n  try {\n    return JSON.parse", "if (!key) throw failure(502, { error: 'seal_failed' });\n  try {\n    return JSON.parse"),
 ("outbox_transport_continues", "if (unreachable(err) || temporary(err)) break;", "if (unreachable(err) || temporary(err)) continue;"),
 ("outbox_transport_fails_entry", "if (unreachable(err) || temporary(err)) break;", "if (temporary(err)) break;"),
 ("outbox_temporary_fails_entry", "if (unreachable(err) || temporary(err)) break;", "if (unreachable(err)) break;"),
 ("outbox_429_fails_entry", "const temporary = e => e.status === 429 || (", "const temporary = e => ("),
 ("outbox_5xx_fails_entry", "const temporary = e => e.status === 429 || (e.status >= 500 && e.code !== 'seal_failed' && e.code !== 'rollback');", "const temporary = e => e.status === 429;"),
 ("outbox_seal_failure_blocks", "(e.status >= 500 && e.code !== 'seal_failed' && e.code !== 'rollback')", "(e.status >= 500 && e.code !== 'rollback')"),
 ("outbox_rollback_blocks", "(e.status >= 500 && e.code !== 'seal_failed' && e.code !== 'rollback')", "(e.status >= 500 && e.code !== 'seal_failed')"),
 ("outbox_retry_new_id", "storage().setItem(S.outboxName('ds-outbox', id), JSON.stringify(entry));", "entry.id = `${String(Date.now() + 1e6).padStart(16, '0')}-retry`; storage().setItem(S.outboxName('ds-outbox', entry.id), JSON.stringify(entry));"),
 ("outbox_retry_keeps_failed", "storage().removeItem(S.outboxName('ds-outbox-failed', id));\n        return true;", "return true;"),
 ("outbox_retry_any_store", "const found = S.outboxEntries('ds-outbox-failed').find(e => e.id === id);", "const found = JSON.parse(storage().getItem(S.outboxName('ds-outbox-failed', id)));"),
 ("outbox_retry_keeps_error", "const { error, ...entry } = found;", "const entry = found;"),
 ("outbox_failed_loses_body", "JSON.stringify({ ...e, error: { status: err.status ?? null,", "JSON.stringify({ base: e.base, ns: e.ns, id: e.id, col: e.col, key: e.key, error: { status: err.status ?? null,"),
 ("outbox_failed_shows_body", "failed: () => S.outboxEntries('ds-outbox-failed').map(e => pick(e, ['id', 'col', 'key', 'error'])),", "failed: () => S.outboxEntries('ds-outbox-failed'),"),
 ("outbox_full_drops_refused", "message: err.message } })); } catch { break; }", "message: err.message } })); } catch { }"),
 ("outbox_fail_unlocked", "fail: id => locked(async () => {", "fail: id => (run => run())(async () => {"),
 ("outbox_fail_unknown_writes", "const found = S.outboxEntries('ds-outbox').find(e => e.id === id);\n        if (!found) return false;", "const found = S.outboxEntries('ds-outbox').find(e => e.id === id) ?? { id };"),
 ("outbox_fail_unknown_true", "const found = S.outboxEntries('ds-outbox').find(e => e.id === id);\n        if (!found) return false;", "const found = S.outboxEntries('ds-outbox').find(e => e.id === id);\n        if (!found) return true;"),
 ("outbox_fail_any_store", "const found = S.outboxEntries('ds-outbox').find(e => e.id === id);\n        if (!found) return false;", "const found = JSON.parse(storage().getItem(S.outboxName('ds-outbox', id)));\n        if (!found) return false;"),
 ("outbox_fail_full_loses_write", "JSON.stringify({ ...found, error: { status: null, code: 'gave_up', message: 'The page gave up on this write, which the store did not accept.' } })); } catch { return false; }", "JSON.stringify({ ...found, error: { status: null, code: 'gave_up', message: 'The page gave up on this write, which the store did not accept.' } })); } catch { }"),
 ("outbox_fail_loses_body", "JSON.stringify({ ...found, error: { status: null,", "JSON.stringify({ base: found.base, ns: found.ns, id: found.id, col: found.col, key: found.key, error: { status: null,"),
 ("outbox_fail_code", "code: 'gave_up'", "code: 'failed'"),
 ("outbox_fail_status", "error: { status: null, code: 'gave_up'", "error: { status: 500, code: 'gave_up'"),
 ("outbox_fail_keeps_pending", "storage().removeItem(S.outboxName('ds-outbox', id));\n        return true;", "return true;"),
 ("outbox_ignores_lock", "globalThis.navigator?.locks ? navigator.locks.request(`ds-outbox:${S.base}:${S.ns}`, run) : run()", "run()"),
 ("outbox_discard_any", "discard: id => storage()?.removeItem(S.outboxName('ds-outbox-failed', id)),", "discard: id => { storage()?.removeItem(S.outboxName('ds-outbox-failed', id)); storage()?.removeItem(S.outboxName('ds-outbox', id)); },"),
 ("outbox_pending_has_body", "pending: () => S.outboxEntries('ds-outbox').map(e => pick(e, ['id', 'col', 'key', 'queued_at'])),", "pending: () => S.outboxEntries('ds-outbox'),"),
 ("outbox_keeps_function", "if (!isObject(partial) || ifVersion !== undefined) throw failure(422, { error: 'invalid_body', message: `${id(key)}: a queued", "if (ifVersion !== undefined) throw failure(422, { error: 'invalid_body', message: `${id(key)}: a queued"),
 ("outbox_keeps_version", "if (!isObject(partial) || ifVersion !== undefined) throw failure(422, { error: 'invalid_body', message: `${id(key)}: a queued", "if (!isObject(partial)) throw failure(422, { error: 'invalid_body', message: `${id(key)}: a queued"),
 ("outbox_queues_by_default", "options.offline === 'queue' ? queueIfOffline", "true ? queueIfOffline"),
 ("outbox_offline_on_refusal", "const store = offline && unreachable(e) ? new Store", "const store = offline ? new Store"),
 ("outbox_offline_always", "const store = offline && unreachable(e) ? new Store", "const store = unreachable(e) ? new Store"),
 ("outbox_rights_not_kept", "keep(`ds-rights:${store.base}:${store.ns}`, JSON.stringify(store.rights));", ""),
 ("outbox_rights_any_store", "storage()?.getItem(`ds-rights:${store.base}:${store.ns}`)", "storage()?.getItem(`ds-rights`)"),
 ("outbox_second_site_throws", "return saved ? Store.reopen(saved, offline) : null;", "return saved ? Store.connect(saved) : null;"),
 ("baseline_unchanged", "export class Store {", "export class Store {"),   # must SURVIVE: if it is caught, the copy is broken and no result below means anything
 ("aad_without_key", "{ clear, collection: col, key, kid, meta, vault: seal.vault }", "{ clear, collection: col, kid, meta, vault: seal.vault }"),
 ("aad_without_vault", "{ clear, collection: col, key, kid, meta, vault: seal.vault }", "{ clear, collection: col, key, kid, meta }"),
 ("aad_without_collection", "{ clear, collection: col, key, kid, meta, vault: seal.vault }", "{ clear, key, kid, meta, vault: seal.vault }"),
 ("aad_without_clear", "{ clear, collection: col, key, kid, meta, vault: seal.vault }", "{ collection: col, key, kid, meta, vault: seal.vault }"),
 ("aad_without_meta", "{ clear, collection: col, key, kid, meta, vault: seal.vault }", "{ clear, collection: col, key, kid, vault: seal.vault }"),
 ("aad_meta_ver_only", "{ clear, collection: col, key, kid, meta, vault: seal.vault }", "{ clear, collection: col, key, kid, meta: meta.ver, vault: seal.vault }"),
 ("aad_unsorted", "Object.keys(v).sort().map", "Object.keys(v).map"),
 ("no_aad_on_open", "fromBase64(e.iv), additionalData: binding(seal, col, docKey, e.kid, meta, clear) }", "fromBase64(e.iv) }"),
 ("inner_unchecked", "if (!isObject(inner.data) || typeof inner.writer !== 'string' || typeof inner.written_at !== 'string') throw", "if (false) throw"),
 ("writer_readable", "meta = { ver, parents };", "meta = { ver, parents, writer: seal.writer };"),
 ("doc_not_in_data", "return { ...inner.data, ...clear };", "return { ...inner, ...clear };"),
 ("ver_unchecked", "if (meta.ver !== version) throw", "if (false) throw"),
 ("kid_unchecked", "const key = e.kid === seal.kid ? seal.key : Object.hasOwn(older, e.kid) ? older[e.kid] : null;", "const key = seal.key;"),
 ("alg_unchecked", " || e.alg !== 'A256GCM' || !isObject(meta)) throw", " || !isObject(meta)) throw"),
 ("reader_filters_clear", "const clear = isObject(body.clear) ? body.clear : {};   // as stored", "const clear = pick(isObject(body.clear) ? body.clear : {}, seal.clear);   // as stored"),
 ("clear_not_returned", "return { ...inner.data, ...clear };", "return { ...inner.data };"),
 ("clear_may_be_a_number", "if (typeof value !== 'string') throw failure(422, { error: 'invalid_clear'", "if (false) throw failure(422, { error: 'invalid_clear'"),
 ("clear_not_removed", "    delete copy[name];\n", ""),
 ("everything_clear", "copy = JSON.parse(JSON.stringify(body)), clear = pick(copy, seal.clear);", "copy = JSON.parse(JSON.stringify(body)), clear = { ...copy };"),
 ("fixed_iv", "crypto.getRandomValues(new Uint8Array(12))", "new Uint8Array(12)"),
 ("base64_one_call", "for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));", "text = String.fromCharCode(...bytes);"),
 ("rollback_unchecked", "if (version < before) throw", "if (false) throw"),
 ("rollback_floor_after_reply", "if (bar) return lockedSnapshot(d.version, bar);\n          const body = seal ? await opened(key, d.version, d.body, before)", "if (bar) return lockedSnapshot(d.version, bar);\n          const body = seal ? await opened(key, d.version, d.body, floor(key))"),
 ("high_not_kept", "Number(storage()?.getItem(highKey(key)) ?? 0)", "0"),
 ("cache_holds_plain", "keep(cacheKey(key), JSON.stringify({ version: d.version, body: d.body }));\n          return snapshot(true, d.version, body);", "keep(cacheKey(key), JSON.stringify({ version: d.version, body }));\n          return snapshot(true, d.version, body);"),
 ("write_skips_cache", "keep(cacheKey(key), JSON.stringify({ version: r.version, body: envelope }));", ""),
 ("full_storage_fails_write", "const keep = (name, value) => { try { storage()?.setItem(name, value); } catch { /* the copy is stale until the next read */ } };", "const keep = (name, value) => storage()?.setItem(name, value);"),
 ("cache_before_open", "const body = seal ? await opened(key, d.version, d.body, before) : d.body;", "keep(cacheKey(key), JSON.stringify({ version: d.version, body: d.body }));\n          const body = seal ? await opened(key, d.version, d.body, before) : d.body;"),
 ("conflict_body_sealed", "if (e.current?.body) e.current.body = await opened(key, e.current.version, e.current.body, before);", ""),
 ("no_tombstone_retry", "if (version === 0 && e.code === 'conflict' && e.current?.deleted) return", "if (false) return"),
 ("retry_over_any_tombstone", "if (version === 0 && e.code === 'conflict' && e.current?.deleted) return", "if (e.code === 'conflict' && e.current?.deleted) return"),
 ("retry_over_live", "if (version === 0 && e.code === 'conflict' && e.current?.deleted) return sealedWrite(key, body, e.current.version);", "if (e.code === 'conflict' && e.current) return sealedWrite(key, body, e.current.version);"),
 ("update_no_retry", "if (e.code !== 'conflict' || tries <= 1 || ifVersion !== undefined) throw e;", "throw e;"),
 ("update_never_gives_up", "if (e.code !== 'conflict' || tries <= 1 || ifVersion !== undefined) throw e;   // a named version means this version or nothing\n              const c = e.current;\n              if (tries < 8) {                     // still losing: spread the writers out, and read again, because a reply is stale after any wait\n                await new Promise(done => setTimeout(done, Math.random() * 25 * 2 ** (8 - tries)));", "if (e.code !== 'conflict' || tries <= -30 || ifVersion !== undefined) throw e;\n              const c = e.current;\n              if (tries < 8) {\n                await new Promise(done => setTimeout(done, 1));"),
 ("update_rereads", ": c.body ? { version: c.version, body: c.body } : await read();\n", ": await read();\n"),
 ("update_undefined_writes", "if (next === undefined) return state.version;", ""),
 ("merge_keeps_null", "if (value === null) delete out[name]; else out[name]", "out[name]"),
 ("list_not_opened", "const body = await opened(i.key, i.version, i.body, 0, asks);", "const body = i.body;"),
 ("no_backoff", "await new Promise(done => setTimeout(done, Math.random() * 25 * 2 ** (8 - tries)));\n", "\n"),
 ("stale_after_wait", "state = await read();\n              } else state", "state = c?.body ? { version: c.version, body: c.body } : await read();\n              } else state"),
 ("first_retry_waits", "if (tries < 8) {                     // still", "if (true) {                     // still"),
 ("backoff_fixed", "Math.random() * 25 * 2 ** (8 - tries)", "25"),
 ("backoff_not_random", "Math.random() * 25 * 2 ** (8 - tries)", "25 * 2 ** (8 - tries)"),
 ("head_keeps_bytes", "S.heads.set(id(key), { version, id: head });", "S.heads.set(id(key), { version, id: head, body });"),
 ("written_at_fixed", "written_at: new Date().toISOString() }", "written_at: '2000-01-01T00:00:00.000Z' }"),
 ("clear_not_in_clear", "return { clear, meta, sealed:", "return { ...clear, clear, meta, sealed:"),
 ("vault_defaults_to_ns", "if (typeof vault !== 'string' || !vault) throw failure", "vault ||= this.ns; if (false) throw failure"),
 ("vault_is_ns", "{ clear: [], ...spec, vault, writer: id }", "{ clear: [], ...spec, vault: this.ns, writer: id }"),
 ("writer_not_kept", "if (!id) { id = crypto.randomUUID(); keep(`ds-writer:${vault}`, id); }", "if (!id) id = crypto.randomUUID();"),
 ("writer_not_read_back", "let id = writer ?? storage()?.getItem(`ds-writer:${vault}`);", "let id = writer;"),
 ("writer_across_vaults", "let id = writer ?? storage()?.getItem(`ds-writer:${vault}`);\n    if (!id) { id = crypto.randomUUID(); keep(`ds-writer:${vault}`, id); }", "let id = writer ?? storage()?.getItem('ds-writer');\n    if (!id) { id = crypto.randomUUID(); keep('ds-writer', id); keep(`ds-writer:${vault}`, id); }"),
 ("writer_fixed", "if (!id) { id = crypto.randomUUID(); keep", "if (!id) { id = 'same'; keep"),
 ("writer_parents_unchecked", "if (!Array.isArray(meta.parents) || !meta.parents.every(p => typeof p === 'string')) throw", "if (false) throw"),
 ("parent_always_null", "const parents = head?.version === version ? [head.id] : [];", "const parents = [];"),
 ("parent_from_wrong_version", "const parents = head?.version === version ? [head.id]", "const parents = head ? [head.id]"),
 ("id_is_iv_and_ct", "new TextEncoder().encode(canonical(body)));", "new TextEncoder().encode(body.sealed.iv + body.sealed.ct));"),
 ("id_skips_clear", "new TextEncoder().encode(canonical(body)));", "new TextEncoder().encode(canonical({ meta: body.meta, sealed: body.sealed })));"),
 ("id_skips_added_fields", "new TextEncoder().encode(canonical(body)));", "new TextEncoder().encode(canonical({ clear: body.clear, meta: body.meta, sealed: { v: body.sealed.v, alg: body.sealed.alg, kid: body.sealed.kid, iv: body.sealed.iv, ct: body.sealed.ct } })));"),
 ("head_not_from_own_write", "await noteHead(key, r.version, envelope);", ""),
 ("head_not_from_reads", "await noteHead(key, version, body);", ""),
 ("head_moves_back", "if (version >= (S.heads.get(id(key))?.version ?? 0)) S.heads.set", "S.heads.set"),
 ("head_before_open", "const plain = await openBody(sealOf(), col, key, version, body);\n      await noteHead(key, version, body);", "await noteHead(key, version, body);\n      const plain = await openBody(sealOf(), col, key, version, body);"),
 ("list_where_outside_clear_sent", "if (outside.length) throw failure(422, { error: 'sealed_collection'", "if (false) throw failure(422, { error: 'sealed_collection'"),
 ("list_where_number_sent", "if (!Object.values(where).every(v => typeof v === 'string')) throw", "if (false) throw"),
 ("list_where_plain_unchecked", "} else if (where) await S.refuseUnsealed(col, 'this where');", "}"),
 # A subscription holds back what it reads while a write to that key is in flight (Store.writing).
 ("inflight_not_held", "          if (S.inflight.has(id(i.key))) { held.push(i); return false; }\n", ""),
 ("held_never_settled", "else { this.inflight.delete(key); for (const settle of [...this.holds]) settle(key); }", "else { this.inflight.delete(key); }"),
 ("held_other_writers_dropped", "const fresh = mine.filter(i => i.version > (S.written.get(k) ?? 0));", "const fresh = [];"),
 ("held_own_write_delivered", "const fresh = mine.filter(i => i.version > (S.written.get(k) ?? 0));", "const fresh = mine;"),
 ("write_not_marked_inflight", "    this.inflight.set(key, (this.inflight.get(key) ?? 0) + 1);\n", ""),
 # A throwing subscription callback must not fail, queue or unhandled-reject a write that the store committed (settle's `tell`).
 ("callback_throw_fails_write", "else tell(cb, fresh);", "else cb(fresh);"),
 ("callback_throw_stops_others", "try { say(...args); } catch { /* the app's bug: it must not fail or re-queue a write that the store committed */ }", "say(...args);"),
 ("body_guard_off", "  if (!isObject(body)) {\n    throw failure(422, { error: 'invalid_body'", "  if (false) {\n    throw failure(422, { error: 'invalid_body'"),
# B1 (2026-11-11): the exported lists must stay complete and frozen, and VERSION must match the README and CHANGELOG.
 ("errors_drops_raised_code", "'forbidden', 'gave_up', ", "'forbidden', "),
 ("errors_drops_contract_code", "'not_latest', 'not_offered', ", "'not_offered', "),
 ("errors_not_frozen", "export const ERRORS = Object.freeze([", "export const ERRORS = (["),
 ("errors_unsorted", "'access_denied', 'authorization_pending',", "'authorization_pending', 'access_denied',"),
 ("errors_drops_forbidden", "'expired_token', 'forbidden', ", "'expired_token', "),
 ("version_drifts", "export const VERSION = '0.7.0';", "export const VERSION = '0.7.1';"),
# B2 (2026-11-11): req and raw take one options shape, and refuse anything else before a request; path is exported.
 ("req_drops_body", "async req(method, url, options) { return (await this.raw(method, url, options)).json(); }", "async req(method, url, options) { return (await this.raw(method, url, options && { headers: options.headers })).json(); }"),
 ("req_drops_headers", "async req(method, url, options) { return (await this.raw(method, url, options)).json(); }", "async req(method, url, options) { return (await this.raw(method, url, options && { body: options.body })).json(); }"),
 ("raw_drops_headers", "'Content-Type': 'application/json' } : {}), ...headers },", "'Content-Type': 'application/json' } : {}) },"),
 ("options_guard_off", "if (!isOptions(options)) throw badOptions(method, url);", "if (false) throw badOptions(method, url);"),
 ("options_any_keys", "isPlain(x) && Object.keys(x).every(k => k === 'body' || k === 'headers')", "isPlain(x)"),
 ("options_any_object", "[Object.prototype, null].includes(Object.getPrototypeOf(x))", "true"),
 ("path_skips_segment", "const path = key => String(key).split('/').map(segment).join('/');", "const path = key => String(key);"),
 # B3: one shape for get, a missing item and list, on docs, kv and blobs (one_shape.test.mjs).
 ('kv_get_missing_throws', 'if (e.status === 404) return { exists: false, data: () => null }; throw e;', 'throw e;'),
 ('kv_get_bare_value', 'r => ({ exists: true, data: () => r.value })', 'r => r.value'),
 ('blobs_get_missing_throws', 'if (e.status === 404) return { exists: false, sha256: null, content_type: null, data: () => null }; throw e;', 'throw e;'),
 ('blobs_get_no_sha', 'sha256: (r.headers.get(\'ETag\') ?? \'\').replace(/^(W\\/)?"|"$/g, \'\') || null, ', 'sha256: null, '),
 ('blobs_sha_keeps_quotes', '.replace(/^(W\\/)?"|"$/g, \'\')', ''),
 ('kv_list_ignores_prefix', '.filter(k => k.startsWith(prefix))', ''),
 ('kv_list_unsorted', '.sort().map(key => ({ key, data: () => items[key] }))', '.map(key => ({ key, data: () => items[key] }))'),
 ('blobs_list_takes_string', "const { prefix } = listOptions(options, 'blobs.list');", "const prefix = typeof options === 'string' ? options : listOptions(options, 'blobs.list').prefix;"),
 # B3a: each helper accepts a prototype-less object on its own (request_shape.test.mjs, one_shape.test.mjs).
 ("options_refuses_null_proto", "(isPlain(x) && Object.keys(x).every(k => k === 'body'", "(isPlain(x) && Object.getPrototypeOf(x) !== null && Object.keys(x).every(k => k === 'body'"),
 ("list_options_refuses_null_proto", "if (isPlain(x) && Object.keys(x).every(k => k === 'prefix')", "if (isPlain(x) && Object.getPrototypeOf(x) !== null && Object.keys(x).every(k => k === 'prefix')"),
 # B5: Store.open opens only the saved string for exactly this namespace, and never reads a link (open_by_namespace.test.mjs).
 ('open_ignores_ns', ' || parsed.ns !== ns) return null;\n    return Store.reopen(cs, offline);', ') return null;\n    return Store.reopen(cs, offline);'),
 ('open_prefix_match', 'parsed.ns !== ns) return null;', '!ns.startsWith(parsed.ns)) return null;'),
 ('open_ignores_key', '    const cs = storage()?.getItem(key);\n    let parsed = null;', "    const cs = storage()?.getItem('ds');\n    let parsed = null;"),
 ('open_throws_on_bad_string', 'try { parsed = cs ? Store.parse(cs) : null; } catch { return null; }', 'parsed = cs ? Store.parse(cs) : null;'),
 ('open_skips_valid_host', 'if (!parsed || !Store.validHost(parsed.host) || parsed.ns', 'if (!parsed || parsed.ns'),
 ('open_drops_offline', '    return Store.reopen(cs, offline);\n  }\n  // Redeems', '    return Store.reopen(cs, false);\n  }\n  // Redeems'),
 ('open_bad_ns_allowed', "    if (typeof ns !== 'string' || !ns) throw failure(422, { error: 'invalid_namespace',", "    if (false) throw failure(422, { error: 'invalid_namespace',"),
 ('open_reads_fragment', '    let parsed = null;\n    try { parsed = cs ?', "    if (new URLSearchParams(globalThis.location?.hash?.slice(1) ?? '').get('code')) return null;\n    let parsed = null;\n    try { parsed = cs ?"),
 # B6: store.invite sends a typed body, checks types only, and passes the reply through (invite.test.mjs).
 ('invite_drops_ns', '{ body: { ns: this.ns, rights,', '{ body: { rights,'),
 ('invite_drops_return', 'max_uses: maxUses, return: returnTo, expires }', 'max_uses: maxUses, expires }'),
 ('invite_drops_expires', 'return: returnTo, expires } });', 'return: returnTo } });'),
 ('invite_max_uses_unchecked', "    if (!Number.isInteger(maxUses) || maxUses < 1) throw bad('maxUses must be a positive integer');\n", ''),
 ('invite_options_any_keys', "    if (unknown.length) throw bad(`unknown option ${unknown.join(', ')}`);\n", ''),
 ('invite_reshapes_reply', 'return: returnTo, expires } });', 'return: returnTo, expires } }).then(r => ({ url: r.url }));'),
 ('invite_rights_unchecked', "    if (!Array.isArray(rights) || !rights.length || !rights.every(r => typeof r === 'string')) throw bad('rights must be a non-empty array of strings');\n", ''),
 # B7: an offline store carries its saved rights and says so (rights_unknown.test.mjs).
 ('offline_flag_dropped', 'store.rights = JSON.parse(rights); store.offline = true;', 'store.rights = JSON.parse(rights);'),
 ('offline_rights_dropped', 'store.rights = JSON.parse(rights); store.offline = true;', 'store.offline = true;'),
 ('list_options_any_keys', " && Object.keys(x).every(k => k === 'prefix')", ''),
 # B8: server SQL is an add-on, and core has no store.sql (sql_server.test.mjs).
 ('sql_getter_kept', "  // POST /invites for this store's namespace (B6).",
  "  get sql() { return { query: (statement, params = []) => this.req('POST', this.nsPath('/sql'), { body: { statement, params } }) }; }\n  // POST /invites for this store's namespace (B6)."),
]

# Each slice is a regex over the mutant names, matched from the start. Together they hold every mutant once, and
# tools/mutants/selftests/test_adapter_slices.py checks that. The baseline runs in every slice.
SLICES = {
    "outbox-a": r"outbox_[0-9a-f]",
    "outbox-b": r"outbox_[g-r]",
    "outbox-c": r"outbox_[s-z]|[ab]",
    "early": r"[c-g]",
    "early-b": r"[h-k]",
    "mid": r"[l-n]|o(?!utbox_)|p",
    "late": r"[r-z]",
}


# Tests whose failure a loaded machine can cause with or without a mutant. The list ships empty. Three tests were on it until Task 9 fix round 1:
# adapter.test.mjs "own writes cause no callback" was a race in clients/utote.js/adapter.js (fixed, with a test that holds the reply), "hidden pauses
# polling" counted polls against the clock, and oauth.test.mjs "refreshIfDue" compared expires to the millisecond (both fixed in the tests).
# A name goes here only with the measured cause beside it. The retry in main() stays for a name that is added.
TIMING = ()


def judge(stdout, returncode):
    """caught: a test fails that no clock explains. FLAKY: only a timing test fails. SURVIVED: all pass. NO RUN: no test ran."""
    lines = stdout.splitlines()
    failed = [l for l in lines if l.startswith("not ok")]
    solid = [l for l in failed if not any(t in l for t in TIMING)]
    if not any(l.startswith("# tests ") for l in lines):
        return "NO RUN", ""
    if returncode and solid:
        return "caught", solid[0]
    if returncode and failed:
        return "FLAKY", "; ".join(l[:60] for l in failed)
    return ("SURVIVED", "") if not returncode else ("NO RUN", "")


def attempt(source, old, new, files=None, port=None):
    """One run of clients/utote.js/test/run_adapter.sh on a copy whose adapter.js is mutated, on the given files (the whole suite when None) and daemon
    port. Raises TimedOut."""
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    if files:
        env["ADAPTER_TESTS"] = " ".join(files)
    if port:
        env["DS_ADAPTER_PORT"] = str(port)
    with tempfile.TemporaryDirectory() as tmp:
        tree = pathlib.Path(tmp)
        shutil.copytree(ROOT / "clients/utote.js", tree / "clients/utote.js", ignore=shutil.ignore_patterns("node_modules"))
        (tree / "examples").symlink_to(ROOT / "examples")
        (tree / "servers").symlink_to(ROOT / "servers")
        (tree / ".venv").symlink_to(ROOT / ".venv")
        (tree / "spec").symlink_to(ROOT / "spec")
        (tree / "docs").symlink_to(ROOT / "docs")
        (tree / "clients/utote.js/adapter.js").write_text(source.replace(old, new))
        return run_limited(test_command(["bash", str(tree / "clients/utote.js/test/run_adapter.sh")]), limit(600), env=env, cwd=None)


def verdict(name, source, old, new, port, baselines):
    """(state, detail, run, how) for one mutant: its target file first, then the whole suite after a miss. A run that only the timing
    tests fail is tried once more. Raises TimedOut."""
    def run(files):
        for _ in range(2):
            r = attempt(source, old, new, files, port)
            state, detail = judge(r.stdout, r.returncode)
            if state != "FLAKY":
                break
        return state, detail, r
    narrow = (lambda: run(mutant_targets.ADAPTER[name])) if name in mutant_targets.ADAPTER else None
    files = mutant_targets.ADAPTER.get(name)
    (state, detail, r), how = narrow_then_full(narrow, lambda: run(None), narrow_ok=baselines.ok(files) if files else True)
    return state, detail, r, how


def main():
    args = sys.argv[1:]
    pattern = None
    if args[:1] == ["--slice"]:
        pattern = re.compile(SLICES[args[1]])   # an unknown name is a KeyError: it never runs nothing and reports success
        args = args[2:]
    wanted = args
    source = (ROOT / "clients/utote.js/adapter.js").read_text()
    survived, tally = [], dict(caught=0, SURVIVED=0, STALE=0, INCONCLUSIVE=0)
    chosen = [m for m in MUTANTS if m[0] == "baseline_unchanged" or (not (wanted and not any(w in m[0] for w in wanted)) and not (pattern and not pattern.match(m[0])))]
    for name, old, new in chosen:
        if name != "baseline_unchanged" and source.count(old) != 1:
            print(f"STALE     {name}: the text occurs {source.count(old)} times")
            tally["STALE"] += 1
            survived.append(name)
    stale = set(survived)
    all_ports = ports(int(os.environ.get("DS_ADAPTER_PORT") or DEFAULT_ADAPTER_BASE), workers(4) + 1)   # the last port is for the baselines
    slots = queue.Queue()
    for port in all_ports[:-1]:
        slots.put(port)

    def target_passes(files):
        """The target files on the unmutated adapter. A target that fails here cannot produce a catch. Failing only a timing test is no failure."""
        try:
            r = attempt(source, "", "", list(files), all_ports[-1])
        except TimedOut:
            return False
        return judge(r.stdout, r.returncode)[0] in ("SURVIVED", "FLAKY")
    baselines = Baselines(target_passes)

    def one(item):
        name, old, new = item
        port = slots.get()
        try:
            return name, verdict(name, source, old, new, port, baselines)
        except TimedOut as error:   # no signal either way
            return name, error
        finally:
            slots.put(port)

    # The unchanged copy first and alone: if it fails, no other answer means anything.
    todo = [m for m in chosen if m[0] not in stale]
    base = [m for m in todo if m[0] == "baseline_unchanged"]
    results = [one(m) for m in base]
    for name, got in results:
        if isinstance(got, TimedOut):
            print(f"INCONCLUSIVE {name}: {got}")
            return 2
        state, detail, r, how = got
        if state not in ("SURVIVED", "FLAKY"):   # the copy passes, or fails only tests that read the clock
            print(f"BROKEN COPY: {detail} {r.stdout[-300:]} {r.stderr[-300:]}")
            return 2
        print("baseline  the unchanged copy passes" if state == "SURVIVED" else f"baseline  the unchanged copy fails only timing tests: {detail}")
    with ThreadPoolExecutor(workers(4)) as pool:
        results = list(pool.map(one, [m for m in todo if m[0] != "baseline_unchanged"]))
    for name, got in results:
        if isinstance(got, TimedOut):
            print(f"INCONCLUSIVE {name}: {got}")
            tally["INCONCLUSIVE"] += 1
            survived.append(name)
            continue
        state, detail, r, how = got
        if state == "caught":
            print(f"caught    {name}: {detail[:90]} ({how})")
            tally["caught"] += 1
        elif state == "FLAKY":
            print(f"INCONCLUSIVE {name}: twice, only timing tests failed: {detail}")
            tally["INCONCLUSIVE"] += 1
            survived.append(name)
        elif state == "NO RUN":
            print(f"NO RUN    {name}: {r.stdout[-200:]} {r.stderr[-200:]}")
            tally["SURVIVED"] += 1
            survived.append(name)
        else:
            print(f"SURVIVED  {name}")
            tally["SURVIVED"] += 1
            survived.append(name)
    if not any(tally.values()):   # no result is not a pass
        print("no mutant matched the names, so nothing was tested")
        return 2
    print(f"{tally['caught']} caught, {tally['SURVIVED']} survived, {tally['STALE']} stale, {tally['INCONCLUSIVE']} inconclusive" + (f". Not caught: {survived}" if survived else ""))
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
