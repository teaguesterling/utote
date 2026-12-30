// adapter.js: the client for CONTRACT.md §8, plus the shim that lets a page written for
// claude.use('db') keep calling db.doc(key).get/set/update/onSnapshot. No dependencies.
// Runs in a browser and in Node 18+. In Node 18, set globalThis.crypto from node:crypto, because connectUrl, every queued entry and sealing need crypto.randomUUID. Tested by tests/adapter/.

// This client's version (CHANGELOG.md). An add-on can refuse a core it was not tested with. utote spec it conforms to: README.md.
export const VERSION = '0.15.1';
// Every code a page can see from this client: the ones it raises itself, every code the contract names (CONTRACT.md §0, §12), and every
// code an in-repo server raises (servers/utotepy, servers/utote.php). A refusal with no error field has its HTTP status as e.code, a number.
// A refusal's status is on the error (e.status); one code can come with more than one status. test/errors.test.mjs keeps this complete.
export const ERRORS = Object.freeze(['access_denied', 'authorization_pending', 'bad_host', 'busy', 'capability_not_declared', 'code_used', 'conflict', 'cross_site',
  'dpop_invalid', 'dpop_required', 'engine_unavailable', 'expired_token', 'forbidden', 'gave_up', 'host_changed', 'human_required', 'internal',
  'invalid', 'invalid_archive', 'invalid_body', 'invalid_clear', 'invalid_grant', 'invalid_host', 'invalid_key', 'invalid_manifest',
  'invalid_namespace', 'invalid_options', 'invalid_plan', 'invalid_request', 'invalid_scope', 'invalid_sql', 'invite_used', 'key_conflict',
  'manifest_mismatch', 'method_not_allowed', 'moved', 'no_keys', 'no_vault', 'not_approved', 'not_done', 'not_empty', 'not_found', 'not_initialized',
  'not_latest', 'not_offered', 'not_sealed', 'origin_refused', 'outbox_full', 'plain_documents_present', 'plain_not_allowed',
  'plan_hash_mismatch', 'plan_not_found', 'plan_used', 'refresh_failed', 'refresh_unreadable', 'rollback', 'schema_mismatch',
  'schema_rollback', 'schema_violation', 'seal_failed', 'sealed_collection', 'slow_down', 'tenant_limit', 'timeout', 'too_large', 'too_many_attempts',
  'too_many_matches', 'type_refused', 'unauthenticated', 'unknown_collection', 'unsupported_capability', 'unsupported_grant_type',
  'unsupported_media_type', 'version_required']);

const storage = () => { try { return globalThis.localStorage || null; } catch { return null; } };
// A copy on this device is a convenience. A full localStorage must not fail a write that the store already took.
const keep = (name, value) => { try { storage()?.setItem(name, value); } catch { /* the copy is stale until the next read */ } };

// A missing item is a 404 with code not_found, and only that (B10). Any other 404 (capability_not_declared, unknown_collection,
// not_initialized, or a 404 with no code, such as a proxy's page) is a fault in the store or the app, so get throws it.
export const missingItem = e => e.status === 404 && e.code === 'not_found';   // unlock.js uses it too
function failure(status, data = {}, fallback = 'request failed') {
  return Object.assign(new Error(data.message || fallback), { status, code: data.error || status, hint: data.hint, current: data.current });
}

// req and raw take (method, url, { body, headers }). Anything else as the third argument is refused, because an old positional body
// (utote.js 0.1.0: req(method, url, body, headers)) would be read as options and send nothing. Plain objects only: a Map, a Blob, an array
// or a class instance is a body, not options.
// A plain bag of options: a literal, or Object.create(null). One rule for isOptions and listOptions (B3a).
const isPlain = x => typeof x === 'object' && x !== null && [Object.prototype, null].includes(Object.getPrototypeOf(x));
const isOptions = x => x === undefined || (isPlain(x) && Object.keys(x).every(k => k === 'body' || k === 'headers'));
const badOptions = (method, url) => failure(422, { error: 'invalid_options', message: `${method} ${url}: the third argument is not { body, headers }`,
  hint: 'Pass the body as { body } and the headers as { headers }. Since utote.js 0.2.0, req and raw take the same options.' });

// kv.list and blobs.list take { prefix }. The old blobs.list('pics/') would read as no prefix and list everything, so refuse it first.
const listOptions = (x, name) => {
  if (x === undefined) return { prefix: '' };
  if (isPlain(x) && Object.keys(x).every(k => k === 'prefix') && (x.prefix === undefined || typeof x.prefix === 'string')) return { prefix: x.prefix ?? '' };
  throw failure(422, { error: 'invalid_options', message: `${name}: the argument is not { prefix }`, hint: 'Pass the prefix as { prefix }. Since utote.js 0.3.0, list takes the same options on docs, kv and blobs.' });
};

// A URL parser collapses . and .. even inside fetch, so such a key would reach another route. Refuse it before any request.
const segment = part => {
  if (!part || part === '.' || part === '..' || part.includes('/') || /[\u0000-\u001f\u007f]/.test(part)) {
    throw failure(422, { error: 'invalid_key', message: `${JSON.stringify(part)} cannot be part of a key`, hint: 'Use named segments.' });
  }
  return encodeURIComponent(part);
};
const path = key => String(key).split('/').map(segment).join('/');

// --- Sealing (CONTRACT "Sealed collections"). The server holds no key, so everything it returns is checked here. ---
const toBase64 = bytes => {
  let text = '';
  for (let i = 0; i < bytes.length; i += 0x8000) text += String.fromCharCode(...bytes.subarray(i, i + 0x8000));   // one call overflows the stack on a large body
  return btoa(text);
};
const fromBase64 = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
export { sealBody, openBody, holds, versionId, toBase64, fromBase64, segment, path };   // the unlock layer seals its own documents with these, and checks an account id with segment
// Sorted keys and no spaces, with text left unescaped outside what JSON requires, so another language can produce the same bytes.
// A clear field that is absent is left out.
const canonical = v => Array.isArray(v) ? `[${v.map(canonical).join(',')}]`
  : v && typeof v === 'object' ? `{${Object.keys(v).sort().map(k => `${JSON.stringify(k)}:${canonical(v[k])}`).join(',')}}`
  : JSON.stringify(v);
const binding = (seal, col, key, kid, meta, clear) =>
  new TextEncoder().encode(canonical({ clear, collection: col, key, kid, meta, vault: seal.vault }));
// A version's id, which the next version names in `parents`: a hash of the whole body. It needs no key, so a provider can work it out too,
// and a relay can tell that two copies differ.
async function versionId(body) {
  const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(canonical(body)));
  return Array.from(new Uint8Array(hash), b => b.toString(16).padStart(2, '0')).join('');
}
const pick = (body, names) => Object.fromEntries(names.filter(n => Object.hasOwn(body, n)).map(n => [n, body[n]]));
const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
function mergePatch(target, patch) {
  if (!isObject(patch)) return patch;
  const out = isObject(target) ? { ...target } : {};
  for (const [name, value] of Object.entries(patch)) {
    if (value === null) delete out[name]; else out[name] = mergePatch(out[name], value);
  }
  return out;
}
async function sealBody(seal, col, key, ver, parents, body) {
  if (!isObject(body)) {
    throw failure(422, { error: 'invalid_body', message: 'a sealed document is an object', hint: 'Pass the plain document. The adapter adds the envelope.' });
  }
  const copy = JSON.parse(JSON.stringify(body)), clear = pick(copy, seal.clear);
  for (const [name, value] of Object.entries(clear)) {
    if (typeof value !== 'string') throw failure(422, { error: 'invalid_clear', message: `clear field ${name} must be text`, hint: 'Write it as text, or leave it out of clear. A number can differ between languages, and the document would not open.' });
    delete copy[name];
  }
  const iv = crypto.getRandomValues(new Uint8Array(12)), meta = { ver, parents };
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: binding(seal, col, key, seal.kid, meta, clear) }, seal.key, new TextEncoder().encode(JSON.stringify({ data: copy, writer: seal.writer, written_at: new Date().toISOString() })));   // a device's clock: for showing a person, never for ordering
  return { clear, meta, sealed: { v: 1, alg: 'A256GCM', kid: seal.kid, iv: toBase64(iv), ct: toBase64(new Uint8Array(ct)) } };
}
const holds = (seal, kid) => kid === seal.kid || Object.hasOwn(seal.older ?? {}, kid);
// With no seal for a collection, a body in exactly the envelope shape is ciphertext that this device cannot open (CONTRACT.md: a sealed
// collection holds only this shape). A locked read says the doc exists, and data() throws no_keys, so a page never shows the envelope
// as the document (owner, 2026-11-16, roadmap 2.2). Decided by shape, not by the manifest, so cached stays synchronous and plain reads
// need no extra request. A plain doc that an app wrote in this shape reads as locked: accepted, because it fails closed (datastore).
const isEnvelope = body => !!body && typeof body === 'object' && !Array.isArray(body) && Object.keys(body).sort().join() === 'clear,meta,sealed'
  && !!body.sealed && typeof body.sealed === 'object' && !Array.isArray(body.sealed) && Number.isInteger(body.sealed.v);
const lockedRead = (col, docKey) => failure(422, { error: 'no_keys', message: `${col}/${docKey}: this device holds no key for ${col}, so the doc cannot be opened`, hint: 'Unlock first, or name the collection in useKeys. exists and version are still true.' });
async function openBody(seal, col, docKey, version, body) {
  const broken = why => failure(502, { error: 'seal_failed', message: `${col}/${docKey}: ${why}`, hint: 'The store returned something this key did not seal. Do not trust this reply. Check the key, then the store.' });
  const e = body?.sealed, meta = body?.meta;
  if (!e || e.v !== 1 || e.alg !== 'A256GCM' || !isObject(meta)) throw broken('no envelope that this client can read');
  const older = seal.older ?? {};
  const key = e.kid === seal.kid ? seal.key : Object.hasOwn(older, e.kid) ? older[e.kid] : null;
  if (!key) throw broken(`sealed with key ${JSON.stringify(e.kid)}, and this client holds ${[seal.kid, ...Object.keys(older)].map(k => JSON.stringify(k)).join(', ')}`);
  if (meta.ver !== version) throw broken(`the envelope is version ${meta.ver}, and the store says ${version}`);
  if (!Array.isArray(meta.parents) || !meta.parents.every(p => typeof p === 'string')) throw broken('meta needs parents as a list');
  const clear = isObject(body.clear) ? body.clear : {};   // as stored, so a page with another list can open it. The tag covers it, so a field that a server adds fails.
  let inner;
  try {
    inner = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(e.iv), additionalData: binding(seal, col, docKey, e.kid, meta, clear) }, key, fromBase64(e.ct))));
  } catch { throw broken('it did not decrypt with this key and binding'); }
  if (!isObject(inner.data) || typeof inner.writer !== 'string' || typeof inner.written_at !== 'string') throw broken('the sealed part needs data, writer and written_at');
  return { ...inner.data, ...clear };
}

// --- Key-bound tokens (CONTRACT §7, DPoP: RFC 9449 subset). The store refuses a bound token that comes without a proof from its key. ---
const b64url = bytes => toBase64(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
const sha256 = async text => b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))));
const jsonPart = value => b64url(new TextEncoder().encode(JSON.stringify(value)));
// Not extractable: a script in the page can sign with it while it runs, and cannot take it away.
export async function makeKeyPair() { return crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']); }
// The export also holds key_ops and ext, and the store takes only these four members.
const publicJwk = async publicKey => { const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', publicKey); return { kty, crv, x, y }; };
// RFC 7638: the members in this order, with no spaces.
export async function thumbprintOf(publicKey) { const { crv, kty, x, y } = await publicJwk(publicKey); return sha256(JSON.stringify({ crv, kty, x, y })); }
// One proof per request, made at send time, so a resend has its own jti. Without a token (a redeem) there is no ath.
export async function dpopProof(keyPair, method, url, token) {
  const u = new URL(url);
  const payload = { jti: b64url(crypto.getRandomValues(new Uint8Array(16))), htm: method, htu: u.origin + u.pathname, iat: Math.floor(Date.now() / 1000) };
  if (token !== undefined) payload.ath = await sha256(token);
  const signing = `${jsonPart({ typ: 'dpop+jwt', alg: 'ES256', jwk: await publicJwk(keyPair.publicKey) })}.${jsonPart(payload)}`;
  const signature = await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keyPair.privateKey, new TextEncoder().encode(signing));   // r||s, as JWS wants
  return `${signing}.${b64url(new Uint8Array(signature))}`;
}
// IndexedDB keeps a CryptoKey without exporting it. Database ds-keys, store keys: 'pending' holds the key for the next connect flow,
// and the ath of a token holds { keyPair, base, ns } for that token. A grant with a refresh token adds { refresh, issued, expires }, in
// milliseconds: the refresh token lives here, beside its key, and never in Web Storage (CONTRACT §12). Rejects if the database cannot be
// opened, as with blocked site data.
const keyring = async (mode, run) => {
  const db = await new Promise((done, fail) => {
    const open = indexedDB.open('ds-keys', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('keys');
    open.onsuccess = () => done(open.result);
    open.onerror = () => fail(open.error);
  });
  try {
    return await new Promise((done, fail) => {
      const tx = db.transaction('keys', mode), request = run(tx.objectStore('keys'));
      tx.oncomplete = () => done(request?.result);
      tx.onerror = tx.onabort = () => fail(tx.error);
    });
  } finally { db.close(); }
};
// The record kept for this token, or none. No database, or one that cannot be read, means Bearer, as before this release.
const keptRecord = async token => {
  if (typeof indexedDB === 'undefined') return undefined;
  try { const name = await sha256(token); return await keyring('readonly', os => os.get(name)); } catch { return undefined; }
};
// When a grant enters the last 10% of its life, or null for a grant with no refresh token.
const dueOf = r => r?.refresh && r.expires > r.issued ? r.issued + 0.9 * (r.expires - r.issued) : null;
// Deletes the key kept for the token in a string that this device no longer holds.
const dropKey = async cs => {
  if (!cs || typeof indexedDB === 'undefined') return;
  try { const name = await sha256(Store.parse(cs).token); await keyring('readwrite', os => os.delete(name)); } catch { /* no database, so no key */ }
};
// The pending key, made once and kept until a redeem uses it. Null if it cannot be kept: a grant bound to a key that is gone after
// a reload would lock this device out. Two tabs can make one at once, so the one stored first wins, and both use it.
let pendingJkt = null;                     // its thumbprint, for connectUrl, which cannot wait
async function pendingKey() {
  if (typeof indexedDB === 'undefined') return null;
  try {
    let keyPair = await keyring('readonly', os => os.get('pending'));
    if (!keyPair) {
      const made = await makeKeyPair();
      keyPair = await keyring('readwrite', os => {
        const found = os.get('pending');
        found.onsuccess = () => { if (!found.result) os.put(made, 'pending'); };
        return found;
      }) ?? made;
    }
    pendingJkt = await thumbprintOf(keyPair.publicKey);
    return keyPair;
  } catch { pendingJkt = null; return null; }
}
// PKCE (CONTRACT §12). connectUrl cannot wait for a digest, so the verifier and its S256 challenge are made at page load. The verifier is a
// one-time value for one flow, not a secret: it grants nothing without the code, which is single use and bound to one origin.
let pendingPkce = null;                    // { verifier, challenge }
const REFRESH_WAIT_MS = 3000;              // how long a request waits for a refresh before it goes with the still-valid token
async function preparePkce() {
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  pendingPkce = { verifier, challenge: await sha256(verifier) };
}

// POST /oauth/token. Its proof has htu <base>/oauth/token and no ath, because the request sends no token: never Bearer beside DPoP.
async function tokenRequest(base, form, key) {
  const url = base + '/oauth/token';
  const headers = { 'Content-Type': 'application/x-www-form-urlencoded', ...(key ? { DPoP: await dpopProof(key, 'POST', url) } : {}) };
  const r = await fetch(url, { method: 'POST', redirect: 'error', headers, body: new URLSearchParams(form).toString() });   // a code or a refresh token goes to no other host
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw failure(r.status, data);
  return data;
}
// A modern store answers discovery to any origin, and a store from before OAuth has no such route. Only a fetch rejection or a readable 404
// is the older store's answer. true: a valid metadata document, so a modern store. false: older. null: any other reply, or none in time,
// from a store that could be modern. That is not permission to treat it as older.
const discovers = async base => {
  let timer;
  const ask = (async () => {
    const r = await fetch(base + '/.well-known/oauth-authorization-server');
    if (r.status === 404) return false;
    return r.ok && typeof (await r.json()).token_endpoint === 'string' ? true : null;
  })().catch(e => e instanceof TypeError && e.status === undefined ? false : null);   // fetch rejects with a TypeError. Unreadable JSON is another matter
  try { return await Promise.race([ask, new Promise(done => { timer = setTimeout(() => done(null), REFRESH_WAIT_MS); })]); } finally { clearTimeout(timer); }
};
// Spends a connect code. Returns { cs, refresh, expiresIn }. An older store has no /oauth/token. A browser cannot read its 404, because
// the store sends no CORS headers for a route it lacks, so fetch rejects. The code is then unspent, and the deprecated alias takes it,
// with the same rules and its own proof. A refusal is never retried there. A store that answers discovery is modern and only failed
// once, so the error goes to the person, who retries: the alias would make a grant with no refresh token, which ends with no warning.
// The reply names the store that every later request goes to, with its token. It must be the store that was asked, because that one is the
// person's choice. The caller has kept nothing yet, and nothing has gone to the other name.
function sameStore(host, cs) {
  const at = h => { try { return new URL(Store.baseFor(h)).origin; } catch { return h; } };   // 1.2.3.999 is no address, and no origin equals it
  let named = null;
  try { named = Store.parse(cs).host; } catch { /* the reply names no store */ }
  if (named !== null && (named === host || (Store.validHost(named) && at(named) === at(host)))) return cs;
  throw failure(502, { error: 'host_changed', message: named === null ? `the store at ${host} answered with no address of a store` : `the store at ${host} answered with the address of another store`,
    hint: 'Do not trust this reply. If the store has another public address, connect to that address.' });
}
async function redeemCode(host, code, key, verifier) {
  const base = Store.baseFor(host), pkce = verifier ? { code_verifier: verifier } : {};
  let data;
  try { data = await tokenRequest(base, { grant_type: 'authorization_code', code, ...pkce }, key); } catch (e) {
    if (e.status !== 404 && !unreachable(e)) throw e;   // a refusal is never retried on the alias
    if (await discovers(base) !== false) throw e;   // modern, or too slow to tell: the person retries
    const url = base + '/connect/redeem';
    const headers = { 'Content-Type': 'application/json', ...(key ? { DPoP: await dpopProof(key, 'POST', url) } : {}) };
    const r = await fetch(url, { method: 'POST', redirect: 'error', headers, body: JSON.stringify({ code, ...pkce }) });
    const old = await r.json().catch(() => ({}));   // a proxy's error page is not JSON
    if (!r.ok) throw failure(r.status, old);
    return { cs: sameStore(host, old.connection_string) };   // the alias gives no refresh token
  }
  return { cs: sameStore(host, data.connection_string), refresh: data.refresh_token, expiresIn: data.expires_in };
}
// The store's words can echo what it was sent, so an invalid_grant here gets the adapter's words. A 410 moved keeps the store's.
const refreshRefused = e => e.code !== 'invalid_grant' ? e : failure(400, { error: 'invalid_grant', message: 'the store no longer extends the grant of this device',
  hint: 'Connect this device again. Until then, requests work only while the grant lasts.' });
// The record is read again first, because another tab may have refreshed already. Two tabs that send one token at once both get the
// current pair from the store, so no lock across tabs is needed.
async function refreshGrant(S, now) {
  const name = await sha256(S.token);
  const kept = await keyring('readonly', os => os.get(name));
  S.due = dueOf(kept);
  if (S.due === null || now < S.due) return false;
  let data;
  try { data = await tokenRequest(S.base, { grant_type: 'refresh_token', refresh_token: kept.refresh }, S.key); } catch (e) { throw refreshRefused(e); }
  if (data.access_token !== S.token || typeof data.refresh_token !== 'string') {
    throw failure(502, { error: 'refresh_failed', message: 'the store answered a refresh with another token', hint: 'Do not trust this reply. Connect this device again.' });
  }
  const issued = Date.now(), expires = Number.isFinite(data.expires_in) ? issued + data.expires_in * 1000 : undefined;
  // One transaction from the read to the write, so a record that forget deleted in the meantime stays deleted. This still returns true then,
  // and that is harmless. A late reply in another tab can write an older pair over a newer one. That heals itself: the store answers a
  // replaced token from the same key with the current pair (CONTRACT §12).
  await keyring('readwrite', os => {
    const found = os.get(name);
    found.onsuccess = () => { if (found.result) os.put({ ...found.result, refresh: data.refresh_token, issued, expires }, name); };
    return found;
  });
  S.due = dueOf({ refresh: data.refresh_token, issued, expires }); S.refreshError = null; S.refreshUnread = false;
  return true;
}

// --- The offline queue. An entry is a merge patch, because a function cannot survive a reload and a version means nothing later. ---
// failure() sets a status on every reply, so only fetch itself rejects with a TypeError and none.
const unreachable = e => e instanceof TypeError && e.status === undefined;
// A store that asks for time, as the daemon's 429 does. The adapter gives its own verdicts on a document a 502 too, and those never pass by waiting.
const temporary = e => e.status === 429 || (e.status >= 500 && e.code !== 'seal_failed' && e.code !== 'rollback');
let lastQueued = 0;                        // two writes in one millisecond keep their order
const outboxBinding = (ns, e) => new TextEncoder().encode(`ds-outbox|${ns}|${e.col}|${e.key}|${e.id}`);
// The patch in an entry, or null if this device lacks the key that sealed it.
async function openEntry(seal, ns, e) {
  if (!e.sealed) return e.patch;
  const { kid, iv, ct } = e.sealed, older = seal?.older ?? {};
  const key = seal && kid === seal.kid ? seal.key : Object.hasOwn(older, kid) ? older[kid] : null;
  if (!key) return null;
  try {
    return JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(iv), additionalData: outboxBinding(ns, e) }, key, fromBase64(ct))));
  } catch { throw failure(502, { error: 'seal_failed', message: `${e.col}/${e.key}: a queued write did not open with this key`, hint: 'The entry changed on this device, or the key is not the one that sealed it.' }); }
}

export class Store {
  static parse(cs) {                       // ds://<token>@<host>/<provider>/<app>/<instance>
    const m = /^ds:\/\/([^@]+)@([^/]+)\/(.+)$/.exec(cs.trim());
    if (!m) throw new Error('bad connection string');
    return { token: m[1], host: m[2], ns: m[3] };
  }
  // A person types this. Only a name and an optional port, so nothing can steer the URL it goes into.
  static validHost(text) {
    const m = typeof text === 'string' && /^[a-z0-9]([a-z0-9.-]*[a-z0-9])?(:(\d{1,5}))?$/i.exec(text);
    return !!m && (m[3] === undefined || (+m[3] >= 1 && +m[3] <= 65535));
  }
  // The store this app uses on this device. The connection string is the one record of it. Null means the person has not chosen, on this device.
  static where({ key = 'ds' } = {}) {
    try { const { host } = Store.parse(storage()?.getItem(key) ?? ''); return Store.validHost(host) ? host : null; } catch { return null; }
  }
  // Removes the string from this device at once, before the first await, then the key kept for its token. The token stays valid until
  // an admin revokes it, and a bound one opens nothing without the key.
  static async forget({ key = 'ds' } = {}) {
    const cs = storage()?.getItem(key);
    storage()?.removeItem(key);
    await dropKey(cs);
  }
  static baseFor(host) { return (/^(localhost|127\.0\.0\.1)(:|$)/.test(host) ? 'http://' : 'https://') + host; }
  // With no key, a browser looks for one kept for this token, and signs only if it finds one. Otherwise Bearer, so a pasted
  // string beside a bound connection still works.
  // kept is the ds-keys record, when the caller has read it already. It carries the grant's life, so the store knows when to refresh.
  static async connect(cs, { key, kept } = {}) {
    const parsed = Store.parse(cs);
    if (kept === undefined) kept = await keptRecord(parsed.token);   // with a key passed in too, because the record holds the grant's life
    const store = new Store({ ...parsed, key: key ?? kept?.keyPair });
    if (!store.transport) store.due = dueOf(kept);
    const me = await store.req('GET', '/whoami');
    const grant = me.grants.find(g => store.ns === g.ns || store.ns.startsWith(g.ns + '/') || g.ns === '');
    store.rights = grant ? grant.rights : [];
    keep(`ds-rights:${store.base}:${store.ns}`, JSON.stringify(store.rights));
    return store;
  }
  // With offline, a store that cannot be reached is the same store, with the rights of its last answer. It is never a reason to use another one.
  // The key is looked up once, so a store opened offline signs its outbox when the store answers again.
  static async reopen(cs, offline, { key, kept } = {}) {
    const parsed = Store.parse(cs);
    if (kept === undefined) kept = await keptRecord(parsed.token);
    key ??= kept?.keyPair;
    try { return await Store.connect(cs, { key, kept: kept ?? null }); } catch (e) {
      const store = offline && unreachable(e) ? new Store({ ...parsed, key }) : null;
      if (store) store.due = dueOf(kept);
      const rights = store && storage()?.getItem(`ds-rights:${store.base}:${store.ns}`);
      if (!rights) throw e;
      store.rights = JSON.parse(rights); store.offline = true;
      return store;
    }
  }
  // This device's saved connection, only if it is for exactly ns: 'a/b/c' never opens a saved 'a/b' or 'a/b/c2'. Otherwise null, with no
  // request. It reads only the saved string, never the fragment or location, and redeems nothing: a store's host is never read from a
  // link. A saved string that does not parse, or whose host is not a host name, is treated as none, as Store.where treats it (B5).
  static async open(ns, { key = 'ds', offline = false } = {}) {
    if (typeof ns !== 'string' || !ns) throw failure(422, { error: 'invalid_namespace', message: 'Store.open needs a namespace, such as <provider>/<app>/<instance>', hint: 'Pass the namespace as a string.' });
    const cs = storage()?.getItem(key);
    let parsed = null;
    try { parsed = cs ? Store.parse(cs) : null; } catch { return null; }
    if (!parsed || !Store.validHost(parsed.host) || parsed.ns !== ns) return null;
    return Store.reopen(cs, offline);
  }
  // Redeems the single-use code from a connect redirect, through POST /oauth/token. Returns the connection string. With a key, the proof
  // binds the new grant to it. verifier is the PKCE verifier of a code that has a challenge, and only then.
  static async redeem(host, code, key, verifier) { return (await redeemCode(host, code, key, verifier)).cs; }
  // Starts the connect flow. The state ties the redirect to this tab, so a stranger's link cannot
  // connect this app to the stranger's store.
  static connectUrl(host, app, { manifest, key = 'ds_state', saveAs = 'ds' } = {}) {
    if (!Store.validHost(host)) throw failure(422, { error: 'invalid_host', message: `${JSON.stringify(host)} is not a store's address`, hint: 'Use a name and an optional port, such as store.example.com or localhost:8787.' });
    const state = crypto.randomUUID().replaceAll('-', '');
    globalThis.sessionStorage.setItem(key, state);
    globalThis.sessionStorage.setItem(`${key}_host`, host);   // the redirect carries only a code, so the chosen store has to wait here
    globalThis.sessionStorage.setItem(`${key}_for`, saveAs);  // and so does the key it is for, so a code fits only the fromLocation call that asked. There is one state slot, so a second connectUrl replaces the first: a page finishes one flow before it starts another
    // Set or removed, every time: a verifier left by another flow, sent for a code with no challenge, is 400 invalid_grant.
    if (pendingPkce) globalThis.sessionStorage.setItem(`${key}_verifier`, pendingPkce.verifier); else globalThis.sessionStorage.removeItem(`${key}_verifier`);
    const pkce = pendingPkce;
    pendingPkce = null; preparePkce().catch(() => {});   // one verifier per authorization request (RFC 7636 §4.1): a second call gets a new one, or none yet
    const back = new URL(location.href);
    back.hash = ''; back.searchParams.set('ds_state', state);
    // Synchronous, so a page can write location = Store.connectUrl(...). fromLocation readies the pending key and PKCE at boot. Before that,
    // the code is tied to no key and has no challenge, and the redeem's proof still binds the grant.
    const q = new URLSearchParams({ app, return: back.href, ...(manifest ? { manifest } : {}), ...(pendingJkt ? { dpop_jkt: pendingJkt } : {}),
      ...(pkce ? { code_challenge: pkce.challenge, code_challenge_method: 'S256' } : {}) });
    return `${Store.baseFor(host)}/connect?${q}`;
  }
  // Page boot: redeem #code= if this tab started the flow, remove it from the URL, and keep the
  // string for this origin only. A code with the wrong state or no state is dropped unread.
  // A code that this tab started for another saveAs stays in the URL, for the call with that key.
  // This reads only the default state slot, so leave connectUrl's key option at its default: with another key, nothing connects.
  // An invite link has no state, because a stranger sent it. It connects only if the app passes
  // confirmInvite, and that function agrees after showing its user the store's host and, as { replaces }, the host of the
  // connection it would overwrite (null if none).
  // A redeem signs with the pending key, so the grant is bound to it, and then the key is kept under the token's ath. With no place
  // to keep a key, the redeem sends no proof, and the grant is bearer, as before this release.
  static async fromLocation(host, { key = 'ds', confirmInvite, offline = false } = {}) {
    const fragment = new URLSearchParams(location.hash.slice(1));
    const code = fragment.get('code');
    const keyPair = await pendingKey();    // at boot, so a later connectUrl can tie its code to this key
    if (!pendingPkce) await preparePkce();  // and give it a challenge
    let redeemed = null;
    const redeemHere = async (at, verifier) => {
      const { cs, refresh, expiresIn } = await redeemCode(at, code, keyPair ?? undefined, verifier ?? undefined);
      const replaced = storage()?.getItem(key);   // its token stays valid, so its key goes once the new string is written
      if (!keyPair) { storage()?.setItem(key, cs); await dropKey(replaced); return; }
      const { token, host: where, ns } = Store.parse(cs), name = await sha256(token), issued = Date.now();
      // A bearer grant gets no refresh token, and the alias gives none. The life comes from the token reply.
      const kept = { keyPair, base: Store.baseFor(where), ns, ...(refresh && Number.isFinite(expiresIn) ? { refresh, issued, expires: issued + expiresIn * 1000 } : {}) };
      // One transaction, then the string: a failure leaves neither the record nor the string, and this page alone keeps the connection.
      try { await keyring('readwrite', os => { os.put(kept, name); return os.delete('pending'); }); } catch { redeemed = { cs, key: keyPair, kept: null }; return; }
      storage()?.setItem(key, cs);
      redeemed = { cs, key: keyPair, kept };
      await dropKey(replaced);
      await pendingKey();                  // a new one, for the next flow
    };
    if (code) {
      const given = new URLSearchParams(location.search).get('ds_state');
      const expected = globalThis.sessionStorage?.getItem('ds_state');
      const chosen = globalThis.sessionStorage?.getItem('ds_state_host');
      // A tab from before this release has no _for, and uses the key of this call. A matching state for another key is not ours: leave the code, the URL and the state for the call that is.
      if (expected && given === expected && (globalThis.sessionStorage.getItem('ds_state_for') ?? key) !== key) { const saved = storage()?.getItem(key); return saved ? Store.reopen(saved, offline) : null; }
      const clean = new URLSearchParams(location.search); clean.delete('ds_state');
      const rest = clean.toString();
      history.replaceState(null, '', location.pathname + (rest ? `?${rest}` : ''));
      if (expected && given === expected) {
        const verifier = globalThis.sessionStorage.getItem('ds_state_verifier');   // none from a tab that began before page load or before this release
        globalThis.sessionStorage.removeItem('ds_state');
        globalThis.sessionStorage.removeItem('ds_state_host');
        globalThis.sessionStorage.removeItem('ds_state_for');
        try { await redeemHere(chosen ?? host, verifier); } finally { globalThis.sessionStorage.removeItem('ds_state_verifier'); }
      } else if (fragment.get('invite') === '1' && Store.validHost(fragment.get('host')) && confirmInvite && await confirmInvite(fragment.get('host'), { replaces: Store.where({ key }) })) {
        await redeemHere(fragment.get('host'));   // an invite's code has no key tied to it and no challenge, and a proof still binds the grant
      }
    }
    const cs = redeemed?.cs ?? storage()?.getItem(key);
    return cs ? Store.reopen(cs, offline, { key: redeemed?.key, kept: redeemed?.kept }) : null;
  }

  // transport stands in for fetch, for a provider in the page. It checks no token, so there is nothing to bind: a key given with it is dropped.
  // key is a CryptoKeyPair. With it, every request is signed.
  constructor({ token, host, ns, transport, key }) {
    this.token = token; this.base = Store.baseFor(host); this.ns = ns; this.rights = []; this.transport = transport; this.offline = false;
    this.key = transport ? undefined : key;
    this.versions = new Map();             // 'col/key' → last version seen, across handles
    this.written = new Map();              // 'col/key' → last version this adapter wrote
    this.inflight = new Map();             // 'col/key' → writes that have been sent and not answered. A poll that reads such a key waits (see writing)
    this.holds = new Set();                // one per live subscription: judges the versions that it held back, once a write ends
    this.seals = new Map();                // collection → { key, kid, clear, vault, writer }
    this.keyCheck = null;                  // unlock.js: awaited before a sealed write. It rejects if the keys were replaced. keyCheck(false) sends no request
    this.lockedBy = null;                  // unlock.js: why it took the keys away, until useKeys gives new ones
    this.keyMissing = null;                // unlock.js: awaited when a document names a key that this Store does not hold: keyMissing(collection, kid, asks). It rejects if the keys were replaced
    this.asks = 0;                         // how many such checks began. `asks` above is this number when the document arrived: a later check covers it
    this.keyed = false; this.plainNames = new Set(); this.plainChecked = new Map();
    this.pinned = null; this.unchecked = false; this.rechecking = null; this.blocked = new Map(); this.schemaSeen = 0;   // pin(): collection → sealed, per the page's own copy. blocked: collection or '*' → the error that stops requests
    this.high = new Map();                 // 'col/key' → highest version accepted. It never falls, unlike versions.
    this.heads = new Map();                // 'col/key' → { version, id } of the newest version held, to name as a parent
    this.due = null;                       // when the grant enters its last 10% of life, from the ds-keys record. Null: no refresh
    this.refreshing = null; this.refreshError = null; this.refreshUnread = false;
  }
  // Extends a grant in the last 10% of its life (CONTRACT §12). Resolves true if it refreshed. now judges whether the grant is due, and
  // the new life counts from the reply. A refusal rejects, and the record and the string stay as they were. One refresh at a time per store.
  refreshIfDue(now = Date.now()) {
    if (this.transport || !this.key || this.due === null || now < this.due) return Promise.resolve(false);
    return this.refreshing ??= refreshGrant(this, now).finally(() => { this.refreshing = null; });
  }
  // { weeks: { key: <CryptoKey>, kid: 'k2', older: { k1: <CryptoKey> }, clear: ['monday'] } }. `key` seals every write. `older` only opens,
  // chosen by the kid that a document names, so a rotation does not end reads. The app names clear fields, not the manifest,
  // because a server that could widen the list could read those fields. `vault` is a random id, made once with the key
  // and kept with it, never taken from the server: the data keeps it when it moves to another path or another provider.
  // `writer` is for a client with no localStorage. It goes inside the ciphertext.
  // `plain` names collections that are meant to be readable. After useKeys, a write to any other collection is refused here, before it is sent.
  useKeys(collections, { vault, writer, plain = [] } = {}) {
    if (typeof vault !== 'string' || !vault) throw failure(422, { error: 'no_vault', message: 'useKeys needs a vault id', hint: 'Make a random id once, with the key, and keep it with the key. Two instances must not share one.' });
    let id = writer ?? storage()?.getItem(`ds-writer:${vault}`);
    if (!id) { id = crypto.randomUUID(); keep(`ds-writer:${vault}`, id); }
    if (this.pinned) this.pinAgrees(Object.keys(collections), plain);   // before any state changes
    for (const [col, spec] of Object.entries(collections)) this.seals.set(col, { clear: [], ...spec, vault, writer: id });
    this.lockedBy = null;
    this.keyed = true; for (const col of plain) if (!this.pinned || this.pinned.has(col)) this.plainNames.add(col);   // a name outside the bundle stays refused
    return this;
  }
  // The manifest bundled with the page is the authority on sealing, not the relay (CONTRACT §8, pinned manifest). `bundled` is the page's own copy.
  // The page's keys and plain names must agree with it. A plain name is for a collection that the bundle calls plain. A key is for one that it calls sealed.
  pinAgrees(keyed, plain, pinned = this.pinned) {
    for (const col of keyed) if (pinned.get(col) === false) throw this.mismatch(col, 'the page holds a key for it, and the bundled manifest calls it plain');
    for (const col of plain) if (pinned.get(col) === true) throw this.mismatch(col, 'the page lists it as plain, and the bundled manifest calls it sealed');
  }
  mismatch(col, why) {
    return failure(422, { error: 'manifest_mismatch', message: `${col}: ${why}`, hint: 'Do not trust this store for that collection. Check the bundled manifest and the relay.' });
  }
  async pin(bundled) {
    const docs = bundled?.needs?.docs;
    if (!docs || typeof docs !== 'object') throw failure(422, { error: 'invalid_manifest', message: 'pin needs the manifest bundled with the page', hint: 'Pass the object that the page was built with.' });
    const pinned = new Map(Object.entries(docs).map(([col, spec]) => [col, spec?.sealed !== false]));
    this.pinAgrees(this.seals.keys(), this.plainNames, pinned);
    this.pinned = pinned; this.keyed = true;   // a standing block stays until a check passes
    this.plainNames = new Set([...pinned].filter(([, sealed]) => !sealed).map(([col]) => col));
    this.plainChecked.clear();
    return this.checkPinned();
  }
  // Reads the served manifest and compares it with the bundle. A read that fails leaves the pin unchecked: the bundle still decides sealing,
  // and the next request that the store answers checks again, once. A block clears only when a check passes. An answer that cannot be read is not a pass.
  async checkPinned() {
    let served;
    try { served = await this.manifest(); } catch (e) { this.unchecked = true; return { checked: false, reason: e.code ?? 'unreachable' }; }
    const schema = served?.schema, floorKey = `ds-schema:${this.ns}`;
    if (typeof schema !== 'number' || !Number.isFinite(schema) || !served?.needs?.docs || typeof served.needs.docs !== 'object') {
      const e = failure(502, { error: 'invalid_manifest', message: 'the store served a manifest with no numeric schema or no needs.docs', hint: 'Do not trust this reply. Check the store.' });
      this.blocked.set('*', e); this.unchecked = true; throw e;   // stands until a check passes: a later failed read does not forget it
    }
    let stored = 0; try { stored = Number(storage()?.getItem(floorKey) ?? 0) || 0; } catch { /* no floor seen on a first read */ }
    const floor = this.schemaSeen = Math.max(this.schemaSeen, stored);   // kept even if a check below throws
    if (schema < floor) {
      const e = failure(502, { error: 'schema_rollback', message: `the store served schema ${schema}, and this device has seen ${floor}`, hint: 'The store went backward. Do not trust this reply.' });
      this.blocked.set('*', e); this.unchecked = false; throw e;   // the block stands until a pin passes
    }
    for (const [col, sealed] of this.pinned) {
      const theirs = served.needs.docs[col];
      if (theirs && (theirs.sealed !== false) !== sealed) {
        const e = this.mismatch(col, sealed ? 'the store calls it plain, and the bundled manifest calls it sealed' : 'the store calls it sealed, and the bundled manifest calls it plain');
        this.blocked.set(col, e); this.unchecked = false; throw e;
      }
    }
    this.schemaSeen = Math.max(floor, schema); keep(floorKey, String(this.schemaSeen));
    this.blocked.clear(); this.unchecked = false;
    return { checked: true, schema };
  }
  // A server's own refusal comes too late, because it has already received the text. With no useKeys, the manifest says what is sealed:
  // this is for the honest mistake, since a client that named its keys never asks the server.
  // A where is text from the app too, so a list with one passes the same check.
  async refuseUnsealed(col, what = 'this write') {
    const refuse = () => failure(422, { error: 'no_keys', message: `${col} has no key on this device, so ${what} would send plain text`, hint: 'Name it in useKeys. If it is meant to be readable, list it in the plain option of useKeys and set "sealed": false in the manifest.' });
    if (this.keyed) { if (!this.plainNames.has(col)) throw this.lockedBy ?? refuse(); return; }
    if (!this.plainChecked.has(col)) {
      const said = `ds-plain:${this.base}:${this.ns}:${col}`;
      // Only a manifest that names the collection with sealed: false permits a write. Absent is not plain: it could be a typo, or sealed later.
      const answer = await this.manifest().then(m => {
        const plain = m?.needs?.docs?.[col]?.sealed === false;
        if (plain) keep(said, '1'); else storage()?.removeItem(said);
        return { plain };
      }, e => {   // not recorded, so the next call asks again. A store that can answer is asked again. With no reply at all, a past plain answer stands. That is safe because a
        // conforming store never changes a name's sealing, even after it drops the name. The exception: a store upgraded from a release with no sealing memory forgets a name that migrate dropped before then.
        if (unreachable(e) && storage()?.getItem(said) === '1') return null;
        throw e.status === 403 ? refuse() : e;   // a grant that cannot read the manifest must name its collections in useKeys
      });
      if (!answer) return;
      this.plainChecked.set(col, answer.plain);
    }
    if (!this.plainChecked.get(col)) throw refuse();
  }
  // The queue holds a patch in plain form only with positive evidence that the collection is plain. An unanswered manifest is none.
  knownPlain(col) { return this.keyed ? this.plainNames.has(col) : storage()?.getItem(`ds-plain:${this.base}:${this.ns}:${col}`) === '1'; }
  can(right) { return this.rights.includes(right) || this.rights.includes('admin'); }

  async raw(method, url, options) {
    if (!isOptions(options)) throw badOptions(method, url);   // before anything is sent, a refresh included
    const { body, headers = {} } = options ?? {};
    // Before a request, the token is still valid, so a failed refresh never fails the request, and the request waits for it only a short
    // time. The failure is kept on the store, and a refusal is not tried again by this store. A refresh with no readable reply is tried
    // again only while the store cannot be reached: once a request reaches it, the refusal was unreadable, as a store sends no CORS
    // headers on an unknown refresh token (CONTRACT §0).
    if (this.due !== null && Date.now() >= this.due && !this.refreshing) {
      const failed = e => {
        this.refreshError = e;
        if (unreachable(e)) this.refreshUnread = true; else if (e.code === 'refresh_failed' || !temporary(e)) this.due = null;
      };
      let timer;
      await Promise.race([this.refreshIfDue().catch(failed), new Promise(done => { timer = setTimeout(done, REFRESH_WAIT_MS); })]);
      clearTimeout(timer);
    }
    if (this.unchecked && !url.endsWith('/manifest')) await (this.rechecking ??= this.checkPinned().finally(() => { this.rechecking = null; }));   // an unanswered check, tried again before the next request. A throw fails this request
    if (this.blocked.size && !url.endsWith('/manifest')) {
      const named = /\/docs\/([^/?]+)/.exec(url);
      const stop = this.blocked.get('*') ?? (named && this.blocked.get(decodeURIComponent(named[1])));
      if (stop) throw stop;
    }
    const isBytes = body instanceof Blob || body instanceof ArrayBuffer || ArrayBuffer.isView(body);
    // The URL as sent, so the proof's htu has its percent-encoding. Never a DPoP header with Bearer: the store refuses that pair.
    const target = this.base + url;
    const auth = this.key ? { Authorization: `DPoP ${this.token}`, DPoP: await dpopProof(this.key, method, target, this.token) } : { Authorization: `Bearer ${this.token}` };
    const r = await (this.transport ?? fetch)(target, {
      method,
      headers: { ...auth, ...(body !== undefined && !isBytes ? { 'Content-Type': 'application/json' } : {}), ...headers },
      body: body === undefined ? undefined : isBytes ? body : JSON.stringify(body),
    });
    if (r.ok && this.refreshUnread) {
      this.refreshUnread = false; this.due = null;
      this.refreshError = failure(null, { error: 'refresh_unreadable', message: 'the store did not answer the refresh in a form this page can read',
        hint: 'Requests still work while the grant lasts. If this continues, connect this device again.' });
    }
    if (!r.ok && r.status !== 304) throw failure(r.status, await r.json().catch(() => ({})), r.statusText);
    return r;
  }
  async req(method, url, options) { return (await this.raw(method, url, options)).json(); }
  // A poll can read a write's version before the reply tells this page that the write was its own. So a subscription holds back a version
  // that it reads while a write to that key is in flight, and judges it when the last such write ends, by which time written is set.
  async writing(key, send) {
    this.inflight.set(key, (this.inflight.get(key) ?? 0) + 1);
    try { return await send(); } finally {
      const left = this.inflight.get(key) - 1;
      if (left) this.inflight.set(key, left); else { this.inflight.delete(key); for (const settle of [...this.holds]) settle(key); }
    }
  }
  nsPath(rest) { return `/ns/${this.ns}${rest}`; }
  // The highest version of a sealed document ('col/key') that this device accepted: in memory, and in localStorage for the next load.
  highest(id) { return Math.max(this.high.get(id) ?? 0, Number(storage()?.getItem(`ds-high:${this.ns}:${id}`) ?? 0)); }
  raiseHigh(id, version) { if (version > this.highest(id)) { this.high.set(id, version); keep(`ds-high:${this.ns}:${id}`, String(version)); } }

  docs(col) {
    const S = this, id = key => `${col}/${key}`, url = key => S.nsPath(`/docs/${segment(col)}/${path(key)}`);
    const cacheKey = key => `ds:${S.ns}:${id(key)}`;
    const sealOf = () => S.seals.get(col), floor = key => S.highest(id(key));
    // Why this Store lost the key of this collection, or null. The store can have caused the lock, so while it holds the shape of a body decides nothing: a read outside `plainNames`
    // gives the locked snapshot, and touches no cache. A read asks when its request leaves and again when the reply is there: an unlock between the two does not make the reply data.
    const barred = () => (S.plainNames.has(col) ? null : S.lockedBy);
    const shut = key => barred() ?? lockedRead(col, key);
    const lockedSnapshot = (version, error, extra = {}) => ({ exists: true, version, ...extra, error, data: () => { throw error; } });
    const needSeal = key => sealOf() ?? (() => { throw shut(key); })();   // the keys can go while a call waits
    // A key name that this Store does not hold can be a new key of the account or the household. unlock.js looks once, and the document is tried with the keys that the Store then has.
    const openHere = async (key, version, body, asks = S.asks) => {
      const seal = needSeal(key), kid = body?.sealed?.kid;
      if (S.keyMissing && typeof kid === 'string' && !holds(seal, kid)) await S.keyMissing(col, kid, asks);
      return openBody(needSeal(key), col, key, version, body);
    };
    // `before` is the floor when the request left. A reply that left before a newer write is late, not a rollback.
    const noteHead = async (key, version, body) => {
      const head = await versionId(body);
      if (version >= (S.heads.get(id(key))?.version ?? 0)) S.heads.set(id(key), { version, id: head });   // a late reply must not move it back
    };
    const opened = async (key, version, body, before, asks) => {
      if (version < before) throw failure(502, { error: 'rollback', message: `${id(key)}: the store returned version ${version}, and this device has seen ${before}`, hint: 'The store went backward. Do not trust this reply.' });
      const plain = await openHere(key, version, body, asks);
      await noteHead(key, version, body);
      S.raiseHigh(id(key), version);
      return plain;
    };
    const noteSealedConflict = async (key, e, before) => {
      if (e.code !== 'conflict') return;
      if (e.current?.body) e.current.body = await opened(key, e.current.version, e.current.body, before);
    };
    const sealedWrite = async (key, body, version, ownDraw = true) => {
      await S.keyCheck?.();
      const head = S.heads.get(id(key));   // none over a tombstone, or if this device never held the version it replaces. A merge will name two.
      const parents = head?.version === version ? [head.id] : [];
      const envelope = await sealBody(needSeal(key), col, key, version + 1, parents, body), before = floor(key);
      try {
        return await S.writing(id(key), async () => {
          const r = await S.req('PUT', url(key), { body: envelope, headers: { 'If-Version': String(version) } });
          S.versions.set(id(key), r.version); if (ownDraw) S.written.set(id(key), r.version);   // false when the write merged a version that this device did not hold: see update
          await noteHead(key, r.version, envelope);
          S.raiseHigh(id(key), r.version);
          keep(cacheKey(key), JSON.stringify({ version: r.version, body: envelope }));
          return r.version;
        });
      } catch (e) { await noteSealedConflict(key, e, before); throw e; }
    };
    const snapshot = (exists, version, body, extra = {}) => ({ exists, version, data: () => body, ...extra });
    const guard = (key, ifVersion) => {
      const v = ifVersion ?? S.versions.get(id(key));
      return v === undefined ? {} : { 'If-Version': String(v) };
    };
    const api = {
      cached(key) {
        const text = storage()?.getItem(cacheKey(key));
        if (!text) return null;
        const d = JSON.parse(text);
        if (sealOf()) return openHere(key, d.version, d.body).then(body => snapshot(true, d.version, body, { fromCache: true }));   // a Promise, because decrypting is async
        if (barred() || isEnvelope(d.body)) return lockedSnapshot(d.version, shut(key), { fromCache: true });
        return snapshot(true, d.version, d.body, { fromCache: true });
      },
      async get(key) {
        const seal = sealOf(), was = barred();
        try {
          const before = seal ? floor(key) : 0;
          const d = await S.req('GET', url(key)), bar = seal ? null : was ?? barred();
          if (bar) return lockedSnapshot(d.version, bar);
          const body = seal ? await opened(key, d.version, d.body, before) : d.body;   // before the cache: a refused reply must not replace a good copy
          S.versions.set(id(key), d.version);
          keep(cacheKey(key), JSON.stringify({ version: d.version, body: d.body }));
          if (!seal && isEnvelope(body)) return lockedSnapshot(d.version, shut(key));
          return snapshot(true, d.version, body);
        } catch (e) {
          if (missingItem(e)) { if (!was && !barred()) { S.versions.set(id(key), 0); storage()?.removeItem(cacheKey(key)); } return snapshot(false, 0, null); }
          if (e.status === undefined) { const c = api.cached(key); if (c) return c; }
          throw e;
        }
      },
      async set(key, body, { ifVersion } = {}) {       // never retries: resending would erase the other writer's edit
        if (sealOf()) {
          const version = ifVersion ?? S.versions.get(id(key)) ?? 0;   // with nothing seen, try to create: never replace what this device has not read
          try { return await sealedWrite(key, body, version); } catch (e) {
            // A tombstone has no body to lose, and the store does not tell a reader its version. This is the one safe retry.
            if (version === 0 && e.code === 'conflict' && e.current?.deleted) return sealedWrite(key, body, e.current.version);
            throw e;
          }
        }
        const target = url(key);   // a bad key is refused before anything is asked of the server
        await S.refuseUnsealed(col);
        return S.writing(id(key), async () => {
          const r = await S.req('PUT', target, { body, headers: guard(key, ifVersion) });   // a conflict leaves the remembered version alone, so the same call cannot succeed the second time
          S.versions.set(id(key), r.version); S.written.set(id(key), r.version);
          return r.version;
        });
      },
      // Sealed: read, open, change, seal, write, and retry on 409. `partial` is a merge patch, or a function of the document (null if none).
      // The function may run more than once. What it returns replaces the document, and undefined writes nothing. An ifVersion is never retried.
      async update(key, partial, { ifVersion } = {}) { // a merge patch is safe to re-apply, so retry once
        if (sealOf()) {
          const change = typeof partial === 'function' ? partial : doc => mergePatch(doc ?? {}, partial);
          const read = async () => { const s = await api.get(key); needSeal(key); return { version: s.version, body: s.data() }; };
          const held = ifVersion ?? S.versions.get(id(key));   // before the read, which moves it: see attempt in the plain path
          let state = await read();
          if (ifVersion !== undefined && state.version !== ifVersion) throw failure(409, { error: 'conflict', message: `${id(key)} is not at version ${ifVersion}`, hint: 'Read it again, resolve, and write with its version.', current: { key, version: state.version, body: state.body } });
          for (let tries = 8; ; tries--) {
            const next = await change(state.body);
            if (next === undefined) return state.version;
            try { return await sealedWrite(key, next, state.version, held !== undefined && state.version === held); } catch (e) {
              if (e.code !== 'conflict' || tries <= 1 || ifVersion !== undefined) throw e;   // a named version means this version or nothing
              const c = e.current;
              if (tries < 8) {                     // still losing: spread the writers out, and read again, because a reply is stale after any wait
                await new Promise(done => setTimeout(done, Math.random() * 25 * 2 ** (8 - tries)));
                state = await read();
              } else state = !c ? { version: 0, body: null } : c.deleted ? { version: c.version, body: null } : c.body ? { version: c.version, body: c.body } : await read();
            }
          }
        }
        if (typeof partial === 'function') throw (!S.plainNames.has(col) && S.lockedBy) || failure(422, { error: 'invalid_body', message: `${col} is not sealed, so update takes a merge patch here`, hint: 'Pass a merge patch object, or read, change and set with ifVersion.' });   // JSON would drop the function and send nothing
        const target = url(key);
        await S.refuseUnsealed(col);
        // Our own write has drawn itself only if it came directly after the version this device held. Any other version holds a change
        // that this device has not drawn (a retry over a conflict, or a patch sent with no version), so subscribe must deliver it.
        const held = ifVersion ?? S.versions.get(id(key));
        const attempt = opts => S.writing(id(key), async () => {
          const r = await S.req('PATCH', target, { body: partial, headers: guard(key, opts) });
          S.versions.set(id(key), r.version); if (held !== undefined && r.version === held + 1) S.written.set(id(key), r.version);
          return r.version;
        });
        try { return await attempt(ifVersion); } catch (e) {
          if (e.code !== 'conflict' || ifVersion !== undefined) throw e;   // a named version means this version or nothing
          return await attempt(!e.current || e.current.deleted ? 0 : e.current.version);
        }
      },
      async remove(key, { ifVersion } = {}) {
        const seal = sealOf(), before = seal ? floor(key) : 0;
        try {
          const r = await S.writing(id(key), async () => {
            const r = await S.req('DELETE', url(key), { headers: guard(key, ifVersion) });
            S.versions.set(id(key), seal ? r.version : 0); S.written.set(id(key), r.version);
            return r;
          });
          if (seal) storage()?.removeItem(cacheKey(key));
          return r;
        } catch (e) { if (seal) await noteSealedConflict(key, e, before); throw e; }
      },
      async list({ prefix = '', bodies = false, where } = {}) {
        const seal = sealOf(), was = barred();
        // The store's own refusal of a where comes after it has the values, so the client asks the same questions first.
        if (where && seal) {
          const outside = Object.keys(where).filter(n => !seal.clear.includes(n));
          if (outside.length) throw failure(422, { error: 'sealed_collection', message: `where may name only clear fields of sealed collection ${col}, and ${outside.join(', ')} is not one`, hint: `Fetch the documents and filter in the client, or name one of: ${seal.clear.join(', ') || '(none)'}.` });
          if (!Object.values(where).every(v => typeof v === 'string')) throw failure(422, { error: 'sealed_collection', message: `where on sealed collection ${col} takes text only`, hint: 'A clear value is always text. Send the value as text.' });
        } else if (where) await S.refuseUnsealed(col, 'this where');
        const out = new Map(), top = new Map();   // key → item, in first-seen order. top: key → highest version seen, tombstones too
        let since = where ? undefined : 0;
        for (;;) {
          const q = new URLSearchParams({ prefix, ...(bodies ? { bodies: 1 } : {}), ...(where ? { where: JSON.stringify(where) } : {}), ...(since !== undefined ? { since } : {}) });
          const page = await S.req('GET', S.nsPath(`/docs/${segment(col)}?${q}`)), asks = S.asks, bar = seal ? null : was ?? barred();   // one check covers the whole page
          for (const i of page.items) {
            // The feed can name a key on two pages, and a delete can arrive after the key was returned. The newest version wins.
            if (i.version < (top.get(i.key) ?? 0)) continue;
            top.set(i.key, i.version);
            if (i.deleted) { out.delete(i.key); continue; }
            if (!bodies) { out.set(i.key, { key: i.key, version: i.version }); continue; }
            if (bar || (!seal && isEnvelope(i.body))) { const error = bar ?? shut(i.key); out.set(i.key, { key: i.key, version: i.version, error, data: () => { throw error; } }); continue; }
            if (!seal) { out.set(i.key, { key: i.key, version: i.version, data: () => i.body }); continue; }
            try {
              if (i.version < floor(i.key)) {     // maybe late, maybe a rollback: get decides, because it knows when its request left
                const s = await api.get(i.key);
                if (s.exists) out.set(i.key, { key: i.key, version: s.version, data: s.data }); else out.delete(i.key);
                continue;
              }
              const body = await opened(i.key, i.version, i.body, 0, asks);
              out.set(i.key, { key: i.key, version: i.version, data: () => body });
            } catch (e) {
              if (e.code !== 'seal_failed' && e.code !== 'rollback') throw e;
              out.set(i.key, { key: i.key, version: i.version, error: e, data: () => { throw e; } });   // this item only: reading it still fails
            }
          }
          if (page.has_more && where) throw failure(413, { error: 'too_many_matches', message: `where on ${col} matched more than one reply holds`, hint: 'There is no paging with where, so narrow the filter, or list without bodies and get each one.' });
          if (!page.has_more) return [...out.values()];
          since = page.cursor;
        }
      },
      // One poll loop per subscription. A key gets snapshots. {prefix} gets arrays of changed items.
      subscribe(target, cb, { intervalMs = 5000 } = {}) {
        const single = typeof target === 'string', prefix = single ? target : target.prefix;
        let cursor = null, stop = false, timer = null, busy = false, told = null;
        // The page hears once that its keys were taken (`told`), and not again for each change. When the Store has keys again, the next poll gives the document. That holds too for
        // a poll that left before the unlock, and for a document that the store called missing while the Store was locked.
        const hear = (s, e) => {
          const why = e ?? s?.error;
          if (why?.code === 'keys_replaced') { if (told !== why) { told = why; cb(null, why); } return; }
          if (!barred()) told = null;
          if (e) cb(null, e); else cb(s);
        };
        const seen = new Map();
        const held = [];   // versions read while a write to their key was in flight: judged when it ends (see Store.writing)
        const unseen = i => {
          if (i.version <= (seen.get(i.key) ?? 0)) return false;
          seen.set(i.key, i.version);
          if (S.inflight.has(id(i.key))) { held.push(i); return false; }
          return i.version > (S.written.get(id(i.key)) ?? 0);    // our own write already drew itself
        };
        const settle = k => {
          const mine = held.filter(i => id(i.key) === k);
          if (!mine.length) return;
          held.splice(0, held.length, ...held.filter(i => id(i.key) !== k));
          const fresh = mine.filter(i => i.version > (S.written.get(k) ?? 0));   // a version that the write did not make is another writer's
          if (!fresh.length || stop) return;
          // The app's callback is the app's code. If it throws, the write that ended here is still the store's, and the other subscriptions still hear.
          const tell = (say, ...args) => { try { say(...args); } catch { /* the app's bug: it must not fail or re-queue a write that the store committed */ } };
          if (single) api.get(target).then(s => { if (!stop) tell(hear, s); }, e => { if (!stop) tell(hear, null, e); }).catch(() => {}); else tell(cb, fresh);
        };
        S.holds.add(settle);
        const hidden = () => globalThis.document?.hidden === true;
        const schedule = () => { if (!stop) timer = setTimeout(tick, intervalMs); };
        async function tick() {
          clearTimeout(timer);
          if (stop || busy) return;
          if (hidden()) return schedule();
          busy = true;
          try {
            if (cursor === null) {
              cursor = (await S.req('GET', S.nsPath(`/docs/${segment(col)}?${new URLSearchParams({ prefix, limit: 1 })}`))).cursor;
              if (single) {
                const first = await api.get(target);
                seen.set(target, first.version);
                if (!stop) hear(first);
              }
            } else {
              let more = true;
              const changed = [];
              while (more) {
                const page = await S.req('GET', S.nsPath(`/docs/${segment(col)}?${new URLSearchParams({ prefix, since: cursor })}`));
                changed.push(...page.items); cursor = page.cursor; more = page.has_more;
              }
              const fresh = (single ? changed.filter(i => i.key === target) : changed).filter(unseen);
              if ((fresh.length || (told && !S.lockedBy)) && !stop) { if (single) hear(await api.get(target)); else cb(fresh); }
            }
          } catch (e) { if (!stop) hear(null, e); }
          busy = false;
          schedule();
        }
        const onVisible = () => { if (!hidden()) tick(); };
        globalThis.document?.addEventListener?.('visibilitychange', onVisible);
        tick();
        return () => { stop = true; clearTimeout(timer); S.holds.delete(settle); globalThis.document?.removeEventListener?.('visibilitychange', onVisible); };
      },
    };
    // Opt in, per call. Only a store that cannot be reached queues: a refusal rejects, as it does with no option.
    const queueIfOffline = async (key, partial, { ifVersion }) => {
      if (!isObject(partial) || ifVersion !== undefined) throw failure(422, { error: 'invalid_body', message: `${id(key)}: a queued write is a merge patch with no version`, hint: 'Pass a merge patch object, or leave out offline.' });
      url(key);                            // a bad key is refused now, not at the next flush
      const waiting = S.outboxEntries('ds-outbox');
      // A write that passed a queued one on its document would lose to it at the next flush.
      const behind = waiting.some(e => e.col === col && e.key === key);
      if (!behind) {
        try { return await direct(key, partial); } catch (e) { if (!unreachable(e)) throw e; }
      }
      if (sealOf()) await S.keyCheck?.(behind);   // with no request if the store could not be reached just now
      const seal = sealOf();
      if (!seal && !S.knownPlain(col)) throw S.lockedBy ?? failure(422, { error: 'no_keys', message: `${col}: this device cannot tell that it is meant to be readable, so the write was not queued`, hint: 'Keep the text on the page until the store can be reached. If the collection is meant to be readable, list it in the plain option of useKeys.' });
      const at = lastQueued = Math.max(Date.now(), lastQueued + 1, ...waiting.map(e => parseInt(e.id, 10) + 1));   // a phone's clock can run back
      const entry = { base: S.base, ns: S.ns, id: `${String(at).padStart(16, '0')}-${crypto.randomUUID().slice(0, 8)}`, col, key, queued_at: new Date().toISOString() };
      if (seal) {
        const iv = new Uint8Array(12); crypto.getRandomValues(iv);
        const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: outboxBinding(S.ns, entry) }, seal.key, new TextEncoder().encode(JSON.stringify(partial)));
        entry.sealed = { kid: seal.kid, iv: toBase64(iv), ct: toBase64(new Uint8Array(ct)) };
      } else entry.patch = partial;
      // Not keep(): a lost queued write is not a stale copy. With no localStorage at all, this throws too.
      try { storage().setItem(S.outboxName('ds-outbox', entry.id), JSON.stringify(entry)); } catch {
        throw failure(507, { error: 'outbox_full', message: `${id(key)}: this device has no room for the write, and it was not queued`, hint: 'Tell the person the write is not saved. Keep it on the page, and try again when the store can be reached.' });
      }
      return { queued: true, id: entry.id };
    };
    const direct = api.update;
    api.update = (key, partial, options = {}) => options.offline === 'queue' ? queueIfOffline(key, partial, options) : direct(key, partial, options);
    return api;
  }

  outboxName(kind, id) { return `${kind}:${this.base}:${this.ns}:${id}`; }
  // Each entry is its own key, so two tabs do not overwrite one list. Oldest first. The entry names its store again, because a ':' in a
  // namespace could make another store's key start with this one's prefix.
  outboxEntries(kind) {
    const shelf = storage(), prefix = this.outboxName(kind, '');
    if (!shelf) return [];
    return Array.from({ length: shelf.length }, (_, i) => shelf.key(i)).filter(k => k?.startsWith(prefix)).sort()
      .map(k => JSON.parse(shelf.getItem(k))).filter(e => e.base === this.base && e.ns === this.ns);
  }
  // The app calls flush when it chooses: no timer, and no online listener.
  get outbox() {
    const S = this;
    const locked = run => globalThis.navigator?.locks ? navigator.locks.request(`ds-outbox:${S.base}:${S.ns}`, run) : run();
    const replay = async () => {
      let sent = 0, failed = 0;
      const held = new Set();              // documents behind an entry that cannot open yet: sending a later patch first would change the result
      for (const e of S.outboxEntries('ds-outbox')) {
        const doc = `${e.col}/${e.key}`, name = S.outboxName('ds-outbox', e.id);
        if (held.has(doc)) continue;
        try {
          const patch = await openEntry(S.seals.get(e.col), S.ns, e);
          if (patch === null) { held.add(doc); continue; }
          await S.docs(e.col).update(e.key, patch);
          storage().removeItem(name); sent++;
        } catch (err) {
          if (err.ofKeys) throw err;       // keyCheck refused the keys, not this write: it waits for the next unlock
          if (e.sealed && !S.seals.has(e.col)) { if (S.lockedBy) throw S.lockedBy; break; }   // the keys went while it was on its way, so its own error decides nothing
          if (unreachable(err) || temporary(err)) break;   // the rest wait, in order
          // Only these three fields of the refusal: a conflict's `current` can hold the document in plain form. The entry keeps its body, as it was stored, for retry.
          // The new key first, so a crash keeps the write.
          try { storage().setItem(S.outboxName('ds-outbox-failed', e.id), JSON.stringify({ ...e, error: { status: err.status ?? null, code: err.code ?? err.name, message: err.message } })); } catch { break; }
          storage().removeItem(name); failed++;
        }
      }
      await new Promise(done => setTimeout(done));   // Firefox shows a removal to another tab only after this task ends, so keep the lock until then
      return { sent, failed, remaining: S.outboxEntries('ds-outbox').length };
    };
    return {
      pending: () => S.outboxEntries('ds-outbox').map(e => pick(e, ['id', 'col', 'key', 'queued_at'])),
      failed: () => S.outboxEntries('ds-outbox-failed').map(e => pick(e, ['id', 'col', 'key', 'error'])),
      discard: id => storage()?.removeItem(S.outboxName('ds-outbox-failed', id)),
      // Back to pending under its first id, because a sealed entry's additional data names the id, and so that it goes before later writes.
      retry(id) {
        const found = S.outboxEntries('ds-outbox-failed').find(e => e.id === id);
        if (!found) return false;
        const { error, ...entry } = found;
        storage().setItem(S.outboxName('ds-outbox', id), JSON.stringify(entry));
        storage().removeItem(S.outboxName('ds-outbox-failed', id));
        return true;
      },
      // A pending entry that always draws a 5xx blocks the ones behind it, because flush treats a 5xx as temporary. Only a person can tell that it will never pass,
      // so a page calls this from a tap, and the adapter never does. It takes flush's lock: unlocked, it could move an entry while flush is sending it.
      // The record keeps the entry as it was stored (a sealed one stays encrypted), as a refused entry does.
      fail: id => locked(async () => {
        const found = S.outboxEntries('ds-outbox').find(e => e.id === id);
        if (!found) return false;
        // The new key first, so a crash keeps the write.
        try { storage().setItem(S.outboxName('ds-outbox-failed', id), JSON.stringify({ ...found, error: { status: null, code: 'gave_up', message: 'The page gave up on this write, which the store did not accept.' } })); } catch { return false; }
        storage().removeItem(S.outboxName('ds-outbox', id));
        return true;
      }),
      flush: () => locked(replay),
    };
  }

  // One shape on docs, kv and blobs (0.3.0): get → {exists, data()}, a missing item → {exists:false, data()→null}, and list({ prefix }) → [{key, …}].
  get kv() {
    const S = this, url = k => S.nsPath(`/kv/${path(k)}`);
    return {
      get: async k => S.req('GET', url(k)).then(r => ({ exists: true, data: () => r.value }), e => { if (missingItem(e)) return { exists: false, data: () => null }; throw e; }),
      set: async (k, value) => S.req('PUT', url(k), { body: { value } }),
      remove: async k => S.req('DELETE', url(k)),
      // GET /kv has no prefix (CONTRACT §3), so the filter is here. The server's order is not specified, so sort by key.
      list: async options => {
        const { prefix } = listOptions(options, 'kv.list'), { items } = await S.req('GET', S.nsPath('/kv'));
        return Object.keys(items).filter(k => k.startsWith(prefix)).sort().map(key => ({ key, data: () => items[key] }));
      },
    };
  }
  get blobs() {
    const S = this, url = k => S.nsPath(`/blobs/${path(k)}`);
    return {
      put: async (k, blob) => S.req('PUT', url(k), { body: blob, headers: { 'Content-Type': blob.type || 'application/octet-stream' } }),
      // The server's names, as on a list item. The sha256 travels only in the ETag (CONTRACT §4).
      get: async k => {
        try {
          const r = await S.raw('GET', url(k)), blob = await r.blob();
          return { exists: true, sha256: (r.headers.get('ETag') ?? '').replace(/^(W\/)?"|"$/g, '') || null, content_type: r.headers.get('Content-Type'), data: () => blob };
        } catch (e) { if (missingItem(e)) return { exists: false, sha256: null, content_type: null, data: () => null }; throw e; }
      },
      remove: async k => S.req('DELETE', url(k)),
      list: async options => {
        const { prefix } = listOptions(options, 'blobs.list');
        return (await S.req('GET', S.nsPath(`/blobs?${new URLSearchParams({ prefix })}`))).items;
      },
    };
  }
  // POST /invites for this store's namespace (B6). The reply comes back unchanged: {code, url} (CONTRACT §6), url being the link for the
  // other device. Only types are checked here. Which rights, uses, return origins and lives are allowed is the server's rule (§6 invite).
  async invite(options) {
    const bad = what => failure(422, { error: 'invalid_options', message: `invite: ${what}`, hint: 'Pass { rights: [...], maxUses?, returnTo?, expires? }.' });
    if (!isPlain(options)) throw bad('the argument is not { rights, maxUses, returnTo, expires }');
    const unknown = Object.keys(options).filter(k => !['rights', 'maxUses', 'returnTo', 'expires'].includes(k));
    if (unknown.length) throw bad(`unknown option ${unknown.join(', ')}`);
    const { rights, maxUses = 1, returnTo, expires } = options;
    if (!Array.isArray(rights) || !rights.length || !rights.every(r => typeof r === 'string')) throw bad('rights must be a non-empty array of strings');
    if (!Number.isInteger(maxUses) || maxUses < 1) throw bad('maxUses must be a positive integer');
    if (returnTo !== undefined && typeof returnTo !== 'string') throw bad('returnTo must be a string');
    if (expires !== undefined && typeof expires !== 'string') throw bad('expires must be an RFC 3339 string');
    // An option not given is undefined, and JSON leaves it out of the body.
    return this.req('POST', '/invites', { body: { ns: this.ns, rights, max_uses: maxUses, return: returnTo, expires } });
  }
  manifest() { return this.req('GET', this.nsPath('/manifest')); }
  inspect() { return this.req('GET', this.nsPath('/inspect')); }
  init(manifest) { return this.req('POST', this.nsPath('/init'), { body: manifest }); }
  export() { return this.raw('GET', this.nsPath('/export')).then(r => r.arrayBuffer()); }
}
