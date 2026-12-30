// The pairing kit (spec 2026-12-21-rekey-and-pairing §7): the link that a QR code holds, the pairing secret at rest, the key that mixes
// that secret with ECDH, and the short code a person compares. No refusal here quotes a link, a secret or a key. WebCrypto only.
import { toBase64, fromBase64 } from './adapter.js';

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';   // Crockford base32, as in unlock.js
const enc = text => new TextEncoder().encode(text);
const random = n => crypto.getRandomValues(new Uint8Array(n));
const base64url = bytes => toBase64(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
// The same shape as the refusals in unlock.js. Each code is in UNLOCK_ERRORS there.
const refuse = (status, code, message, hint) => Object.assign(new Error(message), { code, status, hint });
const badLink = () => refuse(422, 'bad_input', 'This is not a pairing link.', 'Scan the code again, or copy the whole link.');
const badCall = message => refuse(422, 'bad_input', message, 'This is a fault in the app or in utote.js. Report it.');

const isText = v => typeof v === 'string' && v !== '';
const isCount = v => Number.isSafeInteger(v) && v >= 0;
const is32 = v => v instanceof Uint8Array && v.length === 32;
const hasOnly = (object, names) => !!object && typeof object === 'object' && Object.keys(object).length === names.length && names.every(n => Object.hasOwn(object, n));

// --- The link. Everything is in one parameter of the fragment, so no server sees it and no other fragment handler reads a part of it. ---
const MARK = '#ds-pair.';   // no `=`, `&` or `%`: a messenger can change those, or end the link there
const TEXTS = ['host', 'account', 'fingerprint', 'id'];
const FIELDS = [...TEXTS, 'invite', 'kind', 'floors', 'secret', 'until'];
// `invite` can be empty, for an app where both phones sign in another way.
const goodFields = f => hasOnly(f, FIELDS) && TEXTS.every(n => isText(f[n])) && typeof f.invite === 'string' && (f.kind === 'device' || f.kind === 'member') && isCount(f.until)
  && hasOnly(f.floors, ['person', 'ring']) && isCount(f.floors.person) && isCount(f.floors.ring) && is32(f.secret);

export function makeLink(appUrl, fields) {
  if (!isText(appUrl) || appUrl.includes('#')) throw badCall('makeLink needs the address of the app, with no fragment.');
  if (!goodFields(fields)) throw badCall('makeLink was given a field that is missing, extra or of the wrong form.');
  return `${appUrl}${MARK}${base64url(enc(JSON.stringify({ ...fields, secret: base64url(fields.secret) })))}`;
}

// `text` is what a camera opened or a person pasted, also with the words of a message around it. The link ends at the first character that is
// not base64url. One that was cut still fails, because its JSON is not whole.
export function readLink(text, now = Date.now()) {
  const at = typeof text === 'string' ? text.indexOf(MARK) : -1;
  if (at < 0) throw badLink();
  const bytesOf = part => {
    if (!/^[A-Za-z0-9_-]*$/.test(part)) throw badLink();
    return fromBase64(part.replaceAll('-', '+').replaceAll('_', '/'));
  };
  let data;
  // The errors of atob, TextDecoder and JSON.parse can quote their input, so none of them leaves here.
  try {
    data = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytesOf(/^[A-Za-z0-9_-]*/.exec(text.slice(at + MARK.length))[0])));
    data.secret = bytesOf(data.secret);
  } catch { throw badLink(); }
  if (!goodFields(data)) throw badLink();
  if (now > data.until) throw refuse(410, 'pair_expired', 'This pairing code is too old.', 'Make a new code on the phone that is in, and scan it.');
  return data;
}

// --- The mixed key: HKDF-SHA-256 over the 32 ECDH bytes and then the 32 secret bytes, salted with the account. ---
const NAMES = ['account', 'collection', 'from', 'kid', 'purpose', 'to'];   // sorted
const USES = {
  seal: [{ name: 'AES-GCM', length: 256 }, ['encrypt', 'decrypt']],
  tag: [{ name: 'HMAC', hash: 'SHA-256', length: 256 }, ['sign', 'verify']],
};
const bytes32 = v => {
  const bytes = v instanceof ArrayBuffer ? new Uint8Array(v) : v;   // deriveBits gives an ArrayBuffer
  if (!is32(bytes)) throw badCall('A part of a mixed key is not 32 bytes.');
  return bytes;
};

export async function mixedKey(ecdhBits, psk, names, use) {
  const input = new Uint8Array([...bytes32(ecdhBits), ...bytes32(psk)]);
  if (!hasOnly(names, NAMES) || !NAMES.every(n => typeof names[n] === 'string') || !Object.hasOwn(USES, use)) throw badCall('A mixed key needs purpose, account, collection, kid, from and to as texts, and the use seal or tag.');
  // `use` is in the info too, so the seal key and the tag key of the same names are not the same bytes. The array gives the sorted order,
  // which makes this canonical JSON for an object of texts.
  const info = enc('ds-mix-v2:' + JSON.stringify({ ...names, use }, [...NAMES, 'use']));
  const material = await crypto.subtle.importKey('raw', input, 'HKDF', false, ['deriveKey']);
  const [type, usages] = USES[use];
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc(names.account), info }, material, type, false, usages);
}

// The secret for a grant after the first: every member holds the roster key, and the store never does.
export async function grantPsk(rosterKeyRaw, account) {
  if (!isText(account)) throw badCall('grantPsk needs an account id.');
  const material = await crypto.subtle.importKey('raw', bytes32(rosterKeyRaw), 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: enc(account), info: enc('ds-grant-psk-v2') }, material, 256));
}

// The short code a person compares: DSD- and 12 Crockford characters, the first 60 bits of SHA-256. It hashes the raw public key (the
// bytes of exportKey('raw'), given as base64), which is the byte form that the DSJ- fingerprint in unlock.js hashes.
export async function pairCode(pubBase64) {
  let raw;
  try { raw = fromBase64(isText(pubBase64) ? pubBase64 : '!'); } catch { throw badCall('pairCode needs a public key as base64.'); }
  const hash = new Uint8Array(await crypto.subtle.digest('SHA-256', raw));
  const bits = [...hash.slice(0, 8)].map(byte => byte.toString(2).padStart(8, '0')).join('');
  return 'DSD-' + Array.from({ length: 12 }, (_, i) => ALPHABET[parseInt(bits.slice(i * 5, i * 5 + 5), 2)]).join('').match(/.{4}/g).join('-');
}

// --- The secret at rest. It must still feed mixedKey, so it is not kept as a CryptoKey: the 32 bytes are wrapped under a fresh
// non-extractable AES-GCM key, and both are in IndexedDB. Never in Web Storage. `id`, `until` and `kind` are the additional data, so an entry that
// was moved, given more time or made for the other kind does not open. adapter.js and unlock.js export no IndexedDB helper, so this module has its own database. ---
const idb = async (mode, run) => {
  const db = await new Promise((done, fail) => {
    const open = indexedDB.open('ds-pair', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('secrets');
    open.onsuccess = () => done(open.result);
    open.onerror = () => fail(open.error);
  });
  try {
    return await new Promise((done, fail) => {
      const tx = db.transaction('secrets', mode), request = run(tx.objectStore('secrets'));
      tx.oncomplete = () => done(request?.result);
      tx.onabort = () => fail(tx.error);   // a failed request ends here too. In onerror, tx.error is not set yet
    });
  } finally { db.close(); }
};
const aad = (id, until, kind) => enc(JSON.stringify(['ds-pair-secret-v1', id, until, kind]));

// `kind` is what the code was shown for: 'device' or 'member'. It has no default, because one of the two gives the Secret Key.
export async function keepSecret(id, bytes, until, kind) {
  if (!isText(id) || !is32(bytes) || !isCount(until) || (kind !== 'device' && kind !== 'member')) throw badCall('keepSecret needs an id, 32 bytes, a time and a kind.');
  const notKept = cause => Object.assign(refuse(422, 'no_device_store', 'This browser does not let this page keep data in IndexedDB, so the pairing secret cannot be kept.', 'Open the link in a browser that lets this page keep data.'), cause && { cause });
  if (typeof indexedDB === 'undefined') throw notKept();
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']), iv = random(12);
  const wrapped = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(id, until, kind) }, key, bytes));
  try { await idb('readwrite', os => os.put({ key, iv, wrapped, until, kind }, id)); } catch (e) { throw notKept(e); }   // blocked site data, or no room
}

// { secret, kind, begun }, with the 32 bytes, or null: no entry, an entry past its time (which is deleted), or one that does not open.
export async function openKept(id, now = Date.now()) {
  if (typeof indexedDB === 'undefined') return null;
  const entry = await idb('readonly', os => os.get(id));
  if (!entry) return null;
  if (now > entry.until) { await dropSecret(id); return null; }
  try {
    return { secret: new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: entry.iv, additionalData: aad(id, entry.until, entry.kind) }, entry.key, entry.wrapped)), kind: entry.kind, begun: entry.begun };
  } catch { return null; }
}
// The 32 bytes alone, or null.
export const openSecret = async (id, now) => (await openKept(id, now))?.secret ?? null;

// Notes that the approval of version `version` of the request was about to write the roster, so that the same approval can run again after a stop.
export const markBegun = (id, version) => idb('readwrite', os => { const get = os.get(id); get.onsuccess = () => { if (get.result) os.put({ ...get.result, begun: version }, id); }; });

export async function dropSecret(id) {
  if (typeof indexedDB !== 'undefined') await idb('readwrite', os => os.delete(id));
}

// Deletes every entry past its time. A pairing that nobody finished has no later openSecret for its id, so its secret would stay.
export async function sweepSecrets(now = Date.now()) {
  if (typeof indexedDB === 'undefined') return;
  await idb('readwrite', os => {
    const walk = os.openCursor();
    walk.onsuccess = () => {
      const at = walk.result;
      if (!at) return;
      if (!(now <= at.value.until)) at.delete();   // also an entry with no time
      at.continue();
    };
  });
}
