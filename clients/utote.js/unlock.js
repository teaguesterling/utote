// The unlock layer's key helpers (formats pinned in the unlock plan). WebCrypto only.
import { toBase64, fromBase64, sealBody, openBody, holds, versionId, segment, path, missingItem } from './adapter.js';
import { genOf, newKeys, newKid, emptyRing, readRing, createRing, changeRing, deleted } from './ring.js';
import { makeLink, readLink, mixedKey, pairCode, keepSecret, openKept, openSecret, dropSecret, sweepSecrets, markBegun } from './pairing.js';
import { isRosterKey, readRoster as readRosterV2, writeRoster as writeRosterV2, grantSeal, openGrant as openGrantV2 } from './household.js';
export { readLink };   // a page reads the host and the invite of a pairing link before it has a Store

// Every code this layer raises itself. It also passes on the adapter's refusals, so a page checks both lists (adapter.js ERRORS).
export const UNLOCK_ERRORS = Object.freeze(['account_exists', 'bad_device', 'bad_input', 'bad_secret_key', 'conflict', 'keys_replaced', 'kit_unknown', 'locked', 'member_listed', 'needs_password', 'no_account',
  'no_device_store', 'no_grant', 'no_keyring', 'no_keys', 'no_prf', 'no_recovery', 'no_request', 'no_secret_key', 'no_wrap', 'orphan_wrap', 'pair_expired', 'pair_needed', 'pub_mismatch', 'rollback', 'seal_failed', 'slot_taken', 'use_pairing', 'wrong_code', 'wrong_secret']);

const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';   // Crockford base32
const enc = text => new TextEncoder().encode(text);
const coded = (code, message, extra = {}) => Object.assign(new Error(message), { code, ...extra });
// Every error here has a status, so a missing status keeps meaning "could not reach the store" (docs/app-authors.md §4).
// Every refusal carries a hint, so an app can show the person what to do next.
const refuse = (status, code, message, hint) => coded(code, message, { status, hint });
const bad = message => refuse(422, 'bad_secret_key', message, 'Ask the person to type the Secret Key from the emergency kit again. It is DS1- and 32 letters and digits.');
const base64url = bytes => toBase64(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');

// 20 random bytes as 32 Crockford characters in 8 groups of 4: DS1-ABCD-....
// Bytes as Crockford characters in groups of 4 (a whole number of 5-bit characters: 20 bytes give 32, 15 give 24).
function base32Groups(bytes) {
  let bits = 0, acc = 0, text = '';
  for (const byte of bytes) {
    acc = (acc << 8) | byte; bits += 8;
    while (bits >= 5) { bits -= 5; text += ALPHABET[(acc >> bits) & 31]; }
    acc &= (1 << bits) - 1;
  }
  return text.match(/.{4}/g).join('-');
}
export function makeSecretKey() {
  return 'DS1-' + base32Groups(crypto.getRandomValues(new Uint8Array(20)));
}

// What a person types, back to the 20 bytes. Forgiving about case, spaces, dashes (en and em too), O for 0, I and L for 1.
// The look-alike mapping comes first so a hand-typed DSl or DSI prefix is still a prefix. The DS1 prefix goes only when 35 characters
// remain, so a bare 32-character key that happens to start with DS1 keeps them.
export function normalizeSecretKey(input) {
  let text = String(input).toUpperCase().replace(/[\u2013\u2014]/g, '-').replaceAll('O', '0').replace(/[IL]/g, '1').replace(/[\s-]/g, '');
  if (text.length === 35 && text.startsWith('DS1')) text = text.slice(3);
  if (text.length !== 32 || [...text].some(c => !ALPHABET.includes(c))) throw bad('A Secret Key is DS1- followed by 32 letters and digits.');
  const out = new Uint8Array(20);
  let bits = 0, acc = 0, n = 0;
  for (const c of text) {
    acc = (acc << 5) | ALPHABET.indexOf(c); bits += 5;
    if (bits >= 8) { bits -= 8; out[n++] = (acc >> bits) & 255; acc &= (1 << bits) - 1; }
  }
  return out;
}

// The recovery code: DSR- and 26 Crockford characters (130 bits), in groups of 4 and a last group of 2. base32Groups keeps only whole
// groups of 4, so each character is one random byte's low 5 bits (32 divides 256: no bias).
export function makeRecoveryCode() {
  return 'DSR-' + [...crypto.getRandomValues(new Uint8Array(26))].map(byte => ALPHABET[byte & 31]).join('').match(/.{1,4}/g).join('-');
}
// What a person types, back to the 26 characters (no prefix, no dashes). Same forgiving rules as normalizeSecretKey. The DSR prefix
// goes only when 29 characters remain, so a bare 26-character code that happens to start with DSR keeps them.
export function normalizeRecoveryCode(input) {
  let text = String(input ?? '').toUpperCase().replace(/[\u2013\u2014]/g, '-').replaceAll('O', '0').replace(/[IL]/g, '1').replace(/[\s-]/g, '');
  if (text.length === 29 && text.startsWith('DSR')) text = text.slice(3);
  if (text.length !== 26 || [...text].some(c => !ALPHABET.includes(c))) throw refuse(422, 'bad_input', 'A recovery code is DSR- followed by 26 letters and digits.', 'Ask the person to type the code from the recovery pack again.');
  return text;
}
// The AES-GCM key of the recovery copy: HKDF over the normalized code, salted with the account.
async function recoveryKey(code, account) {
  const material = await crypto.subtle.importKey('raw', enc(normalizeRecoveryCode(code)), 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc(account), info: enc('ds-recovery-v1') }, material, { name: 'AES-GCM', length: 256 }, false, aes);
}

// 16 random bytes, base64url without padding: the vault of every keyring seal for one person.
export const newAccountId = () => base64url(crypto.getRandomValues(new Uint8Array(16)));

// Two-secret key derivation: the password and the Secret Key both go in, and neither alone gives the key.
// Everything a person types, checked without a request or the slow PBKDF2: the account (trimmed, and fit to be part of a URL),
// the password and the Secret Key. Returns the cleaned parts.
function typedPassword(password) {
  const typed = typeof password === 'string' ? password.normalize('NFKC').trim() : '';
  if (!typed) throw refuse(422, 'bad_input', 'An unlock key needs an account id and a password.', 'Pass the account id from the kit and the password the person typed. Neither may be empty.');
  return typed;
}
function checkInput(account, password, secretKey) {
  const typed = typedPassword(password);
  return { account: cleanAccount(account), typed, secret: normalizeSecretKey(secretKey) };
}
function cleanAccount(account) {
  const hint = 'Pass the account id from the kit, as one piece with no slash. Neither it nor the password may be empty.';
  const trimmed = typeof account === 'string' ? account.trim() : '';
  if (!trimmed) throw refuse(422, 'bad_input', 'An unlock key needs an account id and a password.', hint);
  try { segment(trimmed); } catch { throw refuse(422, 'bad_input', 'That account id cannot be part of a key.', hint); }
  return trimmed;
}
export async function deriveUnlockKey(account_, password, secretKey) {
  const { account, typed, secret } = checkInput(account_, password, secretKey);   // throws before the slow PBKDF2 when the key is malformed
  const passwordKey = await crypto.subtle.importKey('raw', enc(typed), 'PBKDF2', false, ['deriveBits']);
  const a = new Uint8Array(await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: enc('ds-unlock-v1:' + account), iterations: 650000 }, passwordKey, 256));
  const secretMaterial = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveBits']);
  const b = new Uint8Array(await crypto.subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: enc(account), info: enc('ds-unlock-v1') }, secretMaterial, 256));
  return crypto.subtle.importKey('raw', a.map((byte, i) => byte ^ b[i]), { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

// HKDF over an ECDH result gives the AES-GCM key that seals one wrap document. Binding the collection and kid
// into `info` means a wrap for weeks.k1 derives a different key than weeks.k2.
async function wrappingKeyFrom(privateKey, publicKey, account, collection, kid) {
  const shared = await crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
  const material = await crypto.subtle.importKey('raw', shared, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc(account), info: enc(`ds-wrap-v1:${collection}.${kid}`) },
    material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

// The granting side. Makes the ephemeral P-256 pair and returns the wrapping key plus `epk`, the base64 raw ephemeral public key.
// The caller seals the wrap document with `wrappingKey` using sealBody.
export async function wrapCollectionKey(publicKey, account, collection, kid) {
  const ephemeral = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
  const epk = toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', ephemeral.publicKey)));
  return { wrappingKey: await wrappingKeyFrom(ephemeral.privateKey, publicKey, account, collection, kid), epk };
}

// The person's side. Returns the same WRAPPING key (not the collection key): the caller opens the wrap document with it
// using openBody, and the collection key is in that document's data.
export async function unwrapCollectionKey(privateKey, account, collection, kid, epk) {
  let ephemeralPublic;
  try { ephemeralPublic = await crypto.subtle.importKey('raw', fromBase64(epk), { name: 'ECDH', namedCurve: 'P-256' }, false, []); } catch {
    throw refuse(502, 'seal_failed', `${collection}.${kid}: the wrap names an ephemeral key that is not a P-256 point`, 'The store returned a wrap this client did not make. Do not trust this reply. Check the store.');
  }
  return wrappingKeyFrom(privateKey, ephemeralPublic, account, collection, kid);
}

// --- First run and unlock. The keyring is a sealed collection that the app declares: "keyring": { "key": "{kind}/{who}/{what}", "clear": ["pub", "epk"] }. ---
const held_ = new WeakMap();
// One account in one keys space: a Store can be unlocked again for another account, or from another keys space, while a call waits.
const sameKeyring = (now, me) => now?.account === me.account && now.ring.ks.base === me.ring.ks.base && now.ring.ks.ns === me.ring.ks.ns;
// How a v1 call holds its keys. One that was on its way while rekey replaced the keys, in this Store or in another tab of the device, must
// not put the old ones back.
function hold(store, state) {
  const now = held(store);
  if ((now?.v2 && sameKeyring(now, state)) || isReplaced(state.ring.ks, state.account) || lockedOut_.has(state.publicKey)) throw keysReplaced();
  setHeld(store, state);
}
// Every state of a Store goes through here. An unlock counts as a check of its keys. A later state with the same keys keeps the time of the last one.
function setHeld(store, state) {
  if (checks_.get(store)?.publicKey !== state.publicKey) checks_.set(store, { publicKey: state.publicKey, at: __test.now(), asking: null, reading: null, vain: [], unknown: new Map() });
  store.keyCheck = ask => checkKeys(store, ask);
  store.keyMissing = (col, kid, asks) => checkFor(store, `${col}.${kid}`, () => { const seal = store.seals.get(col); return !seal || holds(seal, kid); }, asks);
  held_.set(store, state);
}

// --- A tab that was open while another device ran rekey (spec 2026-12-21-rekey-and-pairing §6a) still holds the old keys. So a sealed write
// waits for checkKeys, which reads the live person copy if the last check is more than CHECK_AFTER_MS old. It never takes a turn (inTurn). A read of a document under a
// key that the Store does not hold asks at once (checkFor), and so does each call of the account (needInForce). ---
const CHECK_AFTER_MS = 300000;
const READ_CHECKS = 5;   // checks for a read that found no key, in CHECK_AFTER_MS
const checks_ = new WeakMap();       // Store → { publicKey, at, asking }: when these keys were last found in force, and the check on its way. The rest is checkFor's
const lockedOut_ = new WeakSet();    // public keys that a check took from a Store. A call that was on its way must not put them back
const committing_ = new WeakMap();   // Store → a promise, while a rekey of its own commits. The new keys are then on their way to the Store
const ofKeys = e => Object.assign(e, { ofKeys: true });   // it concerns the keys and not one write, so the outbox keeps its entries
// Rejects with keys_replaced, and locks the Store, if its keys were replaced: by the mark on this device, or by the live copy. The copy's `pub`
// is no proof, so nothing is marked. A `pub` from this ring's `past` is an old copy that somebody put back: this tab has the newer keys and stays open.
// With no usable answer the write goes on, and the next one asks again. An answer about keys that the Store no longer has decides nothing.
// `ask` false sends no request. 'now' is for a read: a check that begins now, whatever the time of the last one. Only then a person copy that is gone, and that the store does
// not list as deleted, is no answer: a store that hides everything is not taken for a rekey. Gives true when the keys were found in force.
async function checkKeys(store, ask = true) {
  for (;;) {
    await committing_.get(store);
    const me = held(store), last = checks_.get(store);
    if (!me) { if (store.lockedBy) throw store.lockedBy; return; }   // else the adapter sees that there is no key
    if (isReplaced(me.ring.ks, me.account, me.v2?.gen)) throw lock(store, me);
    if (!ask || (ask !== 'now' && Math.abs(__test.now() - last.at) <= CHECK_AFTER_MS)) return;   // a clock that goes back must not stop the checks
    if (ask === 'now' && last.asking) { await last.asking; continue; }   // that one can have begun before the document was written
    const answer = await (last.asking ??= askKeys(store, me, last).finally(() => { last.asking = null; }));
    if (committing_.has(store) || held(store)?.publicKey !== me.publicKey) continue;
    if (answer === 'back') throw ofKeys(oldKeysBack(me.account));
    if (answer === 'replaced' || (answer === 'gone' && ask !== 'now')) throw lock(store, me);
    if (answer instanceof Error) throw ofKeys(answer);
    return answer === 'same';
  }
}
// For a read of a document under a key that the Store does not hold (`name`; `has` says if it does by now). A check that began after the document arrived covers it: `asks` is the
// number of checks before that. The error is keys_replaced or none: with none the adapter tries the document with the keys that the Store has, and says what is wrong with it.
// A store can serve names that nobody has. So a name that a check did not explain is not asked for again for CHECK_AFTER_MS, and at most READ_CHECKS checks in that time find nothing.
async function checkFor(store, name, has, asks) {
  const last = checks_.get(store), now = __test.now(), recent = at => Math.abs(now - at) <= CHECK_AFTER_MS, mine = store.asks === asks;
  if (mine) {
    last.vain = last.vain.filter(recent);
    if (last.vain.length >= READ_CHECKS || (last.unknown.has(name) && recent(last.unknown.get(name)))) return;
    for (const [n, at] of last.unknown) if (!recent(at)) last.unknown.delete(n);
    store.asks++;
    last.reading = checkKeys(store, 'now');
  }
  let known = false;
  try { known = await last.reading; } catch (e) { if (e.code === 'keys_replaced') throw e; }
  if (has()) return;
  if (mine) last.vain.push(now);
  if (known) last.unknown.set(name, now);   // with no answer, the next read asks again
}
// One check: the person copy, and on v2 the ring and the roster (followHouse). The time of the check moves only when all of it gave an answer. Only the ring says whether the
// account is in a household now: it can have joined one since this tab was unlocked.
async function askKeys(store, me, last) {
  const at = __test.now(), answer = await askStore(me);
  if (answer === 'gone') return await askLive(me, answer) ?? answer;
  if (answer !== 'same') return answer;
  if (me.v2) try { await followHouse(store, me); } catch (e) {
    if (e.code === 'keys_replaced') return 'replaced';
    return e.code === 'rollback' || e.code === 'seal_failed' ? e : null;   // the store hides or changes something: no write under a key that can be old
  }
  last.at = at;
  return 'same';
}
// Another member, or another tab, can have made a new newest key since this tab was unlocked. The Store then gets it, in memory only: this writes nothing and takes no turn,
// because a sealed write waits for it. The ring is read before the roster. A change between the two can look like a hidden key, so a ring that is newer by then is read once more.
async function followHouse(store, me) {
  let found = await ownRing(me);
  const follow = async () => { if (found.data.roster?.written) await followRoster(me, found.data, { unmoved: true, look: true }); };
  try { await follow(); } catch (e) {
    if (e.code !== 'rollback' && e.code !== 'seal_failed') throw e;
    const { version } = found;
    found = await ownRing(me);
    if (found.version === version) throw e;
    await follow();
  }
  const { data, version } = found, { ring } = me, inUse = [...store.seals.keys()].filter(name => entryOf(data, ring.q(name)));
  const { keys, raws, vault } = await openRing(me, data, Object.fromEntries(inUse.map(name => [name, { clear: store.seals.get(name)?.clear }])));
  const now = held(store);   // no wait from here to setHeld. A call that gave the Store a newer ring meanwhile, or more collections, knows more than this one
  if (now?.publicKey !== me.publicKey || committing_.has(store) || now.v2.ringVersion > version || store.seals.size !== inUse.length || !inUse.every(name => store.seals.has(name))) return;
  if (inUse.every(name => store.seals.get(name).kid === keys[name].kid && Object.keys(keys[name].older).every(kid => holds(store.seals.get(name), kid)))) return;
  store.useKeys(keys, { vault, writer: store.seals.values().next().value?.writer, plain: [...store.plainNames] });
  setHeld(store, { ...now, raws: { ...now.raws, ...raws } });
}
async function askStore({ account, publicKey, past = [], ring: { ks } }) {
  const mine = await pubText(publicKey);
  let pub;
  // No copy where this tab opened one ('gone'): rekey deletes the keyring that moveKeys left. Any other failure is no answer.
  try { pub = (await getStoreCopy(ks, account)).body?.clear?.pub; } catch (e) { return e.code === 'no_account' ? 'gone' : null; }
  if (typeof pub !== 'string') return null;
  return pub === mine ? 'same' : past.includes(pub) ? 'back' : 'replaced';
}
// The same, and a copy that is gone counts only if the store lists it as deleted. Else the store may be hiding it, and that is no answer.
async function askLive(me, answer) {
  answer ??= await askStore(me);
  if (answer !== 'gone') return answer;
  try { return await deleted(me.ring.ks, personKey(me.account)) ? 'replaced' : null; } catch { return null; }
}
// The refusal of a call whose keys the live copy shows replaced. It locks the Store as checkKeys does, but not one that has other keys by now, or whose own rekey is committing.
function lockFor(me) {
  const store = me.ring.app, now = held(store);
  return now && now.publicKey === me.publicKey && !committing_.has(store) ? lock(store, me) : keysReplaced();
}
// The first step of a call: a tab that was open during a rekey on another device must hear that, and not what the store says to its old keys. With no answer the call goes on.
async function needInForce(me) {
  const answer = await askLive(me);
  if (answer === 'back') throw oldKeysBack(me.account);
  if (answer === 'replaced' && !committing_.has(me.ring.app)) throw lockFor(me);
}
function lock(store, { publicKey }) {
  store.seals.clear();
  held_.delete(store);
  lockedOut_.add(publicKey);
  return store.lockedBy = ofKeys(keysReplaced());
}
// The unlocked keys of a Store, or null. The private key stays extractable because the store copy carries it as a JWK
// and the device copy wraps it as pkcs8. It never leaves the device unwrapped. `v2` is { root, gen, ringVersion } for an account that
// keeps its keys in a ring, and null for a v1 account.
export const held = store => held_.get(store) ?? null;

const ECDH = { name: 'ECDH', namedCurve: 'P-256' };
const aes = ['encrypt', 'decrypt'];
const personKey = account => `person/${account}/self`;
const wrapKey = (account, collection, kid) => `wrap/${account}/${collection}.${kid}`;
const docUrl = (store, key) => store.nsPath(`/docs/keyring/${key.split('/').map(encodeURIComponent).join('/')}`);
// A wrap needs only the person's public key, and the store can read that. So every wrap also carries a tag that only the holder of
// the private key can make: HMAC under a key from ECDH(private, public) of the person's own pair.
async function wrapTag(privateKey, publicKey, account, fields) {
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
  const material = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc(account), info: enc('ds-wrap-auth-v1') }, material, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign', 'verify']);
  const { collection, kid, epk, raw, request, vault } = fields;
  // keys in sorted order, no spaces. A wrap that came from a grant carries the household's vault, and the tag covers it too. A device
  // seal carries the version of the request it approved (device join), and the tag covers that.
  const message = enc(JSON.stringify({ account, collection, epk, kid, raw, ...(request === undefined ? {} : { request }), ...(vault === undefined ? {} : { vault }) }));
  return { key, message };
}
const kidRank = kid => /^k(\d+)$/.exec(kid)?.[1] ?? -1;

// The ring: which Store holds the keyring documents (ks), which Store gets the keys (app), and how a collection is named in the
// keyring. With no `keys` option the keyring is the app's own and names are bare. With `keys: { store, slot }` (spec 2026-11-18)
// the keyring is in a keys space, and a collection is `<slot>_<name>` there. `_roster` and `_sk` are one per account, so they are never qualified.
const SLOT = /^[a-z0-9]{1,32}$/;
function ringOf(store, keys) {
  if (keys == null) return { ks: store, app: store, slot: null, q: name => name, bare: name => name };
  if (!keys || typeof keys !== 'object' || !keys.store || typeof keys.slot !== 'string' || !SLOT.test(keys.slot))
    throw refuse(422, 'bad_input', 'The keys option needs a Store for the keys space and a slot of 1 to 32 lowercase letters and digits.', 'Pass keys: { store, slot: \'kitchen\' }, with store connected to the keys space. A slot has no capitals, no _ and no other signs.');
  const { store: ks, slot } = keys;
  return { ks, app: store, slot, q: name => (name === ROSTER || name === SECRET_KEY ? name : `${slot}_${name}`), bare: name => (name === ROSTER || name === SECRET_KEY ? name : name.startsWith(`${slot}_`) ? name.slice(slot.length + 1) : null) };   // null: not this slot's
}

// The slot record (group mode only): a self wrap of the pseudo collection _slot, kid = the slot, raw = the app space's namespace, and
// vault = the slot's vault. A record taken from a household's grant has raw = JSON { ns, house: <household vault> } instead: the tag
// covers it, so a device that reads it and finds no roster key knows the store is hiding the household (as a member's wraps say alone). Its tag binds the slot to one app space and one vault, so a store cannot forge or move it. A collection
// name in a keys space always starts with <slot>_, and a slot never starts with _, so no collection's wraps share its prefix.
const SLOT_RECORD = '_slot';
async function slotOf(ring, me) {
  let data;
  try { data = await openWrap(ring.ks, me, wrapKey(me.account, SLOT_RECORD, ring.slot), SLOT_RECORD, ring.slot); } catch (e) {
    if (missingItem(e)) return null;
    throw e;
  }
  if (typeof data.vault !== 'string' || !data.vault) throw storeMade(wrapKey(me.account, SLOT_RECORD, ring.slot), 'the slot record names no vault');
  const body = slotBody(data.raw);
  if (!body) throw storeMade(wrapKey(me.account, SLOT_RECORD, ring.slot), 'the slot record is not in a form this client writes');
  return { ...body, vault: data.vault };
}
// A slot record's raw: { ns, house }, house null for an account's own record. Null when it is neither form. A namespace never starts with {.
function slotBody(raw) {
  const text = new TextDecoder().decode(fromBase64(raw));
  if (!text.startsWith('{')) return { ns: text, house: null };
  let v;
  try { v = JSON.parse(text); } catch { return null; }
  return v && typeof v.ns === 'string' && typeof v.house === 'string' && v.house ? { ns: v.ns, house: v.house } : null;
}
const slotTaken = (slot, ns) => refuse(409, 'slot_taken', `The slot ${slot} belongs to another app space (${ns}).`, 'Pick another slot for this app space, such as kitchen2. A slot is bound to the first app space that set it up.');
// The slot record, made if the slot has none (a new random vault). A 409 on the create means a record is there: a store that hid it
// from the first read must not get a second vault, so the record is read again and used. Still none is the store's doing.
// A Store that already holds keys of this slot got them under the record's vault: a missing record then is the store's doing, and a new
// one would fork the slot's vault. So `held` (that vault) means: never create, and the record must name it.
async function slotFor(ring, me, held) {
  const record = wrapKey(me.account, SLOT_RECORD, ring.slot);
  const mine = s => {
    if (s.ns !== ring.app.ns) throw slotTaken(ring.slot, s.ns);
    if (held && s.vault !== held) throw storeMade(record, 'the slot record names another vault than the keys in use');
    return s;
  };
  const found = await slotOf(ring, me);
  if (found) return mine(found);
  if (held) throw storeMade(record, 'the store serves no slot record, and this tab holds keys of the slot');
  const vault = crypto.randomUUID(), there = new Error('there');
  try { await putWrap(ring.ks, me, me.account, SLOT_RECORD, ring.slot, enc(ring.app.ns), () => there, vault); return { ns: ring.app.ns, vault }; } catch (e) { if (e !== there) throw e; }
  const again = await slotOf(ring, me);
  if (!again) throw storeMade(record, 'the store refused a new slot record, and serves none');
  return mine(again);
}

async function needKeyring(store) {
  const keyring = (await store.manifest())?.needs?.docs?.keyring;
  if (!keyring || keyring.sealed === false) throw refuse(422, 'no_keyring', 'This app has not declared a sealed keyring collection, so it cannot unlock.', 'Add "keyring" to the manifest, and do not set "sealed": false on it.');
}

// --- Floors. The highest version of the store copy, and the highest kid of each collection, that THIS device has seen or written.
// A reply below a floor is a rollback (the same rule as the adapter's ds-high keys). A floor is a number: no secret. It is held in
// memory for the Store and in localStorage for the next load. Another device has its own floors, or none. ---
const floors_ = new WeakMap();
const floorName = (store, what) => `ds-high:${store.base}:${store.ns}:keyring/${what}`;
const copyFloor = account => `person/${account}/self`, kidFloor = (account, collection) => `kid/${account}/${collection}`, ringFloor = (account, gen) => `ring/${account}/${gen}`;
const readFloor = (store, what) => {
  let stored = 0;
  try { stored = Number(globalThis.localStorage?.getItem(floorName(store, what)) ?? 0) || 0; } catch { /* no storage: the memory floor still holds */ }
  return Math.max(floors_.get(store)?.get(what) ?? 0, stored);
};
const raiseFloor = (store, what, value) => {
  if (!(value > readFloor(store, what))) return;
  if (!floors_.has(store)) floors_.set(store, new Map());
  floors_.get(store).set(what, value);
  try { globalThis.localStorage?.setItem(floorName(store, what), String(value)); } catch { /* the copy is stale until the next write */ }
};
const rollback = (what, got, seen) => refuse(502, 'rollback', `${what}: the store returned ${got}, and this device has seen ${seen}`, 'The store went backward. Do not trust this reply, and tell the person. A restore from backup also causes this, and there is no way yet to accept one.');
const needAtLeast = (store, what, got, label) => { const seen = readFloor(store, what); if (got < seen) throw rollback(label, got, seen); };

// A generation of keys that rekey replaced (`gen`, none for v1). A device that opened a later one keeps a mark for each generation in the
// ring's `past` (markReplaced), and never uses that one again: somebody who holds the old secrets can write the old person copy back as a new version
// (spec 2026-12-21-rekey-and-pairing §6a). A mark names the generation and does not count them, because that person can also write the old ring.
const replacedFloor = (account, gen) => `replaced/${account}/${gen ?? 'v1'}`;
const isReplaced = (store, account, gen) => readFloor(store, replacedFloor(account, gen)) > 0;
const keysReplaced = () => refuse(409, 'keys_replaced', 'The keys of this account were replaced. Nothing was changed.', 'Unlock again with the newest emergency kit.');
const oldKeysBack = account => refuse(502, 'rollback', `keyring/${personKey(account)}: the store gives keys of this account that were replaced`, 'The keys of this account were replaced, and the store gives the old ones again. Somebody who holds the old keys may have written them back. Do not use this account now. Revoke each grant that you do not know, and tell the person.');
function needPresent(store, account, v2) { if (isReplaced(store, account, v2?.gen)) throw oldKeysBack(account); }

// A create, never a replace: If-Version 0. A 409 means the document already exists, and `exists` (given the 409, with its `current`) says
// what that means for this document. `version` is the version being replaced or the tombstone written over; meta.ver is the one after it.
async function create(store, key, seal, body, exists, version = 0) {
  await putSealed(store, key, await sealBody(seal, 'keyring', key, version + 1, [], body), exists, version);
}
async function putSealed(store, key, envelope, exists, version) {
  try { await store.req('PUT', docUrl(store, key), { body: envelope, headers: { 'If-Version': String(version) } }); } catch (e) {
    if (e.code === 'conflict') throw exists(e);
    throw e;
  }
}
// A write over whatever is there, from the version the caller read (0: none). A deleted document counts as none: the write goes over its
// tombstone, once. Any other change since the read is `conflict`. Returns the version written.
async function writeOver(store, key, seal, body, version, conflict) {
  const there = new Error('there');
  let tombstone = null;
  const exists = e => {
    if (e?.current?.deleted && Number.isInteger(e.current.version)) { tombstone = e.current.version; return there; }
    return conflict();
  };
  for (let tries = 0; ; tries++) {
    try { await create(store, key, seal, body, exists, version); return version + 1; } catch (e) {
      if (e !== there) throw e;
      if (tries) throw conflict();   // deleted again at once: one retry only
      version = tombstone;
    }
  }
}
const accountExists = () => refuse(409, 'account_exists', 'That account already has a keyring on this store. Unlock it instead of setting it up again.', 'Unlock the existing account with its password and Secret Key, or set up with a new account id.');
// The store copy opens only if its format fields are what this client wrote. A mismatch there is the store's doing (seal_failed);
// only a real decryption failure says the password or the Secret Key is wrong.
// `openCopy` is the check for any person copy (the store copy, the recovery copy): `seal.kid` is the kid it must carry, `format()` makes the
// refusal for a mismatch, and `wrong()` the refusal for a copy that does not decrypt.
async function openCopy(found, key, seal, wrong, format) {
  const e = found.body?.sealed, meta = found.body?.meta;
  if (e?.v !== 1 || e.alg !== 'A256GCM' || e.kid !== seal.kid || !meta || typeof meta !== 'object' || meta.ver !== found.version) throw format();
  try { return await openBody(seal, 'keyring', key, found.version, found.body); } catch (err) {
    if (err.code !== 'seal_failed') throw err;
    throw wrong();
  }
}
const storeFormat = () => refuse(502, 'seal_failed', 'the store copy is not in a format this client reads', 'The store returned something this client did not write. Do not trust this reply. Check the store.');
const openStoreCopy = (found, account, unlockKey, wrongSecret) => openCopy(found, personKey(account), storeSeal(unlockKey, account), wrongSecret, storeFormat);
// The store copy, or no_account when the store has none.
async function getStoreCopy(ks, account) {
  try { return await ks.req('GET', docUrl(ks, personKey(account))); } catch (e) {
    if (missingItem(e)) throw refuse(404, 'no_account', 'This store has no account with that id.', 'Check the account id in the kit. Offer to set up a new account only if the person has none.');
    throw e;
  }
}
// Which person copy this is: SHA-256 over the envelope's fields in one fixed order, so the store's JSON formatting cannot change it.
async function copyId(body) {
  const { clear, meta, sealed } = body ?? {};
  return base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', enc(JSON.stringify([clear?.pub, meta?.ver, meta?.parents, sealed?.v, sealed?.alg, sealed?.kid, sealed?.iv, sealed?.ct])))));
}
const storeSeal = (unlockKey, account) => ({ key: unlockKey, kid: 'pw', vault: account, clear: ['pub'], writer: account });
const wrapSeal = (wrappingKey, account) => ({ key: wrappingKey, kid: 'ecdh', vault: account, clear: ['epk'], writer: account });

// One wrap, create-only: the key wrapped for the person's public key, with the tag that only the private key can make.
async function putWrap(store, person, account, collection, kid, raw, exists, vault, version) {
  const { wrappingKey, epk } = await wrapCollectionKey(person.publicKey, account, collection, kid);
  const rawText = toBase64(raw), { key: authKey, message } = await wrapTag(person.privateKey, person.publicKey, account, { collection, kid, epk, raw: rawText, vault });
  const tag = toBase64(new Uint8Array(await crypto.subtle.sign('HMAC', authKey, message)));
  await create(store, wrapKey(account, collection, kid), wrapSeal(wrappingKey, account), { v: 1, collection, kid, raw: rawText, epk, tag, ...(vault === undefined ? {} : { vault }) }, exists, version);
}

// The Secret Key copy: the account's Secret Key, normalized, as a self wrap of the pseudo collection _sk (account-wide, never
// qualified). Only the holder of the main key opens it, and the Secret Key never leaves a device any other way.
const SECRET_KEY = '_sk';
const secretKeyText = secretKey => 'DS1-' + base32Groups(normalizeSecretKey(secretKey));
// Create-only. With `replace` it overwrites the wrap at the version it read (a missing wrap is created). A deleted copy (a tombstone)
// counts as missing: the write goes over it at the tombstone's version, as the adapter's sealed writes do.
async function writeSecretKey(ring, me, secretKey, { replace = false } = {}) {
  const there = new Error('there'), raw = enc(secretKeyText(secretKey));
  let version;
  if (replace) try { version = (await ring.ks.req('GET', docUrl(ring.ks, wrapKey(me.account, SECRET_KEY, 'k1')))).version; } catch (e) { if (!missingItem(e)) throw e; }
  for (let tries = 0; tries < 2; tries++) {
    let tombstone = null;
    const exists = e => {
      if (e?.current?.deleted && Number.isInteger(e.current.version)) { tombstone = e.current.version; return there; }
      return replace ? refuse(409, 'conflict', 'The Secret Key copy changed at the same time. Nothing was lost. Try again.', 'Try again.') : there;
    };
    try { await putWrap(ring.ks, me, me.account, SECRET_KEY, 'k1', raw, exists, undefined, version); return; } catch (e) { if (e !== there) throw e; }
    if (tombstone === null) return;   // create-only: the copy there is kept
    version = tombstone;
  }
}
// The normalized Secret Key text, or null when the store has no copy.
async function readSecretKey(ring, me) {
  try { return new TextDecoder().decode(fromBase64((await openWrap(ring.ks, me, wrapKey(me.account, SECRET_KEY, 'k1'), SECRET_KEY, 'k1')).raw)); } catch (e) {
    if (missingItem(e)) return null;
    throw e;
  }
}
// `now` is the clock every expiry check reads (device join), replaceable in tests. `format` is the person copy that setUp writes: 1 or 2.
// `stop` names a step of rekey after which the run throws, as if the page went away there. Null in use. `finishing` is the last background run
// that unlock or rekey started, so a test can wait for it.
export const __test = { readSecretKey, writeSecretKey, recoveryKey, now: Date.now, format: 2, stop: null, finishing: null };

// First run. One key per collection, each wrapped for the person, then the store copy last: a run that stops before it leaves no account.
// A v2 account lists this device at once, as unlock does: `ui.deviceLabel` and `accept` are unlock's, and only v2 reads them.
export async function setUp(store, { collections, plain = [], password, account = newAccountId(), keys: keysOption, ui, accept = KINDS }) {
  const ring = ringOf(store, keysOption), { ks, app } = ring;   // a bad slot is refused before any request
  needKinds(accept);
  account = cleanAccount(account);
  if (app.pinned) app.pinAgrees(Object.keys(collections), plain);   // before any write: a disagreement must leave no wrap behind
  await needKeyring(ks);
  // An account that has a store copy is never set up again: a wrap written now would be sealed for a key pair that nobody keeps.
  try { await ks.req('GET', docUrl(ks, personKey(account))); throw accountExists(); } catch (e) { if (!missingItem(e)) throw e; }   // only not_found is "no account": any other 404 is no answer
  const secretKey = makeSecretKey(), vault = crypto.randomUUID();
  // In a group the documents use the slot's own vault (one vault per slot), and the person copy's vault names only the household.
  const docVault = ring.slot ? crypto.randomUUID() : vault, wrapVault = ring.slot ? docVault : undefined;
  const unlockKey = await deriveUnlockKey(account, password, secretKey);
  const person = await crypto.subtle.generateKey(ECDH, true, ['deriveBits']);
  if (__test.format === 2) {
    await setUpRing(ring, { account, person, vault, docVault, secretKey, unlockKey, collections, plain });
    await listed(app, ui, accept, { account, method: 'password' });
    return { account, kit: kitOf(ks, account, secretKey) };
  }
  const orphan = what => () => refuse(409, 'orphan_wrap', `${what} already has a wrap under this account, left by a run that stopped before it finished`, 'Set up with a new account id. This one cannot be used: the key pair of the interrupted run is lost.');
  // An account set up with no collections writes no slot record: a member gets hers from the household's grant (Task 4), and an
  // app with none yet gets one from addCollections.
  if (ring.slot && Object.keys(collections).length) await putWrap(ks, person, account, SLOT_RECORD, ring.slot, enc(app.ns), orphan(`${SLOT_RECORD}.${ring.slot}`), docVault);
  const keys = {}, raws = {};
  for (const [name, spec] of Object.entries(collections)) {
    const raw = crypto.getRandomValues(new Uint8Array(32));
    raws[name] = { k1: toBase64(raw) };
    await putWrap(ks, person, account, ring.q(name), 'k1', raw, orphan(`${name}.k1`), wrapVault);
    keys[name] = { key: await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, aes), kid: 'k1', clear: spec?.clear ?? [] };
  }
  await writeSecretKey(ring, { account, ...person }, secretKey);   // before the store copy: a run that stops before it leaves no account
  const pub = toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', person.publicKey)));
  await create(ks, personKey(account), storeSeal(unlockKey, account), { v: 1, private: await crypto.subtle.exportKey('jwk', person.privateKey), vault, pub }, accountExists);
  raiseFloor(ks, copyFloor(account), 1);
  for (const name of Object.keys(collections)) raiseFloor(ks, kidFloor(account, ring.q(name)), 1);
  app.useKeys(keys, { vault: docVault, plain });
  setHeld(app, { account, privateKey: person.privateKey, publicKey: person.publicKey, vault: docVault, ownVault: vault, raws, house: null, ring, v2: null });
  return { account, kit: kitOf(ks, account, secretKey) };
}
const hostOf = ks => ks.base.replace(/^https?:\/\//, '');   // as Store.baseFor takes it
// The emergency kit: what setUp returns and showKit shows again.
function kitOf(ks, account, secretKey) {
  return { account, secretKey, host: hostOf(ks), ns: ks.ns, note: 'Keep the Secret Key somewhere safe. A new device needs it and your password. Nobody can recover it for you.' };
}

// Opens the store copy with the password and the Secret Key, then every wrap, and gives the Store its keys.
// A device that has a device copy (see addPasskey) tries that first; then a device that was approved (device join) opens its seal for
// the Secret Key and asks only for the password. The paths meet in openKeyring.
const KINDS = ['device', 'passkey', 'approved'];
const needKinds = accept => {
  if (!Array.isArray(accept) || accept.some(k => !KINDS.includes(k)))
    throw refuse(422, 'bad_input', 'accept names what unlock may use on this device: any of \'device\', \'passkey\' and \'approved\', or none.', 'Pass accept: [\'passkey\'] for biometrics on each open, or accept: [] to ask for the password each time.');
};
const kindOf = copy => (copy.kind === 'device' ? 'device' : 'passkey');   // a passkey copy has no kind, as in 0.11.0
// `accept` names what this app lets unlock use on this device: the kept copy ('device'), the passkey copy ('passkey') and the seal of an
// approval ('approved', 0.13.0). ['passkey'] for biometrics on each open, [] for the password and the Secret Key each time. Without
// 'approved', unlock skips the seal and the device does not list itself.
// After it, what a rekey left to do goes on in the background. No failure there reaches the page: a read-only grant must still unlock.
export async function unlock(store, options) {
  const result = await unlockKeys(store, options);
  if (held(store)?.v2) await sweepOld();   // a phone that shows a code may never call pairing again
  __test.finishing = finishRekey(store).catch(() => {});
  return result;
}
async function unlockKeys(store, { collections, plain = [], ui, account: wanted, keys: keysOption, accept = KINDS }) {
  const ring = ringOf(store, keysOption), { ks, app } = ring;   // a bad slot is refused before any request
  needKinds(accept);
  if (app.pinned) app.pinAgrees(Object.keys(collections), plain);   // before a person is asked for a secret
  await needKeyring(ks);   // before ui: a person is never asked for a secret that cannot be used
  const devices = (await listDevices(ks)).filter(d => accept.includes(kindOf(d)));   // a copy of another kind is ignored, not deleted
  let reason = !wanted && devices.length > 1 ? 'choose_account' : 'new_device';   // several copies and no account: the person picks
  const device = wanted ? devices.find(d => d.account === wanted) : devices.length === 1 ? devices[0] : null;
  if (device) {
    let person = null;
    try { person = await checkDevice(ks, await openDevice(ks, device)); } catch (e) {   // deletes nothing: the device copy stays for the next try
      if (e?.code === 'rollback') throw e;   // a store older than this device has seen is hostile, not a failed copy (0.12.2)
      reason = 'passkey_failed';
    }
    if (person) return listed(app, ui, accept, await openKeyring(ring, { ...person, collections, plain }));   // method: 'device' or 'passkey', from the copy's kind
  }
  // (2) An enrolled device: its seal gives the Secret Key, and the person types only the password. A seal that does not open asks for
  // both secrets with reason 'new_device', as a new device does. An app that does not accept 'approved' never reads the seal.
  const sealed = accept.includes('approved') ? await openSeal(ks, wanted) : null;
  if (sealed?.failed) reason = 'new_device';
  else if (sealed) {
    // The sealed Secret Key, or the password, did not open the store copy: ask for both, as a new device does. The seal stays.
    try { return await approvedUnlock(ring, sealed, await ui.askSecret({ reason: 'approved' }), { collections, plain }); } catch (e) {
      if (!e?.approved) throw e;
      reason = 'approval_failed';
    }
  }
  const asked = await ui.askSecret({ reason });
  const { account } = checkInput(asked.account, asked.password, asked.secretKey);   // before the request: a typo is reported as a typo, not as an unknown account
  const { privateKey, publicKey, vault, v2, copy } = await openPersonCopy(ks, account, asked.password, asked.secretKey);
  // A missing Secret Key copy is made, and one that holds another Secret Key (a stopped recover left it) is replaced: the typed key just opened the store copy. Read first: a read-only token must still unlock, so no failure here fails the unlock.
  // Last writer wins: a password unlock with the old secrets during a recover can write the old key back; the next unlock with the current secrets heals it.
  // A v2 account has the Secret Key in its ring, and never a copy under P-256: openKeyring adds the typed one there if it is missing.
  if (!v2) try { const me = { account, privateKey, publicKey }; const stored = await readSecretKey(ring, me); if (stored === null) await writeSecretKey(ring, me, asked.secretKey); else if (stored !== secretKeyText(asked.secretKey)) await writeSecretKey(ring, me, asked.secretKey, { replace: true }); } catch { /* the copy is written by a later unlock that can */ }
  return listed(app, ui, accept, await openKeyring(ring, { account, privateKey, publicKey, vault, v2, collections, plain, method: 'password', typed: { sk: secretKeyText(asked.secretKey), copy } }), Boolean(sealed));
}
// The unlock's result, after a device that has not listed itself does (see listSelf). Every failure there is dropped: the keys are held.
// Only when the app accepts 'approved': the listing writes a seal, and an app with accept: [] asks for both secrets each time.
// `stale`: this device has a seal, and it did not open the store copy. On v2 the device then seals the Secret Key that did.
const listed = async (app, ui, accept, result, stale = false) => {
  if (accept.includes('approved') && (result.method === 'password' || result.method === 'device')) try { await listSelf(app, ui, stale); } catch { /* a later unlock lists it */ }
  return result;
};

// The store copy, opened with the password and a Secret Key: the person's key pair and the account's own vault. Raises the copy floor.
const wrongSecret = () => refuse(401, 'wrong_secret', 'The store copy did not open. The password, the Secret Key or the store\'s copy is wrong.', 'Ask the person to type the password and the Secret Key again. If both are right, the store\'s copy may be wrong.');
// A pairing passes the copy that it read (`found`), and its own refusals for a copy that does not open and for keys that were replaced.
async function openPersonCopy(ks, account, password, secretKey, { wrong = wrongSecret, replaced = oldKeysBack, found } = {}) {
  found ??= await getStoreCopy(ks, account);
  needAtLeast(ks, copyFloor(account), found.version, `keyring/${copyFloor(account)}`);
  const unlockKey = await deriveUnlockKey(account, password, secretKey);
  const opened = await openStoreCopy(found, account, unlockKey, wrong);
  const bad_ = why => refuse(502, 'seal_failed', `the store copy ${why}`, 'The store returned something this client did not write. Do not trust this reply. Check the store.');
  const person = await personFrom(opened, bad_);
  if (isReplaced(ks, account, person.v2?.gen)) throw replaced(account);
  raiseFloor(ks, copyFloor(account), found.version);   // only after the copy opened
  return { ...person, copy: await copyId(found.body) };
}
// The key pair and the vault in an opened store copy or recovery copy (both hold { v, private, vault, pub }). `bad_` makes the refusal.
// A v2 copy also holds the root key and its generation: `v2` is { root, gen }, and null for v1.
async function personFrom(opened, bad_) {
  const v2 = opened.v === 2 ? await rootOf(opened) : null;
  if ((opened.v !== 1 && !v2) || !opened.private || typeof opened.vault !== 'string' || typeof opened.pub !== 'string') throw bad_('is not in a format this client reads');
  if (!opened.vault) throw bad_('has an empty vault id');
  let privateKey, publicKey;
  try {
    privateKey = await crypto.subtle.importKey('jwk', opened.private, ECDH, true, ['deriveBits']);
    publicKey = await crypto.subtle.importKey('raw', fromBase64(opened.pub), ECDH, true, []);
  } catch { throw bad_('holds a key that is not a P-256 key'); }
  return { privateKey, publicKey, vault: opened.vault, v2 };
}
// The root key and its generation in an opened v2 copy or a `past` entry, or null when the generation does not come from the root key.
const rootOf = async ({ root, gen }) => (typeof gen === 'string' && gen === await genOf(root) ? { root, gen } : null);

// Every live key under a prefix whose rest matches `rest`, across pages. A tombstone on a later page removes the key.
const liveKeys = async (store, prefix, rest) => Object.fromEntries(Object.entries(await liveItems(store, prefix, rest)).map(([tail, item]) => [tail, item.key]));
// The same, each as { key, version }, and with `bodies` also its `body`.
async function liveItems(store, prefix, rest, { bodies = false } = {}) {
  const found = {}, q = new URLSearchParams({ prefix, ...(bodies ? { bodies: 1 } : {}) });
  for (let since; ;) {
    if (since !== undefined) q.set('since', since); else q.delete('since');
    const page = await store.req('GET', store.nsPath(`/docs/keyring?${q}`));
    for (const item of page.items) {
      const tail = item.key.slice(prefix.length);
      if (!item.key.startsWith(prefix) || !rest.test(tail)) continue;   // the prefix of weeks also matches weeks.x.k1
      if (item.deleted) delete found[tail]; else found[tail] = { key: item.key, version: item.version, ...(bodies ? { body: item.body } : {}) };
    }
    if (!page.has_more) return found;
    since = page.cursor;
  }
}
const newestFirst = (x, y) => kidRank(y) - kidRank(x) || (x < y ? 1 : -1);
const storeMade = (what, why) => refuse(502, 'seal_failed', `${what}: ${why}`, 'The store returned something this client did not make. Do not trust this reply. Check the store.');

// One self wrap, opened and checked: it must name this collection and kid, and carry the tag that only this person's key makes.
const openWrap = async (store, me, key, name, kid) => checkWrap(me, key, name, kid, await store.req('GET', docUrl(store, key)));
async function checkWrap(me, key, name, kid, reply) {
  const epk = reply.body?.clear?.epk;
  const data = await openBody(wrapSeal(await unwrapCollectionKey(me.privateKey, me.account, name, kid, epk), me.account), 'keyring', key, reply.version, reply.body);
  if (data.collection !== name || data.kid !== kid || typeof data.raw !== 'string') throw refuse(502, 'seal_failed', `${key}: the wrap does not name ${name}.${kid}`, 'The store returned a wrap that does not belong at this key. Do not trust this reply. Check the store.');
  if (data.vault !== undefined && (typeof data.vault !== 'string' || !data.vault)) throw storeMade(key, 'the wrap names a vault that is not an id');
  const { key: authKey, message } = await wrapTag(me.privateKey, me.publicKey, me.account, { collection: name, kid, epk, raw: data.raw, vault: data.vault });
  let genuine = false;
  try { genuine = typeof data.tag === 'string' && await crypto.subtle.verify('HMAC', authKey, fromBase64(data.tag), message); } catch { /* bad base64 is a bad tag */ }
  if (!genuine) throw refuse(502, 'seal_failed', `${key}: the wrap has no valid tag from the person's key, so the store may have made it`, 'The store may have made this wrap. Do not use it. Check the store.');
  return data;
}

// Both paths end here, once the person's private key is known: open every wrap, check every tag, give the Store its keys.
// In a household it also reads the roster, and takes every grant from a member as a self wrap. A v2 account has its ring instead.
// `check` sees the ring that a v2 account's keys are taken from, and can refuse it.
// A member whose household was replaced gets `notice: 'pair_needed'` in the result. Reading and writing go on. So they do with `moveError`, the code (`rollback` or `seal_failed`)
// that stops the household's move to its new roster after a rekey. No later try gets past that alone: the page tells the person, and restartHousehold is a way out.
// `typed` is { sk, copy } after an unlock with typed secrets: a v2 ring that has no Secret Key for that copy gets this one.
// Every caller names `v2`: { root, gen }, or null for v1. One that forgot it would send a v2 account down the P-256 path, so it is refused.
async function openKeyring(ring, { account, privateKey, publicKey, vault: ownVault, v2, collections, plain, method, typed, check }) {
  const { app } = ring;
  if (v2 === undefined) throw refuse(422, 'bad_input', 'openKeyring was not told which format the account has.', 'This is a fault in utote.js. Report it.');
  needPresent(ring.ks, account, v2);   // a kept copy of the old keys comes here without openPersonCopy
  if (v2) {
    const mine = { account, privateKey, publicKey, ownVault, house: null, ring, method, v2 };
    let told;
    const open = () => inTurn(app, async () => {   // no turn opens a keyring, so this cannot wait for itself
      let found = await ownRing(mine);
      if (found.data.roster) found = await shareOnceV2(mine, await houseRing(mine, undefined, { lenient: true }), Object.keys(collections));   // a household: what the others changed since
      check?.(found.data);
      await useRing(mine, found, collections, { plain });
      told = { ...ownKeysOf(mine, found), ...(found.data.roster?.replaced ? { notice: 'pair_needed' } : {}), ...(isStuck(found.house?.unmoved) ? { moveError: found.house.unmoved.code } : {}) };
      if (typed && withSecret(found.data, typed)) try { await changeKeys(app, held(app), data => withSecret(data, typed)); } catch { /* a later unlock that can write does it */ }
    });
    try { await open(); } catch (e) {
      if (e.code !== 'no_wrap') throw e;
      // The old keys of this account can hold the key that is missing. What collects it runs after an unlock, and this one would never come.
      try { await collectKeys(mine, edit => ownRing(mine, edit)); } catch (cause) { throw Object.assign(e, { cause }); }
      await open();
    }
    return { account, method, ...told };
  }
  const { ks, q } = ring;   // every keyring document below is in ks; app gets the keys under bare names
  const me = { account, privateKey, publicKey };
  // In a group the slot record comes first: it says which app space owns the slot, and which vault the slot's wraps name.
  let slot = ring.slot ? await slotOf(ring, me) : null;
  if (slot && slot.ns !== app.ns) throw slotTaken(ring.slot, slot.ns);
  let house = await openHousehold(ks, me, { unfinished: true }), pending = null;
  if (house?.unfinished) { pending = house; house = null; }
  if (house) await needNotMine({ ...me, ring }, house);
  const mark = house && markOf(me, house);
  // A member who has no slot record yet takes the household's grant of it first: the collection grants are checked against its vault.
  if (ring.slot && !slot && house) slot = await takeSlotGrant(ring, me, house);
  if (slot?.house && house && slot.house !== house.vault) throw storeMade(wrapKey(account, SLOT_RECORD, ring.slot), 'the slot record names another household');
  // In a group the household vault names only the roster: the documents use the slot vault, from the slot record only.
  const vaults = new Set(ring.slot ? (slot ? [slot.vault] : []) : house ? [house.vault] : []);
  const keys = {}, raws = {};
  for (const [name, spec] of Object.entries(collections)) {
    const wraps = await liveKeys(ks, wrapKey(account, q(name), ''), /^k\d+$/), texts = {};
    for (const [kid, key] of Object.entries(wraps)) {
      const data = await openWrap(ks, me, key, q(name), kid);
      // A wrap in a group must name the slot vault. With no slot record a wrap names a vault the slot does not have: the store hid the record.
      if (ring.slot && (!slot || data.vault !== slot.vault)) throw storeMade('keyring', 'the wraps name more than one vault');
      if (data.vault !== undefined) vaults.add(data.vault);
      texts[kid] = data.raw;
    }
    const late = house ? await joinGrants(ring, me, house, slot, q(name), texts) : [];   // a grant is used only from a roster member, and only once: it becomes a self wrap
    const ordered = Object.keys(texts).filter(kid => !late.includes(kid)).sort(newestFirst).concat(late);
    if (!ordered.length) throw noWrap(name);
    const opens = {};
    for (const kid of ordered) opens[kid] = await crypto.subtle.importKey('raw', fromBase64(texts[kid]), 'AES-GCM', false, aes);
    const [newest, ...rest] = ordered;
    needAtLeast(ks, kidFloor(account, q(name)), Number(kidRank(newest)), `keyring/${kidFloor(account, q(name))}`);   // a hidden newest key is a rollback
    keys[name] = { key: opens[newest], kid: newest, older: Object.fromEntries(rest.map(kid => [kid, opens[kid]])), clear: spec?.clear ?? [] };
    raws[name] = texts;
  }
  if (vaults.size > 1) throw storeMade('keyring', 'the wraps name more than one vault');
  const vault = [...vaults][0] ?? ownVault;   // a member of a household uses the household's vault, from sealed data only
  // No roster keys listed, but this account is in a household: the store is hiding the roster keys. Acting alone would rotate without
  // the lock or grants, and lock the other members out. Alone, the sign is a wrap that names a vault (the household's), or a roster floor
  // on this device. In a group every wrap names the slot vault, so a wrap's vault is no sign: the sign is a slot record taken from a
  // household's grant (it names the household), or a roster seen on this device (the seen floor or a roster floor).
  if (pending) await unfinishedFirstGrant(ring, me, pending, ownVault, ring.slot ? (slot?.house ? 1 : 0) : vaults.size);
  else if (!house && ((!ring.slot && vaults.size) || slot?.house || seenRoster(ring, account, ownVault))) throw hiddenHousehold(account);
  for (const [name, k] of Object.entries(keys)) raiseFloor(ks, kidFloor(account, q(name)), Number(kidRank(k.kid)));
  hold(app, { account, privateKey, publicKey, vault, ownVault, raws, house: house && { vault: house.vault, keys: house.keys }, ring, method, v2: null });   // method: a device or passkey copy does not hold a household member's own vault
  // Share once runs before the app Store gets its keys: a store it catches lying fails the unlock, and leaves the Store locked. On a
  // second unlock the Store already holds the keys of the first, so they go too: no held keyring and no seals, never one without the other.
  if (ring.slot && house) try {
    await shareOnce(app, house);
    if (lockedOut_.has(publicKey) || isReplaced(ks, account)) throw keysReplaced();   // a check locked this Store meanwhile, or another tab ran rekey
  } catch (e) { held_.delete(app); app.seals.clear(); throw e; }
  app.useKeys(keys, { vault, plain });
  return { account, method, ...(mark ? { notice: 'pair_needed' } : {}) };
}

const noWrap = name => Object.assign(refuse(404, 'no_wrap', `The keyring has no key for ${name}.`, 'This account has no key for that collection yet. If another member is sharing it, wait for their grant; otherwise check the collection names the app passes to unlock.'), { collection: name });

// --- A v2 account (spec 2026-12-21-rekey-and-pairing §5): the person copy holds a root key, and the ring (ring.js) holds every other
// key. Nothing here writes a wrap: a key or a Secret Key of a v2 account is never sealed under P-256. ---
// This account's ring, read now, or changed with `edit` (see changeRing). An older ring than this device has seen is a rollback. The floor
// rises for each ring that opened, also when the change then fails. A tab whose keys were replaced in another tab of this device stops here.
// A ring that is gone can also mean a rekey on another device: the live person copy says which.
async function ownRing(me, edit) {
  const { account, v2, ring: { ks } } = me, floor = ringFloor(account, v2.gen), opts = { atLeast: readFloor(ks, floor), seen: version => raiseFloor(ks, floor, version) };
  needUnreplaced(me);
  try { return await (edit ? changeRing(ks, account, v2, edit, opts) : readRing(ks, account, v2, opts)); } catch (e) {
    if (e.ofKeys || (!e.missing && e.code !== 'keys_replaced')) throw e;
    const answer = await askLive(me);
    throw answer === 'replaced' ? lockFor(me) : answer === 'back' ? oldKeysBack(account) : e;
  }
}
// Own names only: a collection may be called constructor.
const entryOf = (data, name) => (Object.hasOwn(data.keys, name) ? data.keys[name] : null);
const newRaw = () => toBase64(crypto.getRandomValues(new Uint8Array(32)));
const ringEntry = (vault, kid = newKid(), raw = newRaw()) => ({ newest: kid, vault, all: { [kid]: raw } });
// The slot record is a ring entry too: the name _slot.<slot>, kid = the slot, and raw and vault as in v1 (SLOT_RECORD). One entry for each
// slot, because an entry has one vault and each slot has its own.
const slotName = slot => `${SLOT_RECORD}.${slot}`;
const slotEntry = (ring, vault) => ringEntry(vault, ring.slot, toBase64(enc(ring.app.ns)));
function slotIn(ring, me, data) {
  const entry = ring.slot && entryOf(data, slotName(ring.slot));
  if (!entry) return null;
  const body = slotBody(entry.all[ring.slot]);
  if (!body) throw storeMade(`keyring/${ringFloor(me.account, me.v2.gen)}`, 'the slot record is not in a form this client writes');
  if (body.ns !== ring.app.ns) throw slotTaken(ring.slot, body.ns);
  return { ...body, vault: entry.vault };
}
// What useKeys needs for these collections, from the ring's data, and their raw keys. Older kids stay for reading.
async function takeRing(ring, me, data, collections) {
  const keys = {}, raws = {};
  for (const [name, spec] of Object.entries(collections)) {
    const entry = entryOf(data, ring.q(name));
    if (!entry) throw noWrap(name);
    const opens = {};
    for (const [kid, raw] of Object.entries(entry.all)) opens[kid] = await crypto.subtle.importKey('raw', fromBase64(raw), 'AES-GCM', false, aes);
    const { [entry.newest]: key, ...older } = opens;
    if (!key) throw storeMade(`keyring/${ringFloor(me.account, me.v2.gen)}`, `the ring does not hold the newest key of ${name}`);
    keys[name] = { key, kid: entry.newest, older, clear: spec?.clear ?? [] };
    raws[name] = { ...entry.all };
  }
  return { keys, raws };
}
// Which Secret Key is in force (spec §5). The ring and the person copy are two documents, so each Secret Key in the ring names the person
// copy that it opens. Every writer of the person copy seals it, adds its entry to the ring, and then writes that same envelope. An entry is
// never replaced; the newest four stay. withSecret gives the ring's data with the entry, or null when that copy has one.
const withSecret = (data, { sk, copy }) => (data.sk.some(e => e.copy === copy) ? null : { ...data, sk: [...data.sk, { sk, copy }].slice(-4) });
// The person copy that is live: the reply (`found`), its id (`copy`) and its published key. Read it before the ring: its entry is then
// there already. An envelope names its own version, so an older copy that the store gives a new version is refused. The floor rises only when an entry of the ring
// matches (secretFor): a copy that no entry names is not proven.
async function liveCopy({ account, ring: { ks } }) {
  const found = await getStoreCopy(ks, account);
  needAtLeast(ks, copyFloor(account), found.version, `keyring/${copyFloor(account)}`);
  if (found.body?.meta?.ver !== found.version) throw storeFormat();
  return { found, copy: await copyId(found.body), version: found.version, pub: found.body.clear?.pub };
}
// The Secret Key that opens the live copy, or null when the ring names none for it.
function secretFor({ account, ring: { ks } }, data, { copy, version }) {
  const entry = data.sk.find(e => e.copy === copy);
  if (entry) raiseFloor(ks, copyFloor(account), version);
  return entry?.sk ?? null;
}

// The keys and the one vault of `collections` in an opened ring, checked. In a group the documents use the slot's vault.
async function openRing(me, data, collections) {
  const { ring } = me, slot = slotIn(ring, me, data), { keys, raws } = await takeRing(ring, me, data, collections);
  const vaults = new Set([...(slot ? [slot.vault] : []), ...Object.keys(collections).map(name => data.keys[ring.q(name)].vault)]);
  if (vaults.size > 1) throw storeMade(`keyring/${ringFloor(me.account, me.v2.gen)}`, 'the keys name more than one vault');
  return { keys, raws, vault: [...vaults][0] ?? (ring.slot ? null : data.roster?.vault) ?? me.ownVault };   // alone, a household's vault, as on v1
}
// Gives the app Store the keys of `collections` from an opened ring, and holds them.
// `house` is what this call read of the household, if it did. Its `ownKeys` stay with the held keys, for a call that needs no request.
async function useRing(me, { version, data, house }, collections, { plain, writer }) {
  const { ring } = me, { keys, raws, vault } = await openRing(me, data, collections);
  if (lockedOut_.has(me.publicKey)) throw keysReplaced();
  ring.app.useKeys(keys, { vault, writer, plain });
  setHeld(ring.app, { ...me, vault, raws, past: data.past.map(p => p?.pub), v2: { ...me.v2, ringVersion: version, inHouse: Boolean(data.roster), ...(house ? { ...ownKeysOf(me, { data, house }), unsettled: house.replaced === null && (house.due.length > 0 || Boolean(data.roster.missing) || house.members.some(m => m.account === me.account && m.waits)) } : {}) } });
  await markReplaced(me, data);
}
// Marks the generations that a ring in use names as replaced. A thief who holds an old root key can write that old ring, and name the
// present generation in its `past`. So an entry counts only when its root key gives its generation: he does not hold the present root key.
async function markReplaced({ account, v2, ring: { ks } }, data) {
  raiseFloor(ks, replacedFloor(account), 1);   // a v2 account is never v1 again
  for (const entry of data.past) {
    const old = await rootOf(entry ?? {});
    if (old && old.gen !== v2.gen) raiseFloor(ks, replacedFloor(account, old.gen), 1);
  }
}
// setUp for v2: the ring, then the person copy. A run that stops between them leaves one unused ring and no account.
async function setUpRing(ring, { account, person, vault, docVault, secretKey, unlockKey, collections, plain }) {
  const { ks } = ring, { privateKey, publicKey } = person, v2 = await newKeys(), names = Object.keys(collections);
  const key = personKey(account), body = { v: 2, ...v2, private: await crypto.subtle.exportKey('jwk', privateKey), vault, pub: await pubText(publicKey) };
  const envelope = await sealBody(storeSeal(unlockKey, account), 'keyring', key, 1, [], body);
  const data = withSecret(emptyRing(), { sk: secretKeyText(secretKey), copy: await copyId(envelope) });
  if (ring.slot && names.length) data.keys[slotName(ring.slot)] = slotEntry(ring, docVault);
  for (const name of names) data.keys[ring.q(name)] = ringEntry(docVault);
  await createRing(ks, account, v2, data);
  await putSealed(ks, key, envelope, accountExists, 0);
  raiseFloor(ks, ringFloor(account, v2.gen), 1);
  raiseFloor(ks, copyFloor(account), 1);
  await useRing({ account, privateKey, publicKey, ownVault: vault, house: null, ring, v2 }, { version: 1, data }, collections, { plain });
}
// The unlocks and the changes of one Store's ring keys run one after the other: each gives the Store the keys of the ring it read or
// wrote, and an older ring must not replace a newer one there. Two tabs need no turns, because the ring's If-Version orders them.
const turns_ = new WeakMap();
function inTurn(store, run) {
  const turn = (turns_.get(store) ?? Promise.resolve()).then(() => run(), () => run());
  turns_.set(store, turn);
  return turn;
}
// Changes the ring, then gives the Store what it now holds of the collections in use and of `more`: another tab's keys come along.
async function changeKeys(store, me, edit, more) {
  const found = await ownRing(me, edit);
  await giveKeys(store, me, found, more);
  return found;
}
async function giveKeys(store, me, found, more = {}, plain = []) {
  const inUse = Object.fromEntries(Object.keys(me.raws).map(name => [name, { clear: store.seals.get(name)?.clear }]));
  await useRing(me, found, { ...inUse, ...more }, { writer: store.seals.values().next().value?.writer, plain: [...store.plainNames, ...plain] });
}
// One change of the ring of `me`, in its turn. Never call it inside a turn: it would wait for itself. A Store that was unlocked for another
// account since then keeps the keys it has.
const editRing = (store, me, edit) => inTurn(store, () => (held(store)?.v2?.gen === me.v2.gen ? changeKeys(store, held(store), edit) : ownRing(me, edit)));
// A shared collection has its newest key named in the roster. So the new key first goes into this ring as an older one, then to the members, then
// into the roster, and only then is it the newest here. Of two members at once one lands: the other takes that key, and its own seals nothing.
async function rotateRing(store, collection) {
  const me = needHeld(store), name = me.ring.q(collection), kid = newKid(), raw = newRaw(), sent = new Set();
  const give = found => giveKeys(store, me, found, { [collection]: { clear: store.seals.get(collection)?.clear } });   // named: a later unlock of fewer collections leaves it out of me.raws
  let before;
  for (let tries = 0; tries < 5; tries++) {
    let house, now;
    const found = await afterMove(me, () => ownRing(me, async data => {
      const had = entryOf(data, name);
      if (!had) throw noWrap(collection);
      if (had.shared && data.roster) await presentCopy(me);   // as in share
      house = had.shared && data.roster ? (await followRoster(me, data)).house : null;
      if (house && !isHouses(me, data, house, name)) house = null;
      if (house) needSteady(house);
      if (house?.due.includes(name) && !allIn(house)) throw waitsFor(house);   // the others could not read any more
      const entry = data.keys[name];
      now = house?.newest[name] ?? entry.newest;   // a first share can name the key that was in use all along: that is no other member's new key
      entry.all[kid] = raw;
      noteOwn(entry, kid, house ? house.members.filter(m => m.account !== me.account && getsKey(data, m, name)) : []);
      if (!house) entry.newest = kid;
      return data;
    }));
    if (!house) { await give(found); return kid; }
    if (tries && now !== before) { await give(found); return now; }
    before = now;
    try { await nameNewest(me, found.data, house, new Map([[name, { kid, raw }]]), sent); } catch (e) { if (e.code !== 'conflict') throw e; continue; }
    await give(await houseRing(me));
    return kid;
  }
  throw houseMoved();
}
const lists = (data, m, name) => m.collections.includes(name) || Boolean(m.paired && !m.waits && !m.out?.includes(name) && data.keys[name].gave?.includes(m.account));
const getsKey = (data, m, name) => m.paired && lists(data, m, name);
// `own` of a ring entry has the keys that this account made and gave to nobody ({ kid: null }), or to one account only ({ kid: account }). It is noted in the ring before a grant is on the
// store. A key that is not there can be one that others have: in doubt it is. finishMember needs it (keepOld).
function noteOwn(entry, kid, to) {
  const { [kid]: _, ...own } = entry.own ?? {};
  entry.own = to.length > 1 ? own : { ...own, [kid]: to[0]?.account ?? null };
}
function lend(entry, account) {
  const own = Object.entries(entry.own ?? {}), left = own.filter(([, to]) => to === null || to === account).map(([kid]) => [kid, account]);
  if (own.every(([, to]) => to === account)) return false;
  entry.own = Object.fromEntries(left);
  return true;
}
// New keys of shared collections, which this ring holds as older ones: the grants to each member who lists one, then the roster, in one write.
// Whoever gave this account a collection under the older form gets that first key too, and is listed: that form did not list him (R77). `gave` is only there until then,
// and it never gives a name that a person left out.
async function nameNewest(me, data, house, made, sent) {
  for (const [name, { kid, raw }] of made) for (const m of house.members)
    if (m.account !== me.account && getsKey(data, m, name)) await putGrantV2(me, data.roster, m, { collection: name, kid, raw, vault: data.keys[name].vault }, sent);
  await changeRoster(me, data.roster, house, { members: house.members.map(m => withNames(m, [...made.keys()].filter(name => m.account === me.account || lists(data, m, name)))), due: house.due.filter(name => !made.has(name)),
    newest: { ...house.newest, ...Object.fromEntries([...made].map(([name, { kid }]) => [name, kid])) } });
}
// When everybody has paired again, the keys that the replaced roster knew change: each collection in `due` that this ring holds gets a new key. One that it does not
// hold is for another member. Any phone can do it, and run it again: of two at once one lands, and the other finds `due` without the names.
async function changeDue(store, me) {
  const made = new Map(), sent = new Set();
  for (let tries = 0; tries < 5; tries++) {
    let now;
    const found = await houseRing(me, (data, house) => {
      const mine = house.members.find(m => m.account === me.account).collections;
      now = new Map();
      if (house.replaced === null && allIn(house)) for (const name of house.due) if (mine.includes(name) && holdsNewest(data, house, name)) {   // never a private entry of that name
        if (!made.has(name)) made.set(name, { kid: newKid(), raw: newRaw() });
        now.set(name, made.get(name));
        data.keys[name].all[made.get(name).kid] = made.get(name).raw;
        noteOwn(data.keys[name], made.get(name).kid, house.members.filter(m => m.account !== me.account && getsKey(data, m, name)));
      }
      return now.size > 0;
    });
    try { if (now.size) await nameNewest(me, found.data, found.house, now, sent); } catch (e) { if (e.code !== 'conflict') throw e; continue; }
    if (held(store)?.v2?.gen === me.v2.gen) await giveKeys(store, held(store), now.size ? await houseRing(me) : found);
    return;
  }
}
async function addToRing(store, collections, start) {
  const me = needHeld(store), { ring } = me, more = Object.fromEntries(Object.entries(collections).filter(([name]) => !store.seals.has(name)));
  let added = [];
  if (!Object.keys(more).length && (!me.v2.inHouse || me.v2.ownKeys)) return { added, ...(me.v2.inHouse ? { ownKeys: me.v2.ownKeys } : {}) };
  await needInForce(me);
  // Runs again after a conflict: a key that another tab made meanwhile is used, not made again. In a household it takes the grants first, as on v1.
  const found = await houseRing(me, (data, house) => {
    added = Object.keys(more).filter(name => !entryOf(data, ring.q(name)));
    if (!added.length) return false;
    if (house?.unmoved) throw house.unmoved;   // the household can have the name already, and that is not known here
    // A new key for a name that the household has would split it for good (R69). Not in a slot of this account's own: that is another app to the household.
    for (const name of added) if (house && Object.hasOwn(house.newest, ring.q(name)) && !inOwnSlot(me, data, house, ring.q(name))) throw refuse(404, 'no_grant', `The household has ${name} already, and this account has no key of it. Nothing was added.`, `Ask a member who has ${name} to share it with this account, then try again.`);
    let slot = slotIn(ring, me, data);
    if (ring.slot && !slot) {
      if (!start && house?.members.find(m => m.account === me.account).everywhere === true) throw slotPromised(ring.slot);
      slot = { vault: crypto.randomUUID() }; data.keys[slotName(ring.slot)] = slotEntry(ring, slot.vault);
    }
    for (const name of added) data.keys[ring.q(name)] = ringEntry(slot?.vault ?? data.roster?.vault ?? me.vault);
    return true;
  }, { lenient: true });
  await giveKeys(store, me, found, more);
  return { added, ...ownKeysOf(me, found) };
}
// The older join calls seal under P-256 alone, so on v2 they name what takes their place. Each refuses before it reads or writes anything of the account.
const BY_CODE = 'Show a pairing code with startPairing on the phone that is in, and scan it on the new one.';
const usePairing = (what, hint = BY_CODE) => refuse(422, 'use_pairing', `${what} is the older way to join, and this account keeps its keys in a ring. Nothing was changed.`, hint);
function needV1(store, what, hint) {
  const me = needHeld(store);
  if (me.v2) throw usePairing(what, hint);
  needUnreplaced(me);
  return me;
}
// For the calls of a household. The other account can be of the older form, from before 0.15.0, and then neither side gets further without its rekey.
const MEMBER_BY_CODE = `${BY_CODE} If the account that lets the other one in, or the one that joins, is of the older form, it runs rekey first.`;
// A tab that still holds the old keys, on a device where another tab ran rekey, must write nothing under them. For v2, ownRing says the same.
function needUnreplaced({ account, v2, ring: { ks } }) { if (isReplaced(ks, account, v2?.gen)) throw keysReplaced(); }
// For a locked Store, which cannot open the person copy to see its version: a live ring is the sign of a v2 account, but a rekey that
// stopped leaves one on a v1 account too. That account has its Secret Key copy as a wrap, and a v2 account that setUp made has none.
const liveRing = async (ks, account) => Object.keys(await liveKeys(ks, `ring/${account}/`, /^[^/]+$/)).length > 0;
const hasRing = async (ks, account) => await liveRing(ks, account) && !Object.keys(await liveKeys(ks, wrapKey(account, SECRET_KEY, 'k1'), /^$/)).length;

// --- A household of v2 accounts (spec 2026-12-21-rekey-and-pairing §5, §8; household.js has the forms). The ring's `roster` is { vault, gen, key, written, shares }.
// After a rekey it also holds `from`, { gen, key } of the roster that it replaces, until moveHouse is done. `replaced` is the mark that this account saw on its roster,
// kept for good: a thief who has the roster key can take the mark off the roster again. `missing` has what a member who paired again could not get, until
// the roster says so. An account that ran rekey on a roster that somebody else had replaced is apart: `gen` and `key` are null, and it reads no roster.
// A ring entry that was given to a member, or came from one, has `shared: true`. Grants and the roster's `newest` change only such an entry, or make a
// new one: somebody with the roster key could else move a private collection to a key that he knows. The roster changes last: every grant that a
// roster implies is on the store before it. So a member who finds no grant for a newest key has a store that hides it. ---
const pubFloor = ({ vault, gen }) => `roster/${vault}/${gen}`;
const openRoster = ({ ring: { ks } }, roster, atLeast = 0) => readRosterV2(ks, roster, { atLeast: Math.max(atLeast, readFloor(ks, pubFloor(roster))), seen: n => raiseFloor(ks, pubFloor(roster), n) });
const houseMoved = () => refuse(409, 'conflict', 'The household changed each time this device tried to write it. Nothing was lost.', 'Try again.');
const pairNeeded = () => refuse(409, 'pair_needed', 'The keys of this household were replaced. Nothing was changed.', 'Pair the phones again: show a code with startPairing on a phone that has the new keys, and scan it here. An account of the older form runs rekey first.');
const needSteady = house => { if (house.replaced !== null) throw pairNeeded(); };
// Who has not paired again since the keys were replaced. One who is approved and has not finished counts: her ring does not have the new roster yet.
const notIn = house => house.members.filter(m => !m.paired || m.waits).map(m => m.account);
const allIn = house => !notIn(house).length;
const waitsFor = house => refuse(409, 'pair_needed', `Not every member has paired again since the keys of this household were replaced (${notIn(house).join(', ')}). Nothing was changed.`, 'Show a code with startPairing and kind: \'member\' to each of them, and let each one finish. The shared keys change then.');
// The mark on a roster that counts: it names another member. One that names this account did not come from its rekey, and one that names nobody did not come from
// a member. Without this rule a thief who has the roster key could leave the household with no roster for good. The next write takes such a mark off.
const markOf = ({ account }, { replaced, members }) => (replaced && replaced.account !== account && members.some(m => m.account === replaced.account) ? replaced : null);
// `out`: the names that a person took off this member's listing at an approval (agreed). One that is listed again comes off.
const withNames = ({ out, ...m }, names) => {
  const collections = [...new Set([...m.collections, ...names])], still = out?.filter(name => !collections.includes(name)) ?? [];
  return { ...m, collections, ...(still.length ? { out: still } : {}) };
};
// A mark that names this account, with another roster than this ring has, is false, or this phone is on replaced keys and the mark is this account's own. The live person copy says which.
const needNotMine = async (me, { replaced }, gen) => { if (replaced?.account === me.account && replaced.gen !== gen) await presentCopy(me); };
// The roster that a rekey of this ring replaces (`from`): one of the older form has all its roster keys there, in `keys`.
const oldRoster = async (me, { vault, from }) => (from.keys ? { ...await readRoster(me.ring.ks, me, { vault, keys: from.keys }), newest: {}, due: [] } : openRoster(me, { vault, ...from }));
// The household as the page can show it, with no write: null when there is none. While a rekey has not moved it, that is the old roster, with nobody but this account paired.
async function houseNow(me, roster) {
  if (!roster?.from) return roster?.written && roster.gen !== null ? openRoster(me, roster) : null;
  const house = await oldRoster(me, roster), pub = await pubText(me.publicKey);
  return { ...house, members: house.members.map(m => (m.account === me.account ? { ...m, pub } : { ...m, paired: false })) };
}
async function changeRoster({ account, ring: { ks } }, roster, house, change) {
  const next = { ...house, ...change, n: house.n + 1, version: house.version + 1 };
  await writeRosterV2(ks, roster, next, house.version);
  raiseFloor(ks, pubFloor(roster), next.n);
  return next;
}
// The slot of a qualified collection, as its ring entry: the entry's name, and `own` when this account made the slot itself.
function slotOfName({ ring }, data, name) {
  if (!ring.slot) return null;
  const slot = name.split('_')[0], entry = entryOf(data, slotName(slot));
  return { slot, entry, own: entry !== null && slotBody(entry.all[slot])?.house === null };
}
const hiddenGrant = (at, what) => refuse(502, 'rollback', `${at}: the roster names ${what}, and the store has no grant of it for this account`, 'The store may be hiding a key. Do not trust this reply, and tell the person.');
// The grants of this account on the store: `waiting` maps each collection to its kids, and `docs` lists the documents.
async function grantsOf({ account, ring: { ks } }) {
  const waiting = new Map(), docs = Object.entries(await liveItems(ks, `grant/${account}/`, /^[^/]+\.[^/.]+$/));
  for (const [tail] of docs) {
    const dot = tail.lastIndexOf('.'), name = tail.slice(0, dot);
    waiting.set(name, [...(waiting.get(name) ?? []), tail.slice(dot + 1)]);
  }
  return { waiting, docs: docs.map(([, d]) => d) };
}
// Makes the data of a ring follow the roster: it takes the grants of the listed collections that the ring does not have, and each `newest`. A private
// entry stays as it is, and so does all of a slot that this account keeps for itself. A roster that a first pairing left unwritten is written here.
// A bad grant reaches as far as a missing one (R66). An older key is skipped. A fault at the newest key or the slot record of another app leaves that
// collection as it was, and that app refuses at its own unlock. In this app it is refused here. The next call tries each one again.
// Returns { house, changed, short }: `short` has the collections with a skipped key. `check` sees the roster before anything is taken from it. `all`, for a
// new member, also opens the grants of keys that the ring has, and refuses for every app. The rest of the options are takeGrants's.
// `house.replaced` is the mark that counts, also one that only the ring remembers, and `house.stray` says that the roster has one that does not.
async function followRoster(me, data, { check = () => {}, atLeast, unmoved = false, ...how } = {}) {
  const { account, ring: { ks } } = me, { roster } = data, pub = await pubText(me.publicKey);
  let changed = false;
  if (roster.from && !unmoved) throw notMoved;
  if (roster.gen === null || roster.from) return { house: { members: [{ account, pub, collections: [], paired: true }], newest: {}, due: [], replaced: roster.replaced ?? null, unmoved }, changed, short: new Set() };   // no roster to read
  if (!roster.written) {
    const names = Object.keys(data.keys).filter(name => data.keys[name].shared && !isSlot(name));
    try { await writeRosterV2(ks, roster, { n: 1, members: [{ account, pub, collections: names, paired: true }], newest: Object.fromEntries(names.map(name => [name, data.keys[name].newest])), replaced: null, due: [] }, 0); } catch (e) { if (e.code !== 'conflict') throw e; }   // an earlier try wrote it: it is read now
    roster.written = changed = true;
  }
  let house = await openRoster(me, roster, atLeast);
  check(house);
  await needNotMine(me, house, roster.gen);
  if (house.members.find(m => m.account === account)?.pub !== pub) throw storeMade(`keyring/${pubFloor(roster)}`, 'the roster does not list this account with its own key');
  const mark = markOf(me, house), stray = house.replaced !== null && !mark;
  if (mark && !roster.replaced) { roster.replaced = mark; changed = true; }
  house = { ...house, replaced: roster.replaced ?? null, stray };
  const took = await takeGrants(me, data, roster, house, { ...how, without: roster.missing });
  if (took.clashed.length) roster.missing = [...new Set([...(roster.missing ?? []), ...took.clashed])];   // stopWaiting takes them off this account's listing
  // `gave` is for the one key change of `due` (nameNewest). That has landed, here or on another phone.
  if (!house.replaced) for (const [name, entry] of Object.entries(data.keys)) if (entry.gave && !house.due.includes(name)) { delete entry.gave; took.changed = true; }
  // `stays` ends when the household has given the collection another key since (restartHousehold), and `alone` with it. Everybody has paired by then, so step 8 seals all of its documents
  // again, once, also in an account that never ran rekey. Not while this account has another newest key than the household: it would close the documents to the others. A finish on
  // somebody else's roster ends it too, and keepOld then decides anew.
  if (!house.replaced) for (const [name, entry] of Object.entries(data.keys)) if ((entry.stays ?? entry.alone) && entry.stays !== roster.gen && entry.newest === house.newest[name] && !house.due.includes(name)) { delete entry.stays; delete entry.alone; entry.reseal = took.changed = true; }
  slotIn(me.ring, me, data);   // this app's slot belongs to another app space: refused before the ring is written
  return { ...took, house, changed: changed || took.changed };
}
// The part of followRoster that reads the grants. `me` can be this account with an older main key.
//   strict: a fault at the newest key or the slot record of any app is refused, not only of this one.
//   given: the collections of which the other phone gave every key. While the roster says that this member waits, a fault in one of these is refused, and in no other one.
//   For a member who does not wait, everything on her listing was given.
//   without: collections that this member could not get. A fault in one of them is refused in no app.
//   renew: the roster is another one than the ring had, so the raw key of its grants wins over one that somebody gave under the old roster (R71).
//   spare: gives the keys that an old ring of this account has for a collection. They are used only for an entry that is shared, or that a grant makes.
//   With no vault it gives all of them. `alone` in the result has the listed names that only the old ring has.
//   look: the caller does not write the ring.
// Accounts that began in the older form each made a k1 of their own, so there one kid can name two raw keys. Such a key is never replaced, in no call: the entry becomes this
// account's own, with all of its keys and a new newest one (`clashed`), and the person is told (ownKeys, `missing`). A replaced key would be gone, and its documents with it.
// On a replaced roster a thief can pose as the member who replaced it. So no entry gets another newest key, every grant is one of an older key, and a new
// entry comes only from the others. The key that the entry has is one that everybody on that roster has.
// `bad` has the grants that did not open, and `docs` all of them, as { key, version }. `opened` has the `<collection>.<kid>` of those that did.
async function takeGrants(me, data, roster, house, { all = false, strict = all, given, without = [], renew = false, spare = () => ({}), look = false } = {}) {
  const { account, ring } = me, { ks } = ring, pub = await pubText(me.publicKey), mine = house.members.find(m => m.account === account), at = `keyring/${pubFloor(roster)}`, frozen = house.replaced, alone = [], clashed = [], opened = new Set();
  if (!mine.waits) given = undefined;
  const { waiting, docs } = await grantsOf(me), others = house.members.filter(m => m.paired && m.account !== account), bad = [], short = new Set();
  const granters = others.map(m => m.pub), trusted = others.filter(m => m.account !== frozen?.account && m.pub !== frozen?.pub).map(m => m.pub);
  if (frozen && !granters.includes(frozen.pub)) granters.push(frozen.pub);
  let changed = false;
  // One grant: { g }, or { fault } when it is missing, does not open or is not `good`. Any other error is not about the grant, and is thrown.
  const take = async (collection, kid, what, good, from = granters) => {
    const key = grantKey(account, collection, kid);
    if (!waiting.get(collection)?.includes(kid)) return { fault: hiddenGrant(at, what) };
    let found;
    try { found = await ks.req('GET', docUrl(ks, key)); } catch (e) { if (missingItem(e)) return { fault: hiddenGrant(at, what) }; throw e; }
    let g;
    try { g = await openGrantV2(roster, { account, privateKey: me.privateKey, pub }, from, key, { collection, kid }, found); } catch (fault) { bad.push({ key, version: found.version }); return { fault }; }
    const why = good(g);
    if (!why) opened.add(`${collection}.${kid}`);
    return why ? { fault: storeMade(key, why), g } : { g };
  };
  const isRecord = g => { let body = null; try { body = slotBody(g.raw); } catch { /* not base64 */ } return body?.house === roster.vault ? null : 'the grant of the slot record is not of this household'; };
  for (const name of mine.collections) {
    if (name.startsWith('_')) continue;   // no collection
    const entry = entryOf(data, name), home = slotOfName(me, data, name);
    if ((entry && !entry.shared) || (home?.entry && !home.entry.shared)) continue;
    // Nobody gave it to this account, and its old ring has the newest key: a phone on the old keys made it, and shared it after the rekey. It is no hidden grant.
    if (!entry && !waiting.has(name) && Object.hasOwn(spare(name), house.newest[name])) { alone.push(name); continue; }
    const here = !frozen && !without.includes(name) && (given ? given.includes(name) : strict || !home || home.slot === ring.slot), from = frozen && !entry ? trusted : granters;
    const record = home && !home.entry ? await take(SLOT_RECORD, home.slot, `a collection of slot ${home.slot}`, isRecord, from) : null;
    if (record?.fault) { if (here) throw record.fault; continue; }
    const vault = record ? record.g.vault : home ? home.entry.vault : roster.vault, keys = { ...entry?.all }, newest = house.newest[name], old = spare(name, vault);
    const fits = g => (g.vault === vault && isRaw(g.raw) ? null : 'the grant names another vault, or holds no key');
    let left = null, swapped = false, clash = false;
    if (entry) for (const kid of Object.keys(old)) if (!Object.hasOwn(keys, kid)) keys[kid] = old[kid];
    for (const kid of new Set([newest, ...(waiting.get(name) ?? [])])) {   // the newest first: it decides whether the rest counts
      const had = Object.hasOwn(keys, kid), numbered = kidRank(kid) >= 0;
      if (had && !(waiting.get(name)?.includes(kid) && (all || (numbered && kid === newest && !frozen)))) continue;
      const { g, fault } = await take(name, kid, `a newest key of ${name}`, fits, from);
      if (fault && (kid !== newest || (frozen && entry) || (had && !all))) { if (!had) short.add(name); continue; }
      if (fault && had && !here) continue;
      if (fault) {
        if (!entry && Object.hasOwn(old, kid)) { left = fault; continue; }   // his own key, from his old ring, if a grant shows that the collection is the household's
        left = fault;
        if (!here || (g && home?.own && g.vault !== vault)) break;   // the second: two members started this slot, each for themselves, and this account keeps its own
        throw fault;
      }
      if (had && keys[kid] !== g.raw) {
        if (numbered) { clash = true; continue; }
        if (!renew) throw storeMade(grantKey(account, name, kid), `this device already holds another key for ${name}.${kid}, and keeps its own`);
        swapped = true;
      }
      keys[kid] = g.raw;
    }
    if (clash) {
      if (look) continue;
      data.keys[name] = splitOff({ ...entry, all: keys });
      clashed.push(name); changed = true;
      continue;
    }
    if (left && !entry && Object.hasOwn(old, newest)) {
      if (!Object.keys(keys).length) throw left;
      for (const kid of Object.keys(old)) if (!Object.hasOwn(keys, kid)) keys[kid] = old[kid];
      left = null;
    }
    const next = frozen && entry ? entry.newest : newest;
    if (left || (entry?.newest === next && !swapped && Object.keys(keys).length === Object.keys(entry.all).length)) continue;
    if (record) data.keys[slotName(home.slot)] = { ...ringEntry(vault, home.slot, record.g.raw), shared: true };
    // A new member who once ran rekey seals documents again (step 8). Those of the others stay where somebody who has not paired yet can read them, as after her finish (keepOld).
    const put = data.keys[name] = { ...entry, newest: next, vault, all: keys, shared: true, ...(!entry && data.past.length && !house.due?.includes(name) ? { stays: roster.gen } : {}) };
    // Until now her own key could be the newest, when the approval did not name this collection. A grant that waits, or a key that she gave to anybody, says that somebody can have it.
    if (entry?.stays && next !== entry.newest) noteAlone(put, house.due?.includes(name), kid => put.own[kid] === null && !waiting.get(name)?.includes(kid));
    changed = true;
  }
  // From another roster: what does not open under this one could stop a later share of a collection that is not on her listing now.
  if (renew) for (const [name, kids] of waiting) if (!mine.collections.includes(name)) for (const kid of kids) await take(name, kid, name, () => null);
  return { changed, short, bad, docs, alone, clashed, opened };
}
// A rekey made this account's ring name a new roster, and moveHouse has not ended yet.
const notMoved = new Error('the household has not moved to its new roster yet');
const isStuck = e => e?.code === 'rollback' || e?.code === 'seal_failed';   // no answer of the network
async function afterMove(me, run) {
  try { return await run(); } catch (e) { if (e !== notMoved) throw e; }
  try { await moveHouse(me); } catch (e) {
    if (isStuck(e)) e.hint += ' If it stays so, the person can start the household again with restartHousehold. The others then pair again.';
    throw e;
  }
  return run();
}
// After the commit of a rekey: the household goes from the roster `from` in the ring (R1) to a new one under a new key (R2). Each call that needs the household does it, until it
// is done. The first member to mark R1 as replaced wins. One try reads R2, then R1, then this ring, and the order matters: while the ring says that the move is not done,
// nobody has paired by R2, so a slow second device writes over no pairing.
async function moveHouse(me) {
  const { account, ring: { ks } } = me, pub = await pubText(me.publicKey);
  for (let tries = 0; tries < 5; tries++) {
    const { data: { roster, past } } = await ownRing(me);
    if (!roster?.from) return;
    let there = null;
    try { there = await openRoster(me, roster); } catch (e) { if (!e.missing || readFloor(ks, pubFloor(roster)) > 0) throw e; }
    const { keys: older, ...from } = roster.from, r1 = { vault: roster.vault, ...from }, house = await oldRoster(me, roster), before = past.at(-1), mark = markOf(me, house);
    await needNotMine(me, house, roster.gen);
    // Only the store can hide R2 now, or somebody who read its name there took it away.
    if (house.replaced?.gen === roster.gen && !there) throw refuse(502, 'rollback', `keyring/${pubFloor(roster)}: the old roster names this one, and the store does not have it`, 'The store may be hiding the household. Do not trust this reply, and tell the person.');
    const marked = house.replaced?.gen === roster.gen;
    if (!marked && house.members.find(m => m.account === account)?.pub !== before.pub) throw storeMade(`keyring/${older ? rosterKey(r1.vault) : pubFloor(r1)}`, 'the roster does not list this account with the key that it had');
    if (!marked) {
      const privateKey = await crypto.subtle.importKey('jwk', before.private, ECDH, true, ['deriveBits']), was = { ...me, privateKey, publicKey: await publicOf(privateKey) }, spare = await spareKeys(me, before);
      let still, shown;
      await ownRing(me, async data => {
        still = Boolean(data.roster?.from);
        if (!still) return null;
        if (older) shown = await followV1(was, data, house);
        // What this ring shares is shared, also when R1 does not say so any more: a thief who takes a name off R1 would else keep its key in use for good.
        const own = Object.keys(data.keys).filter(name => data.keys[name].shared && !isSlot(name));
        if (!older) shown = { members: house.members.map(m => (m.account === account ? withNames(m, own) : m)), newest: { ...Object.fromEntries(own.map(name => [name, data.keys[name].newest])), ...house.newest } };
        const { docs, alone, clashed } = older ? { docs: [], alone: [], clashed: [] } : await takeGrants(was, data, r1, { ...house, ...shown, replaced: mark }, { strict: true, spare });
        shown.members = shown.members.map(m => (m.account === account ? { ...m, collections: m.collections.filter(name => !alone.includes(name) && !clashed.includes(name)) } : m));   // the first the clean-up collects as private ones, and ownKeys tells of both
        const todo = [...data.todo.filter(t => !docs.some(d => d.key === t?.key)), ...docs];   // under R1, so nobody needs them once the keys are in the ring
        if (mark) data.roster = { vault: roster.vault, gen: null, key: null, written: true, shares: data.roster.shares, replaced: mark };
        return { ...data, todo };
      });
      if (!still) return;
      if (mark) {   // somebody else was first. This account pairs with her as a member
        if (there) try { await deleteAt({ ks, key: pubFloor(roster), version: there.version }); } catch { /* nobody uses it */ }
        return;
      }
      try {
        const { newest } = shown, members = shown.members.map(({ waits, ...m }) => (m.account === account ? { ...m, pub, paired: true } : { ...m, paired: false }));
        await changeRoster(me, roster, there ?? { n: 0, version: 0 }, { members, newest, replaced: null, due: Object.keys(newest) });
        const replacedBy = { gen: roster.gen, account, pub: before.pub };
        if (older) await writeRoster(ks, me, house, house.members, replacedBy); else await changeRoster(me, r1, house, { replaced: replacedBy });
      } catch (e) { if (e.code !== 'conflict') throw e; continue; }
    }
    // What came under R1 since: a grant that an earlier try read is in `todo` already, at the version that it read.
    // Those of the older form are not in `todo`: collectKeys opens them.
    const { docs } = older ? { docs: [] } : await grantsOf(me);
    await ownRing(me, data => {
      if (!data.roster?.from) return null;
      const { from: _, ...rest } = data.roster;
      return { ...data, roster: { ...rest, written: true }, todo: [...data.todo, ...docs.filter(d => !data.todo.some(t => t?.key === d.key))] };
    });
    return;
  }
  throw houseMoved();
}
// --- A household of the older form, as a rekey of this account takes it over (R76). Its roster names no newest keys, and lists a member also for collections that he
// keeps for himself. So what says that a collection is shared is a grant: one that this account opened, or one that another member has or had. ---
// The grants of the older form to this account, as { key, version, name, kid, g }. `g` is null for one that none of `people` opens with a good tag. The seal says the form.
async function grantsOfV1({ account, ring: { ks } }, people) {
  const out = [];
  for (const [tail, { key, version, body }] of Object.entries(await liveItems(ks, `grant/${account}/`, /^[^/]+\.[^/.]+$/, { bodies: true }))) {
    if (body?.sealed?.kid !== 'ecdh') continue;
    const dot = tail.lastIndexOf('.'), name = tail.slice(0, dot), kid = tail.slice(dot + 1);
    let g = null;
    for (const person of people) if (!g) try {
      const found = await readGrant(person, key, name, kid, { version, body });
      await checkTag(person, found, await importPub(found.from_pub, key));
      g = found;
    } catch (e) { if (e.code !== 'seal_failed') throw e; }
    out.push({ key, version, name, kid, g });
  }
  return out;
}
// The collections of which a member has or had a grant. One that is gone counts: a member who runs rekey deletes hers. A store that hides one makes a collection private,
// and the person is told. One that invents one keeps an old key in use until everybody has paired again.
async function everGranted(ks, account) {
  const names = new Set(), prefix = `grant/${account}/`;
  for (let since = '0'; ;) {
    const page = await ks.req('GET', ks.nsPath(`/docs/keyring?${new URLSearchParams({ prefix, since })}`));
    for (const { key } of page.items) { const [, name, kid] = /^([^/]+)\.([^/.]+)$/.exec(key.slice(prefix.length)) ?? []; if (name && kidRank(kid) >= 0) names.add(name); }
    if (!page.has_more) return names;
    since = page.cursor;
  }
}
const topKid = all => Object.keys(all).sort(newestFirst)[0];
// Puts the grants to `me` into `keys` (as in a ring), and marks what the household shares. A kid that is there keeps its raw key. `moved`: these are the keys of the new
// ring, after the commit, and no person was asked about what came since. So a grant gives only an older key, to an entry that is shared: no new entry, no mark and no `gave` (R81).
// On a roster with a mark, as joinGrants.
// Returns { gave, had }: for each collection the accounts whose grant of it opened, and for each other member the names of everGranted.
async function shareV1(me, keys, house, moved = false) {
  const { account, ring } = me, mark = markOf(me, house), before = new Set(Object.keys(keys)), gave = new Map(), had = new Map();
  const mine = house.members.find(m => m.account === account)?.collections ?? [], from = g => house.members.some(m => m.account === g.from && m.pub === g.from_pub);
  const good = (await grantsOfV1(me, [me])).map(d => d.g).filter(g => g && from(g));
  if (ring.slot && !moved) for (const { collection, kid, raw, vault, from_pub } of good) if (collection === SLOT_RECORD && !entryOf({ keys }, slotName(kid)) && from_pub !== mark?.pub && isSlotRecord(slotName(kid), kid, raw, house.vault)) keys[slotName(kid)] = { ...ringEntry(vault, kid, raw), shared: true };
  for (const { collection: name, kid, raw, vault, from: giver, from_pub } of good) {
    const entry = entryOf({ keys }, name), home = ring.slot ? entryOf({ keys }, slotName(name.split('_')[0]))?.vault : house.vault;
    if (name.startsWith('_') || kidRank(kid) < 0 || !isRaw(raw) || vault !== home) continue;
    if (moved ? !entry?.shared : !entry && from_pub === mark?.pub) continue;
    if (!entry) keys[name] = { vault, all: {} };
    const had = keys[name].all[kid];
    keys[name].all[kid] ??= raw;
    if (had === raw || (had === undefined && !before.has(name))) gave.set(name, (gave.get(name) ?? new Set()).add(giver));   // a key that this account did not have proves nothing about a collection that it has
    if (had !== undefined) continue;
    if (!moved && (!before.has(name) || !mark)) keys[name].newest = topKid(keys[name].all);
  }
  for (const m of house.members) if (m.account !== account) had.set(m.account, await everGranted(ring.ks, m.account));
  if (!moved) for (const [name, entry] of Object.entries(keys)) if (!isSlot(name) && ((mine.includes(name) && gave.has(name)) || house.members.some(m => had.get(m.account)?.has(name) && m.collections.includes(name)))) { entry.shared = true; if (gave.has(name)) entry.gave = [...gave.get(name)]; }
  return { gave, had };
}
// What the new roster says after the older one: { members, newest }. It names what this account shares, and what another member is listed for with a grant. A listing of
// anything else goes off: it can be a private collection, and nobody could give its key. Whoever gave this account a collection (`gave` in the ring) is on its listing too, because the older form
// did not list him. This account does not know the newest key of a collection that it does not have. Everybody who has it began with k1, so that one stands until `due` changes it.
async function followV1(me, data, house) {
  const { had } = await shareV1(me, data.keys, house, true), own = Object.keys(data.keys).filter(name => data.keys[name].shared && !isSlot(name));
  const names = new Set([...own, ...house.members.flatMap(m => m.collections.filter(name => !name.startsWith('_') && had.get(m.account)?.has(name)))]);
  const members = house.members.map(({ account, pub, collections, everywhere }) => ({ account, pub, ...(everywhere === true ? { everywhere } : {}),
    collections: account === me.account ? own : [...new Set([...collections.filter(name => names.has(name)), ...own.filter(name => data.keys[name].gave?.includes(account))])] }));
  return { members, newest: Object.fromEntries([...names].map(name => [name, own.includes(name) ? data.keys[name].newest : 'k1'])) };
}
// The keys that the ring before the rekey has now: another tab can have rotated a shared collection there since, and it gave itself no grant.
async function spareKeys(me, before) {
  const old = await rootOf(before);
  let data = { keys: {} };
  if (old) try { ({ data } = await readOld(me, old)); } catch (e) { if (e.code !== 'seal_failed' && e.code !== 'keys_replaced') throw e; }
  return (name, vault) => { const entry = entryOf(data, name); return entry && (vault === undefined || entry.vault === vault) ? Object.fromEntries(Object.entries(entry.all ?? {}).filter(([, raw]) => isRaw(raw))) : {}; };
}
// A member who paired again, and whose finish stopped before the roster: this write says that she has the new keys, and takes what she could not get off her own listing.
async function stopWaiting(me) {
  for (let tries = 0; tries < 5; tries++) {
    const found = await houseRing(me), { data, house } = found, mine = house.members.find(m => m.account === me.account);
    if (!mine.waits && !data.roster.missing) return found;
    const missing = (data.roster.missing ?? []).filter(name => !holdsNewest(data, house, name)), { waits: _, ...rest } = mine, now = { ...rest, collections: rest.collections.filter(name => !missing.includes(name)) };
    try { if (mine.waits || now.collections.length < mine.collections.length) await changeRoster(me, data.roster, house, { members: house.members.map(m => (m === mine ? now : m)) }); } catch (e) { if (e.code !== 'conflict') throw e; continue; }
    if (data.roster.missing) await ownRing(me, now => { if (!now.roster?.missing) return null; const { missing: _, ...roster } = now.roster; return { ...now, roster }; });
    return houseRing(me);
  }
  throw houseMoved();
}
// This account's ring, after it followed the roster, or changed with `edit(data, house, short)` too, which gives true for a change. `house` is null for an account in no household.
// After a rekey the household moves first. `lenient` is for a call that works without that: a move that fails is then left for the next one.
async function houseRing(me, edit = () => false, { lenient = false, ...opts } = {}) {
  let house, short;
  const run = unmoved => ownRing(me, async data => {
    let changed = false;
    house = null;
    if (data.roster) ({ house, changed, short } = await followRoster(me, data, { ...opts, unmoved }));
    return await edit(data, house, short) || changed ? data : null;
  });
  let found;
  try { found = await afterMove(me, () => run(false)); } catch (e) {
    if (!lenient || !(await ownRing(me)).data.roster?.from) throw e;
    found = await run(e);   // `house.unmoved` is the error of the move
  }
  return { ...found, house, short };
}
// After followRoster: whether a collection of this ring is the household's, or can become it. Not when the roster names a newest key that this ring does not
// hold: another member shares a collection, or a slot, of that name. In a slot, one known collection says that the slot is the same.
const isHouses = (me, data, house, name) => (Object.hasOwn(house.newest, name) ? holdsNewest(data, house, name) : isHousesSlot(me, data, house, name));
const holdsNewest = (data, { newest }, name) => { const entry = entryOf(data, name); return entry !== null && entry.shared === true && Object.hasOwn(entry.all, newest[name]); };
function isHousesSlot(me, data, house, name) {
  const home = slotOfName(me, data, name), others = home?.own ? Object.keys(house.newest).filter(n => n.split('_')[0] === home.slot) : [];
  return !others.length || others.some(n => holdsNewest(data, house, n));
}
// Whether this account keeps the slot of that name for itself: it is private, or the household has another one under its name.
const inOwnSlot = (me, data, house, name) => { const entry = slotOfName(me, data, name)?.entry; return Boolean(entry) && (!entry.shared || !isHousesSlot(me, data, house, name)); };
// For the page (R69): { ownKeys }, the names of this app that the household has, and for which this ring keeps a key that the others may not use: this account is not listed for
// the name, or does not hold its newest key. The others cannot read what it writes there, or it goes on under an old key. A share by a member who has the collection heals
// the entry that is shared. It is a notice and no refusal, because somebody with the roster key can cause it. Nothing for an account in no household.
function ownKeysOf(me, { data, house }) {
  if (!house) return {};
  const mine = house.members.find(m => m.account === me.account).collections;
  return { ownKeys: Object.keys(house.newest).filter(name => !name.startsWith('_') && me.ring.bare(name) !== null && entryOf(data, name) && !(mine.includes(name) && holdsNewest(data, house, name))).map(me.ring.bare) };
}
// One grant. One that is there and opens with the same content is done. Any other is written over: another member's, or one for an older key of this member.
async function putGrantV2(me, roster, { account, pub }, { collection, kid, raw, vault }, sent) {
  const { ks } = me.ring, key = grantKey(account, collection, kid), body = { v: 2, collection, kid, raw, vault };
  if (sent.has(`${key} ${pub}`)) return;   // by an earlier try of this call
  const seal = await grantSeal(roster, me.privateKey, await importPub(pub, key), { account, collection, kid, from: await pubText(me.publicKey), to: pub });
  let version = 0, same = false;
  try {
    const found = await ks.req('GET', docUrl(ks, key));
    version = found.version;
    const was = await openBody(seal, 'keyring', key, version, found.body);
    same = Object.keys(body).every(n => was[n] === body[n]);
  } catch (e) { if (!missingItem(e) && e.code !== 'seal_failed') throw e; }
  if (!same) await writeOver(ks, key, seal, body, version, houseMoved);
  sent.add(`${key} ${pub}`);
}
const noMember = () => refuse(404, 'no_account', 'That account is not a paired member of this household.', 'Pair it first: startPairing with kind: \'member\', and scan the code on the other phone.');
const memberListed = account => refuse(409, 'member_listed', `The household lists ${account} already, and what it says of that member is not what the person confirmed. Nothing was shared.`, 'List the requests again with pendingPairings, and show the person the account, its collections and whether its key is new. Then call approvePairing with again: { account, collections, newKey }.');
// The collections that a member who pairs now is listed for: what the person confirmed of her present listing, and what was chosen. `again` must say what the roster says at
// this moment. The one exception is an approval that this phone has begun before (`begun`), when the roster says already what it would write: it stopped after that.
function agreed(there, { account, pub, chosen, again, begun }) {
  if (again !== undefined && !(again?.account === account && Array.isArray(again.collections) && there)) throw memberListed(account);
  const kept = again?.collections ?? [], wanted = new Set([...(there?.collections ?? []).filter(name => kept.includes(name)), ...chosen]);
  const written = begun && there?.paired && there.pub === pub && there.collections.length === new Set([...kept, ...chosen]).size && there.collections.every(name => wanted.has(name));
  if (there && !written && !(again && kept.every(name => there.collections.includes(name)) && again.newKey === (there.pub !== pub))) throw memberListed(account);
  return [...wanted];
}
// Gives a member every key of `names` (this app's own names), and lists them for the member and for this account. `pub` is the key of a member who pairs now, and with
// none the member must be in the roster. Everybody who has the roster key can write a listing and a key there, so what the roster says of a member who pairs again is not
// taken as it stands: `again` is what the person confirmed, { account, collections, newKey }. Her listing is then those collections and `names`, and nothing else.
// The first member makes the household. It can stop at any request and run again. `pin` is the one key that the roster may have for the member, and that the promise in the ring must name. `begin` notes on this
// phone that this approval writes the roster now, and `begun` says that an earlier try did. Returns { version, data, house, given }: `given` has the collections of which
// she got every key. The rest of her listing stays: her own ring can hold it.
async function giveMember(me, { account, pub, names, everywhere = false, again, begun = false, begin, pin }) {
  const { ring } = me, { ks } = ring, chosen = (names ?? []).map(ring.q), sent = new Set(), slotsOf = list => (ring.slot ? new Set(list.map(name => name.split('_')[0])) : []);
  const mark = data => {   // the slot record goes with its collections
    let changed = false;
    for (const name of [...[...slotsOf(chosen)].map(slotName), ...chosen]) if (!data.keys[name].shared) data.keys[name].shared = changed = true;
    return changed;
  };
  const needNames = data => { if (!names) needRaws(me, names); for (const name of names) if (!entryOf(data, ring.q(name))) throw noKeysFor(name); };
  await ownRing(me, async data => {
    if (data.roster) return null;
    if (pub === undefined) throw noMember();
    if (again !== undefined) throw memberListed(account);
    needNames(data);
    mark(data);
    const { root: key, gen } = await newKeys();
    return { ...data, roster: { vault: me.ownVault, gen, key, written: false, shares: [] } };
  });
  for (let tries = 0; tries < 5; tries++) {
    let member, given;
    const found = await houseRing(me, (data, house, short) => {
      needSteady(house);
      const there = house.members.find(m => m.account === account);
      if (pub === undefined && !there) throw noMember();
      if (pin !== undefined && there.pub !== pin) throw noMember();
      if (pub === undefined && (!there.paired || there.waits)) throw there.waits || house.due.length ? waitsFor(house) : noMember();
      const listing = pub === undefined ? null : agreed(there, { account, pub, chosen, again, begun });
      member = listing ? { ...there, account, pub, collections: listing, out: [...new Set([...(there?.out ?? []), ...(there?.collections ?? [])])] } : there;   // withNames takes off what is listed
      if (names || !there) needNames(data);
      for (const name of names ?? []) if (!isHouses(me, data, house, ring.q(name))) throw refuse(409, 'conflict', `Another member shares a collection or an app under the same name as ${name}. Nothing was shared.`, `Retrying will not help: this account has its own keys for ${name}. The way back: run restartHousehold on this account, pair each member again, and name ${name} in \`collections\` of the approval.`);
      // The new member would not get a key that others can have, and nobody would give it to her later: the roster would list her for all of them (H7).
      for (const name of names ?? []) if (short.has(ring.q(name))) throw refuse(422, 'no_keys', `A member gave this account a key of ${name} that does not open, so this phone cannot pass on all of its keys. Nothing was shared.`, 'Share it from a phone of another member, or ask that member to share the collection with this account again.');
      given = [...new Set([...chosen, ...(!listing ? [] : listing.filter(name => holdsNewest(data, house, name) && !short.has(name) && (!ring.slot || slotOfName(me, data, name).entry)))])];
      // An approval decides the promise of this account too: with `everywhere` it is for this key, and without it there is none. Else the next unlock of another app would give back what the
      // person has just left out. It is in this write, before any grant, so a stop can only give less.
      const { shares } = data.roster, old = shares.find(s => s.account === account), change = pub !== undefined && (everywhere ? old?.pub !== pub || old.from !== ring.slot : Boolean(old));
      if (change) data.roster.shares = [...shares.filter(s => s.account !== account), ...(everywhere ? [{ account, pub, from: ring.slot }] : [])];
      const lent = given.filter(name => lend(data.keys[name], account)).length > 0;
      return mark(data) || change || lent;
    });
    const { data, house } = found, { roster } = data;
    // An approval on another tab can have ended the promise. This read comes after the one of the roster, and that approval writes the roster: so it is seen here, or one of the two gets a conflict.
    if (pin !== undefined && !(await ownRing(me)).data.roster.shares.some(s => s.account === account && s.pub === pin)) throw noMember();
    try {
      for (const slot of slotsOf(given)) {
        const { all, vault } = data.keys[slotName(slot)], { ns } = slotBody(all[slot]);
        await putGrantV2(me, roster, member, { collection: SLOT_RECORD, kid: slot, raw: toBase64(enc(JSON.stringify({ ns, house: roster.vault }))), vault }, sent);
      }
      for (const collection of given) for (const [kid, raw] of Object.entries(data.keys[collection].all)) await putGrantV2(me, roster, member, { collection, kid, raw, vault: data.keys[collection].vault }, sent);
      const { waits: _, ...rest } = withNames(member, given), waits = pub !== undefined && (house.due.length > 0 || rest.collections.some(name => !given.includes(name)));
      const next = { ...rest, paired: true, ...(everywhere ? { everywhere: true } : {}), ...(waits ? { waits: true } : {}) };   // the mark `everywhere`, once set, stays
      const listed = house.members.some(m => m.account === account), members = [...house.members.map(m => (m.account === me.account ? withNames(m, chosen) : m.account === account ? next : m)), ...(listed ? [] : [next])];
      const newest = { ...Object.fromEntries(chosen.map(name => [name, data.keys[name].newest])), ...house.newest };
      // An approval always writes the roster. A try that stopped can have ended the promise already, and the unlock that still has it must get a conflict.
      const same = !house.stray && pub === undefined && JSON.stringify(members) === JSON.stringify(house.members) && Object.keys(newest).length === Object.keys(house.newest).length;
      if (!same && pub !== undefined && !begun) { await begin(); begun = true; }
      return { ...found, given, house: same ? house : await changeRoster(me, roster, house, { members, newest }) };
    } catch (e) { if (e.code !== 'conflict') throw e; }   // another member wrote the roster, or a grant: from a new read again
  }
  throw houseMoved();
}
// One such change of the household of `me`, in its turn, as editRing is one of the ring.
const inHouse = (store, me, run) => inTurn(store, async () => {
  const found = await run(), now = held(store);
  if (now?.v2?.gen === me.v2.gen) await giveKeys(store, now, found);
  return found;
});
// shareOnce for v2: the ring's `shares` take the place of the share records, and it runs before the Store gets any key. A store that it catches lying also
// takes the keys that an earlier unlock gave this Store, as on v1.
async function shareOnceV2(me, found, collections) {
  const { ring } = me, { app } = ring;
  if (!ring.slot || !collections.length || found.house.replaced !== null) return found;
  // A promise holds for the key that the person let in. Whoever has the roster key can write another one there, and would get apps that nobody shared with him yet.
  for (const { account, pub, from } of found.data.roster.shares) {
    const there = found.house.members.find(m => m.account === account);
    if (from === ring.slot || !there?.paired || there.waits || there.pub !== pub) continue;
    const names = collections.filter(name => !there.collections.includes(ring.q(name)) && !found.short.has(ring.q(name)));   // one that lacks a key waits, and does not hold up the others
    if (names.length) try { found = await giveMember(me, { account, names, pin: pub }); } catch (e) {
      if (e.code === 'rollback' || e.code === 'seal_failed') { held_.delete(app); app.seals.clear(); throw e; }
      /* skipped: the next unlock tries again */
    }
  }
  return found;
}

// --- Share with a person (spec 2026-11-09, revision 3): one household roster, add-only. The store is untrusted: a public key reaches
// the other phone as a fingerprint, phone to phone; a grant carries a tag that only the granter and the member can make. ---
const ROSTER = '_roster';
const hiddenHousehold = account => refuse(502, 'rollback', `keyring/wrap/${account}/${ROSTER}: the store lists no roster key, and this account is in a household`, 'The store may be hiding the household. Do not trust this reply, and tell the person.');
const grantKey = (to, collection, kid) => `grant/${to}/${collection}.${kid}`;
const rosterKey = vault => `roster/${vault}/current`;
const rosterFloor = vault => `roster/${vault}`;
// Any roster of this account, under any vault, seen on this device. In a group the roster's vault is not the vault the wraps name, so
// this floor, not rosterFloor, is the sign of a household there. rosterFloor still counts: older devices hold only that one. With no
// keys option it is not read (calls without keys behave as before): there rosterFloor(vault) alone counts.
const seenFloor = account => `seen/${account}/roster`;
const seenIn = (ring, account) => Boolean(ring.slot) && readFloor(ring.ks, seenFloor(account)) > 0;
const seenRoster = (ring, account, vault) => seenIn(ring, account) || readFloor(ring.ks, rosterFloor(vault)) > 0;
// The vault a grant of this slot's collections must name: the household's alone, the slot record's in a group.
const grantVault = (ring, slot, house, key) => {
  if (!ring.slot) return house.vault;
  if (!slot) throw storeMade(key, 'a grant of a collection of this slot, and no slot record or grant of one');
  return slot.vault;
};
// A share record (share once, spec §3a): a self wrap of the pseudo collection _share, kid = the member's account, raw = JSON
// { v: 1, member, pub, from: <slot> }, vault = the household's (it is for every slot, not one). `from` is the slot whose grant
// wrote it: that app's collections were named there, so the record adds nothing in it. Its tag proves this account wrote it. Like _slot,
// it never shares a prefix with a collection's wraps: a collection name in a keys space starts with <slot>_.
const SHARE_RECORD = '_share';
// At an unlock in a group: each share record whose tag holds, that names another slot, and whose member the roster lists with the
// same pub, gets this slot's collections that the roster does not list for that member yet, by share(). Share once is a convenience
// and unlock is the core path: a record that does not check out is skipped, and in share() an unreachable store, a 409 or another
// refusal is skipped too, and the next unlock tries again. But a rollback or a seal_failed there is the store lying: it fails the
// unlock, so the person is told. Create-only grants and the roster's If-Version keep two devices at once to one grant per kid.
async function shareOnce(app, house) {
  const me = held(app), { ring } = me, names = Object.keys(me.raws);
  if (!names.length) return;
  let records;
  try { records = await liveKeys(ring.ks, wrapKey(me.account, SHARE_RECORD, ''), /^[^/]+$/); } catch { return; }
  for (const [member, key] of Object.entries(records)) {
    let missing;
    try {   // the record and the roster decide whether it is trusted: anything wrong here skips it
      const data = await openWrap(ring.ks, me, key, SHARE_RECORD, member);
      if (data.vault !== house.vault) continue;
      const body = JSON.parse(new TextDecoder().decode(fromBase64(data.raw)));
      const there = house.members.find(m => m.account === member);
      if (body?.v !== 1 || body.member !== member || typeof body.from !== 'string' || body.from === ring.slot || member === me.account || !there || there.pub !== body.pub) continue;
      missing = names.filter(name => !there.collections.includes(ring.q(name)));
    } catch { continue; }
    if (!missing.length) continue;
    try { await share(app, member, { collections: missing }); } catch (e) {
      if (e.code === 'rollback' || e.code === 'seal_failed') throw e;
      /* skipped: the next unlock tries again */
    }
  }
}
const pubText = async publicKey => toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)));
const fingerprintOf = async pubBase64 => 'DSJ-' + base32Groups(new Uint8Array(await crypto.subtle.digest('SHA-256', fromBase64(pubBase64))).slice(0, 15));
const mismatch = message => refuse(422, 'pub_mismatch', message, 'Compare the code on both phones again. If it matches and this still fails, the store may be serving a key of its own: do not share.');
// A typed join code or fingerprint, with the Secret Key's forgiving rules. Always DSJ- and 24 characters in 6 groups.
function normalizeCode(input) {
  let text = String(input ?? '').toUpperCase().replace(/[–—]/g, '-').replaceAll('O', '0').replace(/[IL]/g, '1').replace(/[\s-]/g, '');
  if (text.length === 27 && text.startsWith('DSJ')) text = text.slice(3);
  if (text.length !== 24 || [...text].some(c => !ALPHABET.includes(c))) throw refuse(422, 'bad_input', 'A join code is DSJ- followed by 24 letters and digits.', 'Ask the person to type the code from the other phone again.');
  return 'DSJ-' + text.match(/.{4}/g).join('-');
}
async function importPub(text, what) {
  try { return await crypto.subtle.importKey('raw', fromBase64(text), ECDH, true, []); } catch { throw storeMade(what, 'the public key is not a P-256 key'); }
}

// The grant's tag: HMAC under HKDF(ECDH(granter, member)). Either side can make it from its own private key and the other's public key.
async function grantAuth(privateKey, publicKey, to) {
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
  const material = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc(to), info: enc('ds-grant-auth-v1') }, material, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign', 'verify']);
}
const grantMessage = ({ collection, epk, from, kid, raw, to, vault }) => enc(JSON.stringify({ collection, epk, from, kid, raw, to, vault }));   // sorted keys

// One grant, create-only. One that an earlier, interrupted run wrote is done already.
async function putGrant(store, me, to, toPub, collection, kid, raw, vault) {
  const { wrappingKey, epk } = await wrapCollectionKey(toPub, to, collection, kid);
  const tag = toBase64(new Uint8Array(await crypto.subtle.sign('HMAC', await grantAuth(me.privateKey, toPub, to), grantMessage({ collection, epk, from: me.account, kid, raw, to, vault }))));
  const there = new Error('there');
  try {
    await create(store, grantKey(to, collection, kid), wrapSeal(wrappingKey, to), { v: 1, collection, kid, raw, vault, from: me.account, from_pub: await pubText(me.publicKey), tag, epk }, () => there);
  } catch (e) { if (e !== there) throw e; }
}

// One grant to me, opened. Its sender is not checked here: the caller checks from_pub against `from` or against the roster.
const openGrant = async (store, me, key, collection, kid) => readGrant(me, key, collection, kid, await store.req('GET', docUrl(store, key)));
async function readGrant(me, key, collection, kid, reply) {
  const epk = reply.body?.clear?.epk;
  const g = await openBody(wrapSeal(await unwrapCollectionKey(me.privateKey, me.account, collection, kid, epk), me.account), 'keyring', key, reply.version, reply.body);
  if (g.v !== 1 || g.collection !== collection || g.kid !== kid || ![g.raw, g.vault, g.from, g.from_pub, g.tag].every(x => typeof x === 'string' && x)) throw storeMade(key, `the grant does not name ${collection}.${kid} in a form this client writes`);
  return { ...g, epk, key };
}
async function checkTag(me, g, fromPub) {
  let genuine = false;
  try { genuine = await crypto.subtle.verify('HMAC', await grantAuth(me.privateKey, fromPub, me.account), fromBase64(g.tag), grantMessage({ ...g, to: me.account })); } catch { /* bad base64 is a bad tag */ }
  if (!genuine) throw storeMade(g.key, 'the grant has no valid tag from the key it names, so the store may have made it');
}
// A grant as a self wrap. A self wrap that is already there with the same key is done; with other key bytes it is seal_failed, and
// this device keeps its own (spec: two different keys for one kid).
async function keepGrant(store, me, g) {
  const there = new Error('there');
  try { await putWrap(store, me, me.account, g.collection, g.kid, fromBase64(g.raw), () => there, g.vault); } catch (e) {
    if (e !== there) throw e;
    const mine = await openWrap(store, me, wrapKey(me.account, g.collection, g.kid), g.collection, g.kid);
    if (mine.raw !== g.raw || (g.collection === SLOT_RECORD && mine.vault !== g.vault)) throw storeMade(g.key, `this device already holds another key for ${g.collection}.${g.kid}, and keeps its own`);
  }
}
// A grant from a roster member, as unlock and rotate see it: from_pub must be the pub that the roster lists for `from`. `vault` is the
// vault it must name (null: the grant of a slot record, which is where a member learns the slot vault). `check` runs before the write, and without `keep` there is none.
async function takeOpened(store, me, house, g, vault, check = () => {}, keep = true) {
  const { key } = g;
  const member = house.members.find(m => m.account === g.from);
  if (!member || member.pub !== g.from_pub) throw storeMade(key, 'the grant is not from a member of the household');
  if (vault !== null && g.vault !== vault) throw storeMade(key, 'the grant names another vault');
  await checkTag(me, g, await importPub(g.from_pub, key));
  check(g);
  if (keep) await keepGrant(store, me, g);
  return g.raw;
}
// The grants of one collection that `texts` (its raw keys by kid) does not have yet, each kept as a self wrap. After a member replaced the keys of the household (the
// mark on the roster, spec 2026-12-21-rekey-and-pairing §8), somebody who has the old keys can grant in that member's name. So a collection that this account has gets only
// older keys then, in memory (their kids are the result), and a new one comes only from the others. `slot` is the slot record, or null.
async function joinGrants(ring, me, house, slot, name, texts) {
  const { ks } = ring, mark = markOf(me, house), some = Object.keys(texts).length > 0, late = [];
  for (const [kid, key] of Object.entries(await liveKeys(ks, grantKey(me.account, name, ''), /^k\d+$/))) {
    if (kid in texts || (mark && ring.slot && !slot)) continue;
    const vault = grantVault(ring, slot, house, key), g = await openGrant(ks, me, key, name, kid);
    if (mark && !some && g.from_pub === mark.pub) continue;
    texts[kid] = await takeOpened(ks, me, house, g, vault, undefined, !(mark && some));
    if (mark && some) late.push(kid);
  }
  return late;
}
// A slot grant's raw, checked: this app space's namespace, and the household that granted it.
function grantedSlot(ring, house, g) {
  const body = slotBody(g.raw);
  if (!body?.house) throw storeMade(g.key, 'the grant of the slot record is not in a form this client writes');
  if (body.ns !== ring.app.ns) throw slotTaken(ring.slot, body.ns);
  if (body.house !== house.vault) throw storeMade(g.key, 'the grant of the slot record names another household');
}
// The household's grant of this slot's record, taken as this account's own record. Null only when the grant itself is not there: once it
// is read, a 404 (the store hiding the record it is being written as) is the store's doing, never "no grant".
async function takeSlotGrant(ring, me, house) {
  const key = grantKey(me.account, SLOT_RECORD, ring.slot), record = wrapKey(me.account, SLOT_RECORD, ring.slot);
  let g;
  try { g = await openGrant(ring.ks, me, key, SLOT_RECORD, ring.slot); } catch (e) {
    if (missingItem(e)) return null;
    throw e;
  }
  if (g.from_pub === markOf(me, house)?.pub) return null;   // see joinGrants
  try { await takeOpened(ring.ks, me, house, g, null, x => grantedSlot(ring, house, x)); } catch (e) {
    if (missingItem(e)) throw storeMade(record, 'the store hides the slot record this account holds');
    throw e;
  }
  const slot = await slotOf(ring, me);   // the record it became, read back with its tag checked
  if (!slot) throw storeMade(record, 'the store hides the slot record this account holds');
  return slot;
}

// The household this account belongs to, from its own _roster wraps, or null for an account on its own.
async function openHousehold(store, me, opts) {
  const wraps = await liveKeys(store, wrapKey(me.account, ROSTER, ''), /^r\d+$/);
  if (!Object.keys(wraps).length) return null;
  const keys = {};
  let vault;
  for (const [kid, key] of Object.entries(wraps)) {
    const data = await openWrap(store, me, key, ROSTER, kid);
    if (typeof data.vault !== 'string' || (vault !== undefined && vault !== data.vault)) throw storeMade(key, 'the roster keys name more than one vault, or none');
    vault = data.vault; keys[kid] = data.raw;
  }
  return readRoster(store, me, { vault, keys }, opts);
}
// A roster key and no roster is a first grant that stopped between its two writes, and nothing else, only when: the key is r1 alone,
// it is in this account's own vault, no wrap names a household vault, no grant is addressed to this account, and this device has
// never seen a roster. Otherwise the store is hiding the roster: rollback. (owner, 2026-11-17: recover, at the cost that a store
// hiding the roster from a new device of the creator makes it act alone, which locks the others out of new keys and leaks nothing.)
async function unfinishedFirstGrant(ring, me, pending, ownVault, wrapVaults) {
  const store = ring.ks;
  const alone = Object.keys(pending.keys).join() === 'r1' && pending.vault === ownVault && !wrapVaults && !readFloor(store, rosterFloor(pending.vault)) && !seenIn(ring, me.account)
    && !Object.keys(await liveKeys(store, `grant/${me.account}/`, /./)).length;
  if (!alone) throw refuse(502, 'rollback', `keyring/${rosterKey(pending.vault)}: the store has no roster, and this account holds a roster key`, 'The store may be hiding the household. Do not trust this reply, and tell the person.');
}
const rosterRank = kid => Number(/^r(\d+)$/.exec(kid)?.[1] ?? -1);
async function rosterSeal(house, writer) {
  const [newest, ...rest] = Object.keys(house.keys).sort((x, y) => rosterRank(y) - rosterRank(x));
  const open = async kid => crypto.subtle.importKey('raw', fromBase64(house.keys[kid]), 'AES-GCM', false, aes);
  return { key: await open(newest), kid: newest, older: Object.fromEntries(await Promise.all(rest.map(async kid => [kid, await open(kid)]))), vault: house.vault, clear: [], writer };
}
// The roster, read now. A device that holds a roster key and gets no roster, or an older one than it has seen, has a rollback.
async function readRoster(store, me, { vault, keys }, { unfinished = false } = {}) {
  const key = rosterKey(vault);
  let found;
  try { found = await store.req('GET', docUrl(store, key)); } catch (e) {
    if (missingItem(e) && unfinished) return { vault, keys, unfinished: true };   // the caller decides whether it may be a first grant that stopped
    if (missingItem(e)) throw refuse(502, 'rollback', `keyring/${key}: the store has no roster, and this account holds a roster key`, 'The store may be hiding the household. Do not trust this reply, and tell the person.');
    throw e;
  }
  const data = await openBody(await rosterSeal({ vault, keys }, me.account), 'keyring', key, found.version, found.body);
  const entry = m => m && typeof m.account === 'string' && typeof m.pub === 'string' && Array.isArray(m.collections) && m.collections.every(c => typeof c === 'string');
  if (data.v !== 1 || !Number.isInteger(data.n) || data.n < 1 || !Array.isArray(data.members) || !data.members.every(entry)) throw storeMade(key, 'the roster is not in a form this client writes');
  needAtLeast(store, rosterFloor(vault), data.n, `keyring/${key}`);
  raiseFloor(store, rosterFloor(vault), data.n);
  raiseFloor(store, seenFloor(me.account), 1);
  return { vault, keys, version: found.version, n: data.n, members: data.members, replaced: ['gen', 'account', 'pub'].every(k => typeof data.replaced?.[k] === 'string') ? data.replaced : null };
}
// `replaced` is the mark of the member who replaced the keys of the household. No other write is made on a roster with a mark that counts (needUnmarked), so any
// other mark goes off here.
async function writeRoster(store, me, house, members, replaced = null) {
  const key = rosterKey(house.vault), n = house.n + 1;
  const envelope = await sealBody(await rosterSeal(house, me.account), 'keyring', key, house.version + 1, [], { v: 1, n, members, ...(replaced ? { replaced } : {}) });
  try { await store.req('PUT', docUrl(store, key), { body: envelope, headers: { 'If-Version': String(house.version) } }); } catch (e) {
    if (e.code === 'conflict') throw refuse(409, 'conflict', 'Another member changed the household at the same time. Nothing was lost. Try again.', 'Try again: the next attempt reads the newer roster.');
    throw e;
  }
  raiseFloor(store, rosterFloor(house.vault), n);
  return { ...house, version: house.version + 1, n, members, replaced };
}
// Before a v1 call that gives keys to others: on a replaced roster they would go to whoever has the old keys.
async function needUnmarked(me, house) { await needNotMine(me, house); if (markOf(me, house)) throw pairNeeded(); }
const entryFor = async (account, publicKey, collections) => { const pub = await pubText(publicKey); return { account, pub, fingerprint: await fingerprintOf(pub), collections }; };
// The slot record of a tab that holds keys of its slot (group mode): it must be there, name this app space, and name the vault in use.
async function heldSlot(me) {
  const { ring } = me, slot = await slotOf(ring, me), record = wrapKey(me.account, SLOT_RECORD, ring.slot);
  if (!slot) throw storeMade(record, 'the store serves no slot record, and this tab holds keys of the slot');
  if (slot.ns !== ring.app.ns) throw slotTaken(ring.slot, slot.ns);
  if (slot.vault !== me.vault) throw storeMade(record, 'the slot record names another vault than the keys in use');
  return slot;
}
// Grants of every kid this device holds of each collection (and of the roster key) to one member. In a group the collection grants
// carry the slot vault, and a grant of the slot record comes first, so the member learns that vault from tagged data.
async function grantAll(store, me, house, to, toPub, collections) {
  const { ring } = me;
  for (const [kid, raw] of Object.entries(house.keys)) await putGrant(store, me, to, toPub, ROSTER, kid, raw, house.vault);
  let vault = house.vault;
  if (ring.slot) {
    vault = (await heldSlot(me)).vault;
    await putGrant(store, me, to, toPub, SLOT_RECORD, ring.slot, toBase64(enc(JSON.stringify({ ns: ring.app.ns, house: house.vault }))), vault);
  }
  for (const name of collections) for (const [kid, raw] of Object.entries(me.raws[name])) await putGrant(store, me, to, toPub, ring.q(name), kid, raw, vault);
}
const needRaws = (me, collections) => {
  if (!Array.isArray(collections) || !collections.length) throw refuse(422, 'bad_input', 'Name the collections to share, as a list.', 'Pass { collections: [\'weeks\'] }.');
  for (const name of collections) if (!me.raws?.[name] || name === ROSTER) throw noKeysFor(name);
};
const noKeysFor = name => refuse(422, 'no_keys', `${name} has no key on this device, so it cannot be shared.`, 'Unlock with this collection in the list first.');
const needGroup = (ring, everywhere) => { if (everywhere && !ring.slot) throw refuse(422, 'bad_input', 'everywhere shares with every app of a group, and this Store is not in a group.', 'Leave out everywhere, or unlock with the keys option to use a keys space.'); };

// The new member's side: the code that her phone shows the granter's phone. It is her public key's fingerprint, and names no account.
export async function joinCode(store) {
  const me = needV1(store, 'joinCode', MEMBER_BY_CODE);
  await needInForce(me);
  return fingerprintOf(await pubText(me.publicKey));
}

// The granter's side. Finds the one account whose public key on the store has this fingerprint, adds it to the roster, and grants it
// the roster key and every kid of each named collection. Returns this device's own fingerprint, for the member's phone to check.
// `everywhere` (group mode only) also writes a share record: this account's later unlock of another app of the group grants that
// app's collections to the member (shareOnce).
export async function grant(store, code, { collections, everywhere = false } = {}) {
  const me = needV1(store, 'grant', MEMBER_BY_CODE), { ring } = me, { ks } = ring, want = normalizeCode(code);
  needGroup(ring, everywhere);
  needRaws(me, collections);
  await presentCopy(me);   // a phone on replaced keys gives nothing: the new ring would not know of it (R81)
  // The household's vault is this account's own: the person copy's. Alone that is also the vault in use; in a group it is not.
  const homeVault = ring.slot ? me.ownVault : me.vault;
  const people = await liveKeys(ks, 'person/', /^[^/]+\/self$/), matches = [];
  for (const [rest, key] of Object.entries(people)) {
    const account = rest.slice(0, -'/self'.length);
    if (account === me.account) continue;
    const pub = (await ks.req('GET', docUrl(ks, key))).body?.clear?.pub;
    if (typeof pub === 'string' && await fingerprintOf(pub) === want) matches.push({ account, pub });
  }
  if (matches.length !== 1) throw mismatch(matches.length ? 'More than one account on the store has that key.' : 'No account on the store has a key with that code.');
  const [{ account, pub }] = matches, toPub = await importPub(pub, `person/${account}/self`);
  // everywhere marks the member's roster entry (C1): her join path in another app of the group then waits for this account's grant
  // there, instead of making a slot record of her own. The field is left out when everywhere is false, as rosters before 0.11 have it.
  const promised = everywhere ? { everywhere: true } : {};
  const mine = await entryFor(me.account, me.publicKey, Object.keys(me.raws).map(ring.q));   // the roster names qualified collections
  let house = await openHousehold(ks, me, { unfinished: true }), pending = null;
  if (house?.unfinished) { pending = house; house = null; if (me.house) throw hiddenHousehold(me.account); await unfinishedFirstGrant(ring, me, pending, homeVault, 0); }
  else if (!house && (me.house || seenRoster(ring, me.account, homeVault))) throw hiddenHousehold(me.account);   // never a second roster over a hidden one
  if (!house) {   // the first grant makes the household: roster key r1, its self wrap, then the roster with both members
    const vault = homeVault;
    let keys = pending?.keys;   // a first grant that stopped before its roster: finish it with the same key
    if (!keys) {
      const raw = crypto.getRandomValues(new Uint8Array(32));
      await putWrap(ks, me, me.account, ROSTER, 'r1', raw, () => refuse(409, 'conflict', 'This account already has a roster key. Unlock again and retry.', 'Unlock again, then grant again.'), vault);
      keys = { r1: toBase64(raw) };
    }
    const members = [mine, { account, pub, fingerprint: want, collections: collections.map(ring.q), ...promised }];
    await create(ks, rosterKey(vault), await rosterSeal({ vault, keys }, me.account), { v: 1, n: 1, members }, () => refuse(409, 'conflict', 'The household already has a roster. Unlock again and retry.', 'Unlock again, then grant again.'));
    raiseFloor(ks, rosterFloor(vault), 1);
    raiseFloor(ks, seenFloor(me.account), 1);
    house = { vault, keys, version: 1, n: 1, members };
  } else {
    await needUnmarked(me, house);
    const there = house.members.find(m => m.account === account);
    if (there && there.pub !== pub) throw mismatch('The roster lists that account with another key.');
    const listed = there?.collections ?? [], wanted = [...new Set([...listed, ...collections.map(ring.q)])];
    const mark = there?.everywhere === true || everywhere ? { everywhere: true } : {};   // a mark, once set, stays (add-only)
    if (!there || wanted.length !== listed.length || (everywhere && there.everywhere !== true))
      house = await writeRoster(ks, me, house, [...house.members.filter(m => m.account !== account), { account, pub, fingerprint: want, collections: wanted, ...mark }]);
  }
  await grantAll(ks, me, house, account, toPub, collections);
  if (everywhere) {   // create-only: a record that is there already says the same
    const there = new Error('there');
    try { await putWrap(ks, me, me.account, SHARE_RECORD, account, enc(JSON.stringify({ v: 1, member: account, pub, from: ring.slot })), () => there, house.vault); } catch (e) { if (e !== there) throw e; }
  }
  hold(store, { ...me, house: { vault: house.vault, keys: house.keys } });
  return { fingerprint: mine.fingerprint };
}

// The new member's side, after the granter's phone has granted. `from` is the fingerprint the granter's phone shows. On the first run
// every grant, and the roster, must come from that key. It writes each grant again as her own wrap, so it can be retried.
export async function acceptGrants(store, { from } = {}) {
  const me = needV1(store, 'acceptGrants', MEMBER_BY_CODE), { ring } = me, { ks } = ring, want = normalizeCode(from);
  await presentCopy(me);   // a phone on replaced keys takes nothing: the new ring would make a private collection of it (R83)
  // In a group only the roster's grants and this slot's (its record, its collections) are taken here. Another slot's wait for that app.
  const ours = (collection, kid) => !ring.slot || collection === ROSTER || (collection === SLOT_RECORD ? kid === ring.slot : ring.bare(collection) !== null);
  const listed = await liveKeys(ks, `grant/${me.account}/`, ring.slot ? /^[^/]+\.[a-z0-9]+$/ : /^[^/]+\.[a-z]\d+$/);
  const named = Object.entries(listed).map(([rest, key]) => { const dot = rest.lastIndexOf('.'); return { key, collection: rest.slice(0, dot), kid: rest.slice(dot + 1) }; })
    .filter(n => ours(n.collection, n.kid));
  if (!named.length) throw refuse(404, 'no_grant', 'No grant to this account yet.', 'Wait for the other phone to grant, then try again.');
  const grants = [];
  for (const n of named) grants.push(await openGrant(ks, me, n.key, n.collection, n.kid));
  // In a group the roster's grants name the household vault, and the slot's grants the slot vault. Alone, one vault names all.
  const rosterGrants = grants.filter(g => g.collection === ROSTER), slotGrants = ring.slot ? grants.filter(g => g.collection !== ROSTER) : [];
  let house = me.house && await readRoster(ks, me, me.house);
  if (!house) {   // the first run: everything must come from the key the granter's phone showed, before anything is used or written
    for (const g of grants) if (await fingerprintOf(g.from_pub) !== want) throw mismatch('A grant comes from a key other than the one the other phone shows.');
    const vaults = new Set((ring.slot ? rosterGrants : grants).map(g => g.vault));
    if (vaults.size !== 1 || !rosterGrants.length) throw storeMade(`grant/${me.account}/`, 'the grants name more than one vault, or no roster key');
    for (const g of grants) await checkTag(me, g, await importPub(g.from_pub, g.key));
    const [vault] = vaults, myPub = await pubText(me.publicKey);
    house = await readRoster(ks, me, { vault, keys: Object.fromEntries(rosterGrants.map(g => [g.kid, g.raw])) });
    const listedAs = account => house.members.find(m => m.account === account)?.pub;
    if (listedAs(grants[0].from) !== grants[0].from_pub || listedAs(me.account) !== myPub) throw mismatch('The roster does not list the granter and this account with their own keys.');
    await needUnmarked(me, house);
  } else {
    await needNotMine(me, house);
    for (const g of grants) {
      const member = house.members.find(m => m.account === g.from);
      if (!member || member.pub !== g.from_pub || (!slotGrants.includes(g) && g.vault !== house.vault)) throw storeMade(g.key, 'the grant is not from a member of the household');
      await checkTag(me, g, await importPub(g.from_pub, g.key));
    }
  }
  const { vault: slotVault, own } = ring.slot ? await slotVaultFor(ring, me, house, slotGrants) : {};   // before any write
  const rank = g => (g.collection === ROSTER ? 0 : g.collection === SLOT_RECORD ? 1 : 2);   // the roster key first, then the slot record
  const mark = markOf(me, house), record = slotGrants.find(g => g.collection === SLOT_RECORD), had = new Set();
  if (mark) for (const name of new Set(grants.map(g => g.collection))) if (rank({ collection: name }) === 2 && Object.keys(await liveKeys(ks, wrapKey(me.account, name, ''), /^k\d+$/)).length) had.add(name);
  const late = g => mark && (g.from_pub === mark.pub || had.has(g.collection) || (rank(g) === 2 && ring.slot && !own && record?.from_pub === mark.pub));   // unlock uses these as older keys, or not at all (joinGrants)
  const order = grants.filter(g => !late(g)).sort((x, y) => rank(x) - rank(y));
  const collections = {}, raws = { ...me.raws }, tops = {};
  for (const g of order) {
    if (g.collection === SLOT_RECORD && own) continue;   // this account has the slot record already, with the same vault
    await keepGrant(ks, me, g);
    if (g.collection === ROSTER || g.collection === SLOT_RECORD) continue;
    const name = ring.bare(g.collection);
    (collections[name] ??= []).push(g.kid);
    raws[name] = { ...raws[name], [g.kid]: g.raw };
    tops[g.collection] = Math.max(tops[g.collection] ?? 0, Number(kidRank(g.kid)));
  }
  for (const [collection, top] of Object.entries(tops)) raiseFloor(ks, kidFloor(me.account, collection), top);
  hold(store, { ...me, vault: ring.slot ? slotVault ?? me.vault : house.vault, raws, house: { vault: house.vault, keys: house.keys } });
  return { collections };
}
// The slot vault that this slot's grants must name: this account's own slot record's, or else the one its grant of the record names.
// Every grant of the slot must name it. An account that keeps its own keys in this slot under another vault cannot take the
// household's: one vault per slot.
async function slotVaultFor(ring, me, house, slotGrants) {
  if (!slotGrants.length) return {};
  const own = await slotOf(ring, me), record = slotGrants.find(g => g.collection === SLOT_RECORD);
  if (own && own.ns !== ring.app.ns) throw slotTaken(ring.slot, own.ns);
  if (record) grantedSlot(ring, house, record);
  if (own && record && own.vault !== record.vault) throw refuse(409, 'conflict', `This account already holds its own keys for slot ${ring.slot}, under another vault than the household's.`, `Retrying will not help: this account already holds its own keys for slot ${ring.slot}. Join the household from an account that has no keys in this slot, or keep this app alone.`);
  const vault = own?.vault ?? record?.vault;
  if (!vault || slotGrants.some(g => g.vault !== vault)) throw storeMade(`grant/${me.account}/`, 'the grants of the slot name more than one vault, or no slot record');
  return { vault, own };
}

// More collections for an account already on the roster. The key it wraps for is the pub that the roster lists, never one the store serves.
export async function share(store, account, { collections } = {}) {
  const me = needHeld(store), { ring } = me, { ks } = ring;
  if (!me.v2) needUnreplaced(me);
  needRaws(me, collections);
  await presentCopy(me);   // a phone on replaced keys must not change the household
  if (me.v2) { await inHouse(store, me, () => giveMember(me, { account, names: collections })); return; }
  const house = await openHousehold(ks, me);
  const there = house?.members.find(m => m.account === account);
  if (!there) throw refuse(404, 'no_account', 'That account is not a member of this household.', 'Join it first with its join code and grant. If it is a new account, which has no join code, this account of the older form runs rekey first, and then shows it a pairing code with startPairing.');
  await needUnmarked(me, house);
  await grantAll(ks, me, house, account, await importPub(there.pub, rosterKey(house.vault)), collections);
  const wanted = [...new Set([...there.collections, ...collections.map(ring.q)])];
  if (wanted.length !== there.collections.length) await writeRoster(ks, me, house, house.members.map(m => (m.account === account ? { ...m, collections: wanted } : m)));
}

// Every member, read from the roster now. The fingerprint is worked out from the listed key, not taken from the roster's text.
// On v2 each one also has `paired`: false after a rekey, until that phone pairs again.
export async function members(store) {
  const me = needHeld(store), { ring } = me, { ks } = ring, two = Boolean(me.v2);
  needUnreplaced(me);
  await needInForce(me);
  const roster = two ? (await ownRing(me)).data.roster : null;
  if (roster?.gen === null) throw pairNeeded();   // apart: this account has no roster to read
  const house = two ? await houseNow(me, roster) : await openHousehold(ks, me);
  if (!house) return [{ account: me.account, fingerprint: await fingerprintOf(await pubText(me.publicKey)), collections: Object.keys(me.raws ?? {}), ...(two ? { paired: true } : {}) }];
  // the roster names qualified collections; this app lists the bare names of its own slot
  const mineOnly = names => names.flatMap(c => { const name = ring.bare(c); return name === null ? [] : [name]; });
  return Promise.all(house.members.map(async m => ({ account: m.account, fingerprint: await fingerprintOf(m.pub), collections: mineOnly(m.collections), ...(two ? { paired: m.paired && !m.waits } : {}) })));
}

// --- The device copy: this person's private key, wrapped under a key that a passkey's PRF output gives. IndexedDB only. ---
// It never goes to the store, localStorage or sessionStorage. `rp` and `vault` are kept beside the pinned fields: the passkey is
// asked for under the same rp, and the vault id is not in the wraps. Both are authenticated as AES-GCM additional data (deviceAad).
const idb = async (mode, run) => {
  const db = await new Promise((done, fail) => {
    const open = indexedDB.open('ds-unlock', 1);
    open.onupgradeneeded = () => open.result.createObjectStore('devices');
    open.onsuccess = () => done(open.result);
    open.onerror = () => fail(open.error);
  });
  try {
    return await new Promise((done, fail) => {
      const tx = db.transaction('devices', mode), request = run(tx.objectStore('devices'));
      tx.oncomplete = () => done(request?.result);
      tx.onerror = tx.onabort = () => fail(tx.error);
    });
  } finally { db.close(); }
};
const devicePrefix = store => `${store.base}|${store.ns}|`;
const listDevices = async store => {
  if (typeof indexedDB === 'undefined') return [];
  try { const p = devicePrefix(store); return await idb('readonly', os => os.getAll(IDBKeyRange.bound(p, p + '\uffff'))); } catch { return []; }
};

async function prfSecret(credentialId, salt, rp) {
  const assertion = await navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: rp, userVerification: 'required',
    allowCredentials: [{ type: 'public-key', id: fromBase64(credentialId) }], extensions: { prf: { eval: { first: fromBase64(salt) } } } } });
  const first = assertion?.getClientExtensionResults().prf?.results?.first;
  if (!first) throw refuse(422, 'no_prf', 'The passkey gave no PRF answer.', 'This authenticator cannot give a PRF answer. Ask for the password and the Secret Key instead.');
  return first;
}
async function deviceKek(secret, salt, usages) {
  const material = await crypto.subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: fromBase64(salt), info: enc('ds-device-v1') }, material, { name: 'AES-GCM', length: 256 }, false, usages);
}

// A copy of a v2 account has `v: 2`. It seals the JSON { private, root, gen } (private as a JWK), and `|v2` ends its additional data, so an
// entry that loses its version does not open. A v1 copy has no v, and wraps the private key alone as pkcs8.
const copyVersion = e => (e.v === 2 ? '|v2' : '');
const copyUsages = v2 => (v2 ? aes : ['wrapKey', 'unwrapKey']);

// The wrap is bound to everything that says whose key it is and where it belongs, so a field swapped in IndexedDB fails the unwrap.
const deviceAad = (store, e) => enc(`ds-device-v1|${store.base}|${store.ns}|${e.account}|${e.vault}|${e.rp}|${e.credentialId}${copyVersion(e)}`);

// A device copy of kind 'device' (keepOnDevice) wraps under a random AES-GCM key, generated non-extractable and kept in the same entry.
// It has no passkey, so its additional data names no rp or credential. A passkey copy has no kind, as in 0.11.0.
const keptAad = (store, e) => enc(`ds-device-key-v1|${store.base}|${store.ns}|${e.account}|${e.vault}${copyVersion(e)}`);
const isKek = (k, usage) => k?.type === 'secret' && k.algorithm?.name === 'AES-GCM' && k.usages?.includes(usage);   // node 18 has no global CryptoKey

// A device copy is tied to the account: its key must be the one the account published (the clear pub of the store copy). IndexedDB can be
// written by any script on the origin, with no prompt, so a copy is never trusted alone (final review C1). Also the store copy's floor.
async function checkDevice(ks, person) {
  const copy = await ks.req('GET', docUrl(ks, personKey(person.account)));
  needAtLeast(ks, copyFloor(person.account), copy.version, `keyring/${copyFloor(person.account)}`);
  const pub = toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', person.publicKey)));
  if (copy.body?.clear?.pub !== pub) throw refuse(422, 'bad_device', 'The device copy holds a key that this account did not publish.', 'Unlock with the password and the Secret Key, then keep the key on this device again.');
  return person;
}

// Opens the device copy: with its kept key, or by asking the passkey. Any failure throws; the caller falls back to the password.
async function openDevice(store, entry) {
  if (typeof entry.vault !== 'string' || !entry.vault) throw refuse(422, 'bad_device', 'The device copy has no vault id.', 'Unlock with the password and the Secret Key, then add the passkey again.');
  const kept = entry.kind === 'device', two = entry.v === 2, usages = copyUsages(two);
  if (kept && !isKek(entry.kek, usages[1])) throw refuse(422, 'bad_device', 'The device copy has no usable key.', 'Unlock with the password and the Secret Key, then keep the key on this device again.');
  const kek = kept ? entry.kek : await deviceKek(await prfSecret(entry.credentialId, entry.salt, entry.rp), entry.salt, usages);
  const additionalData = kept ? keptAad(store, entry) : deviceAad(store, entry);
  const how = { name: 'AES-GCM', iv: fromBase64(entry.iv), additionalData }, wrapped = fromBase64(entry.wrapped);
  let privateKey, v2 = null;
  if (two) {
    const opened = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt(how, kek, wrapped)));
    v2 = await rootOf(opened);
    if (!v2) throw refuse(422, 'bad_device', 'The device copy has no usable root key.', 'Unlock with the password and the Secret Key, then keep the key on this device again.');
    privateKey = await crypto.subtle.importKey('jwk', opened.private, ECDH, true, ['deriveBits']);
  } else privateKey = await crypto.subtle.unwrapKey('pkcs8', wrapped, kek, how, ECDH, true, ['deriveBits']);
  return { account: entry.account, privateKey, publicKey: await publicOf(privateKey), vault: entry.vault, v2, method: kept ? 'device' : 'passkey' };
}
// The fields of a new device copy that addPasskey and keepOnDevice share. Its vault is the account's own: always on v2, where the ring
// names the vault of the documents.
const copyFields = me => ({ account: me.account, vault: me.v2 || me.ring.slot ? me.ownVault : me.vault, ...(me.v2 ? { v: 2 } : {}) });
// What the copy holds, sealed under `kek`, and written over this account's present copy for this keys space.
async function keepCopy(me, entry, kek, additionalData) {
  const { ks } = me.ring, iv = crypto.getRandomValues(new Uint8Array(12)), how = { name: 'AES-GCM', iv, additionalData };
  const wrapped = me.v2
    ? await crypto.subtle.encrypt(how, kek, enc(JSON.stringify({ private: await crypto.subtle.exportKey('jwk', me.privateKey), root: me.v2.root, gen: me.v2.gen })))
    : await crypto.subtle.wrapKey('pkcs8', me.privateKey, kek, how);
  needUnreplaced(me);   // another tab can run rekey while the person answers the passkey dialog
  await idb('readwrite', os => os.put({ ...entry, iv: toBase64(iv), wrapped: toBase64(new Uint8Array(wrapped)) }, devicePrefix(ks) + me.account));
}
// The public half of an extractable private key, from the key itself: what the C1 check compares with the account's published pub.
async function publicOf(privateKey) {
  const { d: _d, key_ops: _k, ext: _e, ...pub } = await crypto.subtle.exportKey('jwk', privateKey);
  return crypto.subtle.importKey('jwk', pub, ECDH, true, []);
}

// Makes a passkey on this device and keeps the unlocked private key under it. Needs an unlocked Store.
// Throws no_prf, and stores nothing, if the authenticator cannot give a PRF answer.
export async function addPasskey(store, { rp = location.hostname, name } = {}) {
  const me = needHeld(store), { ks } = me.ring, salt = toBase64(crypto.getRandomValues(new Uint8Array(32))), label = name ?? me.account;
  needUnreplaced(me);   // before the passkey is made
  await needInForce(me);
  const made = await navigator.credentials.create({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rp: { id: rp, name: rp },
    user: { id: crypto.getRandomValues(new Uint8Array(16)), name: label, displayName: label }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
    authenticatorSelection: { residentKey: 'required', userVerification: 'required' }, extensions: { prf: { eval: { first: fromBase64(salt) } } } } });
  const prf = made.getClientExtensionResults().prf;
  if (!prf?.enabled && !prf?.results?.first) throw refuse(422, 'no_prf', 'This passkey cannot give a PRF answer, so it cannot unlock this device. Use the password and Secret Key.', 'Nothing was stored. Keep asking for the password and the Secret Key on this device, or try another authenticator.');
  const credentialId = toBase64(new Uint8Array(made.rawId));
  const secret = prf.results?.first ?? await prfSecret(credentialId, salt, rp);
  const entry = { ...copyFields(me), rp, credentialId, salt };
  await keepCopy(me, entry, await deviceKek(secret, salt, copyUsages(me.v2)), deviceAad(ks, entry));
}

// Keeps the unlocked private key on this device, so a later unlock here asks for nothing (spec 2026-11-20-device-key). Needs an unlocked Store.
// The key that wraps it is made non-extractable and kept beside it in IndexedDB: page code can use it but cannot export it. A copy of
// the browser profile's files probably carries it (inferred for Chromium and Firefox, not measured).
// It replaces this account's passkey copy for this keys space, if any, and addPasskey replaces it in turn.
export async function keepOnDevice(store) {
  const me = needHeld(store), { ks } = me.ring;
  needUnreplaced(me);
  await needInForce(me);
  if (typeof indexedDB === 'undefined') throw refuse(422, 'no_device_store', 'This browser gives this page no IndexedDB, so no device copy can be kept.', 'Keep asking for the password and the Secret Key on this device.');
  const kek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, copyUsages(me.v2)), entry = { kind: 'device', ...copyFields(me), kek };
  await keepCopy(me, entry, kek, keptAad(ks, entry));
}

// Deletes this device's copy for the unlocked account, or every copy for this store when locked. The passkey itself stays on the authenticator.
// A passkey copy is per keys space. An unlocked Store's ring names it; a locked app Store of a group names it with `keys`, as unlock does.
// `all: true` (0.12.1) deletes every copy for this keys space on an unlocked Store too, so an app keeps one account per device.
// Every form also deletes this device's device key for the keys space (0.13.0): its seal no longer opens, so the device must join again.
export async function forgetDevice(store, { keys, all = false } = {}) {
  if (typeof all !== 'boolean') throw refuse(422, 'bad_input', 'all is true or false.', 'Pass all: true to delete every device copy for this store.');
  const mine = held(store), ks = mine?.ring.ks ?? ringOf(store, keys).ks, p = devicePrefix(ks), pairing = await pairingOf(ks);
  await idb('readwrite', os => { if (mine && !all) os.delete(p + mine.account); else os.delete(IDBKeyRange.bound(p, p + '\uffff')); os.delete(devkeyName(ks)); os.delete(pairingName(ks)); });
  if (pairing) await dropSecret(pairing.id);   // a pairing that was not finished needs the device key
  await sweepOld();
}

const needHeld = store => held(store) ?? (() => { throw store?.lockedBy ?? refuse(401, 'locked', 'Unlock this store first.', 'Call unlock or setUp before this.'); })();

// --- Device join (spec 2026-11-20-device-join). A new device makes a device key and writes a request to the keyring; a device that is
// already in lists the requests, and the person compares the short code on both screens before approving. ---
// The device key: ECDH P-256, private half non-extractable, one per keys space in IndexedDB at devkey|<base>|<ns>. That key is outside
// devicePrefix's range; forgetDevice deletes it by name. `account` is the account it last requested for (a later unlock reads it).
const devkeyName = ks => `devkey|${ks.base}|${ks.ns}`;
const deviceKey_ = (account, id) => `device/${account}/${id}`;
const sealKey = (account, id) => `seal/${account}/${id}`;
const DEVICE = '_device', DEVICE_ID = /^[A-Za-z0-9_-]{22}$/, REQUEST_LIFE = 15 * 60 * 1000;
// The request is a self wrap in form: sealed under wrapCollectionKey(account pub, account, '_device', id), vault = the account. Its only
// clear field is the ephemeral key. The device public key is sealed with the label: the store never sees it, so it cannot make a key
// whose short code matches before the person compares (Task 3 fix round 1).
const requestSeal = wrapSeal;
const live = at => Number.isFinite(at) && Math.abs(__test.now() - at) <= REQUEST_LIFE;   // a clock that runs ahead must not keep a request alive either

// The short code a person compares: DSD- and 8 Crockford characters, the first 40 bits of SHA-256 over the raw public key.
export async function deviceCode(pubBase64) {
  return 'DSD-' + base32Groups(new Uint8Array(await crypto.subtle.digest('SHA-256', fromBase64(pubBase64))).slice(0, 5));
}

// The entry also keeps `request`: { version, at, label, grants } of the last request this device wrote. The new device cannot open its own
// request (it is sealed to the account), so this is how it knows whether the one on the store is still live and says the same.
// `fresh` makes a new key and id: a request that is gone never comes back under its old id.
async function deviceKeyFor(ks, account, { fresh = false } = {}) {
  const name = devkeyName(ks);
  const [found] = fresh ? [] : await idb('readonly', os => os.getAll(IDBKeyRange.bound(name, name)));
  if (found?.kind === 'devkey' && DEVICE_ID.test(found.id ?? '') && typeof found.pub === 'string' && found.privateKey) {
    if (found.account !== account) await changeDevkey(ks, found.id, now => ({ ...now, account }));
    return { ...found, account };
  }
  const pair = await crypto.subtle.generateKey(ECDH, false, ['deriveBits']);
  const entry = { kind: 'devkey', id: base64url(crypto.getRandomValues(new Uint8Array(16))), privateKey: pair.privateKey, pub: await pubText(pair.publicKey), account };
  await idb('readwrite', os => os.put(entry, name));
  return entry;
}
const sameList = (x, y) => Array.isArray(x) && x.length === y.length && x.every((g, i) => g === y[i]);

// The new device's side: works on a locked or an unlocked Store. Writes device/<account>/<id> and returns its id and code.
// Over a request already at this id (a 409): an approved one (its seal exists) is never rewritten; a gone one (tombstone) gives this device a new key and id; this device's own unapproved one is rewritten at its version
// with a fresh `at`, unless it is the one this device last wrote, still live, with the same label and grants.
// `fingerprint` is the account's DSJ- fingerprint (joinCode on the inviting device), carried in the invite beside the account id. It is
// the new device's only trusted copy of the account key: the request is sealed to that key, so a key the store made would read it.
export async function requestDevice(store, { account, fingerprint, label = '', grants = [], keys } = {}) {
  const ks = held(store)?.ring.ks ?? ringOf(store, keys).ks;   // a bad slot is refused before any request
  account = cleanAccount(account);
  if (typeof fingerprint !== 'string') throw refuse(422, 'bad_input', 'A device request needs the account\'s fingerprint (DSJ- and 24 characters) from the invite.', 'Put joinCode(store) from the inviting device in the invite, beside the account id, and pass it as fingerprint.');
  const want = normalizeCode(fingerprint);
  if (typeof label !== 'string' || !Array.isArray(grants) || grants.some(g => typeof g !== 'string'))
    throw refuse(422, 'bad_input', 'A device request needs a label as text and grants as a list of grant ids.', 'Pass label: \'Pixel 8, Chrome\' and grants: the invite\'s grant ids.');
  if (typeof indexedDB === 'undefined') throw refuse(422, 'no_device_store', 'This browser gives this page no IndexedDB, so no device key can be kept.', 'Join this device with the password and the Secret Key instead.');
  let copy;
  try { copy = await ks.req('GET', docUrl(ks, personKey(account))); } catch (e) {
    if (missingItem(e)) throw refuse(404, 'no_account', 'This store has no account with that id.', 'Check the account id in the invite or the kit.');
    throw e;
  }
  if (held(store)?.v2 || await hasRing(ks, account)) throw usePairing('requestDevice');
  const accountPub = await importPub(copy.body?.clear?.pub, personKey(account));
  // Before the device key and before any write: a key the store serves in place of the account's is refused here.
  if (await fingerprintOf(copy.body.clear.pub) !== want) {
    if (await liveRing(ks, account)) throw usePairing('requestDevice', 'The account key is not the one in the invite. Either the account replaced its keys since, or the store serves a key of its own. Check on a phone that is in, and check the store. If the keys were replaced, show a pairing code there with startPairing, and scan it here.');   // the ring's name is the store's word only, so this names both
    throw refuse(502, 'pub_mismatch', 'The store serves an account key whose fingerprint is not the one in the invite. Nothing was written.', 'Do not join this device. The store may be serving a key of its own. Check the invite with the other device, and check the store.');
  }
  let device = await deviceKeyFor(ks, account), version = 0;
  for (let tries = 0; tries < 4; tries++) {
    const key = deviceKey_(account, device.id), at = __test.now(), there = e => Object.assign(new Error('there'), { there: true, current: e?.current });
    const { wrappingKey, epk } = await wrapCollectionKey(accountPub, account, DEVICE, device.id);
    try {
      await create(ks, key, requestSeal(wrappingKey, account), { v: 1, pub: device.pub, label, grants, at, epk }, there, version);
      const request = { version: version + 1, at, label, grants: [...grants] };
      await idb('readwrite', os => os.put({ ...device, request }, devkeyName(ks)));
      device = { ...device, request };
      return { id: device.id, code: await deviceCode(device.pub) };
    } catch (e) {
      if (!e?.there) throw e;
      const current = e.current;
      if (current?.deleted) { device = await deviceKeyFor(ks, account, { fresh: true }); version = 0; continue; }   // removed: a new id
      if (!current || !Number.isInteger(current.version)) { version = 0; continue; }   // raced with a delete or a create: read again
      let approved = true;
      try { await ks.req('GET', docUrl(ks, sealKey(account, device.id))); } catch (err) { if (!missingItem(err)) throw err; approved = false; }
      const mine = device.request;
      if (approved || (mine && mine.version === current.version && live(mine.at) && mine.label === label && sameList(mine.grants, grants)))
        return { id: device.id, code: await deviceCode(device.pub) };
      version = current.version;
    }
  }
  throw refuse(409, 'conflict', 'The device request changed on the store while it was written. Nothing was lost. Try again.', 'Try again.');
}

// The approving side (unlocked): this account's requests that have no seal and are less than 15 minutes old. A request whose body does
// not open is skipped. `conflict` marks a request that shares a grant id with another listed request: neither can be approved.
// `version` is the request's version: the page passes it to approveDevice with the code, so the seal goes only to the request compared.
export async function pendingDevices(store) {
  const me = needV1(store, 'pendingDevices');
  await needInForce(me);
  const all = await requestsOf(me), out = [];
  for (const r of all) if (!r.sealed && live(r.at)) out.push({ id: r.id, label: r.label, code: await deviceCode(r.pub), at: r.at, grants: r.grants, version: r.version, conflict: conflicts(all, r) });
  return out;
}
// Every request of this account that opens, with `sealed` when it has a seal.
async function requestsOf(me) {
  const { ks } = me.ring, { account } = me, out = [];
  const sealed = await liveKeys(ks, sealKey(account, ''), DEVICE_ID), requests = await liveKeys(ks, deviceKey_(account, ''), DEVICE_ID);
  for (const [id, key] of Object.entries(requests)) {
    const r = await requestOf(me, id, key);
    if (r) out.push({ ...r, key, sealed: id in sealed });
  }
  return out;
}
// A request conflicts with any other that names one of its grant ids and is approved or still live. This is advisory (final review I1):
// a device declares its own grant ids, so single use of an invite rests on the store's single-use invite codes.
const conflicts = (all, r) => all.some(o => o.id !== r.id && (o.sealed || live(o.at)) && o.grants.some(g => r.grants.includes(g)));
// One request, opened: { id, version, pub, label, grants, at }. Null when it is gone, or its body does not open or is not in the form
// requestDevice writes.
async function requestOf(me, id, key) {
  const { ks } = me.ring, { account } = me;
  let reply, data;
  try { reply = await ks.req('GET', docUrl(ks, key)); } catch (e) { if (missingItem(e)) return null; throw e; }
  try { data = await openBody(requestSeal(await unwrapCollectionKey(me.privateKey, account, DEVICE, id, reply.body?.clear?.epk), account), 'keyring', key, reply.version, reply.body); } catch (e) {
    if (e?.code === 'seal_failed') return null;
    throw e;
  }
  const { v, pub, label, grants, at } = data;
  if (v !== 1 || typeof pub !== 'string' || typeof label !== 'string' || !Array.isArray(grants) || !grants.every(g => typeof g === 'string')) return null;
  return { id, version: reply.version, pub, label, grants, at };
}

// The seal: the Secret Key (canonical text) sealed to one request's device key, as a wrap is: under wrapCollectionKey(device pub, account,
// '_seal', id), clear `epk`. Body { v: 1, sk, tag, request }: `request` is the version of the request it approved, and the tag (the main
// key's, as on a self wrap) covers it. The seal is the approval mark: the request itself is never written here.
const SEAL = '_seal';
const noRequest = () => refuse(404, 'no_request', 'There is no pending device request with that id, or it is more than 15 minutes old.', 'List the requests again with pendingDevices. If the new device is not there, ask it to ask again.');
const sameInvite = () => refuse(409, 'conflict', 'Another device asked to join with the same invite, so neither request can be approved.', 'Make a new invite for the new device, and ask it to ask again. Approve only a code that matches its screen.');
const requestMoved = () => refuse(409, 'conflict', 'The device request is not the one the person compared: it changed after the list was shown. Nothing was sealed.', 'List the requests again, compare the code with the new device, and approve again.');

// Writes seal/<account>/<id>: `sk` (canonical text) sealed to the device key `pub`, bound to the request version it approves. Create-only;
// with `again` it reads the seal's version first and writes over it. `conflict` is raised when another seal got there first.
async function writeSeal(me, id, pub, request, sk, again, conflict) {
  const { account } = me, { ks } = me.ring, key = sealKey(account, id), devicePub = await importPub(pub, deviceKey_(account, id));
  const { wrappingKey, epk } = await wrapCollectionKey(devicePub, account, SEAL, id);
  const { key: authKey, message } = await wrapTag(me.privateKey, me.publicKey, account, { collection: SEAL, kid: id, epk, raw: sk, request });
  const tag = toBase64(new Uint8Array(await crypto.subtle.sign('HMAC', authKey, message)));
  let sealVersion = 0;
  if (again) try { sealVersion = (await ks.req('GET', docUrl(ks, key))).version; } catch (e) { if (!missingItem(e)) throw e; }
  await create(ks, key, wrapSeal(wrappingKey, account), { v: 1, sk, tag, request, epk }, conflict, sealVersion);
}

// The approving side (unlocked): seals the Secret Key to the request's device key. `code` and `version` are the ones of the pendingDevices
// entry the person compared: a request with another version or device key now is not the one approved, and nothing is written. The
// Secret Key comes from `secretKey` (normalized; the `_sk` copy is written first, create-only, or over the copy with `replace`) or from
// the `_sk` copy. With `replace` an approved request is sealed again (a wrong Secret Key at the first approval). Returns the code.
export async function approveDevice(store, id, { code, version, secretKey, replace = false } = {}) {
  const me = needV1(store, 'approveDevice'), { ring } = me, { ks } = ring, { account } = me;
  if (typeof replace !== 'boolean') throw refuse(422, 'bad_input', 'replace is true or false.', 'Pass replace: true only to seal an approved device again.');
  if (typeof code !== 'string' || !Number.isInteger(version))
    throw refuse(422, 'bad_input', 'approveDevice needs the code and the version of the request the person compared.', 'Pass { code, version } from the pendingDevices entry that the person approved.');
  await needInForce(me);
  if (typeof id !== 'string' || !DEVICE_ID.test(id)) throw noRequest();
  const all = await requestsOf(me), target = all.find(r => r.id === id);
  if (!target || !live(target.at)) throw noRequest();
  if (target.sealed && !replace) throw refuse(409, 'conflict', 'That device is approved already.', 'Nothing to do. To seal it again, after a wrong Secret Key, pass replace: true.');
  if (target.version !== version || await deviceCode(target.pub) !== code) throw requestMoved();   // not the request the person compared
  if (conflicts(all, target)) throw sameInvite();
  let sk;
  if (secretKey !== undefined) {
    sk = secretKeyText(secretKey);   // a malformed key is refused before any write
    await writeSecretKey(ring, me, sk, { replace });
  } else {
    sk = await readSecretKey(ring, me);
    if (sk === null) throw refuse(404, 'no_secret_key', 'This account has no Secret Key copy on the store yet, so this device cannot approve without it.', 'Ask the person once for the Secret Key from the emergency kit, and pass it as secretKey. The copy is then kept on the store.');
    sk = secretKeyText(sk);
  }
  // Read again just before the seal: a request rewritten since it was shown is another request, and the person has not approved it.
  const again = await requestOf(me, id, target.key);
  if (!again || again.version !== version || again.pub !== target.pub || !live(again.at)) throw requestMoved();
  await writeSeal(me, id, target.pub, target.version, sk, target.sealed, requestMoved);
  return { code: await deviceCode(target.pub) };
}

// The devices of this account (unlocked): every request that opens, listed or not, however old. `approved` when its seal exists, `current` for
// this device's own. `code` and `version` are pendingDevices's: a page passes them to approveDevice(id, { code, version, secretKey, replace: true }).
// On v2 they are the ring's records, `approved` when the seal is there too, with no code and no version: approveDevice does not take them.
// `joined: false` marks a device from before rekey that has not unlocked with the new keys: it has no date, and is not approved. Its id and
// label can come from data that a thief wrote.
export async function devices(store) {
  const me = needHeld(store), { ks } = me.ring, mine = await ownDevkey(ks), out = [];
  await needInForce(me);
  if (me.v2) {
    const { data } = await ownRing(me), sealed = await liveKeys(ks, sealKey(me.account, ''), DEVICE_ID);
    return data.devices.map(({ id, label, at, joined }) => ({ id, label, at, approved: joined !== false && Object.hasOwn(sealed, id), current: id === mine?.id, ...(joined === false ? { joined } : {}) }));
  }
  for (const r of await requestsOf(me)) out.push({ id: r.id, label: r.label, at: r.at, approved: r.sealed, current: r.id === mine?.id, code: await deviceCode(r.pub), version: r.version });
  return out;
}
const ownDevkey = async ks => {
  if (typeof indexedDB === 'undefined') return null;
  try { const [e] = await idb('readonly', os => os.getAll(IDBKeyRange.bound(devkeyName(ks), devkeyName(ks)))); return e?.kind === 'devkey' && DEVICE_ID.test(e.id ?? '') ? e : null; } catch { return null; }
};

// Removes a device (unlocked): deletes its seal, then its request (tombstones), and returns the grant ids the request named. Those ids are
// what the device declared, not checked: the page revokes from the store's own grant list for that device (`DELETE /grants/{id}` needs an
// admin token). Single use of an invite rests on the store's single-use invite codes. Removing this device's own also deletes its device
// key and kept copy here. On v2 the ring record takes the place of the request, and names no grants.
export async function removeDevice(store, id) {
  const me = needHeld(store), { ks } = me.ring, { account } = me;
  await needInForce(me);
  if (typeof id !== 'string' || !DEVICE_ID.test(id)) throw noDevice();
  const forgetOwn = async () => { if ((await ownDevkey(ks))?.id === id) await idb('readwrite', os => { os.delete(devkeyName(ks)); os.delete(devicePrefix(ks) + account); }); };
  if (me.v2) { await removeFromRing(store, me, id, forgetOwn); return { grants: [] }; }
  const target = (await requestsOf(me)).find(r => r.id === id);
  if (!target) throw noDevice();
  const gone = e => { if (!missingItem(e)) throw e; };
  // The seal first: a device that is half removed must not keep the Secret Key it was given.
  try { await ks.req('DELETE', docUrl(ks, sealKey(account, id))); } catch (e) { gone(e); }
  try { await ks.req('DELETE', docUrl(ks, target.key), { headers: { 'If-Version': String(target.version) } }); } catch (e) { gone(e); }
  await forgetOwn();
  return { grants: target.grants ?? [] };
}
// The seal, then the ring record, then the seal once more: a finishPairing that read the ring before the change can have written one since (one that reads
// it later refuses). That delete can fail with the record gone already, so a seal with no record is also something to remove.
async function removeFromRing(store, me, id, forgetOwn) {
  const { account, ring: { ks } } = me, key = sealKey(account, id), listed = async () => (await ownRing(me)).data.devices.some(d => d.id === id);
  const sealVersion = async () => { try { return (await ks.req('GET', docUrl(ks, key))).version; } catch (e) { if (!missingItem(e)) throw e; return null; } };
  // Two accounts of one phone share its device id. With no record, the device key and the kept copy go only if they are this account's.
  const own = await ownDevkey(ks), there = await listed(), mine = own?.id === id && own.account === account;
  if (there) {
    try { await ks.req('DELETE', docUrl(ks, key)); } catch (e) { if (!missingItem(e)) throw e; }
    await editRing(store, me, data => (data.devices.some(d => d.id === id) ? { ...data, devices: data.devices.filter(d => d.id !== id) } : null));
  } else if (!mine && await sealVersion() === null) throw noDevice();   // this device: an earlier try can have lost the reply of its ring change
  try {
    // The version before the ring: a device that was approved again has its record by then, or writes a newer seal, and keeps it.
    const version = await sealVersion();
    if (version !== null && !await listed()) await deleteAt({ ks, key, version });
  } finally { if (there || mine) await forgetOwn(); }
}
const noDevice = () => refuse(404, 'no_request', 'This account has no device with that id.', 'List the devices again with devices.');

// At the end of a password or device unlock: a device with no device key, or none that asked yet, lists itself. Its own request, then a
// seal of the account's own Secret Key copy to its own device key, so that its next unlock asks only for the password. A device that already
// asked (even one removed since) is left as it is. The caller catches everything: this never fails an unlock.
async function listSelf(store, ui, stale) {
  const me = held(store);
  if (!me || typeof indexedDB === 'undefined') return;
  if (me.v2) return listInRing(store, me, ui, stale);
  const { ring, account } = me, own = await ownDevkey(ring.ks);
  if (own?.request || own?.listed) return;
  const sk = await readSecretKey(ring, me);
  if (sk === null) return;   // nothing to seal: the device lists itself at an unlock that finds the copy
  const label = labelFrom(ui);
  const fingerprint = await fingerprintOf(await pubText(me.publicKey));   // this device holds the main key, so its own key is the anchor
  const { id } = await requestDevice(store, { account, fingerprint, label });
  const entry = await ownDevkey(ring.ks);
  if (entry?.id !== id || !Number.isInteger(entry.request?.version)) return;
  await writeSeal(me, id, entry.pub, entry.request.version, secretKeyText(sk), false, () => Object.assign(new Error('there'), { there: true }));
}

const labelFrom = ui => { const label = ui?.deviceLabel?.(); return typeof label === 'string' ? label : ''; };

// listSelf for a v2 account: a record in the ring, then the Secret Key sealed under this device's own AES-GCM key. Nothing is under P-256,
// so there is no request. The record goes first: a stop between the two leaves a listed device with no seal, never a seal that no list
// shows. `listed` in the devkey entry says that both are done, for this account and generation, so a device removed since stays removed.
// The mark also stops a store that serves such a device a seal that does not open: no record in the ring, so nothing is written.
// A device key that another account uses is left alone, as on v1.
const deviceSeal = (kek, account) => ({ key: kek, kid: 'dev', vault: account, clear: [], writer: account });
const listedMark = async ({ account, v2: { gen } }) => base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', enc(`ds-listed-v2:${account}:${gen}`))));   // a hash: no gen in IndexedDB
async function listInRing(store, me, ui, stale) {
  const { account, ring: { ks } } = me, own = await ownDevkey(ks), mark = await listedMark(me);
  if (own && own.account !== account && (own.request || own.listed)) return;
  if (own?.listed === mark && !stale) return;
  const { id, kek } = await deviceKekFor(ks, account), label = labelFrom(ui);
  const live = await liveCopy(me);
  let sk, removed;
  await editRing(store, me, data => {
    const there = data.devices.find(d => d.id === id);
    sk = secretFor(me, data, live); removed = !there && own?.listed === mark;
    if (removed || (there && there.joined !== false)) return null;   // one from before rekey is written anew: it has the new keys now
    return { ...data, devices: [...data.devices.filter(d => d.id !== id), { id, label, at: __test.now() }] };
  });
  if (removed || sk === null) return;   // no Secret Key for the live copy: an unlock with typed secrets adds it, and a later one makes the seal
  await sealForDevice(me, { id, kek }, sk);
}
// The Secret Key under this device's own key, over a seal that is there, and then the mark. The caller knows that the ring lists the device.
async function sealForDevice(me, { id, kek }, sk) {
  const { account, ring: { ks } } = me, key = sealKey(account, id), mark = await listedMark(me);
  let version = 0;
  try { ({ version } = await ks.req('GET', docUrl(ks, key))); } catch (e) { if (!missingItem(e)) throw e; }
  await writeOver(ks, key, deviceSeal(kek, account), { v: 2, sk }, version, () => refuse(409, 'conflict', 'The seal of this device changed at the same time.', 'Unlock again.'));
  await changeDevkey(ks, id, now => ({ ...now, listed: mark }));
}
// Changes the devkey entry while it is that of `id`. In one transaction, so that it does not bring back one that forgetDevice deleted.
const changeDevkey = (ks, id, change) => idb('readwrite', os => {
  const found = os.get(devkeyName(ks));
  found.onsuccess = () => { if (found.result?.id === id) os.put(change(found.result), devkeyName(ks)); };
});
// The devkey entry with its `kek`, a non-extractable AES-GCM key, made if the entry has none (a device that was v1 before). It is read
// back after the write: of two tabs that make one at once, both then use the one that was kept.
async function deviceKekFor(ks, account) {
  const entry = await deviceKeyFor(ks, account);
  if (isKek(entry.kek, 'encrypt')) return entry;
  const kek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, aes);
  await changeDevkey(ks, entry.id, now => ({ ...now, kek: isKek(now.kek, 'encrypt') ? now.kek : kek }));
  const kept = await ownDevkey(ks);
  if (!isKek(kept?.kek, 'encrypt')) throw refuse(422, 'no_device_store', 'This browser did not keep the device key.', 'Keep asking for the password and the Secret Key on this device.');
  return kept;
}

// unlock's step (2): this device's seal, opened with its device key. Null when this device has no device key, or no seal for the account
// it asked for (`wanted`, else the one its device key last asked for). { failed: true } when a seal is there and does not open, or was
// made for another write of the request than this device's latest: unlock then asks for both secrets, and deletes nothing.
async function openSeal(ks, wanted) {
  if (typeof indexedDB === 'undefined') return null;
  let entry;
  try { [entry] = await idb('readonly', os => os.getAll(IDBKeyRange.bound(devkeyName(ks), devkeyName(ks)))); } catch { return null; }
  if (entry?.kind !== 'devkey' || !DEVICE_ID.test(entry.id ?? '') || !entry.privateKey || typeof entry.account !== 'string') return null;
  const asked = Number.isInteger(entry.request?.version), kek = isKek(entry.kek, 'decrypt') ? entry.kek : null;
  if (!asked && !kek) return null;
  if (wanted && wanted !== entry.account) return null;   // the request this device key recorded is another account's
  const { account, id } = entry, key = sealKey(account, id);
  let reply;
  try { reply = await ks.req('GET', docUrl(ks, key)); } catch (e) { if (missingItem(e)) return null; throw e; }
  try {
    if (reply.body?.sealed?.kid === 'dev') {   // v2: only this device's own key makes or opens it, so it needs no tag
      if (!kek) return { failed: true };
      const { v, sk } = await openBody(deviceSeal(kek, account), 'keyring', key, reply.version, reply.body);
      return v === 2 && secretKeyText(sk) === sk ? { account, id, sk, own: true } : { failed: true };
    }
    if (!asked) return { failed: true };
    const epk = reply.body?.clear?.epk;
    const data = await openBody(wrapSeal(await unwrapCollectionKey(entry.privateKey, account, SEAL, id, epk), account), 'keyring', key, reply.version, reply.body);
    if (data.v !== 1 || typeof data.tag !== 'string' || typeof data.sk !== 'string' || secretKeyText(data.sk) !== data.sk || data.request !== entry.request.version) return { failed: true };
    return { account, id, epk, sk: data.sk, tag: data.tag, request: data.request };
  } catch { return { failed: true }; }
}
// unlock's step (2), once the person answered: the password from the answer and the Secret Key from the seal open the store copy. Then,
// with the main key, the seal's tag and the C1 pub check, both before the Store gets any key. A failed tag is the store's doing.
async function approvedUnlock(ring, seal, asked, { collections, plain }) {
  const { ks } = ring;
  const { account } = checkInput(asked?.account ?? seal.account, asked?.password, seal.sk);   // the answer's Secret Key, if any, is not read
  if (account !== seal.account) throw refuse(422, 'bad_input', 'This device was approved for another account.', 'Unlock the account this device asked to join. For another account, ask for its password and Secret Key with a new request.');
  // The Secret Key was not typed here, so this refusal says so. unlock catches it (`approved`) and asks for both secrets.
  const failed = () => Object.assign(refuse(401, 'wrong_secret', 'The store copy did not open with the password and the Secret Key this device was approved with.', 'Ask for the password and the Secret Key from the kit. If the kit\'s Secret Key works, approve this device again with it (replace: true).'), { approved: true });
  const { privateKey, vault, v2 } = await openPersonCopy(ks, account, asked.password, seal.sk, { wrong: failed });
  const publicKey = await publicOf(privateKey);
  let genuine = seal.own === true;
  if (!genuine) {
    const { key: authKey, message } = await wrapTag(privateKey, publicKey, account, { collection: SEAL, kid: seal.id, epk: seal.epk, raw: seal.sk, request: seal.request });
    try { genuine = await crypto.subtle.verify('HMAC', authKey, fromBase64(seal.tag), message); } catch { /* bad base64 is a bad tag */ }
  }
  if (!genuine) throw storeMade(`keyring/${sealKey(account, seal.id)}`, 'the seal has no valid tag from the person\'s key, so the store may have made it');
  await checkDevice(ks, { account, privateKey, publicKey });   // C1: the main key is the one the account published
  return openKeyring(ring, { account, privateKey, publicKey, vault, v2, collections, plain, method: 'approved' });
}

// --- Pairing by QR (spec 2026-12-21-rekey-and-pairing §7): how a device joins a v2 account, and a member its household. The phone that is in shows a link
// that holds a secret `s`. The new phone writes a request at pair/<account>/<id>. A person compares a short code. The phone that is in answers at
// pairok/<account>/<id> with the Secret Key, or with the roster key for a member. The key of each document mixes P-256 ECDH with `s`, so neither the store with a private key, nor a photograph of the code, opens one.
// `id` is the pairing's own: the ring lists the device under its device id. `s` is kept with the kind that the code was shown for, and a request of the other
// kind counts for nothing: a member's code never gives away the Secret Key. For a member, `account` is always that of the phone that shows. ---
const PAIR = '_pair', PAIR_LIFE = 15 * 60 * 1000;
const requestKey = (account, id) => `pair/${account}/${id}`, answerKey = (account, id) => `pairok/${account}/${id}`;
// `from` and `to` are public keys as text: the ephemeral key and the account's for a request, the account's and the new phone's for an answer.
// The answer has no ephemeral key, and needs no tag. Only the main key or the new phone's own key gives its seal, and both need `s`. So for the new
// phone a seal that opens is proof of the main key, and the phone that wrote it can open it again.
async function pairSeal(purpose, privateKey, publicKey, s, { account, id, from, to }) {
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
  return { key: await mixedKey(bits, s, { purpose, account, collection: PAIR, kid: id, from, to }, 'seal'), kid: 'mix', vault: account, clear: purpose === 'pair-request' ? ['epk'] : [], writer: account };
}
const sweepOld = () => sweepSecrets(__test.now()).catch(() => { /* the next call sweeps */ });
const pairExpired = () => refuse(410, 'pair_expired', 'This pairing code is too old, or it was used already.', 'Make a new code on the phone that is in, and scan it.');
const pairMismatch = () => refuse(502, 'pub_mismatch', 'The store serves an account key whose fingerprint is not the one in the pairing link. Nothing was written.', 'If the keys of the account were replaced since, make a new code and scan it. If not, do not join: the store may be serving a key of its own.');
const linkRollback = (what, got, named) => refuse(502, 'rollback', `keyring/${what}: the store returned version ${got}, and this pairing names ${named}`, 'The store may be giving an older copy. Do not trust this reply. Make a new code on the phone that is in, and tell the person if this happens again.');
function needPairing(store, what, hint = 'For this account, a device joins with requestDevice and approveDevice, and a member with joinCode and grant.') {
  const me = needHeld(store);
  if (!me.v2) throw refuse(422, 'bad_input', `${what} needs an account that keeps its keys in a ring, and this one has the older form.`, hint);
  needUnreplaced(me);
  return me;
}
// The live person copy, for a call that hands out what is in force. A tab with replaced keys must not.
async function presentCopy(me) {
  const live = await liveCopy(me);
  if (live.pub !== await pubText(me.publicKey)) throw me.past?.includes(live.pub) ? oldKeysBack(me.account) : lockFor(me);   // as checkKeys
  return live;
}
const needSecret = sk => { if (sk === null) throw refuse(404, 'no_secret_key', 'The ring of this account names no Secret Key for the present store copy, so no device can be let in from here.', 'Unlock once with the password and the Secret Key on this device (accept: [] asks for both), then make a new code.'); return sk; };

// The phone that is in (unlocked). Gives the link to show as a QR code, good for 15 minutes and one use, for a new phone of this account (kind 'device') or
// for another person (kind 'member'). `invite` is the page's own text (what lets the
// new phone into the store), or empty. This phone keeps `s` until then, so it is the one that approves.
export async function startPairing(store, { appUrl, invite = '', kind } = {}) {
  const me = needPairing(store, 'startPairing', kind === 'member' ? 'An account of the older form runs rekey first. Then call startPairing again, and the new member scans the code.' : undefined), { account, ring: { ks } } = me;
  if (kind !== 'device' && kind !== 'member') throw refuse(422, 'bad_input', 'startPairing lets in a device of this account, or a member of the household.', 'Pass kind: \'device\' or kind: \'member\'.');
  await sweepOld();
  const live = await presentCopy(me), found = await ownRing(me);   // the copy before the ring (see liveCopy)
  const sk = secretFor(me, found.data, live);
  if (kind === 'device') needSecret(sk);
  const id = base64url(crypto.getRandomValues(new Uint8Array(16))), secret = crypto.getRandomValues(new Uint8Array(32)), until = __test.now() + PAIR_LIFE;
  const link = makeLink(appUrl, { invite, host: hostOf(ks), account, fingerprint: await fingerprintOf(live.pub), kind, floors: { person: live.version, ring: found.version }, id, secret, until });
  await keepSecret(id, secret, until, kind);
  return { link, id, until };
}

// What the new phone remembers of its pairing, one per keys space, beside its device key: { id, account, fingerprint, kind, floors, until, label, device,
// request, version }. `request` is the copyId of the request that it wrote, and `version` that request's version. It holds no secret: `s` is in keepSecret only.
// `done` says that the Secret Key is under this device's own seal, so nothing of the pairing is needed any more. A member's has `member`, her account, and no `device`.
const pairingName = ks => `pairing|${ks.base}|${ks.ns}`;
async function pairingOf(ks) {
  if (typeof indexedDB === 'undefined') return null;
  return await idb('readonly', os => os.get(pairingName(ks))) ?? null;
}
// The account key in a person copy that the store serves, if it is the one that the link names.
async function linkedPub(found, fingerprint) {
  let publicKey = null;
  try { publicKey = await crypto.subtle.importKey('raw', fromBase64(found.body.clear.pub), ECDH, true, []); } catch { /* no key is not the key */ }
  if (!publicKey || await fingerprintOf(await pubText(publicKey)) !== fingerprint) throw pairMismatch();
  return publicKey;
}
// The new phone has one pairing for each keys space, so joinPairing and finishPairing take turns, in every tab. A browser with no Web Locks takes turns in
// the page only. `run` must not call either of them, and must not wait for work that can go on in the background.
const pairTurns_ = new Map();
function inPairing(ks, run) {
  const name = `ds-pairing:${ks.base}:${ks.ns}`;
  if (globalThis.navigator?.locks) return navigator.locks.request(name, () => run());
  const turn = (pairTurns_.get(name) ?? Promise.resolve()).then(() => run(), () => run());
  pairTurns_.set(name, turn);
  return turn;
}
// The new phone (locked or not). Writes the request, and gives the code that the person compares. The page takes the link out of the address bar first.
// The same phone may call it again with the same link. A link that another phone used is pair_expired, and leaves this phone as it was.
// A member's own account must be unlocked, and in no other household: it asks with its own main key.
export async function joinPairing(store, link, { label = '', keys } = {}) {
  const ks = held(store)?.ring.ks ?? ringOf(store, keys).ks;
  return inPairing(ks, () => joinInTurn(store, ks, link, label));
}
const otherHousehold = () => refuse(409, 'conflict', 'This account is in another household already. Nothing was changed.', 'An account is in one household. Join this one with another account.');
function needMember(store) {
  const me = needHeld(store);
  if (!me.v2) throw refuse(422, 'bad_input', 'Only an account that keeps its keys in a ring can join a household by a pairing code, and this one has the older form.', 'Run rekey for this account first, then scan the code again.');
  needUnreplaced(me);
  return me;
}
// In no household, or in one with the account that shows the code, under any key: then this phone has joined before, or that account ran rekey since. Also in one that
// was replaced, apart, and alone: two members who both started the household again meet here, and nobody is left behind. A roster that is hidden or spoiled names nobody
// to leave. finishPairing checks that it is the same household, and asks this again: a member can have come in meanwhile.
async function needFree(me, account, data) {
  if (account === me.account) throw refuse(422, 'bad_input', 'This pairing code is for another person, and this account made it.', 'For a new phone of this account, make a code with kind: \'device\'.');
  data ??= (await ownRing(me)).data;
  const { roster } = data;
  needOneVault(me, data);   // finishPairing says the same, but by then the household lists this account, and no call removes a member
  if (!roster || roster.gen === null || roster.replaced) return;
  if (!roster.from && !roster.written) return;   // a restart whose roster is not on the store yet: nobody can have come in
  let house;
  try { house = await houseNow(me, roster); } catch (e) { if (!isStuck(e)) throw e; return; }
  if (house && !house.members.some(m => m.account !== me.account)) return;
  if (!house || (!markOf(me, house) && !house.members.some(m => m.account === account))) throw otherHousehold();
}
async function joinInTurn(store, ks, link, label) {
  const { host, account: named, fingerprint, kind, floors, id, secret, until } = readLink(link, __test.now());
  if (typeof label !== 'string') throw refuse(422, 'bad_input', 'A pairing needs a label as text.', 'Pass label: \'Pixel 8, Chrome\'.');
  if (host !== hostOf(ks)) throw refuse(422, 'bad_input', 'This pairing link is for another store.', 'Read the link with readLink, and connect to its host before joinPairing.');
  if (!DEVICE_ID.test(id)) throw refuse(422, 'bad_input', 'This pairing link is of a form that this version cannot use.', 'Make a new code on the phone that is in.');
  const account = cleanAccount(named), key = requestKey(account, id), me = kind === 'member' ? needMember(store) : null, myPub = me && await pubText(me.publicKey);
  if (me) { await needInForce(me); await needFree(me, account); }
  await sweepOld();
  const before = await pairingOf(ks), own = me ? null : await ownDevkey(ks);
  if (before?.id === id && before.account === account && before.kind === kind && (me ? before.member === me.account : before.device === own?.id)) {
    let there = null;
    try { there = await ks.req('GET', docUrl(ks, key)); } catch (e) { if (!missingItem(e)) throw e; }
    if (there) {
      if (await copyId(there.body) !== before.request) throw pairExpired();
      return { id, code: await pairCode(myPub ?? own.pub) };
    }   // else it did not land, or it was deleted after its use: the create below tells
  }
  const accountPub = await linkedPub(await getStoreCopy(ks, account), fingerprint);
  await keepSecret(id, secret, until + PAIR_LIFE, kind);   // an approval in the last minute can still be used
  const device = me ? null : await deviceKeyFor(ks, account), pub = myPub ?? device.pub, ephemeral = await crypto.subtle.generateKey(ECDH, false, ['deriveBits']), epk = await pubText(ephemeral.publicKey);
  const seal = await pairSeal('pair-request', ephemeral.privateKey, accountPub, secret, { account, id, from: epk, to: await pubText(accountPub) });
  const envelope = await sealBody(seal, 'keyring', key, 1, [], { v: 1, kind, ...(me ? { account: me.account } : { device: device.id }), pub, label, at: __test.now(), epk });
  // Before the request: this phone cannot open it, so only this tells its own from another phone's after a lost reply.
  const state = { id, account, fingerprint, kind, floors, until, label, ...(me ? { member: me.account } : { device: device.id }), request: await copyId(envelope), version: 1 };
  await idb('readwrite', os => os.put(state, pairingName(ks)));
  const used = new Error('used');
  try { await putSealed(ks, key, envelope, () => used, 0); } catch (e) {
    if (e !== used) throw e;
    // Undo what this call wrote, if it is still there. A failure here must not hide why the link was refused.
    const mine = before?.id === id ? null : before;
    try {
      if ((await pairingOf(ks))?.request === state.request) {
        await idb('readwrite', os => { if (mine) os.put(mine, pairingName(ks)); else os.delete(pairingName(ks)); if (own) os.put(own, devkeyName(ks)); else if (!me) os.delete(devkeyName(ks)); });
        await dropSecret(id);
      }
    } catch { /* what stays is swept, or the next pairing writes over it */ }
    throw pairExpired();
  }
  if (before && before.id !== id) await dropSecret(before.id).catch(() => { /* swept later */ });
  return { id, code: await pairCode(pub) };
}

// One request, opened with the secret `s` that this phone kept for its id: { id, version, kind, device or account, pub, publicKey, label, s }. Null when this
// phone keeps no secret for it, it is gone, it is of another kind than the code was shown for, or it does not open or is not in the form that joinPairing
// writes. Anybody can write junk there, so that is no failure.
async function pairRequest({ account, privateKey, publicKey: main, ring: { ks } }, id) {
  const key = requestKey(account, id), kept = await openKept(id, __test.now()), s = kept?.secret;
  if (!s) return null;
  let reply;
  try { reply = await ks.req('GET', docUrl(ks, key)); } catch (e) { if (missingItem(e)) return null; throw e; }
  try {
    const epk = reply.body.clear.epk, seal = await pairSeal('pair-request', privateKey, await importPub(epk, key), s, { account, id, from: epk, to: await pubText(main) });
    const { v, kind, device, account: member, pub, label, at } = await openBody(seal, 'keyring', key, reply.version, reply.body), publicKey = await importPub(pub, key);
    // `pub` in one spelling only: it is a name in the answer's key, and both phones must write the same.
    const who = kind === 'member' ? cleanAccount(member) === member : typeof device === 'string' && DEVICE_ID.test(device);
    if (v !== 1 || kind !== kept.kind || !who || typeof label !== 'string' || !Number.isFinite(at) || await pubText(publicKey) !== pub) return null;
    return { id, version: reply.version, kind, device, account: member, pub, publicKey, label, s };
  } catch { return null; }
}
// The requests that this phone can approve: made with a link that it shows now. `code` is what the new phone shows too, and approvePairing takes `code` and `version`.
// One of kind 'member' also has `account`, `listed`, `newKey` and `everywhere`. `listed` is null for an account that is not in the household, else what the roster lists for it, each as
// { name, app, collection }: `app` is the namespace of that app, or its slot when this account does not have the app, and null in no group. `newKey` says that the roster has
// another key for it. Show all three to the person. Any member can have written the listing. And `newKey: false` is no proof when the keys of the household were just
// replaced: a thief with the old roster key can have written his own key there. The person must know whose phone it is.
// `everywhere` says that this account has promised that account every app, for whatever key: the approval ends that, or keeps it. It shows only the promise of this account.
// Another member can have made one too.
export async function pendingPairings(store) {
  const me = needPairing(store, 'pendingPairings'), out = [];
  let data = null, house;
  const place = async ({ account, pub }) => {
    if (!data) { ({ data } = await ownRing(me)); house = await houseNow(me, data.roster); }
    const there = house?.members.find(m => m.account === account);
    return { account, listed: there ? there.collections.map(name => placed(me, data, name)) : null, newKey: Boolean(there) && there.pub !== pub, everywhere: Boolean(data.roster?.shares.some(s => s.account === account)) };
  };
  await needInForce(me);
  await sweepOld();
  for (const id of Object.keys(await liveKeys(me.ring.ks, requestKey(me.account, ''), DEVICE_ID))) {
    const r = await pairRequest(me, id);
    if (r) out.push({ id, kind: r.kind, ...(r.kind === 'member' ? await place(r) : {}), label: r.label, code: await pairCode(r.pub), version: r.version });
  }
  return out;
}
// A name of the roster, for a page: which app, and which collection of it.
function placed({ ring }, data, name) {
  if (!ring.slot) return { name, app: null, collection: name };
  const [slot] = name.split('_'), record = entryOf(data, slotName(slot));
  return { name, app: record ? slotBody(record.all[slot]).ns : slot, collection: name.slice(slot.length + 1) };
}
// The person compared the code, and says yes. Writes the device's record in the ring, then the answer with the Secret Key in force, then drops `s`. After a stop
// it can run again. `code` and `version` are those of the pendingPairings entry. A member needs `collections`, the names to share: the grants and the roster
// take the place of the record, and the answer has the roster key. One who is listed already needs `again` too:
// { account, collections, newKey }, what the person confirmed of the entry. `collections` has the names (`name`) that she keeps, and those not in it are taken off her listing. With
// `again` the other `collections` can be left out. It is member_listed when `again` is missing, or when it is not what the roster says now: list the requests again.
// What this does not stop: a member who has the present roster key can still list herself later, and gets the next new key of that collection.
// And after the keys of the household were replaced, `newKey: false` is no proof (see pendingPairings).
// `everywhere` (in a group) also shares each other app at its next unlock here, also one that `again` leaves out. Each approval of a member decides this again: without
// `everywhere`, an earlier promise of this account to that member ends. The promise of another member does not change.
export async function approvePairing(store, id, { code, version, collections, everywhere = false, again } = {}) {
  const me = needPairing(store, 'approvePairing'), { account, ring: { ks } } = me;
  if (typeof code !== 'string' || !Number.isInteger(version)) throw refuse(422, 'bad_input', 'approvePairing needs the code and the version of the request the person compared.', 'Pass { code, version } from the pendingPairings entry that the person approved.');
  const gone = () => refuse(404, 'no_request', 'There is no pairing request with that id that this phone can open.', 'List the requests again with pendingPairings. If the new phone is not there, make a new code and scan it.');
  const moved = () => refuse(409, 'conflict', 'The pairing request is not the one the person compared. Nothing was sent.', 'List the requests again, compare the code with the new phone, and approve again.');
  if (typeof id !== 'string' || !DEVICE_ID.test(id)) throw gone();
  if (!await openSecret(id, __test.now())) throw pairExpired();
  const live = await presentCopy(me), seen = await pairRequest(me, id);
  if (!seen) throw gone();
  if (seen.version !== version || await pairCode(seen.pub) !== code) throw moved();
  // Read again just before the writes: one that was written over since is another request.
  const request = await pairRequest(me, id);
  if (request?.version !== version || request.pub !== seen.pub) throw moved();
  let gives;   // `ring` or `n` is the version that lists the new phone: of the ring, or of the roster
  if (request.kind === 'member') {
    const { data: { roster: { vault, gen, key } }, house, given } = await letIn(store, me, request, collections, everywhere, again);
    gives = { roster: { vault, gen, key }, n: house.n, given };
  } else {
    let sk;
    const { version: ring } = await editRing(store, me, data => {
      sk = needSecret(secretFor(me, data, live));
      if (data.devices.some(d => d.id === request.device && d.joined !== false)) return null;
      return { ...data, devices: [...data.devices.filter(d => d.id !== request.device), { id: request.device, label: request.label, at: __test.now() }] };
    });
    gives = { sk, ring };
  }
  const key = answerKey(account, id), answer = { v: 1, kind: request.kind, ...gives, request: version }, there = new Error('there');
  const seal = await pairSeal('pair-answer', me.privateKey, request.publicKey, request.s, { account, id, from: await pubText(me.publicKey), to: request.pub });
  try { await create(ks, key, seal, answer, () => there); } catch (e) {
    if (e !== there) throw e;
    // An earlier try wrote it and got no reply, or it is not this account's answer. `ring`, `n` and `given` can differ: the ring or the roster can have moved since.
    let same = false;
    try { const found = await ks.req('GET', docUrl(ks, key)), was = await openBody(seal, 'keyring', key, found.version, found.body); same = ['v', 'kind', 'sk', 'roster', 'request'].every(n => JSON.stringify(was[n]) === JSON.stringify(answer[n])); } catch (err) { if (err.code !== 'seal_failed' && !missingItem(err)) throw err; }
    if (!same) throw refuse(409, 'conflict', 'Another answer to this pairing request is on the store. This phone did not send one.', 'Make a new code, and scan it on the new phone.');
  }
  await dropSecret(id);
  return { code };
}
// Takes the person of an approved request into the household. Each refusal comes before any write. The published key must be the one that asked.
async function letIn(store, me, { id, version, account, pub }, collections, everywhere, again) {
  if (collections !== undefined) needRaws(me, collections);
  needGroup(me.ring, everywhere);
  let served = null;
  if (account !== me.account) try { served = (await getStoreCopy(me.ring.ks, account)).body?.clear?.pub; } catch (e) { if (e.code !== 'no_account') throw e; }
  if (served !== pub) throw mismatch('The key of the new phone is not the one that its account has on the store. Nothing was shared.');
  const begun = (await openKept(id, __test.now()))?.begun === version;
  return inHouse(store, me, () => giveMember(me, { account, pub, names: collections, everywhere, again, begun, begin: () => markBegun(id, version) }));
}
// The new phone, after the approval. The person types only the password. It opens the answer, then the person copy, and seals the Secret Key under this device's own
// key, so that a later unlock asks for the password alone. Then the Store gets its keys, and what the pairing left is deleted. A failure
// before that leaves the Store locked, and the call can run again. No answer yet is no_grant. `accept` is as for unlock. Only approvePairing lists the
// device: one that the ring does not list was removed since, so it is pair_expired. Of two calls at once the second is no_request: the first finished.
// For a member there is no password: the Store is unlocked already. The result is { account, method: 'member', collections, missing }, with the names of this app that
// were granted and the key ids of each. `missing` names those that were listed for her and that neither phone holds,
// and those that the household has and that she is not listed for now, while her ring still has an older key: ask a member to share them with her. The Store gets the keys of those that `collections` names. For the others the page calls addCollections or unlock.
export async function finishPairing(store, { password, collections, plain = [], keys: keysOption, accept = KINDS } = {}) {
  const ring = ringOf(store, keysOption), { ks, app } = ring, mine = held(store)?.ring ?? ring;
  needKinds(accept);
  const waits = await pairingOf(mine.ks);
  if (!waits) throw noPairing();   // before the password: a member types none
  if (waits.kind === 'member') {
    const got = await inPairing(mine.ks, () => finishMember(store, { collections, plain }));
    __test.finishing = finishRekey(store).catch(() => {});   // the last one to pair again changes the shared keys
    return got;
  }
  typedPassword(password);
  if (app.pinned) app.pinAgrees(Object.keys(collections), plain);
  const result = await inPairing(ks, () => finishInTurn(ring, { password, collections, plain, accept }));
  __test.finishing = finishRekey(store).catch(() => {});   // as after unlock, and with no turn: another call must not wait for it
  return result;
}
async function finishInTurn(ring, { password, collections, plain, accept }) {
  const { ks, app } = ring;
  await sweepOld();
  const state = await pairingOf(ks), own = await ownDevkey(ks);
  if (!state || state.kind !== 'device' || state.device !== own?.id) throw noPairing();
  const { account, id, fingerprint, floors } = state, s = await openSecret(id, __test.now());
  if (!s && !state.done) { await idb('readwrite', os => os.delete(pairingName(ks))); throw pairExpired(); }
  const clean = first => cleanPairing(ks, state, first);
  const removed = refuse(410, 'pair_expired', 'The account does not list this phone, so it cannot finish its pairing.', 'It was removed on another phone, or never approved. Make a new code on the phone that is in, and scan it.');
  const out = async () => { await clean(() => ks.req('DELETE', docUrl(ks, sealKey(account, state.device)))); return removed; };
  const found = await getStoreCopy(ks, account), publicKey = await linkedPub(found, fingerprint), pub = await pubText(publicKey);
  if (found.version < floors.person) throw linkRollback(copyFloor(account), found.version, floors.person);
  let sk, approvedAt = 0;
  if (state.done) {   // no answer any more, but this device's own seal. Only the ring can say that the device was removed, so no seal is deleted here
    const seal = await openSeal(ks, account);
    if (seal?.failed) throw storeMade(`keyring/${sealKey(account, state.device)}`, 'the seal of this device does not open');
    if (!seal) { await clean(() => {}); throw refuse(410, 'pair_expired', 'The store gives no seal for this phone, so it cannot finish its pairing.', 'Try to unlock with the password first. If that asks for the Secret Key, this phone was removed: make a new code on the phone that is in, and scan it.'); }
    ({ sk } = seal);
  } else ({ sk, ring: approvedAt } = await answered(ks, state, own, publicKey, s));
  const wrong = () => refuse(401, 'wrong_secret', 'The store copy did not open with that password and the Secret Key that the other phone sent.', 'Ask the person to type the password again. If it is right, make a new code on the phone that is in, and scan it.');
  const { privateKey, vault, v2, copy } = await openPersonCopy(ks, account, password, sk, { wrong, replaced: keysReplaced, found });
  if (await pubText(await publicOf(privateKey)) !== pub) throw pairMismatch();
  if (!v2) throw storeFormat();
  const me = { account, privateKey, publicKey, ownVault: vault, house: null, ring, v2 }, { version } = await ownRing(me);
  const atLeast = Math.max(floors.ring, approvedAt);   // an older ring would not list the device, and that would read as a removal
  if (version < atLeast) throw linkRollback(ringFloor(account, v2.gen), version, atLeast);
  const listed = data => { if (!data.devices.some(d => d.id === state.device && d.joined !== false)) throw removed; };
  // Another account of this phone can have taken the device key since. It keeps it, and this account then has no seal here.
  const sealed = accept.includes('approved') && (own.account === account || !(own.request || own.listed));
  let result;
  try {
    // The ring names the Secret Key of the live copy. The newest four stay, so password changes that stopped can have pushed it out. It opened the copy, so it is the right one.
    await editRing(app, me, data => { listed(data); return withSecret(data, { sk, copy }); });
    // Only under the device id that was approved. forgetDevice takes no turn, so the key can be gone, or another one, at any point.
    const same = async () => { const now = await ownDevkey(ks); if (now?.id !== state.device) throw noPairing(); return now; };
    if (sealed) {
      const kek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, aes);
      await changeDevkey(ks, state.device, now => ({ ...now, account, kek: isKek(now.kek, 'encrypt') ? now.kek : kek }));
      await sealForDevice(me, await same(), sk);
    }
    await same();
    // Checked again after the seal, on the very ring that gives the keys: a removal before that is seen here, and one after it deletes the seal.
    result = await openKeyring(ring, { account, privateKey, publicKey, vault, v2, collections, plain, method: 'approved', check: listed });
  } catch (e) { throw e === removed ? await out() : e; }
  // `done` comes first: a stop after it can go on from this device's own seal.
  await clean(() => sealed && idb('readwrite', os => os.put({ ...state, floors: { ...floors, ring: atLeast }, done: true }, pairingName(ks))));
  return result;
}
const noPairing = () => refuse(404, 'no_request', 'This phone has no pairing to finish.', 'Scan a pairing code first. If this phone is in already, unlock it with the password.');
// `first`, and then what the pairing left. `s` goes before the documents: one that stays then opens with nothing. No failure in it changes what the call gives.
async function cleanPairing(ks, { account, id }, first = () => {}) {
  const drop = key => () => ks.req('DELETE', docUrl(ks, key));
  for (const step of [first, () => dropSecret(id), drop(requestKey(account, id)), drop(answerKey(account, id)), () => idb('readwrite', os => os.delete(pairingName(ks)))]) try { await step(); } catch { /* see above */ }
}
// The new member, or one who pairs again. The answer gives the roster key, and the roster and the grants everything else. They are all checked before the one write of this
// account's ring. With `s` gone and the household in the ring, an earlier try stopped after that write.
async function finishMember(store, { collections = {}, plain }) {
  const me = needMember(store), { ring } = me, { ks, app } = ring;
  if (app.pinned) app.pinAgrees(Object.keys(collections), plain);
  await needInForce(me);
  await sweepOld();
  const state = await pairingOf(ks), pub = await pubText(me.publicKey);
  if (state?.kind !== 'member' || state.member !== me.account) throw noPairing();
  const { account, id, fingerprint, floors } = state, s = await openSecret(id, __test.now());
  const served = await getStoreCopy(ks, account), publicKey = await linkedPub(served, fingerprint), theirs = await pubText(publicKey);
  if (served.version < floors.person) throw linkRollback(copyFloor(account), served.version, floors.person);
  const { roster, n, given } = s ? await answered(ks, state, { privateKey: me.privateKey, pub }, publicKey, s) : { roster: (await ownRing(me)).data.roster, n: 0 };
  if (!roster || roster.gen === null || (!s && roster.replaced)) { await idb('readwrite', os => os.delete(pairingName(ks))); throw pairExpired(); }
  const got = {}, moves = data => data.roster && data.roster.gen !== roster.gen;
  let missing = [];
  await inTurn(app, async () => {
    // A grant that is still waiting under the old roster can be her one copy of a key. No failure here stops the finish.
    if (moves((await ownRing(me)).data)) try { await houseRing(me, undefined, { lenient: true }); } catch { /* see above */ }
    let read, bad;
    const found = await ownRing(me, async data => {
      const was = data.roster, other = moves(data);
      if (was && was.vault !== roster.vault) throw otherHousehold();   // the same household has the same vault under each roster
      if (other) await needFree(me, account, data);
      if (!was || other || was.replaced) data.roster = { vault: roster.vault, gen: roster.gen, key: roster.key, written: true, shares: was?.shares ?? [] };
      const check = house => {
        const listed = (who, key) => house.members.some(m => m.account === who && m.pub === key && m.paired);
        if (!listed(account, theirs) || !listed(me.account, pub)) throw refuse(502, 'pub_mismatch', 'The roster does not list both phones with their own keys. Nothing was written.', 'Do not join. Make a new code on the phone that is in, and tell the person if this happens again.');
        if (!other) needRoom(me, data, house.members.find(m => m.account === me.account).collections);   // a member keeps an entry of her own, and is told (ownKeys)
      };
      const { house, changed, bad: junk, clashed, opened } = await followRoster(me, data, { check, all: Boolean(given), strict: true, atLeast: n, given, renew: Boolean(other) }), mine = house.members.find(m => m.account === me.account);
      read = house; bad = other ? junk : [];
      if (given && mine.waits) data.roster.missing = mine.collections.filter(name => (!given.includes(name) || clashed.includes(name)) && !holdsNewest(data, house, name));
      if (other) { dropUnnamed(data, house); keepOld(data, house, { gen: roster.gen, account, given, opened }); }
      missing = [...new Set([...(data.roster.missing ?? []), ...Object.keys(house.newest).filter(name => entryOf(data, name)?.shared && !mine.collections.includes(name))])].map(ring.bare).filter(name => name !== null);
      for (const name of mine.collections) { const bare = ring.bare(name); if (bare !== null && !missing.includes(bare) && entryOf(data, name)) got[bare] = Object.keys(data.keys[name].all); }
      await openRing(me, data, usable(data));   // before the write: the ring can give this app its keys
      return !was || other || was.replaced || changed || given && mine.waits ? data : null;
    });
    // What nobody could give her must not stop the page that names it.
    function usable(data) { return Object.fromEntries(Object.entries(collections).filter(([name]) => !missing.includes(name) || entryOf(data, ring.q(name)))); }
    const now = held(store);
    if (now?.v2?.gen === me.v2.gen) await giveKeys(store, now, { ...found, house: read }, usable(found.data), plain);
    // Not before the ring is written. A grant that does not open under the new roster would stop `share` for good.
    for (const d of bad) try { await deleteAt({ ks, ...d }); } catch { /* it only stops a share */ }
    if (read.members.find(m => m.account === me.account).waits) try { await stopWaiting(me); } catch { /* the next unlock says it */ }
  });
  await cleanPairing(ks, state);
  return { account: me.account, method: 'member', collections: got, missing };
}
// A shared entry that the new roster does not name is this account's alone now. Its key was one of the old household, and `due` does not have it: it gets a new one here.
function dropUnnamed(data, house) {
  for (const [name, entry] of Object.entries(data.keys)) if (entry.shared && !isSlot(name) && !Object.hasOwn(house.newest, name)) data.keys[name] = splitOff(entry);
  for (const [name, entry] of Object.entries(data.keys)) if (entry.shared && isSlot(name) && !Object.keys(data.keys).some(n => !isSlot(n) && data.keys[n].shared && slotName(n.split('_')[0]) === name)) { const { shared: _, ...rest } = entry; data.keys[name] = rest; }
}
// After the finish on another roster (R84). The documents of a shared collection stay under the keys that the old household had (`stays`, as after restartHousehold): somebody who has not paired
// yet can read them only there. The members here cannot open one that is under a key that only this account has. `alone` lists those keys: one that this account gave to nobody, or only to the account
// that let it in, which passes on every key that it has, and did not have this one (after a split it took none). Step 8 seals these again, also with no rekey before, and then takes
// `reseal` off. A collection in `due` gets a new key when everybody has paired: it gets no `stays` here, and `alone` waits for that change.
function keepOld(data, house, { gen, account, given, opened }) {
  for (const [name, entry] of Object.entries(data.keys)) {
    if (!entry.shared || isSlot(name)) continue;
    const due = house.due.includes(name);
    if (!due) entry.stays = gen;
    delete entry.alone; delete entry.reseal;   // of the household that she left: `own` says it anew
    noteAlone(entry, due, kid => !opened.has(`${name}.${kid}`) && (entry.own[kid] === null || (entry.own[kid] === account && given?.includes(name))));
  }
}
// Adds the older keys of an entry that are `hers` to its `alone`. Before a full change of the key (`due`) nothing is sealed again for it: that change ends `alone`, and marks the entry (followRoster).
function noteAlone(entry, due, hers) {
  const alone = [...new Set([...(entry.alone ?? []), ...Object.keys(entry.own ?? {}).filter(hers)])].filter(kid => kid !== entry.newest);
  if (alone.length) Object.assign(entry, { alone }, due ? {} : { reseal: true });
}
// The same entry for this account alone, under a new newest key.
const withNewKey = ({ shared: _, stays: _s, alone: _a, reseal: _r, ...entry }) => { const kid = newKid(); return { ...entry, newest: kid, all: { ...entry.all, [kid]: newRaw() }, own: { ...entry.own, [kid]: null } }; };
// The same, when a pairing, a grant or a later rekey (R79) takes a shared collection from the others (R77). Its documents are the others' too, and they do not get the new key. So `split` lists the
// kids that the entry had, but for those that this account gave to nobody, for good: a document under one of these is never sealed again (appDocs). What this account writes from now on is not under one of them.
const splitOff = ({ gave: _, ...entry }) => ({ ...withNewKey(entry), split: [...new Set([...(entry.split ?? []), ...Object.keys(entry.all).filter(kid => entry.own?.[kid] !== null)])] });
// A new member's own keys must leave room for the household's: no private collection under a name that it gives, and none under another vault where an app
// opens both. One vault names the documents of a slot, or of an account with no slots.
const taken = (me, name) => refuse(409, 'conflict', `This account already holds its own keys for ${me.ring.bare(name) ?? name}, so it cannot take the household's. Nothing was changed.`, `Retrying will not help: this account has its own ${me.ring.bare(name) ?? name}. Join the household from an account that has no collections of its own in this app.`);
function needRoom(me, data, names) {
  for (const name of names) {
    const entry = entryOf(data, name), home = slotOfName(me, data, name);
    if ((entry && !entry.shared) || (home?.entry && !home.entry.shared)) throw taken(me, name);
  }
  needOneVault(me, data);
}
function needOneVault(me, data) {   // in no household yet, each collection is in the way
  if (!me.ring.slot) for (const [name, entry] of Object.entries(data.keys)) if (!entry.shared && !name.startsWith('_') && entry.vault !== data.roster?.vault) throw taken(me, name);
}
// The answer: the Secret Key, and the ring version that lists this device. For a member the roster key, and the change of the roster that lists her. The seal's key comes from the account key that the link names, so a store, or somebody with `s`, cannot make one that opens.
async function answered(ks, { account, id, kind, version }, own, publicKey, s) {
  const key = answerKey(account, id);
  let reply;
  try { reply = await ks.req('GET', docUrl(ks, key)); } catch (e) {
    if (missingItem(e)) throw refuse(404, 'no_grant', 'The other phone has not approved this pairing yet.', 'Compare the code on both phones, approve on the phone that is in, then try again.');
    throw e;
  }
  const seal = await pairSeal('pair-answer', own.privateKey, publicKey, s, { account, id, from: await pubText(publicKey), to: own.pub });
  const data = await openBody(seal, 'keyring', key, reply.version, reply.body);
  let good = false;
  const at = kind === 'member' ? data.n : data.ring;
  try { good = data.v === 1 && data.kind === kind && data.request === version && Number.isSafeInteger(at) && at > 0 && (kind === 'member' ? await isRosterKey(data.roster) && Array.isArray(data.given) && data.given.every(name => typeof name === 'string') : secretKeyText(data.sk) === data.sk); } catch { /* no Secret Key */ }
  if (!good) throw storeMade(`keyring/${key}`, 'the answer is not to the request of this phone');
  return data;
}

// A new key for one collection. Its wrap is written first and create-only; only then does the Store seal with it. Older keys stay for reading.
// In a group the keyring names the collection <slot>_<name> (this slot's only), its wrap and grants carry the slot vault, and the lock,
// the kid floor and the roster entries name the qualified collection.
export async function rotate(store, collection) {
  const me = needHeld(store), { ring } = me, { ks } = ring, current = store.seals.get(collection);
  if (!current) throw refuse(422, 'no_keys', `${collection} has no key on this device.`, 'Name a collection that unlock opened, or unlock with this collection in the list.');
  needUnreplaced(me);
  await needInForce(me);
  if (me.v2) return inTurn(store, () => rotateRing(store, collection));
  const qname = ring.q(collection);
  const top = Math.max(0, ...[current.kid, ...Object.keys(current.older ?? {})].map(k => Number(kidRank(k))));
  const kid = `k${top + 1}`, raw = crypto.getRandomValues(new Uint8Array(32));
  const rotated = () => refuse(409, 'conflict', `The keyring already has a key ${collection}.${kid}, so another device may have rotated. Unlock again and retry.`, 'Unlock again to read the new key, then rotate if it is still needed.');
  // In a household: the household-wide lock on this kid first, so two members who rotate at once make one key, not two.
  const house = me.house && await readRoster(ks, me, me.house);
  if (house?.members.some(m => m.account !== me.account && m.collections.includes(qname))) { await presentCopy(me); await needUnmarked(me, house); }
  const slot = ring.slot ? await heldSlot(me) : null;   // before any write: the vault the wrap and the grants name
  if (house) await create(ks, `kid/${house.vault}/${qname}.${kid}`, { key: await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, aes), kid, vault: house.vault, clear: [], writer: me.account }, { v: 1, by: me.account }, rotated);
  await putWrap(ks, me, me.account, qname, kid, raw, rotated, slot ? slot.vault : house?.vault);
  raiseFloor(ks, kidFloor(me.account, qname), top + 1);
  // Into the state that the Store has now, not the one read above. A Store that was unlocked for another account meanwhile stays as it is.
  const keep = () => {
    const now = held(store);
    if (!sameKeyring(now, me)) return false;
    if (now.v2 || isReplaced(ks, me.account)) throw keysReplaced();
    now.raws = { ...now.raws, [collection]: { ...now.raws?.[collection], [kid]: toBase64(raw) } };
    return true;
  };
  keep();
  // Then a grant to every other member whose roster entry lists this collection. A member who never held it gets nothing.
  for (const m of house?.members ?? []) {
    if (m.account === me.account || !m.collections.includes(qname)) continue;
    await putGrant(ks, me, m.account, await importPub(m.pub, rosterKey(house.vault)), qname, kid, toBase64(raw), grantVault(ring, slot, house, grantKey(m.account, qname, kid)));
  }
  const key = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, aes), keys = {};
  if (!keep()) return kid;   // no wait from here to useKeys: a commit of rekey could land in it
  for (const [name, spec] of store.seals) {
    const { vault: _v, writer: _w, ...rest } = spec;
    keys[name] = name === collection ? { ...rest, key, kid, older: { ...(spec.older ?? {}), [spec.kid]: spec.key } } : rest;
  }
  store.useKeys(keys, { vault: current.vault, writer: current.writer, plain: [...store.plainNames] });
  return kid;
}

// More collections for an unlocked account (spec 2026-11-18 §3): a k1 key and its wrap for each named collection that has none. One
// that this Store already holds is skipped. One whose wraps are in the keyring (another tab made them) is opened and used, not made
// again: a 409 on the k1 create means the same. In a group the slot record comes first. Returns the names it made a key for.
export async function addCollections(store, { collections, start = false } = {}) {
  const me = needHeld(store), { ring } = me, { ks, app, q } = ring;
  if (!collections || typeof collections !== 'object' || Array.isArray(collections)) throw refuse(422, 'bad_input', 'Name the collections to add, as an object.', 'Pass { collections: { weeks: { clear: [\'monday\'] } } }, as for unlock.');
  if (typeof start !== 'boolean') throw refuse(422, 'bad_input', 'start is true or false.', 'Pass start: true only when the person chose to start this app for the household. Leave it out otherwise.');
  if (app.pinned) app.pinAgrees(Object.keys(collections), []);   // before any write
  if (me.v2) return inTurn(store, () => addToRing(store, collections, start));
  needUnreplaced(me);
  if (me.house) await presentCopy(me); else await needInForce(me);   // as in share: the new ring would take what it makes here for private (R83)
  // In a household a collection may come as a grant. A member's slot record may too: take it before slotFor, which would make a new vault.
  // The roster read has its floors, and any error propagates: an error is never "no mark".
  const house = me.house && await readRoster(ks, me, me.house);
  if (house) await needNotMine(me, house);
  const mark = house && markOf(me, house);
  if (ring.slot && house && !(await slotOf(ring, me)) && !(await takeSlotGrant(ring, me, house))
    && !start && (mark || house.members.find(m => m.account === me.account)?.everywhere === true))   // a missing field (a roster before 0.11) is false
    // A member promised every app (grant everywhere) waits for the granter's grant of this slot: a record of her own now would fork
    // the slot's vault, and the household's grant could not be taken later. Before any write. `start: true` (the person's explicit
    // choice to start this app for the household) skips only this wait: every other check below still runs.
    // On a replaced roster the grant can be there, and not be taken.
    throw mark ? pairNeeded() : slotPromised(ring.slot, 'run acceptGrants and unlock again');
  const slot = ring.slot ? await slotFor(ring, me, store.seals.size ? me.vault : null) : null;   // before any write: no forked slot vault
  // In a group the documents use the slot vault (after a join-path unlock, held.vault is the person copy's). Alone, the Store's vault.
  const vault = slot ? slot.vault : me.vault, wrapVault = slot ? slot.vault : me.house?.vault;
  const opened = async (name, wraps) => {   // the checks openKeyring makes: the tag, and the one vault
    const texts = {};
    for (const [kid, key] of Object.entries(wraps)) {
      const data = await openWrap(ks, me, key, q(name), kid);
      if (slot ? data.vault !== slot.vault : data.vault !== undefined && data.vault !== vault) throw storeMade('keyring', 'the wraps name more than one vault');
      texts[kid] = data.raw;
    }
    return texts;
  };
  const added = [], keys = {}, raws = {};
  for (const [name, spec] of Object.entries(collections)) {
    if (store.seals.has(name)) continue;
    const wraps = await liveKeys(ks, wrapKey(me.account, q(name), ''), /^k\d+$/);
    let texts = Object.keys(wraps).length ? await opened(name, wraps) : {};
    const late = house ? await joinGrants(ring, me, house, slot, q(name), texts) : [];   // as in openKeyring
    if (!Object.keys(texts).length) {
      if (mark && Object.keys(await liveKeys(ks, grantKey(me.account, q(name), ''), /^k\d+$/)).length) throw pairNeeded();   // not taken: a key of her own would split the collection
      const raw = crypto.getRandomValues(new Uint8Array(32)), there = new Error('there');
      try { await putWrap(ks, me, me.account, q(name), 'k1', raw, () => there, wrapVault); texts = { k1: toBase64(raw) }; added.push(name); } catch (e) {
        if (e !== there) throw e;
        texts = await opened(name, { k1: wrapKey(me.account, q(name), 'k1') });   // another tab made it: use its key
      }
    }
    if (store.seals.has(name)) continue;   // another call added it meanwhile, and can have rotated it: the list read above is then too old
    const [newest, ...rest] = Object.keys(texts).filter(kid => !late.includes(kid)).sort(newestFirst).concat(late), open = kid => crypto.subtle.importKey('raw', fromBase64(texts[kid]), 'AES-GCM', false, aes);
    needAtLeast(ks, kidFloor(me.account, q(name)), Number(kidRank(newest)), `keyring/${kidFloor(me.account, q(name))}`);
    keys[name] = { key: await open(newest), kid: newest, older: Object.fromEntries(await Promise.all(rest.map(async kid => [kid, await open(kid)]))), clear: spec?.clear ?? [] };
    raws[name] = texts;
  }
  for (const [name, k] of Object.entries(keys)) raiseFloor(ks, kidFloor(me.account, q(name)), Number(kidRank(k.kid)));
  // Into the state that the Store has now, not the one read above, with no wait from here to useKeys. A Store that was unlocked for another
  // account meanwhile stays as it is, and so does a collection that another call gave it: that key can be newer.
  const now = held(store);
  if (!sameKeyring(now, me)) return { added };
  for (const name of Object.keys(keys)) if (store.seals.has(name)) { delete keys[name]; delete raws[name]; }
  if (!Object.keys(keys).length) return { added };
  // The keys already in use stay: the merged set, under the same writer and plain list.
  const merged = {};
  for (const [name, spec] of store.seals) { const { vault: _v, writer: _w, ...rest } = spec; merged[name] = rest; }
  const inUse = slot ? vault : now.vault;
  hold(store, { ...now, vault: inUse, raws: { ...now.raws, ...raws } });   // before the Store gets the keys: it refuses if rekey replaced them meanwhile
  store.useKeys({ ...merged, ...keys }, { vault: inUse, writer: store.seals.values().next().value?.writer, plain: [...store.plainNames] });
  return { added };
}

const slotPromised = (slot, then = 'unlock again') => refuse(404, 'no_grant', `The household has promised this account slot ${slot}, and the grant is not there yet.`, `Wait for the other phone: the granter opens this app once, then ${then}. Or pass start: true if the person is starting this app for the household.`);

// Proves the old password and Secret Key by opening the store copy with them, then seals the same data under the new password and the
// same Secret Key. Written with the version of that read, so another device's change in between is a conflict, not an overwrite.
export async function changePassword(store, { oldPassword, password, secretKey }) {
  const me = needHeld(store), { account, ring: { ks } } = me, key = personKey(account);
  const oldKey = await deriveUnlockKey(account, oldPassword, secretKey), newKey = await deriveUnlockKey(account, password, secretKey);
  await needInForce(me);   // the old secrets do not open the copy after a rekey, and the person typed them right
  const found = await ks.req('GET', docUrl(ks, key));
  needAtLeast(ks, copyFloor(account), found.version, `keyring/${key}`);   // an older copy would open with the old password: refuse it
  const data = await openStoreCopy(found, account, oldKey, () => refuse(401, 'wrong_secret', 'The store copy did not open with that old password and Secret Key, so nothing was changed.', 'Ask the person to type the old password and the Secret Key again.'));
  const envelope = await sealBody(storeSeal(newKey, account), 'keyring', key, found.version + 1, [], data);
  const v2 = data.v === 2 ? await rootOf(data) : null;   // from the copy itself: the ring of the keys that it holds
  if (data.v === 2 && !v2) throw storeMade(`keyring/${key}`, 'the store copy names a generation that does not come from its root key');
  needPresent(ks, account, v2);
  if (v2) { const entry = { sk: secretKeyText(secretKey), copy: await copyId(envelope) }; await editRing(store, { ...me, v2 }, ring => withSecret(ring, entry)); }
  try { await ks.req('PUT', docUrl(ks, key), { body: envelope, headers: { 'If-Version': String(found.version) } }); } catch (e) {
    if (e.code === 'conflict') throw refuse(409, 'conflict', 'Another device changed the password first. Nothing was changed. Try again with the new one.', 'Unlock again with the password the other device set, then change it if it is still needed.');
    throw e;
  }
  raiseFloor(ks, copyFloor(account), found.version + 1);
}

// --- The recovery pack (spec 2026-11-24 §3, §5): a second copy of the main key, sealed under a printed recovery code. ---
const copyHead = v2 => (v2 ? { v: 2, root: v2.root, gen: v2.gen } : { v: 1 });   // how a person copy or a recovery copy starts
const recoveryKeyName = account => `person/${account}/recovery`, recoveryFloor = account => `person/${account}/recovery`;
const recoverySeal = (key, account) => ({ key, kid: 'rc', vault: account, clear: [], writer: account });
// Makes a new recovery code and writes the recovery copy sealed under it. A copy that is there is replaced at its version, so the
// old code stops opening it. Another device's pack at the same time is a conflict. Nothing secret is returned except the code, once.
// On v2 the ring's `pack` is the date of the pack. It is taken off before the copy is replaced, and set after if that copy is still there.
// A tab whose keys were replaced must not write: its pack would be dead, and could replace the present one. Its old ring can still be
// there, so the published key is the sign. It is read after the version of the copy: a pack made since then is a conflict.
export async function makeRecoveryPack(store) {
  const me = needHeld(store), { account } = me, { ks } = me.ring, key = recoveryKeyName(account);
  needUnreplaced(me);   // somebody can write the old person copy back, and its published key is then the one that this tab holds
  // A device or passkey copy of a household member holds the household's vault, not her own: a pack made now would seal the wrong one.
  if (!me.v2 && !me.ring.slot && me.house && (me.method === 'device' || me.method === 'passkey')) throw refuse(422, 'needs_password', 'This device opened the keys from its device copy, which does not hold this account\'s own vault, so a recovery pack made now would be wrong.', 'Unlock with the password and the Secret Key, then make the pack.');
  await needInForce(me);
  let version = 0;
  try {
    const found = await ks.req('GET', docUrl(ks, key));
    needAtLeast(ks, recoveryFloor(account), found.version, `keyring/${recoveryFloor(account)}`);   // an older copy is a replay
    version = found.version;
  } catch (e) { if (!missingItem(e)) throw e; }
  const pub = await pubText(me.publicKey);
  if ((await liveCopy(me)).pub !== pub) throw refuse(409, 'keys_replaced', 'The keys of this account were replaced on another device, so a pack made here would open nothing. Nothing was changed.', 'Unlock again with the newest emergency kit, then make the pack.');
  if (me.v2) await editRing(store, me, data => (data.pack === null ? null : { ...data, pack: null }));
  const code = makeRecoveryCode(), seal = recoverySeal(await recoveryKey(code, account), account);
  const body = { ...copyHead(me.v2), private: await crypto.subtle.exportKey('jwk', me.privateKey), vault: me.ownVault, pub };
  const conflict = () => refuse(409, 'conflict', 'Another device made a recovery pack at the same time. Nothing was lost. Make the pack again.', 'Make the pack again, and keep only the new one.');
  const written = await writeOver(ks, key, seal, body, version, conflict), made = new Date(__test.now()).toISOString();
  raiseFloor(ks, recoveryFloor(account), written);
  if (me.v2) await editRing(store, me, async data => ((await ks.req('GET', docUrl(ks, key))).version === written ? { ...data, pack: made } : null));   // in the edit: a conflict checks again
  return { account, host: ks.base.replace(/^https?:\/\//, ''), fingerprint: await fingerprintOf(pub), code, made };
}

// Gets a person back in with the printed recovery code: opens the recovery copy, makes a new Secret Key, and seals the store copy under
// the new password and the new Secret Key. The main key does not change, so other devices keep working. The store copy is written
// last: a run that stops early leaves the old password and Secret Key working, and the same call can be run again.
export async function recover(store, { account: asked, code, password, collections, plain = [], keys: keysOption }) {
  const ring = ringOf(store, keysOption), { ks, app } = ring;   // a bad slot is refused before any request
  const account = cleanAccount(asked);
  normalizeRecoveryCode(code); typedPassword(password);
  if (app.pinned) app.pinAgrees(Object.keys(collections), plain);
  await needKeyring(ks);
  const rkey = recoveryKeyName(account);
  let rfound;
  try { rfound = await ks.req('GET', docUrl(ks, rkey)); } catch (e) {
    if (missingItem(e)) throw refuse(404, 'no_recovery', 'This account has no recovery pack on this store.', 'Unlock with the password and the Secret Key instead. A pack that was made before the keys were replaced (rekey) is dead: make a new one after each rekey. If the account moved into a keys space with moveKeys, its older pack is in the app space: make a new pack after a move. Without a pack, and with no device still unlocked, the data cannot be opened.');
    throw e;
  }
  needAtLeast(ks, recoveryFloor(account), rfound.version, `keyring/${recoveryFloor(account)}`);
  const opened = await openCopy(rfound, rkey, recoverySeal(await recoveryKey(code, account), account),
    () => refuse(401, 'wrong_code', 'The recovery code did not open the recovery copy.', 'Ask the person to type the code from the newest recovery pack. A pack made later replaces an older one.'),
    () => storeMade(rkey, 'the recovery copy is not in a format this client reads'));
  const { privateKey, publicKey, vault, v2 } = await personFrom(opened, why => storeMade(rkey, `the recovery copy ${why}`));
  raiseFloor(ks, recoveryFloor(account), rfound.version);   // only after the copy opened
  const skey = personKey(account);
  const found = await getStoreCopy(ks, account);
  needAtLeast(ks, copyFloor(account), found.version, `keyring/${copyFloor(account)}`);
  // The main key changes only when the keys are replaced, and a pack from before that is dead (spec 2026-12-21-rekey-and-pairing §6).
  if (found.body?.clear?.pub !== opened.pub) throw refuse(404, 'no_recovery', 'The recovery pack holds another main key than the account has now, so it cannot recover the account.', 'This pack is older than the present keys: they were replaced after it was made. Use the newest pack, or the password and the newest emergency kit. If the keys were never replaced, the store may be serving a copy of its own: check the store.');
  needPresent(ks, account, v2);   // the old pack fits the live copy: the old keys came back
  const secretKey = makeSecretKey(), unlockKey = await deriveUnlockKey(account, password, secretKey);
  const envelope = await sealBody(storeSeal(unlockKey, account), 'keyring', skey, found.version + 1, [], { ...copyHead(v2), private: opened.private, vault: opened.vault, pub: opened.pub });
  // Both before the store copy: a run that stops here changes nothing the old secrets read. On v2 the ring must also be able to give the
  // app its keys: a refusal after the store copy is written would lose the new kit.
  if (v2) {
    const me = { account, publicKey, ownVault: vault, v2, ring }, entry = { sk: secretKey, copy: await copyId(envelope) };
    await editRing(app, me, async data => { await openRing(me, data, collections); return withSecret(data, entry); });
  } else await writeSecretKey(ring, { account, privateKey, publicKey }, secretKey, { replace: true });
  try { await ks.req('PUT', docUrl(ks, skey), { body: envelope, headers: { 'If-Version': String(found.version) } }); } catch (e) {
    if (e.code === 'conflict') throw refuse(409, 'conflict', 'Another device changed the store copy at the same time. Nothing was lost. Try the recovery again.', 'Try the recovery again.');
    throw e;
  }
  raiseFloor(ks, copyFloor(account), found.version + 1);
  await openKeyring(ring, { account, privateKey, publicKey, vault, v2, collections, plain, method: 'recovery' });
  return { account, kit: kitOf(ks, account, secretKey) };
}

// --- Replace the keys (spec 2026-12-21-rekey-and-pairing §6): a new root key, main key, Secret Key and collection keys, for a v1 or a v2
// account. The old keys stay in the new ring, so every document still opens. ---
const stopAfter = step => { if (__test.stop === step) throw new Error(`rekey stopped after ${step}`); };
const noHousehold = () => refuse(422, 'bad_input', 'The ring of this account names a household in a form that this version does not know. Nothing was changed.', 'Keep the present keys, and use the newest version of utote.js.');

// What rekey reads of a v1 account: `sk`, and as in a ring `keys`, `past` and `todo`. Every collection of every slot, not only those that
// this app opened, each wrap checked as openKeyring checks it. The list comes before the reads: a document that changes in between has
// another version than `todo` names, so it is not deleted unread. A document that this client does not know is in neither.
// In a household also `roster`, { vault, keys, shares, replaced? }, where `keys` are its roster keys, `house`, the roster with the `newest` of what is shared (see shareV1), and
// `said`, the question for the person: what the records say is shared, and with whom. They prove nothing (R81), so rekey asks (askShared).
async function keysOfWraps(me) {
  const { account, ring } = me, { ks } = ring, items = await liveItems(ks, `wrap/${account}/`, /^[^/]+\.[^/.]+$/);
  const named = Object.entries(items).map(([tail, item]) => { const dot = tail.lastIndexOf('.'); return { ...item, name: tail.slice(0, dot), kid: tail.slice(dot + 1) }; });
  let house = named.some(w => w.name === ROSTER) ? await openHousehold(ks, me, { unfinished: true }) : null, first = null;
  if (house?.unfinished) { first = house; house = null; }
  if (!house && (me.house || (!first && seenRoster(ring, account, me.ownVault)))) throw hiddenHousehold(account);
  const keys = new Map(), slots = new Map(), todo = named.filter(w => w.name === ROSTER).map(({ key, version }) => ({ key, version })), shares = [];
  for (const { key, version, name, kid } of named.filter(w => w.name === SLOT_RECORD)) {
    const { raw, vault } = await openWrap(ks, me, key, name, kid), body = slotBody(raw);
    if (!vault || !body) throw storeMade(key, 'the slot record is not in a form this client writes');
    if (body.house && body.house !== house?.vault) throw hiddenHousehold(account);
    slots.set(kid, vault);
    keys.set(slotName(kid), ringEntry(vault, kid, raw));
    todo.push({ key, version });
  }
  for (const { key, version, name, kid } of named) {
    if (name === SECRET_KEY && kid === 'k1') todo.push({ key, version });   // read below
    if (name === SHARE_RECORD && house) try {   // one that does not check out is no promise, as in shareOnce
      const { raw, vault } = await openWrap(ks, me, key, name, kid), body = JSON.parse(new TextDecoder().decode(fromBase64(raw)));
      if (vault === house.vault && body?.v === 1 && body.member === kid && typeof body.pub === 'string' && typeof body.from === 'string') shares.push({ account: kid, pub: body.pub, from: body.from });
      todo.push({ key, version });
    } catch (e) { if (e.code !== 'seal_failed' && !(e instanceof SyntaxError)) throw e; }
    if (name.startsWith('_') || kidRank(kid) < 0) continue;
    const { raw, vault } = await openWrap(ks, me, key, name, kid), slot = ring.slot ? slots.get(name.split('_')[0]) : undefined;
    if (!ring.slot && vault !== undefined && vault !== house?.vault) throw hiddenHousehold(account);   // alone, only a household's wrap names a vault
    if (ring.slot && (!slot || vault !== slot)) throw storeMade(key, 'the wrap names another vault than its slot record');
    if (!keys.has(name)) keys.set(name, { vault: slot ?? house?.vault ?? me.ownVault, all: {} });
    keys.get(name).all[kid] = raw;
    todo.push({ key, version });
  }
  if (first) await unfinishedFirstGrant(ring, me, first, me.ownVault, 0);
  const all = Object.fromEntries(keys);
  for (const [name, entry] of keys) if (!name.startsWith('_')) entry.newest = topKid(entry.all);
  let said = [];
  if (house) {
    const { gave, had } = await shareV1(me, all, house), others = house.members.filter(m => m.account !== account);
    said = Object.keys(all).filter(name => all[name].shared && !isSlot(name)).sort().map(name => ({ ...placed(me, { keys: all }, name),
      accounts: others.filter(m => gave.get(name)?.has(m.account) || (had.get(m.account)?.has(name) && m.collections.includes(name))).map(m => m.account).sort() }));
    house.newest = Object.fromEntries(Object.entries(all).filter(([name, entry]) => entry.shared && !isSlot(name)).map(([name, { newest }]) => [name, newest]));
  }
  for (const [name, { newest }] of Object.entries(all)) if (!name.startsWith('_')) needAtLeast(ks, kidFloor(account, name), Number(kidRank(newest)), `keyring/${kidFloor(account, name)}`);
  for (const [name, kids] of Object.entries(me.raws)) for (const [kid, raw] of Object.entries(kids))
    if (entryOf({ keys: all }, ring.q(name))?.all[kid] !== raw) throw storeMade(wrapKey(account, ring.q(name), kid), 'the store lists another key, or none, for a key this tab holds');
  const mark = house && markOf(me, house);
  return { house, said, roster: house && { vault: house.vault, keys: house.keys, shares, ...(mark ? { replaced: mark } : {}) }, sk: await readSecretKey(ring, me), keys: all, past: [], todo, devices: (await requestsOf(me)).filter(r => r.sealed) };
}
// The same of a v2 account, from its ring. A thief who holds the old root key can write that ring, so of the `todo` that an earlier rekey
// left, only this stays: a wrap of this account at the version that the store has now, and the ring of a generation in `past`. That ring
// stays at any version, also when the store does not list it, and one that only the store lists comes with it: another tab can have put a key
// there that no other document holds. And of `past` only the v1 entry and each generation that comes from its root key.
async function keysOfRing(me, live) {
  let { version, data } = await ownRing(me, () => null), house = null;   // as a change that changes nothing: a ring that was deleted is keys_replaced
  if (entryOf(data, ROSTER)) throw noHousehold();
  if (data.roster) ({ version, data, house } = await houseRing(me, undefined, { strict: true }));   // the waiting grants of every app: nobody can open them after the rekey
  const { account, ring: { ks } } = me, wraps = Object.values(await liveItems(ks, `wrap/${account}/`, /^[^/]+\.[^/.]+$/)), rings = await liveItems(ks, `ring/${account}/`, DEVICE_ID);
  const past = [];
  for (const p of data.past) if (p && p.gen !== me.v2.gen && (p.gen === null || await rootOf(p))) past.push(p);
  const left = new Set(data.todo.flatMap(t => wraps.filter(i => i.key === t?.key && i.version === t.version)));   // a Set: each document once
  for (const gen of new Set(past.map(p => p.gen))) {
    const key = ringFloor(account, gen), found = Object.hasOwn(rings, gen) ? rings[gen] : data.todo.find(t => t?.key === key);
    if (found) left.add({ key, version: found.version });
  }
  return { house, roster: data.roster, sk: secretFor(me, data, live), keys: data.keys, past, devices: data.devices, todo: [...left, { key: ringFloor(account, me.v2.gen), version }] };
}
// The collections that are the household's: marked, and the roster names a newest key that the entry holds. A share that stopped, or a thief who has the old root key, can leave
// a mark that no roster knows. Such a collection is private.
// An account that is apart has no roster to ask, and the others go on under the old shared keys. So there the mark alone counts, else a second rekey would take their documents
// from them (R79). The cost: until this account pairs again, a false mark keeps a collection under its key, also for what is written new.
const sharedIn = (data, house) => Object.keys(data.keys).filter(name => house && !isSlot(name) && (data.roster?.gen === null ? data.keys[name].shared === true : holdsNewest(data, house, name)));
// Just before the commit: the household is as step 1 read it, or a phone of this account joined one, shared more, or changed a promise, while the person kept the kit. The new ring does not
// know that. Nothing is written. A key that is newer is no change: the move takes it.
async function needSameHouse(me, old) {
  let same = false;
  const names = list => JSON.stringify([...list].sort()), people = house => names(house.members.map(m => `${m.account} ${m.pub}`));
  if (!me.v2 && old.roster) {   // the older form also compares the members: nothing else tells the new ring of one who came meanwhile
    const now = await keysOfWraps(me);
    same = now.roster?.vault === old.roster.vault && names(Object.entries(now.roster.keys).map(String)) === names(Object.entries(old.roster.keys).map(String)) && people(now.house) === people(old.house)
      && JSON.stringify(now.said) === JSON.stringify(old.said) && names(now.roster.shares.map(s => JSON.stringify(s))) === names(old.roster.shares.map(s => JSON.stringify(s)));
  } else if (!me.v2) try { const house = await openHousehold(me.ring.ks, me, { unfinished: true }); same = !house || Boolean(house.unfinished); } catch (e) { if (e.code !== 'seal_failed') throw e; same = true; }   // see below
  else try { await ownRing(me, async data => {
    const house = data.roster ? (await followRoster(me, data)).house : null;
    same = data.roster?.gen === old.roster?.gen && data.roster?.key === old.roster?.key && names(sharedIn(data, house)) === names(sharedIn(old, old.house)) && JSON.stringify(data.roster?.shares) === JSON.stringify(old.roster?.shares);
    return null;
  }); } catch (e) {   // an account in no household has nothing to compare. A thief who spoils its old ring must not stop the rekey, and one that is gone is for the commit to say
    if (old.roster || (e.code !== 'seal_failed' && e.code !== 'keys_replaced')) throw e;
    return;
  }
  if (!same) throw refuse(409, 'conflict', 'The household of this account changed while the new kit was shown. The keys were not replaced.', 'Run rekey again. The new kit that was shown opens nothing: the present one stays in force.');
}
// What a v1 account shares. Whoever can write to the keyring can make the name of a grant there, every member can write a listing, and a thief with this account's old keys can make a
// grant from anybody. So the records only make the question, and the person's answer counts (R81). What she leaves out is private: it gets a new key, and its documents are sealed again.
async function askShared(old, confirmShared) {
  if (!old.said?.length) return;
  const bad = (why, hint) => refuse(422, 'bad_input', `${why} Nothing was changed.`, hint);
  if (typeof confirmShared !== 'function') throw bad('This account shares collections, and rekey needs the person to confirm which.', 'Pass confirmShared: async list => names. Show each collection of the list with its accounts, and give the array of the names (`name`) that stay shared.');
  const answer = await confirmShared(structuredClone(old.said)), names = old.said.map(s => s.name);
  if (!Array.isArray(answer) || !answer.every(name => names.includes(name))) throw bad('confirmShared gave no array of names from its list.', 'Give the array of the names (`name` of the list) that stay shared. An empty array shares nothing.');
  for (const name of names) if (!answer.includes(name)) { const { shared: _, gave: _gave, ...entry } = old.keys[name]; old.keys[name] = entry; }
}
// The devices of the old keys, as the new ring lists them until each one joins: only the id and the label, as text, and never as approved.
function earlierDevices(list) {
  const out = new Map();
  for (const d of list) if (typeof d?.id === 'string' && DEVICE_ID.test(d.id) && !out.has(d.id)) out.set(d.id, { id: d.id, label: typeof d.label === 'string' ? d.label : '', joined: false });
  return [...out.values()];
}
// The other documents that the old keys made: seals, requests, pairings and the recovery copy. They hold no key that the new ring needs.
async function madeByOldKeys({ account, ring: { ks } }) {
  const out = [];
  for (const [prefix, rest] of [[sealKey(account, ''), DEVICE_ID], [deviceKey_(account, ''), DEVICE_ID], [requestKey(account, ''), DEVICE_ID], [answerKey(account, ''), DEVICE_ID], [recoveryKeyName(account), /^$/]]) out.push(...Object.values(await liveItems(ks, prefix, rest)));
  return out;
}
// Which kit opens the person copy now: 'new', 'old', or 'other' when neither does. Only a copy that just opened gives an answer. With
// none, the person must keep both kits. The error's `kit` is not enumerable, so a page that logs the error does not log the kit.
async function kitInForce({ account, ring: { ks } }, kit, newKey, oldKey) {
  try {
    const found = await getStoreCopy(ks, account), no = new Error('no');
    needAtLeast(ks, copyFloor(account), found.version, `keyring/${copyFloor(account)}`);
    for (const [name, key] of [['new', newKey], ['old', oldKey]]) {
      try { await openStoreCopy(found, account, key, () => no); } catch (e) { if (e !== no) throw e; continue; }
      raiseFloor(ks, copyFloor(account), found.version);
      return name;
    }
    return 'other';
  } catch (cause) {
    const unknown = refuse(503, 'kit_unknown', 'The store did not say which emergency kit opens this account now.', 'It is not known which kit is in force. Keep both the old kit and the new one (`kit` of this error), each with its password. Unlock again when the store can be reached: the one that opens the account is in force.');
    throw Object.defineProperty(Object.assign(unknown, { cause }), 'kit', { value: kit });
  }
}

// Replaces every key of the account. `password` is the present one: it is proved with the Secret Key that the account keeps. The page shows
// the new kit in `confirmKit(kit)` and gives true when the person has kept it. Until the commit the old keys are in use. `kit` in the
// result is always the new one, and `inForce` says which kit opens the account: 'new', 'old' (nothing changed), or 'other' (another device changed the
// password or the keys at the same time: its kit counts). A run that stops before the commit leaves one unused ring.
// On every result other than 'new', and on kit_unknown, the person keeps both kits until the next unlock: a commit that was delayed can
// still land. The Store then goes on sealing under the old keys, so tell the person to unlock again. `reason` is the store's refusal, when
// it refused the commit.
// In a household the shared collections keep their keys until every member has paired again (rekeyStatus, `waitingFor`), and the others read and write as before. A household that
// changed while the kit was shown is 'old' with the reason `conflict`: run rekey again.
// On 'new', rekey also collects the keys that were made meanwhile and deletes what the old keys made. This app's documents are then sealed
// again in the background. Each later unlock goes on with what is left (rekeyStatus), and no failure there changes the result. A `set` of the
// page that is sent while its document is sealed again can be refused with `conflict`, also with one tab on one device: read, and set again.
// An account of the older form that is in a household also needs `confirmShared(list)`, before anything is written: `list` has each collection that the records call shared,
// { name, app, collection, accounts } (as `listed` of pendingPairings, and the members it is shared with), and the page gives the array of the names that stay shared. The records can be
// forged, so the page shows the accounts and does not answer for the person. A collection that is left out is private from then on: a member who did have it cannot read its documents any
// more, also not her own ones that were there. With nothing to ask it is not called. Any other answer is bad_input. A promise for every app (`everywhere`) is not kept: give it again when the member pairs.
export async function rekey(store, { password, newPassword, confirmKit, confirmShared } = {}) {
  const me = needHeld(store), { account, ring } = me, { ks } = ring, key = personKey(account);
  needUnreplaced(me);   // as in makeRecoveryPack: a rekey from the old keys would leave out what was written under the new ones
  typedPassword(password); typedPassword(newPassword);
  if (typeof confirmKit !== 'function') throw refuse(422, 'bad_input', 'rekey needs confirmKit, a function that shows the new kit and gives true when the person has kept it.', 'Pass confirmKit: async kit => { ... }. Show the kit there, and tell the person to keep the old one too until rekey is done.');
  // 1. Read everything. The person copy comes before the ring, so its entry is there (see liveCopy).
  const live = await presentCopy(me);
  const old = me.v2 ? await keysOfRing(me, live) : await keysOfWraps(me);
  if (old.sk === null) throw refuse(404, 'no_secret_key', 'This account keeps no Secret Key for the present store copy, so the password cannot be proved. Nothing was changed.', 'Unlock once with the password and the Secret Key on this device (accept: [] asks for both), then replace the keys.');
  const oldKey = await deriveUnlockKey(account, password, old.sk);
  const opened = await openStoreCopy(live.found, account, oldKey, () => refuse(401, 'wrong_secret', 'The store copy did not open with that password, so nothing was changed.', 'Ask the person to type the present password again. If it is right, unlock once with the password and the Secret Key on this device (accept: [] asks for both), then try again.'));
  if (opened.pub !== live.pub || opened.v !== (me.v2 ? 2 : 1) || (me.v2 && (opened.root !== me.v2.root || opened.gen !== me.v2.gen))) throw storeMade(key, 'the store copy holds other keys than the ones in use');
  await askShared(old, confirmShared);
  const made = await madeByOldKeys(me);
  // 2. Make the new keys, and seal the person copy, so that the ring can name it.
  const person = await crypto.subtle.generateKey(ECDH, true, ['deriveBits']), v2 = await newKeys(), secretKey = makeSecretKey();
  const newKey = await deriveUnlockKey(account, newPassword, secretKey), kit = kitOf(ks, account, secretKey);
  const envelope = await sealBody(storeSeal(newKey, account), 'keyring', key, live.version + 1, [], { ...copyHead(v2), private: await crypto.subtle.exportKey('jwk', person.privateKey), vault: opened.vault, pub: await pubText(person.publicKey) });
  // A collection that the household shares keeps its key until everybody has paired again. A slot record is no key.
  // One that the roster names, and that this account shares no more, has documents that the others can read only under the older keys. A mark on a name that no roster knows proves
  // nothing: a thief who plants it must not keep a private collection under the stolen key.
  const shared = sharedIn(old, old.house), fresh = ([name, { shared: marked, ...entry }]) => {
    if (isSlot(name)) return [name, shared.some(n => slotName(n.split('_')[0]) === name) ? { ...entry, shared: true } : entry];
    if (shared.includes(name)) return [name, { ...entry, shared: true }];
    return [name, marked && old.house && Object.hasOwn(old.house.newest, name) ? splitOff(entry) : withNewKey(entry)];
  };
  let roster = null;
  if (old.roster) {
    const { vault, gen, key, replaced } = old.roster, k2 = await newKeys(), shares = me.v2 ? old.roster.shares : [];   // a record of the older form can be the thief's, and names an old key of the member
    roster = replaced ? { vault, gen: null, key: null, written: true, shares, replaced } : { vault, gen: k2.gen, key: k2.root, written: false, from: old.roster.keys ? { keys: old.roster.keys } : { gen, key }, shares };
  }
  const data = withSecret({ ...emptyRing(), roster, keys: Object.fromEntries(Object.entries(old.keys).map(fresh)), todo: [...old.todo, ...made], devices: earlierDevices(old.devices),
    past: [...old.past, { v: opened.v, root: me.v2?.root ?? null, gen: me.v2?.gen ?? null, private: opened.private, pub: opened.pub }] }, { sk: secretKey, copy: await copyId(envelope) });
  const next = { account, privateKey: person.privateKey, publicKey: person.publicKey, ownVault: opened.vault, house: null, v2 };
  await openRing({ ...next, ring }, data, me.raws);   // before any write: the ring can give this app its keys
  // 3. The new ring. Nothing uses it yet.
  await createRing(ks, account, v2, data);
  stopAfter('ring');
  // 4. The person keeps the new kit. 5. The commit: the person copy, over the one that was read. A lost reply and a conflict do not say
  // what the store now holds, so the answer always comes from the copy itself.
  let reason;
  const kept = await confirmKit(kit) === true;
  if (kept) stopAfter('kit');
  const commit = async () => {
    if (kept) try {
      await needSameHouse(me, old);
      await ks.req('PUT', docUrl(ks, key), { body: envelope, headers: { 'If-Version': String(live.version) } });
      raiseFloor(ks, copyFloor(account), live.version + 1);   // the store took it: an older copy read back now proves nothing
    } catch (e) { if (e.status !== undefined) reason = e; }
    const inForce = await kitInForce(me, kit, newKey, oldKey);
    if (inForce === 'new') {
      raiseFloor(ks, ringFloor(account, v2.gen), 1);
      await inTurn(store, () => useNewKeys(store, me, next, data));
    }
    return inForce;
  };
  // A sealed write of the page waits for `all`, or checkKeys would lock the Store that gets the new keys. Two runs at once: until both are done.
  const run = commit(), all = Promise.all([committing_.get(store), run.catch(() => {})]).then(() => { if (committing_.get(store) === all) committing_.delete(store); });
  committing_.set(store, all);
  const inForce = await run;
  if (inForce === 'new') {
    stopAfter('commit');
    // 6 and 7. The new kit is in force, whatever fails from here on: a later unlock goes on. 8 runs in the background.
    const now = { ...next, ring };
    try { await listAgain(store, now, data.devices); } catch { /* the next unlock lists it */ }
    try { await tryCleanUp(store, now); __test.finishing = settleHouse(store, now).then(() => sealAgain(store, now)).catch(() => {}); } catch { /* the next unlock goes on */ }
  }
  return { account, kit, inForce, ...(reason && inForce !== 'new' ? { reason } : {}) };
}
// Gives the Store the new keys of every collection that it seals. A collection of this account that the new ring does not hold (it was added
// while the person kept the kit) loses its key here: a write would be under an old key. A Store that was unlocked for another account,
// or from another keys space, since then keeps what it has.
async function useNewKeys(store, me, next, data) {
  const now = held(store);
  if (!sameKeyring(now, me) || now.v2?.gen !== me.v2?.gen) return;
  const { ring, method } = now, has = name => entryOf(data, ring.q(name)) !== null, clear = name => ({ clear: store.seals.get(name)?.clear });
  for (const name of Object.keys(now.raws)) if (!has(name)) store.seals.delete(name);
  const inUse = Object.fromEntries([...new Set([...Object.keys(now.raws), ...store.seals.keys()])].filter(has).map(name => [name, clear(name)]));
  await useRing({ ...next, ring, method }, { version: 1, data }, inUse, { writer: store.seals.values().next().value?.writer, plain: [...store.plainNames] });
}

// --- Start the household again (spec §8). ---
// What this account can still read of the household that its ring names (R1), or null: { house, r1, was, spare, older }. After a rekey that has not moved yet that is the old roster, and
// `was` is this account with the key that it had there. A thief with the old roster key can spoil all of it, so no such fault stops a restart. An error of the network does: a grant
// that was not read can hold the one copy of a key, and the restart deletes it.
async function lastHouse(me, { roster, past }) {
  if (roster.gen === null) return null;
  const { from } = roster, before = past.at(-1), older = Boolean(from?.keys);
  try {
    if (!from) return { house: await openRoster(me, roster), r1: roster, was: me, older };
    const house = await oldRoster(me, roster), privateKey = await crypto.subtle.importKey('jwk', before.private, ECDH, true, ['deriveBits']);
    return { house, r1: { vault: roster.vault, ...from }, was: { ...me, privateKey, publicKey: await publicOf(privateKey) }, spare: await spareKeys(me, before), older };
  } catch (e) { if (!isStuck(e)) throw e; return null; }
}
// Takes the grants that wait under R1 into the data of a ring, each as an older key: as on a replaced roster, where no fault is refused and no entry gets another newest key. A mark that this
// ring knows, and R1 does not show any more, still says whose grants make no new entry. What this ring shares counts as listed. Then every grant that is there goes on `todo`, also one
// that opens nothing: it would stop a later share. Those of the older form are opened by the clean-up (lateGrants), before it deletes them.
async function takeLast(me, data, last, known) {
  const { docs } = await grantsOf(me), { account } = me;
  if (last && !last.older) {
    const { house, r1, was, spare } = last, pub = await pubText(was.publicKey), took = structuredClone(data), own = Object.keys(data.keys).filter(name => data.keys[name].shared && !isSlot(name));
    const mine = withNames(house.members.find(m => m.account === account) ?? { account, pub, collections: [] }, own);
    await takeGrants(was, took, r1, { members: [...house.members.filter(m => m.account !== account), mine], newest: { ...Object.fromEntries(own.map(name => [name, data.keys[name].newest])), ...house.newest }, replaced: markOf(me, house) ?? known ?? { account, pub } }, { spare });
    try { slotIn(me.ring, me, took); data.keys = took.keys; } catch (e) { if (!isStuck(e) && e.code !== 'slot_taken') throw e; }   // a slot record that would lock this app
  }
  data.todo = [...data.todo.filter(t => !docs.some(d => d.key === t?.key)), ...docs];
}
// Begins a new household with this account alone, and with new shared keys at once. It is the way out when a member never pairs again (a lost phone), when a thief invented a member or a
// `replaced` mark, and when the member who replaced the household is lost: each stops the change of the shared keys for good. Only a person decides this, so nothing calls it by itself, and
// the page asks first: every other member must pair again, also one who did so since an earlier restart.
//   - If somebody can have this account's own keys, run rekey first. Else he reads the new keys in this account's ring.
//   - The others go on reading what was there, and cannot read what this account writes from now on until they pair: startPairing with kind 'member', and approvePairing with
//     `collections`, because the new household knows nothing of them. What they still write under the old keys is taken here.
//   - The documents that are there stay under their old keys, and whoever had those can read them. Each one gets the new key when this account writes it (rekeyStatus, `kept`).
//   - After a split (`ownKeys`, `missing`) the member whose own collection was split off must be the one who starts again, because she holds both keys. The approval must name that collection, and the
//     other member's must be a shared one: if it is not, that member shares it first.
// The main key does not change, so this needs no kit and no password. The result is { collections, before }: the names of this app that have a new key, and the other accounts that the old
// household listed. `before` is for the person to read, and no proof: a thief can have written it. A member whom a false mark names gets no notice, so the person tells her.
// Nothing is written when the store cannot be reached. After the one write of the ring the household is the new one, and what fails after it the next unlock does.
export async function restartHousehold(store) {
  if (!needHeld(store).v2) throw refuse(422, 'bad_input', 'This account keeps its keys in the older form, so it cannot start its household again. Nothing was changed.', 'Run rekey first, then call restartHousehold.');
  const result = await inTurn(store, async () => {
    const me = needHeld(store), { account, ring } = me, { root: key, gen } = await newKeys();
    await presentCopy(me);   // a phone on replaced keys must not change the household
    let last, was, found;
    for (let tries = 0; !found; tries++) {
      if (tries === 5) throw houseMoved();
      const { data: { roster, past } } = await ownRing(me);
      if (!roster) throw refuse(422, 'bad_input', 'This account is in no household, so there is none to start again.', 'Call startPairing with kind: \'member\' to let the first member in.');
      last = await lastHouse(me, { roster, past }); was = roster;
      let same;
      const now = await ownRing(me, async data => {
        same = JSON.stringify(data.roster) === JSON.stringify(roster);   // else another tab changed the household since: read it again
        if (!same) return null;
        await takeLast(me, data, last, roster.replaced);
        for (const [name, entry] of Object.entries(data.keys)) if (entry.shared && !isSlot(name)) data.keys[name] = { ...withNewKey(entry), shared: true, stays: gen };
        data.roster = { vault: roster.vault, gen, key, written: false, shares: [] };
        return data;
      });
      if (same) found = now;
    }
    await giveKeys(store, me, found);
    const { keys, roster } = found.data, names = Object.keys(keys).filter(name => keys[name].stays === roster.gen).map(ring.bare).filter(name => name !== null);
    const before = last ? last.house.members.map(m => m.account).filter(a => a !== account) : [];
    try { await leaveHouse(store, me, was, last, gen); } catch { /* the next unlock writes the roster. Without the mark the others get no notice */ }
    return { collections: names, before };
  });
  const me = held(store);
  if (me?.v2) try { await cleanUp(store, me); } catch { /* the next unlock goes on */ }
  return result;
}
// After the ring names the new household: its roster, the mark on R1 (`last`), and what came to this account under R1 meanwhile. `was` is the roster that the ring had.
async function leaveHouse(store, me, was, last, gen) {
  const { account, ring: { ks } } = me;
  // The new roster of a move that did not end. Not before the ring let go of it: a ring that names it, and a store without it, is a rollback for good.
  if (was.from) try { await deleteAt({ ks, key: pubFloor(was), version: (await openRoster(me, was)).version }); } catch { /* nobody uses it */ }
  await houseRing(me);
  for (let tries = 0; last && tries < 5 && !markOf(me, last.house); tries++) {
    const { house, older, r1 } = last, replaced = { gen, account, pub: await pubText(last.was.publicKey) };
    try {
      if (older) await writeRoster(ks, me, house, house.members, replaced); else await changeRoster(me, r1, house, { replaced });
      break;
    } catch (e) { if (e.code !== 'conflict') throw e; }
    // A member changed R1 first, so she can have made a key that this account does not have. It is an older one here, and what this ring does not share stays out: R3 does not name it.
    last = await lastHouse(me, { roster: was, past: (await ownRing(me)).data.past });
    await ownRing(me, async data => {
      if (data.roster?.gen !== gen) return null;
      const had = new Set(Object.keys(data.keys)), { todo } = data;
      await takeLast(me, data, last);
      for (const name of Object.keys(data.keys)) if (!had.has(name)) delete data.keys[name];
      if ((await openRoster(me, data.roster)).members.length > 1) data.todo = todo;   // as below: a grant can be of the new household by now, and deleting it would look like a store that hides it
      return data;
    });
  }
  // A grant that a member wrote before she met the mark. Only while nobody has paired: from then on a grant can be of the new household.
  const { docs } = await grantsOf(me);
  await giveKeys(store, me, await houseRing(me, (data, house) => {
    if (data.roster.gen !== gen || house.members.length > 1 || !docs.length) return false;
    data.todo = [...data.todo.filter(t => !docs.some(d => d.key === t?.key)), ...docs];
    return true;
  }));
}

// --- After the commit (spec §6, steps 6 to 8). Every step can stop at any request and run again, also on two devices at once. A document is
// deleted only at the version that was read, and one that holds a key only when a ring that holds that key is on the store. In doubt it stays. ---
async function finishRekey(store) {
  const me = held(store);
  if (!me?.v2) return;
  const { data } = await ownRing(me), { past, todo } = data, some = past.length > 0;
  if (some || todo.length) await tryCleanUp(store, me);   // a restart leaves a list too, also with no rekey before it
  await settleHouse(store, me);   // it can end the change of the shared keys, and that leaves a mark
  if (some || toReseal(me, (await ownRing(me)).data).length) await sealAgain(store, me);
}
// What a finish on another roster left for step 8 in this app (keepOld).
const toReseal = ({ ring }, data) => Object.keys(data.keys).filter(name => data.keys[name].reseal && ring.bare(name) !== null);
// One part that is stuck must not stop the others. The next unlock tries the clean-up again.
async function tryCleanUp(store, me) {
  try { await cleanUp(store, me); } catch (e) { if (__test.stop) throw e; }   // a test that stops here plays a page that goes away
}
// What is left of a pairing or of a move in this account's household, as its last read of the roster showed it: see stopWaiting and changeDue. No failure stops the reseal.
async function settleHouse(store, me) {
  const ours = () => { const now = held(store); return now?.v2?.gen === me.v2.gen ? now : null; };
  if (ours()?.v2.unsettled) try {
    await inTurn(store, async () => {
      const now = ours();
      if (!now) return;
      const { house } = await stopWaiting(now);
      if (house.due.length && allIn(house)) await changeDue(store, now);
    });
  } catch { /* another member does it, or the next unlock */ }
}
// The device that ran rekey has the new keys, so it lists itself again if the old keys listed it, under the same label.
async function listAgain(store, me, earlier) {
  const own = await ownDevkey(me.ring.ks), there = earlier.find(d => d.id === own?.id);
  if (there) await listInRing(store, me, { deviceLabel: () => there.label });
}

// 6. The wraps of this account in one keyring, with the keys that each holds as { name, kid, raw, vault }. `keys` is null for one that stays: no
// main key in `past` opens it, or it holds what no solo account has (a roster key, a household's vault) and the ring names no such household. A Secret Key is dead: nothing to keep.
// So are a roster key and a share record of the household that the ring names: the household has moved.
// A thief can put anything in `past` of an old ring, so an entry that gives no key pair is passed over.
async function oldPeople({ account }, past) {
  const people = [];
  for (const p of past) try {
    const privateKey = await crypto.subtle.importKey('jwk', p.private, ECDH, true, ['deriveBits']);
    people.push({ account, privateKey, publicKey: await publicOf(privateKey) });
  } catch { /* see above */ }
  return people;
}
async function oldWraps(me, ks, { past, roster }) {
  const { account, ownVault, ring } = me, prefix = `wrap/${account}/`, alone = ks !== ring.ks || !ring.slot, house = ks === ring.ks ? roster?.vault : undefined, out = [];
  const items = Object.entries(await liveItems(ks, prefix, /^[^/]+\.[^/.]+$/)), people = items.length ? await oldPeople(me, past) : [];
  for (const [tail, { key }] of items) {
    const dot = tail.lastIndexOf('.'), name = tail.slice(0, dot), kid = tail.slice(dot + 1);
    let reply, wrap = null, keys = null;
    try { reply = await ks.req('GET', docUrl(ks, key)); } catch (e) { if (missingItem(e)) continue; throw e; }
    for (const person of people) if (!wrap) try { wrap = await checkWrap(person, key, name, kid, reply); } catch (e) { if (e.code !== 'seal_failed') throw e; }
    if (wrap && (name === SECRET_KEY || (house && wrap.vault === house && (name === ROSTER || name === SHARE_RECORD)))) keys = [];
    else if (wrap && name === SLOT_RECORD && !alone) keys = [{ name: slotName(kid), kid, raw: wrap.raw, vault: wrap.vault }];
    else if (wrap && !name.startsWith('_') && kidRank(kid) >= 0 && (!alone || wrap.vault === undefined || (house && wrap.vault === house))) keys = [{ name: ks === ring.ks ? name : ring.q(name), kid, raw: wrap.raw, vault: alone ? house ?? ownVault : wrap.vault }];
    out.push({ ks, key, version: reply.version, keys });
  }
  return out;
}
// A grant of the older form that came after the move: a rotate that read the roster before its mark. Its key becomes an older one of a collection that is shared here. Then it
// goes, and so does one that opens nothing, or names another raw key for a kid that is there: takeGrants would count it as a key that this account lacks. One of a collection
// that this account does not share is left alone.
async function lateGrants(me, data) {
  if (!data.roster || !data.past.some(p => p?.v === 1)) return [];
  return (await grantsOfV1(me, await oldPeople(me, data.past))).map(({ key, version, name, kid, g }) => {
    const entry = entryOf(data, name), fits = g && entry?.shared && g.vault === entry.vault && kidRank(kid) >= 0 && isRaw(g.raw) && !(Object.hasOwn(entry.all, kid) && entry.all[kid] !== g.raw);
    const dead = !g || entry?.shared || name === ROSTER || (name === SLOT_RECORD && entryOf(data, slotName(kid)));
    return { ks: me.ring.ks, key, version, keys: fits ? [{ name, kid, raw: g.raw, vault: g.vault }] : dead ? [] : null };
  });
}
const readOld = ({ account, ring: { ks } }, old) => { const key = ringFloor(account, old.gen); return changeRing(ks, account, old, () => null, { atLeast: readFloor(ks, key), seen: n => raiseFloor(ks, key, n) }); };
// The same of the old rings: each one whose generation `past` proves, and that `todo` or the store's list names, at any version. A read that
// changes nothing: a ring that was deleted is keys_replaced, and one that the store only hides stops the run, so its keys are not given up.
// Until the household has moved, a shared collection that this ring does not have is left to moveHouse: here it would become a private one.
// `stay`: the old ring names a household and this one does not, so another tab joined it just before the commit. That ring has the one copy of the roster key, and is not deleted.
// In the app's own space (moveKeys left it there) the names of a ring are bare.
// `others`: the old ring says that other members have this key, or had it (addKey).
async function oldRings(me, { past, todo, roster, keys }, name_ = name => name) {
  const { account, v2, ring: { ks } } = me, live = await liveItems(ks, `ring/${account}/`, DEVICE_ID), out = [];
  for (const p of past) {
    const old = await rootOf(p ?? {}), key = old && ringFloor(account, old.gen);
    if (!old || old.gen === v2.gen || !(Object.hasOwn(live, old.gen) || todo.some(t => t?.key === key))) continue;
    try {
      const { version, data } = await readOld(me, old);
      out.push({ ks, key, version, stay: data.roster !== null && !roster, keys: Object.entries(data.keys ?? {}).filter(([name, entry]) => !(roster?.from && entry?.shared && !Object.hasOwn(keys, name))).flatMap(([name, entry]) => Object.entries(entry?.all ?? {}).map(([kid, raw]) => ({ name: name_(name), kid, raw, vault: entry.vault, others: entry.shared === true || Boolean(entry.split?.includes(kid)) }))) });
    } catch (e) {
      if (e.code === 'seal_failed') out.push({ ks, key, keys: null }); else if (e.code !== 'keys_replaced') throw e;
    }
  }
  return out;
}
const isSlot = name => name.startsWith(`${SLOT_RECORD}.`);
const isRaw = raw => { try { return fromBase64(raw).length === 32; } catch { return false; } };
const isSlotRecord = (name, kid, raw, vault) => { try { const body = slotBody(raw); return SLOT.test(kid) && name === slotName(kid) && (body?.house === null || (Boolean(vault) && body?.house === vault)); } catch { return false; } };   // `vault`: the household's, if there is one
const holdsKey = (data, { name, kid, raw, vault }) => { const entry = entryOf(data, name); return entry !== null && entry.vault === vault && Object.hasOwn(entry.all, kid) && entry.all[kid] === raw; };
// Puts a collected key into the data of the new ring, never as `newest`: whoever holds the old keys can plant one, so it can open documents and
// seals none. A new collection gets a fresh `newest`. A key that does not fit is left out, because it would stop every unlock: one that is no
// key, one under another vault than its collection or slot has, and one whose name another key has.
function addKey(me, data, { name, kid, raw, vault, others = false }) {
  const entry = entryOf(data, name);
  if (isSlot(name)) { if (!entry && me.ring.slot && typeof vault === 'string' && vault && isSlotRecord(name, kid, raw, data.roster?.vault)) data.keys[name] = { ...ringEntry(vault, kid, raw), ...(slotBody(raw).house ? { shared: true } : {}) }; return; }
  const home = entry ?? (me.ring.slot ? entryOf(data, slotName(name.split('_')[0])) : { vault: data.roster?.vault ?? me.ownVault });
  if (name.startsWith('_') || !isRaw(raw) || !home || home.vault !== vault || (entry && Object.hasOwn(entry.all, kid))) return;
  if (!entry) data.keys[name] = ringEntry(vault);
  data.keys[name].all[kid] = raw;
  if (entry?.split && (others || kidRank(kid) >= 0) && !entry.split.includes(kid)) entry.split.push(kid);   // a key of the old household: only the older form named them k<n>
}
// Adds to the ring each key that only the old keys hold, in one write. `edit` writes the ring. Returns the ring's data, and what may go now that
// the ring is written: the documents whose every key it holds. `moved` is the keyring that moveKeys left in this app's own space, or null.
async function collectKeys(me, edit) {
  const { ks, app, slot } = me.ring;
  let { data } = await ownRing(me);
  const wraps = [...await oldWraps(me, ks, data), ...await lateGrants(me, data)], elsewhere = slot && (ks.base !== app.base || ks.ns !== app.ns);
  let moved = null;
  if (elsewhere) try { moved = { wraps: await oldWraps(me, app, data), rings: await oldRings({ ...me, ring: { ks: app } }, { ...data, todo: [] }, me.ring.q) }; } catch (e) { if (e.status !== 404) throw e; }   // this app has no keyring of its own
  const rings = await oldRings(me, data), keys = [...wraps, ...(moved?.wraps ?? []), ...(moved?.rings ?? []), ...rings].flatMap(d => d.keys ?? [])   // in the order of writing, so a slot record comes before the keys of its slot
    .filter(k => !data.roster?.from?.keys || entryOf(data, k.name));   // the move decides what is shared
  if (keys.some(k => !holdsKey(data, k))) await edit(now => {
    const missing = keys.filter(k => !holdsKey(now, k));
    data = now;
    for (const k of missing) addKey(me, now, k);
    return missing.some(k => holdsKey(now, k)) ? now : null;
  });
  const kept = d => !d.stay && d.keys !== null && d.keys.every(k => holdsKey(data, k));
  return { data, kept, wraps, rings, moved };
}

// Deletes a document at the version that was read. False when another device wrote it since: it then stays. Gone already is done.
async function deleteAt({ ks, key, version }) {
  try { await ks.req('DELETE', docUrl(ks, key), { headers: { 'If-Version': String(version) } }); } catch (e) {
    if (e.code === 'conflict') return e.current === null || e.current?.deleted === true;
    if (!missingItem(e)) throw e;
  }
  return true;
}
// What `todo` may name besides wraps and rings, which are taken as they are now: a seal, a request, a pairing or the recovery copy of this account, and in a household a grant to it.
// Checked again here, so that no fault in a list can delete the person copy.
const isLeftover = (account, key, inHouse) => typeof key === 'string' && (key === recoveryKeyName(account) || [sealKey(account, ''), deviceKey_(account, ''), requestKey(account, ''), answerKey(account, '')].some(p => key.startsWith(p) && DEVICE_ID.test(key.slice(p.length))) || (inHouse && key.startsWith(`grant/${account}/`) && /^[^/]+\.[^/.]+$/.test(key.slice(`grant/${account}/`.length))));
// 6 and 7. Collect, then delete, with the old ring last. A key document that changed in between is collected again. Only for the generation
// that the live person copy publishes. After five runs that each met a change it ends without a word: `todo` still names what is left, and the
// next unlock goes on.
async function cleanUp(store, me) {
  const { account, ring: { ks } } = me, edit = fn => editRing(store, me, fn);
  if ((await liveCopy(me)).pub !== await pubText(me.publicKey)) return;
  // The household moves first: a key that a member shared meanwhile would else be collected as a private one.
  if ((await ownRing(me)).data.roster?.from) await inTurn(store, async () => { await moveHouse(me); if (held(store)?.v2?.gen === me.v2.gen) await giveKeys(store, held(store), await houseRing(me)); });
  for (let tries = 0; tries < 5; tries++) {
    const { data, kept, wraps, rings, moved } = await collectKeys(me, edit);
    stopAfter('collect');
    for (const t of data.todo) if (isLeftover(account, t?.key, data.roster !== null) && Number.isInteger(t.version)) await deleteAt({ ks, key: t.key, version: t.version });
    let changed = false;
    for (const d of wraps.filter(kept)) if (!await deleteAt(d)) changed = true;
    if (moved && !await deleteMoved(me, data, moved, kept)) changed = true;
    if (!changed) for (const d of rings.filter(kept)) if (!await deleteAt(d)) changed = true;
    if (changed) continue;
    const stay = new Map(rings.filter(d => !kept(d)).map(({ key, version }) => [key, { key, version }]));   // also one that only the store's list named
    if (data.todo.length !== stay.size || data.todo.some(t => !stay.has(t?.key))) await edit(now => ({ ...now, todo: [...stay.values(), ...now.todo.filter(t => !stay.has(t?.key) && !data.todo.some(d => d?.key === t?.key && d?.version === t?.version))] }));   // a restart in another tab can have added to it
    stopAfter('clean');
    return;
  }
}
// The keyring that moveKeys left in this app's own space: its wraps and rings, then, if none stays, what else the old keys made there, and the old person copy last.
// Only for a person copy that publishes a main key of `past`. False when a document changed since it was read.
async function deleteMoved({ account, ring: { app } }, { past }, { wraps, rings }, kept) {
  const all = [...wraps, ...rings];
  for (const d of all.filter(kept)) if (!await deleteAt(d)) return false;
  if (!all.every(kept)) return true;
  let copy;
  try { copy = await app.req('GET', docUrl(app, personKey(account))); } catch (e) { if (missingItem(e)) return true; throw e; }
  if (!past.some(p => typeof p?.pub === 'string' && p.pub === copy.body?.clear?.pub)) return true;
  for (const item of [...await madeByOldKeys({ account, ring: { ks: app } }), { key: personKey(account), version: copy.version }]) if (!await deleteAt({ ks: app, ...item })) return false;
  return true;
}

// The documents of this app's collections in the ring, as pages { col, seal, docs, end }. `old`: not under the newest key. `from` gives the
// cursor to start a collection from, and `end` is the last cursor, on its last page: every later change comes after it (CONTRACT, List).
// The shared ones of a household whose keys were replaced are not in it: the others there can have another newest key, and the two would seal them again without end.
// `kept`: under a key from before a split (splitOff), or from before a restart or a pairing on another roster (`stays`, restartHousehold, keepOld). Others can read it only there, so it stays, and it is not `old`.
// `only` picks the collections, by their names in the ring.
async function* appDocs(me, data, from = () => undefined, only = () => true) {
  const { ring } = me, { app } = ring, mine = name => !(data.roster?.replaced && data.keys[name].shared), names = Object.keys(data.keys).filter(name => !name.startsWith('_') && mine(name) && only(name)).map(ring.bare).filter(name => name !== null);
  const { keys, vault } = await openRing(me, data, Object.fromEntries(names.map(name => [name, {}])));
  for (const [col, seal] of Object.entries(keys)) for (let since = from(col, seal.kid), { split = [], stays, alone = [] } = data.keys[ring.q(col)], keeps = kid => (stays !== undefined && !alone.includes(kid)) || split.includes(kid); ;) {
    let page;
    try { page = await app.req('GET', app.nsPath(`/docs/${segment(col)}?${new URLSearchParams({ bodies: 1, ...(since === undefined ? {} : { since }) })}`)); } catch (e) {
      if (e.status === 404 || e.code === 'invalid_key') break;   // the manifest does not name it (any more)
      throw e;
    }
    const docs = page.items.map(item => {
      const kid = item.body?.sealed?.kid, other = !item.deleted && kid !== seal.kid, kept = other && keeps(kid);
      return { ...item, col, old: other && !kept, kept };
    });
    yield { col, seal: { ...seal, vault }, keeps, docs, end: page.has_more ? undefined : page.cursor };
    if (!page.has_more) break;
    since = page.cursor;
  }
}
// How far this device read a collection when a pass left nothing under an old key: the store's cursor, as a number. A later write by an old tab
// comes after it. The name holds the newest key's id, so a rotate or a rekey starts again. Without a mark a pass reads everything.
const resealed = {
  name: (app, col, kid) => `ds-resealed:${app.base}:${app.ns}:${col}.${kid}`,
  get(app, col, kid) { try { return globalThis.localStorage?.getItem(this.name(app, col, kid)) ?? undefined; } catch { return undefined; } },
  // A cursor lower than the mark: the store went back, so what the mark covered may be old again.
  set(app, col, kid, end) {
    const name = this.name(app, col, kid);
    try { if (/^\d{1,15}$/.test(end) && !(Number(end) < Number(this.get(app, col, kid) ?? 0))) globalThis.localStorage?.setItem(name, end); else globalThis.localStorage?.removeItem(name); } catch { /* the next pass reads more */ }
  },
};
// 8. Seals this app's documents again under the newest keys. One that does not open, that the store refuses, or that is older than this device
// has seen stays as it is.
async function sealAgain(store, me) {
  const { app } = me.ring, writer = store.seals.values().next().value?.writer ?? crypto.randomUUID(), left = new Set(), done = new Set();
  const { data } = await ownRing(me), some = data.past.length > 0, marked = toReseal(me, data);
  for await (const { col, seal, keeps, docs, end } of appDocs(me, data, (col, kid) => resealed.get(app, col, kid), name => some || marked.includes(name))) {
    for (const doc of docs) {
      needUnreplaced(me);   // also when this Store ran rekey again since
      if (doc.old) try { await sealDoc(app, { ...seal, writer }, doc, keeps); } catch (e) { if (!['seal_failed', 'rollback'].includes(e.code) && ![409, 413, 422].includes(e.status)) throw e; left.add(col); }
    }
    if (end !== undefined) { resealed.set(app, col, seal.kid, left.has(col) ? '' : end); if (!left.has(col)) done.add(me.ring.q(col)); }
  }
  const through = marked.filter(name => done.has(name));   // a pairing or another newest key meanwhile gave the entry a mark of its own
  if (through.length) await editRing(store, me, now => {
    const mine = through.filter(name => now.keys[name]?.reseal && ['stays', 'newest'].every(n => now.keys[name][n] === data.keys[name][n]));
    for (const name of mine) delete now.keys[name].reseal;
    return mine.length ? now : null;
  });
  stopAfter('reseal');
}
// The same content and the same clear fields, whatever the app now names as clear. The version and the parent are those of any next write.
// Not through docs(): a read there tells the Store that the page saw this version, and a later set of the page would then overwrite what
// another device wrote. So the Store's version moves only from the version that was sealed again, and the next set then names this one as its
// parent. The rollback floor always rises. Below that floor nothing is sealed: an old version would become the newest, and get would accept it.
async function sealDoc(app, seal, { col, key, version, body }, keeps) {
  const id = `${col}/${key}`, url = app.nsPath(`/docs/${segment(col)}/${path(key)}`);
  for (let tries = 0; tries < 5 && body?.sealed?.kid !== seal.kid && !keeps(body?.sealed?.kid); tries++) {   // `keeps`: see appDocs. Another member can have written since
    const data = await openBody(seal, col, key, version, body);
    const envelope = await sealBody({ ...seal, clear: Object.keys(body.clear ?? {}) }, col, key, version + 1, [await versionId(body)], data), head = await versionId(envelope);
    if (version >= app.highest(id)) try {
      await app.writing(id, async () => {
        const r = await app.req('PUT', url, { body: envelope, headers: { 'If-Version': String(version) } });
        app.raiseHigh(id, r.version);
        if (app.versions.get(id) === version) { app.versions.set(id, r.version); app.written.set(id, r.version); app.heads.set(id, { version: r.version, id: head }); }
      });
      return;
    } catch (e) { if (e.code !== 'conflict') throw e; }
    const seen = app.highest(id);   // when the request leaves, as in get: a list can be late, and this read cannot
    try { ({ version, body } = await app.req('GET', url)); } catch (e) { if (missingItem(e)) return; throw e; }   // deleted meanwhile: it stays deleted
    if (version < seen) throw rollback(id, version, seen);
  }
}
// How far a rekey is: `left` counts this app's documents that are still under an old key, also those that do not open. `kept` counts
// those that stay under an old key for good, because a pairing split this account's collection from the others', who can read them only there (`ownKeys` of unlock names it),
// or because this account started the household again (restartHousehold) or paired on another roster: somebody who has not paired yet can still read them.
// Whoever had the old keys can still read these. Each one gets the new key when somebody writes it here. `cleaning` is true while
// documents of the old keys are still to delete. It can stay true for good: an old ring that does not open, or that holds a key that does not
// fit the present ring, is never deleted. Whoever holds the old keys can cause that. No key is lost, and the account works. `pack` is the date of the last recovery pack that was made under the present keys, or null: an older pack is
// dead. `waitingFor` has the accounts of the household that have not paired again since the keys were replaced: until then the shared collections keep their keys.
// `moving` is true while the household has not moved to its new roster after a rekey. The next unlock, or a call for the household, tries again; `moveError` of unlock says why it cannot.
// `oldKeys` names the collections of this app that still use a shared key from before a rekey: whoever had the old keys can read what is written there now. It has them also when
// this account must pair again itself, where `waitingFor` is empty.
// An account that never ran rekey has nothing left, but for documents under a key that nobody else has (restartHousehold): the others of the household cannot read those. They are sealed again
// when everybody has paired, or at the next unlock. One that stays in `left` was written late, by a tab that had not seen the new key: write it again, or share the collection again.
export async function rekeyStatus(store) {
  const me = needHeld(store);
  if (!me.v2) throw refuse(422, 'bad_input', 'This account keeps its keys in the older form, so it has no state of a rekey.', 'Call rekeyStatus after rekey.');
  await needInForce(me);
  const { data } = await ownRing(me), left = new Set(), stay = new Set(), some = data.past.length > 0;
  const hers = ({ shared, alone, own }, kid) => Boolean(alone?.includes(kid) || (shared && own?.[kid] === null));
  if (some || Object.values(data.keys).some(entry => entry.split || entry.stays || entry.reseal || Object.keys(entry.own ?? {}).some(kid => hers(entry, kid)))) for await (const { docs } of appDocs(me, data)) for (const { col, key, old, kept, body } of docs)
    for (const [set, is] of [[left, old && (some || Boolean(data.keys[me.ring.q(col)].reseal) || hers(data.keys[me.ring.q(col)], body?.sealed?.kid))], [stay, kept]]) if (is) set.add(`${col}/${key}`); else set.delete(`${col}/${key}`);   // the list can name a document twice
  const { roster } = data, house = roster?.replaced ? null : await houseNow(me, roster), moving = Boolean(roster?.from);
  const old = Object.keys(data.keys).filter(name => data.keys[name].shared && !isSlot(name) && (roster?.replaced || moving || house?.due.includes(name)));
  return { left: left.size, kept: stay.size, cleaning: data.todo.length > 0, moving, pack: data.pack, waitingFor: house ? notIn(house) : [], oldKeys: old.map(me.ring.bare).filter(name => name !== null) };
}

// The emergency kit again, from the Secret Key copy on the store. On v2 it is the ring's entry for the person copy that is live now: a
// Secret Key that opens another copy, or none, is never shown. Needs an unlocked Store.
export async function showKit(store) {
  const me = needHeld(store);
  await needInForce(me);
  if (me.v2) {
    const live = await liveCopy(me), sk = secretFor(me, (await ownRing(me)).data, live);
    if (sk === null) throw refuse(404, 'no_secret_key', 'The ring of this account names no Secret Key for the present store copy, so the kit cannot be shown.', 'Unlock once with the password and the Secret Key on this device (accept: [] asks for both), then show the kit again.');
    return kitOf(me.ring.ks, me.account, sk);
  }
  const secretKey = await readSecretKey(me.ring, me);
  if (secretKey === null) throw refuse(404, 'no_secret_key', 'This account has no Secret Key copy on the store, so the kit cannot be shown.', 'Unlock once with the password and the Secret Key on this device; that writes the copy.');
  return kitOf(me.ring.ks, me.account, secretKey);
}

// Moves an account's own keyring (in its app space) into a keys space (spec 2026-11-18 §5), so the app joins a group and every
// existing document still opens. The collection keys and the vault do not change: the slot record names the app's current vault, and
// every kid of every collection in the app-space keyring gets a wrap under its qualified name. The person copy cannot be copied (its envelope
// binds its version), so the same data is sealed again at version 1 in the keys space, and written last: a run that stops early leaves
// no account there, and the next run finishes (a document already there with the same contents is done; other contents are seal_failed).
// Nothing in the app space is written or deleted, so the old keyring keeps working until the person removes it.
// An account that keeps its keys in a ring moves that ring, with the same root key and generation (moveRing).
export async function moveKeys(store, { keys: keysOption, ui } = {}) {
  const me = held(store);
  if (!me && store.lockedBy) throw store.lockedBy;
  if (!me || me.ring.slot) throw refuse(401, 'locked', 'Unlock this store from its own keyring first.', 'Call unlock without the keys option, then move.');
  const from = me.ring.ks, ring = ringOf(store, keysOption ?? false), { ks, q } = ring, { account } = me;   // no keys option is bad_input
  // The values, not the object: a second Store on the same base and namespace is the app space too, and a move there writes into it.
  if (ks.base === store.base && ks.ns === store.ns) throw refuse(422, 'bad_input', 'The keys space is the app space itself, so there is nothing to move into.', 'Pass keys: { store, slot } with store connected to the keys space, a namespace other than this app\'s.');
  // A household-form slot record ({ ns, house }) would be needed if this refusal ever goes: acceptGrants keeps an account's own record,
  // so a moved member would have no household mark (ledger, Task 4).
  const inHousehold = () => refuse(422, 'bad_input', 'This account is in a household: move before you share.', 'Move the keys before the first grant. A household cannot move yet.');
  await needInForce(me);
  if (me.house || (me.v2 && (await ownRing(me)).data.roster)) throw inHousehold();
  await needKeyring(ks);   // before ui: a person is never asked for a secret that cannot be used
  const asked = await ui.askSecret({ reason: 'move' });
  checkInput(account, asked.password, asked.secretKey);
  const wrongSecret = () => refuse(401, 'wrong_secret', 'The store copy did not open with that password and Secret Key, so nothing was moved.', 'Ask the person to type the password and the Secret Key again.');
  const found = await from.req('GET', docUrl(from, personKey(account)));
  needAtLeast(from, copyFloor(account), found.version, `keyring/${copyFloor(account)}`);
  const unlockKey = await deriveUnlockKey(account, asked.password, asked.secretKey);
  const data = await openStoreCopy(found, account, unlockKey, wrongSecret), pub = await pubText(me.publicKey);
  if (data?.pub !== pub) throw storeMade(personKey(account), 'the store copy holds another key than the one in use');
  if (me.v2) return moveRing(store, me, ring, { unlockKey, sk: secretKeyText(asked.secretKey), copy: data, inHousehold });
  // Every collection this account has wraps for in the app space moves, not only the ones named at unlock: a partial move would leave
  // a collection's keys outside the group. Pseudo collections (_roster, _slot, _share) start with _ and stay. Each kid is opened and
  // checked as openKeyring does, before any write: a bad tag, another vault, or a hidden kid this tab holds stops the move.
  const all = {};
  for (const [rest, key] of Object.entries(await liveKeys(from, `wrap/${account}/`, /^[^_/][^/]*\.k\d+$/))) {
    const dot = rest.lastIndexOf('.'), name = rest.slice(0, dot), kid = rest.slice(dot + 1);
    const w = await openWrap(from, me, key, name, kid);
    if (w.vault !== undefined && w.vault !== me.vault) throw storeMade(key, 'the wrap names another vault than the documents');
    (all[name] ??= {})[kid] = w.raw;
  }
  for (const [name, kids] of Object.entries(all)) needAtLeast(from, kidFloor(account, name), Math.max(...Object.keys(kids).map(k => Number(kidRank(k)))), `keyring/${kidFloor(account, name)}`);
  for (const [name, kids] of Object.entries(me.raws)) for (const [kid, raw] of Object.entries(kids))
    if (all[name]?.[kid] !== raw) throw storeMade(wrapKey(account, name, kid), 'the store lists another key, or none, for a key this tab holds');
  // A person copy already in the keys space is a move that finished: it must be this account's, or nothing is written.
  const done = async () => {
    const there = await ks.req('GET', docUrl(ks, personKey(account)));
    const copy = await openStoreCopy(there, account, unlockKey, accountExists);
    if (copy?.pub !== pub) throw accountExists();
  };
  let finished = true;
  try { await done(); } catch (e) { if (!missingItem(e)) throw e; finished = false; }
  const there = new Error('there'), same = async (write, check) => { try { await write(() => there); } catch (e) { if (e !== there) throw e; await check(); } };
  const record = wrapKey(account, SLOT_RECORD, ring.slot);
  await same(exists => putWrap(ks, me, account, SLOT_RECORD, ring.slot, enc(store.ns), exists, me.vault), async () => {
    const s = await slotOf(ring, me);
    if (!s || s.ns !== store.ns || s.house || s.vault !== me.vault) throw storeMade(record, 'the keys space has another slot record for this account');
  });
  const moved = [];
  for (const [name, kids] of Object.entries(all)) {
    for (const [kid, raw] of Object.entries(kids)) {
      const key = wrapKey(account, q(name), kid);
      await same(exists => putWrap(ks, me, account, q(name), kid, fromBase64(raw), exists, me.vault), async () => {
        const w = await openWrap(ks, me, key, q(name), kid);
        if (w.raw !== raw || w.vault !== me.vault) throw storeMade(key, 'the keys space has another key under this name');
      });
    }
    moved.push(name);
  }
  if (!finished) await same(exists => create(ks, personKey(account), storeSeal(unlockKey, account), data, exists), done);
  raiseFloor(ks, copyFloor(account), 1);
  for (const [name, kids] of Object.entries(all)) raiseFloor(ks, kidFloor(account, q(name)), Math.max(...Object.keys(kids).map(k => Number(kidRank(k)))));
  return { moved };
}
// The ring goes first, under the qualified names and with the slot record, and the person copy last. No key is new, so the old keyring and the new one open the same documents.
// What an earlier rekey left to delete (`todo`) names documents of the app space, and stays there: in the keys space the same name can be a new document. A run after the move
// adds the keys that the old keyring has since, as older ones: the keys space decides by then which one is the newest.
async function moveRing(store, me, ring, { unlockKey, sk, copy, inHousehold }) {
  const { account, v2 } = me, { ks, q } = ring, name = personKey(account);
  if (copy.root !== v2.root || copy.gen !== v2.gen) throw storeMade(name, 'the store copy holds other keys than the ones in use');
  if ((await ownRing(me)).data.todo.length) try { await cleanUp(store, me); } catch { /* it stays behind */ }
  const { data } = await ownRing(me), names = Object.keys(data.keys).filter(n => !n.startsWith('_'));
  if (data.roster) throw inHousehold();   // since the first read
  for (const n of names) if (data.keys[n].vault !== me.vault) throw storeMade(`keyring/${ringFloor(account, v2.gen)}`, 'the keys name more than one vault');
  let finished = true;
  const done = async () => { if ((await openStoreCopy(await ks.req('GET', docUrl(ks, name)), account, unlockKey, accountExists))?.pub !== copy.pub) throw accountExists(); };
  try { await done(); } catch (e) {
    if (!missingItem(e)) throw e;
    if (readFloor(ks, copyFloor(account)) > 0) throw refuse(502, 'rollback', `keyring/${name}: the keys space has no copy of this account, and this device has seen one`, 'The store may be hiding it. Nothing was moved. Do not trust this reply, and tell the person.');
    finished = false;
  }
  const envelope = await sealBody(storeSeal(unlockKey, account), 'keyring', name, 1, [], copy), entry = { sk, copy: await copyId(envelope) }, there = { ...me, ring };
  const keys = { [slotName(ring.slot)]: slotEntry(ring, me.vault), ...Object.fromEntries(names.map(n => [q(n), data.keys[n]])) };
  const fresh = withSecret({ ...emptyRing(), keys, devices: earlierDevices(data.devices), past: data.past }, entry);
  // Into the ring that is there: a run that stopped, or the move itself, wrote it. A newest key that the app space does not have was made in the keys space after a move, so it
  // stays, also when no copy was found: the store can hide it from a device that has not seen it, and another run can have ended since.
  const add = now => {
    let changed = false;
    for (const [n, { newest, vault, all }] of Object.entries(keys)) {
      const had = entryOf(now, n);
      if (had && (had.vault !== vault || Object.keys(all).some(kid => Object.hasOwn(had.all, kid) && had.all[kid] !== all[kid]))) throw storeMade(`keyring/${ringFloor(account, v2.gen)}`, `the keys space has another key under the name ${n}`);
      const next = had ? { ...had, newest: finished || !Object.hasOwn(all, had.newest) ? had.newest : newest, all: { ...all, ...had.all } } : keys[n];
      if (had && next.newest === had.newest && Object.keys(next.all).length === Object.keys(had.all).length) continue;
      now.keys[n] = next; changed = true;
    }
    const named = finished ? null : withSecret(now, entry);   // the copy that this run writes
    return named ?? (changed ? now : null);
  };
  let made = false;
  try { await ownRing(there); } catch (e) {
    if (!e.missing || finished || readFloor(ks, ringFloor(account, v2.gen)) > 0) throw e;
    await createRing(ks, account, v2, fresh);
    raiseFloor(ks, ringFloor(account, v2.gen), 1);
    made = true;
  }
  if (!made) await ownRing(there, add);
  if (!finished) try { await putSealed(ks, name, envelope, () => new Error('there'), 0); } catch (e) { if (e.status !== undefined || e.message !== 'there') throw e; await done(); }
  raiseFloor(ks, copyFloor(account), 1);
  return { moved: names };
}
