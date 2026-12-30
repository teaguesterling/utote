// The ring (spec 2026-12-21-rekey-and-pairing §5): every key of an account in one sealed document, keyring/ring/<account>/<gen>,
// sealed under a key from the account's root key. Every change writes the whole ring with If-Version, so two devices cannot lose one
// change, and the store cannot hide one key. WebCrypto only.
import { toBase64, fromBase64, sealBody, openBody, missingItem, path } from './adapter.js';

const enc = text => new TextEncoder().encode(text);
const random = n => crypto.getRandomValues(new Uint8Array(n));
const base64url = bytes => toBase64(bytes).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '');
// The same shape as the refusals in unlock.js. Each code is in UNLOCK_ERRORS there.
const refuse = (status, code, message, hint) => Object.assign(new Error(message), { code, status, hint });

export const newRoot = () => toBase64(random(32));
// The id of a generation comes from its root key: the first 16 bytes of SHA-256(ds-gen-v2: then the root bytes), as base64url. So whoever
// names a generation must hold its root key. null for a text that is not a root key.
export async function genOf(root) {
  let raw;
  try { raw = fromBase64(root); } catch { return null; }
  if (raw.length !== 32) return null;
  return base64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new Uint8Array([...enc('ds-gen-v2:'), ...raw]))).slice(0, 16));
}
// The keys of a new generation.
export async function newKeys() { const root = newRoot(); return { root, gen: await genOf(root) }; }
// Random, not the next number: two devices that each make a key never use one name for two keys.
export const newKid = () => `k-${base64url(random(16))}`;
// keys[name] is { newest, vault, all: { [kid]: rawBase64 } }. sk is a list of { sk, copy }: a Secret Key, and the
// person copy that it opens (copyId in unlock.js).
export const emptyRing = () => ({ v: 2, keys: {}, sk: [], devices: [], past: [], todo: [], roster: null, pack: null });

const ringKeyName = (account, gen) => `ring/${account}/${gen}`;
const ringUrl = (ks, account, gen) => ks.nsPath(`/docs/keyring/${path(ringKeyName(account, gen))}`);
async function ringSeal(account, { root, gen }) {
  if (typeof gen !== 'string' || gen !== await genOf(root)) throw refuse(502, 'seal_failed', `keyring/${ringKeyName(account, gen)}: this generation does not come from its root key`, 'The store returned something this client did not make. Do not trust this reply. Check the store.');
  const material = await crypto.subtle.importKey('raw', fromBase64(root), 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc(account), info: enc(`ds-ring-v2:${gen}`) }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  return { key, kid: 'root', vault: account, clear: [], writer: account };
}
// `missing` lets changeRing tell a ring that is not there from one that is older than the caller has seen.
const hidden = key => Object.assign(refuse(502, 'rollback', `keyring/${key}: the store has no ring, and this account has one`, 'The store may be hiding the keys. Do not trust this reply, and tell the person.'), { missing: true });
const older = (key, got, seen) => refuse(502, 'rollback', `keyring/${key}: the store returned ${got}, and this device has seen ${seen}`, 'The store went backward. Do not trust this reply, and tell the person. A restore from backup also causes this, and there is no way yet to accept one.');
// The store answers 404 for a deleted document and for one that never existed. Only the change list tells them apart.
export async function deleted(ks, key) {
  const page = await ks.req('GET', ks.nsPath(`/docs/keyring?${new URLSearchParams({ prefix: key, since: '0' })}`));
  return page.items.some(item => item.key === key && item.deleted === true);
}
async function put(ks, account, { gen }, seal, data, version) {
  const envelope = await sealBody(seal, 'keyring', ringKeyName(account, gen), version + 1, [], data);
  await ks.req('PUT', ringUrl(ks, account, gen), { body: envelope, headers: { 'If-Version': String(version) } });
}

// `atLeast` is the highest version of this ring that the device has seen: a lower one is a rollback. The caller keeps that number:
// `seen` gets the version of each ring that opened (and in changeRing, of the one written), also when the call then fails.
export async function readRing(ks, account, { root, gen }, { atLeast = 0, seen = () => {} } = {}) {
  const key = ringKeyName(account, gen), seal = await ringSeal(account, { root, gen });
  let found;
  try { found = await ks.req('GET', ringUrl(ks, account, gen)); } catch (e) {
    if (missingItem(e)) throw hidden(key);
    throw e;
  }
  if (found.version < atLeast) throw older(key, found.version, atLeast);
  const data = await openBody(seal, 'keyring', key, found.version, found.body);
  seen(found.version);   // only after it opened
  return { version: found.version, data };
}

// Create-only: a ring that is there, or was deleted, is a conflict.
export async function createRing(ks, account, keys, data) {
  try { await put(ks, account, keys, await ringSeal(account, keys), data, 0); } catch (e) {
    if (e.code === 'conflict') throw refuse(409, 'conflict', `keyring/${ringKeyName(account, keys.gen)} exists or was deleted, so no new ring was written.`, 'Unlock again and retry.');
    throw e;
  }
}

// Reads the ring, gives a copy of its data to `edit`, and writes what edit returns (null: no change). On a conflict it starts again from a
// new read, so edit can run more than once. A deleted ring means another device replaced the keys. `atLeast` and `seen` are as for
// readRing. Each read raises `atLeast`, so a store cannot answer a conflict with an older ring and lose the keys in between.
export async function changeRing(ks, account, keys, edit, { atLeast = 0, seen = () => {} } = {}) {
  const seal = await ringSeal(account, keys);
  for (let tries = 0; tries < 5; tries++) {
    let found;
    try { found = await readRing(ks, account, keys, { atLeast, seen }); } catch (e) {
      if (e.missing && await deleted(ks, ringKeyName(account, keys.gen))) {
        throw refuse(409, 'keys_replaced', 'The keys of this account were replaced on another device. Nothing was changed.', 'Unlock again with the newest emergency kit.');
      }
      throw e;
    }
    atLeast = found.version;
    const data = await edit(structuredClone(found.data));
    if (data === null) return found;
    try { await put(ks, account, keys, seal, data, found.version); } catch (e) {
      if (e.code !== 'conflict') throw e;
      continue;
    }
    seen(found.version + 1);
    return { version: found.version + 1, data };
  }
  throw refuse(409, 'conflict', 'The ring changed each time this device tried to write it. Nothing was changed.', 'Try again.');
}
