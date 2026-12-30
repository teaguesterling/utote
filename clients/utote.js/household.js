// A household of v2 accounts (spec 2026-12-21-rekey-and-pairing §5, §8): the roster, sealed under the roster key, and the grants. Each member
// holds the roster key in her ring, and the store never does. The flows are in unlock.js. WebCrypto only.
import { fromBase64, sealBody, openBody, missingItem, path } from './adapter.js';
import { genOf } from './ring.js';
import { mixedKey, grantPsk } from './pairing.js';

const enc = text => new TextEncoder().encode(text);
// The same shape as the refusals in unlock.js. Each code is in UNLOCK_ERRORS there.
const refuse = (status, code, message, hint) => Object.assign(new Error(message), { code, status, hint });
const notOurs = (what, why) => refuse(502, 'seal_failed', `${what}: ${why}`, 'The store returned something this client did not make. Do not trust this reply. Check the store.');
const isText = v => typeof v === 'string' && v !== '';

// --- The roster: { v: 2, n, members: [{ account, pub, collections, paired, everywhere?, waits?, out? }], newest: { [collection]: kid }, replaced, due }. `n` rises by
// one with each write. Every collection that a member lists has a newest key. `roster` is { vault, gen, key }, as the ring holds it. `replaced` is null, or
// { gen, account, pub }: the roster that takes the place of this one, the member who replaced it, and her main key before that. `due` has the collections whose
// key must still change when everybody has paired again. `waits`: the member is approved, and has not finished.
// `out`: names that a person left out when she approved the member. ---
const rosterName = ({ vault, gen }) => `roster/${vault}/${gen}`;
const rosterUrl = (ks, roster) => ks.nsPath(`/docs/keyring/${path(rosterName(roster))}`);
export const isRosterKey = async r => isText(r?.vault) && isText(r.gen) && r.gen === await genOf(r.key);   // the generation comes from the key, as for a ring
async function rosterSeal(roster) {
  if (!await isRosterKey(roster)) throw notOurs(`keyring/${rosterName(roster)}`, 'this generation does not come from its roster key');
  const material = await crypto.subtle.importKey('raw', fromBase64(roster.key), 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc(roster.vault), info: enc(`ds-roster-v2:${roster.gen}`) }, material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  return { key, kid: 'roster', vault: roster.vault, clear: [], writer: roster.vault };
}
const isObject = v => !!v && typeof v === 'object' && !Array.isArray(v);
const goodRoster = ({ v, n, members, newest, replaced, due }) => v === 2 && Number.isSafeInteger(n) && n > 0 && (replaced === null || ['gen', 'account', 'pub'].every(k => isText(replaced?.[k])))
  && isObject(newest) && Object.values(newest).every(isText) && Array.isArray(due) && due.every(c => isText(c) && Object.hasOwn(newest, c)) && Array.isArray(members)
  && members.every(m => isText(m?.account) && isText(m.pub) && typeof m.paired === 'boolean' && (m.waits === undefined || m.waits === true) && (m.out === undefined || (Array.isArray(m.out) && m.out.every(isText))) && Array.isArray(m.collections) && m.collections.every(c => isText(c) && Object.hasOwn(newest, c)));

// The roster, read now: { version, n, members, newest, replaced, due }. A lower `n` than `atLeast`, or no roster, is a rollback (`missing` tells the second). `seen` gets the `n` of one that opened.
export async function readRoster(ks, roster, { atLeast = 0, seen = () => {} } = {}) {
  const name = rosterName(roster), seal = await rosterSeal(roster);
  const lower = why => refuse(502, 'rollback', `keyring/${name}: ${why}`, 'The store may be hiding the household, or a change of it. Do not trust this reply, and tell the person.');
  let found;
  try { found = await ks.req('GET', rosterUrl(ks, roster)); } catch (e) {
    if (missingItem(e)) throw Object.assign(lower('the store has no roster, and this account holds its key'), { missing: true });
    throw e;
  }
  const data = await openBody(seal, 'keyring', name, found.version, found.body);
  if (!goodRoster(data)) throw notOurs(`keyring/${name}`, 'the roster is not in a form this client writes');
  if (data.n < atLeast) throw lower(`the store returned change ${data.n} of the roster, and there is a change ${atLeast}`);
  seen(data.n);
  const { n, members, newest, replaced, due } = data;
  return { version: found.version, n, members, newest, replaced, due };
}
// Writes over `version` (0: a new roster). Another write since then is the store's own `conflict`.
export async function writeRoster(ks, roster, { n, members, newest, replaced, due }, version) {
  const envelope = await sealBody(await rosterSeal(roster), 'keyring', rosterName(roster), version + 1, [], { v: 2, n, members, newest, replaced, due });
  await ks.req('PUT', rosterUrl(ks, roster), { body: envelope, headers: { 'If-Version': String(version) } });
}

// --- A grant: one key of one collection for one member, { v: 2, collection, kid, raw, vault }. Its seal mixes ECDH between the two main keys with a
// secret from the roster key. So only the granter or the member can make it, and each of them needs the roster key: a grant that opens needs no
// tag, and its granter can open it again. `from` and `to` are the public keys of the granter and the member as text, and `account` is the member's.
// `privateKey` is of one side, and `publicKey` of the other. ---
export async function grantSeal(roster, privateKey, publicKey, { account, collection, kid, from, to }) {
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
  return { key: await mixedKey(bits, await grantPsk(fromBase64(roster.key), account), { purpose: 'grant', account, collection, kid, from, to }, 'seal'), kid: 'mix', vault: account, clear: [], writer: account };
}
// A grant to this account that the store served (`found`) at `key`, opened. `granters` are the public keys, as text, that can have made it: the store is not
// told which one did. `me` is { account, privateKey, pub }.
export async function openGrant(roster, me, granters, key, { collection, kid }, found) {
  for (const from of granters) {
    let data;
    try {
      const publicKey = await crypto.subtle.importKey('raw', fromBase64(from), { name: 'ECDH', namedCurve: 'P-256' }, true, []);
      data = await openBody(await grantSeal(roster, me.privateKey, publicKey, { account: me.account, collection, kid, from, to: me.pub }), 'keyring', key, found.version, found.body);
    } catch { continue; }   // another member's, or none's
    if (data.v !== 2 || data.collection !== collection || data.kid !== kid || !isText(data.raw) || !isText(data.vault)) break;
    return data;
  }
  throw notOurs(`keyring/${key}`, 'no paired member of the household made this grant for this account');
}
