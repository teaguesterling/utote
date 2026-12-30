// Share with a person (the share-with-a-person design, revision 3): a second account joins
// one household from its own device. Against a real daemon. The store is untrusted: the hostile cases come first, as the spec lists them.
// Written before the code: every test here fails until unlock.js exports joinCode, grant, acceptGrants, share and members.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store, fromBase64, toBase64, sealBody } from '../adapter.js';
import * as Unlock from '../unlock.js';
Unlock.__test.format = 1;   // this suite is about the older form of an account, which goes on working (spec 2026-12-21-rekey-and-pairing)

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
// UTOTE_TEST_GROUP=1 runs every test with the keyring in a keys space, slot kitchen (shared keys, Task 4). The helpers switch; the
// assertions do not. Each app namespace gets its own keys space, and each app tab its own keys Store (the floors of a device live on it).
// Keyring paths and keyring prefixes name the keys space and the qualified collection.
const GROUP = process.env.UTOTE_TEST_GROUP === '1', SLOT = 'kitchen';
const keysNs = new Map(), keysStore = new WeakMap();
const ksOf = ns => (GROUP && keysNs.get(ns)) || ns;
const q = name => (GROUP && name !== '_roster' ? `${SLOT}_${name}` : name);
const qPrefix = p => (GROUP ? p.replace(/^((?:wrap|grant)\/[^/]+\/)([a-z][^/.]*\.)/, `$1${SLOT}_$2`) : p);
const withKeys = (s, o) => (GROUP ? { ...o, keys: { store: keysStore.get(s), slot: SLOT } } : o);
const U = GROUP ? { ...Unlock, setUp: (s, o) => Unlock.setUp(s, withKeys(s, o)), unlock: (s, o) => Unlock.unlock(s, withKeys(s, o)) } : Unlock;
// Tests the UTOTE_TEST_GROUP run skips, and why (each reason names where the group form is, or will be):
// 9g is about the creator: in a group his own slot record names no household, and his wraps name the slot vault, so a fresh device of
// his has no sign of a hidden household. The 2026-11-17 ruling accepts that gap for the creator.
const CREATOR = 'the creator\'s fresh device in a group: the gap the 2026-11-17 ruling accepts';
const COPY = 'names a bare wrap or kid lock the helpers cannot qualify: group form in group.test.mjs';
const unique = () => Math.random().toString(36).slice(2, 12);
const realFetch = globalThis.fetch;
const PASSWORD = 'correct horse battery staple', HER_PASSWORD = 'a different long password';
const WEEKS = { weeks: { clear: ['monday'] } }, BOTH = { ...WEEKS, pantry: { clear: [] } };
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
const JOIN = /^DSJ(-[0-9A-HJKMNP-TV-Z]{4}){6}$/;

async function api(method, path, body) {
  if (GROUP) path = path.replace(/^\/ns\/(.+?)\/docs\/keyring/, (_, ns) => `/ns/${ksOf(ns)}/docs/keyring`);
  const r = await realFetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r;
}
const KEYRING = { key: '{kind}/{who}/{what}', clear: ['pub', 'epk'] };
async function fresh() {
  const app = `app-${unique()}`, path = `conf/${app}/i-${unique()}`;
  await api('POST', `/ns/${path}/init`, { app, schema: 1, needs: { docs: { weeks: { key: 'weeks/{monday}', clear: ['monday'] }, pantry: { key: 'pantry/{item}' }, keyring: KEYRING } } });
  if (GROUP) {
    const ks = `conf/keys/i-${unique()}`;
    await api('POST', `/ns/${ks}/init`, { app: 'keys', schema: 1, needs: { docs: { keyring: KEYRING } } });
    keysNs.set(path, ks);
  }
  return path;
}
async function connect(ns) {
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  return Store.connect((await g.json()).connection_string);
}
async function tab(ns) {
  const s = await connect(ns);
  if (GROUP) keysStore.set(s, await connect(ksOf(ns)));
  return s;
}
const keys = async (ns, prefix) => (await (await api('GET', `/ns/${ns}/docs/keyring?${new URLSearchParams({ prefix: qPrefix(prefix) })}`)).json()).items.map(i => i.key);
const asker = (kit, password) => ({ askSecret: async () => ({ account: kit.account, password, secretKey: kit.secretKey }) });
const code = c => e => { assert.equal(e.code, c, `${e.code}: ${e.message}`); assert.equal(typeof e.status, 'number'); return true; };
// Replaces fetch for the length of fn. `answer(url, init)` returns a Response to take over, or undefined to pass through.
const intercepting = async (answer, fn) => { globalThis.fetch = async (url, init = {}) => (await answer(String(url), init)) ?? realFetch(url, init); try { return await fn(); } finally { globalThis.fetch = realFetch; } };
const isGet = init => !init.method || init.method === 'GET';
const rewrite = async (url, init, from, to) => {   // the real reply, with every copy of one string replaced: what a store that swaps a clear field serves
  const r = await realFetch(url, init), text = await r.text();
  return new Response(text.replaceAll(from, to), { status: r.status, headers: r.headers });
};

// The spec's fingerprint: the first 15 bytes of SHA-256 of the raw public key, as 24 Crockford characters in 6 groups, after DSJ-.
async function fingerprintOf(pubBase64) {
  const bytes = new Uint8Array(await crypto.subtle.digest('SHA-256', fromBase64(pubBase64))).slice(0, 15);
  let bits = 0, acc = 0, text = '';
  for (const byte of bytes) { acc = (acc << 8) | byte; bits += 8; while (bits >= 5) { bits -= 5; text += ALPHABET[(acc >> bits) & 31]; } acc &= (1 << bits) - 1; }
  return 'DSJ-' + text.match(/.{4}/g).join('-');
}
const pubOf = async store => btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('raw', U.held(store).publicKey))));

// A household of one (the granter), and a second account set up with no collections on its own device. Same store, same ns.
async function household(collections = WEEKS) {
  const ns = await fresh(), granter = await tab(ns), member = await tab(ns);
  const g = await U.setUp(granter, { collections, password: PASSWORD });
  const m = await U.setUp(member, { collections: {}, password: HER_PASSWORD });
  return { ns, granter, member, gKit: g.kit, mKit: m.kit };
}
// The whole join, as two phones do it: her code to his phone, his fingerprint to hers.
async function joined(collections = WEEKS, given = Object.keys(collections)) {
  const h = await household(collections);
  const joinCode = await U.joinCode(h.member);
  const { fingerprint } = await U.grant(h.granter, joinCode, { collections: given });
  const accepted = await U.acceptGrants(h.member, { from: fingerprint });
  return { ...h, joinCode, fingerprint, accepted };
}
const unlockAs = async (ns, kit, password, collections) => { const s = await tab(ns); await U.unlock(s, { collections, ui: asker(kit, password) }); return s; };

// --- What a hostile store can write: any document, sealed with any key it holds (the grant format is pinned in the plan). ---
const enc = t => new TextEncoder().encode(t);
const pair = () => crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
const rawPub = async k => toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', k)));
async function hmac(privateKey, publicKey, salt, info, message) {
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
  const material = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc(salt), info: enc(info) }, material, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']);
  return toBase64(new Uint8Array(await crypto.subtle.sign('HMAC', key, enc(JSON.stringify(message)))));
}
async function plant(ns, key, seal, body) {   // a create, by the store's own hand
  const envelope = await sealBody(seal, 'keyring', key, 1, [], body);
  const r = await realFetch(`${BASE}/ns/${ksOf(ns)}/docs/keyring/${key}`, { method: 'PUT', headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json', 'If-Version': '0' }, body: JSON.stringify(envelope) });
  assert.ok(r.ok, `plant ${key} -> ${r.status} ${await r.text()}`);
}
// A grant to `to`, tagged with `signer`'s private key, naming `from` and `fromPub` (which need not be the signer's).
async function plantGrant(ns, { to, toPub, collection: name, kid, raw, vault, from, fromPub, signer }) {
  const collection = q(name);   // the key, the body and the tag all name the qualified collection
  const { wrappingKey, epk } = await U.wrapCollectionKey(toPub, to, collection, kid);
  const tag = await hmac(signer, toPub, to, 'ds-grant-auth-v1', { collection, epk, from, kid, raw, to, vault });
  await plant(ns, `grant/${to}/${collection}.${kid}`, { key: wrappingKey, kid: 'ecdh', vault: to, clear: ['epk'], writer: to }, { v: 1, collection, kid, raw, vault, from, from_pub: fromPub, tag, epk });
}
const randomRaw = () => toBase64(crypto.getRandomValues(new Uint8Array(32)));

// --- The API's shape ---

test('the error list names the two new refusals, pub_mismatch and no_grant', () => {
  assert.ok(U.UNLOCK_ERRORS.includes('pub_mismatch'));
  assert.ok(U.UNLOCK_ERRORS.includes('no_grant'));
});

test('joinCode is DSJ- and 24 Crockford characters, and is the fingerprint of the public key on her store copy', async () => {
  const h = await household();
  const joinCode = await U.joinCode(h.member);
  assert.match(joinCode, JOIN);
  assert.equal(joinCode, await fingerprintOf(await pubOf(h.member)));
  assert.ok(!joinCode.includes(h.mKit.account), 'the join code names no account');
});

test('grant returns the granter\'s own fingerprint, in the same form as a join code', async () => {
  const h = await household();
  const { fingerprint } = await U.grant(h.granter, await U.joinCode(h.member), { collections: ['weeks'] });
  assert.match(fingerprint, JOIN);
  assert.equal(fingerprint, await fingerprintOf(await pubOf(h.granter)));
});

test('a typed join code with the Secret Key\'s forgiving rules still grants', async () => {
  const h = await household();
  const messy = ' ' + (await U.joinCode(h.member)).toLowerCase().replaceAll('-', ' ').replaceAll('0', 'o').replaceAll('1', 'l') + ' ';
  const { fingerprint } = await U.grant(h.granter, messy, { collections: ['weeks'] });
  assert.match(fingerprint, JOIN);
});

test('before any grant: acceptGrants refuses with 404 no_grant and writes nothing, and unlock with weeks is 404 no_wrap', async () => {
  const h = await household();
  const before = await keys(h.ns, `wrap/${h.mKit.account}/`);
  await assert.rejects(U.acceptGrants(h.member, { from: await fingerprintOf(await pubOf(h.granter)) }), code('no_grant'));
  assert.deepEqual(await keys(h.ns, `wrap/${h.mKit.account}/`), before);
  await assert.rejects(unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS), code('no_wrap'));
});

test('the join, end to end: she reads what he wrote, he reads what she wrote, each on a fresh device', async () => {
  const h = await joined();
  assert.ok(Object.keys(h.accepted.collections).includes('weeks'));
  await h.granter.docs('weeks').set('weeks/2026-11-16', { monday: '2026-11-16', dinner: 'his soup' });
  const her = await unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS);
  assert.equal((await her.docs('weeks').get('weeks/2026-11-16')).data().dinner, 'his soup');
  await her.docs('weeks').set('weeks/2026-11-23', { monday: '2026-11-23', dinner: 'her curry' });
  const his = await unlockAs(h.ns, h.gKit, PASSWORD, WEEKS);
  assert.equal((await his.docs('weeks').get('weeks/2026-11-23')).data().dinner, 'her curry');
});

test('she keeps her own password and Secret Key: his kit does not open her account, and his keys never sit in her wraps', async () => {
  const h = await joined();
  assert.notEqual(h.mKit.secretKey, h.gKit.secretKey);
  await assert.rejects(unlockAs(h.ns, { ...h.mKit, secretKey: h.gKit.secretKey }, PASSWORD, WEEKS), code('wrong_secret'));
  assert.ok((await keys(h.ns, `wrap/${h.mKit.account}/weeks.`)).length >= 1, 'she has her own self wrap of weeks');
});

test('acceptGrants can be retried: a second run after a full one is not an error and changes no key', async () => {
  const h = await joined();
  const wraps = await keys(h.ns, `wrap/${h.mKit.account}/`);
  await U.acceptGrants(h.member, { from: h.fingerprint });
  assert.deepEqual(await keys(h.ns, `wrap/${h.mKit.account}/`), wraps);
});

test('members lists both accounts with their fingerprints and collections', async () => {
  const h = await joined();
  const list = await U.members(h.granter);
  const by = Object.fromEntries(list.map(m => [m.account, m]));
  assert.deepEqual(Object.keys(by).sort(), [h.gKit.account, h.mKit.account].sort());
  assert.equal(by[h.mKit.account].fingerprint, h.joinCode);
  assert.equal(by[h.gKit.account].fingerprint, h.fingerprint);
  assert.deepEqual(by[h.mKit.account].collections, ['weeks']);
});

test('share gives a later collection to a member, and she opens it on her next unlock', async () => {
  const h = await joined(BOTH, ['weeks']);
  await assert.rejects(unlockAs(h.ns, h.mKit, HER_PASSWORD, BOTH), code('no_wrap'));
  await h.granter.docs('pantry').set('pantry/rice', { left: 2 });
  await U.share(h.granter, h.mKit.account, { collections: ['pantry'] });
  const her = await unlockAs(h.ns, h.mKit, HER_PASSWORD, BOTH);
  assert.equal((await her.docs('pantry').get('pantry/rice')).data().left, 2);
  assert.deepEqual((await U.members(h.granter)).find(m => m.account === h.mKit.account).collections.sort(), ['pantry', 'weeks']);
});

// --- The hostile store (spec "Tests", numbered as there) ---

test('1. a store that serves another public key for her: grant refuses with pub_mismatch and writes nothing', async () => {
  const h = await household();
  const joinCode = await U.joinCode(h.member), herPub = await pubOf(h.member);
  const other = await tab(await fresh());   // the store's own key pair, from an account it controls
  await U.setUp(other, { collections: {}, password: PASSWORD });
  const fake = await pubOf(other), before = await keys(h.ns, 'grant/');
  await intercepting((url, init) => isGet(init) && url.includes('/docs/keyring') ? rewrite(url, init, herPub, fake) : undefined,
    () => assert.rejects(U.grant(h.granter, joinCode, { collections: ['weeks'] }), code('pub_mismatch')));
  assert.deepEqual(await keys(h.ns, 'grant/'), before);
  assert.deepEqual(await keys(h.ns, 'roster/'), []);
});

test('1b. a join code that matches no account on the store: pub_mismatch', async () => {
  const h = await household();
  const wrong = (await U.joinCode(h.member)).replace(/.$/, c => (c === '0' ? '1' : '0'));
  await assert.rejects(U.grant(h.granter, wrong, { collections: ['weeks'] }), code('pub_mismatch'));
});

test('1c. a store that later serves a new key for a member already on the roster: grant refuses with pub_mismatch, and grants nothing to that key', async () => {
  const h = await joined();
  const mallory = await pair(), fake = await rawPub(mallory.publicKey), herPub = await pubOf(h.member), before = await keys(h.ns, `grant/${h.mKit.account}/`);
  const fakeCode = await fingerprintOf(fake);   // the code that the store's own key would show
  await intercepting((url, init) => isGet(init) && url.includes('/docs/keyring') ? rewrite(url, init, herPub, fake) : undefined,
    () => assert.rejects(U.grant(h.granter, fakeCode, { collections: ['weeks'] }), code('pub_mismatch')));
  assert.deepEqual(await keys(h.ns, `grant/${h.mKit.account}/`), before);
  assert.equal((await U.members(h.granter)).find(m => m.account === h.mKit.account).fingerprint, h.joinCode, 'the roster still lists her own key');
});

test('2. a first grant from a key other than the fingerprint she was shown: refused, and no key is used or written', async () => {
  const h = await household();
  const joinCode = await U.joinCode(h.member);
  await U.grant(h.granter, joinCode, { collections: ['weeks'] });
  const stranger = await tab(await fresh());
  await U.setUp(stranger, { collections: {}, password: PASSWORD });
  const wraps = await keys(h.ns, `wrap/${h.mKit.account}/`);
  await assert.rejects(U.acceptGrants(h.member, { from: await fingerprintOf(await pubOf(stranger)) }), code('pub_mismatch'));
  assert.deepEqual(await keys(h.ns, `wrap/${h.mKit.account}/`), wraps);
  assert.equal(h.member.seals.get('weeks'), undefined);
});

test('3. a later grant that the roster does not vouch for is refused, and its key is never used', async () => {
  for (const forged of ['tag made by another key', 'from_pub not the one the roster lists']) {
    const h = await joined(BOTH, ['weeks']);
    const mallory = await pair(), his = U.held(h.granter), her = U.held(h.member);
    const fromPub = forged === 'tag made by another key' ? await pubOf(h.granter) : await rawPub(mallory.publicKey);
    await plantGrant(h.ns, { to: h.mKit.account, toPub: her.publicKey, collection: 'pantry', kid: 'k1', raw: randomRaw(), vault: his.vault, from: h.gKit.account, fromPub, signer: mallory.privateKey });
    await assert.rejects(unlockAs(h.ns, h.mKit, HER_PASSWORD, BOTH), code('seal_failed'), forged);
    assert.deepEqual(await keys(h.ns, `wrap/${h.mKit.account}/pantry.`), [], `${forged}: its key became a wrap`);
  }
});

test('3b. a genuine grant from a member that names another vault: seal_failed, and its key is never used', async () => {
  const h = await joined(BOTH, ['weeks']);
  const his = U.held(h.granter);
  await plantGrant(h.ns, { to: h.mKit.account, toPub: U.held(h.member).publicKey, collection: 'pantry', kid: 'k1', raw: randomRaw(), vault: 'another-vault',
    from: h.gKit.account, fromPub: await pubOf(h.granter), signer: his.privateKey });
  await assert.rejects(unlockAs(h.ns, h.mKit, HER_PASSWORD, BOTH), code('seal_failed'));
  assert.deepEqual(await keys(h.ns, `wrap/${h.mKit.account}/pantry.`), []);
});

test('4. a roster older than one this device has seen: rollback', async () => {
  const h = await joined(BOTH, ['weeks']);
  let old;
  await intercepting(async (url, init) => {
    if (!isGet(init) || !url.includes('/docs/keyring/roster/')) return undefined;
    const r = await realFetch(url, init); old = { text: await r.text(), headers: r.headers, status: r.status };
    return new Response(old.text, old);
  }, () => U.members(h.member));
  assert.ok(old, 'members read the roster');
  await U.share(h.granter, h.mKit.account, { collections: ['pantry'] });   // the roster moves on
  await U.members(h.member);   // her device sees the newer one
  await intercepting((url, init) => isGet(init) && url.includes('/docs/keyring/roster/') ? new Response(old.text, old) : undefined,
    () => assert.rejects(U.members(h.member), code('rollback')));
});

test('5. two members rotate one collection at once: one gets conflict, and the household has one weeks.k2', { skip: GROUP && COPY }, async () => {
  const h = await joined();
  const her = await unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS);
  const results = await Promise.allSettled([U.rotate(h.granter, 'weeks'), U.rotate(her, 'weeks')]);
  const failed = results.filter(r => r.status === 'rejected');
  assert.equal(failed.length, 1, JSON.stringify(results.map(r => r.status)));
  assert.equal(failed[0].reason.code, 'conflict');
  assert.equal((await keys(h.ns, 'kid/')).filter(k => k.endsWith('/weeks.k2')).length, 1);
  const winner = results[0].status === 'fulfilled' ? h.granter : her;
  await winner.docs('weeks').set('weeks/2026-11-30', { monday: '2026-11-30', dinner: 'under k2' });
  for (const [kit, pw] of [[h.gKit, PASSWORD], [h.mKit, HER_PASSWORD]]) {
    const s = await unlockAs(h.ns, kit, pw, WEEKS);
    assert.equal((await s.docs('weeks').get('weeks/2026-11-30')).data().dinner, 'under k2');
  }
});

test('6. her rotation reaches his next unlock, and his reaches hers', async () => {
  const h = await joined();
  const her = await unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS);
  await U.rotate(her, 'weeks');
  await her.docs('weeks').set('weeks/2026-12-07', { monday: '2026-12-07', dinner: 'her k2' });
  const his = await unlockAs(h.ns, h.gKit, PASSWORD, WEEKS);
  assert.equal((await his.docs('weeks').get('weeks/2026-12-07')).data().dinner, 'her k2');
  await U.rotate(his, 'weeks');
  await his.docs('weeks').set('weeks/2026-12-14', { monday: '2026-12-14', dinner: 'his k3' });
  const herAgain = await unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS);
  assert.equal((await herAgain.docs('weeks').get('weeks/2026-12-14')).data().dinner, 'his k3');
});

test('7. three members: a rotation by any one reaches the other two', async () => {
  const h = await joined();
  const third = await tab(h.ns), tKit = (await U.setUp(third, { collections: {}, password: 'a third long password' })).kit;
  const her = await unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS);
  const { fingerprint } = await U.grant(her, await U.joinCode(third), { collections: ['weeks'] });   // the second member brings in the third
  await U.acceptGrants(third, { from: fingerprint });
  const people = [[h.gKit, PASSWORD], [h.mKit, HER_PASSWORD], [tKit, 'a third long password']];
  for (const [i, [kit, pw]] of people.entries()) {
    const s = await unlockAs(h.ns, kit, pw, WEEKS);
    await U.rotate(s, 'weeks');
    const key = `weeks/2027-01-0${i + 1}`;
    await s.docs('weeks').set(key, { monday: key.slice(6), dinner: `from ${i}` });
    for (const [other, opw] of people.filter((_, j) => j !== i)) {
      const o = await unlockAs(h.ns, other, opw, WEEKS);
      assert.equal((await o.docs('weeks').get(key)).data().dinner, `from ${i}`);
    }
  }
});

test('8a. in the first acceptGrants, one extra grant from a key other than from: refused, and nothing is used', async () => {
  const h = await household(BOTH);
  const { fingerprint } = await U.grant(h.granter, await U.joinCode(h.member), { collections: ['weeks'] });
  const mallory = await pair(), her = U.held(h.member);
  await plantGrant(h.ns, { to: h.mKit.account, toPub: her.publicKey, collection: 'pantry', kid: 'k1', raw: randomRaw(), vault: U.held(h.granter).vault,
    from: h.gKit.account, fromPub: await rawPub(mallory.publicKey), signer: mallory.privateKey });
  await assert.rejects(U.acceptGrants(h.member, { from: fingerprint }), code('pub_mismatch'));
  assert.deepEqual(await keys(h.ns, `wrap/${h.mKit.account}/`), [`wrap/${h.mKit.account}/_sk.k1`]);   // only the Secret Key copy: no grant was taken
});

test('8b. a first roster that does not list her own key, though every grant is from `from`: refused, and nothing is used', async () => {
  const ns = await fresh(), member = await tab(ns);
  const mKit = (await U.setUp(member, { collections: {}, password: HER_PASSWORD })).kit, her = U.held(member);
  const mallory = await pair(), other = await pair(), malloryPub = await rawPub(mallory.publicKey), vault = crypto.randomUUID(), r1 = randomRaw();
  const from = 'mallory-account';
  await plantGrant(ns, { to: mKit.account, toPub: her.publicKey, collection: '_roster', kid: 'r1', raw: r1, vault, from, fromPub: malloryPub, signer: mallory.privateKey });
  await plantGrant(ns, { to: mKit.account, toPub: her.publicKey, collection: 'weeks', kid: 'k1', raw: randomRaw(), vault, from, fromPub: malloryPub, signer: mallory.privateKey });
  const members = [{ account: from, pub: malloryPub, fingerprint: await fingerprintOf(malloryPub), collections: ['weeks'] },
    { account: mKit.account, pub: await rawPub(other.publicKey), fingerprint: 'x', collections: ['weeks'] }];   // her account, another key
  const rosterKey = await crypto.subtle.importKey('raw', fromBase64(r1), 'AES-GCM', false, ['encrypt', 'decrypt']);
  await plant(ns, `roster/${vault}/current`, { key: rosterKey, kid: 'r1', vault, clear: [], writer: from }, { v: 1, n: 1, members });
  await assert.rejects(U.acceptGrants(member, { from: await fingerprintOf(malloryPub) }), code('pub_mismatch'));
  assert.deepEqual(await keys(ns, `wrap/${mKit.account}/`), [`wrap/${mKit.account}/_sk.k1`]);   // only the Secret Key copy: no grant was taken
});

test('9. a roster 404 on a device that holds a _roster wrap: rollback', async () => {
  const h = await joined();
  assert.ok((await keys(h.ns, `wrap/${h.mKit.account}/_roster.`)).length >= 1, 'her self wrap of the roster key');
  const missing = () => new Response(JSON.stringify({ error: 'not_found' }), { status: 404, headers: { 'Content-Type': 'application/json' } });
  await intercepting((url, init) => isGet(init) && url.includes('/docs/keyring/roster/') ? missing() : undefined,
    () => assert.rejects(unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS), code('rollback')));
});

// A list of this account's roster keys, as a store that hides them serves it.
const hidingRosterKeys = account => (url, init) => isGet(init) && /\/docs\/keyring\?/.test(url) && new URL(url).searchParams.get('prefix') === `wrap/${account}/_roster.`
  ? new Response(JSON.stringify({ items: [], has_more: false }), { status: 200, headers: { 'Content-Type': 'application/json' } }) : undefined;

test('9b. a store that hides her roster keys from a fresh device: rollback, because her own wraps name the household vault', async () => {
  const h = await joined();
  await intercepting(hidingRosterKeys(h.mKit.account), () => assert.rejects(unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS), code('rollback')));
});

test('9c. a store that hides the creator\'s roster keys from a device that has seen the roster: unlock and grant are rollback, and the roster is not made again', async () => {
  const h = await joined();
  const roster = await keys(h.ns, 'roster/'), third = await tab(h.ns);
  await U.setUp(third, { collections: {}, password: 'a third long password' });
  const joinCode = await U.joinCode(third), before = (await (await api('GET', `/ns/${h.ns}/docs/keyring/${roster[0]}`)).json()).version;
  await intercepting(hidingRosterKeys(h.gKit.account), async () => {
    await assert.rejects(U.unlock(h.granter, { collections: WEEKS, ui: asker(h.gKit, PASSWORD) }), code('rollback'));
    await assert.rejects(U.grant(h.granter, joinCode, { collections: ['weeks'] }), code('rollback'));
  });
  assert.equal((await (await api('GET', `/ns/${h.ns}/docs/keyring/${roster[0]}`)).json()).version, before);
});

test('9d. a first grant that stops after the roster key and before the roster: a fresh device still unlocks, and the next grant finishes the household', async () => {
  const h = await household();
  const joinCode = await U.joinCode(h.member);
  const dropped = (url, init) => init.method === 'PUT' && url.includes('/docs/keyring/roster/') ? Promise.reject(new TypeError('network down')) : undefined;
  await intercepting(dropped, () => assert.rejects(U.grant(h.granter, joinCode, { collections: ['weeks'] })));
  assert.equal((await keys(h.ns, `wrap/${h.gKit.account}/_roster.`)).length, 1, 'the roster key was written');
  assert.deepEqual(await keys(h.ns, 'roster/'), [], 'the roster was not');
  await h.granter.docs('weeks').set('weeks/2027-04-05', { monday: '2027-04-05', dinner: 'before the household' });
  const fresh = await unlockAs(h.ns, h.gKit, PASSWORD, WEEKS);
  const { fingerprint } = await U.grant(fresh, joinCode, { collections: ['weeks'] });
  await U.acceptGrants(h.member, { from: fingerprint });
  const her = await unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS);
  assert.equal((await her.docs('weeks').get('weeks/2027-04-05')).data().dinner, 'before the household');
});

test('9e. the unfinished-grant recovery is only for the creator: a member whose roster is missing is still rollback', async () => {
  const h = await joined();
  const her = await unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS);
  await U.rotate(her, 'weeks');   // her wraps now name the household vault in a collection wrap too
  const missing = () => new Response(JSON.stringify({ error: 'not_found' }), { status: 404, headers: { 'Content-Type': 'application/json' } });
  await intercepting((url, init) => isGet(init) && url.includes('/docs/keyring/roster/') ? missing() : undefined, async () => {
    await assert.rejects(unlockAs(h.ns, h.gKit, PASSWORD, WEEKS), code('rollback'), 'the creator, once a member has granted to him: a household exists, so it is not an unfinished first grant');
    await assert.rejects(unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS), code('rollback'), 'the member');
  });
});

// A store that answers the roster with 404 and lists no grant to `account`: the two signs a first grant that stopped would also show.
const notFound = () => new Response(JSON.stringify({ error: 'not_found' }), { status: 404, headers: { 'Content-Type': 'application/json' } });
const noList = () => new Response(JSON.stringify({ items: [], has_more: false }), { status: 200, headers: { 'Content-Type': 'application/json' } });
const hidingHousehold = account => (url, init) => {
  if (!isGet(init)) return undefined;
  if (url.includes('/docs/keyring/roster/')) return notFound();
  if (/\/docs\/keyring\?/.test(url) && new URL(url).searchParams.get('prefix') === `grant/${account}/`) return noList();
  return undefined;
};

test('9f. a roster 404 for members, share or rotate on an unlocked device: rollback', async () => {
  const h = await joined(BOTH, ['weeks']);
  await intercepting(hidingHousehold('nobody'), async () => {
    await assert.rejects(U.members(h.granter), code('rollback'));
    await assert.rejects(U.share(h.granter, h.mKit.account, { collections: ['pantry'] }), code('rollback'));
    await assert.rejects(U.rotate(h.granter, 'weeks'), code('rollback'));
  });
});

test('9g. the creator after a household rotate, with the roster and his grants hidden: rollback, because his new wrap names the vault', { skip: GROUP && CREATOR }, async () => {
  const h = await joined();
  await U.rotate(h.granter, 'weeks');
  await intercepting(hidingHousehold(h.gKit.account), () => assert.rejects(unlockAs(h.ns, h.gKit, PASSWORD, WEEKS), code('rollback')));
});

test('9h. a member whose first accept stopped after the roster key, with the roster and her grants hidden: rollback, because the key is not in her own vault', { skip: GROUP && COPY }, async () => {
  const h = await household();
  const { fingerprint } = await U.grant(h.granter, await U.joinCode(h.member), { collections: ['weeks'] });
  const stopped = (url, init) => init.method === 'PUT' && url.includes(`/docs/keyring/wrap/${h.mKit.account}/weeks.`) ? Promise.reject(new TypeError('network down')) : undefined;
  await intercepting(stopped, () => assert.rejects(U.acceptGrants(h.member, { from: fingerprint })));
  assert.equal((await keys(h.ns, `wrap/${h.mKit.account}/_roster.`)).length, 1, 'the roster key was taken first');
  await intercepting(hidingHousehold(h.mKit.account), () => assert.rejects(unlockAs(h.ns, h.mKit, HER_PASSWORD, {}), code('rollback')));
});

test('10. a member\'s grant of a kid that differs from the one the device holds: seal_failed, and the device keeps its own', async () => {
  const h = await joined();
  const her = await unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS);
  assert.equal(await U.rotate(her, 'weeks'), 'k2');   // her own k2
  await her.docs('weeks').set('weeks/2027-02-01', { monday: '2027-02-01', dinner: 'under her own k2' });
  const his = U.held(h.granter);   // a second k2 from a real member: what two racing locks that a store both answers "created" leave
  await plantGrant(h.ns, { to: h.mKit.account, toPub: U.held(her).publicKey, collection: 'weeks', kid: 'k2', raw: randomRaw(), vault: his.vault,
    from: h.gKit.account, fromPub: await pubOf(h.granter), signer: his.privateKey }).catch(() => assert.fail('the k2 grant slot was already taken'));
  await assert.rejects(U.acceptGrants(her, { from: h.fingerprint }), code('seal_failed'));
  const again = await unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS);
  assert.equal((await again.docs('weeks').get('weeks/2027-02-01')).data().dinner, 'under her own k2');
});

test('11. a collection she was never given is never granted to her by a later rotation', async () => {
  const h = await joined(BOTH, ['weeks']);
  await U.rotate(h.granter, 'pantry');
  assert.deepEqual(await keys(h.ns, `grant/${h.mKit.account}/pantry.`), []);
  await assert.rejects(unlockAs(h.ns, h.mKit, HER_PASSWORD, BOTH), code('no_wrap'));
});

test('12a. a vault the store serves outside the sealed data is ignored', async () => {
  const h = await joined();
  await h.granter.docs('weeks').set('weeks/2027-03-01', { monday: '2027-03-01', dinner: 'in the household vault' });
  const her = await intercepting(async (url, init) => {
    if (!isGet(init) || !/\/docs\/keyring\/(wrap|roster|person)\//.test(url)) return undefined;
    const r = await realFetch(url, init), reply = await r.json();
    return new Response(JSON.stringify({ ...reply, vault: 'store-vault', body: { ...reply.body, vault: 'store-vault' } }), { status: r.status, headers: r.headers });
  }, () => unlockAs(h.ns, h.mKit, HER_PASSWORD, WEEKS));
  assert.equal((await her.docs('weeks').get('weeks/2027-03-01')).data().dinner, 'in the household vault');
});

test('12b. her wraps name two vaults: seal_failed', { skip: GROUP && COPY }, async () => {
  const h = await joined(BOTH, ['weeks']);
  const her = U.held(h.member), account = h.mKit.account, raw = randomRaw();
  // A self wrap of pantry with her own genuine tag, in another vault: what a second household would leave on the same account.
  const { wrappingKey, epk } = await U.wrapCollectionKey(her.publicKey, account, 'pantry', 'k1');
  const tag = await hmac(her.privateKey, her.publicKey, account, 'ds-wrap-auth-v1', { account, collection: 'pantry', epk, kid: 'k1', raw, vault: 'another-vault' });
  await plant(h.ns, `wrap/${account}/pantry.k1`, { key: wrappingKey, kid: 'ecdh', vault: account, clear: ['epk'], writer: account }, { v: 1, collection: 'pantry', kid: 'k1', raw, epk, tag, vault: 'another-vault' });
  await assert.rejects(unlockAs(h.ns, h.mKit, HER_PASSWORD, BOTH), code('seal_failed'));
});
