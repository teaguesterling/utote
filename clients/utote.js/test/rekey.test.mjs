// v2 accounts (spec 2026-12-21-rekey-and-pairing §5): a root key in the person copy, and every other key in the ring. Against a real daemon.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash, webcrypto } from 'node:crypto';
import { Store, openBody, sealBody, toBase64 } from '../adapter.js';
import { newRoot, emptyRing, readRing, createRing, changeRing } from '../ring.js';
import * as U from '../unlock.js';
import { memoryIdb, withIdb } from './memory_idb.mjs';
U.__test.format = 1;   // the v1 tests of this suite use the plain setUp, also when one runs alone by name; setUp2 makes the v2 accounts

const { setUp, unlock, held, rotate, addCollections, changePassword, showKit, deriveUnlockKey, newAccountId, addPasskey, keepOnDevice, devices, removeDevice, makeRecoveryPack, recover, unwrapCollectionKey, __test } = U;
globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);
const realFetch = globalThis.fetch;
const COLLECTIONS = { weeks: { clear: ['monday'] } };
const PASSWORD = 'correct horse battery staple';

async function api(method, path, body, headers = {}) {
  const r = await realFetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json', ...headers }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
const KEYRING = { key: '{kind}/{who}/{what}', clear: ['pub', 'epk'] };
const init = async (app, docs) => { const ns = `conf/${app}/i-${unique()}`; await api('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { docs } }); return ns; };
const fresh = () => init(`app-${unique()}`, { weeks: { key: 'weeks/{id}', clear: ['monday'] }, meals: { key: 'meals/{id}' }, notes: { key: 'notes/{id}' }, keyring: KEYRING });
const keysSpace = () => init('keys', { keyring: KEYRING });
async function tab(ns) {
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  const idb = globalThis.indexedDB;   // the fake holds only the unlock layer's store, and the adapter would open its own
  delete globalThis.indexedDB;
  try { return await Store.connect(g.connection_string); } finally { if (idb) globalThis.indexedDB = idb; }
}
const ui = (kit, password = PASSWORD) => ({ askSecret: async () => ({ account: kit.account, password, secretKey: kit.secretKey }) });
const never = { askSecret: async () => { throw new Error('ui was called'); } };
// Every refusal of the unlock layer: the code, a status and a hint.
const code = c => e => { assert.equal(e.code, c, e.stack); assert.ok(Number.isInteger(e.status)); assert.equal(typeof e.hint, 'string'); return true; };
const shelf = () => { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k), key: i => [...m.keys()][i] ?? null, get length() { return m.size; }, all: () => [...m.entries()] }; };
const onDevice = async (device, fn) => { globalThis.localStorage = device; try { return await fn(); } finally { delete globalThis.localStorage; } };
// Replaces fetch for the length of fn. `answer(url, init)` returns a Response to take over, or undefined to pass through.
const intercepting = async (answer, fn) => { globalThis.fetch = async (url, init = {}) => (await answer(String(url), init)) ?? realFetch(url, init); try { return await fn(); } finally { globalThis.fetch = realFetch; } };
const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const isGet = init => !init.method || init.method === 'GET', isRing = url => url.includes('/docs/keyring/ring/');
// A call of a tab on the old keys, at the moment when it has just looked: the live person copy gives it no answer, so it goes on. With an answer it is keys_replaced (open_tab.test.mjs).
const unasked = fn => intercepting((url, init) => (isGet(init) && /\/docs\/keyring\/person\/[^/]+\/self$/.test(url) ? reply(503, { error: 'busy' }) : undefined), fn);
// Forces a race: `other` runs once, after `fn` has read the ring and before its first write of the ring reaches the store.
async function racing(other, fn) {
  let ran = false;
  const result = await intercepting(async (url, init) => { if (init.method === 'PUT' && isRing(url) && !ran) { ran = true; await other(); } }, fn);
  assert.ok(ran, 'the race never ran');
  return result;
}
// Every keyring document of a namespace, as key -> version, read with the root token (one page is enough for these tests).
const keyring = async ns => Object.fromEntries((await api('GET', `/ns/${ns}/docs/keyring`)).items.map(i => [i.key, i.version]));
const setUp2 = async (store, opts = {}) => { __test.format = 2; try { return await setUp(store, { collections: COLLECTIONS, password: PASSWORD, ...opts }); } finally { __test.format = 1; } };
const ringOf = store => { const me = held(store); return readRing(me.ring.ks, me.account, me.v2); };
// What a Secret Key's entry in the ring names: the exact person copy that it opens, whatever way the store writes its JSON.
const copyId = async ({ clear, meta, sealed: x }) => Buffer.from(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify([clear.pub, meta.ver, meta.parents, x.v, x.alg, x.kid, x.iv, x.ct])))).toString('base64url');
// The id of a generation comes from its root key, worked out here a second time.
const genFor = root => createHash('sha256').update('ds-gen-v2:').update(Buffer.from(root, 'base64')).digest().subarray(0, 16).toString('base64url');
const newKeys = () => { const root = newRoot(); return { root, gen: genFor(root) }; };
const bytes = (text, n) => assert.equal(Buffer.from(text, 'base64').length, n);

test('a v2 account round-trips on a second Store', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  const { account, kit } = await setUp2(a);
  await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'marker-soup' });
  assert.deepEqual(await unlock(b, { collections: COLLECTIONS, ui: ui(kit) }), { account, method: 'password' });
  assert.deepEqual((await b.docs('weeks').get('weeks/m1')).data(), { monday: 'm1', dinner: 'marker-soup' });
  await b.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'from B' });
  assert.equal((await a.docs('weeks').get('weeks/m2')).data().dinner, 'from B');
  const { root, gen, ringVersion } = held(a).v2;
  bytes(root, 32);
  assert.match(gen, /^[A-Za-z0-9_-]{22}$/);
  assert.equal(ringVersion, 1);
  assert.deepEqual(held(b).v2, held(a).v2);
  assert.deepEqual(held(b).raws, held(a).raws);
});

test('the person copy and the ring hold what the spec says', async () => {
  const ns = await fresh(), a = await tab(ns), { account, kit } = await setUp2(a), { root, gen } = held(a).v2;
  const stored = await api('GET', `/ns/${ns}/docs/keyring/person/${account}/self`);
  const seal = { key: await deriveUnlockKey(account, PASSWORD, kit.secretKey), kid: 'pw', vault: account, clear: ['pub'], writer: account };
  const copy = await openBody(seal, 'keyring', `person/${account}/self`, stored.version, stored.body);
  assert.deepEqual(Object.keys(copy).sort(), ['gen', 'private', 'pub', 'root', 'v', 'vault']);
  assert.deepEqual([copy.v, copy.root, copy.gen], [2, root, gen]);
  assert.deepEqual(stored.body.clear, { pub: copy.pub });
  const { data } = await ringOf(a), { weeks } = data.keys;
  assert.deepEqual(data, { ...emptyRing(), sk: [{ sk: kit.secretKey, copy: await copyId(stored.body) }], keys: { weeks } });
  assert.deepEqual(Object.keys(weeks.all), [weeks.newest]);
  assert.match(weeks.newest, /^k-/);
  assert.equal(weeks.vault, copy.vault);
  bytes(weeks.all[weeks.newest], 32);
});

test('a v2 account writes no wrap/ document', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  await withIdb(memoryIdb(), async () => {   // with IndexedDB, so the device lists itself: a seal under its own key, and no request
    const { account, kit } = await setUp2(a), { gen } = held(a).v2, [device] = await devices(a);
    await rotate(a, 'weeks');
    await addCollections(a, { collections: { meals: {} } });
    const before = await keyring(ns);
    assert.deepEqual(Object.keys(before).sort(), [`person/${account}/self`, `ring/${account}/${gen}`, `seal/${account}/${device.id}`]);
    await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
    assert.deepEqual(await keyring(ns), before, 'an unlock on a device that is listed writes nothing');
  });
});

test('a v2 setUp that stops before the person copy leaves no account, and the same id can be set up again', async () => {
  const ns = await fresh(), a = await tab(ns), account = newAccountId();
  await intercepting((url, init) => init.method === 'PUT' && url.includes('/docs/keyring/person/') ? reply(503, { error: 'busy' }) : undefined,
    () => assert.rejects(setUp2(a, { account }), e => e.status === 503));
  assert.equal(held(a), null);
  assert.equal(a.seals.size, 0);
  assert.deepEqual(Object.keys(await keyring(ns)).map(k => k.split('/')[0]), ['ring'], 'the ring is written before the person copy');
  const { kit } = await setUp2(a, { account });
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) });
});

test('rotate makes a new newest, and old documents still open', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), { kit } = await setUp2(a);
  await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'old' });
  const first = a.seals.get('weeks').kid, kid = await rotate(a, 'weeks');
  assert.match(kid, /^k-[A-Za-z0-9_-]{22}$/);
  assert.notEqual(kid, first);
  assert.deepEqual(a.seals.get('weeks').clear, ['monday']);
  assert.equal(held(a).v2.ringVersion, 2);
  await a.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'new' });
  assert.equal((await api('GET', `/ns/${ns}/docs/weeks/weeks/m2`)).body.sealed.kid, kid);
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
  assert.equal(b.seals.get('weeks').kid, kid);
  for (const s of [a, b]) for (const [m, dinner] of [['m1', 'old'], ['m2', 'new']]) assert.equal((await s.docs('weeks').get(`weeks/${m}`)).data().dinner, dinner);
  await assert.rejects(rotate(a, 'meals'), code('no_keys'));
  // A key that the page gave the Store by hand is not in the ring: a rotate leaves it alone.
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  a.useKeys({ notes: { key, kid: 'by-hand' } }, { vault: held(a).vault });
  await rotate(a, 'weeks');
  assert.equal(a.seals.get('notes').kid, 'by-hand');
});

test('two tabs that rotate at once lose no key', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), c = await tab(ns), { kit } = await setUp2(a);
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
  let kidB;
  const kidA = await racing(async () => { kidB = await rotate(b, 'weeks'); }, () => rotate(a, 'weeks'));
  assert.notEqual(kidA, kidB);
  const { version, data } = await ringOf(a), { newest, all } = data.keys.weeks;
  assert.equal(version, 3);
  assert.equal(Object.keys(all).length, 3);
  assert.ok(kidA in all && kidB in all);
  assert.equal(newest, kidA, 'the last one to land');
  await a.docs('weeks').set('weeks/ma', { monday: 'ma', dinner: 'A' });
  await b.docs('weeks').set('weeks/mb', { monday: 'mb', dinner: 'B' });
  assert.equal((await api('GET', `/ns/${ns}/docs/weeks/weeks/mb`)).body.sealed.kid, kidB);
  assert.equal((await a.docs('weeks').get('weeks/mb')).data().dinner, 'B', 'the tab that lost the race took the other key with its own');
  await unlock(c, { collections: COLLECTIONS, ui: ui(kit) });
  assert.equal((await c.docs('weeks').get('weeks/ma')).data().dinner, 'A');
  assert.equal((await c.docs('weeks').get('weeks/mb')).data().dinner, 'B');
});

test('calls at once on one Store lose no key in that tab', async () => {
  const ns = await fresh(), a = await tab(ns);
  await setUp2(a, { collections: { ...COLLECTIONS, meals: {} } });
  const [weeks, meals] = await Promise.all([rotate(a, 'weeks'), rotate(a, 'meals'), addCollections(a, { collections: { notes: {} } })]);
  assert.deepEqual([a.seals.get('weeks').kid, a.seals.get('meals').kid], [weeks, meals]);
  assert.ok(a.seals.has('notes'));
  assert.deepEqual(Object.keys(held(a).raws).sort(), ['meals', 'notes', 'weeks']);
  assert.equal(held(a).v2.ringVersion, (await ringOf(a)).version);
});

// The reply to unlock's read of the ring is held while a rotate starts on the same Store. A rotate that does not wait for the unlock
// finishes within the hold, and the unlock then puts its older ring back. One that waits its turn runs after the hold.
test('an unlock that read the ring before a rotate does not put the older keys back', async () => {
  const ns = await fresh(), a = await tab(ns), { kit } = await setUp2(a);
  let rotating;
  await intercepting(async (url, init) => {
    if (!isGet(init) || !isRing(url) || rotating) return undefined;
    const held = await realFetch(url, init);
    rotating = rotate(a, 'weeks');
    await Promise.race([rotating, new Promise(done => setTimeout(done, 2000))]);
    return held;
  }, async () => { await unlock(a, { collections: COLLECTIONS, ui: ui(kit) }); await rotating; });
  const kid = await rotating;
  assert.equal(a.seals.get('weeks').kid, kid);
  assert.equal(held(a).v2.ringVersion, 2);
  await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'after' });
  assert.equal((await api('GET', `/ns/${ns}/docs/weeks/weeks/m1`)).body.sealed.kid, kid);
  assert.equal((await a.docs('weeks').get('weeks/m1')).data().dinner, 'after');
});

test('rotate gives the Store the new key of a collection that a later, narrower unlock left out', async () => {
  const ns = await fresh(), a = await tab(ns), { kit } = await setUp2(a, { collections: { ...COLLECTIONS, meals: {} } });
  await unlock(a, { collections: COLLECTIONS, ui: ui(kit) });
  const kid = await rotate(a, 'meals');   // the Store still seals with it, so it can be rotated
  assert.equal(a.seals.get('meals').kid, kid);
});

test('a collection may have the name of an inherited property', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), { kit } = await setUp2(a), more = { ...COLLECTIONS, constructor: {} };
  await assert.rejects(unlock(b, { collections: more, ui: ui(kit) }), code('no_wrap'));
  assert.deepEqual(await addCollections(a, { collections: { constructor: {} } }), { added: ['constructor'] });
  await unlock(b, { collections: more, ui: ui(kit) });
  assert.equal(await rotate(b, 'constructor'), b.seals.get('constructor').kid);
  // held by hand, and not in the ring: the rotate is refused, and writes nothing
  const key = b.seals.get('weeks').key, before = await keyring(ns);
  b.useKeys({ toString: { key, kid: 'by-hand' } }, { vault: held(b).vault });
  await assert.rejects(rotate(b, 'toString'), code('no_wrap'));
  assert.deepEqual(await keyring(ns), before);
});

test('addCollections on two tabs at once gives one shared key', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), { kit } = await setUp2(a);
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
  let addedB;
  const addedA = await racing(async () => { addedB = await addCollections(b, { collections: { meals: {} } }); }, () => addCollections(a, { collections: { meals: {} } }));
  assert.deepEqual([addedA, addedB], [{ added: [] }, { added: ['meals'] }], 'only the tab that made the key says so');
  assert.equal(a.seals.get('meals').kid, b.seals.get('meals').kid);
  assert.equal(Object.keys((await ringOf(a)).data.keys.meals.all).length, 1);
  await a.docs('meals').set('meals/x', { from: 'A' });
  assert.equal((await b.docs('meals').get('meals/x')).data().from, 'A');
  assert.deepEqual(a.seals.get('weeks').clear, ['monday'], 'the keys already in use stay');
  assert.deepEqual(await addCollections(a, { collections: { meals: {} } }), { added: [] });
});

test('unlock with a collection that the ring does not hold is no_wrap', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), { kit } = await setUp2(a);
  await assert.rejects(unlock(b, { collections: { ...COLLECTIONS, meals: {} }, ui: ui(kit) }), e => code('no_wrap')(e) && e.collection === 'meals');
  assert.equal(held(b), null);
  assert.equal(b.seals.size, 0);
});

test('changePassword keeps root and gen', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), { kit } = await setUp2(a);
  await changePassword(a, { oldPassword: PASSWORD, password: 'another long password', secretKey: kit.secretKey });
  await assert.rejects(unlock(b, { collections: COLLECTIONS, ui: ui(kit) }), code('wrong_secret'));
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit, 'another long password') });
  assert.deepEqual(held(b).v2, held(a).v2);
  await rotate(b, 'weeks');
});

test('showKit reads the Secret Key from the ring', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), { kit } = await setUp2(a);
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
  assert.deepEqual(await showKit(b), kit);
});

test('an older ring than this device has seen is rollback', async () => {
  const ns = await fresh(), device = shelf();
  await onDevice(device, async () => {
    const a = await tab(ns), { account, kit } = await setUp2(a), { root, gen } = held(a).v2, at = `/ns/${ns}/docs/keyring/ring/${account}/${gen}`;
    const old = await api('GET', at);
    await rotate(a, 'weeks');
    const serveOld = (url, init) => isGet(init) && isRing(url) ? reply(200, old) : undefined;
    await intercepting(serveOld, async () => {
      await assert.rejects(rotate(a, 'weeks'), code('rollback'));
      await assert.rejects(addCollections(a, { collections: { meals: {} } }), code('rollback'));
      await assert.rejects(showKit(a), code('rollback'));
      const b = await tab(ns);   // the next page load: only Web Storage remembers
      await assert.rejects(unlock(b, { collections: COLLECTIONS, ui: ui(kit) }), code('rollback'));
      assert.equal(held(b), null);
      assert.equal(b.seals.size, 0);
    });
    assert.equal((await api('GET', at)).version, 2, 'nothing was written over the newer ring');
    // An unlock raises the floor too, not only a write.
    const c = await tab(ns);
    await unlock(c, { collections: COLLECTIONS, ui: ui(kit) });
    const floors = device.all().filter(([k]) => k.endsWith(`keyring/ring/${account}/${gen}`));
    assert.deepEqual(floors.map(([, v]) => v), ['2']);
    const secrets = [root, kit.secretKey, ...Object.values(held(a).raws.weeks)];
    for (const pair of device.all()) for (const secret of secrets) assert.ok(!pair.join('=').includes(secret), 'Web Storage holds no key');
  });
});

// A device that opened a newer ring remembers it, also when the change it read the ring for then failed.
for (const [why, fail] of [
  ['five conflicts', a => intercepting((url, init) => init.method === 'PUT' && isRing(url) ? reply(409, { error: 'conflict' }) : undefined, () => assert.rejects(rotate(a, 'weeks'), code('conflict')))],
  ['an edit that threw', async a => {
    a.useKeys({ notes: { key: a.seals.get('weeks').key, kid: 'by-hand' } }, { vault: held(a).vault });   // not in the ring, so its edit throws
    await assert.rejects(rotate(a, 'notes'), code('no_wrap'));
  }],
]) test(`a ring seen before ${why} counts for the floor`, async () => {
  const ns = await fresh(), device = shelf(), a = await tab(ns), b = await tab(ns);
  const { account, kit } = await onDevice(device, () => setUp2(a)), at = `/ns/${ns}/docs/keyring/ring/${account}/${held(a).v2.gen}`, old = await api('GET', at);
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });   // another device: it has its own floors
  await rotate(b, 'weeks');
  await onDevice(device, async () => {
    await fail(a);
    assert.equal((await api('GET', at)).version, 2, 'the failed change wrote nothing');
    await intercepting((url, init) => isGet(init) && isRing(url) ? reply(200, old) : undefined, async () => {
      await assert.rejects(rotate(a, 'weeks'), code('rollback'));
      await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) }), code('rollback'));
    });
  });
});

test('a ring below the floor that the caller names is rollback, before edit runs', async () => {
  const ks = await tab(await fresh()), account = unique(), me = newKeys();
  await createRing(ks, account, me, emptyRing());
  await readRing(ks, account, me, { atLeast: 1 });
  await assert.rejects(readRing(ks, account, me, { atLeast: 2 }), code('rollback'));
  await assert.rejects(changeRing(ks, account, me, () => { throw new Error('edit ran'); }, { atLeast: 2 }), code('rollback'));
});

test('a store that goes backward between two tries of one change is rollback', async () => {
  const ns = await fresh(), ks = await tab(ns), account = unique(), me = newKeys();
  await createRing(ks, account, me, emptyRing());
  const old = await ks.req('GET', ks.nsPath(`/docs/keyring/ring/${account}/${me.gen}`));
  await changeRing(ks, account, me, data => ({ ...data, sk: 'two' }));
  let gets = 0, edits = 0;
  await intercepting((url, init) => {
    if (init.method === 'PUT') return reply(409, { error: 'conflict' });
    if (isRing(url) && ++gets === 2) return reply(200, old);
  }, () => assert.rejects(changeRing(ks, account, me, data => { edits++; return data; }), code('rollback')));
  assert.equal(edits, 1);
});

test('shared keys: one ring holds the keys and the slot records of every slot', async () => {
  const ksNs = await keysSpace(), appA = await fresh(), appB = await fresh(), slot = async name => ({ store: await tab(ksNs), slot: name });
  const a = await tab(appA), { account, kit } = await setUp2(a, { keys: await slot('kitchen') });
  await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'A' });
  assert.deepEqual(Object.keys((await ringOf(a)).data.keys).sort(), ['_slot.kitchen', 'kitchen_weeks']);
  // a second app of the group: it has no key yet, and starts its slot
  const b = await tab(appB);
  await unlock(b, { collections: {}, ui: ui(kit), keys: await slot('pages') });
  await racing(async () => { await rotate(a, 'weeks'); }, () => addCollections(b, { collections: COLLECTIONS }));
  await b.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'B' });
  const { data } = await ringOf(b);
  assert.deepEqual(Object.keys(data.keys).sort(), ['_slot.kitchen', '_slot.pages', 'kitchen_weeks', 'pages_weeks']);
  assert.notEqual(data.keys.kitchen_weeks.vault, data.keys.pages_weeks.vault, 'one vault per slot');
  assert.notDeepEqual(held(a).raws, held(b).raws);
  for (const [ns, name, dinner] of [[appA, 'kitchen', 'A'], [appB, 'pages', 'B']]) {
    const c = await tab(ns);
    await unlock(c, { collections: COLLECTIONS, ui: ui(kit), keys: await slot(name) });
    assert.equal((await c.docs('weeks').get('weeks/m1')).data().dinner, dinner);
  }
  // a slot belongs to one app space
  await assert.rejects(unlock(await tab(appB), { collections: COLLECTIONS, ui: ui(kit), keys: await slot('kitchen') }), code('slot_taken'));
  const d = await tab(await fresh());
  await assert.rejects(unlock(d, { collections: {}, ui: ui(kit), keys: await slot('kitchen') }), code('slot_taken'));
  assert.deepEqual(Object.keys(await keyring(ksNs)).map(k => k.split('/')[0]).sort(), ['person', 'ring']);
  for (const ns of [appA, appB]) assert.deepEqual(await keyring(ns), {}, 'nothing in an app space');
  assert.equal(held(a).account, account);
});

test('a v1 account still unlocks, and stays v1', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  assert.equal(__test.format, 1);
  const { kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const before = await keyring(ns);
  __test.format = 2;   // the format that setUp writes says nothing about an account that is there
  try { await unlock(b, { collections: COLLECTIONS, ui: ui(kit) }); } finally { __test.format = 1; }
  assert.equal(held(a).v2, null);
  assert.equal(held(b).v2, null);
  assert.deepEqual(await keyring(ns), before);
  assert.ok(!Object.keys(before).some(k => k.startsWith('ring/')));
  assert.equal(await rotate(b, 'weeks'), 'k2');
});

test('the older join calls refuse on a v2 account, and write nothing', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), fake = memoryIdb();
  const { account, kit } = await setUp2(a), id = 'A'.repeat(22), joinCode = `DSJ-${'0000-'.repeat(6).slice(0, -1)}`;
  const { pub } = (await api('GET', `/ns/${ns}/docs/keyring/person/${account}/self`)).body.clear;
  // The account's real fingerprint, worked out here because joinCode refuses: so requestDevice is not refused for a wrong one.
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', Buffer.from(pub, 'base64'))).slice(0, 15), letters = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  const bits = [...digest].map(x => x.toString(2).padStart(8, '0')).join('');
  const fingerprint = `DSJ-${bits.match(/.{5}/g).map(x => letters[parseInt(x, 2)]).join('').match(/.{4}/g).join('-')}`;
  const before = await keyring(ns);
  const calls = {
    joinCode: () => U.joinCode(a), grant: () => U.grant(a, joinCode, { collections: ['weeks'] }), acceptGrants: () => U.acceptGrants(a, { from: joinCode }),
    share: () => U.share(a, 'someone', { collections: ['weeks'] }),
    requestDevice: () => U.requestDevice(a, { account, fingerprint }), 'requestDevice on a locked Store': () => U.requestDevice(b, { account, fingerprint }),
    pendingDevices: () => U.pendingDevices(a), approveDevice: () => U.approveDevice(a, id, { code: 'DSD-0000-0000', version: 1 }),
  };
  const others = { share: 'no_account' };   // the join calls name what takes their place, and share needs a paired member
  await withIdb(fake, async () => { for (const [name, call] of Object.entries(calls)) await assert.rejects(call(), code(others[name] ?? 'use_pairing'), name); });
  assert.deepEqual((await U.members(a)).map(m => [m.account, m.paired]), [[account, true]]);   // in no household: the account alone
  assert.deepEqual(await keyring(ns), before);
  assert.equal(fake.rows.size, 0, 'nothing is kept on the device');
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
});

// --- What a device keeps: device copies, the device's own seal and record, and recovery packs. ---
const NEW = 'a brand new password 2026';
const asking = (kit, password = PASSWORD, more = {}) => { const reasons = []; return { reasons, askSecret: async ({ reason }) => { reasons.push(reason); return { account: kit.account, password, secretKey: kit.secretKey }; }, ...more }; };
const onlyPassword = (password = PASSWORD) => { const reasons = []; return { reasons, askSecret: async ({ reason }) => { reasons.push(reason); if (reason !== 'approved') throw new Error(`asked for both secrets: ${reason}`); return { password }; } }; };
const copyRow = (store, account) => `${held(store).ring.ks.base}|${held(store).ring.ks.ns}|${account}`;
const devkeyRow = fake => [...fake.rows.values()].find(e => e.kind === 'devkey');
const isSeal = url => url.includes('/docs/keyring/seal/'), isPerson = url => url.includes('/docs/keyring/person/') && url.endsWith('/self');
const down = () => reply(503, { error: 'busy' });
const stopAt = (is, method = 'PUT') => (url, init) => init.method === method && is(url) ? down() : undefined;
const refusedBusy = e => e.status === 503;
// Everything a row holds that could be read from the profile's files: text as it is. A CryptoKey shows as {}, and it is not extractable.
const rowsText = fake => JSON.stringify([...fake.rows.entries()]);
// An authenticator that gives one PRF answer, and counts how often it is asked.
async function withPasskey(fn) {
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'navigator'), first = crypto.getRandomValues(new Uint8Array(32)), asked = { get: 0 };
  const answer = { rawId: new Uint8Array(4), getClientExtensionResults: () => ({ prf: { enabled: true, results: { first } } }) };
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { credentials: { create: async () => answer, get: async () => { asked.get++; return answer; } } } });
  try { return await fn(asked); } finally { saved ? Object.defineProperty(globalThis, 'navigator', saved) : delete globalThis.navigator; }
}
// What the commit of a key replacement leaves: a new ring with the present collection keys, and a v2 person copy with a new main key and
// a new Secret Key over the old copy. Nothing else is deleted or changed.
async function replaceKeys(store, account, password = PASSWORD) {
  const me = held(store), ks = me.ring.ks, v2 = newKeys(), secretKey = U.makeSecretKey(), data = emptyRing();
  for (const [name, all] of Object.entries(me.raws)) data.keys[name] = { newest: store.seals.get(name).kid, vault: me.vault, all };
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']), at = ks.nsPath(`/docs/keyring/person/${account}/self`);
  const { version } = await ks.req('GET', at);
  const seal = { key: await deriveUnlockKey(account, password, secretKey), kid: 'pw', vault: account, clear: ['pub'], writer: account };
  const body = { v: 2, ...v2, private: await crypto.subtle.exportKey('jwk', pair.privateKey), vault: me.ownVault, pub: toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))) };
  const envelope = await sealBody(seal, 'keyring', `person/${account}/self`, version + 1, [], body);
  data.sk = [{ sk: secretKey, copy: await copyId(envelope) }];
  await createRing(ks, account, v2, data);
  await ks.req('PUT', at, { body: envelope, headers: { 'If-Version': String(version) } });
  return { account, secretKey };
}

for (const [kind, keep] of [['kept', a => keepOnDevice(a)], ['passkey', a => addPasskey(a, { rp: 'localhost' })]]) test(`a ${kind} v2 copy unlocks with no question`, async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), fake = memoryIdb();
  await withIdb(fake, () => withPasskey(async asked => {
    const { account } = await setUp2(a), row = copyRow(a, account), jwk = await crypto.subtle.exportKey('jwk', held(a).privateKey);
    await keep(a);
    assert.equal(fake.rows.get(row).v, 2);
    for (const secret of [held(a).v2.root, held(a).v2.gen, jwk.d]) assert.ok(!rowsText(fake).includes(secret), 'the device keeps no secret in the clear');
    assert.deepEqual(await unlock(b, { collections: COLLECTIONS, ui: never }), { account, method: kind === 'kept' ? 'device' : 'passkey' });
    assert.equal(asked.get, kind === 'kept' ? 0 : 1);
    assert.deepEqual(held(b).v2, held(a).v2);
    assert.equal(held(b).ownVault, held(a).ownVault);
    await rotate(b, 'weeks');
    // The version is part of what the seal binds: an entry that loses it does not open as an older one.
    const { v: _v, ...older } = fake.rows.get(row);
    fake.rows.set(row, older);
    await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: never, accept: ['device', 'passkey'] }), /ui was called/);
  }));
});

test('a copy in a group keeps the account\'s own vault', async () => {
  const ksNs = await keysSpace(), app = await fresh(), slot = async () => ({ store: await tab(ksNs), slot: 'kitchen' }), a = await tab(app), b = await tab(app);
  await withIdb(memoryIdb(), async () => {
    await setUp2(a, { keys: await slot() });
    await keepOnDevice(a);
    assert.equal((await unlock(b, { collections: COLLECTIONS, ui: never, keys: await slot() })).method, 'device');
    assert.notEqual(held(b).vault, held(b).ownVault);
    assert.deepEqual([held(b).vault, held(b).ownVault], [held(a).vault, held(a).ownVault]);
  });
});

test('a v1 copy on a v2 account asks for the password', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), fake = memoryIdb();
  await withIdb(fake, async () => {
    const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
    await keepOnDevice(a);
    assert.equal(fake.rows.get(copyRow(a, account)).v, undefined, 'a v1 copy is as it was');
    const kit = await replaceKeys(a, account), asked = asking(kit);
    assert.equal((await unlock(b, { collections: COLLECTIONS, ui: asked })).method, 'password');
    assert.deepEqual(asked.reasons, ['passkey_failed']);
    assert.ok(held(b).v2);
    await keepOnDevice(b);
    assert.equal((await unlock(await tab(ns), { collections: COLLECTIONS, ui: never })).method, 'device');
  });
});

test('a device lists itself in the ring, and writes no device/ document', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), fake = memoryIdb(), other = memoryIdb(), before = Date.now();
  const { account, kit } = await withIdb(fake, () => setUp2(a, { ui: { deviceLabel: () => 'Laptop' } }));
  const id = devkeyRow(fake).id, { data } = await ringOf(a);
  assert.deepEqual(data.devices.map(d => [Object.keys(d).sort().join(), d.id, d.label]), [['at,id,label', id, 'Laptop']]);
  assert.ok(data.devices[0].at >= before && data.devices[0].at <= Date.now());
  assert.equal(held(a).v2.ringVersion, 2);
  await withIdb(fake, async () => unlock(await tab(ns), { collections: COLLECTIONS, ui: asking(kit) }));
  await withIdb(fake, async () => unlock(await tab(ns), { collections: COLLECTIONS, ui: asking(kit), accept: ['approved'] }));
  assert.equal((await ringOf(a)).data.devices.length, 1, 'one record for each device');
  await withIdb(other, () => unlock(b, { collections: COLLECTIONS, ui: asking(kit, PASSWORD, { deviceLabel: () => 'Phone' }) }));
  assert.deepEqual((await withIdb(other, () => devices(b))).map(({ at: _at, ...d }) => d),
    [{ id, label: 'Laptop', approved: true, current: false }, { id: devkeyRow(other).id, label: 'Phone', approved: true, current: true }]);
  assert.deepEqual([...new Set(Object.keys(await keyring(ns)).map(k => k.split('/')[0]))].sort(), ['person', 'ring', 'seal']);
  for (const f of [fake, other]) for (const secret of [held(a).v2.root, held(a).v2.gen, kit.secretKey]) assert.ok(!rowsText(f).includes(secret), 'the device keeps no secret in the clear');
  assert.equal(account, kit.account);
});

test('an app that does not accept the seal does not list the device', async () => {
  const ns = await fresh(), a = await tab(ns), fake = memoryIdb();
  await withIdb(fake, async () => {
    const { kit } = await setUp2(a, { accept: [] });
    await unlock(await tab(ns), { collections: COLLECTIONS, ui: asking(kit), accept: [] });
    assert.deepEqual(await devices(a), []);
    assert.equal(fake.rows.size, 0);
  });
});

test('the self seal opens with the device key only', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), fake = memoryIdb();
  await withIdb(fake, async () => {
    const { account, kit } = await setUp2(a), { id, kek, privateKey } = devkeyRow(fake), key = `seal/${account}/${id}`;
    const stored = await api('GET', `/ns/${ns}/docs/keyring/${key}`), seal = (k, kid = 'dev') => ({ key: k, kid, vault: account, clear: [], writer: account });
    assert.equal(stored.body.sealed.kid, 'dev');
    assert.deepEqual(stored.body.clear, {}, 'no ephemeral key: nothing of it is under P-256');
    assert.equal(kek.extractable, false);
    assert.equal(kek.algorithm.name, 'AES-GCM');
    assert.equal((await openBody(seal(kek), 'keyring', key, stored.version, stored.body)).sk, kit.secretKey);
    for (const p256 of [held(a).privateKey, privateKey]) for (const kid of ['dev', id]) {
      const { publicKey } = held(a), epk = toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', publicKey)));
      await assert.rejects(openBody(seal(await unwrapCollectionKey(p256, account, '_seal', kid, epk)), 'keyring', key, stored.version, stored.body), e => e.code === 'seal_failed');
    }
    const asked = onlyPassword();
    assert.deepEqual(await unlock(b, { collections: COLLECTIONS, ui: asked }), { account, method: 'approved' });
    assert.deepEqual(asked.reasons, ['approved']);
    assert.deepEqual(held(b).v2, { ...held(a).v2 });
  });
});

test('a device that was v1 keeps its id, and its v1 seal is written over', async () => {
  const ns = await fresh(), a = await tab(ns), fake = memoryIdb();
  await withIdb(fake, async () => {
    const { account, kit: old } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
    await unlock(a, { collections: COLLECTIONS, ui: asking(old) });
    const { id, kek } = devkeyRow(fake), key = `seal/${account}/${id}`;
    assert.equal(kek, undefined);
    assert.equal((await api('GET', `/ns/${ns}/docs/keyring/${key}`)).body.sealed.kid, 'ecdh');
    const kit = await replaceKeys(a, account), asked = asking(kit), b = await tab(ns);
    await unlock(b, { collections: COLLECTIONS, ui: asked });
    assert.deepEqual(asked.reasons, ['approved', 'approval_failed']);
    assert.equal(devkeyRow(fake).id, id);
    assert.deepEqual((await devices(b)).map(d => [d.id, d.approved, d.current]), [[id, true, true]]);
    const stored = await api('GET', `/ns/${ns}/docs/keyring/${key}`);
    assert.deepEqual([stored.version, stored.body.sealed.kid], [2, 'dev']);
    assert.equal((await unlock(await tab(ns), { collections: COLLECTIONS, ui: onlyPassword() })).method, 'approved');
    // A second replacement deletes the seal: the device writes over the tombstone at its next unlock.
    const next = await replaceKeys(b, account);
    await api('DELETE', `/ns/${ns}/docs/keyring/${key}`, undefined, { 'If-Version': '2' });
    await unlock(b, { collections: COLLECTIONS, ui: asking(next) });
    assert.deepEqual((await devices(b)).map(d => [d.id, d.approved]), [[id, true]]);
    assert.equal((await unlock(await tab(ns), { collections: COLLECTIONS, ui: onlyPassword() })).method, 'approved');
  });
});

for (const [what, is, listedThen] of [['ring', isRing, 0], ['seal', isSeal, 1]]) test(`a listing that stops at its ${what} write fails no setUp or unlock, and a later unlock finishes it`, async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), fake = memoryIdb();
  await withIdb(fake, async () => {
    // setUp's own ring write is version 0 to 1: only the later ones stop
    const { kit } = await intercepting((url, init) => init.headers?.['If-Version'] === '0' && isRing(url) ? undefined : stopAt(is)(url, init), () => setUp2(a));
    await intercepting(stopAt(is), () => unlock(b, { collections: COLLECTIONS, ui: asking(kit) }));
    assert.deepEqual((await devices(b)).map(d => d.approved), Array(listedThen).fill(false), 'never a seal with no record');
    await unlock(b, { collections: COLLECTIONS, ui: asking(kit) });
    assert.deepEqual((await devices(b)).map(d => d.approved), [true]);
  });
});

test('a recovery pack restores a v2 account, and sets data.pack', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), { account, kit } = await setUp2(a);
  await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'marker-soup' });
  assert.equal((await ringOf(a)).data.pack, null);
  const pack = await makeRecoveryPack(a);
  assert.equal((await ringOf(a)).data.pack, pack.made);
  assert.equal(new Date(pack.made).toISOString(), pack.made);
  const stored = await api('GET', `/ns/${ns}/docs/keyring/person/${account}/recovery`);
  const copy = await openBody({ key: await __test.recoveryKey(pack.code, account), kid: 'rc', vault: account, clear: [], writer: account }, 'keyring', `person/${account}/recovery`, stored.version, stored.body);
  assert.deepEqual(Object.keys(copy).sort(), ['gen', 'private', 'pub', 'root', 'v', 'vault']);
  assert.deepEqual([copy.v, copy.root, copy.gen], [2, held(a).v2.root, held(a).v2.gen]);
  const out = await recover(b, { account, code: pack.code, password: NEW, collections: COLLECTIONS });
  assert.notEqual(out.kit.secretKey, kit.secretKey);
  assert.deepEqual([held(b).v2.root, held(b).v2.gen], [held(a).v2.root, held(a).v2.gen]);
  assert.equal((await b.docs('weeks').get('weeks/m1')).data().dinner, 'marker-soup');
  assert.deepEqual(await showKit(a), out.kit, 'the ring holds the new Secret Key');
  await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) }), code('wrong_secret'));
  const c = await tab(ns);
  await unlock(c, { collections: COLLECTIONS, ui: ui(out.kit, NEW) });
  await rotate(c, 'weeks');
  assert.ok(!Object.keys(await keyring(ns)).some(k => k.startsWith('wrap/')));
  assert.equal((await ringOf(c)).data.pack, pack.made, 'the pack still works, so its date stays');
  await recover(await tab(ns), { account, code: pack.code, password: PASSWORD, collections: COLLECTIONS });
});

test('a second pack that stops leaves no date of a pack that is gone', async () => {
  const ns = await fresh(), a = await tab(ns), { account } = await setUp2(a), first = await makeRecoveryPack(a), isCopy = url => url.endsWith('/recovery');
  let written = false;   // the copy lands, and the ring write after it does not
  await intercepting(async (url, init) => {
    if (init.method === 'PUT' && isCopy(url)) { written = true; return undefined; }
    return written && init.method === 'PUT' && isRing(url) ? down() : undefined;
  }, () => assert.rejects(makeRecoveryPack(a), refusedBusy));
  assert.equal((await ringOf(a)).data.pack, null);
  await assert.rejects(recover(await tab(ns), { account, code: first.code, password: NEW, collections: COLLECTIONS }), code('wrong_code'));
  assert.equal((await makeRecoveryPack(a)).made, (await ringOf(a)).data.pack);
});

// The old ring is there until the clean-up. In the second case the whole replacement runs inside the old tab's call.
for (const [when, run] of [['before the call', (replace, pack) => replace().then(pack)], ['during the call', (replace, pack) => {
  let ran = false;
  return intercepting(async (url, init) => { if (isGet(init) && url.endsWith('/recovery') && !ran) { ran = true; await replace(); } }, pack);
}]]) test(`a tab whose keys were replaced ${when} makes no pack, and leaves the present pack alone`, async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), { account } = await setUp2(a), at = `/ns/${ns}/docs/keyring/ring/${account}/${held(a).v2.gen}`;
  let present;
  const replace = async () => { await unlock(b, { collections: COLLECTIONS, ui: ui(await replaceKeys(a, account)) }); present = await makeRecoveryPack(b); };
  await run(replace, () => assert.rejects(makeRecoveryPack(a), code('keys_replaced')));
  assert.equal((await api('GET', at)).version, 1, 'the old ring is as it was');
  await api('DELETE', at, undefined, { 'If-Version': '1' });
  await assert.rejects(makeRecoveryPack(a), code('keys_replaced'));
  assert.equal((await ringOf(b)).data.pack, present.made);
  await recover(await tab(ns), { account, code: present.code, password: NEW, collections: COLLECTIONS });
});

test('recover with a pack from before a rekey: the hint says that the pack is dead, and that each rekey needs a new one', async () => {
  const ns = await fresh(), a = await tab(ns), { account } = await setUp2(a, { collections: COLLECTIONS, password: PASSWORD }), pack = await makeRecoveryPack(a);
  await U.rekey(a, { password: PASSWORD, newPassword: NEW, confirmKit: async () => true });
  await __test.finishing;   // the clean-up deletes the old pack
  await assert.rejects(recover(await tab(ns), { account, code: pack.code, password: NEW, collections: COLLECTIONS }), e => code('no_recovery')(e) && /made before the keys were replaced/.test(e.hint) && /new one after each rekey/.test(e.hint) && /moveKeys/.test(e.hint));
});
test('recover with a pack from before a rekey that has not deleted it yet is no_recovery too, on the device that knows the old keys, and no alarm', async () => {
  const ns = await fresh(), a = await tab(ns), device = shelf();
  await onDevice(device, async () => {
    const { account } = await setUp2(a, { collections: COLLECTIONS, password: PASSWORD }), pack = await makeRecoveryPack(a);
    await commit(a);   // it stops before the clean-up
    await assert.rejects(recover(await tab(ns), { account, code: pack.code, password: NEW, collections: COLLECTIONS }), e => code('no_recovery')(e) && /older than the present keys/.test(e.hint));
  });
});
test('a pack that is older than the present keys is no_recovery', async () => {
  for (const make of [setUp, setUp2]) {
    const ns = await fresh(), a = await tab(ns), { account } = await make(a, { collections: COLLECTIONS, password: PASSWORD }), pack = await makeRecoveryPack(a);
    await replaceKeys(a, account);
    const before = await keyring(ns);
    await assert.rejects(recover(await tab(ns), { account, code: pack.code, password: NEW, collections: COLLECTIONS }), e => code('no_recovery')(e) && /older than the present keys/.test(e.hint));
    assert.deepEqual(await keyring(ns), before);
  }
});

test('an unused ring does not stop the recovery of a v1 account', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  await createRing(a, account, newKeys(), emptyRing());   // a key replacement that stopped before its commit
  await assert.rejects(recover(b, { account, code: U.makeRecoveryCode(), password: NEW, collections: COLLECTIONS }), code('no_recovery'));
  const pack = await makeRecoveryPack(a), { kit } = await recover(b, { account, code: pack.code, password: NEW, collections: COLLECTIONS });
  assert.equal(held(b).v2, null);
  assert.deepEqual(await showKit(b), kit);
});

for (const [what, is] of [['ring', isRing], ['person copy', isPerson]]) test(`a recover that stops at the ${what} leaves the old secrets and the pack working`, async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), { account, kit } = await setUp2(a), pack = await makeRecoveryPack(a);
  const again = () => recover(b, { account, code: pack.code, password: NEW, collections: COLLECTIONS });
  await intercepting(stopAt(is), () => assert.rejects(again(), refusedBusy));
  assert.equal(held(b), null);
  const c = await tab(ns);
  await unlock(c, { collections: COLLECTIONS, ui: ui(kit) });
  assert.deepEqual(await showKit(c), kit, 'the stopped run left another Secret Key in the ring, and the unlock put the true one back');
  const out = await again();
  assert.deepEqual(await showKit(c), out.kit);
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(out.kit, NEW) });
});

// The ring names a new Secret Key before the person copy that it opens is live. Until then every device keeps to the present one.
const keptDevice = async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), { account, kit } = await setUp2(a), pack = await makeRecoveryPack(a), fake = memoryIdb();
  await withIdb(fake, () => keepOnDevice(a));
  const again = store => recover(store, { account, code: pack.code, password: NEW, collections: COLLECTIONS });
  return { ns, a, b, account, kit, pack, fake, again };
};
const stopped = async (ns, again) => { const store = await tab(ns); await intercepting(stopAt(isPerson), () => assert.rejects(again(store), refusedBusy)); };

test('after a recover that stops at the person copy, a device with a kept copy shows and seals the Secret Key in force', async () => {
  const { ns, b, account, kit, fake, again } = await keptDevice(), c = await tab(ns);
  await stopped(ns, again);
  await withIdb(fake, async () => {
    assert.equal((await unlock(b, { collections: COLLECTIONS, ui: never })).method, 'device');
    assert.deepEqual(await showKit(b), kit);
    fake.rows.delete(copyRow(b, account));
    assert.equal((await unlock(c, { collections: COLLECTIONS, ui: onlyPassword() })).method, 'approved', 'the device sealed the one that opens the live copy');
  });
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(await showKit(c)) });
});

test('after a recover that lost to a changePassword, showKit gives the Secret Key in force', async () => {
  const { ns, a, b, kit, fake, again } = await keptDevice(), other = 'the other new password', c = await tab(ns);
  let ran = false;
  await intercepting(async (url, init) => {
    if (init.method !== 'PUT' || !isPerson(url) || ran) return;
    ran = true;
    await changePassword(a, { oldPassword: PASSWORD, password: other, secretKey: kit.secretKey });
  }, () => assert.rejects(again(c), code('conflict')));
  await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: never }));
  assert.deepEqual(await showKit(b), kit);
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(await showKit(b), other) });
});

test('an unlock with the old secrets that overlaps a whole recover leaves the new Secret Key in force', async () => {
  const { ns, a, b, kit, again } = await keptDevice(), c = await tab(ns);
  let out;
  await intercepting(async (url, init) => { if (isGet(init) && isRing(url) && !out) { out = {}; out = await again(c); } }, () => unlock(b, { collections: COLLECTIONS, ui: ui(kit) }));
  for (const store of [a, b, c]) assert.deepEqual(await showKit(store), out.kit);
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(await showKit(a), NEW) });
});

// After a whole recover the ring still names the old person copy, and the store still has it. It opens with the old Secret Key only.
async function recovered() {
  const d = await keptDevice(), at = `/ns/${d.ns}/docs/keyring/person/${d.account}/self`, old = await api('GET', at), c = await tab(d.ns), out = await d.again(c);
  assert.deepEqual([old.version, (await api('GET', at)).version], [1, 2]);
  const serving = (body, fn) => intercepting((url, init) => isGet(init) && isPerson(url) ? reply(200, body) : undefined, fn);
  return { ...d, c, out, old, serving, relabelled: { ...old, version: 2 }, rewritten: { ...old, version: 2, body: { ...old.body, meta: { ...old.body.meta, ver: 2 } } } };
}

test('showKit refuses an old person copy that the store gives a new version', async () => {
  const { c, out, serving, relabelled, rewritten } = await recovered();
  await serving(relabelled, () => assert.rejects(showKit(c), code('seal_failed')));
  await serving(rewritten, () => assert.rejects(showKit(c), code('no_secret_key')));   // the entry names the version inside the envelope too
  assert.deepEqual(await showKit(c), out.kit);
});

test('a device seals no Secret Key for an old person copy that the store gives a new version', async () => {
  const { ns, b, account, fake, serving, relabelled, rewritten } = await recovered();
  await withIdb(fake, async () => {
    for (const body of [relabelled, rewritten]) {
      await serving(body, () => unlock(b, { collections: COLLECTIONS, ui: never }));
      assert.ok(!Object.keys(await keyring(ns)).some(k => k.startsWith('seal/')));
    }
    await unlock(b, { collections: COLLECTIONS, ui: never });
    fake.rows.delete(copyRow(b, account));
    assert.equal((await unlock(await tab(ns), { collections: COLLECTIONS, ui: onlyPassword(NEW) })).method, 'approved');
  });
});

test('a device that has shown the present kit refuses the older person copy as rollback', async () => {
  const { a, b, fake, out, old, serving, rewritten } = await recovered();
  await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: never, accept: ['device'] }));
  // a copy that no entry names proves nothing, so its version does not count
  const ahead = { ...rewritten, version: 9, body: { ...rewritten.body, meta: { ...rewritten.body.meta, ver: 9 } } };
  await serving(ahead, () => assert.rejects(showKit(b), code('no_secret_key')));
  assert.deepEqual(await showKit(b), out.kit);
  await serving(old, () => assert.rejects(showKit(b), code('rollback')));
  assert.deepEqual(await showKit(a), out.kit);
});

test('changePassword names its copy in the ring first, and a stop after that leaves the old password and the kit', async () => {
  const ns = await fresh(), a = await tab(ns), { kit } = await setUp2(a), change = () => changePassword(a, { oldPassword: PASSWORD, password: NEW, secretKey: kit.secretKey });
  await intercepting(stopAt(isRing), () => assert.rejects(change(), refusedBusy));
  await intercepting(stopAt(isPerson), () => assert.rejects(change(), refusedBusy));
  assert.deepEqual((await ringOf(a)).data.sk.map(e => e.sk), [kit.secretKey, kit.secretKey]);
  assert.deepEqual(await showKit(a), kit);
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) });
  await change();
  assert.deepEqual(await showKit(a), kit);
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit, NEW) });
  assert.equal((await ringOf(a)).data.sk.length, 3, 'an unlock of a copy that the ring names adds nothing');
});

test('five stopped recovers in a row: showKit refuses, no seal is made, and an unlock with typed secrets mends it', async () => {
  const { ns, a, b, kit, fake, again } = await keptDevice(), c = await tab(ns), seals = async () => Object.keys(await keyring(ns)).filter(k => k.startsWith('seal/')).length;
  for (let i = 0; i < 5; i++) await stopped(ns, again);
  assert.equal((await ringOf(a)).data.sk.length, 4);
  await assert.rejects(showKit(a), e => code('no_secret_key')(e) && /password and the Secret Key/.test(e.hint));
  await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: never }));
  assert.equal(await seals(), 0);
  await intercepting(stopAt(isRing), () => unlock(c, { collections: COLLECTIONS, ui: ui(kit) }));   // it cannot mend the ring, and still unlocks
  await assert.rejects(showKit(c), code('no_secret_key'));
  await unlock(c, { collections: COLLECTIONS, ui: ui(kit) });
  for (const store of [a, b, c]) assert.deepEqual(await showKit(store), kit);
  assert.equal((await ringOf(a)).data.sk.length, 4);
  await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: never }));
  assert.equal(await seals(), 1);
});

test('a recover that cannot give the app its keys changes nothing', async () => {
  const { ns, b, account, kit, pack } = await keptDevice(), before = await keyring(ns);
  await assert.rejects(recover(b, { account, code: pack.code, password: NEW, collections: { ...COLLECTIONS, meals: {} } }), e => code('no_wrap')(e) && e.collection === 'meals');
  assert.deepEqual(await keyring(ns), before);
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) });
  // the same for a slot of another app space
  const ksNs = await keysSpace(), slot = async () => ({ store: await tab(ksNs), slot: 'kitchen' }), g = await tab(await fresh()), h = await tab(await fresh());
  const made = await setUp2(g, { keys: await slot() }), { code: word } = await makeRecoveryPack(g), then = await keyring(ksNs);
  await assert.rejects(recover(h, { account: made.account, code: word, password: NEW, collections: COLLECTIONS, keys: await slot() }), code('slot_taken'));
  assert.deepEqual(await keyring(ksNs), then);
});

// Another device makes a whole pack after the first one's copy landed, at the first one's next read or write of the ring.
for (const method of ['GET', 'PUT']) test(`of two packs at once, the ring keeps the date of the one that opens (at a ${method} of the ring)`, async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), { account, kit } = await setUp2(a);
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
  let landed = false, other = null;
  await intercepting(async (url, init) => {
    if (init.method === 'PUT' && url.endsWith('/recovery')) landed = true;
    else if (landed && !other && isRing(url) && (init.method ?? 'GET') === method) { other = {}; await new Promise(done => setTimeout(done, 5)); other = await makeRecoveryPack(b); }
  }, () => makeRecoveryPack(a));
  assert.equal((await ringOf(a)).data.pack, other.made);
  await recover(await tab(ns), { account, code: other.code, password: NEW, collections: COLLECTIONS });
});

test('after a recover, a device whose seal holds the old Secret Key asks for both once', async () => {
  const ns = await fresh(), a = await tab(ns), fake = memoryIdb();
  const { account } = await withIdb(fake, () => setUp2(a)), pack = await makeRecoveryPack(a);
  const { kit } = await recover(await tab(ns), { account, code: pack.code, password: NEW, collections: COLLECTIONS });
  await withIdb(fake, async () => {
    const asked = asking(kit, NEW);
    await unlock(await tab(ns), { collections: COLLECTIONS, ui: asked });
    assert.deepEqual(asked.reasons, ['approved', 'approval_failed']);
    assert.equal((await unlock(await tab(ns), { collections: COLLECTIONS, ui: onlyPassword(NEW) })).method, 'approved');
    assert.equal((await devices(a)).length, 1);
  });
});

test('removeDevice deletes the seal and the ring record', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), mine = memoryIdb(), theirs = memoryIdb();
  const { account, kit } = await withIdb(mine, () => setUp2(a));
  await withIdb(theirs, () => unlock(b, { collections: COLLECTIONS, ui: asking(kit) }));
  const id = devkeyRow(theirs).id, seal = `seal/${account}/${id}`;
  await withIdb(mine, async () => {
    await assert.rejects(removeDevice(a, 'A'.repeat(22)), code('no_request'));
    await assert.rejects(removeDevice(a, 'no id'), code('no_request'));
    // A stop between the two: the seal is gone, and the device is still listed.
    await intercepting(stopAt(isRing), () => assert.rejects(removeDevice(a, id), refusedBusy));
    assert.ok(!(seal in await keyring(ns)) || (await api('GET', `/ns/${ns}/docs/keyring`)).items.find(i => i.key === seal).deleted);
    assert.deepEqual((await devices(a)).map(d => [d.id === id, d.approved]), [[false, true], [true, false]]);
    assert.deepEqual(await removeDevice(a, id), { grants: [] });
    assert.deepEqual((await devices(a)).map(d => d.id), [devkeyRow(mine).id]);
    await assert.rejects(removeDevice(a, id), code('no_request'));
  });
  // The removed device can still use the secrets that a person types, and does not list itself again.
  await withIdb(theirs, async () => {
    const asked = asking(kit);
    await unlock(await tab(ns), { collections: COLLECTIONS, ui: asked });
    assert.deepEqual(asked.reasons, ['new_device']);
  });
  assert.equal((await ringOf(a)).data.devices.length, 1);
  // This device's own: its key and its kept copy go too.
  await withIdb(mine, async () => {
    await keepOnDevice(a);
    await removeDevice(a, devkeyRow(mine).id);
    assert.equal(mine.rows.size, 0);
    assert.deepEqual(await devices(a), []);
  });
});

test('a store cannot make a removed device list itself again', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), c = await tab(ns), theirs = memoryIdb(), { account, kit } = await setUp2(a);
  await withIdb(theirs, () => unlock(b, { collections: COLLECTIONS, ui: asking(kit) }));
  const { id } = devkeyRow(theirs), old = await api('GET', `/ns/${ns}/docs/keyring/seal/${account}/${id}`);
  await removeDevice(a, id);
  const before = await keyring(ns), asked = asking(kit), bad = { ...old, body: { ...old.body, sealed: { ...old.body.sealed, ct: toBase64(new Uint8Array(40)) } } };
  await withIdb(theirs, () => intercepting((url, init) => isGet(init) && isSeal(url) ? reply(200, bad) : undefined, () => unlock(c, { collections: COLLECTIONS, ui: asked })));
  assert.deepEqual(asked.reasons, ['new_device']);
  assert.deepEqual((await ringOf(a)).data.devices, []);
  assert.deepEqual(await keyring(ns), before, 'no record and no seal');
});

test('ring changes of one Store at once all land, and none waits for itself', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), mine = memoryIdb(), theirs = memoryIdb();
  const { kit } = await withIdb(mine, () => setUp2(a));
  await withIdb(theirs, () => unlock(b, { collections: COLLECTIONS, ui: asking(kit) }));
  const { id } = devkeyRow(theirs);
  const [kid, pack] = await withIdb(mine, () => Promise.all([rotate(a, 'weeks'), makeRecoveryPack(a), removeDevice(a, id), addCollections(a, { collections: { meals: {} } }), unlock(a, { collections: COLLECTIONS, ui: asking(kit) })]));
  const { version, data } = await ringOf(a);
  assert.deepEqual([data.keys.weeks.newest, data.pack, data.devices.length, 'meals' in data.keys], [kid, pack.made, 1, true]);
  assert.equal(a.seals.get('weeks').kid, kid);
  assert.equal(held(a).v2.ringVersion, version);
});

test('no secret of a device or a pack reaches a request or Web Storage', async () => {
  const ns = await fresh(), device = shelf(), sent = [], a = await tab(ns), b = await tab(ns);
  let secrets;
  await withIdb(memoryIdb(), () => onDevice(device, () => intercepting((url, init) => { sent.push(url, String(init.body ?? '')); }, async () => {
    const { account, kit } = await setUp2(a);
    await keepOnDevice(a);
    const pack = await makeRecoveryPack(a), out = await recover(b, { account, code: pack.code, password: NEW, collections: COLLECTIONS });
    const jwk = await crypto.subtle.exportKey('jwk', held(a).privateKey);
    secrets = [held(a).v2.root, kit.secretKey, out.kit.secretKey, pack.code, jwk.d, PASSWORD, NEW, ...Object.values(held(a).raws.weeks)];
  })));
  for (const secret of secrets) {
    assert.ok(!sent.join('\n').includes(secret), 'a request carried a secret');
    for (const pair of device.all()) assert.ok(!pair.join('=').includes(secret), 'Web Storage holds a secret');
  }
});

// --- rekey, to the commit (spec §6 steps 1 to 5): every key of the account is replaced, for a v1 and for a v2 account. ---
const { rekey } = U;
const FORMATS = [['v1', setUp], ['v2', setUp2]];
const start = async (make, opts = {}) => { const ns = await fresh(), a = await tab(ns); return { ns, a, ...await make(a, { collections: COLLECTIONS, password: PASSWORD, ...opts }) }; };
const replace = (store, more = {}) => rekey(store, { password: PASSWORD, newPassword: NEW, confirmKit: async () => true, ...more });
const opens = async (ns, kit, password, opts = {}) => { const s = await tab(ns); await unlock(s, { collections: COLLECTIONS, ui: ui(kit, password), ...opts }); return s; };
const refusesKit = (ns, kit, password) => assert.rejects(opens(ns, kit, password), code('wrong_secret'));
const personAt = (ns, account) => `/ns/${ns}/docs/keyring/person/${account}/self`;
const stopping = async (step, fn) => { assert.equal(__test.stop, null); __test.stop = step; try { await assert.rejects(fn(), new RegExp(`stopped after ${step}`)); } finally { __test.stop = null; } };
// rekey up to its commit, as if the page went away there: the old documents are all still on the store.
const commit = async (store, more = {}) => {
  let kit;
  await stopping('commit', () => replace(store, { ...more, confirmKit: async k => { kit = k; return more.confirmKit ? more.confirmKit(k) : true; } }));
  return { account: kit.account, kit };
};
// What unlock starts in the background can delete nothing here, so the old documents stay for the test.
const noCleanup = fn => intercepting((url, init) => init.method === 'DELETE' ? down() : undefined, async () => { const result = await fn(); await __test.finishing; return result; });
const isCommit = (url, init) => init.method === 'PUT' && isPerson(url);
const offline = () => { throw new TypeError('fetch failed'); };
const jwkOf = async store => crypto.subtle.exportKey('jwk', held(store).privateKey);
const generation = async store => { const me = held(store), pub = toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', me.publicKey))); return { v: me.v2 ? 2 : 1, root: me.v2?.root ?? null, gen: me.v2?.gen ?? null, private: await jwkOf(store), pub }; };
const same = (x, y) => assert.deepEqual([x.v, x.root, x.gen, x.private.d, x.pub], [y.v, y.root, y.gen, y.private.d, y.pub]);
// What a thief with a grant and the old secrets does: the old person copy again, sealed for the version that comes next.
async function writeBack(ns, account, old, kit, password = PASSWORD) {
  const seal = { key: await deriveUnlockKey(account, password, kit.secretKey), kid: 'pw', vault: account, clear: ['pub'], writer: account }, key = `person/${account}/self`;
  const body = await openBody(seal, 'keyring', key, old.version, old.body), { version } = await api('GET', personAt(ns, account));
  await api('PUT', personAt(ns, account), await sealBody(seal, 'keyring', key, version + 1, [], body), { 'If-Version': String(version) });
}

for (const [format, make] of FORMATS) {
  test(`${format}: after rekey the new kit unlocks, the old kit is wrong_secret, and every document opens`, async () => {
    const { ns, a, account, kit } = await start(make, { collections: { ...COLLECTIONS, meals: {} } }), both = { collections: { ...COLLECTIONS, meals: {} } };
    await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'first key' });
    await rotate(a, 'weeks');
    await a.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'second key' });
    await a.docs('meals').set('meals/x', { from: 'meals' });
    const shown = [], out = await replace(a, { confirmKit: async k => { shown.push(k); return true; } });
    assert.deepEqual(out, { account, kit: shown[0], inForce: 'new' });
    assert.equal(shown.length, 1);
    assert.notEqual(out.kit.secretKey, kit.secretKey);
    assert.deepEqual({ ...out.kit, secretKey: null }, { ...kit, secretKey: null });
    const b = await opens(ns, out.kit, NEW, both);
    await refusesKit(ns, kit, PASSWORD);
    await refusesKit(ns, kit, NEW);
    await refusesKit(ns, out.kit, PASSWORD);
    for (const s of [a, b]) {
      for (const [m, dinner] of [['m1', 'first key'], ['m2', 'second key']]) assert.equal((await s.docs('weeks').get(`weeks/${m}`)).data().dinner, dinner);
      assert.equal((await s.docs('meals').get('meals/x')).data().from, 'meals');
      assert.deepEqual(await showKit(s), out.kit);
    }
    assert.deepEqual(held(a).v2, held(b).v2);
    assert.deepEqual(a.seals.get('weeks').clear, ['monday']);
    assert.ok(!Object.keys(await keyring(ns)).some(k => /^(wrap|device)\//.test(k)) || format === 'v1', 'a v2 account gets no wrap');
    await rotate(b, 'weeks');   // the new ring takes changes
  });

  test(`${format}: the new ring and person copy hold what the spec says`, async () => {
    const { ns, a, account } = await start(make), fake = memoryIdb();
    await rotate(a, 'weeks');
    await withIdb(fake, async () => unlock(a, { collections: COLLECTIONS, ui: ui(await showKit(a)) }));   // a seal, and on v1 a request
    await makeRecoveryPack(a);
    const before = await keyring(ns), was = await generation(a), old = structuredClone(held(a).raws.weeks), { vault } = held(a), person = await personFor(ns, account);
    const { kit } = await commit(a), { version, data } = await ringOf(a), now = await generation(a), stored = await personFor(ns, account);
    assert.equal(version, 1);
    assert.equal(stored.version, person.version + 1);
    const { weeks } = data.keys, { [weeks.newest]: made, ...rest } = weeks.all;
    assert.deepEqual(rest, old, 'the old keys stay');
    bytes(made, 32);
    assert.match(weeks.newest, /^k-/);
    assert.equal(weeks.vault, vault);
    assert.equal(data.past.length, 1);
    assert.deepEqual(Object.keys(data.past[0]).sort(), ['gen', 'private', 'pub', 'root', 'v']);
    same(data.past[0], was);
    assert.notEqual(now.pub, was.pub);
    assert.notEqual(now.root, was.root);
    assert.deepEqual(data.sk, [{ sk: kit.secretKey, copy: await copyId(stored.body) }]);
    assert.deepEqual([data.roster, data.pack], [null, null]);
    assert.deepEqual(data.devices, [{ id: devkeyRow(fake).id, label: '', joined: false }], 'the earlier device, marked as not joined');
    delete before[`person/${account}/self`];
    assert.deepEqual(Object.fromEntries(data.todo.map(t => [t.key, t.version])), before, 'every old document, at its version');
    assert.ok(data.todo.length >= 3);
    for (const [key, version_] of Object.entries(before)) assert.equal((await keyring(ns))[key], version_, 'nothing is deleted or changed yet');
  });

  test(`${format}: a new write names a kid that the old keys do not hold`, async () => {
    const { ns, a, kit } = await start(make, { collections: { ...COLLECTIONS, meals: {} } });
    await unlock(a, { collections: COLLECTIONS, ui: ui(kit) });   // a narrower unlock: the Store still seals meals
    const old = { weeks: { ...a.seals.get('weeks').older, [a.seals.get('weeks').kid]: 1 }, meals: { [a.seals.get('meals').kid]: 1 } };
    await replace(a);
    for (const name of ['weeks', 'meals']) {
      await a.docs(name).set(`${name}/new`, { monday: 'x', from: 'new' });
      const { kid } = (await api('GET', `/ns/${ns}/docs/${name}/${name}/new`)).body.sealed;
      assert.ok(!(kid in old[name]), `${name} is sealed under ${kid}`);
      assert.equal(kid, (await ringOf(a)).data.keys[name].newest);
    }
  });

  for (const [when, stop] of [
    ['after ring', a => stopping('ring', () => replace(a))],
    ['at the kit', a => assert.rejects(replace(a, { confirmKit: async () => { throw new Error('the page went away'); } }), /the page went away/)],
    ['after the kit', a => stopping('kit', () => replace(a))],
    ['at the write of the ring', a => intercepting(stopAt(isRing), () => assert.rejects(replace(a), refusedBusy))],
  ]) test(`${format}: a stop ${when} leaves the old kit working, and a second rekey succeeds`, async () => {
    const { ns, a, account, kit } = await start(make), before = await personFor(ns, account), seal = a.seals.get('weeks');
    await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'old' });
    await stop(a);
    assert.deepEqual(await personFor(ns, account), before);
    assert.equal(a.seals.get('weeks'), seal, 'the Store keeps its keys');
    const b = await opens(ns, kit);
    assert.equal(held(b).v2 === null, format === 'v1');
    assert.deepEqual(await showKit(b), kit);
    const { kit: next, inForce } = await replace(b);
    assert.equal(inForce, 'new');
    assert.equal((await (await opens(ns, next, NEW)).docs('weeks').get('weeks/m1')).data().dinner, 'old');
    assert.equal((await ringOf(b)).data.past.length, 1, 'the stopped run is no generation');
  });

  test(`${format}: a stop after the commit leaves the new kit working`, async () => {
    const { ns, a, kit } = await start(make);
    let next;
    await stopping('commit', () => replace(a, { confirmKit: async k => { next = k; return true; } }));
    await opens(ns, next, NEW);
    await refusesKit(ns, kit);
  });

  test(`${format}: confirmKit that does not give true changes nothing`, async () => {
    const { ns, a, account, kit } = await start(make), before = await personFor(ns, account), me = held(a), seal = a.seals.get('weeks');
    for (const answer of [false, undefined, 'yes', 1]) assert.equal((await replace(a, { confirmKit: async () => answer })).inForce, 'old');
    assert.deepEqual(await personFor(ns, account), before);
    assert.equal(held(a), me);
    assert.equal(a.seals.get('weeks'), seal);
    assert.deepEqual(await showKit(await opens(ns, kit)), kit);
  });

  test(`${format}: a lost reply to the commit gives inForce new`, async () => {
    const { ns, a, kit } = await start(make);
    const out = await intercepting(async (url, init) => { if (isCommit(url, init)) { assert.ok((await realFetch(url, init)).ok); offline(); } }, () => replace(a));
    assert.equal(out.inForce, 'new');
    assert.ok(held(a).v2, 'the Store has the new keys');
    assert.deepEqual(held(await opens(ns, out.kit, NEW)).v2, held(a).v2);
    await refusesKit(ns, kit);
  });

  test(`${format}: a commit that never arrives gives inForce old`, async () => {
    const { ns, a, kit } = await start(make), me = held(a);
    const out = await intercepting((url, init) => isCommit(url, init) ? offline() : undefined, () => replace(a));
    assert.equal(out.inForce, 'old');
    assert.equal(held(a), me);
    await opens(ns, kit);
    await refusesKit(ns, out.kit, NEW);
  });

  for (const landed of [true, false]) test(`${format}: with no network after the commit was ${landed ? 'written' : 'lost'}, rekey says that the kit in force is not known`, async () => {
    const { ns, a, kit } = await start(make);
    let cut = false, error;
    await intercepting(async (url, init) => {
      if (isCommit(url, init)) { cut = true; if (landed) await realFetch(url, init); }
      if (cut) offline();
    }, () => assert.rejects(replace(a), e => { error = e; return code('kit_unknown')(e); }));
    assert.match(error.hint, /not known/);
    assert.match(error.hint, /both/);
    assert.ok(!JSON.stringify({ ...error }).includes(error.kit.secretKey), 'a page that logs the error does not log the kit');
    await opens(ns, ...(landed ? [error.kit, NEW] : [kit]));
  });

  // The other device's whole rekey runs while the first waits for its person.
  test(`${format}: two rekeys at once: one says new, the other says other, and the winner's kit unlocks`, async () => {
    const { ns, a, kit } = await start(make), b = await opens(ns, kit), me = held(a), other = 'the password of the other device';
    let won;
    const lost = await replace(a, { confirmKit: async () => { won = await replace(b, { newPassword: other }); return true; } });
    assert.deepEqual([won.inForce, lost.inForce], ['new', 'other']);
    assert.equal(held(a), me, 'the one that lost takes no keys');
    await opens(ns, won.kit, other);
    await refusesKit(ns, lost.kit, NEW);
    await refusesKit(ns, kit);
    await assert.rejects(replace(a), code('keys_replaced'));
    // The same when the person of the one that lost says no: its old kit does not work, so it does not say so.
    const c = await opens(ns, won.kit, other), d = await opens(ns, won.kit, other);
    const no = await replace(c, { password: other, confirmKit: async () => { await replace(d, { password: other }); return false; } });
    assert.equal(no.inForce, 'other');
  });

  test(`${format}: a wrong password is wrong_secret, and nothing is written`, async () => {
    const { ns, a } = await start(make), before = await keyring(ns), confirmKit = async () => { throw new Error('a kit was shown'); };
    await assert.rejects(replace(a, { password: 'not the password', confirmKit }), code('wrong_secret'));
    for (const bad of [{ password: '' }, { newPassword: undefined }, { newPassword: '  ' }, { confirmKit: undefined }]) await assert.rejects(replace(a, { confirmKit, ...bad }), code('bad_input'));
    await assert.rejects(replace(await tab(ns)), code('locked'));
    assert.deepEqual(await keyring(ns), before);
  });

  test(`${format}: a read that fails stops rekey before any write`, async () => {
    const { ns, a } = await start(make), before = await keyring(ns);
    for (const is of format === 'v1' ? [url => url.includes('/wrap/') && url.endsWith('/weeks.k1'), url => url.includes('prefix=seal'), url => url.includes('_sk')] : [isRing, url => url.includes('prefix=seal')])
      await intercepting((url, init) => isGet(init) && is(decodeURIComponent(url)) ? down() : undefined, () => assert.rejects(replace(a), refusedBusy));
    assert.deepEqual(await keyring(ns), before);
  });

  test(`${format}: no secret of a rekey is in a request or Web Storage`, async () => {
    const { a, kit } = await start(make), device = shelf(), sent = [], was = await generation(a), old = Object.values(held(a).raws.weeks);
    const out = await onDevice(device, () => intercepting((url, init) => { sent.push(url, String(init.body ?? ''), JSON.stringify(init.headers ?? {})); }, () => replace(a)));
    const now = await generation(a), bare = k => k.replace(/^DS1-/, '').replaceAll('-', '');
    const secrets = [PASSWORD, NEW, kit.secretKey, out.kit.secretKey, bare(kit.secretKey), bare(out.kit.secretKey), was.root, was.private.d, now.root, now.private.d, ...old, ...Object.values(held(a).raws.weeks)].filter(Boolean);
    assert.ok(sent.length > 6 && device.all().length);
    for (const secret of secrets) {
      assert.ok(!sent.join('\n').includes(secret), 'a request carried a secret');
      for (const pair of device.all()) assert.ok(!pair.join('=').includes(secret), 'Web Storage holds a secret');
    }
  });

  test(`${format}: a device with a kept copy runs rekey, and a kept copy of the old keys asks for the new kit`, async () => {
    const { ns, a, account } = await start(make), fake = memoryIdb(), b = await tab(ns), c = await tab(ns);
    await withIdb(fake, async () => {
      await keepOnDevice(a);
      assert.equal((await unlock(b, { collections: COLLECTIONS, ui: never })).method, 'device');
      const { kit } = await replace(b), asked = asking(kit, NEW);
      assert.equal((await unlock(c, { collections: COLLECTIONS, ui: asked })).method, 'approved');
      assert.deepEqual(asked.reasons, ['approved'], 'the device that ran rekey has a seal under its own key, and the old copy did not open the account');
      assert.deepEqual([held(c).v2.root, held(c).v2.gen], [held(b).v2.root, held(b).v2.gen]);
      await keepOnDevice(b);   // the Store that ran rekey holds what a copy needs
      assert.deepEqual(await unlock(await tab(ns), { collections: COLLECTIONS, ui: never }), { account, method: 'device' });
      assert.deepEqual((await devices(c)).map(d => [d.approved, d.current]), [[true, true]]);
    });
  });

  test(`${format}: a password that another device changed at step 4 is other, and its password works`, async () => {
    const { ns, a, kit } = await start(make), b = await opens(ns, kit), other = 'the other new password';
    const out = await replace(a, { confirmKit: async () => { await changePassword(b, { oldPassword: PASSWORD, password: other, secretKey: kit.secretKey }); return true; } });
    assert.equal(out.inForce, 'other');
    await opens(ns, kit, other);
    await refusesKit(ns, out.kit, NEW);
  });

  test(`${format}: a collection that the same Store added at step 4 is not sealed under its old key`, async () => {
    const { ns, a } = await start(make);
    const { inForce } = await replace(a, { confirmKit: async () => { await addCollections(a, { collections: { meals: {} } }); return true; } });
    assert.equal(inForce, 'new');
    await assert.rejects(a.docs('meals').set('meals/x', { from: 'A' }), e => e.code === 'no_keys');
    assert.deepEqual((await api('GET', `/ns/${ns}/docs/meals`)).items, []);
    await a.docs('weeks').set('weeks/m1', { monday: 'm1' });
  });

  // §6a: the thief has a grant that works, the old password and the old Secret Key.
  test(`${format}: a device that holds the new keys refuses the old person copy that a thief writes back`, async () => {
    const { ns, a, account, kit } = await start(make), pack = await makeRecoveryPack(a), old = await personFor(ns, account), device = shelf(), fake = memoryIdb(), aged = memoryIdb();
    await withIdb(aged, () => keepOnDevice(a));   // a copy of the old keys that this device never replaced
    const rekeyed = await onDevice(device, () => commit(a));
    const b = await noCleanup(() => onDevice(device, () => withIdb(fake, async () => { const s = await opens(ns, rekeyed.kit, NEW); await __test.finishing; await keepOnDevice(s); return s; }))), state = held(b), seal = b.seals.get('weeks');
    await writeBack(ns, account, old, kit);
    const stolen = await personFor(ns, account), before = await keyring(ns);
    await onDevice(device, async () => {
      const refused = async (fn, c = 'rollback') => { const s = await tab(ns); await assert.rejects(fn(s), code(c)); assert.equal(held(s), null); assert.equal(s.seals.size, 0); };
      const asked = asking(rekeyed.kit, NEW);
      await withIdb(fake, () => refused(s => unlock(s, { collections: COLLECTIONS, ui: asked }), 'wrong_secret'));
      assert.ok(['passkey_failed', 'approval_failed'].includes(asked.reasons.at(-1)), 'its kept copy of the new keys does not open an account with the old ones');
      await withIdb(fake, () => refused(s => unlock(s, { collections: COLLECTIONS, ui: asking(kit) })));
      await withIdb(aged, () => refused(s => unlock(s, { collections: COLLECTIONS, ui: never })));
      await refused(s => recover(s, { account, code: pack.code, password: PASSWORD, collections: COLLECTIONS }));
      // the open tab
      for (const s of [a, b]) {
        await assert.rejects(changePassword(s, { oldPassword: PASSWORD, password: 'yet another password', secretKey: kit.secretKey }), code('rollback'));
        await assert.rejects(unlock(s, { collections: COLLECTIONS, ui: ui(kit) }), code('rollback'));
        await assert.rejects(makeRecoveryPack(s), code('rollback'));
        await assert.rejects(showKit(s), code('rollback'));
      }
    });
    assert.equal(held(b), state);
    assert.equal(b.seals.get('weeks'), seal);
    assert.deepEqual(await keyring(ns), before, 'nothing was written');
    assert.deepEqual(await personFor(ns, account), stolen);
  });
}

// The thief also holds the old root key, so the old ring can say anything: that it is newer, and that the present keys are old.
test('a thief who also writes the old ring does not bring the old keys back', async () => {
  const { ns, a, account, kit } = await start(setUp2), old = await personFor(ns, account), was = { ...held(a).v2 }, device = shelf(), aged = memoryIdb();
  await withIdb(aged, () => keepOnDevice(a));
  await onDevice(device, () => commit(a));
  const { gen } = held(a).v2, entry = g => ({ v: 2, root: 'x', gen: g, private: {}, pub: 'x' });
  await changeRing(await tab(ns), account, was, data => ({ ...data, past: [entry(gen), entry(newKeys().gen), entry(newKeys().gen)] }));
  await writeBack(ns, account, old, kit);
  await onDevice(device, async () => {
    for (const fn of [s => withIdb(aged, () => unlock(s, { collections: COLLECTIONS, ui: never })), s => unlock(s, { collections: COLLECTIONS, ui: ui(kit) })]) {
      const s = await tab(ns);
      await assert.rejects(fn(s), code('rollback'));
      assert.equal(held(s), null);
    }
    const now = held(a);
    await assert.rejects(rotate(a, 'weeks'), code('rollback'));   // the tab that is open keeps the new keys
    assert.equal(held(a), now);
  });
});

test('a tab whose keys were replaced in another tab of the device changes no ring', async () => {
  await onDevice(shelf(), async () => {
    const { ns, a, kit } = await start(setUp2), b = await opens(ns, kit), { version } = await ringOf(b);
    await commit(a);
    await assert.rejects(rotate(b, 'weeks'), code('keys_replaced'));
    assert.equal((await ringOf(b)).version, version);
  });
});
const personFor = (ns, account) => api('GET', personAt(ns, account));

test('a second rekey keeps both generations in past, and what the first left to delete', async () => {
  const { ns, a, account } = await start(setUp);
  await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'v1' });
  const first = await generation(a);
  await commit(a);
  const second = await generation(a), { version, data: { todo } } = await ringOf(a);
  await a.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'v2' });
  const { kit } = await commit(a, { password: NEW, newPassword: PASSWORD });
  const { data } = await ringOf(a);
  assert.equal(data.past.length, 2);
  same(data.past[0], first); same(data.past[1], second);
  assert.deepEqual(data.todo, [...todo, { key: `ring/${account}/${second.gen}`, version }]);
  const b = await opens(ns, kit);
  for (const [m, dinner] of [['m1', 'v1'], ['m2', 'v2']]) assert.equal((await b.docs('weeks').get(`weeks/${m}`)).data().dinner, dinner);
});

test('an account with no stored Secret Key is no_secret_key, and nothing is written', async () => {
  const one = await start(setUp);
  await api('DELETE', `/ns/${one.ns}/docs/keyring/wrap/${one.account}/_sk.k1`, undefined, { 'If-Version': '1' });
  const two = await start(setUp2), me = held(two.a);
  await changeRing(two.a, two.account, me.v2, data => ({ ...data, sk: [] }));
  for (const { ns, a } of [one, two]) {
    const before = await keyring(ns);
    await assert.rejects(replace(a), code('no_secret_key'));
    assert.deepEqual(await keyring(ns), before);
  }
});

test('a ring that names a household in an unknown form is bad_input, and a store that hides the household of a v1 account is a rollback', async () => {
  const { ns, a, kit } = await start(setUp), b = await tab(ns);
  await setUp(b, { collections: {}, password: PASSWORD });
  await U.grant(a, await U.joinCode(b), { collections: ['weeks'] });
  const c = await opens(ns, kit);
  const two = await start(setUp2);
  await changeRing(two.a, two.account, held(two.a).v2, data => ({ ...data, keys: { ...data.keys, _roster: { newest: 'r1', vault: 'v', all: { r1: 'x' } } } }));
  const before = await keyring(two.ns);
  await assert.rejects(replace(two.a), code('bad_input'));
  assert.deepEqual(await keyring(two.ns), before);
  // a store that hides the roster key does not make the account one on its own
  await intercepting(async (url, init) => {
    if (!isGet(init) || !url.includes('/docs/keyring?')) return undefined;
    const page = await (await realFetch(url, init)).json();
    return reply(200, { ...page, items: page.items.filter(i => !i.key.includes('_roster')) });
  }, () => assert.rejects(replace(c), code('rollback')));
});

for (const [format, make] of FORMATS) test(`${format}: shared keys: one rekey covers the slots that this app did not open`, async () => {
  const ksNs = await keysSpace(), appA = await fresh(), appB = await fresh(), slot = async name => ({ store: await tab(ksNs), slot: name });
  const a = await tab(appA), b = await tab(appB), { kit } = await make(a, { collections: COLLECTIONS, password: PASSWORD, keys: await slot('kitchen') });
  await unlock(b, { collections: {}, ui: ui(kit), keys: await slot('pages') });
  await addCollections(b, { collections: COLLECTIONS });
  await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'A' });
  await b.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'B' });
  const vaults = [held(a).vault, held(b).vault], old = [held(a).raws.weeks, held(b).raws.weeks];
  const out = await replace(a), { data } = await ringOf(a);
  assert.deepEqual(Object.keys(data.keys).sort(), ['_slot.kitchen', '_slot.pages', 'kitchen_weeks', 'pages_weeks']);
  for (const [i, name, ns] of [[0, 'kitchen', appA], [1, 'pages', appB]]) {
    assert.deepEqual(data.keys[`_slot.${name}`], { newest: name, vault: vaults[i], all: { [name]: Buffer.from(ns).toString('base64') } }, 'the slot record is as it was');
    const { newest, vault, all: { [newest]: made, ...rest } } = data.keys[`${name}_weeks`];
    assert.deepEqual([vault, rest], [vaults[i], old[i]]);
    bytes(made, 32);
    const c = await opens(ns, out.kit, NEW, { keys: await slot(name) });
    assert.equal((await c.docs('weeks').get('weeks/m1')).data().dinner, 'AB'[i]);
    await c.docs('weeks').set('weeks/m2', { monday: 'm2' });
    assert.equal((await api('GET', `/ns/${ns}/docs/weeks/weeks/m2`)).body.sealed.kid, newest);
  }
  assert.equal(held(a).vault, vaults[0]);
});

test('a tab still on v1 cannot replace the recovery pack of an account that is now v2', async () => {
  const { ns, a, account, kit } = await start(setUp), b = await opens(ns, kit), first = await makeRecoveryPack(a);
  assert.ok((await makeRecoveryPack(b)).code !== first.code, 'on an account that never ran rekey it works as before');
  await replace(b);
  const present = await makeRecoveryPack(b), before = await keyring(ns);
  await assert.rejects(makeRecoveryPack(a), code('keys_replaced'));
  assert.deepEqual(await keyring(ns), before);
  await recover(await tab(ns), { account, code: present.code, password: PASSWORD, collections: COLLECTIONS });
});

test('a v1 account with the unused ring of a stopped rekey works as before', async () => {
  const { ns, a, account, kit } = await start(setUp), pack = await makeRecoveryPack(a), fake = memoryIdb(), b = await tab(ns);
  await stopping('ring', () => replace(a));
  assert.ok(Object.keys(await keyring(ns)).some(k => k.startsWith(`ring/${account}/`)));
  assert.equal(held(await opens(ns, kit)).v2, null);
  await withIdb(fake, async () => {
    const { id } = await U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Phone' });
    const [r] = await U.pendingDevices(a);
    assert.equal(r.id, id);
    await U.approveDevice(a, id, { code: r.code, version: r.version });
    assert.equal((await unlock(b, { collections: COLLECTIONS, ui: onlyPassword() })).method, 'approved');
  });
  const c = await tab(ns), out = await recover(c, { account, code: pack.code, password: NEW, collections: COLLECTIONS });
  assert.equal(held(c).v2, null);
  await opens(ns, out.kit, NEW);
});

// A v1 call that was already on its way when the commit landed in the same Store must not put the old keys back.
for (const [what, call] of [['rotate', a => rotate(a, 'weeks')], ['addCollections', a => addCollections(a, { collections: { meals: {} } })]])
  test(`a v1 ${what} that overlaps the commit in one Store does not put the old keys back`, async () => {
    const { a } = await start(setUp);
    let out;
    await intercepting(async (url, init) => {
      if (init.method !== 'PUT' || !url.includes('/wrap/') || out) return undefined;
      const answer = await realFetch(url, init);
      out = {}; out = await replace(a);
      return answer;
    }, () => assert.rejects(call(a), code('keys_replaced')));
    assert.equal(out.inForce, 'new');
    const { data } = await ringOf(a);
    assert.equal(a.seals.get('weeks').kid, data.keys.weeks.newest);
    assert.ok(held(a).v2);
    assert.equal(a.seals.has('meals'), false);
  });

// --- What the review of rekey found. ---
const RAW = () => Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString('base64');
// Runs `during` once, just before the reply to the first request that `is` names reaches the client.
const afterReply = async (is, during, fn) => {
  let ran = false;
  const result = await intercepting(async (url, init) => { if (ran || !is(url, init)) return undefined; ran = true; const answer = await realFetch(url, init); await during(); return answer; }, fn);
  assert.ok(ran, 'the race never ran');
  return result;
};
const isWrap = (url, init) => init.method === 'PUT' && url.includes('/docs/keyring/wrap/');

for (const [format, make] of FORMATS) {
  test(`${format}: after a commit that the store took, the older person copy is no proof that the old kit is in force`, async () => {
    const { ns, a, account } = await start(make), old = await personFor(ns, account);
    let taken = false, error;
    await intercepting(async (url, init) => {
      if (isCommit(url, init)) { const answer = await realFetch(url, init); taken = answer.ok; return answer; }
      return taken && isGet(init) && isPerson(url) ? reply(200, old) : undefined;
    }, () => assert.rejects(replace(a), e => { error = e; return code('kit_unknown')(e); }));
    await opens(ns, error.kit, NEW);
  });

  test(`${format}: a commit that the store refuses gives its reason, and one that never arrives gives none`, async () => {
    const { ns, a, kit } = await start(make);
    const out = await intercepting((url, init) => isCommit(url, init) ? reply(403, { error: 'forbidden', message: 'read only', hint: 'Ask the owner.' }) : undefined, () => replace(a));
    assert.deepEqual([out.inForce, out.reason?.status, out.reason?.code, out.reason?.hint], ['old', 403, 'forbidden', 'Ask the owner.']);
    const lost = await intercepting((url, init) => isCommit(url, init) ? offline() : undefined, () => replace(a));
    assert.deepEqual([lost.inForce, 'reason' in lost], ['old', false]);
    const b = await opens(ns, kit), other = await replace(a, { confirmKit: async () => { await replace(b); return true; } });
    assert.deepEqual([other.inForce, other.reason?.code], ['other', 'conflict']);
  });

  test(`${format}: the earlier devices stay listed as not joined, until each one unlocks with the new keys`, async () => {
    const ns = await fresh(), a = await tab(ns), b = await tab(ns), mine = memoryIdb(), theirs = memoryIdb(), called = name => ({ deviceLabel: () => name });
    const { kit } = await withIdb(mine, async () => { const made = await make(a, { collections: COLLECTIONS, password: PASSWORD, ui: called('Laptop') }); await unlock(a, { collections: COLLECTIONS, ui: asking(made.kit, PASSWORD, called('Laptop')) }); return made; });
    await withIdb(theirs, () => unlock(b, { collections: COLLECTIONS, ui: asking(kit, PASSWORD, called('Phone')) }));
    const [laptop, phone] = [mine, theirs].map(f => devkeyRow(f).id), { kit: next } = await withIdb(mine, () => replace(a));
    const listed = async () => (await withIdb(mine, () => devices(a))).map(({ id, label, approved, joined }) => [id, label, approved, joined]).sort((x, y) => (x[1] < y[1] ? -1 : 1));
    assert.deepEqual((await ringOf(a)).data.devices.map(d => Object.keys(d).sort().join()), ['id,joined,label', 'at,id,label'], 'the device that ran rekey joined');
    assert.deepEqual(await listed(), [[laptop, 'Laptop', true, undefined], [phone, 'Phone', false, false]], 'an old seal is no approval');
    await withIdb(theirs, async () => unlock(await tab(ns), { collections: COLLECTIONS, ui: asking(next, NEW, called('Phone')) }));
    assert.deepEqual(await listed(), [[laptop, 'Laptop', true, undefined], [phone, 'Phone', true, undefined]]);
    assert.deepEqual(await withIdb(mine, () => removeDevice(a, laptop)), { grants: [] });
    assert.deepEqual((await listed()).map(d => d[0]), [phone]);
  });
}

test('the devices that rekey takes from an old ring are text, with an id in the form of one', async () => {
  const { a, account } = await start(setUp2), id = 'B'.repeat(22);
  await changeRing(a, account, held(a).v2, data => ({ ...data, devices: [{ id, label: { x: 1 }, at: 5, approved: true, joined: true }, { id, label: 'twice' }, { id: '../person', label: 'x' }, null] }));
  await replace(a);
  assert.deepEqual((await ringOf(a)).data.devices, [{ id, label: '', joined: false }]);
});

// The thief holds the old root key, so the old ring can name the new generation as an old one. The store lists its id.
const forgedPast = (gen, root) => [{ v: 2, root, gen, private: {}, pub: 'x' }];
for (const [what, root] of [['a root that is no key', () => 'x'], ['a root of another ring', RAW]]) {
  test(`an old ring that names the new generation as replaced (${what}) locks no device out: another device has a tab on the old keys`, async () => {
    const { ns, a, account, kit } = await start(setUp2), device = shelf(), was = { ...held(a).v2 }, b = await onDevice(device, () => opens(ns, kit));
    const out = await commit(a);
    await changeRing(await tab(ns), account, was, data => ({ ...data, past: forgedPast(held(a).v2.gen, root()) }));
    await onDevice(device, async () => {
      await unasked(() => rotate(b, 'weeks'));
      await rotate(await opens(ns, out.kit, NEW), 'weeks');
    });
  });

  test(`an old ring that names the new generation as replaced (${what}) locks no device out: a second tab during step 4`, async () => {
    const { ns, a, account, kit } = await start(setUp2), was = { ...held(a).v2 };
    await onDevice(shelf(), async () => {
      const b = await opens(ns, kit);
      const out = await replace(a, { confirmKit: async () => {
        const gen = Object.keys(await keyring(ns)).filter(k => k.startsWith(`ring/${account}/`)).map(k => k.split('/')[2]).find(g => g !== was.gen);
        await changeRing(await tab(ns), account, was, data => ({ ...data, past: forgedPast(gen, root()) }));
        await rotate(b, 'weeks');
        return true;
      } });
      assert.equal(out.inForce, 'new');
      await rotate(a, 'weeks');
      await opens(ns, out.kit, NEW);
      await assert.rejects(rotate(b, 'weeks'), code('keys_replaced'), 'the true past entry still counts');
    });
  });
}

test('an entry in past that is no generation stops no change of the ring', async () => {
  const { a, account } = await start(setUp2);
  await changeRing(a, account, held(a).v2, data => ({ ...data, past: [null, 7, { gen: '../person' }] }));
  await rotate(a, 'weeks');
});

test('a generation in past whose root gives its id is marked, with no read of its ring', async () => {
  const { ns, a, account } = await start(setUp2), device = shelf(), { gen } = held(a).v2, { kit } = await replace(a);
  let reads = 0;
  await intercepting(url => { if (url.includes(`/ring/${account}/${gen}`)) reads++; }, () => onDevice(device, () => opens(ns, kit, NEW)));
  assert.equal(reads, 0);
  assert.deepEqual(device.all().map(([k]) => k.split(`replaced/${account}/`)[1]).filter(Boolean).sort(), [gen, 'v1'].sort());
});

test('rekey takes no planted todo entry from the old ring', async () => {
  const { ns, a, account } = await start(setUp);
  await commit(a);
  const { version, data: { todo } } = await ringOf(a), { gen } = held(a).v2, other = newKeys(), stray = other.gen, person = await personFor(ns, account), [wrap] = todo;
  await createRing(await tab(ns), account, other, emptyRing());   // another device waits at step 4
  const planted = [{ key: `person/${account}/self`, version: person.version }, { key: `person/${account}/self`, version: person.version + 1 }, { key: `ring/${account}/${stray}`, version: 1 },
    { key: `wrap/someone/${wrap.key.split('/')[2]}`, version: 1 }, { key: `wrap/${account}/not.k1`, version: 1 }, { key: `kid/${account}/x`, version: 1 }, null];
  await changeRing(a, account, held(a).v2, data => ({ ...data, todo: [...planted, ...data.todo.map(t => (t.key === wrap.key ? { ...t, version: t.version + 1 } : t))] }));
  await commit(a, { password: NEW });
  assert.deepEqual((await ringOf(a)).data.todo, [...todo.slice(1), { key: `ring/${account}/${gen}`, version: version + 1 }]);
});

// WebCrypto's importKey is the one wait between the last reply and the new keys in the Store.
test('a commit that lands while a v1 rotate imports its key leaves the Store on the new keys', async () => {
  const { a } = await start(setUp), real = crypto.subtle.importKey;
  let armed = false, running = null, out;
  crypto.subtle.importKey = async function (...args) {
    const key = await real.apply(crypto.subtle, args);
    if (armed && !running && args[0] === 'raw' && args[2] === 'AES-GCM') { running = true; out = await replace(a); }
    return key;
  };
  try {
    await intercepting(async (url, init) => { if (!isWrap(url, init)) return undefined; const answer = await realFetch(url, init); armed = true; return answer; }, () => assert.rejects(rotate(a, 'weeks'), code('keys_replaced')));
  } finally { crypto.subtle.importKey = real; }
  assert.equal(out.inForce, 'new');
  assert.equal(a.seals.get('weeks').kid, (await ringOf(a)).data.keys.weeks.newest);
});

test('an addCollections that finishes during a v1 rotate keeps its key', async () => {
  const { a } = await start(setUp);
  const kid = await afterReply(isWrap, () => addCollections(a, { collections: { meals: {} } }), () => rotate(a, 'weeks'));
  assert.deepEqual(Object.keys(held(a).raws).sort(), ['meals', 'weeks']);
  assert.ok(kid in held(a).raws.weeks);
  assert.deepEqual([a.seals.get('weeks').kid, a.seals.has('meals')], [kid, true]);
});

test('a Store that was unlocked for another account during a v1 rotate stays on that account', async () => {
  const { ns, a, kit } = await start(setUp), second = await setUp(await tab(ns), { collections: COLLECTIONS, password: PASSWORD });
  let seal;
  const kid = await afterReply(isWrap, async () => { await unlock(a, { collections: COLLECTIONS, ui: ui(second.kit) }); seal = a.seals.get('weeks'); }, () => rotate(a, 'weeks'));
  assert.equal(held(a).account, second.account);
  assert.deepEqual(Object.keys(held(a).raws.weeks), ['k1']);
  assert.equal(a.seals.get('weeks').key, seal.key);
  assert.equal((await opens(ns, kit)).seals.get('weeks').kid, kid, 'the first account has its new key');
});

test('a v1 tab writes no key after another tab of the device ran rekey', async () => {
  const { ns, a, account, kit } = await start(setUp), someone = await tab(ns), { account: other } = await setUp(someone, { collections: {}, password: PASSWORD }), fake = memoryIdb(), joining = await tab(ns);
  const join = await U.joinCode(someone), asked = await withIdb(memoryIdb(), async () => U.requestDevice(joining, { account, fingerprint: await U.joinCode(a) })), [request] = await U.pendingDevices(a);
  await onDevice(shelf(), async () => {
    await replace(await opens(ns, kit));
    const before = await keyring(ns);
    await withIdb(fake, async () => {
      for (const [name, call] of Object.entries({ rotate: () => rotate(a, 'weeks'), addCollections: () => addCollections(a, { collections: { meals: {} } }), grant: () => U.grant(a, join, { collections: ['weeks'] }),
        acceptGrants: () => U.acceptGrants(a, { from: join }), share: () => U.share(a, other, { collections: ['weeks'] }), approveDevice: () => U.approveDevice(a, asked.id, { code: request.code, version: request.version }), keepOnDevice: () => keepOnDevice(a) }))
        await assert.rejects(async () => call(), code('keys_replaced'), name);
    });
    assert.deepEqual(await keyring(ns), before);
    assert.equal(fake.rows.size, 0);
  });
});

test('a Store that moved to another keys space during step 4 keeps the keys of that one', async () => {
  const { a, kit } = await start(setUp), ksNs = await keysSpace(), keys = { store: await tab(ksNs), slot: 'kitchen' };
  let state;
  const out = await replace(a, { confirmKit: async () => { await U.moveKeys(a, { keys, ui: ui(kit) }); await unlock(a, { collections: COLLECTIONS, ui: ui(kit), keys }); state = held(a); return true; } });
  assert.equal(out.inForce, 'new');
  assert.equal(held(a), state);
});

// The thief holds the old root key and can write. Before the commit he spoils the old ring, so nothing can be proved from it. Later he puts it back.
test('an old ring that was spoiled during rekey does not bring the old keys back on a kept copy', async () => {
  const { ns, a, account, kit } = await start(setUp2), old = await personFor(ns, account), was = { ...held(a).v2 }, device = shelf(), aged = memoryIdb(), at = `/ns/${ns}/docs/keyring/ring/${account}/${was.gen}`;
  await withIdb(aged, () => keepOnDevice(a));
  const { data } = await readRing(a, account, was), text = new TextEncoder();
  const hkdf = { name: 'HKDF', hash: 'SHA-256', salt: text.encode(account), info: text.encode(`ds-ring-v2:${was.gen}`) }, root = await crypto.subtle.importKey('raw', Buffer.from(was.root, 'base64'), 'HKDF', false, ['deriveKey']);
  const seal = { key: await crypto.subtle.deriveKey(hkdf, root, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']), kid: 'root', vault: account, clear: [], writer: account };
  const write = async (version, body) => api('PUT', at, body, { 'If-Version': String(version) });
  const out = await onDevice(device, () => replace(a, { confirmKit: async () => {
    const spoiled = await sealBody(seal, 'keyring', `ring/${account}/${was.gen}`, 2, [], data);
    spoiled.sealed.ct = toBase64(new Uint8Array(40));
    await write(1, spoiled);
    return true;
  } }));
  assert.equal(out.inForce, 'new');
  await write(2, await sealBody(seal, 'keyring', `ring/${account}/${was.gen}`, 3, [], data));
  await writeBack(ns, account, old, kit);
  const s = await tab(ns);
  await onDevice(device, () => withIdb(aged, () => assert.rejects(unlock(s, { collections: COLLECTIONS, ui: never }), code('rollback'))));
  assert.equal(held(s), null);
});

test('a store that hides the new ring from a tab on the old keys does not lock the new kit out', async () => {
  const { ns, a, account, kit } = await start(setUp2), device = shelf(), was = { ...held(a).v2 }, b = await onDevice(device, () => opens(ns, kit)), out = await commit(a), { gen } = held(a).v2;
  await changeRing(await tab(ns), account, was, data => ({ ...data, past: forgedPast(gen, RAW()) }));
  await onDevice(device, async () => {
    await intercepting(url => (url.includes(`/ring/${account}/${gen}`) ? reply(404, { error: 'not_found' }) : url.endsWith(`/person/${account}/self`) ? reply(503, { error: 'busy' }) : undefined), () => rotate(b, 'weeks'));
    await opens(ns, out.kit, NEW);
  });
});

test('rekey carries no past entry whose root does not give its gen, and no todo entry for its ring', async () => {
  const { ns, a, account } = await start(setUp), other = newKeys();
  await commit(a);
  const { gen } = held(a).v2, { data: { todo, past } } = await ringOf(a);
  await createRing(await tab(ns), account, other, emptyRing());
  await changeRing(a, account, held(a).v2, data => ({ ...data, past: [...data.past, ...forgedPast(other.gen, RAW()), null], todo: [...data.todo, { key: `ring/${account}/${other.gen}`, version: 1 }] }));
  await commit(a, { password: NEW });
  const { data } = await ringOf(a);
  assert.deepEqual(data.past.map(p => p?.gen), [...past.map(p => p.gen), gen]);
  assert.deepEqual(data.todo, [...todo, { key: `ring/${account}/${gen}`, version: 2 }]);
});

// A copy whose gen is not the one of its root: whoever wrote it did not use this client.
test('a person copy, a recovery copy and a kept copy whose gen does not come from the root are refused', async () => {
  const { ns, a, account, kit } = await start(setUp2), pack = await makeRecoveryPack(a), wrong = newKeys().gen, fake = memoryIdb();
  const reseal = async (key, seal) => {
    const at = `/ns/${ns}/docs/keyring/${key}`, stored = await api('GET', at), body = await openBody(seal, 'keyring', key, stored.version, stored.body);
    await api('PUT', at, await sealBody(seal, 'keyring', key, stored.version + 1, [], { ...body, gen: wrong }), { 'If-Version': String(stored.version) });
  };
  const again = () => tab(ns).then(s => recover(s, { account, code: pack.code, password: NEW, collections: COLLECTIONS }));
  await withIdb(fake, async () => {
    const { v2 } = held(a), { gen } = v2;
    v2.gen = wrong; try { await keepOnDevice(a); } finally { v2.gen = gen; }
    const asked = asking(kit);
    await unlock(await tab(ns), { collections: COLLECTIONS, ui: asked, accept: ['device'] });
    assert.deepEqual(asked.reasons, ['passkey_failed']);
  });
  await reseal(`person/${account}/recovery`, { key: await __test.recoveryKey(pack.code, account), kid: 'rc', vault: account, clear: [], writer: account });
  await assert.rejects(again(), code('seal_failed'));
  await reseal(`person/${account}/self`, { key: await deriveUnlockKey(account, PASSWORD, kit.secretKey), kid: 'pw', vault: account, clear: ['pub'], writer: account });
  const before = await keyring(ns);
  await assert.rejects(opens(ns, kit), code('seal_failed'));
  await assert.rejects(changePassword(a, { oldPassword: PASSWORD, password: NEW, secretKey: kit.secretKey }), code('seal_failed'));
  assert.deepEqual(await keyring(ns), before);
});

// The same three as for a v1 rotate: the Store can change while addCollections waits for the store.
test('a rotate that finishes during a v1 addCollections keeps its key', async () => {
  const { a } = await start(setUp);
  let kid;
  await afterReply(isWrap, async () => { kid = await rotate(a, 'weeks'); }, () => addCollections(a, { collections: { meals: {} } }));
  assert.deepEqual(Object.keys(held(a).raws.weeks).sort(), ['k1', kid]);
  assert.deepEqual([Object.keys(held(a).raws).sort(), a.seals.get('weeks').kid, a.seals.has('meals')], [['meals', 'weeks'], kid, true]);
});

test('two v1 addCollections at once keep the keys of both', async () => {
  const { a } = await start(setUp);
  await afterReply(isWrap, () => addCollections(a, { collections: { snacks: {} } }), () => addCollections(a, { collections: { meals: {} } }));
  assert.deepEqual([Object.keys(held(a).raws).sort(), [...a.seals.keys()].sort()], [['meals', 'snacks', 'weeks'], ['meals', 'snacks', 'weeks']]);
});

test('a collection that another call added and rotated during a v1 addCollections keeps its newest key', async () => {
  const { a } = await start(setUp), more = { collections: { meals: {} } };
  let kid;
  await afterReply(isWrap, async () => { await addCollections(a, more); kid = await rotate(a, 'meals'); }, () => addCollections(a, more));
  assert.equal(a.seals.get('meals').kid, kid);
  assert.deepEqual(Object.keys(held(a).raws.meals).sort(), ['k1', kid]);
});

test('a Store that was unlocked for another account during a v1 addCollections stays on that account', async () => {
  const { ns, a, kit } = await start(setUp), second = await setUp(await tab(ns), { collections: COLLECTIONS, password: PASSWORD });
  let state;
  const { added } = await afterReply(isWrap, async () => { await unlock(a, { collections: COLLECTIONS, ui: ui(second.kit) }); state = held(a); }, () => addCollections(a, { collections: { meals: {} } }));
  assert.deepEqual(added, ['meals']);
  assert.equal(held(a), state);
  assert.equal(a.seals.has('meals'), false);
  await opens(ns, kit, PASSWORD, { collections: { ...COLLECTIONS, meals: {} } });   // the first account has the key in its keyring
});

test('addPasskey in a tab whose keys were replaced makes no passkey and keeps no copy', async () => {
  for (const make of [setUp, setUp2]) await onDevice(shelf(), async () => {
    const { ns, a, kit } = await start(make), fake = memoryIdb();
    await replace(await opens(ns, kit));
    await withPasskey(async () => {
      let made = 0;
      const { create } = navigator.credentials;
      navigator.credentials.create = (...x) => { made++; return create(...x); };
      await withIdb(fake, () => assert.rejects(addPasskey(a, { rp: 'localhost' }), code('keys_replaced')));
      assert.deepEqual([made, fake.rows.size], [0, 0]);
    });
  });
});

test('a rekey in another tab while the passkey dialog is open keeps no copy of the old keys', async () => {
  for (const make of [setUp, setUp2]) await onDevice(shelf(), async () => {
    const { ns, a, kit } = await start(make), b = await opens(ns, kit), fake = memoryIdb();
    await withPasskey(async () => {
      const { create } = navigator.credentials;
      navigator.credentials.create = async (...x) => { await replace(b); return create(...x); };
      await withIdb(fake, () => assert.rejects(addPasskey(a, { rp: 'localhost' }), code('keys_replaced')));
      assert.equal(fake.rows.size, 0);
    });
  });
});

test('a v1 addCollections that rekey overtakes on another tab gives the Store no key', async () => {
  await onDevice(shelf(), async () => {
    const { ns, a, kit } = await start(setUp), b = await opens(ns, kit), state = held(a);
    await assert.rejects(afterReply(isWrap, () => replace(b), () => addCollections(a, { collections: { meals: {} } })), code('keys_replaced'));
    assert.deepEqual([held(a) === state, a.seals.has('meals')], [true, false]);
  });
});

// The mark on the device is the only sign: the thief's old person copy has the main key that this tab holds.
test('a stale v1 tab does not rekey over the new keys, and makes no pack, after a thief wrote the old person copy back', async () => {
  await onDevice(shelf(), async () => {
    const { ns, a, account, kit } = await start(setUp), b = await opens(ns, kit), old = await personFor(ns, account);
    await replace(a);
    await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'under the new keys' });
    await writeBack(ns, account, old, kit);
    const before = await keyring(ns);
    await assert.rejects(makeRecoveryPack(b), code('keys_replaced'));
    await assert.rejects(replace(b, { confirmKit: async () => { throw new Error('a kit was shown'); } }), code('keys_replaced'));
    assert.deepEqual(await keyring(ns), before);
  });
});

// --- Steps 6 to 8: collect late keys, clean up, seal again. ---
const { rekeyStatus } = U, BOTH = { ...COLLECTIONS, meals: {} };
// Unlocks a fresh Store with the new kit, and waits for what that unlock does in the background.
const settled = async (ns, kit, opts = {}) => { const s = await opens(ns, kit, NEW, opts); await __test.finishing; return s; };
// rekey awaits steps 6 and 7. This waits for step 8 too.
const replaced = async (store, more) => { const out = await replace(store, more); await __test.finishing; return out; };
// Runs `during` once, just before the first request that `is` names reaches the store.
const before = async (is, during, fn) => {
  let ran = false;
  const result = await intercepting(async (url, init) => { if (ran || !is(url, init)) return undefined; ran = true; await during(); }, fn);
  assert.ok(ran, 'the race never ran');
  return result;
};
const isDelete = (url, init) => init.method === 'DELETE' && url.includes('/docs/keyring/');
const isReseal = (url, init) => init.method === 'PUT' && url.includes('/docs/weeks/');
const oldOnes = async (ns, account, gen) => Object.keys(await keyring(ns)).filter(k => k !== `person/${account}/self` && k !== `ring/${account}/${gen}`);
const kidAt = async (ns, col, id) => (await api('GET', `/ns/${ns}/docs/${col}/${col}/${id}`)).body.sealed.kid;
const dinners = async (s, want) => { for (const [id, dinner] of Object.entries(want)) assert.equal((await s.docs('weeks').get(`weeks/${id}`)).data().dinner, dinner, id); };
const put = (ns, key, body, version = 0) => api('PUT', `/ns/${ns}/docs/keyring/${key}`, body, { 'If-Version': String(version) });
// What the holder of an old main key can write: a wrap with a valid tag, for any name and any raw key.
async function wrapBy({ account, privateKey, publicKey }, collection, kid, raw, { vault, version = 0 } = {}) {
  const text = t => new TextEncoder().encode(t), { wrappingKey, epk } = await U.wrapCollectionKey(publicKey, account, collection, kid), more = vault === undefined ? {} : { vault };
  const secret = await crypto.subtle.importKey('raw', await crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256), 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: text(account), info: text('ds-wrap-auth-v1') }, secret, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']);
  const tag = toBase64(new Uint8Array(await crypto.subtle.sign('HMAC', key, text(JSON.stringify({ account, collection, epk, kid, raw, ...more })))));
  return sealBody({ key: wrappingKey, kid: 'ecdh', vault: account, clear: ['epk'], writer: account }, 'keyring', `wrap/${account}/${collection}.${kid}`, version + 1, [], { v: 1, collection, kid, raw, epk, tag, ...more });
}

for (const [format, make] of FORMATS) for (const when of ['before the commit', 'before the cleanup', ...(format === 'v1' ? ['after it'] : [])])
  test(`${format}: another tab rotates or adds a collection ${when}: every document opens on a fresh Store`, async () => {
    const { ns, a, account, kit } = await start(make), b = await opens(ns, kit);
    await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'first' });
    let kid;
    const change = () => unasked(async () => {
      kid = await rotate(b, 'weeks');
      await b.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'late key' });
      await addCollections(b, { collections: { meals: {} } });
      await b.docs('meals').set('meals/x', { from: 'B' });
    });
    let out;
    if (when === 'before the commit') out = await replaced(a, { confirmKit: async () => { await change(); return true; } });
    if (when === 'before the cleanup') out = await before(isDelete, change, () => replaced(a));
    if (when === 'after it') { out = await replaced(a); await change(); }
    else if (format === 'v2' || when === 'before the commit') assert.deepEqual(await oldOnes(ns, account, held(a).v2.gen), [], 'rekey itself collects again, and leaves nothing for the next unlock');   // a v1 wrap that is new after the list was read waits for that unlock
    assert.equal(out.inForce, 'new');
    // An app names every collection it has, so the first unlock already needs the late key.
    for (const s of [await settled(ns, out.kit, { collections: BOTH }), await settled(ns, out.kit, { collections: BOTH })]) {
      await dinners(s, { m1: 'first', m2: 'late key' });
      assert.equal((await s.docs('meals').get('meals/x')).data().from, 'B');
      assert.deepEqual(await rekeyStatus(s), { left: 0, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: [] });
    }
    const { data } = await ringOf(a), { weeks, meals } = data.keys;
    assert.ok(kid in weeks.all && weeks.newest !== kid);
    assert.deepEqual(await oldOnes(ns, account, held(a).v2.gen), [], 'nothing of the old keys is left');
    assert.deepEqual([await kidAt(ns, 'weeks', 'm1'), await kidAt(ns, 'weeks', 'm2'), await kidAt(ns, 'meals', 'x')], [weeks.newest, weeks.newest, meals.newest]);
  });

for (const [format, make] of FORMATS) {
  test(`${format}: a collected key is never newest`, async () => {
    const { ns, a, kit } = await start(make), b = await opens(ns, kit);
    let kid, first;
    const out = await before(isDelete, async () => { first = (await ringOf(a)).data.keys.weeks; }, () => replaced(a, { confirmKit: async () => { kid = await rotate(b, 'weeks'); return true; } }));
    const { weeks } = (await ringOf(a)).data.keys;
    assert.equal(weeks.all[kid], held(b).raws.weeks[kid]);
    assert.equal(first.all[kid], weeks.all[kid], 'the ring held it before the first delete');
    assert.match(weeks.newest, /^k-/);
    assert.notEqual(weeks.newest, kid);
    for (const [s, id] of [[a, 'n1'], [await settled(ns, out.kit), 'n2']]) { await s.docs('weeks').set(`weeks/${id}`, { monday: id }); assert.equal(await kidAt(ns, 'weeks', id), weeks.newest); }
  });

  test(`${format}: a new collection that is collected gets a fresh newest`, async () => {
    const { ns, a, kit } = await start(make), b = await opens(ns, kit);
    const out = await replaced(a, { confirmKit: async () => { await addCollections(b, { collections: { meals: {} } }); return true; } });
    const { meals, weeks } = (await ringOf(a)).data.keys, [[late, raw]] = Object.entries(held(b).raws.meals);
    assert.deepEqual([Object.keys(meals.all).length, meals.all[late], meals.vault], [2, raw, weeks.vault]);
    assert.notEqual(meals.newest, late);
    bytes(meals.all[meals.newest], 32);
    const c = await settled(ns, out.kit, { collections: BOTH });
    await c.docs('meals').set('meals/x', { from: 'C' });
    assert.equal(await kidAt(ns, 'meals', 'x'), meals.newest);
  });

  for (const step of ['collect', 'clean', 'reseal']) test(`${format}: a stop after ${step} is finished by the next unlock`, async () => {
    const { ns, a, account, kit } = await start(make), b = await opens(ns, kit);
    await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'first' });
    __test.stop = step;
    let out;
    try {
      out = await replaced(a, { confirmKit: async () => { await rotate(b, 'weeks'); await b.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'late key' }); return true; } });
    } finally { __test.stop = null; }
    assert.equal(out.inForce, 'new', 'a stop there does not change the answer');
    const { gen } = held(a).v2;
    assert.deepEqual(await rekeyStatus(a), { collect: { left: 2, kept: 0, cleaning: true, moving: false, pack: null, waitingFor: [], oldKeys: [] }, clean: { left: 2, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: [] }, reseal: { left: 0, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: [] } }[step]);
    assert.equal((await oldOnes(ns, account, gen)).length > 0, step === 'collect');
    const c = await settled(ns, out.kit);
    assert.deepEqual(await rekeyStatus(c), { left: 0, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: [] });
    assert.deepEqual(await oldOnes(ns, account, gen), []);
    await dinners(c, { m1: 'first', m2: 'late key' });
  });

  // Each unlock gets one write through, and loses its reply and the network. After each, every key is in the new ring or where it was.
  test(`${format}: a run that stops at any write loses no key, and unlocks finish it`, async () => {
    const { ns, a, account, kit } = await start(make), b = await opens(ns, kit), fake = memoryIdb();
    await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'first' });
    await makeRecoveryPack(a);
    const out = await commit(a, { confirmKit: async () => { await rotate(b, 'weeks'); await b.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'late key' }); return true; } });
    const { gen } = held(a).v2, kids = Object.keys(held(b).raws.weeks);
    await withIdb(fake, () => keepOnDevice(a));   // so that an unlock takes no slow key derivation
    let rounds = 0, wrote = true;
    while (wrote) {
      assert.ok(++rounds < 20, 'it never ends');
      wrote = false;
      await withIdb(fake, () => intercepting(async (url, init) => {
        if (wrote) offline();
        if (isGet(init)) return undefined;
        const answer = await realFetch(url, init);
        if (!answer.ok) return answer;   // a delete that landed in an earlier round
        wrote = true;
        return offline();
      }, async () => { await unlock(await tab(ns), { collections: COLLECTIONS, ui: never, accept: ['device'] }); await __test.finishing; }));
      const live = await keyring(ns), { weeks } = (await ringOf(a)).data.keys;
      for (const k of kids) assert.ok(k in weeks.all || `wrap/${account}/weeks.${k}` in live || Object.keys(live).some(x => x.startsWith(`ring/${account}/`) && !x.endsWith(gen)), `${k} is lost after write ${rounds}`);
    }
    assert.ok(rounds > 5);
    assert.deepEqual(await oldOnes(ns, account, gen), []);
    const c = await settled(ns, out.kit);
    assert.deepEqual(await rekeyStatus(c), { left: 0, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: [] });
    await dinners(c, { m1: 'first', m2: 'late key' });
  });

  test(`${format}: an unlock while another device waits at the kit deletes nothing`, async () => {
    const { ns, a, kit } = await start(make);
    await makeRecoveryPack(a);
    let was;
    for (const answer of [false, true]) {
      const { inForce } = await replace(a, { confirmKit: async () => {
        was = await keyring(ns);
        await opens(ns, kit); await __test.finishing;
        assert.deepEqual(await keyring(ns), was);
        return answer;
      } });
      assert.equal(inForce, answer ? 'new' : 'old');
      if (!answer) { await opens(ns, kit); await __test.finishing; assert.deepEqual(await keyring(ns), was, 'nor after that device gave up'); }
    }
  });

  test(`${format}: a pack made after the commit survives cleanup`, async () => {
    const { ns, a, account } = await start(make);
    await makeRecoveryPack(a);
    const { kit } = await commit(a), pack = await makeRecoveryPack(a), c = await settled(ns, kit);
    assert.deepEqual(await rekeyStatus(c), { left: 0, kept: 0, cleaning: false, moving: false, pack: pack.made, waitingFor: [], oldKeys: [] });
    await recover(await tab(ns), { account, code: pack.code, password: PASSWORD, collections: COLLECTIONS });
  });

  test(`${format}: a pack made before the commit is reported: pack is null`, async () => {
    const { ns, a, account, kit } = await start(make), b = await opens(ns, kit);
    let pack;
    const out = await replaced(a, { confirmKit: async () => { pack = await makeRecoveryPack(b); return true; } });
    assert.equal((await rekeyStatus(await settled(ns, out.kit))).pack, null);
    await assert.rejects(recover(await tab(ns), { account, code: pack.code, password: PASSWORD, collections: COLLECTIONS }), code('no_recovery'));
  });

  test(`${format}: a write queued before rekey opens after it`, async () => {
    const { ns, a } = await start(make);
    await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'first' });
    await onDevice(shelf(), async () => {
      await intercepting(offline, () => a.docs('weeks').update('weeks/m1', { dinner: 'queued' }, { offline: 'queue' }));
      const { kit } = await replaced(a);
      const other = await settled(ns, kit);   // the next page load of this device
      assert.deepEqual(await other.outbox.flush(), { sent: 1, failed: 0, remaining: 0 });
      await dinners(other, { m1: 'queued' });
      assert.equal(await kidAt(ns, 'weeks', 'm1'), (await ringOf(a)).data.keys.weeks.newest);
    });
  });

  test(`${format}: a read-only grant unlocks an account with todo left, and throws nothing`, async () => {
    const { ns, a, kit } = await start(make), b = await opens(ns, kit), loud = [], note = e => loud.push(e);
    await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'first' });
    const out = await commit(a, { confirmKit: async () => { await rotate(b, 'weeks'); return true; } }), was = await keyring(ns);
    const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `read-${unique()}` }, rights: ['read'] }), s = await Store.connect(g.connection_string);
    process.on('unhandledRejection', note);
    try {
      await unlock(s, { collections: COLLECTIONS, ui: ui(out.kit, NEW) });
      assert.equal(await __test.finishing, undefined);
      await new Promise(done => setImmediate(done));
    } finally { process.off('unhandledRejection', note); }
    assert.deepEqual(loud, []);
    await dinners(s, { m1: 'first' });
    assert.deepEqual(await rekeyStatus(s), { left: 1, kept: 0, cleaning: true, moving: false, pack: null, waitingFor: [], oldKeys: [] });
    assert.deepEqual(await keyring(ns), was);
  });

  test(`${format}: a store that refuses every step after the commit does not change the answer`, async () => {
    const { ns, a, account } = await start(make), fake = memoryIdb();
    await withIdb(fake, async () => unlock(a, { collections: COLLECTIONS, ui: ui(await showKit(a)) }));
    let landed = false;
    const out = await withIdb(fake, () => intercepting(async (url, init) => { if (landed && !isGet(init)) return down(); if (isCommit(url, init)) landed = true; }, () => replaced(a)));
    assert.deepEqual(Object.keys(out).sort(), ['account', 'inForce', 'kit']);
    assert.equal(out.inForce, 'new');
    await settled(ns, out.kit);
    assert.deepEqual(await oldOnes(ns, account, held(a).v2.gen), []);
  });

  // The other way round from a lost network: the store takes every delete, and no new ring.
  test(`${format}: when the store refuses the ring that holds a late key, nothing is deleted`, async () => {
    const { ns, a, kit } = await start(make), b = await opens(ns, kit);
    let deletes = 0, was;
    const out = await commit(a, { confirmKit: async () => { await rotate(b, 'weeks'); return true; } });
    for (const answer of [() => down(), () => reply(409, { error: 'conflict' })]) {
      was = await keyring(ns);
      await intercepting((url, init) => { if (isDelete(url, init)) deletes++; return init.method === 'PUT' && isRing(url) ? answer() : undefined; }, () => settled(ns, out.kit));
      assert.deepEqual([deletes, await keyring(ns)], [0, was]);
    }
  });

  test(`${format}: unlock does not wait for the cleanup`, async () => {
    const { ns, a } = await start(make), { kit } = await commit(a);
    let done, inTime = null;
    const unlocked = new Promise(resolve => { done = resolve; });
    await intercepting(async (url, init) => { if (isDelete(url, init) && inTime === null) inTime = await Promise.race([unlocked, new Promise(late => setTimeout(() => late(false), 3000))]); },
      async () => { await opens(ns, kit, NEW); done(true); await __test.finishing; });
    assert.equal(inTime, true);
  });

  // The whole run of the second device happens at one request of the first.
  for (const [at, is] of [['its write of the ring', (url, init) => init.method === 'PUT' && isRing(url)], ['its first delete', isDelete], ['its first reseal', isReseal]])
    test(`${format}: two devices finish at once, the second at ${at}: no key is lost`, async () => {
      const { ns, a, account, kit } = await start(make), b = await opens(ns, kit);
      await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'first' });
      const out = await commit(a, { confirmKit: async () => { await rotate(b, 'weeks'); await b.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'late key' }); await addCollections(b, { collections: { meals: {} } }); return true; } });
      let c;
      await before(is, async () => { await settled(ns, out.kit); }, async () => { c = await opens(ns, out.kit, NEW); await __test.finishing; });
      const { meals } = (await ringOf(c)).data.keys;
      assert.equal(Object.keys(meals.all).length, 2, 'one fresh key, not one from each device');
      assert.deepEqual(await oldOnes(ns, account, held(c).v2.gen), []);
      for (const s of [c, await settled(ns, out.kit, { collections: BOTH })]) { await dinners(s, { m1: 'first', m2: 'late key' }); assert.equal((await rekeyStatus(s)).left, 0); }
    });

  test(`${format}: todo is not trusted: an entry for anything else deletes nothing`, async () => {
    const { ns, a, account } = await start(make), { kit } = await commit(a), { gen } = held(a).v2, other = newKeys(), id = 'B'.repeat(22);
    await createRing(await tab(ns), account, other, emptyRing());   // a third device waits at step 4
    const junk = { clear: {}, meta: { ver: 1, parents: [] }, sealed: { v: 1, alg: 'A256GCM', kid: 'k1', iv: 'AAAA', ct: 'AAAA' } };
    const others = [`seal/someone/${id}`, `person/someone/recovery`, `wrap/someone/weeks.k1`, `kid/${account}/x`, `grant/${account}/weeks.k5`, `person/${account}/other`];
    for (const key of others) await put(ns, key, junk);
    const kept = [`person/${account}/self`, `ring/${account}/${other.gen}`, ...others];
    await changeRing(a, account, held(a).v2, async data => ({ ...data, todo: [...Object.entries(await keyring(ns)).filter(([k]) => kept.includes(k)).map(([key, version]) => ({ key, version })), { key: `ring/${account}/${gen}`, version: 2 }, { key: `ring/${account}/${gen}`, version: 3 }, null, { key: 7 }, ...data.todo] }));
    const c = await settled(ns, kit);
    assert.deepEqual((await ringOf(c)).data.todo, []);
    assert.deepEqual(Object.keys(await keyring(ns)).sort(), [...kept, `ring/${account}/${gen}`].sort());
  });

  test(`${format}: a seal that a device wrote again after the commit stays`, async () => {
    const { ns, a } = await start(make), fake = memoryIdb();
    await withIdb(fake, async () => {
      await unlock(a, { collections: COLLECTIONS, ui: ui(await showKit(a)) });
      const { kit } = await commit(a);
      assert.ok((await ringOf(a)).data.todo.some(t => t.key.startsWith('seal/')));
      await settled(ns, kit);   // lists the device and writes its seal, then cleans
      assert.equal((await unlock(await tab(ns), { collections: COLLECTIONS, ui: onlyPassword(NEW) })).method, 'approved');
      await __test.finishing;
      assert.deepEqual(Object.keys(await keyring(ns)).filter(k => /^(seal|device)\//.test(k)).map(k => k.split('/')[0]), ['seal']);
    });
  });

  test(`${format}: shared keys: a slot that another app starts at step 4 is collected, with no new key for its record`, async () => {
    const ksNs = await keysSpace(), appA = await fresh(), appB = await fresh(), slot = async name => ({ store: await tab(ksNs), slot: name });
    const a = await tab(appA), b = await tab(appB), { account, kit } = await make(a, { collections: COLLECTIONS, password: PASSWORD, keys: await slot('kitchen') });
    const pages = await slot('pages');
    await unlock(b, { collections: {}, ui: ui(kit), keys: pages });
    const out = await replaced(a, { confirmKit: async () => { await addCollections(b, { collections: COLLECTIONS }); await b.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'B' }); return true; } });
    const { data } = await ringOf(a), [[late, raw]] = Object.entries(held(b).raws.weeks);
    assert.deepEqual(data.keys['_slot.pages'], { newest: 'pages', vault: held(b).vault, all: { pages: Buffer.from(appB).toString('base64') } });
    assert.deepEqual([data.keys.pages_weeks.vault, data.keys.pages_weeks.all[late], Object.keys(data.keys.pages_weeks.all).length], [held(b).vault, raw, 2]);
    assert.notEqual(data.keys.pages_weeks.newest, late);
    assert.deepEqual(await oldOnes(ksNs, account, held(a).v2.gen), []);
    assert.equal(await kidAt(appB, 'weeks', 'm1'), late, 'an app seals only its own documents again');
    const c = await settled(appB, out.kit, { keys: await slot('pages') });
    await dinners(c, { m1: 'B' });
    assert.equal(await kidAt(appB, 'weeks', 'm1'), data.keys.pages_weeks.newest);
  });
}

test('a planted v1 wrap seals nothing, and one that does not fit is left where it is', async () => {
  const { ns, a, account } = await start(setUp), thief = { account, privateKey: held(a).privateKey, publicKey: held(a).publicKey }, { vault } = held(a), first = held(a).raws.weeks.k1;
  const { kit } = await replaced(a), planted = RAW(), good = [['weeks', 'k9', planted], ['sweets', 'k1', planted]];
  const bad = [['weeks', 'k1', RAW(), { version: 2 }], ['meals', 'k1', Buffer.alloc(5).toString('base64')], ['meals', 'k2', 'no base64!'], ['notes', 'k1', RAW(), { vault: 'another' }], ['notes', 'k2', RAW(), { vault }],
    ['notes', 'one', RAW()], ['__proto__', 'k1', RAW()], ['weeks', '__proto__', RAW()], ['_roster', 'r1', RAW()], ['_slot', 'pages', Buffer.from(ns).toString('base64'), { vault }]];
  for (const [collection, kid, raw, more] of [...good, ...bad]) await put(ns, `wrap/${account}/${collection}.${kid}`, await wrapBy(thief, collection, kid, raw, more), more?.version);
  const newest = (await ringOf(a)).data.keys.weeks.newest;
  for (let i = 0; i < 2; i++) await settled(ns, kit);
  const c = await settled(ns, kit, { collections: { ...COLLECTIONS, sweets: {} } }), { data } = await ringOf(c);
  assert.deepEqual(Object.keys(data.keys).sort(), ['sweets', 'weeks']);
  assert.deepEqual([data.keys.weeks.newest, data.keys.weeks.all.k9, data.keys.weeks.all.k1], [newest, planted, first]);
  assert.equal(data.keys.sweets.all.k1, planted);
  assert.notEqual(data.keys.sweets.all[data.keys.sweets.newest], planted);
  await c.docs('weeks').set('weeks/m1', { monday: 'm1' });
  assert.equal(await kidAt(ns, 'weeks', 'm1'), newest);
  assert.deepEqual((await oldOnes(ns, account, held(a).v2.gen)).sort(), bad.map(([collection, kid]) => `wrap/${account}/${collection}.${kid}`).sort());
  assert.equal((await rekeyStatus(c)).cleaning, false);
});

test('a dead Secret Key wrap that changed is deleted, and a wrap that opens with nothing stays', async () => {
  const { ns, a, account, kit } = await start(setUp), b = await opens(ns, kit), me = held(b), stranger = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  await replaced(a, { confirmKit: async () => { await __test.writeSecretKey(me.ring, me, U.makeSecretKey(), { replace: true }); await put(ns, `wrap/${account}/weeks.k7`, await wrapBy({ account, ...stranger }, 'weeks', 'k7', RAW())); return true; } });
  assert.deepEqual(await oldOnes(ns, account, held(a).v2.gen), [`wrap/${account}/weeks.k7`]);
  assert.deepEqual(await rekeyStatus(a), { left: 0, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: [] });
});

// The thief holds the old root key, so he can write the old ring until it is deleted.
test('an old ring with keys that do not fit the new ring stays, and the present keys do not change', async () => {
  const { ns, a, account } = await start(setUp2), was = { ...held(a).v2 };
  await a.docs('weeks').set('weeks/m1', { monday: 'm1' });
  const { kit } = await commit(a), { data: { keys: { weeks } } } = await ringOf(a), good = RAW();
  await changeRing(await tab(ns), account, was, data => ({ ...data, keys: { ...data.keys, weeks: { ...data.keys.weeks, all: { ...data.keys.weeks.all, [weeks.newest]: RAW(), 'k-good': good } }, meals: null, _odd: { newest: 'x', vault: weeks.vault, all: { x: good } }, 'a/b': { newest: 'x', vault: weeks.vault, all: { x: good } }, notes: { newest: 'x', vault: 'another', all: { x: RAW() } } } }));
  const c = await settled(ns, kit), { data } = await ringOf(c), { 'a/b': odd, ...rest } = data.keys;
  assert.deepEqual(rest, { weeks: { ...weeks, all: { ...weeks.all, 'k-good': good } } });
  assert.ok(odd.all.x === good && odd.newest !== 'x');
  assert.equal((await rekeyStatus(c)).left, 0, 'a name that no collection can have does not stop the reseal');
  assert.deepEqual(data.todo.map(t => t.key), [`ring/${account}/${was.gen}`]);
  assert.ok(`ring/${account}/${was.gen}` in await keyring(ns));
});

test('an old ring that the store hides, or that does not open, is not given up', async () => {
  const { ns, a, account, kit: old } = await start(setUp2), b = await opens(ns, old), was = { ...held(a).v2 }, at = `ring/${account}/${was.gen}`;
  const out = await commit(a, { confirmKit: async () => { await rotate(b, 'weeks'); return true; } }), late = b.seals.get('weeks').kid, true_ = await api('GET', `/ns/${ns}/docs/keyring/${at}`);
  const spoiled = structuredClone(true_); spoiled.body.sealed.ct = toBase64(new Uint8Array(40));
  for (const answer of [() => reply(404, { error: 'not_found' }), () => reply(200, spoiled)]) {
    await intercepting((url, init) => isGet(init) && url.endsWith(`/${at}`) ? answer() : undefined, () => settled(ns, out.kit));
    assert.ok((await ringOf(a)).data.todo.some(t => t.key === at));
    assert.ok(at in await keyring(ns));
  }
  // An old ring that names a household holds more than collection keys.
  const roster = value => changeRing(a, account, was, data => ({ ...data, roster: value }));
  await roster({ gen: 'x' });
  await settled(ns, out.kit);
  assert.ok(at in await keyring(ns));
  await roster(null);
  await settled(ns, out.kit);
  assert.ok(late in (await ringOf(a)).data.keys.weeks.all);
  assert.ok(!(at in await keyring(ns)));
});

// The first read of the person copy after the commit is rekey's own read-back. The second is the check before the cleanup.
test('a thief who writes the old person copy back stops the cleanup', async () => {
  const { ns, a, account, kit } = await start(setUp), old = await personFor(ns, account);
  let landed = false, reads = 0, was;
  const { inForce } = await intercepting(async (url, init) => {
    if (isCommit(url, init)) landed = true; else if (landed && isGet(init) && isPerson(url) && ++reads === 2) { await writeBack(ns, account, old, kit); was = await keyring(ns); }
  }, () => replaced(a));
  assert.deepEqual([inForce, await keyring(ns)], ['new', was]);
});

test('a document written during the reseal is kept, and a deleted one stays deleted', async () => {
  for (const [what, during, check] of [
    ['a device with the new keys', async ({ a }) => { await a.docs('weeks').get('weeks/m1'); await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'newer' }); }, s => dinners(s, { m1: 'newer' })],
    ['a tab on the old keys', async ({ b }) => { await b.docs('weeks').get('weeks/m1'); await b.docs('weeks').set('weeks/m1', { monday: 'm9', dinner: 'newer' }); }, async s => { await dinners(s, { m1: 'newer' }); assert.equal((await s.docs('weeks').get('weeks/m1')).data().monday, 'm9'); }],
    ['a delete', async ({ a }) => { await a.docs('weeks').get('weeks/m1'); await a.docs('weeks').remove('weeks/m1'); }, async s => assert.equal((await s.docs('weeks').get('weeks/m1')).exists, false)],
  ]) {
    const { ns, a, kit } = await start(setUp), b = await opens(ns, kit);
    for (const id of ['m1', 'm2']) await a.docs('weeks').set(`weeks/${id}`, { monday: id, dinner: 'first' });
    const out = await commit(a);
    let c;
    await before(isReseal, () => during({ a, b }), async () => { c = await opens(ns, out.kit, NEW); await __test.finishing; });
    await check(c);
    await dinners(c, { m2: 'first' });
    assert.equal((await rekeyStatus(c)).left, 0, what);
  }
});

test('a reseal keeps the content and the clear fields, names its parent, and reads one page at a time', async () => {
  const { ns, a } = await start(setUp), at = id => `/ns/${ns}/docs/weeks/weeks/${id}`, ids = ['m1', 'm2', 'm3'];
  for (const id of ids) await a.docs('weeks').set(`weeks/${id}`, { monday: id, dinner: `food ${id}`, deep: { list: [1, null, 'x'] } });
  const was = await Promise.all(ids.map(id => api('GET', at(id)))), { kit } = await commit(a);
  let pages = 0;
  const c = await tab(ns);
  // One document a page, and an app that no longer names a clear field.
  await intercepting((url, init) => { if (isGet(init) && url.includes('/docs/weeks?')) { pages++; return realFetch(`${url}&limit=1`, init); } }, async () => { await unlock(c, { collections: { weeks: {} }, ui: ui(kit, NEW) }); await __test.finishing; });
  assert.ok(pages >= 3);
  const sort = v => Array.isArray(v) ? v.map(sort) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map(k => [k, sort(v[k])])) : v;
  for (const [i, id] of ids.entries()) {
    const now = await api('GET', at(id));
    assert.deepEqual([now.version, now.body.clear], [2, was[i].body.clear]);
    assert.deepEqual(now.body.meta, { ver: 2, parents: [createHash('sha256').update(JSON.stringify(sort(was[i].body))).digest('hex')] });
    assert.equal(now.body.sealed.kid, c.seals.get('weeks').kid);
    assert.deepEqual((await c.docs('weeks').get(`weeks/${id}`)).data(), { monday: id, dinner: `food ${id}`, deep: { list: [1, null, 'x'] } });
  }
});

// The page holds version 1 on its screen. The reseal must not make its next set overwrite a version that it has not seen.
test('a reseal lets a page write over the version it read, and over no other', async () => {
  const { ns, a, kit } = await start(setUp), b = await opens(ns, kit);
  for (const id of ['m1', 'm2']) await a.docs('weeks').set(`weeks/${id}`, { monday: id, dinner: 'first' });
  const out = await commit(a), c = await tab(ns);
  await before((url, init) => isGet(init) && url.includes('/docs/weeks?'), async () => {
    for (const id of ['m1', 'm2']) await c.docs('weeks').get(`weeks/${id}`);
    await b.docs('weeks').get('weeks/m2');
    await b.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'of another device' });
  }, async () => { await unlock(c, { collections: COLLECTIONS, ui: ui(out.kit, NEW) }); await __test.finishing; });
  assert.equal((await rekeyStatus(c)).left, 0);
  await c.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'typed' });
  await assert.rejects(c.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'typed' }), e => e.code === 'conflict');
  await dinners(c, { m1: 'typed', m2: 'of another device' });
});

test('a document that does not open stays, and counts in left', async () => {
  const { ns, a } = await start(setUp, { collections: { ghost: {}, ...BOTH } });   // the manifest does not name ghost
  for (const id of ['m1', 'm2']) await a.docs('weeks').set(`weeks/${id}`, { monday: id, dinner: 'first' });
  const at = `/ns/${ns}/docs/weeks/weeks/m0`, { body } = await api('GET', `/ns/${ns}/docs/weeks/weeks/m1`);
  await api('PUT', at, body, { 'If-Version': '0' });   // sealed for another key
  await a.docs('meals').set('meals/x', { from: 'A' });
  const { kit } = await replaced(a), was = await api('GET', at);
  assert.deepEqual([was.version, was.body], [1, body]);
  const c = await settled(ns, kit);   // a narrower unlock: meals still counts as this app's
  assert.deepEqual(await rekeyStatus(c), { left: 1, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: [] });
  assert.equal(await kidAt(ns, 'meals', 'x'), (await ringOf(a)).data.keys.meals.newest);
  await dinners(c, { m1: 'first', m2: 'first' });
});

test('rekeyStatus on a locked Store, a v1 account, and an account that never ran rekey', async () => {
  const { ns, a } = await start(setUp), two = await start(setUp2);
  await assert.rejects(rekeyStatus(await tab(ns)), code('locked'));
  await assert.rejects(rekeyStatus(a), code('bad_input'));
  await two.a.docs('weeks').set('weeks/m1', { monday: 'm1' });
  await rotate(two.a, 'weeks');
  assert.deepEqual(await rekeyStatus(two.a), { left: 0, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: [] });
});

// moveKeys leaves the old keyring in the app's own space, and a tab that never moved goes on writing there.
test('shared keys: an old keyring in the app space is collected, then deleted', async () => {
  const { ns, a, account, kit } = await start(setUp), b = await opens(ns, kit), ksNs = await keysSpace(), keys = { store: await tab(ksNs), slot: 'kitchen' }, fake = memoryIdb(), stranger = await setUp(await tab(ns), { collections: COLLECTIONS, password: PASSWORD });
  await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'first' });
  await makeRecoveryPack(a);
  await withIdb(fake, () => unlock(a, { collections: COLLECTIONS, ui: ui(kit) }));   // a request and a seal in the app space
  await U.moveKeys(a, { keys, ui: ui(kit) });
  await unlock(a, { collections: COLLECTIONS, ui: ui(kit), keys });
  await rotate(b, 'weeks');
  await b.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'late key' });
  await addCollections(b, { collections: { meals: {} } });
  await b.docs('meals').set('meals/x', { from: 'B' });
  const theirs = Object.keys(await keyring(ns)).filter(k => k.includes(stranger.account)).sort();
  const out = await replaced(a);
  assert.deepEqual(Object.keys(await keyring(ns)).sort(), theirs, 'only this account\'s keyring goes');
  assert.deepEqual(await oldOnes(ksNs, account, held(a).v2.gen), []);
  const c = await settled(ns, out.kit, { keys: { store: await tab(ksNs), slot: 'kitchen' }, collections: BOTH }), { data } = await ringOf(c);
  await dinners(c, { m1: 'first', m2: 'late key' });
  assert.equal((await c.docs('meals').get('meals/x')).data().from, 'B');
  assert.match(data.keys.kitchen_weeks.newest, /^k-/);
  assert.equal((await rekeyStatus(c)).left, 0);
});

test('shared keys: an old app keyring whose key has the name of another key stays whole', async () => {
  const { ns, a, account, kit } = await start(setUp), b = await opens(ns, kit), ksNs = await keysSpace(), keys = { store: await tab(ksNs), slot: 'kitchen' };
  await U.moveKeys(a, { keys, ui: ui(kit) });
  await unlock(a, { collections: COLLECTIONS, ui: ui(kit), keys });
  assert.equal(await rotate(a, 'weeks'), await rotate(b, 'weeks'));   // both are k2, and they are two keys
  const { inForce } = await replaced(a), left = Object.keys(await keyring(ns));
  assert.equal(inForce, 'new');
  assert.ok(left.includes(`wrap/${account}/weeks.k2`) && left.includes(`person/${account}/self`), left.join());
  assert.equal((await ringOf(a)).data.keys.kitchen_weeks.all.k2, held(a).raws.weeks.k2);
});

// The reseal of one Store waits at its first write while the keys are replaced again. It must seal nothing more under keys that are now old.
for (const [who, other] of [['the same Store', async c => c], ['another tab of the device', async (c, open) => open()]])
  test(`a reseal stops when ${who} replaces the keys`, async () => {
    const { ns, a } = await start(setUp);
    for (const id of ['m1', 'm2', 'm3']) await a.docs('weeks').set(`weeks/${id}`, { monday: id, dinner: 'first' });
    const { kit } = await commit(a), { newest } = (await ringOf(a)).data.keys.weeks, open = async () => { __test.stop = 'collect'; try { return await settled(ns, kit); } finally { __test.stop = null; } };   // its clean-up and its reseal stop, as if that page went away
    let late = 0, over = false, last;
    await onDevice(shelf(), async () => {
      const c = await tab(ns);
      last = who === 'the same Store' ? c : await open();
      await before(isReseal, async () => { await commit(last, { password: NEW, newPassword: PASSWORD }); over = true; }, async () => {
        const inner = globalThis.fetch;
        globalThis.fetch = (url, init = {}) => { if (over && isReseal(String(url), init) && JSON.parse(init.body).sealed.kid === newest) late++; return inner(url, init); };
        await unlock(c, { collections: COLLECTIONS, ui: ui(kit, NEW) });
        await __test.finishing;
      });
    });
    assert.equal(late, 0);
    await dinners(last, { m1: 'first', m2: 'first', m3: 'first' });
  });

test('a document that the store refuses does not stop the reseal of the others', async () => {
  const { ns, a } = await start(setUp);
  for (const id of ['m1', 'm2']) await a.docs('weeks').set(`weeks/${id}`, { monday: id, dinner: 'first' });
  await intercepting((url, init) => isReseal(url, init) && url.endsWith('m1') ? reply(413, { error: 'too_large' }) : undefined, () => replaced(a));
  assert.deepEqual([await kidAt(ns, 'weeks', 'm1'), await kidAt(ns, 'weeks', 'm2')], ['k1', a.seals.get('weeks').kid]);
  assert.equal((await rekeyStatus(a)).left, 1);
});

test('an unlock of no collection seals documents that still open', async () => {
  const { ns, a } = await start(setUp);
  await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'first' });
  const { kit } = await commit(a), c = await settled(ns, kit, { collections: {} });
  assert.equal(c.seals.size, 0);
  assert.equal(await kidAt(ns, 'weeks', 'm1'), a.seals.get('weeks').kid);
  await dinners(a, { m1: 'first' });
});

test('left does not count a document that was sealed again while the list was read', async () => {
  const { ns, a } = await start(setUp);
  for (const id of ['m1', 'm2']) await a.docs('weeks').set(`weeks/${id}`, { monday: id, dinner: 'first' });
  await commit(a);
  let pages = 0;
  const { left } = await intercepting(async (url, init) => {
    if (!isGet(init) || !url.includes('/docs/weeks?')) return undefined;
    if (++pages === 2) { await a.docs('weeks').get('weeks/m1'); await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'new' }); }
    return realFetch(`${url}&limit=1`, init);
  }, () => rekeyStatus(a));
  assert.ok(pages > 2);
  assert.equal(left, 1);
});

// The same account id in the app's own space, with other keys: it is not the keyring that moveKeys left.
test('shared keys: an account with another key pair in the app space stays', async () => {
  const ns = await fresh(), ksNs = await keysSpace(), a = await tab(ns), account = newAccountId();
  const own = await setUp2(await tab(ns), { account });
  await setUp(a, { collections: COLLECTIONS, password: PASSWORD, account, keys: { store: await tab(ksNs), slot: 'kitchen' } });
  const was = await keyring(ns);
  assert.equal((await replaced(a)).inForce, 'new');
  assert.deepEqual(await keyring(ns), was);
  await opens(ns, own.kit);
});

test('shared keys: an account whose keys space is the app space keeps its keyring', async () => {
  const two = await fresh(), b = await tab(two), keys = async () => ({ store: await tab(two), slot: 'kitchen' });
  const made = await setUp(b, { collections: COLLECTIONS, password: PASSWORD, keys: await keys() });
  await b.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'first' });
  const { kit } = await replaced(b);
  assert.deepEqual(await oldOnes(two, made.account, held(b).v2.gen), []);
  await dinners(await settled(two, kit, { keys: await keys() }), { m1: 'first' });
});

test('shared keys: a planted slot record that is not in form, or that another record contradicts, stays out of the ring', async () => {
  const ns = await fresh(), ksNs = await keysSpace(), a = await tab(ns), slot = async () => ({ store: await tab(ksNs), slot: 'kitchen' });
  const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD, keys: await slot() }), thief = { account, privateKey: held(a).privateKey, publicKey: held(a).publicKey }, { vault } = held(a);
  const { kit } = await replaced(a), { data: was } = await ringOf(a), text = t => Buffer.from(t).toString('base64');
  const bad = [['_slot', 'pages', 'no base64!', { vault }], ['_slot', 'other', text(JSON.stringify({ ns, house: 'x' })), { vault }], ['_slot', 'bare', text(ns)], ['_slot', 'kitchen', text(ns), { vault: 'another', version: 2 }],
    ['pages_weeks', 'k1', RAW(), { vault }], ['kitchen_weeks', 'k9', RAW()]];
  for (const [collection, kid, raw, more] of bad) await put(ksNs, `wrap/${account}/${collection}.${kid}`, await wrapBy(thief, collection, kid, raw, more), more?.version);
  const c = await settled(ns, kit, { keys: await slot() });
  assert.deepEqual((await ringOf(c)).data, was);
  assert.equal((await oldOnes(ksNs, account, held(a).v2.gen)).length, bad.length);
});

// `todo` does not name it any more. The live list shows it, and `past` proves its generation.
test('an old ring that comes back after its delete is collected and deleted, and one that does not fit is named in todo', async () => {
  const { ns, a, account } = await start(setUp2), was = { ...held(a).v2 }, { data } = await readRing(a, account, was), at = `ring/${account}/${was.gen}`, { kit } = await replaced(a), text = new TextEncoder();
  const root = await crypto.subtle.importKey('raw', Buffer.from(was.root, 'base64'), 'HKDF', false, ['deriveKey']);
  const key = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: text.encode(account), info: text.encode(`ds-ring-v2:${was.gen}`) }, root, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const comeBack = async version => put(ns, at, await sealBody({ key, kid: 'root', vault: account, clear: [], writer: account }, 'keyring', at, version + 1, [], data), version);
  const { data: { keys: { weeks } } } = await ringOf(a);
  data.keys.weeks.all[weeks.newest] = RAW();
  await comeBack(2);
  await settled(ns, kit);
  assert.deepEqual([(await ringOf(a)).data.todo, at in await keyring(ns)], [[{ key: at, version: 3 }], true]);
  delete data.keys.weeks.all[weeks.newest];
  data.keys.weeks.all['k-late'] = RAW();
  await comeBack(3);
  await settled(ns, kit);
  const { data: now } = await ringOf(a);
  assert.deepEqual([now.keys.weeks.all, now.todo, at in await keyring(ns)], [{ ...weeks.all, 'k-late': data.keys.weeks.all['k-late'] }, [], false]);
});

// --- Fix round 1: two runs of rekey, or a rekey and a cleanup, one inside the other. ---
const again = store => rekey(store, { password: NEW, newPassword: PASSWORD, confirmKit: async () => true });
// The first rekey ends at its commit, and b made a key and a document while the person kept the kit.
const lateKey = async (make, opts) => {
  const { ns, a, account, kit } = await start(make, opts), b = await opens(ns, kit);
  await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'first' });
  const one = await commit(a, { confirmKit: async () => { await rotate(b, 'weeks'); await b.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'late key' }); return true; } });
  return { ns, a, account, kit: one.kit };
};
for (const [format, make] of FORMATS) {
  test(`${format}: a second rekey keeps a late key that the first did not collect`, async () => {
    const { ns, a } = await lateKey(make), { kit } = await again(a);
    await __test.finishing;
    const c = await opens(ns, kit, PASSWORD);
    await __test.finishing;
    await dinners(c, { m1: 'first', m2: 'late key' });
    assert.deepEqual(await rekeyStatus(c), { left: 0, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: [] });
  });

  test(`${format}: an unlock during a second rekey leaves the ring that waits, and what the old keys made`, async () => {
    const { ns, a, account, kit } = await lateKey(make), { gen } = held(a).v2;
    await settled(ns, kit);
    await makeRecoveryPack(a);
    let was;
    const { kit: two } = await rekey(a, { password: NEW, newPassword: PASSWORD, confirmKit: async () => { was = await keyring(ns); await settled(ns, kit); assert.deepEqual(await keyring(ns), was); return true; } });
    assert.ok(Object.keys(was).filter(k => k.startsWith(`ring/${account}/`) && !k.endsWith(gen)).length === 1, 'a ring waited');
    await dinners(await opens(ns, two, PASSWORD), { m1: 'first', m2: 'late key' });
    await __test.finishing;
  });

  test(`${format}: the old ring is deleted last`, async () => {
    const { ns, a } = await lateKey(make), order = [];
    await makeRecoveryPack(a);
    const { kit } = await commit(a, { password: NEW, newPassword: PASSWORD });
    await intercepting((url, init) => { if (isDelete(url, init)) order.push(url.split('/docs/keyring/')[1].split('/')[0]); return undefined; }, async () => { await opens(ns, kit, PASSWORD); await __test.finishing; });
    const rings = order.filter(k => k === 'ring').length;
    assert.ok(rings === (format === 'v1' ? 1 : 2) && order.length > rings, order.join());
    assert.deepEqual(order.slice(-rings), Array(rings).fill('ring'), order.join());
  });
}

test('a second rekey keeps the late key of an old ring that the store hides from it', async () => {
  const { ns, a, account } = await lateKey(setUp2), { past: [{ gen }] } = (await ringOf(a)).data, at = `ring/${account}/${gen}`;
  // Hidden from the list and from a read, for the whole of the second rekey.
  const hide = async (url, init) => {
    if (!isGet(init) || !url.includes('/docs/keyring')) return undefined;
    if (url.endsWith(`/${at}`)) return reply(404, { error: 'not_found' });
    if (!url.includes('?')) return undefined;
    const page = await (await realFetch(url, init)).json();
    return reply(200, { ...page, items: page.items.filter(i => i.key !== at) });
  };
  const { kit, inForce } = await intercepting(hide, async () => { const out = await again(a); await __test.finishing; return out; });
  assert.equal(inForce, 'new');
  assert.ok((await ringOf(a)).data.todo.some(t => t.key === at));
  const c = await opens(ns, kit, PASSWORD);
  await __test.finishing;
  await dinners(c, { m1: 'first', m2: 'late key' });
  assert.deepEqual(await rekeyStatus(c), { left: 0, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: [] });
});

// A whole rekey inside a cleanup, and a whole cleanup inside a rekey, at the requests of the outer one: each one on v2, where 22 points lost a
// document before the fix, and every fourth on v1, where none did. Each point takes more than a second. One account id serves the whole sweep, so
// that the slow PBKDF2 runs once for each password.
const EVERY = { v1: 4, v2: 1 };
const fastPasswords = async fn => {
  const { importKey, deriveBits } = crypto.subtle, typed = new WeakMap(), known = new Map();
  crypto.subtle.importKey = async (...args) => { const key = await importKey.apply(crypto.subtle, args); if (args[2] === 'PBKDF2') typed.set(key, Buffer.from(args[1]).toString('hex')); return key; };
  crypto.subtle.deriveBits = (alg, key, n) => {
    if (alg.name !== 'PBKDF2') return deriveBits.call(crypto.subtle, alg, key, n);
    const id = [typed.get(key), Buffer.from(alg.salt).toString('hex'), alg.iterations, n].join();
    if (!known.has(id)) known.set(id, deriveBits.call(crypto.subtle, alg, key, n));
    return known.get(id);
  };
  try { return await fn(); } finally { delete crypto.subtle.importKey; delete crypto.subtle.deriveBits; }
};
for (const [format, make] of FORMATS) for (const mode of ['a rekey inside a cleanup', 'a cleanup inside a rekey'])
  test(`${format}: ${mode}, at any request: every document opens`, () => fastPasswords(async () => {
    const account = newAccountId(), lost = [];
    let points = 0;
    for (let ran = true, n = 1; ran; n += EVERY[format]) {
      const { ns, kit } = await lateKey(make, { account }), fake = memoryIdb();
      const [c, d] = await intercepting((url, init) => !isGet(init) ? down() : undefined, async () => { const out = []; for (let i = 0; i < 2; i++) { out.push(await opens(ns, kit, NEW)); await __test.finishing; } return out; });
      await withIdb(fake, () => keepOnDevice(c));
      // When the keys were replaced under it, its unlock is refused or asks for the new kit.
      const gone = { askSecret: async () => { throw Object.assign(new Error('asked'), { code: 'asked' }); } };
      const cleanup = async () => { const s = await tab(ns); try { await withIdb(fake, () => unlock(s, { collections: COLLECTIONS, ui: gone, accept: ['device'] })); await __test.finishing; } catch (e) { if (!e.code) throw e; } };
      const replacing = async () => { const out = await again(d); await __test.finishing; return out; };
      let i = 0, out;
      ran = false;
      const at = async (url, init) => { if (ran || ++i !== n) return; ran = `${init.method ?? 'GET'} ${url.split('/docs/')[1]}`; if (mode === 'a rekey inside a cleanup') out = await replacing(); else await cleanup(); };
      if (mode === 'a rekey inside a cleanup') await intercepting(at, cleanup); else out = await intercepting(at, replacing);
      if (!ran) break;
      points++;
      assert.equal(out.inForce, 'new');
      let s;
      for (let j = 0; j < 2; j++) { s = await opens(ns, out.kit, PASSWORD); await __test.finishing; }
      try { await dinners(s, { m1: 'first', m2: 'late key' }); assert.deepEqual(await rekeyStatus(s), { left: 0, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: [] }); } catch { lost.push(`${n} ${ran}`); }
    }
    assert.ok(points * EVERY[format] > 15, 'the sweep reached the requests');
    assert.deepEqual(lost, [], `lost at ${lost.length} of ${points} points`);
  }));

test('after a reseal, the next set of the page names its parent, and an older version is a rollback', async () => {
  const { ns, a } = await start(setUp), b = await tab(ns), at = `/ns/${ns}/docs/weeks/weeks`, sort = v => Array.isArray(v) ? v.map(sort) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map(k => [k, sort(v[k])])) : v;
  for (const id of ['m1', 'm2']) await a.docs('weeks').set(`weeks/${id}`, { monday: id, dinner: 'first' });
  const old = await api('GET', `${at}/m2`), device = shelf();
  await onDevice(device, async () => {
    const { kit } = await replaced(a), { body } = await api('GET', `${at}/m1`);
    await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'typed' });
    assert.deepEqual((await api('GET', `${at}/m1`)).body.meta, { ver: 3, parents: [createHash('sha256').update(JSON.stringify(sort(body))).digest('hex')] });
    await intercepting((url, init) => isGet(init) && url.endsWith('/docs/weeks/weeks/m2') ? reply(200, old) : undefined, async () => {
      await assert.rejects(a.docs('weeks').get('weeks/m2'), e => e.code === 'rollback');
      await unlock(b, { collections: COLLECTIONS, ui: ui(kit, NEW) });   // the next page load
      await assert.rejects(b.docs('weeks').get('weeks/m2'), e => e.code === 'rollback');
      await __test.finishing;
    });
  });
});

// --- How far a device read when a reseal left nothing (R37). It is a number in localStorage, and a pass without it reads everything. ---
// Runs fn, and gives what each pass over weeks started from ('all' or a cursor), and the ids of the documents that it read.
const passes = async fn => {
  const from = [], ids = [];
  await intercepting(async (url, init) => {
    if (!isGet(init) || !url.includes('/docs/weeks?')) return undefined;
    const page = await (await realFetch(url, init)).json(), since = new URL(url).searchParams.get('since');
    from.push(since === null ? 'all' : Number(since)); ids.push(...page.items.map(i => i.key.slice('weeks/'.length)));
    return reply(200, page);
  }, fn);
  return { from, ids };
};
const marks = device => device.all().filter(([k]) => k.startsWith('ds-resealed:'));

test('after a reseal that left nothing, a later unlock reads only what changed since', async () => {
  const { ns, a, kit } = await start(setUp), b = await opens(ns, kit), device = shelf();
  for (const id of ['m1', 'm2', 'm3']) await a.docs('weeks').set(`weeks/${id}`, { monday: id, dinner: 'first' });
  await onDevice(device, async () => {
    const { kit } = await replaced(a), again = () => passes(() => settled(ns, kit));
    const first = marks(device);
    assert.equal(first.length, 1);
    assert.match(first[0][1], /^\d+$/, 'only a number goes to localStorage');
    await again();   // reads what the first pass itself wrote
    assert.deepEqual((await again()).ids, []);
    // A tab on the old keys writes again, and adds one.
    delete globalThis.localStorage;
    try { await b.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'late' }, { ifVersion: 2 }); await b.docs('weeks').set('weeks/m4', { monday: 'm4', dinner: 'late' }); } finally { globalThis.localStorage = device; }
    const { from, ids } = await again();
    assert.ok(from.every(n => n > 0), from.join());
    assert.deepEqual(ids, ['m2', 'm4']);
    const s = await settled(ns, kit), { newest } = (await ringOf(s)).data.keys.weeks;
    assert.deepEqual([await kidAt(ns, 'weeks', 'm2'), await kidAt(ns, 'weeks', 'm4')], [newest, newest]);
    await dinners(s, { m1: 'first', m2: 'late', m3: 'first', m4: 'late' });
    // rekeyStatus still counts everything.
    assert.equal((await passes(() => rekeyStatus(s))).ids.length, 4);
    // Another device has no mark.
    device.removeItem(first[0][0]);
    assert.equal((await again()).from[0], 'all');
  });
});

test('a reseal that left a document, or stopped, sets no mark, and the next one reads everything', async () => {
  const { ns, a } = await start(setUp), device = shelf();
  for (const id of ['m1', 'm2']) await a.docs('weeks').set(`weeks/${id}`, { monday: id, dinner: 'first' });
  await onDevice(device, async () => {
    const refusing = (status, error, fn) => intercepting((url, init) => isReseal(url, init) && url.endsWith('m2') ? reply(status, { error }) : undefined, fn);
    const { kit } = await refusing(413, 'too_large', () => replaced(a));
    assert.deepEqual(marks(device), []);
    await refusing(503, 'busy', () => settled(ns, kit));
    assert.deepEqual(marks(device), []);
    assert.equal((await passes(() => settled(ns, kit))).from[0], 'all');
    assert.equal(marks(device).length, 1);
    assert.equal(await kidAt(ns, 'weeks', 'm2'), (await ringOf(a)).data.keys.weeks.newest);
    // A document that does not open arrives after the mark: the mark goes.
    const at = `/ns/${ns}/docs/weeks/weeks`, { body } = await api('GET', `${at}/m1`);
    await api('PUT', `${at}/m0`, { ...body, meta: { ver: 1, parents: [] }, sealed: { ...body.sealed, kid: 'k1' } }, { 'If-Version': '0' });
    await settled(ns, kit);
    assert.deepEqual(marks(device), []);
  });
});

test('a mark holds for one newest key, and not after the store went back or gave a cursor that is no number', async () => {
  const { ns, a } = await start(setUp), device = shelf();
  for (const id of ['m1', 'm2']) await a.docs('weeks').set(`weeks/${id}`, { monday: id, dinner: 'first' });
  await onDevice(device, async () => {
    const { kit } = await replaced(a), kid = await rotate(a, 'weeks');
    assert.equal((await passes(() => settled(ns, kit))).from[0], 'all', 'a rotate makes another newest');
    assert.deepEqual([await kidAt(ns, 'weeks', 'm1'), await kidAt(ns, 'weeks', 'm2')], [kid, kid]);
    const [[name]] = marks(device).filter(([k]) => k.endsWith(kid));
    device.setItem(name, '999999');   // as after a restore from an older backup
    await settled(ns, kit);
    assert.equal(device.getItem(name), null);
    await intercepting(async (url, init) => { if (isGet(init) && url.includes('/docs/weeks?')) return reply(200, { ...await (await realFetch(url, init)).json(), cursor: 'c-17' }); }, () => settled(ns, kit));
    assert.equal(device.getItem(name), null);
  });
});

// A store that goes back must not get the old content sealed as the newest version: `get` would then accept it.
for (const when of ['in the list', 'after a conflict'])
  test(`a reseal leaves a document that the store serves older than this device has seen, ${when}`, async () => {
    const { ns, a } = await start(setUp), at = `/ns/${ns}/docs/weeks/weeks/m1`, device = shelf();
    await onDevice(device, async () => {
      await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'old' });
      const old = await api('GET', at);
      await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'new' });
      await a.docs('weeks').set('weeks/m2', { monday: 'm2', dinner: 'first' });
      const { kit } = await commit(a);
      let puts = 0, s;
      await intercepting(async (url, init) => {
        if (isGet(init) && url.endsWith('/docs/weeks/weeks/m1')) return reply(200, old);
        if (when === 'in the list' && isGet(init) && url.includes('/docs/weeks?')) {
          const page = await (await realFetch(url, init)).json();
          return reply(200, { ...page, items: page.items.map(i => (i.key === 'weeks/m1' ? { ...i, version: old.version, body: old.body } : i)) });
        }
        if (!isReseal(url, init) || !url.endsWith('m1')) return undefined;
        puts++;
        return when === 'after a conflict' && puts === 1 ? reply(409, { error: 'conflict' }) : reply(200, { key: 'weeks/m1', version: Number(init.headers['If-Version']) + 1 });
      }, async () => {
        s = await settled(ns, kit);
        assert.equal(puts, when === 'in the list' ? 0 : 1, 'nothing is written from the old version');
        await assert.rejects(s.docs('weeks').get('weeks/m1'), e => e.code === 'rollback');
        assert.equal((await rekeyStatus(s)).left, 1);
      });
      assert.deepEqual(marks(device), []);
      const { newest } = (await ringOf(s)).data.keys.weeks;
      assert.equal(await kidAt(ns, 'weeks', 'm2'), newest, 'the others go on');
      const c = await settled(ns, kit);   // the store serves the right version again
      assert.equal(await kidAt(ns, 'weeks', 'm1'), newest);
      await dinners(c, { m1: 'new', m2: 'first' });
      assert.equal((await rekeyStatus(c)).left, 0);
      assert.equal(marks(device).length, 1);
    });
  });

test('a list that left before a write of this page is late, not a rollback', async () => {
  const { ns, a } = await start(setUp), device = shelf();
  await onDevice(device, async () => {
    await a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'first' });
    const { kit } = await commit(a), c = await tab(ns);
    let wrote = false;
    await intercepting(async (url, init) => {
      if (wrote || !isGet(init) || !url.includes('/docs/weeks?')) return undefined;
      wrote = true;
      const late = await realFetch(url, init);
      await c.docs('weeks').get('weeks/m1');
      await c.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'typed' });
      return late;
    }, async () => { await unlock(c, { collections: COLLECTIONS, ui: ui(kit, NEW) }); await __test.finishing; });
    assert.ok(wrote);
    assert.equal(marks(device).length, 1, 'nothing was left');
    await dinners(c, { m1: 'typed' });
  });
});

test('an unlock that cannot collect the key it needs says why', async () => {
  const { ns, a, kit } = await start(setUp), b = await opens(ns, kit), out = await commit(a, { confirmKit: async () => { await addCollections(b, { collections: { meals: {} } }); return true; } });
  await intercepting((url, init) => init.method === 'PUT' && isRing(url) ? down() : undefined,
    () => assert.rejects(opens(ns, out.kit, NEW, { collections: BOTH }), e => code('no_wrap')(e) && e.cause?.status === 503));
});

// --- A tab that was open during a rekey (R43, R44): before a sealed write it reads the live person copy, at most once in 5 minutes. ---
const MINUTE = 60 * 1000;
// Runs fn with the clock moved on by ms.
const later = async (ms, fn) => { const saved = __test.now; __test.now = () => Date.now() + ms; try { return await fn(); } finally { __test.now = saved; } };
const isCheck = (url, init) => isGet(init) && isPerson(url);
const checks = async fn => { let n = 0; await intercepting((url, init) => { if (isCheck(url, init)) n++; }, fn); return n; };
const dinner = (s, id, text = id, opts) => s.docs('weeks').set(`weeks/${id}`, { monday: id, dinner: text }, opts);
const isLocked = s => { assert.equal(held(s), null); assert.equal(s.seals.size, 0); };
const absent = (ns, id) => api('GET', `/ns/${ns}/docs/weeks?prefix=weeks/${id}`).then(r => assert.deepEqual(r.items, [], `${id} reached the store`));
// A tab `b` on the present keys, and then a rekey on another device.
const oldTab = async make => { const { ns, a, account, kit } = await start(make), b = await opens(ns, kit), old = await personFor(ns, account); return { ns, a, b, account, old, oldKit: kit, kit: (await replaced(a)).kit }; };

for (const [format, make] of FORMATS) {
  test(`${format}: an old tab writes within 5 minutes, and the reseal picks it up`, async () => {
    const { ns, a, b, kit } = await oldTab(make), { newest } = (await ringOf(a)).data.keys.weeks;
    assert.equal(await checks(() => later(4 * MINUTE, () => dinner(b, 'm1', 'late'))), 0);
    assert.notEqual(await kidAt(ns, 'weeks', 'm1'), newest);
    const s = await settled(ns, kit);
    assert.equal(await kidAt(ns, 'weeks', 'm1'), newest);
    await dinners(s, { m1: 'late' });
  });

  test(`${format}: after 5 minutes an old tab's write is keys_replaced, and the Store is locked`, async () => {
    const { ns, b, kit } = await oldTab(make);
    await later(6 * MINUTE, async () => {
      // Three at once: one check, and each of them hears why.
      const all = () => Promise.allSettled([dinner(b, 'm1'), dinner(b, 'm2'), b.docs('weeks').update('weeks/m3', { dinner: 'm3' })]);
      assert.equal(await checks(async () => { for (const r of await all()) { assert.equal(r.status, 'rejected'); code('keys_replaced')(r.reason); } }), 1);
      isLocked(b);
      await assert.rejects(dinner(b, 'm1'), code('keys_replaced'), 'a write after it hears the same');
      for (const id of ['m1', 'm2', 'm3']) await absent(ns, id);
      // The new kit opens this Store again.
      await unlock(b, { collections: COLLECTIONS, ui: ui(kit, NEW) });
      await __test.finishing;   // the cleanup reads the person copy too
      assert.equal(await checks(() => dinner(b, 'm1', 'new')), 0);
      assert.equal(await kidAt(ns, 'weeks', 'm1'), b.seals.get('weeks').kid);
      await assert.rejects(b.docs('meals').set('meals/x', { a: 1 }), e => e.code === 'no_keys', 'the reason of the lock is gone');
    });
  });

  test(`${format}: shared keys: an old tab asks the keys space`, async () => {
    const appNs = await fresh(), ksNs = await keysSpace(), b = await tab(appNs), group = async () => ({ store: await tab(ksNs), slot: 'kitchen' });
    const a = await tab(appNs), { kit } = await make(a, { collections: COLLECTIONS, password: PASSWORD, keys: await group() });
    await unlock(b, { collections: COLLECTIONS, ui: ui(kit), keys: await group() });
    assert.equal(await checks(() => later(6 * MINUTE, () => dinner(b, 'm1'))), 1);
    await replaced(a);
    await later(12 * MINUTE, () => assert.rejects(dinner(b, 'm2'), code('keys_replaced')));
    isLocked(b);
    await absent(appNs, 'm2');
  });

  test(`${format}: an update after 5 minutes is keys_replaced too`, async () => {
    const { ns, b } = await oldTab(make);
    await later(6 * MINUTE, () => assert.rejects(b.docs('weeks').update('weeks/m1', { dinner: 'x' }), code('keys_replaced')));
    isLocked(b);
    await absent(ns, 'm1');
  });

  test(`${format}: an unreachable store does not lock the tab`, async () => {
    const { b } = await oldTab(make);
    await onDevice(shelf(), () => later(6 * MINUTE, async () => {
      const queue = async () => {
        let asked = 0;
        const out = await intercepting((url, init) => { if (isCheck(url, init)) asked++; offline(); }, () => b.docs('weeks').update('weeks/m1', { dinner: 'queued' }, { offline: 'queue' }));
        assert.equal(out.queued, true);
        return asked;
      };
      assert.equal(await queue(), 0, 'the store could not be reached just now');
      assert.equal(await queue(), 1, 'a write behind a queued one has not tried it');
      assert.equal(b.outbox.pending().length, 2);
      assert.ok(held(b));
      assert.equal(b.seals.size, 1);
    }));
  });

  test(`${format}: a check with no usable answer does not lock and does not count`, async () => {
    const { b } = await oldTab(make);
    const answers = [offline, () => reply(503, { error: 'busy' }), () => reply(403, { error: 'forbidden' }), () => reply(404, { error: 'not_initialized' }), () => reply(404, {}), () => reply(200, { key: 'x', version: 1, body: {} })];
    await later(6 * MINUTE, async () => {
      for (const [i, answer] of answers.entries()) {
        let asked = 0;
        await intercepting((url, init) => { if (isCheck(url, init)) { asked++; return answer(); } }, () => dinner(b, `m${i}`));
        assert.equal(asked, 1, `answer ${i}`);
        assert.ok(held(b));
      }
      await assert.rejects(dinner(b, 'm9'), code('keys_replaced'));
    });
  });

  test(`${format}: a tab with current keys makes one check request in 5 minutes, not one per write`, async () => {
    const ns = await init(`app-${unique()}`, { weeks: { key: 'weeks/{id}', clear: ['monday'] }, notes: { key: 'notes/{id}', sealed: false }, keyring: KEYRING }), a = await tab(ns);
    await make(a, { collections: COLLECTIONS, password: PASSWORD, plain: ['notes'] });
    const count = (ms, fn) => checks(() => later(ms, fn));
    assert.equal(await count(4 * MINUTE, () => dinner(a, 'm1')), 0, 'the unlock counts as a check');
    await later(4 * MINUTE, () => rotate(a, 'weeks'));   // new keys of the same generation: no check
    assert.equal(await count(6 * MINUTE, async () => {
      await a.docs('weeks').get('weeks/m1'); await a.docs('weeks').list(); await a.docs('weeks').remove('weeks/m1'); await a.docs('notes').set('notes/n1', { text: 'plain' });
    }), 0, 'nothing sealed is written');
    assert.equal(await count(6 * MINUTE, async () => { await Promise.all(['m2', 'm3', 'm4'].map(id => dinner(a, id))); await dinner(a, 'm5'); await a.docs('weeks').update('weeks/m5', { dinner: 'again' }); }), 1);
    assert.equal(await count(10 * MINUTE, () => dinner(a, 'm6')), 0);
    assert.equal(await count(12 * MINUTE, () => dinner(a, 'm7')), 1);
    assert.equal(await count(0, () => dinner(a, 'm8')), 1, 'a clock that goes back does not stop the checks');
    assert.ok(held(a));
  });

  test(`${format}: a mark on this device stops the tab at once, with no request`, async () => {
    const { ns, a, kit } = await start(make), b = await opens(ns, kit), c = await opens(ns, kit);
    await onDevice(shelf(), async () => {
      await replaced(a);
      let sent = 0;
      await intercepting(() => { sent++; }, () => assert.rejects(dinner(b, 'm1'), code('keys_replaced')));
      assert.equal(sent, 0);
      isLocked(b);
      // Also when the store cannot be reached: nothing is queued under the old key.
      await intercepting(offline, () => assert.rejects(c.docs('weeks').update('weeks/m2', { dinner: 'x' }, { offline: 'queue' }), code('keys_replaced')));
      assert.deepEqual(c.outbox.pending(), []);
      isLocked(c);
    });
  });

  test(`${format}: the old person copy that somebody put back is a rollback, and the tab with the newer keys stays open`, async () => {
    const { ns, a, account, old, oldKit } = await oldTab(make), device = shelf();
    await onDevice(device, async () => {
      await intercepting(offline, () => a.docs('weeks').update('weeks/m1', { dinner: 'queued' }, { offline: 'queue' }));
      await writeBack(ns, account, old, oldKit);
      const marks = device.all().filter(([k]) => k.includes('replaced/'));
      await later(6 * MINUTE, async () => {
        for (let i = 0; i < 2; i++) await assert.rejects(dinner(a, 'm2'), code('rollback'));   // the second one asks again
        await assert.rejects(a.outbox.flush(), code('rollback'));
      });
      assert.deepEqual([a.outbox.pending().length, a.outbox.failed().length], [1, 0]);
      assert.deepEqual(device.all().filter(([k]) => k.includes('replaced/')), marks, 'the check writes no mark');
    });
    assert.ok(held(a));
    assert.equal(a.seals.size, 1);
    await absent(ns, 'm2');
  });

  test(`${format}: a queued write waits for the new keys, and none joins it under the old ones`, async () => {
    const { ns, a, kit } = await start(make), b = await opens(ns, kit), c = await opens(ns, kit), device = shelf();
    await onDevice(device, () => intercepting(offline, () => b.docs('weeks').update('weeks/m1', { dinner: 'queued' }, { offline: 'queue' })));
    const out = await replaced(a);   // on another device, so this one has no mark
    await onDevice(device, async () => {
      await later(6 * MINUTE, async () => {
        await assert.rejects(b.docs('weeks').update('weeks/m1', { side: 'late' }, { offline: 'queue' }), code('keys_replaced'));
        isLocked(b);
        await assert.rejects(b.docs('weeks').update('weeks/m1', { side: 'later' }, { offline: 'queue' }), code('keys_replaced'));
        await assert.rejects(c.outbox.flush(), code('keys_replaced'));
        isLocked(c);
        assert.deepEqual(await c.outbox.flush(), { sent: 0, failed: 0, remaining: 1 });
      });
      assert.deepEqual([c.outbox.pending().length, c.outbox.failed().length], [1, 0]);
      assert.deepEqual(device.all().filter(([k]) => k.includes('replaced/')), [], 'a clear pub is no proof, so the check writes no mark');
      await absent(ns, 'm1');
      const s = await settled(ns, out.kit);
      assert.deepEqual(await s.outbox.flush(), { sent: 1, failed: 0, remaining: 0 });
      assert.deepEqual((await s.docs('weeks').get('weeks/m1')).data(), { dinner: 'queued' });
    });
  });

  test(`${format}: a Store that was unlocked again during the check is not locked by the old answer`, async () => {
    const { ns, b, kit } = await oldTab(make), c = await opens(ns, kit, NEW), other = await setUp(await tab(ns), { collections: COLLECTIONS, password: PASSWORD });
    const during = (id, open) => later(6 * MINUTE, () => afterReply(isCheck, open, () => dinner(b, id)));
    await during('m1', () => unlock(b, { collections: COLLECTIONS, ui: ui(kit, NEW) }));
    assert.equal(await kidAt(ns, 'weeks', 'm1'), b.seals.get('weeks').kid);
    await dinners(c, { m1: 'm1' });
    // Another account, while the first one's keys are replaced once more: its state stays as it is.
    await again(c);
    await later(12 * MINUTE, () => afterReply(isCheck, () => unlock(b, { collections: COLLECTIONS, ui: ui(other.kit) }), () => dinner(b, 'm2')));
    assert.equal(held(b).account, other.account);
    assert.equal(b.seals.size, 1);
  });

  for (const when of ['before', 'after'])
    test(`${format}: a check that leaves ${when} the commit of this Store's own rekey does not lock it`, async () => {
      const { ns, a } = await start(make);
      let write, sawCheck, landed, first = true, asks = 0, inCommit;
      const asked = new Promise(done => { sawCheck = done; }), commits = new Promise(done => { landed = done; });
      const begin = () => { write = dinner(a, 'm1', 'typed'); write.catch(() => {}); };
      await later(6 * MINUTE, () => intercepting(async (url, init) => {
        if (when === 'before' && write && first && isCheck(url, init)) { first = false; sawCheck(); await commits; return undefined; }
        if (isCheck(url, init)) asks++;
        if (!isCommit(url, init)) return undefined;
        const answer = await realFetch(url, init);
        asks = 0;
        if (when === 'after') begin();
        landed();
        for (let i = 0; i < 6; i++) await personFor(ns, held(a)?.account ?? 'x').catch(() => {});   // time for the check to be answered, if one was sent
        inCommit = asks;
        return answer;
      }, async () => {
        const out = await replace(a, { confirmKit: async () => { if (when === 'before') { begin(); await Promise.race([asked, write]); } return true; } });
        await write;
        await __test.finishing;
        assert.equal(out.inForce, 'new');
      }));
      assert.equal(inCommit, 0, 'no check leaves during the commit');
      assert.ok(held(a)?.v2);
      const { newest } = (await ringOf(a)).data.keys.weeks;
      assert.equal(a.seals.get('weeks').kid, newest);
      assert.equal(await kidAt(ns, 'weeks', 'm1'), newest);
    });

  test(`${format}: a write whose read was on its way when the tab locked is keys_replaced`, async () => {
    const { ns, a, kit } = await start(make), b = await opens(ns, kit);
    await dinner(a, 'm1', 'first');
    await commit(a);
    const isRead = (url, init) => isGet(init) && url.endsWith('/docs/weeks/weeks/m1');
    await later(6 * MINUTE, () => afterReply(isRead, () => assert.rejects(dinner(b, 'm2'), code('keys_replaced')),
      () => assert.rejects(b.docs('weeks').update('weeks/m1', { dinner: 'x' }), code('keys_replaced'))));
    isLocked(b);
  });
}

test('a call that was on its way when the tab locked does not put the old keys back', async () => {
  const lock = s => () => later(6 * MINUTE, () => assert.rejects(dinner(s, 'm1'), code('keys_replaced')));
  const v2 = await start(setUp2), b = await opens(v2.ns, v2.kit);
  // Each call reads the live person copy first, so the commit lands after that, just before the first write.
  await before((url, init) => init.method === 'PUT' && isRing(url), async () => { await commit(v2.a); await lock(b)(); }, () => assert.rejects(rotate(b, 'weeks'), code('keys_replaced')));
  isLocked(b);
  const v1 = await start(setUp), c = await opens(v1.ns, v1.kit), member = await tab(v1.ns);
  await setUp(member, { collections: {}, password: PASSWORD });
  const join = await U.joinCode(member);
  await before((url, init) => init.method === 'PUT' && url.includes('/docs/keyring/'), async () => { await commit(v1.a); await lock(c)(); }, () => assert.rejects(U.grant(c, join, { collections: ['weeks'] }), code('keys_replaced')));
  isLocked(c);
});

// R47: rekey deletes the keyring that moveKeys left in the app space, so the old tab finds no person copy there. The mark of a rekey on this
// device is named after the keys space, so it does not help.
test('an old tab on a keyring that was moved and then replaced is locked, and a move alone does not lock it', async () => {
  const { ns, a, account, kit } = await start(setUp), b = await opens(ns, kit), ksNs = await keysSpace(), group = async () => ({ store: await tab(ksNs), slot: 'kitchen' }), keys = await group();
  await U.moveKeys(a, { keys, ui: ui(kit) });
  await unlock(a, { collections: COLLECTIONS, ui: ui(kit), keys });
  assert.equal(await checks(() => later(6 * MINUTE, () => dinner(b, 'm1', 'after the move'))), 1);
  assert.ok(held(b));
  const { kit: newest } = await replaced(a);
  assert.deepEqual(Object.keys(await keyring(ns)).filter(k => k.includes(account)), []);
  await later(12 * MINUTE, () => assert.rejects(dinner(b, 'm2'), code('keys_replaced')));
  isLocked(b);
  await absent(ns, 'm2');
  await unlock(b, { collections: COLLECTIONS, ui: ui(newest, NEW), keys: await group() });
  await dinners(b, { m1: 'after the move' });
});

// R45: what stops is the tab and not the write, so flush says why and gives up no entry.
const isRead1 = (url, init) => isGet(init) && url.endsWith('/docs/weeks/weeks/m1'), queued = (s, patch) => intercepting(offline, () => s.docs('weeks').update('weeks/m1', patch, { offline: 'queue' }));
for (const [how, first] of [['finds no store, with a kept copy', true], ['finds no store, and no kept copy', false], ['comes after a second conflict', true]])
  test(`a tab that locks while flush reads keeps every entry: the read ${how}`, async () => {
    const { ns, a, kit } = await start(setUp2), b = await opens(ns, kit), device = shelf();
    await onDevice(device, async () => { if (first) await dinner(b, 'm1', 'first'); await queued(b, { dinner: 'q1' }); await queued(b, { side: 'q2' }); });
    const conflicts = how === 'comes after a second conflict', out = await (conflicts ? commit(a) : replaced(a));   // commit seals no document again, so the first read opens
    await onDevice(device, async () => {
      const pending = b.outbox.pending();
      await later((conflicts ? 4 : 6) * MINUTE, async () => {
        const lock = () => assert.rejects(dinner(b, 'm2'), code('keys_replaced'));
        let locks = 0, puts = 0;
        await intercepting(async (url, init) => {
          if (conflicts) {
            if (!isReseal(url, init) || !url.endsWith('m1')) return undefined;
            if (++puts === 2) { __test.now = () => Date.now() + 6 * MINUTE; locks++; await lock(); }
            return reply(409, { error: 'conflict' });
          }
          if (locks || !isRead1(url, init)) return undefined;
          locks++; await lock(); return offline();
        }, () => assert.rejects(b.outbox.flush(), code('keys_replaced')));
        assert.equal(locks, 1);
      });
      assert.deepEqual([b.outbox.pending(), b.outbox.failed()], [pending, []]);
      const s = await settled(ns, out.kit);
      assert.deepEqual(await s.outbox.flush(), { sent: 2, failed: 0, remaining: 0 });
      assert.deepEqual((await s.docs('weeks').get('weeks/m1')).data(), { ...(first ? { monday: 'm1' } : {}), dinner: 'q1', side: 'q2' });
    });
  });

test('an update whose read ends on the kept copy of a locked tab is keys_replaced', async () => {
  const { ns, a, kit } = await start(setUp2), b = await opens(ns, kit), device = shelf();
  await onDevice(device, () => dinner(b, 'm1', 'first'));
  await replaced(a);
  let ran = false;
  await onDevice(device, () => later(6 * MINUTE, () => intercepting(async (url, init) => {
    if (ran || !isRead1(url, init)) return undefined;
    ran = true; await assert.rejects(dinner(b, 'm2'), code('keys_replaced')); return offline();
  }, () => assert.rejects(b.docs('weeks').update('weeks/m1', { dinner: 'x' }), code('keys_replaced')))));
  assert.ok(ran);
});

test('an update with a function on a locked tab is keys_replaced, and on a plain collection it is still invalid_body', async () => {
  const ns = await init(`app-${unique()}`, { weeks: { key: 'weeks/{id}', clear: ['monday'] }, notes: { key: 'notes/{id}', sealed: false }, keyring: KEYRING }), a = await tab(ns), b = await tab(ns);
  const { kit } = await setUp2(a);
  await unlock(b, { collections: COLLECTIONS, plain: ['notes'], ui: ui(kit) });
  await replaced(a);
  const fn = col => b.docs(col).update(`${col}/m1`, () => ({ a: 1 }));
  await later(6 * MINUTE, async () => { for (let i = 0; i < 2; i++) await assert.rejects(fn('weeks'), code('keys_replaced')); });
  await assert.rejects(fn('notes'), code('invalid_body'));
});

for (const [format, make] of FORMATS)
  for (const wins of ['first', 'second'])
    test(`${format}: of two rekeys at once on one Store, the ${wins} to commit wins, and a write during its commit does not lock the Store`, async () => {
      const { ns, a, account } = await start(make), gate = () => { let open; const opened = new Promise(done => { open = done; }); return { open, opened }; };
      const run = () => { const ready = gate(), go = gate(); return { ready, go, out: replace(a, { confirmKit: async () => { ready.open(); await go.opened; return true; } }) }; };
      await later(6 * MINUTE, async () => {
        const winner = run(), loser = run(), landed = gate();
        await Promise.all([winner.ready.opened, loser.ready.opened]);
        let puts = 0, write, lost;
        await intercepting(async (url, init) => {
          if (!isCommit(url, init)) return undefined;
          const n = ++puts;
          if (wins === 'second' && n === 1) { winner.go.open(); await landed.opened; return undefined; }   // the loser's request arrives after the winner's
          if (n !== (wins === 'first' ? 1 : 2)) return undefined;
          const answer = await realFetch(url, init);
          landed.open(); loser.go.open();
          lost = (await loser.out).inForce;
          await personFor(ns, account);   // the loser's run is over, and not only answered
          write = dinner(a, 'm1', 'typed'); write.catch(() => {});
          for (let i = 0; i < 6; i++) await personFor(ns, account);   // time for the check to be answered, if one was sent
          return answer;
        }, async () => {
          (wins === 'first' ? winner : loser).go.open();
          assert.equal((await winner.out).inForce, 'new');
          assert.equal(lost, 'other');
          await write;
          await __test.finishing;
        });
      });
      assert.ok(held(a)?.v2);
      assert.equal(await kidAt(ns, 'weeks', 'm1'), (await ringOf(a)).data.keys.weeks.newest);
    });

test('a Store with keys that the page gave it, and no account, makes no check', async () => {
  const s = await tab(await fresh()), key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  s.useKeys({ weeks: { key, kid: 'by-hand', clear: ['monday'] } }, { vault: 'v' });
  assert.equal(await checks(() => later(6 * MINUTE, () => dinner(s, 'm1'))), 0);
});
