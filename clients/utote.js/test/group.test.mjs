// Shared keys (spec 2026-11-18): a group of apps keeps one keyring in a keys space. The app's Store gets the keys under bare names.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto, createECDH, hkdfSync, createHmac } from 'node:crypto';
import { Store, sealBody, toBase64 } from '../adapter.js';
import { setUp, unlock, held, wrapCollectionKey, addCollections, joinCode, grant, acceptGrants, share, members, rotate, changePassword, forgetDevice, makeRecoveryPack, recover, __test } from '../unlock.js';
import { memoryIdb, withIdb } from './memory_idb.mjs';
__test.format = 1;   // this suite is about the older form of an account, which goes on working (spec 2026-12-21-rekey-and-pairing)

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);
const realFetch = globalThis.fetch;
const COLLECTIONS = { weeks: { clear: ['monday'] } };
const PASSWORD = 'correct horse battery staple';
const MONDAY = '2026-11-09', K = `weeks/${MONDAY}`;

async function api(method, path, body, headers = {}, ok = true) {
  const r = await realFetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json', ...headers }, body: body && JSON.stringify(body) });
  if (ok) assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r;
}
const KEYRING = { key: '{kind}/{who}/{what}', clear: ['pub', 'epk'] };
const manifest = (app, keyring = KEYRING, extra = {}) => ({ app, schema: 1, needs: { docs: { weeks: { key: 'weeks/{monday}', clear: ['monday'] }, ...extra, ...(keyring ? { keyring } : {}) } } });
async function fresh(keyring = KEYRING, extra = {}) {
  const path = `conf/app-${unique()}/i-${unique()}`;
  await api('POST', `/ns/${path}/init`, manifest(path.split('/')[1], keyring, extra));
  return path;
}
// A keys space: a namespace whose manifest declares only the keyring (spec §1).
async function keysSpace() {
  const path = `conf/keys/i-${unique()}`;
  await api('POST', `/ns/${path}/init`, { app: 'keys', schema: 1, needs: { docs: { keyring: KEYRING } } });
  return path;
}
async function tab(ns) {
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  return Store.connect((await g.json()).connection_string);
}
const ui = kit => ({ askSecret: async () => ({ account: kit.account, password: PASSWORD, secretKey: kit.secretKey }) });
// Replaces fetch for the length of fn. `answer(url, init)` returns a Response to take over, or undefined to pass through.
const shelf = () => { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k), keys: () => [...m.keys()], all: () => [...m.entries()] }; };
// A device is a localStorage. `onDevice(shelf, fn)` runs fn with that shelf as the page's localStorage.
const onDevice = async (device, fn) => { globalThis.localStorage = device; try { return await fn(); } finally { delete globalThis.localStorage; } };
const json = body => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
const isGet = init => !init.method || init.method === 'GET';
const code = c => e => e.code === c;
// Every keyring document of a namespace, as key -> version, read with the root token (one page is enough for these tests).
const keyring = async ns => Object.fromEntries((await (await api('GET', `/ns/${ns}/docs/keyring`)).json()).items.map(i => [i.key, i.version]));
// A genuine wrap with the vault field, made with the person's own key (as only the person's device can), at a key of the test's choosing.
// `tagRaw` (default: raw) is the raw the tag covers: another value makes a wrap whose tag does not hold.
async function plantWrap(ns, me, collection, kid, raw, vault, tagRaw = raw) {
  const { account } = me;
  const { wrappingKey, epk } = await wrapCollectionKey(me.publicKey, account, collection, kid);
  const seal = { key: wrappingKey, kid: 'ecdh', vault: account, clear: ['epk'], writer: account };
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(Buffer.from((await crypto.subtle.exportKey('jwk', me.privateKey)).d, 'base64url'));
  const shared = ecdh.computeSecret(Buffer.from(new Uint8Array(await crypto.subtle.exportKey('raw', me.publicKey))));
  const authKey = Buffer.from(hkdfSync('sha256', shared, account, 'ds-wrap-auth-v1', 32));
  const tag = createHmac('sha256', authKey).update(JSON.stringify({ account, collection, epk, kid, raw: tagRaw, vault })).digest('base64');
  const key = `wrap/${account}/${collection}.${kid}`;
  await api('PUT', `/ns/${ns}/docs/keyring/${key}`, await sealBody(seal, 'keyring', key, 1, [], { v: 1, collection, kid, raw, epk, tag, vault }), { 'If-Version': '0' });
}
// An app space and a keys space, and app A set up in the keys space under slot kitchen.
async function group({ slot = 'kitchen' } = {}) {
  const appNs = await fresh(), ksNs = await keysSpace();
  const a = await tab(appNs), k = await tab(ksNs);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD, keys: { store: k, slot } });
  return { appNs, ksNs, a, k, account, kit, keys: async () => ({ store: await tab(ksNs), slot }) };
}
const intercepting = async (answer, fn) => { globalThis.fetch = async (url, init = {}) => (await answer(String(url), init)) ?? realFetch(url, init); try { return await fn(); } finally { globalThis.fetch = realFetch; } };

test('a bad slot is 422 bad_input before any request', async () => {
  const app = await tab(await fresh()), ks = await tab(await keysSpace());
  const never = { askSecret: async () => { throw new Error('asked for a secret with a bad slot'); } };
  const refused = e => e.code === 'bad_input' && e.status === 422 && typeof e.hint === 'string';
  const calls = [
    ...['kit_chen', '', 'a'.repeat(33), 'Kitchen'].map(slot => ({ store: ks, slot })),
    { slot: 'kitchen' },   // a keys option with no store
  ];
  for (const keys of calls) {
    let requests = 0;
    await intercepting(() => { requests++; }, async () => {
      await assert.rejects(setUp(app, { collections: COLLECTIONS, password: PASSWORD, keys }), refused, `setUp ${JSON.stringify(keys.slot)}`);
      await assert.rejects(unlock(app, { collections: COLLECTIONS, ui: never, keys }), refused, `unlock ${JSON.stringify(keys.slot)}`);
    });
    assert.equal(requests, 0, `slot ${JSON.stringify(keys.slot)}: no request`);
  }
});

test('group setUp then unlock on a new tab opens the documents', async () => {
  const { appNs, ksNs, a, account, kit, keys } = await group();
  assert.equal(kit.ns, ksNs, 'the kit names the keys space: the account lives there');
  assert.match(kit.host, /^127\.0\.0\.1:\d+$/);
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'marker-soup' });
  const b = await tab(appNs);
  assert.deepEqual(await unlock(b, { collections: COLLECTIONS, ui: ui(kit), keys: await keys() }), { account, method: 'password' });
  assert.deepEqual((await b.docs('weeks').get(K)).data(), { monday: MONDAY, dinner: 'marker-soup' });
  assert.equal(b.seals.get('weeks').kid, 'k1', 'the app Store gets the bare name');
  const there = await keyring(ksNs);
  for (const key of [`person/${account}/self`, `wrap/${account}/kitchen_weeks.k1`, `wrap/${account}/_slot.kitchen`]) assert.ok(key in there, `${key} in the keys space: ${Object.keys(there)}`);
  assert.ok(!(`wrap/${account}/weeks.k1` in there), 'no bare wrap in the keys space');
  assert.deepEqual(await keyring(appNs), {}, 'the app space has no keyring documents');
});

test('keys: null means no keys: setUp keeps the keyring in the app space', async () => {
  const ns = await fresh(), { kit } = await setUp(await tab(ns), { collections: COLLECTIONS, password: PASSWORD, keys: null });
  assert.equal(kit.ns, ns);
});

test('a store that serves slot pages wraps under slot kitchen is seal_failed', async () => {
  const { appNs, ksNs, a, account, kit, keys } = await group();
  // a genuine pages_weeks.k1 wrap of the same account, with the same vault: only the slot differs
  await plantWrap(ksNs, held(a), 'pages_weeks', 'k1', toBase64(new Uint8Array(32).fill(5)), held(a).vault);
  const ok = await tab(appNs);
  await unlock(ok, { collections: COLLECTIONS, ui: ui(kit), keys: await keys() });   // without the swap the same unlock succeeds
  const swap = (url, init) => (isGet(init) && url.includes(`/docs/keyring/wrap/${account}/kitchen_weeks.k1`) ? realFetch(url.replace('kitchen_weeks.k1', 'pages_weeks.k1'), init) : undefined);
  const b = await tab(appNs);
  await intercepting(swap, async () => assert.rejects(unlock(b, { collections: COLLECTIONS, ui: ui(kit), keys: await keys() }), e => e.code === 'seal_failed' && e.status === 502));
  assert.equal(b.seals.size, 0);
});

test('the slot record binds the slot to one app space: another space is 409 slot_taken', async () => {
  const { kit, keys } = await group();
  const other = await tab(await fresh());
  await assert.rejects(unlock(other, { collections: COLLECTIONS, ui: ui(kit), keys: await keys() }), e => e.code === 'slot_taken' && e.status === 409 && typeof e.hint === 'string' && e.hint.length > 0);
  assert.equal(other.seals.size, 0, 'no key reaches the other app Store');
  assert.equal(held(other), null);
});

test('a store that hides the slot record but lists its wraps is seal_failed, not an open slot', async () => {
  const { kit, keys, account } = await group();
  const hide = (url, init) => (isGet(init) && url.includes(`/docs/keyring/wrap/${account}/_slot.kitchen`) ? new Response(JSON.stringify({ error: 'not_found', message: 'hidden by the test' }), { status: 404, headers: { 'Content-Type': 'application/json' } }) : undefined);
  const other = await tab(await fresh());
  await intercepting(hide, async () => assert.rejects(unlock(other, { collections: COLLECTIONS, ui: ui(kit), keys: await keys() }), code('seal_failed')));
  assert.equal(other.seals.size, 0);
});

test('a store that hides the slot record and serves a genuine wrap with no vault is seal_failed', async () => {
  const { ksNs, a, kit, keys, account } = await group();
  // a genuine qualified wrap of the same account with no vault field: with the record hidden, nothing else names the slot's vault
  await plantWrap(ksNs, held(a), 'kitchen_pantry', 'k1', toBase64(new Uint8Array(32).fill(7)), undefined);
  const hide = (url, init) => (isGet(init) && url.includes(`/docs/keyring/wrap/${account}/_slot.kitchen`) ? new Response(JSON.stringify({ error: 'not_found', message: 'hidden by the test' }), { status: 404, headers: { 'Content-Type': 'application/json' } }) : undefined);
  const other = await tab(await fresh(KEYRING, { pantry: { key: 'pantry/{id}' } }));
  await intercepting(hide, async () => assert.rejects(unlock(other, { collections: { pantry: {} }, ui: ui(kit), keys: await keys() }), code('seal_failed')));
  assert.equal(other.seals.size, 0, 'no key reaches the other app Store');
  assert.equal(held(other), null);
});

test('a hidden newest kid in the keys space is rollback', async () => {
  const A = shelf();
  const { appNs, ksNs, k, a, account, kit, keys } = await onDevice(A, () => group());
  // rotate in a group is Task 6: a genuine k2 wrap with the slot vault stands in for one
  await plantWrap(ksNs, held(a), 'kitchen_weeks', 'k2', toBase64(new Uint8Array(32).fill(6)), held(a).vault);
  await onDevice(A, async () => {
    const b = await tab(appNs);
    await unlock(b, { collections: COLLECTIONS, ui: ui(kit), keys: await keys() });
    assert.equal(b.seals.get('weeks').kid, 'k2');
  });
  assert.equal(A.getItem(`ds-high:${k.base}:${ksNs}:keyring/kid/${account}/kitchen_weeks`), '2', 'the kid floor is named by the keys space and the qualified name');
  assert.ok(!A.keys().some(key => key.startsWith('ds-high:') && key.includes(':keyring/') && key.includes(appNs)),`no keyring floor names the app space: ${A.keys()}`);
  const hide = async (url, init) => {
    if (!isGet(init) || !/\/docs\/keyring\?/.test(url)) return undefined;
    const page = await (await realFetch(url, init)).json();
    return json({ ...page, items: page.items.filter(i => !i.key.endsWith('kitchen_weeks.k2')) });
  };
  await onDevice(A, () => intercepting(hide, async () => assert.rejects(unlock(await tab(appNs), { collections: COLLECTIONS, ui: ui(kit), keys: await keys() }), e => e.code === 'rollback' && e.status === 502)));
  // a device that never saw k2 is not stopped
  await onDevice(shelf(), () => intercepting(hide, async () => {
    const d = await tab(appNs);
    await unlock(d, { collections: COLLECTIONS, ui: ui(kit), keys: await keys() });
    assert.equal(d.seals.get('weeks').kid, 'k1');
  }));
});

test('a solo group account unlocks: every wrap names a vault, and that is not a hidden household', async () => {
  const A = shelf();
  const { appNs, a, account, kit, keys } = await onDevice(A, () => group());
  const vault = held(a).vault;
  assert.equal(a.seals.get('weeks').vault, vault, 'the app Store seals with the slot vault');
  for (const device of [A, shelf()]) {   // the device that set up, and a new one
    await onDevice(device, async () => {
      const b = await tab(appNs);
      assert.deepEqual(await unlock(b, { collections: COLLECTIONS, ui: ui(kit), keys: await keys() }), { account, method: 'password' });
      assert.equal(b.seals.get('weeks').vault, vault);
      assert.equal(held(b).house, null);
    });
  }
});

test('without keys, the same page sees no account (no_account), and the keys space is unchanged', async () => {
  const { appNs, ksNs, kit } = await group();
  const before = await keyring(ksNs);
  // the app space's manifest declares keyring, so the unlock reaches the account lookup in the app space's own keyring
  await assert.rejects(unlock(await tab(appNs), { collections: COLLECTIONS, ui: ui(kit) }), e => e.code === 'no_account' && e.status === 404);
  assert.deepEqual(await keyring(ksNs), before);
  assert.deepEqual(await keyring(appNs), {});
});

// --- addCollections (Task 3): a second app joins a group, and an unlocked account gains collections. ---
const notFound = () => new Response(JSON.stringify({ error: 'not_found', message: 'hidden by the test' }), { status: 404, headers: { 'Content-Type': 'application/json' } });
// App B (slot pages) joins the group of app A by the join path: unlock throws no_wrap, unlock with no collections, then addCollections.
async function join(appNs, kit, ksNs, slot = 'pages') {
  const b = await tab(appNs), keys = { store: await tab(ksNs), slot };
  await assert.rejects(unlock(b, { collections: COLLECTIONS, ui: ui(kit), keys }), e => e.code === 'no_wrap' && e.status === 404 && e.collection === 'weeks');
  await unlock(b, { collections: {}, ui: ui(kit), keys });
  return b;
}

test('one password opens two apps of a group', async () => {
  const { appNs, ksNs, a, account, kit, keys } = await group();
  const bNs = await fresh(), b = await join(bNs, kit, ksNs);
  assert.deepEqual(await addCollections(b, { collections: COLLECTIONS }), { added: ['weeks'] });
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'kitchen-soup' });
  await b.docs('weeks').set(K, { monday: MONDAY, dinner: 'pages-soup' });
  const there = await keyring(ksNs);
  for (const key of [`wrap/${account}/_slot.pages`, `wrap/${account}/pages_weeks.k1`]) assert.ok(key in there, `${key} in the keys space: ${Object.keys(there)}`);
  assert.deepEqual(await keyring(bNs), {}, 'app B space has no keyring documents');
  const a2 = await tab(appNs), b2 = await tab(bNs);
  await unlock(a2, { collections: COLLECTIONS, ui: ui(kit), keys: await keys() });
  await unlock(b2, { collections: COLLECTIONS, ui: ui(kit), keys: { store: await tab(ksNs), slot: 'pages' } });
  assert.equal((await a2.docs('weeks').get(K)).data().dinner, 'kitchen-soup');
  assert.equal((await b2.docs('weeks').get(K)).data().dinner, 'pages-soup');
  assert.notEqual(a2.seals.get('weeks').vault, b2.seals.get('weeks').vault, 'one vault per slot');
  assert.equal(b2.seals.get('weeks').vault, b.seals.get('weeks').vault);
});

test('addCollections skips a collection that has a key', async () => {
  const { ksNs, kit, account } = await group();
  const b = await join(await fresh(), kit, ksNs);
  assert.deepEqual(await addCollections(b, { collections: COLLECTIONS }), { added: ['weeks'] });
  const key = b.seals.get('weeks').key;
  assert.deepEqual(await addCollections(b, { collections: COLLECTIONS }), { added: [] });
  assert.equal(b.seals.get('weeks').key, key, 'the key in use is unchanged');
  const wraps = Object.keys(await keyring(ksNs)).filter(k => k.startsWith(`wrap/${account}/pages_weeks.`));
  assert.deepEqual(wraps, [`wrap/${account}/pages_weeks.k1`]);
});

test('two tabs run addCollections at once: one k1, and each reads the other\'s write', async () => {
  const { ksNs, kit, account } = await group();
  const bNs = await fresh(), b1 = await join(bNs, kit, ksNs), b2 = await join(bNs, kit, ksNs);
  const results = await Promise.all([addCollections(b1, { collections: COLLECTIONS }), addCollections(b2, { collections: COLLECTIONS })]);
  assert.deepEqual(results.flatMap(r => r.added), ['weeks'], 'exactly one tab made the key');
  const wraps = Object.keys(await keyring(ksNs)).filter(k => k.startsWith(`wrap/${account}/pages_weeks.`));
  assert.deepEqual(wraps, [`wrap/${account}/pages_weeks.k1`]);
  assert.equal(b1.seals.get('weeks').vault, b2.seals.get('weeks').vault, 'one slot vault for both tabs');
  await b1.docs('weeks').set(K, { monday: MONDAY, dinner: 'from-b1' });
  assert.equal((await b2.docs('weeks').get(K)).data().dinner, 'from-b1');
  const K2 = 'weeks/2026-11-16';
  await b2.docs('weeks').set(K2, { monday: '2026-11-16', dinner: 'from-b2' });
  assert.equal((await b1.docs('weeks').get(K2)).data().dinner, 'from-b2');
});

test('a 409 on a collection wrap: the tab opens the wrap another tab made, and uses its key', async () => {
  const { ksNs, kit, account } = await group();
  const bNs = await fresh(), b1 = await join(bNs, kit, ksNs), b2 = await join(bNs, kit, ksNs);
  await addCollections(b1, { collections: COLLECTIONS });
  await b1.docs('weeks').set(K, { monday: MONDAY, dinner: 'from-b1' });
  // the listing hides b1's wrap, so b2 tries to create it and gets 409
  const unlisted = async (url, init) => {
    if (!isGet(init) || !/\/docs\/keyring\?/.test(url)) return undefined;
    const page = await (await realFetch(url, init)).json();
    return json({ ...page, items: page.items.filter(i => !i.key.endsWith('pages_weeks.k1')) });
  };
  await intercepting(unlisted, async () => assert.deepEqual(await addCollections(b2, { collections: COLLECTIONS }), { added: [] }));
  assert.equal((await b2.docs('weeks').get(K)).data().dinner, 'from-b1');
  const wraps = Object.keys(await keyring(ksNs)).filter(k => k.startsWith(`wrap/${account}/pages_weeks.`));
  assert.deepEqual(wraps, [`wrap/${account}/pages_weeks.k1`]);
});

test('addCollections uses the slot record a store hid once: no second vault', async () => {
  const { ksNs, kit, account } = await group();
  const bNs = await fresh(KEYRING, { pantry: { key: 'pantry/{id}' } });
  const b1 = await join(bNs, kit, ksNs);
  await addCollections(b1, { collections: COLLECTIONS });
  const vault = b1.seals.get('weeks').vault;
  const b2 = await tab(bNs), keys = { store: await tab(ksNs), slot: 'pages' };
  await unlock(b2, { collections: {}, ui: ui(kit), keys });
  let hidden = 0;
  const hideOnce = (url, init) => (isGet(init) && url.includes(`/docs/keyring/wrap/${account}/_slot.pages`) && !hidden++ ? notFound() : undefined);
  await intercepting(hideOnce, async () => assert.deepEqual(await addCollections(b2, { collections: { pantry: {} } }), { added: ['pantry'] }));
  assert.ok(hidden >= 2, 'the record was hidden once, then read again');
  assert.equal(b2.seals.get('pantry').vault, vault, 'the slot keeps its one vault');
  const b3 = await tab(bNs);
  await unlock(b3, { collections: { ...COLLECTIONS, pantry: {} }, ui: ui(kit), keys: { store: await tab(ksNs), slot: 'pages' } });
  assert.equal(b3.seals.get('pantry').vault, vault);
  // a store that hides the record on every read gets no new record and no wrap: seal_failed
  const b4 = await tab(bNs);
  await unlock(b4, { collections: {}, ui: ui(kit), keys: { store: await tab(ksNs), slot: 'pages' } });
  const before = await keyring(ksNs);
  const hideAll = (url, init) => (isGet(init) && url.includes(`/docs/keyring/wrap/${account}/_slot.pages`) ? notFound() : undefined);
  await intercepting(hideAll, async () => assert.rejects(addCollections(b4, { collections: { pantry2: {} } }), e => e.code === 'seal_failed' && e.status === 502));
  assert.deepEqual(await keyring(ksNs), before);
});

test('a tab that holds keys of its slot never forks the slot vault: a hidden record and an accepted create are seal_failed, with no write', async () => {
  const { ksNs, a, account } = await group();
  const vault = a.seals.get('weeks').vault, before = await keyring(ksNs);
  const slotUrl = `/docs/keyring/wrap/${account}/_slot.kitchen`;
  let slotPuts = 0;
  // a hostile store: it hides the record on every read, and would accept a second create-only record
  const fork = (url, init) => {
    if (!url.includes(slotUrl)) return undefined;
    if (isGet(init)) return notFound();
    if (init.method === 'PUT') { slotPuts++; return json({ version: 1 }); }
    return undefined;
  };
  await intercepting(fork, async () => assert.rejects(addCollections(a, { collections: { pantry: {} } }), e => e.code === 'seal_failed' && e.status === 502));
  assert.equal(slotPuts, 0, 'no second slot record is sent');
  assert.equal(a.seals.get('weeks').vault, vault, 'the keys in use keep their vault');
  assert.ok(!a.seals.has('pantry'));
  assert.deepEqual(await keyring(ksNs), before, 'the keys space is unchanged');
  assert.equal(Object.keys(before).filter(k => k.startsWith(`wrap/${account}/_slot.kitchen`)).length, 1, 'one slot record');
});

test('addCollections before an unlock is locked', async () => {
  await assert.rejects(addCollections(await tab(await fresh()), { collections: COLLECTIONS }), e => e.code === 'locked' && e.status === 401);
});

test('addCollections with no keys option adds a sealed collection to a solo account', async () => {
  const ns = await fresh(KEYRING, { pantry: { key: 'pantry/{id}' } }), a = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'soup' });
  assert.deepEqual(await addCollections(a, { collections: { pantry: {} } }), { added: ['pantry'] });
  assert.equal(a.seals.get('weeks').kid, 'k1', 'the existing key stays in useKeys');
  await a.docs('pantry').set('pantry/rice', { kg: 2 });
  assert.ok(`wrap/${account}/pantry.k1` in await keyring(ns));
  const b = await tab(ns);
  await unlock(b, { collections: { ...COLLECTIONS, pantry: {} }, ui: ui(kit) });
  assert.deepEqual((await b.docs('pantry').get('pantry/rice')).data(), { kg: 2 });
  assert.equal((await b.docs('weeks').get(K)).data().dinner, 'soup');
  const raw = await (await api('GET', `/ns/${ns}/docs/pantry/pantry/rice`)).text();
  assert.ok(!raw.includes('"kg"'), 'the pantry document is sealed');
});

// --- The household in a keys space (Task 4). The roster and its keys are as before; the grants of a slot carry the slot vault, and a
// grant of the slot record (_slot.<slot>) comes with them, so a member learns the slot vault from sealed, tagged data only. ---
const HER = 'a different long password';
const herUi = kit => ({ askSecret: async () => ({ account: kit.account, password: HER, secretKey: kit.secretKey }) });
// The granter set up in slot kitchen, and a member set up with no collections in the same keys space (so she holds no slot record).
async function house({ extra = {}, collections = COLLECTIONS } = {}) {
  const appNs = await fresh(KEYRING, extra), ksNs = await keysSpace();
  const keysFor = async (slot = 'kitchen') => ({ store: await tab(ksNs), slot });
  const g = await tab(appNs), m = await tab(appNs);
  const gKit = (await setUp(g, { collections, password: PASSWORD, keys: await keysFor() })).kit;
  const mKit = (await setUp(m, { collections: {}, password: HER, keys: await keysFor() })).kit;
  return { appNs, ksNs, g, m, gKit, mKit, keysFor };
}
const joinHouse = async (h, collections = ['weeks']) => {
  const { fingerprint } = await grant(h.g, await joinCode(h.m), { collections });
  await acceptGrants(h.m, { from: fingerprint });
  return fingerprint;
};
const hidingRosterKeys = account => (url, init) => (isGet(init) && /\/docs\/keyring\?/.test(url) && new URL(url).searchParams.get('prefix') === `wrap/${account}/_roster.` ? json({ items: [], has_more: false }) : undefined);
const hidingHousehold = account => (url, init) => {
  if (!isGet(init)) return undefined;
  if (url.includes('/docs/keyring/roster/')) return notFound();
  if (/\/docs\/keyring\?/.test(url) && new URL(url).searchParams.get('prefix') === `grant/${account}/`) return json({ items: [], has_more: false });
  return undefined;
};

test('a member of a group household opens documents the granter wrote', async () => {
  const h = await house(), mine = h.mKit.account;
  assert.ok(!(`wrap/${mine}/_slot.kitchen` in await keyring(h.ksNs)), 'before the grant the member holds no slot record');
  await h.g.docs('weeks').set(K, { monday: MONDAY, dinner: 'his soup' });
  await joinHouse(h);
  const there = await keyring(h.ksNs);
  for (const key of [`grant/${mine}/_slot.kitchen`, `grant/${mine}/kitchen_weeks.k1`, `wrap/${mine}/_slot.kitchen`, `wrap/${mine}/kitchen_weeks.k1`, `wrap/${mine}/_roster.r1`])
    assert.ok(key in there, `${key} in the keys space: ${Object.keys(there)}`);
  assert.deepEqual(await keyring(h.appNs), {}, 'the app space has no keyring documents');
  const her = await tab(h.appNs);
  await unlock(her, { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor() });
  assert.equal(her.seals.get('weeks').vault, h.g.seals.get('weeks').vault, 'the member seals with the slot vault');
  assert.notEqual(held(her).house.vault, her.seals.get('weeks').vault, 'the household vault names only the roster');
  assert.equal(held(her).house.vault, held(h.g).house.vault);
  assert.equal((await her.docs('weeks').get(K)).data().dinner, 'his soup');
  const K2 = 'weeks/2026-11-16';
  await her.docs('weeks').set(K2, { monday: '2026-11-16', dinner: 'her curry' });
  const his = await tab(h.appNs);
  await unlock(his, { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor() });
  assert.equal((await his.docs('weeks').get(K2)).data().dinner, 'her curry');
  for (const m of await members(his)) assert.deepEqual(m.collections, ['weeks'], 'members lists bare names of this slot');
});

test('a group account whose roster is hidden is rollback', async () => {
  const G = shelf(), M = shelf();
  const h = await onDevice(G, () => house());
  const fingerprint = await onDevice(G, async () => (await grant(h.g, await joinCode(h.m), { collections: ['weeks'] })).fingerprint);
  await onDevice(M, () => acceptGrants(h.m, { from: fingerprint }));   // her device reads the roster
  await onDevice(M, async () => unlock(await tab(h.appNs), { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor() }));   // not hidden: it opens
  await onDevice(M, () => intercepting(hidingRosterKeys(h.mKit.account), async () =>
    assert.rejects(unlock(await tab(h.appNs), { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor() }), e => e.code === 'rollback' && e.status === 502, 'the member')));
  // the creator's device wrote the roster (under the household vault, not the slot vault)
  await onDevice(G, () => intercepting(hidingRosterKeys(h.gKit.account), async () =>
    assert.rejects(unlock(await tab(h.appNs), { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor() }), e => e.code === 'rollback' && e.status === 502, 'the creator')));
});

test('addCollections takes a household grant of the collection, and makes no new key', async () => {
  const h = await house({ extra: { pantry: { key: 'pantry/{id}' } }, collections: { ...COLLECTIONS, pantry: {} } });
  await joinHouse(h, ['weeks']);
  await h.g.docs('pantry').set('pantry/rice', { kg: 2 });
  await share(h.g, h.mKit.account, { collections: ['pantry'] });
  const her = await tab(h.appNs);
  await unlock(her, { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor() });
  assert.deepEqual(await addCollections(her, { collections: { pantry: {} } }), { added: [] });
  assert.equal(her.seals.get('pantry').vault, h.g.seals.get('pantry').vault);
  assert.equal((await her.docs('pantry').get('pantry/rice')).data().kg, 2);
  const wraps = Object.keys(await keyring(h.ksNs)).filter(k => k.startsWith(`wrap/${h.mKit.account}/kitchen_pantry.`));
  assert.deepEqual(wraps, [`wrap/${h.mKit.account}/kitchen_pantry.k1`]);
});

test('a member gets a second app of the group through addCollections: the slot grant comes first, and the slot keeps one vault', async () => {
  const h = await house();
  await joinHouse(h);
  const bNs = await fresh();
  const b = await join(bNs, h.gKit, h.ksNs);   // the granter's app B, slot pages
  await addCollections(b, { collections: COLLECTIONS });
  await b.docs('weeks').set(K, { monday: MONDAY, dinner: 'pages soup' });
  const herB = await tab(bNs);
  await unlock(herB, { collections: {}, ui: herUi(h.mKit), keys: await h.keysFor('pages') });   // before the share: no slot record, no grant
  await share(b, h.mKit.account, { collections: ['weeks'] });
  assert.deepEqual(await addCollections(herB, { collections: COLLECTIONS }), { added: [] });
  assert.equal(herB.seals.get('weeks').vault, b.seals.get('weeks').vault, 'the slot vault from the grant, not a new one');
  assert.equal((await herB.docs('weeks').get(K)).data().dinner, 'pages soup');
  const there = Object.keys(await keyring(h.ksNs));
  assert.deepEqual(there.filter(k => k.startsWith(`wrap/${h.mKit.account}/_slot.`)).sort(), [`wrap/${h.mKit.account}/_slot.kitchen`, `wrap/${h.mKit.account}/_slot.pages`]);
  assert.deepEqual(there.filter(k => k.startsWith(`wrap/${h.mKit.account}/pages_weeks.`)), [`wrap/${h.mKit.account}/pages_weeks.k1`]);
});

// Group forms of share.test.mjs tests whose plain form names a bare wrap (they are skipped in its UTOTE_TEST_GROUP run).
test('9h in a group: a member whose first accept stopped after the roster key, with the roster and her grants hidden: rollback', async () => {
  const h = await house();
  const { fingerprint } = await grant(h.g, await joinCode(h.m), { collections: ['weeks'] });
  const stopped = (url, init) => (init.method === 'PUT' && url.includes(`/docs/keyring/wrap/${h.mKit.account}/kitchen_weeks.`) ? Promise.reject(new TypeError('network down')) : undefined);
  await intercepting(stopped, () => assert.rejects(acceptGrants(h.m, { from: fingerprint })));
  const there = await keyring(h.ksNs);
  assert.ok(`wrap/${h.mKit.account}/_roster.r1` in there, 'the roster key was taken first');
  assert.ok(!(`wrap/${h.mKit.account}/kitchen_weeks.k1` in there));
  await intercepting(hidingHousehold(h.mKit.account), async () =>
    assert.rejects(unlock(await tab(h.appNs), { collections: {}, ui: herUi(h.mKit), keys: await h.keysFor() }), e => e.code === 'rollback' && e.status === 502));
});

test('12b in a group: her wraps of the slot name two vaults: seal_failed', async () => {
  const h = await house({ extra: { pantry: { key: 'pantry/{id}' } }, collections: { ...COLLECTIONS, pantry: {} } });
  await joinHouse(h, ['weeks']);
  // a self wrap of kitchen_pantry with her own genuine tag, in another vault
  await plantWrap(h.ksNs, held(h.m), 'kitchen_pantry', 'k1', toBase64(new Uint8Array(32).fill(8)), 'another-vault');
  await assert.rejects(unlock(await tab(h.appNs), { collections: { ...COLLECTIONS, pantry: {} }, ui: herUi(h.mKit), keys: await h.keysFor() }), e => e.code === 'seal_failed' && e.status === 502);
});

test('addCollections with no keys option, in a household, takes the grant of the collection: no new k1', async () => {
  const ns = await fresh(KEYRING, { pantry: { key: 'pantry/{id}' } }), g = await tab(ns), m = await tab(ns);
  const gKit = (await setUp(g, { collections: { ...COLLECTIONS, pantry: {} }, password: PASSWORD })).kit;
  const mKit = (await setUp(m, { collections: {}, password: HER })).kit;
  const { fingerprint } = await grant(g, await joinCode(m), { collections: ['weeks'] });
  await acceptGrants(m, { from: fingerprint });
  await g.docs('pantry').set('pantry/rice', { kg: 3 });
  await share(g, mKit.account, { collections: ['pantry'] });
  const her = await tab(ns);
  await unlock(her, { collections: COLLECTIONS, ui: herUi(mKit) });
  assert.deepEqual(await addCollections(her, { collections: { pantry: {} } }), { added: [] });
  assert.equal((await her.docs('pantry').get('pantry/rice')).data().kg, 3);
  assert.equal(her.seals.get('pantry').vault, g.seals.get('pantry').vault);
  assert.deepEqual(Object.keys(await keyring(ns)).filter(k => k.startsWith(`wrap/${mKit.account}/pantry.`)), [`wrap/${mKit.account}/pantry.k1`]);
  assert.ok(gKit.account);
});

test('a store that hides a member\'s slot record while she takes it again is seal_failed, not "no grant"', async () => {
  const h = await house();
  await joinHouse(h);
  // her record is there (acceptGrants made it), and the store answers 404 to every read of it
  const hide = (url, init) => (isGet(init) && url.includes(`/docs/keyring/wrap/${h.mKit.account}/_slot.kitchen`) ? notFound() : undefined);
  const her = await tab(h.appNs);
  await intercepting(hide, async () => assert.rejects(unlock(her, { collections: {}, ui: herUi(h.mKit), keys: await h.keysFor() }), e => e.code === 'seal_failed' && e.status === 502));
  assert.equal(held(her), null);
});

test('a member whose slot record is her own (no household mark), on a device that has seen the roster, with the roster keys hidden: rollback', async () => {
  const G = shelf(), M = shelf();
  const h = await onDevice(G, () => house());
  // her own slot record in the plain form, with the granter's slot vault: acceptGrants keeps it, so nothing in it names the household
  await plantWrap(h.ksNs, held(h.m), '_slot', 'kitchen', toBase64(new TextEncoder().encode(h.appNs)), h.g.seals.get('weeks').vault);
  const fingerprint = await onDevice(G, async () => (await grant(h.g, await joinCode(h.m), { collections: ['weeks'] })).fingerprint);
  await onDevice(M, () => acceptGrants(h.m, { from: fingerprint }));   // her device reads the roster
  const there = await keyring(h.ksNs);
  assert.ok(`wrap/${h.mKit.account}/kitchen_weeks.k1` in there, 'she took the grant of weeks');
  await onDevice(M, async () => unlock(await tab(h.appNs), { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor() }));   // not hidden: it opens
  await onDevice(M, () => intercepting(hidingRosterKeys(h.mKit.account), async () =>
    assert.rejects(unlock(await tab(h.appNs), { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor() }), e => e.code === 'rollback' && e.status === 502)));
});

// --- Share once (Task 5): grant(..., { everywhere: true }) writes a share record (a self wrap of _share, kid = the member, vault = the
// household's). The granter's later unlock of another app of the group grants that app's collections to the member. ---
const grantsTo = async (ksNs, account, slot) => Object.keys(await keyring(ksNs)).filter(k => k.startsWith(`grant/${account}/${slot}_`) || k === `grant/${account}/_slot.${slot}`).sort();

test('share once: a grant everywhere in app A reaches app B at the granter\'s next unlock of B', async () => {
  const h = await house(), mine = h.mKit.account;
  const { fingerprint } = await grant(h.g, await joinCode(h.m), { collections: ['weeks'], everywhere: true });
  await acceptGrants(h.m, { from: fingerprint });
  const record = `wrap/${h.gKit.account}/_share.${mine}`;
  assert.ok(record in await keyring(h.ksNs), 'the share record is in the keys space');
  const bNs = await fresh(), b = await join(bNs, h.gKit, h.ksNs);   // the granter's app B, slot pages
  await addCollections(b, { collections: COLLECTIONS });
  await b.docs('weeks').set(K, { monday: MONDAY, dinner: 'pages soup' });
  // before the granter unlocks B again: the member has no key there
  await assert.rejects(unlock(await tab(bNs), { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor('pages') }), e => e.code === 'no_wrap' && e.status === 404 && e.collection === 'weeks');
  assert.deepEqual(await grantsTo(h.ksNs, mine, 'pages'), [], 'no grant of slot pages yet');
  // she tries the join path before the share is fulfilled: no_grant, and she makes no slot record of her own
  const early = await tab(bNs), ahead = await keyring(h.ksNs);
  await unlock(early, { collections: {}, ui: herUi(h.mKit), keys: await h.keysFor('pages') });
  await assert.rejects(addCollections(early, { collections: COLLECTIONS }), e => e.code === 'no_grant' && e.status === 404);
  assert.deepEqual(await keyring(h.ksNs), ahead, 'the join path wrote nothing');
  const b2 = await tab(bNs);
  await unlock(b2, { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor('pages') });
  assert.deepEqual(await grantsTo(h.ksNs, mine, 'pages'), [`grant/${mine}/_slot.pages`, `grant/${mine}/pages_weeks.k1`]);
  assert.deepEqual((await members(b2)).find(m => m.account === mine).collections, ['weeks'], 'the roster lists pages_weeks for her');
  // a second unlock of B writes nothing more
  const before = await keyring(h.ksNs);
  await unlock(await tab(bNs), { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor('pages') });
  assert.deepEqual(await keyring(h.ksNs), before, 'a later unlock of B grants nothing again');
  // the member's side, as today
  const herB = await tab(bNs);
  await unlock(herB, { collections: {}, ui: herUi(h.mKit), keys: await h.keysFor('pages') });
  assert.deepEqual(await acceptGrants(herB, { from: fingerprint }), { collections: { weeks: ['k1'] } });
  const her = await tab(bNs);
  await unlock(her, { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor('pages') });
  assert.equal(her.seals.get('weeks').vault, b.seals.get('weeks').vault, 'the slot vault of pages');
  assert.equal((await her.docs('weeks').get(K)).data().dinner, 'pages soup');
});

test('a share record with a bad tag makes no grant, and the unlock succeeds', async () => {
  const h = await house(), mine = h.mKit.account;
  await joinHouse(h);   // everywhere: false, so no share record
  const pub = toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', held(h.m).publicKey)));
  const raw = toBase64(new TextEncoder().encode(JSON.stringify({ v: 1, member: mine, pub, from: 'kitchen' })));
  // the granter's own key makes the wrap, but the tag covers another raw: the store could not make a better one
  await plantWrap(h.ksNs, held(h.g), '_share', mine, raw, held(h.g).house.vault, toBase64(new TextEncoder().encode('{}')));
  const bNs = await fresh(), b = await join(bNs, h.gKit, h.ksNs);
  await addCollections(b, { collections: COLLECTIONS });
  const b2 = await tab(bNs);
  assert.deepEqual(await unlock(b2, { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor('pages') }), { account: h.gKit.account, method: 'password' });
  assert.equal(b2.seals.get('weeks').kid, 'k1', 'the unlock gave the Store its keys');
  assert.deepEqual(await grantsTo(h.ksNs, mine, 'pages'), [], 'no grant from a record with a bad tag');
});

test('a store error while a share record is used does not break the unlock, and the next unlock grants', async () => {
  const h = await house(), mine = h.mKit.account;
  await grant(h.g, await joinCode(h.m), { collections: ['weeks'], everywhere: true });
  const bNs = await fresh(), b = await join(bNs, h.gKit, h.ksNs);
  await addCollections(b, { collections: COLLECTIONS });
  const down = (url, init) => (init.method === 'PUT' && url.includes(`/docs/keyring/grant/${mine}/`) ? Promise.reject(new TypeError('network down')) : undefined);
  const b2 = await tab(bNs);
  const keysB = await h.keysFor('pages');
  await intercepting(down, () => unlock(b2, { collections: COLLECTIONS, ui: ui(h.gKit), keys: keysB }));
  assert.equal(b2.seals.get('weeks').kid, 'k1');
  assert.deepEqual(await grantsTo(h.ksNs, mine, 'pages'), []);
  await unlock(await tab(bNs), { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor('pages') });
  assert.deepEqual(await grantsTo(h.ksNs, mine, 'pages'), [`grant/${mine}/_slot.pages`, `grant/${mine}/pages_weeks.k1`]);
});

test('everywhere outside a group is 422 bad_input', async () => {
  const ns = await fresh(), g = await tab(ns), m = await tab(ns);
  await setUp(g, { collections: COLLECTIONS, password: PASSWORD });
  await setUp(m, { collections: {}, password: HER });
  const before = await keyring(ns);
  await assert.rejects(grant(g, await joinCode(m), { collections: ['weeks'], everywhere: true }), e => e.code === 'bad_input' && e.status === 422 && typeof e.hint === 'string');
  assert.deepEqual(await keyring(ns), before, 'nothing was written');
});

test('a share record does not widen the grant in the app it came from, and still reaches app B', async () => {
  const h = await house({ extra: { recipes: { key: 'recipes/{id}' } }, collections: { ...COLLECTIONS, recipes: {} } }), mine = h.mKit.account;
  const { fingerprint } = await grant(h.g, await joinCode(h.m), { collections: ['weeks'], everywhere: true });
  await acceptGrants(h.m, { from: fingerprint });
  await unlock(await tab(h.appNs), { collections: { ...COLLECTIONS, recipes: {} }, ui: ui(h.gKit), keys: await h.keysFor() });   // the granter opens A again
  const there = Object.keys(await keyring(h.ksNs));
  assert.ok(!there.includes(`grant/${mine}/kitchen_recipes.k1`), 'recipes was never named, so it is not granted');
  assert.ok(there.includes(`grant/${mine}/kitchen_weeks.k1`));
  const bNs = await fresh(), b = await join(bNs, h.gKit, h.ksNs);
  await addCollections(b, { collections: COLLECTIONS });
  await unlock(await tab(bNs), { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor('pages') });
  assert.deepEqual(await grantsTo(h.ksNs, mine, 'pages'), [`grant/${mine}/_slot.pages`, `grant/${mine}/pages_weeks.k1`]);
});

test('a store that hides the roster from the share-once re-read is rollback: the unlock fails and gives no keys', async () => {
  const h = await house(), mine = h.mKit.account;
  await grant(h.g, await joinCode(h.m), { collections: ['weeks'], everywhere: true });
  const bNs = await fresh(), b = await join(bNs, h.gKit, h.ksNs);
  await addCollections(b, { collections: COLLECTIONS });
  let reads = 0;   // the unlock's own roster read passes; the one that share once makes is hidden
  const hideLater = (url, init) => (isGet(init) && url.includes('/docs/keyring/roster/') && reads++ >= 1 ? notFound() : undefined);
  const b2 = await tab(bNs), keysB = await h.keysFor('pages');
  await intercepting(hideLater, () => assert.rejects(unlock(b2, { collections: COLLECTIONS, ui: ui(h.gKit), keys: keysB }), e => e.code === 'rollback' && e.status === 502));
  assert.equal(reads, 2, 'the unlock read the roster, then share once read it again');
  assert.equal(b2.seals.size, 0, 'no key reaches the app Store');
  assert.equal(held(b2), null);
  assert.deepEqual(await grantsTo(h.ksNs, mine, 'pages'), []);
});

// --- C1 (final review): grant everywhere marks the member's roster entry, so her join path in another app waits for the granter
// instead of forking the slot. The roster is sealed and floor-checked: a store can neither forge nor hide the mark. ---
// The join path in app B (slot pages), up to the unlock with no collections.
const tryJoin = async (bNs, h, kit = h.mKit, uiOf = herUi) => {
  const s = await tab(bNs), keys = await h.keysFor('pages');
  await assert.rejects(unlock(s, { collections: COLLECTIONS, ui: uiOf(kit), keys }), e => e.code === 'no_wrap');
  await unlock(s, { collections: {}, ui: uiOf(kit), keys: await h.keysFor('pages') });
  return s;
};

test('C1: a member promised every app follows the join path before the granter opens it: no_grant and no write, then the share works both ways', async () => {
  const h = await house(), mine = h.mKit.account;
  const { fingerprint } = await grant(h.g, await joinCode(h.m), { collections: ['weeks'], everywhere: true });
  await acceptGrants(h.m, { from: fingerprint });
  const bNs = await fresh(), b = await join(bNs, h.gKit, h.ksNs);   // the granter's app B, slot pages
  await addCollections(b, { collections: COLLECTIONS });
  await b.docs('weeks').set(K, { monday: MONDAY, dinner: 'pages soup' });
  const herB = await tryJoin(bNs, h), before = await keyring(h.ksNs);
  await assert.rejects(addCollections(herB, { collections: COLLECTIONS }), e => e.code === 'no_grant' && e.status === 404 && /other phone/i.test(e.hint));
  assert.deepEqual(await keyring(h.ksNs), before, 'no slot record and no key of her own');
  assert.equal(herB.seals.size, 0);
  // the granter opens B: share once grants it
  await unlock(await tab(bNs), { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor('pages') });
  assert.deepEqual(await grantsTo(h.ksNs, mine, 'pages'), [`grant/${mine}/_slot.pages`, `grant/${mine}/pages_weeks.k1`]);
  const herB2 = await tab(bNs);
  await unlock(herB2, { collections: {}, ui: herUi(h.mKit), keys: await h.keysFor('pages') });
  assert.deepEqual(await acceptGrants(herB2, { from: fingerprint }), { collections: { weeks: ['k1'] } });
  const her = await tab(bNs);
  await unlock(her, { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor('pages') });
  assert.equal((await her.docs('weeks').get(K)).data().dinner, 'pages soup', 'she reads his document');
  await her.docs('weeks').set(K2, { monday: '2026-11-16', dinner: 'her curry' });
  const his = await tab(bNs);
  await unlock(his, { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor('pages') });
  assert.equal((await his.docs('weeks').get(K2)).data().dinner, 'her curry', 'he reads her document');
});

test('C1: the granter, in a household, still adds a new app of the group', async () => {
  const h = await house();
  const { fingerprint } = await grant(h.g, await joinCode(h.m), { collections: ['weeks'], everywhere: true });
  await acceptGrants(h.m, { from: fingerprint });
  const b = await tryJoin(await fresh(), h, h.gKit, ui);
  assert.deepEqual(await addCollections(b, { collections: COLLECTIONS }), { added: ['weeks'] });
});

test('C1: a member granted without everywhere starts a new app herself, as before', async () => {
  const h = await house();
  await joinHouse(h);
  const herB = await tryJoin(await fresh(), h);
  assert.ok(held(herB).house, 'she is in the household');
  assert.deepEqual(await addCollections(herB, { collections: COLLECTIONS }), { added: ['weeks'] });
});

test('C1: a store that serves the roster from before the everywhere mark, to a device that saw the mark, is rollback', async () => {
  const G = shelf(), M = shelf();
  const h = await onDevice(G, () => house());
  const fingerprint = await onDevice(G, () => joinHouse(h));   // n = 1, no mark
  await onDevice(M, async () => unlock(await tab(h.appNs), { collections: {}, ui: herUi(h.mKit), keys: await h.keysFor() }));
  const vault = held(h.g).house.vault, rosterPath = `/ns/${h.ksNs}/docs/keyring/roster/${vault}/current`;
  const old = await (await api('GET', rosterPath)).json();
  await onDevice(G, async () => grant(h.g, await joinCode(h.m), { collections: ['weeks'], everywhere: true }));   // the mark: the roster is written again
  assert.ok((await (await api('GET', rosterPath)).json()).version > old.version, 'everywhere for a listed member writes the roster again');
  const bNs = await fresh();
  await onDevice(G, async () => { const b = await join(bNs, h.gKit, h.ksNs); await addCollections(b, { collections: COLLECTIONS }); });
  const herB = await onDevice(M, () => tryJoin(bNs, h));   // her device reads the marked roster
  const before = await keyring(h.ksNs);
  const stale = (url, init) => (isGet(init) && url.includes(`/docs/keyring/roster/${vault}/current`) ? json(old) : undefined);
  await onDevice(M, () => intercepting(stale, () => assert.rejects(addCollections(herB, { collections: COLLECTIONS }), e => e.code === 'rollback' && e.status === 502)));
  assert.deepEqual(await keyring(h.ksNs), before, 'nothing was written');
  assert.ok(fingerprint);
});

test('C1: a store whose roster read fails while a promised member joins an app: the refusal propagates, and nothing is written', async () => {
  const h = await house();
  const { fingerprint } = await grant(h.g, await joinCode(h.m), { collections: ['weeks'], everywhere: true });
  await acceptGrants(h.m, { from: fingerprint });
  const bNs = await fresh(), b = await join(bNs, h.gKit, h.ksNs);
  await addCollections(b, { collections: COLLECTIONS });
  const herB = await tryJoin(bNs, h), before = await keyring(h.ksNs);
  for (const fail of [() => Promise.reject(new TypeError('network down')), () => new Response(JSON.stringify({ error: 'unavailable', message: 'down' }), { status: 503, headers: { 'Content-Type': 'application/json' } })]) {
    const down = (url, init) => (isGet(init) && url.includes('/docs/keyring/roster/') ? fail() : undefined);
    await intercepting(down, () => assert.rejects(addCollections(herB, { collections: COLLECTIONS })));
    assert.deepEqual(await keyring(h.ksNs), before, 'no slot record and no key');
  }
});

// --- C1 start (owner, 2026-11-18): addCollections(store, { collections, start: true }) is the explicit way out of the wait. ---
test('C1 start: both entries marked (she shares back everywhere) is a deadlock; start: true lets the granter start app B, and she joins by share once', async () => {
  const h = await house();
  const { fingerprint } = await grant(h.g, await joinCode(h.m), { collections: ['weeks'], everywhere: true });
  await acceptGrants(h.m, { from: fingerprint });
  const mA = await tab(h.appNs), gA = await tab(h.appNs);
  await unlock(mA, { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor() });
  await unlock(gA, { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor() });
  await grant(mA, await joinCode(gA), { collections: ['weeks'], everywhere: true });   // she shares back, once for the group
  const bNs = await fresh(), gB = await tryJoin(bNs, h, h.gKit, ui);
  await assert.rejects(addCollections(gB, { collections: COLLECTIONS }), e => e.code === 'no_grant' && /start: true/.test(e.hint), 'the granter waits too: the deadlock');
  assert.deepEqual(await addCollections(gB, { collections: COLLECTIONS, start: true }), { added: ['weeks'] });
  await gB.docs('weeks').set(K, { monday: MONDAY, dinner: 'pages soup' });
  await unlock(await tab(bNs), { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor('pages') });   // share once
  const herB = await tab(bNs);
  await unlock(herB, { collections: {}, ui: herUi(h.mKit), keys: await h.keysFor('pages') });
  assert.deepEqual(await acceptGrants(herB, { from: fingerprint }), { collections: { weeks: ['k1'] } });
  const her = await tab(bNs);
  await unlock(her, { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor('pages') });
  assert.equal(her.seals.get('weeks').vault, gB.seals.get('weeks').vault, 'one slot vault');
  assert.equal((await her.docs('weeks').get(K)).data().dinner, 'pages soup', 'she reads his document');
  await her.docs('weeks').set(K2, { monday: '2026-11-16', dinner: 'her curry' });
  const his = await tab(bNs);
  await unlock(his, { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor('pages') });
  assert.equal((await his.docs('weeks').get(K2)).data().dinner, 'her curry', 'he reads her document');
});

test('C1 start: a promised member who passes start: true makes her own slot: the explicit fork the guide describes', async () => {
  const h = await house(), mine = h.mKit.account;
  const { fingerprint } = await grant(h.g, await joinCode(h.m), { collections: ['weeks'], everywhere: true });
  await acceptGrants(h.m, { from: fingerprint });
  const bNs = await fresh(), b = await join(bNs, h.gKit, h.ksNs);   // the granter started app B already
  await addCollections(b, { collections: COLLECTIONS });
  const herB = await tryJoin(bNs, h);
  assert.deepEqual(await addCollections(herB, { collections: COLLECTIONS, start: true }), { added: ['weeks'] });
  assert.ok(`wrap/${mine}/_slot.pages` in await keyring(h.ksNs), 'her own slot record');
  assert.notEqual(herB.seals.get('weeks').vault, b.seals.get('weeks').vault, 'a second vault for slot pages: the fork');
  await unlock(await tab(bNs), { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor('pages') });   // share once still grants
  const herB2 = await tab(bNs);
  await unlock(herB2, { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor('pages') });
  await assert.rejects(acceptGrants(herB2, { from: fingerprint }), e => e.code === 'conflict' && e.status === 409, 'she cannot take the household\'s slot afterwards');
});

test('C1 start: start that is not a boolean is 422 bad_input, before any request', async () => {
  const { a } = await group();
  for (const start of ['yes', 1, null, {}]) {
    let requests = 0;
    await intercepting(() => { requests++; }, () => assert.rejects(addCollections(a, { collections: { pantry: {} }, start }), e => e.code === 'bad_input' && e.status === 422 && typeof e.hint === 'string', `start ${JSON.stringify(start)}`));
    assert.equal(requests, 0, `start ${JSON.stringify(start)}: no request`);
  }
});

test('share once that catches a lie on a second unlock of an unlocked Store leaves it with no keys: no split state', async () => {
  const h = await house(), mine = h.mKit.account;
  await grant(h.g, await joinCode(h.m), { collections: ['weeks'], everywhere: true });
  const bNs = await fresh(), b = await join(bNs, h.gKit, h.ksNs);
  await addCollections(b, { collections: COLLECTIONS });
  assert.equal(b.seals.size, 1, 'the first unlock gave the Store its keys');
  let reads = 0;   // the unlock's own roster read passes; the one that share once makes is hidden
  const hideLater = (url, init) => (isGet(init) && url.includes('/docs/keyring/roster/') && reads++ >= 1 ? notFound() : undefined);
  const keysB = await h.keysFor('pages');
  await intercepting(hideLater, () => assert.rejects(unlock(b, { collections: COLLECTIONS, ui: ui(h.gKit), keys: keysB }), e => e.code === 'rollback' && e.status === 502));
  assert.equal(held(b), null);
  assert.equal(b.seals.size, 0, 'the keys of the first unlock are gone too');
  await assert.rejects(b.docs('weeks').set(K, { monday: MONDAY, dinner: 'after the lie' }), e => e.code === 'no_keys');
  assert.deepEqual(await grantsTo(h.ksNs, mine, 'pages'), []);
});

// --- rotate and changePassword in a group (Task 6). rotate names the qualified collection of this slot only; the person copy is one. ---
test('changePassword once opens both apps of the group with the new password', async () => {
  const { appNs, ksNs, a, account, kit, keys } = await group();
  const bNs = await fresh(), b = await join(bNs, kit, ksNs);
  await addCollections(b, { collections: COLLECTIONS });
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'kitchen-soup' });
  await b.docs('weeks').set(K, { monday: MONDAY, dinner: 'pages-soup' });
  const NEW = 'a new long password for the group';
  await changePassword(b, { oldPassword: PASSWORD, password: NEW, secretKey: kit.secretKey });   // from app B: the copy is in the keys space
  assert.equal((await keyring(ksNs))[`person/${account}/self`], 2, 'one person copy, sealed again');
  const as = password => ({ askSecret: async () => ({ account: kit.account, password, secretKey: kit.secretKey }) });
  const pagesKeys = async () => ({ store: await tab(ksNs), slot: 'pages' });
  const a2 = await tab(appNs), b2 = await tab(bNs);
  await unlock(a2, { collections: COLLECTIONS, ui: as(NEW), keys: await keys() });
  await unlock(b2, { collections: COLLECTIONS, ui: as(NEW), keys: await pagesKeys() });
  assert.equal((await a2.docs('weeks').get(K)).data().dinner, 'kitchen-soup');
  assert.equal((await b2.docs('weeks').get(K)).data().dinner, 'pages-soup');
  await assert.rejects(unlock(await tab(appNs), { collections: COLLECTIONS, ui: as(PASSWORD), keys: await keys() }), e => e.code === 'wrong_secret' && e.status === 401, 'app A, old password');
  await assert.rejects(unlock(await tab(bNs), { collections: COLLECTIONS, ui: as(PASSWORD), keys: await pagesKeys() }), e => e.code === 'wrong_secret' && e.status === 401, 'app B, old password');
  assert.deepEqual(await keyring(appNs), {}, 'app A space has no keyring documents');
  assert.deepEqual(await keyring(bNs), {}, 'app B space has no keyring documents');
});

test('rotate in app A gives a k2 to kitchen_weeks only; app B is unchanged', async () => {
  const A = shelf();
  await onDevice(A, async () => {
    const { appNs, ksNs, a, k, account, kit, keys } = await group();
    const bNs = await fresh(), b = await join(bNs, kit, ksNs);
    await addCollections(b, { collections: COLLECTIONS });
    await b.docs('weeks').set(K, { monday: MONDAY, dinner: 'pages-soup' });
    const pagesOf = all => Object.fromEntries(Object.entries(all).filter(([key]) => key.includes('pages')));
    const before = pagesOf(await keyring(ksNs));
    assert.equal(await rotate(a, 'weeks'), 'k2');
    assert.equal(a.seals.get('weeks').kid, 'k2', 'the app Store gets the new key under the bare name');
    await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'under k2' });
    const there = await keyring(ksNs);
    assert.ok(`wrap/${account}/kitchen_weeks.k2` in there, `the qualified k2 wrap: ${Object.keys(there)}`);
    assert.ok(!(`wrap/${account}/weeks.k2` in there), 'no bare wrap in the keys space');
    assert.deepEqual(pagesOf(there), before, 'app B\'s keyring documents are unchanged');
    assert.deepEqual(await keyring(appNs), {}, 'the app space has no keyring documents');
    assert.equal(A.getItem(`ds-high:${k.base}:${ksNs}:keyring/kid/${account}/kitchen_weeks`), '2', 'the qualified kid floor is raised');
    const a2 = await tab(appNs);   // a new tab: the k2 wrap opens, and its vault is the slot vault
    await unlock(a2, { collections: COLLECTIONS, ui: ui(kit), keys: await keys() });
    assert.equal(a2.seals.get('weeks').kid, 'k2');
    assert.equal(a2.seals.get('weeks').vault, a.seals.get('weeks').vault);
    assert.equal((await a2.docs('weeks').get(K)).data().dinner, 'under k2');
    const b2 = await tab(bNs);
    await unlock(b2, { collections: COLLECTIONS, ui: ui(kit), keys: { store: await tab(ksNs), slot: 'pages' } });
    assert.equal(b2.seals.get('weeks').kid, 'k1', 'app B keeps its k1');
    assert.equal((await b2.docs('weeks').get(K)).data().dinner, 'pages-soup');
  });
});

test('rotate in a group household grants the new kid with the slot vault, and the member opens new writes', async () => {
  const h = await house(), mine = h.mKit.account;
  await joinHouse(h);
  const slotVault = h.g.seals.get('weeks').vault, houseVault = held(h.g).house.vault;
  assert.equal(await rotate(h.g, 'weeks'), 'k2');
  await h.g.docs('weeks').set(K, { monday: MONDAY, dinner: 'his k2 soup' });
  const there = await keyring(h.ksNs);
  for (const key of [`kid/${houseVault}/kitchen_weeks.k2`, `wrap/${h.gKit.account}/kitchen_weeks.k2`, `grant/${mine}/kitchen_weeks.k2`])
    assert.ok(key in there, `${key} in the keys space: ${Object.keys(there)}`);
  assert.ok(!Object.keys(there).some(key => /\/weeks\.k2$/.test(key)), 'no bare k2 document');
  const her = await tab(h.appNs);
  await unlock(her, { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor() });
  assert.equal(her.seals.get('weeks').kid, 'k2', 'the member takes the grant of k2');
  assert.equal(her.seals.get('weeks').vault, slotVault, 'the grant named the slot vault');
  assert.equal((await her.docs('weeks').get(K)).data().dinner, 'his k2 soup');
  const K2 = 'weeks/2026-11-16';
  await her.docs('weeks').set(K2, { monday: '2026-11-16', dinner: 'her k2 curry' });
  const his = await tab(h.appNs);
  await unlock(his, { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor() });
  assert.equal((await his.docs('weeks').get(K2)).data().dinner, 'her k2 curry');
});

// The group form of share.test.mjs test 5: its plain form names the kid lock by the bare collection.
test('5 in a group: two members rotate one collection at once: one gets conflict, and the household has one kitchen_weeks.k2 lock', async () => {
  const h = await house();
  await joinHouse(h);
  const her = await tab(h.appNs);
  await unlock(her, { collections: COLLECTIONS, ui: herUi(h.mKit), keys: await h.keysFor() });
  const results = await Promise.allSettled([rotate(h.g, 'weeks'), rotate(her, 'weeks')]);
  const failed = results.filter(r => r.status === 'rejected');
  assert.equal(failed.length, 1, JSON.stringify(results.map(r => r.status)));
  assert.equal(failed[0].reason.code, 'conflict');
  const locks = Object.keys(await keyring(h.ksNs)).filter(key => key.startsWith('kid/') && key.endsWith('.k2'));
  assert.deepEqual(locks, [`kid/${held(h.g).house.vault}/kitchen_weeks.k2`]);
  const winner = results[0].status === 'fulfilled' ? h.g : her;
  await winner.docs('weeks').set('weeks/2026-11-30', { monday: '2026-11-30', dinner: 'under k2' });
  for (const [kit, asker] of [[h.gKit, ui], [h.mKit, herUi]]) {
    const s = await tab(h.appNs);
    await unlock(s, { collections: COLLECTIONS, ui: asker(kit), keys: await h.keysFor() });
    assert.equal((await s.docs('weeks').get('weeks/2026-11-30')).data().dinner, 'under k2');
  }
});

// --- forgetDevice in a group (Task 6 fix): the device copy lives under the keys Store's base and namespace, so a locked app Store
// names the keys space with the keys option. addPasskey cannot run in node (no PRF), so the test plants device copies the way
// unlock.js names them (`${base}|${ns}|${account}`) in an in-memory IndexedDB. ---
test('forgetDevice on a locked app Store with the keys option deletes the device copy in the keys space', async () => {
  const { appNs, k, account, keys } = await group();
  const fake = memoryIdb(), app = await tab(appNs);
  const inKeys = `${k.base}|${k.ns}|${account}`, inApp = `${app.base}|${app.ns}|${account}`;
  fake.rows.set(inKeys, { account }); fake.rows.set(inApp, { account });   // the group copy, and one under the app space (left alone)
  assert.equal(held(app), null, 'the app Store is locked');
  const opt = await keys();
  await withIdb(fake, () => forgetDevice(app, { keys: opt }));
  assert.ok(!fake.rows.has(inKeys), 'the keys-space device copy is gone');
  assert.ok(fake.rows.has(inApp), 'a copy under the app space is not touched');
});

// --- moveKeys (Task 7): an account's own keyring moves into a keys space. The person copy is sealed again at version 1 there, the slot
// keeps the app's vault, and every kid of each collection gets a qualified wrap. Nothing in the app space changes. Imported late, so a
// missing export fails these tests only. ---
const moveKeys = async (...args) => (await import('../unlock.js')).moveKeys(...args);
const asking = (kit, password) => ({ askSecret: async ({ reason }) => { assert.equal(reason, 'move'); return { account: kit.account, password, secretKey: kit.secretKey }; } });
const K2 = 'weeks/2026-11-16';
async function solo() {
  const appNs = await fresh(), ksNs = await keysSpace(), a = await tab(appNs);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  return { appNs, ksNs, a, account, kit, keys: async () => ({ store: await tab(ksNs), slot: 'kitchen' }) };
}

test('moveKeys: after the move, existing documents open through the group, and the old keyring is unchanged', async () => {
  const { appNs, ksNs, a, account, kit, keys } = await solo();
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'k1 soup' });
  assert.equal(await rotate(a, 'weeks'), 'k2');
  await a.docs('weeks').set(K2, { monday: '2026-11-16', dinner: 'k2 stew' });
  const before = await keyring(appNs);
  assert.deepEqual(await moveKeys(a, { keys: await keys(), ui: asking(kit, PASSWORD) }), { moved: ['weeks'] });
  assert.deepEqual(await keyring(appNs), before, 'the app space keyring: same keys, same versions');
  const there = await keyring(ksNs);
  for (const key of [`wrap/${account}/_slot.kitchen`, `wrap/${account}/kitchen_weeks.k1`, `wrap/${account}/kitchen_weeks.k2`]) assert.ok(key in there, `${key}: ${Object.keys(there)}`);
  assert.equal(there[`person/${account}/self`], 1, 'the person copy is at version 1 in the keys space');
  const b = await tab(appNs);
  assert.deepEqual(await unlock(b, { collections: COLLECTIONS, ui: ui(kit), keys: await keys() }), { account, method: 'password' });
  assert.equal(b.seals.get('weeks').kid, 'k2');
  assert.equal(b.seals.get('weeks').vault, a.seals.get('weeks').vault, 'the slot keeps the app\'s vault');
  assert.equal((await b.docs('weeks').get(K)).data().dinner, 'k1 soup', 'a document under the older kid opens');
  assert.equal((await b.docs('weeks').get(K2)).data().dinner, 'k2 stew');
  const old = await tab(appNs);   // the old keyring still unlocks without keys
  assert.deepEqual(await unlock(old, { collections: COLLECTIONS, ui: ui(kit) }), { account, method: 'password' });
});

test('moveKeys of a copy at version 2 (after changePassword) opens in the keys space with the current password', async () => {
  const { appNs, ksNs, a, account, kit, keys } = await solo();
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'before the change' });
  const NEW = 'a new long password before the move';
  await changePassword(a, { oldPassword: PASSWORD, password: NEW, secretKey: kit.secretKey });
  assert.equal((await keyring(appNs))[`person/${account}/self`], 2);
  await moveKeys(a, { keys: await keys(), ui: asking(kit, NEW) });
  assert.equal((await keyring(ksNs))[`person/${account}/self`], 1);
  const b = await tab(appNs);
  await unlock(b, { collections: COLLECTIONS, ui: { askSecret: async () => ({ account, password: NEW, secretKey: kit.secretKey }) }, keys: await keys() });
  assert.equal((await b.docs('weeks').get(K)).data().dinner, 'before the change');
  await assert.rejects(unlock(await tab(appNs), { collections: COLLECTIONS, ui: ui(kit), keys: await keys() }), e => e.code === 'wrong_secret' && e.status === 401, 'the old password does not open the moved copy');
});

test('moveKeys stopped after the wraps resumes on a second run', async () => {
  const { appNs, ksNs, a, account, kit, keys } = await solo();
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'resumed soup' });
  const failCopy = (url, init) => { if (init.method === 'PUT' && url.includes(`/ns/${ksNs}/docs/keyring/person/`)) throw new TypeError('fetch failed'); };
  await intercepting(failCopy, async () => assert.rejects(moveKeys(a, { keys: await keys(), ui: asking(kit, PASSWORD) })));
  const half = await keyring(ksNs);
  assert.ok(`wrap/${account}/_slot.kitchen` in half && `wrap/${account}/kitchen_weeks.k1` in half, `${Object.keys(half)}`);
  assert.ok(!(`person/${account}/self` in half), 'no account in the keys space yet');
  assert.deepEqual(await unlock(await tab(appNs), { collections: COLLECTIONS, ui: ui(kit) }), { account, method: 'password' }, 'the old keyring still unlocks');
  assert.deepEqual(await moveKeys(a, { keys: await keys(), ui: asking(kit, PASSWORD) }), { moved: ['weeks'] }, 'the second run finishes, with no account_exists');
  const b = await tab(appNs);
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit), keys: await keys() });
  assert.equal((await b.docs('weeks').get(K)).data().dinner, 'resumed soup');
});

test('moveKeys with a wrong password is wrong_secret and writes nothing', async () => {
  const { appNs, ksNs, a, kit, keys } = await solo();
  const before = await keyring(appNs);
  await assert.rejects(moveKeys(a, { keys: await keys(), ui: asking(kit, 'not the password at all') }), e => e.code === 'wrong_secret' && e.status === 401);
  assert.deepEqual(await keyring(ksNs), {}, 'nothing in the keys space');
  assert.deepEqual(await keyring(appNs), before);
});

test('moveKeys in a household is 422 bad_input', async () => {
  const { appNs, ksNs, a, keys } = await solo();
  const b = await tab(appNs);
  await setUp(b, { collections: COLLECTIONS, password: PASSWORD });
  await grant(a, await joinCode(b), { collections: ['weeks'] });
  const never = { askSecret: async () => { throw new Error('asked for a secret in a household'); } };
  await assert.rejects(moveKeys(a, { keys: await keys(), ui: never }), e => e.code === 'bad_input' && e.status === 422 && /move before you share/i.test(e.message + e.hint));
  assert.deepEqual(await keyring(ksNs), {});
});

test('moveKeys before an unlock, or from a group Store, is locked', async () => {
  const { appNs, ksNs, keys } = await solo();
  const never = { askSecret: async () => { throw new Error('asked for a secret while locked'); } };
  await assert.rejects(moveKeys(await tab(appNs), { keys: await keys(), ui: never }), e => e.code === 'locked' && e.status === 401);
  const g = await group();
  await assert.rejects(moveKeys(g.a, { keys: { store: await tab(ksNs), slot: 'kitchen' }, ui: never }), e => e.code === 'locked' && e.status === 401);
});

test('moveKeys moves every collection of the app-space keyring, not only the ones named at unlock', async () => {
  const PANTRY = { pantry: { key: 'pantry/{item}', clear: ['item'] } };
  const appNs = await fresh(KEYRING, PANTRY), ksNs = await keysSpace(), a = await tab(appNs);
  const both = { ...COLLECTIONS, pantry: { clear: ['item'] } };
  const { account, kit } = await setUp(a, { collections: both, password: PASSWORD });
  await a.docs('pantry').set('pantry/rice', { item: 'rice', shelf: 'top' });
  const u = await tab(appNs);
  await unlock(u, { collections: COLLECTIONS, ui: ui(kit) });   // weeks only
  const keys = async () => ({ store: await tab(ksNs), slot: 'kitchen' });
  assert.deepEqual((await moveKeys(u, { keys: await keys(), ui: asking(kit, PASSWORD) })).moved.sort(), ['pantry', 'weeks']);
  assert.ok(`wrap/${account}/kitchen_pantry.k1` in await keyring(ksNs));
  const b = await tab(appNs);
  await unlock(b, { collections: { pantry: { clear: ['item'] } }, ui: ui(kit), keys: await keys() });
  assert.equal((await b.docs('pantry').get('pantry/rice')).data().shelf, 'top');
});

test('moveKeys with a bad wrap in the app-space keyring (one the page did not unlock) is seal_failed and writes nothing', async () => {
  const { appNs, ksNs, a, kit, keys } = await solo();
  await plantWrap(appNs, held(a), 'pantry', 'k1', toBase64(new Uint8Array(32).fill(7)), undefined, toBase64(new Uint8Array(32).fill(8)));
  await assert.rejects(moveKeys(a, { keys: await keys(), ui: asking(kit, PASSWORD) }), e => e.code === 'seal_failed' && e.status === 502);
  assert.deepEqual(await keyring(ksNs), {}, 'nothing in the keys space');
});

test('moveKeys with keys.store on the app space itself (another Store object, same base and ns) is 422 bad_input, with no write', async () => {
  const { appNs, a, kit } = await solo();
  const before = await keyring(appNs);
  const never = { askSecret: async () => { throw new Error('asked for a secret for a move into the app space'); } };
  await assert.rejects(moveKeys(a, { keys: { store: await tab(appNs), slot: 'kitchen' }, ui: never }), e => e.code === 'bad_input' && e.status === 422 && typeof e.hint === 'string');
  assert.deepEqual(await keyring(appNs), before, 'no slot record and no qualified wrap in the app space');
  assert.ok(kit.account);
});

// --- Task 8 fix round: refusals that the mutants showed no test reached. Each test is a store (or a genuine document) that only that
// refusal stops. ---
const enc8 = t => new TextEncoder().encode(t);
const pubB64 = async key => toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', key)));
// A grant to `to`, genuine: tagged by `signer` (a roster member's private key), as that member's device would write it.
async function plantGrant(ksNs, { to, toPub, collection, kid, raw, vault, from, fromPub, signer }) {
  const { wrappingKey, epk } = await wrapCollectionKey(toPub, to, collection, kid);
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: toPub }, signer, 256);
  const material = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  const auth = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc8(to), info: enc8('ds-grant-auth-v1') }, material, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']);
  const tag = toBase64(new Uint8Array(await crypto.subtle.sign('HMAC', auth, enc8(JSON.stringify({ collection, epk, from, kid, raw, to, vault })))));
  const key = `grant/${to}/${collection}.${kid}`;
  await api('PUT', `/ns/${ksNs}/docs/keyring/${key}`, await sealBody({ key: wrappingKey, kid: 'ecdh', vault: to, clear: ['epk'], writer: to }, 'keyring', key, 1, [], { v: 1, collection, kid, raw, vault, from, from_pub: fromPub, tag, epk }), { 'If-Version': '0' });
}
// A store that forks a slot record: it hides the real record, accepts a second create, and serves that one from then on.
function forkingSlot(account, slot) {
  const path = `/docs/keyring/wrap/${account}/_slot.${slot}`;
  let body = null;
  return (url, init) => {
    if (!url.includes(path)) return undefined;
    if (isGet(init)) return body ? json({ key: `wrap/${account}/_slot.${slot}`, version: 1, body }) : notFound();
    if (init.method === 'PUT') { body = typeof init.body === 'string' ? JSON.parse(init.body) : init.body; return json({ version: 1 }); }
    return undefined;
  };
}
const wrapsOf = async (ksNs, account) => Object.keys(await keyring(ksNs)).filter(k => k.startsWith(`wrap/${account}/`)).sort();

test('a slot record hidden at a collections: {} unlock from another app space, then served: addCollections is slot_taken, with no key', async () => {
  const { ksNs, account, kit } = await group();
  const other = await tab(await fresh()), keys = { store: await tab(ksNs), slot: 'kitchen' };
  const hide = (url, init) => (isGet(init) && url.includes(`/docs/keyring/wrap/${account}/_slot.kitchen`) ? notFound() : undefined);
  await intercepting(hide, () => unlock(other, { collections: {}, ui: ui(kit), keys }));   // the record is hidden: nothing to refuse yet
  const before = await keyring(ksNs);
  await assert.rejects(addCollections(other, { collections: COLLECTIONS }), e => e.code === 'slot_taken' && e.status === 409);
  assert.equal(other.seals.size, 0, 'app A\'s key does not reach the other app space');
  assert.deepEqual(await keyring(ksNs), before, 'nothing was written');
});

test('a member who accepts the household from another app space with the same slot is slot_taken, before any write', async () => {
  const h = await house();
  const otherNs = await fresh(), m2 = await tab(otherNs);
  const { kit: kit2 } = await setUp(m2, { collections: {}, password: HER, keys: await h.keysFor() });
  const { fingerprint } = await grant(h.g, await joinCode(m2), { collections: ['weeks'] });   // its slot grant names app space appNs
  await assert.rejects(acceptGrants(m2, { from: fingerprint }), e => e.code === 'slot_taken' && e.status === 409);
  assert.deepEqual(await wrapsOf(h.ksNs, kit2.account), [`wrap/${kit2.account}/_sk.k1`], 'she took no grant: no roster key, no slot record, no collection key (only her Secret Key copy)');
});

test('a forked slot record on another app space, then the real one: rotate there is slot_taken, with no write', async () => {
  const { ksNs, account, kit } = await group();
  const bNs = await fresh(KEYRING, { pantry: { key: 'pantry/{id}' } }), b = await tab(bNs), keys = { store: await tab(ksNs), slot: 'kitchen' };
  const fork = forkingSlot(account, 'kitchen');
  await intercepting(fork, async () => {
    await unlock(b, { collections: {}, ui: ui(kit), keys });
    assert.deepEqual(await addCollections(b, { collections: { pantry: {} } }), { added: ['pantry'] });   // under the forked record's vault
  });
  const before = await keyring(ksNs);
  await assert.rejects(rotate(b, 'pantry'), e => e.code === 'slot_taken' && e.status === 409);   // the real record names app space A
  assert.deepEqual(await keyring(ksNs), before, 'no k2 and no lock');
});

test('a forked slot record on the same app space, then the real one: addCollections is seal_failed, and the Store keeps its vault', async () => {
  const appNs = await fresh(KEYRING, { pantry: { key: 'pantry/{id}' }, pantry2: { key: 'pantry2/{id}' } }), ksNs = await keysSpace();
  const a = await tab(appNs), { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD, keys: { store: await tab(ksNs), slot: 'kitchen' } });
  const a2 = await tab(appNs), keys = { store: await tab(ksNs), slot: 'kitchen' };
  await intercepting(forkingSlot(account, 'kitchen'), async () => {
    await unlock(a2, { collections: {}, ui: ui(kit), keys });
    await addCollections(a2, { collections: { pantry: {} } });
  });
  const vault = a2.seals.get('pantry').vault, before = await keyring(ksNs);
  assert.notEqual(vault, a.seals.get('weeks').vault, 'the store forked the slot vault for this tab');
  await assert.rejects(addCollections(a2, { collections: { pantry2: {} } }), e => e.code === 'seal_failed' && e.status === 502);
  assert.equal(a2.seals.get('pantry').vault, vault, 'the keys in use keep their vault');
  assert.ok(!a2.seals.has('pantry2'));
  assert.deepEqual(await keyring(ksNs), before, 'nothing was written');
});

// The granter grants from app B (slot pages), so the member's kitchen slot has no record and no grant of one.
async function memberWithoutKitchen() {
  const h = await house({ extra: { pantry: { key: 'pantry/{id}' } } });
  const bNs = await fresh(), b = await join(bNs, h.gKit, h.ksNs);
  await addCollections(b, { collections: COLLECTIONS });
  const { fingerprint } = await grant(b, await joinCode(h.m), { collections: ['weeks'] });
  await acceptGrants(h.m, { from: fingerprint });   // her kitchen Store takes the roster key only
  const mine = h.mKit.account, there = await keyring(h.ksNs);
  assert.ok(`wrap/${mine}/_roster.r1` in there);
  assert.ok(!(`wrap/${mine}/_slot.kitchen` in there) && !(`grant/${mine}/_slot.kitchen` in there));
  const grantAs = async fields => plantGrant(h.ksNs, { to: mine, toPub: held(h.m).publicKey, from: h.gKit.account, fromPub: await pubB64(held(b).publicKey), signer: held(b).privateKey, ...fields });
  return { ...h, b, mine, house: held(b).house.vault, grantAs };
}

test('a genuine grant of a kitchen collection, and no slot record or grant of one: seal_failed, and no key is taken', async () => {
  const h = await memberWithoutKitchen();
  // a roster member's genuine grant that names the household vault: with no slot record, no vault can be checked, so it is refused
  await h.grantAs({ collection: 'kitchen_pantry', kid: 'k1', raw: toBase64(new Uint8Array(32).fill(9)), vault: h.house });
  const her = await tab(h.appNs);
  await assert.rejects(unlock(her, { collections: { pantry: {} }, ui: herUi(h.mKit), keys: await h.keysFor() }), e => e.code === 'seal_failed' && e.status === 502);
  assert.equal(her.seals.size, 0);
  assert.ok(!(await wrapsOf(h.ksNs, h.mine)).some(k => k.includes('kitchen_pantry')), 'the grant did not become a wrap');
});

test('a genuine grant of the slot record that names another household is seal_failed before it is written', async () => {
  const h = await memberWithoutKitchen();
  const raw = toBase64(enc8(JSON.stringify({ ns: h.appNs, house: 'another-household' })));
  await h.grantAs({ collection: '_slot', kid: 'kitchen', raw, vault: h.g.seals.get('weeks').vault });
  await assert.rejects(unlock(await tab(h.appNs), { collections: {}, ui: herUi(h.mKit), keys: await h.keysFor() }), e => e.code === 'seal_failed' && e.status === 502);
  assert.ok(!(await wrapsOf(h.ksNs, h.mine)).includes(`wrap/${h.mine}/_slot.kitchen`), 'no slot record was written from it');
});

// Share records with a valid tag (the granter's own key wrote them) that a field still disqualifies: no grant in app B.
async function shareRecordCase(body, vault) {
  const h = await house(), mine = h.mKit.account;
  await joinHouse(h);   // everywhere: false, so no share record of the client's own
  const pub = await pubB64(held(h.m).publicKey);
  await plantWrap(h.ksNs, held(h.g), '_share', mine, toBase64(enc8(JSON.stringify(body({ mine, pub })))), vault?.(h) ?? held(h.g).house.vault);
  const bNs = await fresh(), b = await join(bNs, h.gKit, h.ksNs);
  await addCollections(b, { collections: COLLECTIONS });
  await unlock(await tab(bNs), { collections: COLLECTIONS, ui: ui(h.gKit), keys: await h.keysFor('pages') });
  assert.deepEqual(await grantsTo(h.ksNs, mine, 'pages'), [], 'no grant of slot pages');
}

test('a tagged share record with no from makes no grant', () => shareRecordCase(({ mine, pub }) => ({ v: 1, member: mine, pub })));
test('a tagged share record in another vault than the household makes no grant', () =>
  shareRecordCase(({ mine, pub }) => ({ v: 1, member: mine, pub, from: 'kitchen' }), () => 'another-vault'));
test('a tagged share record whose pub is not the roster\'s for the member makes no grant', async () => {
  const other = await pubB64((await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])).publicKey);
  await shareRecordCase(({ mine }) => ({ v: 1, member: mine, pub: other, from: 'kitchen' }));
});

// --- keepOnDevice in a group (0.12.0): the device copy is per keys space, so one call opens every slot of the group on this device. ---
test('in a group, one keepOnDevice opens two slots with no prompt', async () => {
  const { keepOnDevice } = await import('../unlock.js');
  const { appNs, ksNs, a, account, kit, keys } = await group();
  const bNs = await fresh(), b = await join(bNs, kit, ksNs, 'sp');
  await addCollections(b, { collections: COLLECTIONS });
  const fake = memoryIdb();
  await withIdb(fake, () => keepOnDevice(a));
  const never = { askSecret: async ({ reason }) => { throw new Error(`asked for a secret (${reason})`); } };
  for (const [ns, slot] of [[appNs, 'kitchen'], [bNs, 'sp']]) {
    const app = await tab(ns), ks = await tab(ksNs);   // outside withIdb: the adapter's own ds-keys are not in the fake
    const opened = await withIdb(fake, () => unlock(app, { collections: COLLECTIONS, ui: never, keys: { store: ks, slot } }));
    assert.deepEqual(opened, { account, method: 'device' }, slot);
  }
});

// Recovery pack (spec 2026-11-24 §8): one pack per account per keys space, so the pack made from app B opens app A too.
test('one pack per account opens both apps of the group after recover', async () => {
  const { appNs, ksNs, a, account, kit, keys } = await group();
  const bNs = await fresh(), b = await join(bNs, kit, ksNs);
  await addCollections(b, { collections: COLLECTIONS });
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'kitchen-soup' });
  await b.docs('weeks').set(K, { monday: MONDAY, dinner: 'pages-soup' });
  const pack = await makeRecoveryPack(b);   // made from app B
  const NEW = 'a brand new password 2026';
  const a2 = await tab(appNs);
  const out = await onDevice(shelf(), async () => recover(a2, { account, code: pack.code, password: NEW, collections: COLLECTIONS, keys: await keys() }));
  assert.equal(out.account, account);
  assert.notEqual(out.kit.secretKey, kit.secretKey);
  assert.equal((await a2.docs('weeks').get(K)).data().dinner, 'kitchen-soup');
  const b2 = await tab(bNs);
  const newUi = { askSecret: async () => ({ account, password: NEW, secretKey: out.kit.secretKey }) };
  await onDevice(shelf(), async () => unlock(b2, { collections: COLLECTIONS, ui: newUi, keys: { store: await tab(ksNs), slot: 'pages' } }));
  assert.equal((await b2.docs('weeks').get(K)).data().dinner, 'pages-soup');
});
