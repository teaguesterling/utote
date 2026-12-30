// A household of v1 accounts runs rekey, moveKeys moves a v2 account, and the open tab follows the household (spec 2026-12-21-rekey-and-pairing §6, §6a, §8). Against
// a real daemon. A made the household, B and C are members. Each person has a phone: its own IndexedDB and Web Storage. The store is untrusted.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store, openBody, sealBody, fromBase64 } from '../adapter.js';
import { readRing, changeRing, newKid } from '../ring.js';
import { grantSeal, readRoster, writeRoster } from '../household.js';
import * as U from '../unlock.js';
import { memoryIdb, withIdb } from './memory_idb.mjs';
U.__test.format = 1;   // this suite is about the older form of an account, which goes on working (spec 2026-12-21-rekey-and-pairing)

globalThis.crypto ??= webcrypto;
const { held, __test } = U, BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN, realFetch = globalThis.fetch, PASSWORD = 'correct horse battery staple';
const COLS = { weeks: {}, pantry: {}, meals: {} }, only = (...names) => Object.fromEntries(names.map(n => [n, {}]));
const unique = () => Math.random().toString(36).slice(2, 12), b64 = v => Buffer.from(v).toString('base64'), bytes = n => crypto.getRandomValues(new Uint8Array(n)), sorted = v => [...v].sort();
async function api(method, path, body, headers = {}) {
  const r = await realFetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json', ...headers }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
const KEYRING = { key: '{kind}/{who}/{what}', clear: ['pub', 'epk'] };
const init = async (app, docs) => { const ns = `conf/${app}/i-${unique()}`; await api('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { docs } }); return ns; };
const fresh = () => init(`app-${unique()}`, { ...Object.fromEntries(Object.keys(COLS).map(c => [c, { key: `${c}/{id}` }])), keyring: KEYRING }), keysSpace = () => init('keys', { keyring: KEYRING });
async function tab(ns) {
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] }), idb = globalThis.indexedDB;
  delete globalThis.indexedDB;
  try { return await Store.connect(g.connection_string); } finally { if (idb) globalThis.indexedDB = idb; }
}
const shelf = () => { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k), key: i => [...m.keys()][i] ?? null, get length() { return m.size; }, all: () => [...m.entries()] }; };
const phone = () => ({ idb: memoryIdb(), web: shelf() });
const on = (p, fn) => withIdb(p.idb, async () => { const was = globalThis.localStorage; globalThis.localStorage = p.web; try { return await fn(); } finally { if (was) globalThis.localStorage = was; else delete globalThis.localStorage; } });
const intercepting = async (answer, fn) => { const was = globalThis.fetch; globalThis.fetch = async (url, opts = {}) => (await answer(String(url), opts)) ?? was(url, opts); try { return await fn(); } finally { globalThis.fetch = was; } };
const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }), busy = () => reply(503, { error: 'busy' }), notFound = () => reply(404, { error: 'not_found', message: 'no' });
const is = (part, method = 'PUT') => (url, opts) => (opts.method ?? 'GET') === method && url.includes(`/docs/keyring/${part}/`), isWrite = (url, opts) => ['PUT', 'DELETE'].includes(opts.method) && url.includes('/docs/keyring/');
const code = c => e => { assert.equal(e.code, c, e.stack); assert.ok(Number.isInteger(e.status)); assert.equal(typeof e.hint, 'string'); return true; };
const later = async (ms, fn) => { const saved = __test.now; __test.now = () => Date.now() + ms; try { return await fn(); } finally { __test.now = saved; } };
const listDocs = (ns, prefix = '') => api('GET', `/ns/${ns}/docs/keyring?${new URLSearchParams({ prefix })}`).then(p => Object.fromEntries(p.items.map(i => [i.key, i.version])));
const docAt = (ns, key) => api('GET', `/ns/${ns}/docs/keyring/${key}`), putAt = (ns, key, body, version = 0) => api('PUT', `/ns/${ns}/docs/keyring/${key}`, body, { 'If-Version': String(version) }), dropAt = (ns, key) => api('DELETE', `/ns/${ns}/docs/keyring/${key}`);
const askFor = kit => ({ askSecret: async () => ({ account: kit.account, password: PASSWORD, secretKey: kit.secretKey }) });
const EC = { name: 'ECDH', namedCurve: 'P-256' }, pubText = async key => b64(await crypto.subtle.exportKey('raw', key)), finishing = () => __test.finishing;

// --- People. x.a is { p: phone, s: the Store in use, kit, account }. ---
const slotOpt = async (x, slot) => (x.ks === x.ns ? {} : { keys: { store: await tab(x.ks), slot } });
const spaceOf = (x, slot) => (slot === 'pages' ? x.other : x.ns);
async function person(x, name, collections) {
  const p = phone(), s = await tab(x.ns), { account, kit } = await on(p, async () => U.setUp(s, { collections, password: PASSWORD, ...await slotOpt(x, 'kitchen') }));
  return x[name] = { name, p, s, account, kit };
}
// Unlocks on a new tab and waits for what goes on in the background. `told` is the result.
async function open(x, who, collections = only('weeks'), slot = 'kitchen') {
  const s = await tab(spaceOf(x, slot)), w = x[who];
  const told = await on(w.p, async () => { const r = await U.unlock(s, { collections, ui: askFor(w.kit), account: w.account, accept: [], ...await slotOpt(x, slot) }); await finishing(); return r; });
  if (slot === 'kitchen') w.s = s;
  return Object.assign(s, { told });
}
// v1: `by` lets `who` in, or gives more.
async function give(x, by, who, collections, more = {}) {
  const g = await on(x[by].p, async () => U.grant(x[by].s, await on(x[who].p, () => U.joinCode(x[who].s)), { collections, ...more }));
  await on(x[who].p, () => U.acceptGrants(x[who].s, { from: g.fingerprint }));
  return open(x, who, only(...collections));
}
const add = (x, who, ...names) => on(x[who].p, () => U.addCollections(x[who].s, { collections: only(...names) }));
const write = (x, who, id, text, col = 'weeks', s = x[who].s) => on(x[who].p, () => s.docs(col).set(`${col}/${id}`, { text }));
const read = async (x, who, id, col = 'weeks', s = x[who].s) => (await on(x[who].p, () => s.docs(col).get(`${col}/${id}`))).data().text;
const reads = async (x, who, docs, col = 'weeks') => { for (const [id, text] of Object.entries(docs)) assert.equal(await read(x, who, id, col).catch(e => e.code), text, `${who} reads ${col}/${id}`); };
// A household of v1 accounts: A has weeks and pantry, and gives B weeks. `group`: the keyring is in a keys space.
async function home({ group = false, his = ['weeks', 'pantry'], gives = ['weeks'], everywhere = false } = {}) {
  const x = { ns: await fresh(), other: group ? await fresh() : null };
  x.ks = group ? await keysSpace() : x.ns;
  await person(x, 'a', only(...his));
  await person(x, 'b', {});
  await write(x, 'a', 'a1', 'his first');
  if (gives) { await give(x, 'a', 'b', gives, group ? { everywhere } : {}); await write(x, 'b', 'b1', 'her first'); }
  return x;
}
// Of a v1 account the person says what is shared (R81). Here he says yes to all of it, unless the test says something else. `asked` is what he was shown.
const yes = async list => list.map(l => l.name), without = (...names) => async list => list.map(l => l.name).filter(n => !names.includes(n));
async function rekey(x, who, { confirmKit = async () => true, confirmShared = yes, s = x[who].s } = {}) {
  const w = x[who], out = await on(w.p, async () => { const r = await U.rekey(s, { password: PASSWORD, newPassword: PASSWORD, confirmKit, confirmShared: async list => { w.asked = list; return confirmShared(list); } }); await finishing(); return r; });
  if (out.inForce === 'new') w.kit = out.kit;
  return out;
}
const pending = async (x, by, id) => (await on(x[by].p, () => U.pendingPairings(x[by].s))).find(r => r.id === id);
// `by` shows a code to `who`, whose person confirms all that the page shows.
async function pair(x, by, who, { collections, open: names = {}, keep, ...more } = {}) {
  const { link, id } = await on(x[by].p, () => U.startPairing(x[by].s, { appUrl: 'https://app.example/', kind: 'member' }));
  await on(x[who].p, () => U.joinPairing(x[who].s, link, {}));
  const r = await pending(x, by, id), again = r.listed && { account: r.account, collections: r.listed.map(l => l.name).filter(n => !keep || keep.includes(n)), newKey: r.newKey };
  await on(x[by].p, () => U.approvePairing(x[by].s, id, { code: r.code, version: r.version, collections, ...(again ? { again } : {}), ...more }));
  const got = await on(x[who].p, async () => { const g = await U.finishPairing(x[who].s, { collections: names }); await finishing(); return g; });
  return { ...got, listed: r.listed };
}
// --- What the store holds, opened by hand ---
const ring = async (x, who, s = x[who].s) => { const me = held(s); return (await readRing(me.ring.ks, me.account, me.v2)).data; };
const editRing = (x, who, edit, s = x[who].s) => { const me = held(s); return changeRing(me.ring.ks, me.account, me.v2, edit); };
const roster2 = async (x, who) => readRoster(held(x[who].s).ring.ks, (await ring(x, who)).roster);
const house1 = x => (x.h ??= held(x.a.s).house ?? held(x.b.s).house);   // K1: from a Store that is still v1
const seal1 = async ({ vault, keys }) => ({ key: await crypto.subtle.importKey('raw', fromBase64(keys.r1), 'AES-GCM', false, ['encrypt', 'decrypt']), kid: 'r1', vault, clear: [], writer: 'x' });
async function roster1(x) { const h = house1(x), key = `roster/${h.vault}/current`, f = await docAt(x.ks, key); return { version: f.version, ...await openBody(await seal1(h), 'keyring', key, f.version, f.body) }; }
// What a thief with K1 and a grant that still writes can do.
async function editRoster1(x, edit) { const { version, ...now } = await roster1(x), key = `roster/${x.h.vault}/current`; await putAt(x.ks, key, await sealBody(await seal1(x.h), 'keyring', key, version + 1, [], { ...now, n: now.n + 1, ...edit(now) }), version); }
// A v1 grant made by hand, by whoever holds `from` (keys), under a name of the test's choosing.
async function grant1(x, from, to, name, kid, raw, vault = house1(x).vault) {
  const { account } = x[to], pub = Buffer.from((await roster1(x)).members.find(m => m.account === account).pub, 'base64'), key = `grant/${account}/${name}.${kid}`;
  const toPub = await crypto.subtle.importKey('raw', pub, EC, true, []), { wrappingKey, epk } = await U.wrapCollectionKey(toPub, account, name, kid);
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: toPub }, from.privateKey, 256), material = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']), enc = t => new TextEncoder().encode(t);
  const auth = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc(account), info: enc('ds-grant-auth-v1') }, material, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']);
  const body = { collection: name, epk, from: from.account, kid, raw, to: account, vault }, tag = b64(await crypto.subtle.sign('HMAC', auth, enc(JSON.stringify(body))));
  const version = (await api('GET', `/ns/${x.ks}/docs/keyring?${new URLSearchParams({ prefix: key, since: '0' })}`)).items.find(i => i.key === key)?.version ?? 0;
  await putAt(x.ks, key, await sealBody({ key: wrappingKey, kid: 'ecdh', vault: account, clear: ['epk'], writer: account }, 'keyring', key, version + 1, [], { v: 1, collection: name, kid, raw, vault, from: from.account, from_pub: await pubText(from.publicKey), tag, epk }), version);
  return key;
}
const names2 = r => Object.fromEntries(r.members.map(m => [m.account, sorted(m.collections)]));
const v1Left = async (x, who) => Object.keys(await listDocs(x.ks)).filter(k => new RegExp(`^(wrap|grant)/${x[who].account}/`).test(k));

test('J15: a v1 household: A runs rekey, B goes on as v1, then both are v2 and the shared key changes', async () => {
  const x = await home(), h = house1(x), before = held(x.a.s), pub = await pubText(before.publicKey), { raws } = before;
  assert.equal((await rekey(x, 'a')).inForce, 'new');
  const mine = await ring(x, 'a'), r2 = await roster2(x, 'a'), r1 = await roster1(x);
  assert.deepEqual([mine.keys.weeks.newest, mine.keys.weeks.shared, mine.keys.weeks.vault], ['k1', true, h.vault]);
  assert.deepEqual([mine.keys.pantry.shared, mine.keys.pantry.all.k1], [undefined, raws.pantry.k1]);
  assert.match(mine.keys.pantry.newest, /^k-/);
  assert.deepEqual(sorted(Object.keys(mine.roster)), ['gen', 'key', 'shares', 'vault', 'written']);
  assert.deepEqual([mine.roster.vault, mine.roster.written], [h.vault, true]);
  assert.deepEqual(r2.members, [{ account: x.a.account, pub: await pubText(held(x.a.s).publicKey), collections: ['weeks'], paired: true }, { account: x.b.account, pub: await pubText(held(x.b.s).publicKey), collections: ['weeks'], paired: false }]);
  assert.deepEqual([r2.newest, r2.due, r2.replaced], [{ weeks: 'k1' }, ['weeks'], null]);
  assert.deepEqual(r1.replaced, { gen: mine.roster.gen, account: x.a.account, pub });
  assert.deepEqual([await v1Left(x, 'a'), mine.todo], [[], []]);
  // B goes on.
  assert.equal((await open(x, 'b')).told.notice, 'pair_needed');
  await write(x, 'b', 'b2', 'meanwhile');
  await write(x, 'a', 'a2', 'and his');
  await reads(x, 'a', { a1: 'his first', b1: 'her first', b2: 'meanwhile' });
  await reads(x, 'b', { a1: 'his first', a2: 'and his' });
  assert.equal((await rekey(x, 'b')).inForce, 'new');
  const hers = await ring(x, 'b');
  assert.deepEqual([hers.roster.gen, hers.roster.replaced.gen, hers.keys.weeks.newest, hers.keys.weeks.shared], [null, mine.roster.gen, 'k1', true]);
  assert.equal((await open(x, 'b')).told.notice, 'pair_needed');
  const got = await pair(x, 'a', 'b', { open: only('weeks') });
  assert.deepEqual([got.missing, Object.keys(got.collections)], [[], ['weeks']]);
  await open(x, 'a'); await open(x, 'b');
  const end = await roster2(x, 'b');
  assert.match(end.newest.weeks, /^k-/);
  assert.deepEqual(end.due, []);
  await write(x, 'a', 'a3', 'new'); await write(x, 'b', 'b3', 'hers');
  for (const who of ['a', 'b']) { await reads(x, who, { a1: 'his first', a2: 'and his', a3: 'new', b1: 'her first', b2: 'meanwhile', b3: 'hers' }); assert.equal(x[who].s.seals.get('weeks').kid, end.newest.weeks); }
  assert.deepEqual(await v1Left(x, 'b').then(l => l.filter(k => k.startsWith('wrap/'))), []);
});

test('S2: the member runs rekey first, and then the one who made the household', async () => {
  const x = await home();
  house1(x);
  await rekey(x, 'b');
  assert.deepEqual((await listDocs(x.ks, `grant/${x.b.account}/`)), {}, 'the record of what he gave is a tombstone');
  await open(x, 'a', only('weeks', 'pantry'));
  await rekey(x, 'a');
  const his = await ring(x, 'a');
  assert.deepEqual([his.keys.weeks.shared, his.keys.weeks.newest, his.keys.pantry.shared, his.roster.gen], [true, 'k1', undefined, null]);
  assert.deepEqual((await pair(x, 'b', 'a')).missing, []);
  await open(x, 'b'); await open(x, 'a');
  await write(x, 'a', 'a2', 'new'); await write(x, 'b', 'b2', 'hers');
  for (const who of ['a', 'b']) await reads(x, who, { a1: 'his first', b1: 'her first', a2: 'new', b2: 'hers' });
});

test('S1: a private collection under one name on each side stays private, gets a new key, and is on no listing', async () => {
  for (const order of [['a', 'b'], ['b', 'a']]) {
    const x = await home(), [first, second] = order;
    await add(x, 'b', 'pantry');
    await write(x, 'a', 'pa', 'his pantry', 'pantry'); await write(x, 'b', 'pb', 'her pantry', 'pantry');
    const old = held(x[first].s).raws.pantry.k1;
    await rekey(x, first);
    const { pantry } = (await ring(x, first)).keys, r2 = await roster2(x, first);
    assert.deepEqual([pantry.shared, pantry.all.k1], [undefined, old]);
    assert.match(pantry.newest, /^k-/);
    assert.deepEqual([names2(r2), r2.newest, r2.due], [{ [x.a.account]: ['weeks'], [x.b.account]: ['weeks'] }, { weeks: 'k1' }, ['weeks']], String(order));
    await open(x, second, only('weeks', 'pantry'));
    await rekey(x, second);
    const got = await pair(x, first, second);
    assert.deepEqual([got.missing, got.listed.map(l => l.name)], [[], ['weeks']]);
    for (const who of order) assert.deepEqual((await open(x, who, only('weeks', 'pantry'))).told.ownKeys, [], 'no notice about it');
    await reads(x, 'a', { pa: 'his pantry' }, 'pantry'); await reads(x, 'b', { pb: 'her pantry' }, 'pantry');
    const raws = await Promise.all(['a', 'b'].map(async who => Object.values((await ring(x, who)).keys.pantry.all)));
    assert.ok(!raws[0].some(r => raws[1].includes(r)), 'nobody got the other one\'s key');
  }
});

// A has a pantry of his own. B has another one, and gave it to C.
async function twoPantries() {
  const x = await home();
  await add(x, 'b', 'pantry');
  await person(x, 'c', {});
  await give(x, 'b', 'c', ['weeks', 'pantry']);
  await write(x, 'a', 'pa', 'his pantry', 'pantry'); await write(x, 'b', 'pb', 'hers', 'pantry'); await write(x, 'c', 'pc', 'and C\'s', 'pantry');
  house1(x);
  return x;
}
const everyoneIn = async (x, order, all) => {
  const [first, ...rest] = order;
  await rekey(x, first);
  for (const who of rest) { await open(x, who, all); await rekey(x, who); await pair(x, first, who); }
  for (const who of [...order, ...order]) await open(x, who, all);
};
test('S3: three members with two different k1: nobody loses a document, whoever starts', async () => {
  for (const order of [['a', 'b', 'c'], ['a', 'c', 'b'], ['b', 'a', 'c'], ['c', 'a', 'b']]) {
    const x = await twoPantries(), all = only('weeks', 'pantry'), raws = Object.fromEntries(['a', 'b', 'c'].map(w => [w, held(x[w].s).raws.pantry.k1]));
    assert.notEqual(raws.a, raws.b); assert.equal(raws.b, raws.c);
    await everyoneIn(x, order, all);
    await reads(x, 'a', { pa: 'his pantry' }, 'pantry');
    for (const who of ['b', 'c']) await reads(x, who, { pb: 'hers', pc: 'and C\'s' }, 'pantry');
    for (const who of ['a', 'b', 'c']) { await reads(x, who, { a1: 'his first', b1: 'her first' }); assert.ok(Object.values((await ring(x, who)).keys.pantry.all).includes(raws[who]), `${order} ${who}`); }
    const kids = new Set(['a', 'b', 'c'].map(w => x[w].s.seals.get('weeks').kid));
    assert.equal(kids.size, 1, 'and they agree on weeks');
  }
});
test('S3: the one whose key is another is told at the finish and at each unlock', async () => {
  const x = await twoPantries();
  await rekey(x, 'a');
  await open(x, 'c', only('weeks', 'pantry'));
  await rekey(x, 'c');
  const old = (await ring(x, 'c')).keys.pantry.all.k1, got = await pair(x, 'a', 'c', { open: only('weeks', 'pantry') });
  assert.deepEqual([got.missing, Object.keys(got.collections)], [['pantry'], ['weeks']]);
  const { pantry } = (await ring(x, 'c')).keys;
  assert.deepEqual([pantry.shared, pantry.all.k1], [undefined, old]);
  assert.match(pantry.newest, /^k-/);
  assert.equal(x.c.s.seals.get('pantry').kid, pantry.newest, 'the page goes on under her own new key');
  assert.deepEqual(names2(await roster2(x, 'c'))[x.c.account], ['weeks']);
  assert.deepEqual((await open(x, 'c', only('weeks', 'pantry'))).told.ownKeys, ['pantry']);
});

test('S4: a collection that A does not hold stays shared between the two others', async () => {
  const x = await home();
  await person(x, 'c', {});
  await add(x, 'b', 'meals');
  await give(x, 'b', 'c', ['weeks', 'meals']);
  await write(x, 'b', 'm1', 'soup', 'meals');
  await on(x.b.p, () => U.rotate(x.b.s, 'meals'));
  house1(x);
  await rekey(x, 'a');
  const r2 = await roster2(x, 'a');
  assert.deepEqual([r2.newest, sorted(r2.due)], [{ weeks: 'k1', meals: 'k1' }, ['meals', 'weeks']]);
  assert.deepEqual([names2(r2)[x.a.account], names2(r2)[x.c.account]], [['weeks'], ['meals', 'weeks']]);
  const all = only('weeks', 'meals');
  for (const who of ['b', 'c']) { await open(x, who, all); await rekey(x, who); await pair(x, 'a', who); }
  for (const who of ['b', 'c', 'b']) await open(x, who, all);
  await write(x, 'c', 'm2', 'bread', 'meals');
  await reads(x, 'c', { m1: 'soup' }, 'meals');
  await reads(x, 'b', { m1: 'soup' }, 'meals');
  assert.equal((await ring(x, 'c')).keys.meals.shared, true);
});
test('S4: a member with later keys only keeps her entry, and is told', async () => {
  const x = await home();
  await person(x, 'c', {});
  await add(x, 'b', 'meals');
  await give(x, 'b', 'c', ['weeks', 'meals']);
  await on(x.b.p, () => U.rotate(x.b.s, 'meals'));
  await open(x, 'c', only('weeks', 'meals'));
  for (const kind of ['wrap', 'grant']) await dropAt(x.ks, `${kind}/${x.c.account}/meals.k1`);
  await open(x, 'c', only('weeks', 'meals'));
  house1(x);
  await rekey(x, 'a'); await rekey(x, 'c');
  const got = await pair(x, 'a', 'c'), { meals } = (await ring(x, 'c')).keys;
  assert.deepEqual([got.missing, meals.newest, meals.shared], [['meals'], 'k2', true]);
});

test('S5: the one who gave a collection is on its listing after a rekey, and gets the next key', async () => {
  const x = await home();
  await add(x, 'b', 'meals');
  await write(x, 'b', 'm1', 'soup', 'meals');
  await on(x.b.p, () => U.share(x.b.s, x.a.account, { collections: ['meals'] }));
  assert.ok(!(await roster1(x)).members.find(m => m.account === x.b.account).collections.includes('meals'), 'v1 does not list her');
  await rekey(x, 'a');
  assert.deepEqual(names2(await roster2(x, 'a')), { [x.a.account]: ['meals', 'weeks'], [x.b.account]: ['meals', 'weeks'] });
  const all = only('weeks', 'meals');
  await open(x, 'b', all); await rekey(x, 'b');
  assert.deepEqual((await pair(x, 'a', 'b')).missing, []);
  for (const who of ['a', 'b']) await open(x, who, all);
  await write(x, 'a', 'm2', 'bread', 'meals');
  for (const who of ['a', 'b']) await reads(x, who, { m1: 'soup', m2: 'bread' }, 'meals');
});
test('S5: a grant whose tag is not from the pub on the roster lists nobody, and its key is not taken', async () => {
  const x = await home(), thief = await crypto.subtle.generateKey(EC, true, ['deriveBits']);
  await editRoster1(x, now => ({ members: now.members.map(m => (m.account === x.a.account ? { ...m, collections: [...m.collections, 'meals'] } : m)) }));
  await grant1(x, { ...thief, account: x.b.account }, 'a', 'meals', 'k1', b64(bytes(32)));
  assert.equal((await rekey(x, 'a')).inForce, 'new');
  assert.equal((await ring(x, 'a')).keys.meals, undefined);
  assert.deepEqual(names2(await roster2(x, 'a'))[x.b.account], ['weeks']);
});

test('S5: a grant that names the pub on the roster, with a tag that another key made, is not taken', async () => {
  const x = await home(), thief = await crypto.subtle.generateKey(EC, true, ['deriveBits']);
  await editRoster1(x, r => ({ members: r.members.map(m => ({ ...m, collections: ['weeks', 'meals'] })) }));
  const key = await grant1(x, { account: x.b.account, publicKey: held(x.b.s).publicKey, privateKey: thief.privateKey }, 'a', 'meals', 'k1', b64(bytes(32)));
  await rekey(x, 'a');
  assert.equal((await ring(x, 'a')).keys.meals, undefined);
  assert.deepEqual((await roster2(x, 'a')).newest, { weeks: 'k1' });
  assert.ok(!(key in await listDocs(x.ks)), 'and it is deleted');
});
test('S4: A is on no listing of a collection that the two others share and that he has no key of', async () => {
  const x = await home();
  await person(x, 'c', {});
  await add(x, 'b', 'meals');
  await give(x, 'b', 'c', ['weeks', 'meals']);
  house1(x);
  await editRoster1(x, r => ({ members: r.members.map(m => (m.account === x.a.account ? { ...m, collections: ['weeks', 'meals'] } : m)) }));
  await rekey(x, 'a');
  const r2 = await roster2(x, 'a');
  assert.deepEqual([names2(r2)[x.a.account], names2(r2)[x.c.account]], [['weeks'], ['meals', 'weeks']]);
  await open(x, 'a');
});
test('J5: a household that starts or changes while the kit is shown leaves the old keys in force', async () => {
  const solo = await home({ gives: null }), other = await open(solo, 'a', only('weeks', 'pantry')), again = async (x, fn) => rekey(x, 'a', { confirmKit: async () => { await fn(); return true; } });
  assert.ok(other);
  const first = await again(solo, () => give(solo, 'a', 'b', ['weeks']));
  assert.deepEqual([first.inForce, first.reason?.code], ['old', 'conflict']);
  const x = await home(), more = await again(x, () => on(x.a.p, () => U.share(x.a.s, x.b.account, { collections: ['pantry'] })));
  assert.deepEqual([more.inForce, more.reason?.code], ['old', 'conflict']);
  await person(x, 'c', {});
  const member = await again(x, () => give(x, 'a', 'c', ['weeks']));
  assert.deepEqual([member.inForce, member.reason?.code], ['old', 'conflict']);
  assert.equal((await again(x, () => on(x.b.p, () => U.rotate(x.b.s, 'weeks')))).inForce, 'new', 'a newer key is no change');
  await write(x, 'b', 'late', 'under k2');
  await open(x, 'a');
  await reads(x, 'a', { late: 'under k2' });
  assert.deepEqual([(await ring(x, 'a')).keys.weeks.newest, (await roster2(x, 'a')).newest.weeks], ['k1', 'k1'], 'a collected key is not the newest');
});
test('J5: a promise that is made while the kit is shown is a change', async () => {
  const x = await home({ group: true }), out = await rekey(x, 'a', { confirmKit: async () => { await give(x, 'a', 'b', ['weeks'], { everywhere: true }); return true; } });
  assert.deepEqual([out.inForce, out.reason?.code], ['old', 'conflict']);
});
test('J5: junk that a thief writes as a roster key does not stop the rekey of an account in no household', async () => {
  const x = await home({ gives: null });
  const out = await rekey(x, 'a', { confirmKit: async () => { await putAt(x.ks, `wrap/${x.a.account}/_roster.r1`, (await docAt(x.ks, `wrap/${x.a.account}/weeks.k1`)).body); return true; } });
  assert.equal(out.inForce, 'new');
});

test('J6: a stop at each write after the commit fails no unlock, and the next one ends the move', async () => {
  let writes = 0;
  for (let stop = 1; stop === 1 || stop <= writes; stop++) {
    const x = await home();
    house1(x);
    let n = 0, live = false;
    await intercepting((url, opts) => {
      if (is('person')(url, opts)) { live = true; return undefined; }
      return live && isWrite(url, opts) && ++n >= stop ? busy() : undefined;
    }, async () => assert.equal((await rekey(x, 'a')).inForce, 'new'));
    if (stop === 1) { const y = await home(); house1(y); let m = 0, on_ = false; await intercepting((url, opts) => { if (is('person')(url, opts)) on_ = true; else if (on_ && isWrite(url, opts)) m++; return undefined; }, () => rekey(y, 'a')); writes = m; assert.ok(m >= 6, `writes: ${m}`); }
    await open(x, 'a'); await open(x, 'a');
    const mine = await ring(x, 'a'), r2 = await roster2(x, 'a');
    assert.deepEqual([mine.roster.written, mine.roster.from, mine.todo, r2.newest, (await roster1(x)).replaced.gen], [true, undefined, [], { weeks: 'k1' }, mine.roster.gen], `stop ${stop}`);
    assert.deepEqual(await v1Left(x, 'a'), [], `stop ${stop}`);
    await reads(x, 'a', { a1: 'his first', b1: 'her first' });
  }
});
test('J6: a store that hides the v1 roster after the commit fails no unlock, and share says why', async () => {
  const x = await home();
  house1(x);
  const hide = (url, opts) => (is('roster', 'GET')(url, opts) && url.endsWith('/current') ? notFound() : undefined);
  let live = false;
  await intercepting((url, opts) => { live ||= is('person')(url, opts); return live ? hide(url, opts) : undefined; }, () => rekey(x, 'a'));
  await intercepting(hide, async () => { await open(x, 'a'); await reads(x, 'a', { b1: 'her first' }); await assert.rejects(on(x.a.p, () => U.share(x.a.s, x.b.account, { collections: ['weeks'] })), code('rollback')); });
  await open(x, 'a');
  assert.equal((await roster1(x)).replaced.account, x.a.account);
});
test('J8: both v1 members run rekey at once: one roster wins, and the other one is apart and pairs', async () => {
  const x = await home();
  house1(x);
  await rekey(x, 'a', { confirmKit: async () => { await rekey(x, 'b'); return true; } });
  const his = await ring(x, 'a'), hers = await ring(x, 'b');
  assert.deepEqual([his.roster.gen, his.roster.replaced.account], [null, x.b.account]);
  assert.equal(Object.keys(await listDocs(x.ks, `roster/${x.h.vault}/`)).length, 2, 'the old one and one new one');
  assert.ok(hers.roster.gen);
  assert.deepEqual((await pair(x, 'b', 'a')).missing, []);
  for (const who of ['a', 'b']) { await open(x, who); await reads(x, who, { a1: 'his first', b1: 'her first' }); }
});
test('J15: a grant that does not open, and a listing with no grant, do not stop a rekey', async () => {
  const x = await home();
  await editRoster1(x, now => ({ members: now.members.map(m => (m.account === x.a.account ? { ...m, collections: [...m.collections, 'meals'] } : m)) }));
  await putAt(x.ks, `grant/${x.a.account}/weeks.k7`, (await docAt(x.ks, `grant/${x.b.account}/weeks.k1`)).body);
  assert.equal((await rekey(x, 'a')).inForce, 'new');
  assert.deepEqual([names2(await roster2(x, 'a'))[x.a.account], await v1Left(x, 'a')], [['weeks'], []]);
  await on(x.a.p, async () => { await U.startPairing(x.a.s, { appUrl: 'https://app.example/', kind: 'member' }); });
});

test('gap 1: a v1 rotate that the mark did not stop: its key is collected at the next unlock, and no grant stays', async () => {
  const x = await home();
  house1(x);
  let n = 0;
  await on(x.b.p, () => intercepting(async (url, opts) => { if (is('kid')(url, opts) && ++n === 1) await rekey(x, 'a'); return undefined; }, () => U.rotate(x.b.s, 'weeks')));
  assert.deepEqual(Object.keys(await listDocs(x.ks, `grant/${x.a.account}/`)), [`grant/${x.a.account}/weeks.k2`]);
  await write(x, 'b', 'late', 'under k2');
  await putAt(x.ks, `grant/${x.a.account}/weeks.k8`, (await docAt(x.ks, `grant/${x.b.account}/weeks.k1`)).body);   // junk of the v1 form
  await putAt(x.ks, `grant/${x.a.account}/dinner.k1`, (await docAt(x.ks, `grant/${x.b.account}/weeks.k1`)).body);   // also under a name that he does not have
  await grant1(x, { ...held(x.b.s) }, 'a', 'weeks', 'k1', b64(bytes(32)));   // another raw key under a name that he has
  const old = (await ring(x, 'a')).keys.weeks.all.k1, unknown = await grant1(x, { ...held(x.b.s) }, 'a', 'meals', 'k1', b64(bytes(32)));
  await open(x, 'a');
  await reads(x, 'a', { late: 'under k2' });
  const { weeks, meals } = (await ring(x, 'a')).keys;
  assert.deepEqual([weeks.newest, weeks.shared, weeks.all.k1, Object.keys(weeks.all), meals], ['k1', true, old, ['k1', 'k2'], undefined]);
  assert.deepEqual(Object.keys(await listDocs(x.ks, `grant/${x.a.account}/`)), [unknown], 'one of a name that he does not have is left alone');
});

test('J16: on a replaced v1 roster grant, share and rotate of a shared collection are pair_needed and write nothing', async () => {
  const x = await home();
  await add(x, 'b', 'meals');
  await person(x, 'c', {});
  house1(x);
  await rekey(x, 'a');
  const s = await open(x, 'b', only('weeks', 'meals')), before = await listDocs(x.ks), cCode = await on(x.c.p, () => U.joinCode(x.c.s));
  assert.equal(s.told.notice, 'pair_needed');
  for (const call of [() => U.grant(s, cCode, { collections: ['weeks'] }), () => U.share(s, x.a.account, { collections: ['meals'] }), () => U.rotate(s, 'weeks')]) await assert.rejects(on(x.b.p, call), code('pair_needed'));
  assert.deepEqual(await listDocs(x.ks), before);
  assert.equal(await on(x.b.p, () => U.rotate(s, 'meals')), 'k2', 'a private one still rotates');
  assert.ok((await roster1(x)).replaced);
});
test('J16: a mark that names nobody, or this account while its keys are in force, does not count, and the next write takes it off', async () => {
  const x = await home();
  for (const who of ['nobody', 'b']) {
    await editRoster1(x, now => ({ replaced: { gen: 'g', account: x[who]?.account ?? who, pub: now.members[0].pub } }));
    const s = await open(x, 'b');
    assert.equal(s.told.notice, undefined);
    await on(x.b.p, async () => { await add(x, 'b', who === 'b' ? 'meals' : 'pantry'); await U.share(s, x.a.account, { collections: [who === 'b' ? 'meals' : 'weeks'] }); });
    if (who === 'b') assert.equal((await roster1(x)).replaced, undefined);
  }
  const old = x.b.s;   // his other phone replaces the keys, and this tab still has the old ones
  const p = x.b.p;
  x.b.p = phone(); await open(x, 'b');
  await intercepting((url, opts) => (opts.method === 'DELETE' ? busy() : undefined), () => rekey(x, 'b'));   // and its clean-up stops: her old wraps are still there
  x.b.p = p;
  const mark = (await roster1(x)).replaced;
  assert.equal(mark.account, x.b.account);
  await assert.rejects(on(p, () => U.share(old, x.a.account, { collections: ['meals'] })), code('keys_replaced'));
  assert.deepEqual((await roster1(x)).replaced, mark);
});
test('J16: on a replaced roster a grant changes no newest key: it is used as an older one, and no wrap is written', async () => {
  const x = await home(), raw = b64(bytes(32)), thief = { ...held(x.a.s) };
  house1(x);
  await rekey(x, 'a');
  await grant1(x, thief, 'b', 'weeks', 'k9', raw);
  await grant1(x, thief, 'b', 'meals', 'k1', raw);
  for (let i = 0; i < 2; i++) {
    const s = await open(x, 'b');
    assert.deepEqual([s.seals.get('weeks').kid, Object.keys(s.seals.get('weeks').older)], ['k1', ['k9']]);
  }
  const wraps = () => listDocs(x.ks, `wrap/${x.b.account}/`), before = await wraps();
  assert.deepEqual((await on(x.b.p, () => U.acceptGrants(x.b.s, { from: 'DSJ-0000-0000-0000-0000-0000-0000' }))).collections, {});
  assert.equal(x.b.s.seals.get('weeks').kid, 'k1');
  const empty = await open(x, 'b', {});
  await on(x.b.p, () => U.addCollections(empty, { collections: only('weeks') }));
  assert.deepEqual([empty.seals.get('weeks').kid, await wraps()], ['k1', before]);
  await assert.rejects(open(x, 'b', only('meals')), code('no_wrap'));   // a new name comes only from the others
  // And in her own rekey.
  await open(x, 'b');
  await rekey(x, 'b');
  const { weeks, meals } = (await ring(x, 'b')).keys;
  assert.deepEqual([weeks.newest, weeks.all.k9, weeks.shared, meals], ['k1', raw, true, undefined]);
});

test('J15: a group: every slot and the slot records go into the ring, and the member who pairs gets both apps', async () => {
  const x = await home({ group: true, everywhere: true });
  const pages = await open(x, 'a', {}, 'pages');
  await on(x.a.p, () => U.addCollections(pages, { collections: only('weeks') }));
  await open(x, 'a', only('weeks'), 'pages');   // the promise gives B the pages app
  house1(x);
  assert.equal((await rekey(x, 'a')).inForce, 'new');
  const mine = await ring(x, 'a');
  assert.deepEqual(['_slot.kitchen', '_slot.pages', 'kitchen_weeks', 'pages_weeks', 'kitchen_pantry'].map(n => mine.keys[n].shared), [true, true, true, true, undefined]);
  assert.deepEqual(mine.roster.shares, [], 'a promise of the older form is made again when she pairs');
  assert.deepEqual(names2(await roster2(x, 'a'))[x.b.account], ['kitchen_weeks', 'pages_weeks']);
  assert.deepEqual(await v1Left(x, 'a'), []);
  await rekey(x, 'b');   // she never opened the pages app
  const hers = await ring(x, 'b');
  assert.deepEqual([hers.keys.kitchen_weeks.shared, hers.keys.pages_weeks], [true, undefined], 'on a replaced roster a new name of the one who replaced it is not taken: he gives it again at the pairing');
  assert.deepEqual((await pair(x, 'a', 'b', { everywhere: true })).missing, []);
  assert.equal((await ring(x, 'b')).keys['_slot.pages'].vault, mine.keys['_slot.pages'].vault);
  for (const slot of ['kitchen', 'pages']) for (const who of ['a', 'b', 'a', 'b']) assert.ok((await open(x, who, only('weeks'), slot)).seals.has('weeks'), `${who} ${slot}`);
  await open(x, 'a'); await open(x, 'b');
  await reads(x, 'b', { a1: 'his first', b1: 'her first' });
});
test('J15: a group: a slot that A keeps for himself loses nothing and is on no listing', async () => {
  const x = await home({ group: true });
  const pages = await open(x, 'a', {}, 'pages');
  await on(x.a.p, () => U.addCollections(pages, { collections: only('weeks') }));
  await open(x, 'a', only('weeks', 'pantry'));
  await rekey(x, 'a');
  const mine = await ring(x, 'a');
  assert.deepEqual([mine.keys['_slot.pages'].shared, mine.keys.pages_weeks.shared, mine.keys['_slot.kitchen'].shared], [undefined, undefined, true]);
  assert.deepEqual(names2(await roster2(x, 'a'))[x.a.account], ['kitchen_weeks']);
});

// --- A split leaves the documents where both can read them, and a granter gets the next key once (R77) ---
const statusOf = (x, who) => on(x[who].p, () => U.rekeyStatus(x[who].s)), keyOf = async (x, col, id) => (await api('GET', `/ns/${x.ns}/docs/${col}/${col}/${id}`)).body.sealed.kid;
// Three v2 accounts. B made `meals` and shares it with C. A does not have it.
async function threeWithMeals() {
  const x = await both2(), all = only('weeks', 'meals');
  __test.format = 2;
  try { await person(x, 'c', {}); } finally { __test.format = 1; }
  await add(x, 'b', 'meals');
  await pair(x, 'b', 'c', { collections: ['weeks', 'meals'] });
  await open(x, 'b', all); await open(x, 'c', all);
  await write(x, 'b', 'mb', 'by B', 'meals'); await write(x, 'c', 'mc', 'by C', 'meals');
  return { ...x, all };
}
test('R77, R78: a shared collection that a thief took off the old roster: both keep every document after they paired again, also after a later rekey', async () => {
  const x = await threeWithMeals(), r1 = (await ring(x, 'a')).roster, ks = held(x.a.s).ring.ks, now = await readRoster(ks, r1), { meals: _, ...newest } = now.newest, kid = await keyOf(x, 'meals', 'mb');
  await writeRoster(ks, r1, { ...now, n: now.n + 1, newest, due: [], members: now.members.map(m => ({ ...m, collections: m.collections.filter(n => n !== 'meals') })) }, now.version);
  await rekey(x, 'a');
  for (const who of ['b', 'c']) { await pair(x, 'a', who); await open(x, who, x.all); }
  for (const who of ['b', 'c']) {
    await open(x, who, x.all);
    await reads(x, who, { mb: 'by B', mc: 'by C' }, 'meals');
    const { meals } = (await ring(x, who)).keys;
    assert.deepEqual([meals.split, meals.shared, meals.newest === kid], [[kid], undefined, false]);
    const { left, kept } = await statusOf(x, who);
    assert.deepEqual([left, kept], [0, 2], 'they are no work that is left, and the page can say it');
  }
  assert.deepEqual([await keyOf(x, 'meals', 'mb'), await keyOf(x, 'meals', 'mc')], [kid, kid]);
  // For good: B writes, runs rekey, and rotates. What she wrote since the split is sealed again, and what the others can read is not.
  await write(x, 'b', 'new', 'hers alone', 'meals');
  for (const again of [() => rekey(x, 'b'), () => on(x.b.p, () => U.rotate(x.b.s, 'meals'))]) {
    await again(); await open(x, 'b', x.all);
    const { meals } = (await ring(x, 'b')).keys, { left, kept } = await statusOf(x, 'b');
    assert.deepEqual([meals.split, await keyOf(x, 'meals', 'new'), left, kept], [[kid], meals.newest, 0, 2]);
  }
  assert.deepEqual([await keyOf(x, 'meals', 'mb'), await keyOf(x, 'meals', 'mc')], [kid, kid]);
  assert.equal(await read(x, 'b', 'new', 'meals'), 'hers alone');
  for (const who of ['b', 'c']) await reads(x, who, { mb: 'by B', mc: 'by C' }, 'meals');
});
test('R79: a member who is not listed for a shared collection runs rekey again: the others keep every document', async () => {
  const x = await twoPantries(), all = only('weeks', 'pantry');
  await everyoneIn(x, ['a', 'b', 'c'], all);
  const was = (await ring(x, 'b')).keys.pantry;
  assert.ok(was.shared && !names2(await roster2(x, 'b'))[x.b.account].includes('pantry'));
  await rekey(x, 'b'); await open(x, 'b', all);
  const { pantry } = (await ring(x, 'b')).keys;
  assert.deepEqual([pantry.shared, sorted(pantry.split ?? [])], [undefined, sorted(Object.keys(was.all))]);
  for (const who of ['b', 'c']) await reads(x, who, { pb: 'hers', pc: 'and C\'s' }, 'pantry');
});
test('R79: a second rekey while the account is apart keeps the shared keys, and all is there when she has paired', async () => {
  const x = await threeWithMeals(), kid = await keyOf(x, 'meals', 'mb');
  await rekey(x, 'a');
  for (let i = 0; i < 2; i++) { await open(x, 'c', x.all); await rekey(x, 'c'); }
  await open(x, 'c', x.all);
  const { roster, keys: { meals } } = await ring(x, 'c');
  assert.deepEqual([roster.gen, meals.shared, meals.newest, meals.split], [null, true, kid, undefined]);
  await write(x, 'c', 'm3', 'apart, by C', 'meals'); await write(x, 'b', 'm4', 'meanwhile, by B', 'meals');
  const docs = { mb: 'by B', mc: 'by C', m3: 'apart, by C', m4: 'meanwhile, by B' };
  for (const who of ['b', 'c']) await reads(x, who, docs, 'meals');
  for (const who of ['c', 'b']) { await open(x, who, x.all); await pair(x, 'a', who); }
  for (const who of ['b', 'c', 'b']) await open(x, who, x.all);
  for (const who of ['b', 'c']) await reads(x, who, docs, 'meals');
});
test('R79: a planted mark on a private collection that no roster names keeps nothing under the old key', async () => {
  const x = await both2();
  await write(x, 'a', 'p1', 'his', 'pantry');
  assert.ok(!('pantry' in (await roster2(x, 'a')).newest));
  await editRing(x, 'a', d => { d.keys.pantry.shared = true; return d; });
  const was = (await ring(x, 'a')).keys.pantry.newest;
  await rekey(x, 'a'); await open(x, 'a', only('weeks', 'pantry'));
  const { pantry } = (await ring(x, 'a')).keys, { left, kept } = await statusOf(x, 'a');
  assert.deepEqual([pantry.newest === was, pantry.shared, pantry.split, left, kept, await keyOf(x, 'pantry', 'p1')], [false, undefined, undefined, 0, 0, pantry.newest]);
});
// A limit (R80). A thief with the roster key takes `meals` off the roster, and one of the two who share it runs rekey: a mark that no roster names is private.
async function stripped(me, you) {
  const x = await threeWithMeals(), r1 = (await ring(x, me)).roster, ks = held(x[me].s).ring.ks, now = await readRoster(ks, r1), { meals: _, ...newest } = now.newest;
  await writeRoster(ks, r1, { ...now, n: now.n + 1, newest, members: now.members.map(m => ({ ...m, collections: m.collections.filter(n => n !== 'meals') })) }, now.version);
  await rekey(x, me); await open(x, me, x.all);
  for (const id of ['mb', 'mc']) await assert.rejects(read(x, you, id, 'meals'), { code: 'seal_failed' });
  await reads(x, me, { mb: 'by B', mc: 'by C' }, 'meals');   // nothing is gone: they are under the new key of `me`
  await open(x, you, x.all);
  return x;
}
for (const [me, you] of [['b', 'c'], ['c', 'b']]) test(`R80: a name that a thief took off the roster, and then ${me} runs rekey: ${you} cannot read, and gets all back when the approval gives the collection`, async () => {
  const x = await stripped(me, you);
  await pair(x, me, you, { collections: ['weeks', 'meals'] }); await pair(x, me, 'a');
  for (const who of [you, me, you]) await open(x, who, x.all);
  await write(x, 'b', 'n1', 'next, by B', 'meals'); await write(x, 'c', 'n2', 'next, by C', 'meals');
  for (const who of ['b', 'c']) await reads(x, who, { mb: 'by B', mc: 'by C', n1: 'next, by B', n2: 'next, by C' }, 'meals');
});
test('R80: when the approval did not give it, a later share does not bring it back, and ownKeys tells', async () => {
  const x = await stripped('b', 'c');
  await pair(x, 'b', 'c');
  await on(x.b.p, () => U.share(x.b.s, x.c.account, { collections: ['meals'] }));
  assert.deepEqual((await open(x, 'c', x.all)).told.ownKeys, ['meals']);
  await assert.rejects(read(x, 'c', 'mb', 'meals'), { code: 'seal_failed' });
});
test('R77: `split` stays when the collection is shared later, and goes along in moveKeys', async () => {
  const x = await both2();
  await editRing(x, 'a', d => { d.keys.pantry.split = ['k0']; return d; });
  await on(x.a.p, () => U.share(x.a.s, x.b.account, { collections: ['pantry'] }));
  const { pantry } = (await ring(x, 'a')).keys;
  assert.deepEqual([pantry.split, pantry.shared], [['k0'], true]);
  const y = await alone2();
  await editRing(y, 'a', d => { d.keys.pantry.split = ['k0']; return d; });
  await move(y);
  assert.deepEqual((await ring(y, 'a', await inGroup(y))).keys.kitchen_pantry.split, ['k0']);
});
test('R78: a document that another member writes under an old key while it is sealed again stays under that key', async () => {
  const x = await alone2({ rekeyed: false }), { newest } = (await ring(x, 'a')).keys.weeks, raw = b64(bytes(32));
  await editRing(x, 'a', d => { d.keys.weeks.split = ['k-old']; d.keys.weeks.all['k-old'] = raw; return d; });
  const seal = { key: await crypto.subtle.importKey('raw', fromBase64(raw), 'AES-GCM', false, ['encrypt', 'decrypt']), kid: 'k-old', vault: held(x.a.s).vault, clear: [], writer: 'other' };
  let done;
  await intercepting(async (url, opts) => {   // just before the clean-up seals the document again
    if (opts.method === 'PUT' && url.endsWith('/docs/weeks/weeks/a1') && !done) { done = true; await api('PUT', `/ns/${x.ns}/docs/weeks/weeks/a1`, await sealBody(seal, 'weeks', 'weeks/a1', 2, [], { text: 'by another' }), { 'If-Version': '1' }); }
    return undefined;
  }, () => rekey(x, 'a'));
  assert.ok(done); assert.notEqual((await ring(x, 'a')).keys.weeks.newest, newest);
  assert.equal(await keyOf(x, 'weeks', 'a1'), 'k-old');
  assert.equal(await read(x, 'a', 'a1'), 'by another');
});
test('R78: a k<n> that a split entry gets later is on its list, and a key of its own is not', async () => {
  const x = await alone2({ rekeyed: false }), raw = b64(bytes(32));
  await editRing(x, 'a', d => { d.keys.weeks.split = ['k0']; return d; });
  const me = held(x.a.s), old = { ks: me.ring.ks, account: me.account, v2: me.v2 };
  await rekey(x, 'a', { confirmKit: async () => { await changeRing(old.ks, old.account, old.v2, d => { d.keys.weeks.all.k5 = raw; d.keys.weeks.all['k-own'] = b64(bytes(32)); return d; }); return true; } });
  const { weeks } = (await ring(x, 'a')).keys;
  assert.deepEqual([weeks.split, 'k5' in weeks.all, 'k-own' in weeks.all], [['k0', 'k5'], true, true]);
});
// B gives C `meals`, and A takes the household over. `order` pairs again with A.
async function granterHome(order) {
  const x = await home(), all = only('weeks', 'meals');
  await person(x, 'c', {});
  await add(x, 'b', 'meals');
  await give(x, 'b', 'c', ['weeks', 'meals']);
  await write(x, 'b', 'm1', 'soup', 'meals');
  house1(x);
  await rekey(x, 'a');
  for (const who of order) { await open(x, who, all); await rekey(x, who); if (who === 'c') x.gave = (await ring(x, 'c')).keys.meals.gave; await pair(x, 'a', who); }
  return { ...x, all };
}
test('R77: who gave a collection gets its next key once, and the record goes off when that change lands', async () => {
  const x = await granterHome(['c', 'b']);
  assert.deepEqual(x.gave, [x.b.account]);
  assert.ok(!names2(await roster2(x, 'c'))[x.b.account].includes('meals'));
  await open(x, 'c', x.all); await open(x, 'b', x.all);
  const r = await roster2(x, 'c'), { meals } = (await ring(x, 'c')).keys;
  assert.deepEqual([names2(r)[x.b.account], r.due.includes('meals'), meals.gave], [['meals', 'weeks'], false, undefined]);
  assert.deepEqual([x.b.s.seals.get('meals').kid, x.b.s.told.ownKeys], [r.newest.meals, []]);
  await reads(x, 'b', { m1: 'soup' }, 'meals');
  // It is no standing right: a record that is still there does nothing in a plain rotate.
  const ks = held(x.a.s).ring.ks, r2 = (await ring(x, 'a')).roster;
  await writeRoster(ks, r2, { ...r, n: r.n + 1, members: r.members.map(m => (m.account === x.b.account ? { ...m, collections: ['weeks'] } : m)) }, r.version);
  let n = 0;
  await on(x.c.p, () => intercepting(async (url, opts) => { if (is('roster', 'GET')(url, opts) && ++n === 1) await editRing(x, 'c', d => { d.keys.meals.gave = [x.b.account]; return d; }); return undefined; }, () => U.rotate(x.c.s, 'meals')));
  assert.deepEqual(names2(await roster2(x, 'c'))[x.b.account], ['weeks']);
});
// B is on the listing of `meals` when A approves her, and the person leaves it out.
async function leftOut() {
  const x = await granterHome(['c']), ks = held(x.a.s).ring.ks, r2 = (await ring(x, 'a')).roster, r = await roster2(x, 'a');
  await writeRoster(ks, r2, { ...r, n: r.n + 1, members: r.members.map(m => (m.account === x.b.account ? { ...m, collections: ['weeks', 'meals'] } : m)) }, r.version);
  await open(x, 'b', x.all); await rekey(x, 'b');
  const got = await pair(x, 'a', 'b', { keep: ['weeks'] });
  assert.deepEqual(sorted(got.listed.map(l => l.name)), ['meals', 'weeks']);
  return x;
}
const entryIn = async (x, who, of) => (await roster2(x, who)).members.find(m => m.account === x[of].account);
test('R78: a name that the person left out stays out when the shared keys change, also after she pairs once more', async () => {
  const x = await leftOut();
  assert.deepEqual((await entryIn(x, 'a', 'b')).out, ['meals']);
  await pair(x, 'a', 'b');   // the page shows only `weeks` now
  assert.deepEqual((await entryIn(x, 'a', 'b')).out, ['meals']);
  assert.deepEqual((await ring(x, 'c')).keys.meals.gave, [x.b.account]);
  await open(x, 'c', x.all);
  const r = await roster2(x, 'a');
  assert.deepEqual([r.due.includes('meals'), (await entryIn(x, 'a', 'b')).collections], [false, ['weeks']]);
  assert.ok(!(await v1Left(x, 'b')).includes(`grant/${x.b.account}/meals.${r.newest.meals}`));
  // Shared again later: it comes off.
  await on(x.c.p, () => U.share(x.c.s, x.b.account, { collections: ['meals'] }));
  const { out, collections } = await entryIn(x, 'a', 'b');
  assert.deepEqual([out, sorted(collections)], [undefined, ['meals', 'weeks']]);
  await open(x, 'b', x.all);
  await reads(x, 'b', { m1: 'soup' }, 'meals');
});
test('R78: a second rekey before the shared keys change does not give back what the person left out', async () => {
  const x = await leftOut();
  await rekey(x, 'a');
  assert.deepEqual((await entryIn(x, 'a', 'b')).out, ['meals']);
  await open(x, 'b', x.all);
  assert.deepEqual((await pair(x, 'a', 'b', { keep: [], collections: ['weeks'] })).listed.map(l => l.name), ['weeks']);
  await open(x, 'c', x.all); await pair(x, 'a', 'c');
  for (const who of ['c', 'a', 'c']) await open(x, who, who === 'a' ? only('weeks') : x.all);
  const r = await roster2(x, 'a'), b = await entryIn(x, 'a', 'b');
  assert.deepEqual([r.due, b.collections, b.out], [[], ['weeks'], ['meals']]);
  // The next approval adds what is left out now, and takes off what is chosen now.
  await add(x, 'a', 'pantry');
  await pair(x, 'a', 'b', { keep: [], collections: ['pantry'] });
  assert.deepEqual(sorted((await entryIn(x, 'a', 'b')).out), ['meals', 'weeks']);
  await pair(x, 'a', 'b', { collections: ['weeks'] });
  assert.deepEqual((await entryIn(x, 'a', 'b')).out, ['meals']);
});
test('R77: when a phone that does not know who gave it makes the change, she is told, the record goes off, and a share heals it', async () => {
  const x = await home(), all = only('weeks', 'meals');
  await person(x, 'c', {}); await person(x, 'd', {});
  await add(x, 'b', 'meals');
  await give(x, 'b', 'c', ['weeks', 'meals']); await give(x, 'c', 'd', ['weeks', 'meals']);
  await write(x, 'b', 'm1', 'soup', 'meals');
  house1(x);
  await rekey(x, 'a');
  for (const who of ['c', 'b', 'd']) { await open(x, who, all); await rekey(x, who); await pair(x, 'a', who); }
  await open(x, 'd', all);   // D got it from C, so only C is in his record
  const r = await roster2(x, 'd');
  assert.deepEqual([r.due.includes('meals'), names2(r)[x.b.account].includes('meals')], [false, false]);
  await open(x, 'c', all);
  assert.equal((await ring(x, 'c')).keys.meals.gave, undefined);
  assert.deepEqual((await open(x, 'b', all)).told.ownKeys, ['meals']);
  await on(x.c.p, () => U.share(x.c.s, x.b.account, { collections: ['meals'] }));
  await open(x, 'b', all);
  await reads(x, 'b', { m1: 'soup' }, 'meals');
});
test('S1: a grant of another key for a collection that A has says nothing of who shares it', async () => {
  const x = await home();   // B holds the roster key, and can list A for his own pantry
  await editRoster1(x, now => ({ members: now.members.map(m => (m.account === x.a.account ? { ...m, collections: [...new Set([...m.collections, 'pantry'])] } : m)) }));
  await grant1(x, held(x.b.s), 'a', 'pantry', 'k9', b64(bytes(32)));
  await grant1(x, held(x.b.s), 'b', 'pantry', 'k1', b64(bytes(32)));   // nor does one to a member who is not listed for it
  await rekey(x, 'a');
  const { pantry } = (await ring(x, 'a')).keys;
  assert.deepEqual([pantry.shared, pantry.gave, /^k-/.test(pantry.newest), 'k9' in pantry.all], [undefined, undefined, true, true]);
});
test('S1: a grant of a collection that no listing names for A gives him the key, and it is private', async () => {
  const x = await home(), raw = b64(bytes(32));
  await grant1(x, held(x.b.s), 'a', 'meals', 'k1', raw);
  await rekey(x, 'a');
  const { meals } = (await ring(x, 'a')).keys;
  assert.deepEqual([meals.shared, meals.all.k1, /^k-/.test(meals.newest)], [undefined, raw, true]);
  assert.deepEqual((await roster2(x, 'a')).newest, { weeks: 'k1' });
});

// --- No raw key that a ring holds may ever be lost (R76) ---
// A v2 household from a v1 one, where B's ring has another raw key under k1 than A has.
async function clashing() {
  const x = await home({ his: ['weeks', 'pantry'] });
  house1(x);
  await rekey(x, 'a'); await rekey(x, 'b');
  const raw = b64(bytes(32));
  await editRing(x, 'b', d => { d.keys.weeks = { ...d.keys.weeks, all: { k1: raw } }; return d; });
  await open(x, 'b');
  await write(x, 'b', 'own', 'under her k1');
  return { ...x, raw };
}
const kept = async (x, why) => {
  const { weeks } = (await ring(x, 'b')).keys;
  assert.ok(Object.entries(weeks.all).some(([kid, raw]) => kid === 'k1' && raw === x.raw), `${why}: her raw key is in her ring`);
  return weeks;
};
test('R76: no raw key of a ring is lost: at the finish', async () => {
  const x = await clashing(), got = await pair(x, 'a', 'b', { open: only('weeks') }), weeks = await kept(x, 'finish');
  assert.deepEqual([got.missing, weeks.shared], [['weeks'], undefined]);
  await reads(x, 'b', { own: 'under her k1' });
  await open(x, 'b'); await kept(x, 'later');
  await reads(x, 'b', { own: 'under her k1' });
});
for (const path of ['unlock', 'addCollections', 'open tab', 'move']) test(`R76: no raw key of a ring is lost: ${path}`, async () => {
  const x = await home();
  house1(x);
  await rekey(x, 'a'); await rekey(x, 'b'); await pair(x, 'a', 'b', { open: only('weeks') });
  for (const who of ['a', 'b']) await open(x, who);
  // Both are v2 now. The roster names k1 again, B's ring has another raw key there, and the grant has A's.
  const him = held(x.a.s), raw = x.raw = b64(bytes(32)), rosterKey = (await ring(x, 'a')).roster, name = `grant/${x.b.account}/weeks.k1`;
  const his = (await ring(x, 'a')).keys.weeks.all.k1, now = await roster2(x, 'a');
  await editRing(x, 'b', d => { d.keys.weeks = { ...d.keys.weeks, newest: 'k1', all: { k1: raw } }; return d; });
  const setRoster = async change => { const { writeRoster } = await import('../household.js'), r = await readRoster(him.ring.ks, rosterKey); await writeRoster(him.ring.ks, rosterKey, { ...r, n: r.n + 1, ...change(r) }, r.version); };
  const back = await grantSeal(rosterKey, him.privateKey, held(x.b.s).publicKey, { account: x.b.account, collection: 'weeks', kid: 'k1', from: await pubText(him.publicKey), to: await pubText(held(x.b.s).publicKey) });
  const plant = async () => { const v = (await api('GET', `/ns/${x.ks}/docs/keyring?${new URLSearchParams({ prefix: name, since: '0' })}`)).items.find(i => i.key === name)?.version ?? 0; await putAt(x.ks, name, await sealBody(back, 'keyring', name, v + 1, [], { v: 2, collection: 'weeks', kid: 'k1', raw: his, vault: rosterKey.vault }), v); };
  for (const k of Object.keys(await listDocs(x.ks, `grant/${x.b.account}/weeks.`))) await dropAt(x.ks, k);
  await setRoster(r => ({ newest: { ...r.newest, weeks: 'k1' } }));
  assert.ok(now.newest.weeks);
  if (path === 'open tab') {
    const s = await open(x, 'b');
    await write(x, 'b', 'own', 'under her k1');
    await plant();
    await later(6 * 60000, () => write(x, 'b', 'own2', 'also'));
    assert.equal(s.seals.get('weeks').kid, 'k1', 'a check that writes no ring makes no key: it would be nowhere else');
    assert.deepEqual((await kept(x, path)).all, { k1: raw });
  } else if (path === 'move') {
    await open(x, 'b'); await write(x, 'b', 'own', 'under her k1');
    let live = false;
    await intercepting(async (url, opts) => { if (is('person')(url, opts)) live = true; else if (live && is('roster', 'GET')(url, opts)) { live = false; await plant(); } return undefined; }, () => rekey(x, 'b'));
    await kept(x, path);
    assert.ok(!names2(await roster2(x, 'b'))[x.b.account].includes('weeks'), 'nor does the new roster say that she shares it');
  } else {
    await open(x, 'b'); await write(x, 'b', 'own', 'under her k1');
    await plant();
    if (path === 'unlock') { const s = await open(x, 'b'); assert.deepEqual(s.told.ownKeys, ['weeks']); } else { const s = await intercepting((url, opts) => (is('grant', 'GET')(url, opts) ? notFound() : undefined), () => open(x, 'b', {})); await on(x.b.p, () => U.addCollections(s, { collections: only('weeks') })); }
    const weeks = await kept(x, path);
    assert.deepEqual([weeks.shared, /^k-/.test(weeks.newest)], [undefined, true]);
    if (path === 'unlock') assert.ok(!names2(await roster2(x, 'b'))[x.b.account].includes('weeks'), 'off her own listing');
  }
  await open(x, 'b');
  await reads(x, 'b', { own: 'under her k1' });
});

// --- J17: moveKeys of a v2 account ---
async function alone2({ rekeyed = true } = {}) {
  const x = { ns: await fresh(), other: null };
  x.ks = x.ns;
  if (rekeyed) { await person(x, 'a', only('weeks', 'pantry')); await write(x, 'a', 'a1', 'before'); await rekey(x, 'a'); } else { __test.format = 2; try { await person(x, 'a', only('weeks', 'pantry')); } finally { __test.format = 1; } await write(x, 'a', 'a1', 'before'); }
  x.to = await keysSpace();
  return x;
}
const move = async (x, s = x.a.s, slot = 'kitchen') => { const store = await tab(x.to); return on(x.a.p, () => U.moveKeys(s, { keys: { store, slot }, ui: askFor(x.a.kit) })); };
const inGroup = async (x, collections = only('weeks'), more = {}) => { const s = await tab(x.ns), store = await tab(x.to); const told = await on(x.a.p, async () => { const r = await U.unlock(s, { collections, ui: askFor(x.a.kit), account: x.a.account, accept: [], keys: { store, slot: 'kitchen' }, ...more }); await finishing(); return r; }); return Object.assign(s, { told }); };
test('J17: moveKeys of a v2 account: the ring under qualified names, the same keys, and nothing written in the app space', async () => {
  for (const rekeyed of [false, true]) {
    const x = await alone2({ rekeyed }), was = await ring(x, 'a'), me = held(x.a.s), before = await listDocs(x.ns), dev = [{ id: 'A'.repeat(22), label: 'Pixel', at: 1 }];
    await editRing(x, 'a', d => ({ ...d, devices: dev, pack: '2026-01-01T00:00:00.000Z' }));
    const after = await listDocs(x.ns);
    assert.deepEqual(sorted((await move(x)).moved), ['pantry', 'weeks']);
    assert.deepEqual(await listDocs(x.ns), after);
    assert.deepEqual(sorted(Object.keys(await listDocs(x.to))), [`person/${x.a.account}/self`, `ring/${x.a.account}/${me.v2.gen}`]);
    const s = await inGroup(x), now = await ring(x, 'a', s);
    assert.deepEqual([now.keys.kitchen_weeks, now.keys.kitchen_pantry], [was.keys.weeks, was.keys.pantry]);
    assert.deepEqual([held(s).v2.root, held(s).v2.gen, now.keys['_slot.kitchen'].vault, now.past.length, now.todo, now.pack], [me.v2.root, me.v2.gen, me.vault, was.past.length, [], null]);
    assert.deepEqual(now.devices, [{ id: dev[0].id, label: 'Pixel', joined: false }]);
    assert.equal(now.sk.length, 1);
    assert.equal((await on(x.a.p, () => U.showKit(s))).secretKey, x.a.kit.secretKey);
    assert.equal(await read(x, 'a', 'a1', 'weeks', s), 'before');
    await move(x);   // again: nothing changes
    assert.deepEqual(await ring(x, 'a', s), now);
    await write(x, 'a', 'still', 'the old keyring works');
    assert.ok(Object.keys(before).every(k => k in after));
  }
});
test('J17: a stop at each write of moveKeys leaves no account there, and the next run ends it', async () => {
  for (const part of ['ring', 'person']) {
    const x = await alone2();
    await intercepting((url, opts) => (is(part)(url, opts) && url.includes(x.to) ? busy() : undefined), () => assert.rejects(move(x), e => e.status === 503));
    await assert.rejects(inGroup(x), code('no_account'));
    await on(x.a.p, () => U.addCollections(x.a.s, { collections: only('meals') }));
    await on(x.a.p, () => U.rotate(x.a.s, 'weeks'));
    const newest = x.a.s.seals.get('weeks').kid;
    assert.deepEqual(sorted((await move(x)).moved), ['meals', 'pantry', 'weeks']);
    const s = await inGroup(x, only('weeks', 'meals'));
    assert.deepEqual([s.seals.get('weeks').kid, await read(x, 'a', 'a1', 'weeks', s)], [newest, 'before']);
    assert.equal((await on(x.a.p, () => U.showKit(s))).secretKey, x.a.kit.secretKey, 'the ring names the copy that landed');
  }
});
test('J17: a second run after the move takes a key that the app space has since as an older one', async () => {
  const x = await alone2();
  await move(x);
  const s = await inGroup(x), newest = s.seals.get('weeks').kid;
  await on(x.a.p, () => U.rotate(x.a.s, 'weeks'));
  const late = x.a.s.seals.get('weeks').kid;
  await write(x, 'a', 'late', 'in the old tab');
  await move(x);
  const t = await inGroup(x);
  assert.equal(t.seals.get('weeks').kid, newest);
  assert.ok(late in (await ring(x, 'a', t)).keys.kitchen_weeks.all);
  assert.equal(await read(x, 'a', 'late', 'weeks', t), 'in the old tab');
});
const hidesCopy = x => (url, opts) => (is('person', 'GET')(url, opts) && url.includes(x.to) ? notFound() : undefined);
test('J17: a store that hides the moved person copy from a phone that has seen it is a rollback, and nothing is written', async () => {
  const x = await alone2();
  await move(x);
  const before = await listDocs(x.to);
  await intercepting(hidesCopy(x), () => assert.rejects(move(x), code('rollback')));
  assert.deepEqual(await listDocs(x.to), before);
});
// Phone two has the app-space keys and has never seen the keys space. New documents must not go back under a key that was rotated away.
test('J17: a second run on another phone does not move the newest key back, when the copy is hidden or the first run ends beside it', async () => {
  for (const beside of [false, true]) {
    const x = await alone2(), one = x.a.p, first = x.a.s, two = phone();
    let next, n = 0;
    const moveAndRotate = async () => { x.a.p = one; await move(x, first); const s = await inGroup(x); next = await on(one, () => U.rotate(s, 'weeks')); x.a.p = two; };
    if (!beside) await moveAndRotate();
    x.a.p = two;
    const s = await open(x, 'a');
    if (beside) await intercepting(async (url, opts) => { if (is('ring', 'GET')(url, opts) && url.includes(x.to) && ++n === 1) await moveAndRotate(); return undefined; }, () => move(x, s));
    else await intercepting(hidesCopy(x), () => assert.rejects(move(x, s)));
    assert.ok(next, 'the rotate ran');
    const t = await inGroup(x);
    assert.equal(t.seals.get('weeks').kid, next, beside ? 'beside' : 'hidden');
    assert.equal(await read(x, 'a', 'a1', 'weeks', t), 'before');
  }
});
test('J17: a ring in the keys space with another key under this name is refused, and nothing is written', async () => {
  const x = await alone2();
  await intercepting((url, opts) => (is('person')(url, opts) && url.includes(x.to) ? busy() : undefined), () => assert.rejects(move(x)));
  const me = held(x.a.s), there = { ...me, ring: { ks: await tab(x.to) } };
  await changeRing(there.ring.ks, me.account, me.v2, d => { d.keys.kitchen_weeks.all.k1 = b64(bytes(32)); return d; });
  const before = await listDocs(x.to);
  await assert.rejects(move(x), code('seal_failed'));
  assert.deepEqual(await listDocs(x.to), before);
});
test('J17: an account in a household, or apart, does not move, and no secret is asked', async () => {
  const x = await home(), never = { askSecret: async () => { throw new Error('asked'); } };
  house1(x);
  await rekey(x, 'a'); await rekey(x, 'b');
  for (const who of ['a', 'b']) { const store = await tab(await keysSpace()); await assert.rejects(on(x[who].p, () => U.moveKeys(x[who].s, { keys: { store, slot: 'kitchen' }, ui: never })), code('bad_input')); }
});
test('J17: after a later rekey the app-space keyring with its ring is collected, then deleted', async () => {
  const x = await alone2();
  await move(x);
  await on(x.a.p, () => U.rotate(x.a.s, 'weeks'));   // the old tab goes on in the app space
  await on(x.a.p, () => U.addCollections(x.a.s, { collections: only('meals') }));
  await write(x, 'a', 'late', 'in the old tab'); await write(x, 'a', 'm', 'soup', 'meals');
  const s = await inGroup(x);
  assert.ok(Object.keys(await listDocs(x.ns)).length, 'a plain unlock deletes nothing');
  await rekey(x, 'a', { s });
  const t = await inGroup(x, only('weeks', 'meals'));
  assert.deepEqual([await read(x, 'a', 'late', 'weeks', t), await read(x, 'a', 'm', 'meals', t)], ['in the old tab', 'soup']);
  assert.deepEqual(await listDocs(x.ns), {});
});
test('J17: what an earlier rekey left in `todo` stays behind, and no new seal is deleted by it', async () => {
  const x = await alone2(), own = `seal/${x.a.account}/${'B'.repeat(22)}`;
  await editRing(x, 'a', d => ({ ...d, todo: [{ key: own, version: 1 }] }));
  await intercepting((url, opts) => (opts.method === 'DELETE' ? busy() : undefined), () => move(x));
  await putAt(x.to, own, (await docAt(x.to, `person/${x.a.account}/self`)).body);
  await inGroup(x);
  assert.ok(own in await listDocs(x.to));
});
test('J17: a household that starts after the move has its listing, promise and notices right', async () => {
  const x = await alone2({ rekeyed: false });
  await move(x);
  x.other = await fresh(); x.ks = x.to;
  const a = x.a.s = await inGroup(x, only('weeks', 'pantry'));
  __test.format = 2; try { await person(x, 'b', {}); } finally { __test.format = 1; }
  const got = await pair(x, 'a', 'b', { collections: ['weeks'], everywhere: true, open: only('weeks') });
  assert.deepEqual([got.missing, Object.keys(got.collections)], [[], ['weeks']]);
  assert.deepEqual((await ring(x, 'a', a)).roster.shares.map(s => s.from), ['kitchen']);
  const pages = await open(x, 'a', {}, 'pages');
  await on(x.a.p, () => U.addCollections(pages, { collections: only('weeks') }));
  await open(x, 'a', only('weeks'), 'pages');
  assert.deepEqual((await open(x, 'b', only('weeks'), 'pages')).told.ownKeys, []);
  await reads(x, 'b', { a1: 'before' });
});

// --- J18: the open tab ---
async function both2() {
  const x = { ns: await fresh(), other: null };
  x.ks = x.ns;
  __test.format = 2;
  try { await person(x, 'a', only('weeks', 'pantry')); await person(x, 'b', {}); } finally { __test.format = 1; }
  await pair(x, 'a', 'b', { collections: ['weeks'], open: only('weeks') });
  await open(x, 'a', only('weeks', 'pantry')); await open(x, 'b');
  return x;
}
const old = fn => later(6 * 60000, fn), kidOfDoc = async (x, id) => (await api('GET', `/ns/${x.ns}/docs/weeks/weeks/${id}`)).body.sealed.kid;
test('J18: an open tab seals under the new key of the household after its check, and writes no keyring document', async () => {
  const x = await both2(), first = x.a.s.seals.get('weeks').kid, next = await on(x.b.p, () => U.rotate(x.b.s, 'weeks')), before = await listDocs(x.ks);
  await write(x, 'a', 'soon', 'no check yet');
  assert.equal(await kidOfDoc(x, 'soon'), first);
  await old(() => write(x, 'a', 'later', 'after the check'));
  assert.equal(await kidOfDoc(x, 'later'), next);
  assert.deepEqual(await listDocs(x.ks), before);
  await reads(x, 'a', { soon: 'no check yet' });
  await reads(x, 'b', { later: 'after the check', soon: 'no check yet' });
});
test('J18: another tab of this account rotated: the open tab takes the key from the ring, also when that lands between its two reads', async () => {
  for (const between of [false, true]) {
    const x = await both2(), one = x.a.s, two = await open(x, 'a');
    let next, n = 0;
    const turn = async () => { next = await on(x.a.p, () => U.rotate(two, 'weeks')); };
    if (!between) await turn();
    await intercepting(async (url, opts) => { if (between && is('roster', 'GET')(url, opts) && ++n === 1) await turn(); return undefined; }, () => old(() => write(x, 'a', 'w', 'text', 'weeks', one)));
    assert.equal(await kidOfDoc(x, 'w'), next, String(between));
  }
});
test('J18: a check never gives back an older ring than the Store has', async () => {
  const x = await both2(), s = x.a.s;
  let next, n = 0;
  await intercepting(async (url, opts) => {
    if (!is('roster', 'GET')(url, opts) || ++n !== 1) return undefined;
    const late = await realFetch(url, opts);   // the roster as it was, and this same tab rotates before the check has it
    next = await U.rotate(s, 'weeks');
    return late;
  }, () => old(() => write(x, 'a', 'w', 'text')));
  assert.deepEqual([s.seals.get('weeks').kid, await kidOfDoc(x, 'w')], [next, next]);
});
test('J18: a store that cannot be reached holds up no write, and one that hides the roster stops it; the queue keeps its entry', async () => {
  const x = await both2(), s = x.a.s;
  await intercepting((url, opts) => (is('roster', 'GET')(url, opts) ? busy() : undefined), () => old(() => write(x, 'a', 'w1', 'goes on')));
  await reads(x, 'b', { w1: 'goes on' });
  await intercepting(url => { throw new TypeError(`offline ${url}`); }, () => on(x.a.p, () => s.docs('weeks').update('weeks/w1', { text: 'queued' }, { offline: 'queue' })));
  await intercepting((url, opts) => (is('roster', 'GET')(url, opts) ? notFound() : undefined), () => old(async () => {
    await assert.rejects(write(x, 'a', 'w2', 'no'), code('rollback'));
    await assert.rejects(on(x.a.p, () => s.outbox.flush()), code('rollback'));
    assert.equal(await on(x.a.p, () => s.outboxEntries('ds-outbox').length), 1);
  }));
  assert.ok(held(s), 'not locked');
  await old(() => on(x.a.p, () => s.outbox.flush()));
  await reads(x, 'b', { w1: 'queued' });
});
test('J18: a replaced roster locks no tab, and its newest key does not change there', async () => {
  const x = await both2(), s = x.b.s, first = s.seals.get('weeks').kid;
  await on(x.a.p, () => U.rotate(x.a.s, 'weeks'));
  await rekey(x, 'a');
  await old(() => write(x, 'b', 'w', 'goes on'));
  assert.equal(await kidOfDoc(x, 'w'), first);
  assert.ok(held(s));
});

test('J19: a v1 unlock whose Store is locked while it shares gives no keys', async () => {
  const x = await home({ group: true, everywhere: true }), pages = await open(x, 'a', {}, 'pages');
  await on(x.a.p, () => U.addCollections(pages, { collections: only('weeks') }));
  const s = await tab(x.other), other = phone(), mine = x.a.p, first = x.a.kit;
  let n = 0;
  await assert.rejects(on(mine, async () => intercepting(async (url, opts) => {
    if (opts.method === 'DELETE') return busy();   // the old wraps stay, so the share itself finds no fault
    if (!is('grant')(url, opts) || ++n !== 1) return undefined;
    x.a.p = other; await open(x, 'a'); await rekey(x, 'a'); x.a.p = mine;   // another device replaces the keys
    await on(mine, () => later(6 * 60000, () => s.keyCheck().catch(() => {})));
    return undefined;
  }, async () => U.unlock(s, { collections: only('weeks'), ui: { askSecret: async () => ({ account: x.a.account, password: PASSWORD, secretKey: first.secretKey }) }, account: x.a.account, accept: [], ...await slotOpt(x, 'pages') }))), code('keys_replaced'));
  assert.equal(n > 0, true);
  assert.deepEqual([held(s), s.seals.size], [null, 0]);
});

test('no root, roster key or raw key of a v1 household that runs rekey is in a request or in Web Storage', async () => {
  const sent = [];
  const x = await intercepting((url, opts) => { sent.push(`${url}\n${opts.body ?? ''}`); }, async () => { const y = await home(); y.k1 = house1(y).keys.r1; y.old = held(y.a.s).raws.weeks.k1; await rekey(y, 'a'); y.k2 = (await ring(y, 'a')).roster.key; await rekey(y, 'b'); await pair(y, 'a', 'b'); return y; });
  const secrets = [x.k1, x.k2, x.old, held(x.a.s).v2.root, held(x.b.s).v2.root], web = [x.a, x.b].flatMap(w => w.p.web.all().map(e => e.join('=')));
  for (const secret of secrets) for (const form of [secret, Buffer.from(secret, 'base64').toString('base64url'), Buffer.from(secret, 'base64').toString('hex')]) assert.ok([...sent, ...web].every(t => !t.includes(form)));
});

// --- R81: the person says what a v1 account shares, and a phone on replaced keys gives nothing ---
const plain = list => list.map(({ name, app, collection, accounts }) => [name, app, collection, sorted(accounts)]).sort((a, b) => (a[0] < b[0] ? -1 : 1));
// Nothing of B's `name` is open to `thief`: every document is under B's newest key, no ring entry and no grant of the thief has that key, and she is on no roster listing with it.
async function shut(x, thief, name, ids) {
  const { newest, all, shared, gave, split } = (await ring(x, 'b')).keys[name], hers = await ring(x, thief);
  assert.deepEqual([shared, gave, split], [undefined, undefined, undefined]);
  assert.ok(!Object.values(hers.keys).some(e => Object.values(e.all).includes(all[newest])), `${thief} has the key of ${name}`);
  assert.ok(!Object.keys(await listDocs(x.ks)).includes(`grant/${x[thief].account}/${name}.${newest}`));
  for (const id of ids) {
    assert.equal(await keyOf(x, name, id), newest, `${id} is under B's new key`);
    await assert.rejects(async () => { const s = await open(x, thief, only('weeks', name)); await read(x, thief, id, name, s); });
  }
}
// C is a member. B's `meals` is private. C has no key of B, or (`stolen`) all of B's old ones.
async function forged(stolen) {
  const x = await home(), cs = await person(x, 'c', {});
  await give(x, 'a', 'c', ['weeks']);
  await add(x, 'b', 'meals'); await write(x, 'b', 'd1', 'diary, old', 'meals');
  house1(x);
  if (stolen) await grant1(x, { ...held(x.c.s), account: cs.account }, 'b', 'meals', 'k1', held(x.b.s).raws.meals.k1);
  else for (const who of ['b', 'c']) await putAt(x.ks, `grant/${x[who].account}/meals.k1`, (await docAt(x.ks, `grant/${x[who].account}/weeks.k1`).catch(() => docAt(x.ks, `grant/${x.c.account}/weeks.k1`))).body);
  await editRoster1(x, now => ({ members: now.members.map(m => (m.account === x.a.account || (stolen && m.account === x.c.account) ? m : { ...m, collections: [...new Set([...m.collections, 'meals'])] })) }));
  return x;
}
for (const stolen of [false, true]) for (const first of ['a', 'b']) test(`R81: C ${stolen ? 'has B\'s old keys and gives her' : 'has no key of B and forges the names for'} a private collection of B, ${first} runs rekey first: B leaves it out, and C opens nothing of it`, async () => {
  const x = await forged(stolen), all = only('weeks', 'meals'), leave = { confirmShared: without('meals') };
  await rekey(x, first, first === 'b' ? leave : {});
  await open(x, 'c'); await rekey(x, 'c'); await pair(x, first, 'c');
  // Then she puts herself on the listing of the new roster, which a member can do (R74).
  const ks = held(x.c.s).ring.ks, rr = (await ring(x, 'c')).roster, r = await readRoster(ks, rr);
  await writeRoster(ks, rr, { ...r, n: r.n + 1, newest: { meals: 'k1', ...r.newest }, members: r.members.map(m => (m.account === x.c.account ? { ...m, collections: [...new Set([...m.collections, 'meals'])] } : m)) }, r.version);
  if (first === 'a') { await open(x, 'b', all); await rekey(x, 'b', leave); await pair(x, 'a', 'b', { open: all, collections: ['weeks'] }); } else { await open(x, 'a'); await rekey(x, 'a'); await pair(x, 'b', 'a'); }
  await open(x, 'b', all); await assert.rejects(open(x, 'c'), code('rollback')); await open(x, 'b', all);   // her listing names a key that nobody gave her
  await write(x, 'b', 'd2', 'diary, new', 'meals');
  await open(x, 'b', all);
  await reads(x, 'b', { d1: 'diary, old', d2: 'diary, new' }, 'meals');
  await shut(x, 'c', 'meals', ['d1', 'd2']);
  assert.deepEqual(plain(x.b.asked), [['meals', null, 'meals', [x.c.account]], ['weeks', null, 'weeks', sorted([x.a.account, x.c.account])]]);
});
test('R81: a name that the person left out stays private after the move, a late grant, the pairing and a second rekey, also when another member did have it', async () => {
  const x = await home(), all = only('weeks', 'meals');
  await person(x, 'c', {});
  await add(x, 'b', 'meals'); await give(x, 'b', 'c', ['weeks', 'meals']);
  await write(x, 'b', 'mb', 'by B', 'meals'); await write(x, 'c', 'mc', 'by C', 'meals');
  house1(x);
  const mine = async when => { const { shared, gave, split, newest } = (await ring(x, 'b')).keys.meals; assert.deepEqual([shared, gave, split, /^k-/.test(newest)], [undefined, undefined, undefined, true], when); return newest; };
  const old = { ...held(x.c.s) };
  await rekey(x, 'b', { confirmShared: without('meals') });
  const newest = await mine('the move');
  assert.ok(!names2(await roster2(x, 'b'))[x.b.account].includes('meals'));
  await grant1(x, old, 'b', 'meals', 'k2', b64(bytes(32)));
  await open(x, 'b', all);
  assert.equal(await mine('a late grant'), newest);
  await open(x, 'c', all); await rekey(x, 'c');
  assert.deepEqual(plain(x.c.asked).map(l => l[0]), ['meals', 'weeks']);
  await pair(x, 'b', 'c', { open: all });
  await open(x, 'a'); await rekey(x, 'a'); await pair(x, 'b', 'a');
  for (const who of ['b', 'c', 'b']) await open(x, who, all);
  assert.equal(await mine('the pairing'), newest);
  // The price of the answer: C cannot read what was there any more, also her own. Her own new writes are under a key of hers.
  for (const id of ['mb', 'mc']) await assert.rejects(read(x, 'c', id, 'meals'), { code: 'seal_failed' });
  await write(x, 'c', 'mc2', 'by C, later', 'meals');
  await reads(x, 'c', { mc2: 'by C, later' }, 'meals');
  await rekey(x, 'b', { confirmShared: async () => assert.fail('a v2 account is not asked') });
  await open(x, 'b', all);
  assert.notEqual(await mine('a second rekey'), newest);
  await reads(x, 'b', { mb: 'by B', mc: 'by C' }, 'meals');
  assert.equal((await statusOf(x, 'b')).kept, 0);
});
test('R81: no answer, and an answer that is not one, is bad_input, and nothing is written', async () => {
  const x = await home();
  house1(x);
  const before = await listDocs(x.ks), ask = more => on(x.a.p, () => U.rekey(x.a.s, { password: PASSWORD, newPassword: PASSWORD, confirmKit: async () => assert.fail('the kit is not shown'), ...more }));
  await assert.rejects(ask({}), e => { code('bad_input')(e); assert.match(e.hint, /confirmShared/); return true; });
  for (const answer of [undefined, null, true, 'weeks', { 0: 'weeks' }, ['pantry'], ['weeks', 'nothing'], [null]]) await assert.rejects(ask({ confirmShared: async () => answer }), code('bad_input'), JSON.stringify(answer));
  await assert.rejects(ask({ confirmShared: async () => { throw new Error('the person closed the page'); } }), /closed the page/);
  // What the page does with the list does not change what counts as an answer.
  await assert.rejects(ask({ confirmShared: async list => { list.push({ name: 'pantry' }); return ['pantry']; } }), code('bad_input'));
  assert.deepEqual(await listDocs(x.ks), before);
  // Nothing is shared: a good answer.
  assert.equal((await rekey(x, 'a', { confirmShared: async () => [] })).inForce, 'new');
  assert.deepEqual([(await ring(x, 'a')).keys.weeks.shared, names2(await roster2(x, 'a'))[x.a.account]], [undefined, []]);
  // Nothing to ask.
  const y = await home({ gives: null });
  assert.equal((await rekey(y, 'a', { confirmShared: async () => assert.fail('nobody shares with him') })).inForce, 'new');
});
test('R81: records that change after the question, and before the commit, leave the old keys in force', async () => {
  const x = await home();
  await person(x, 'c', {}); await give(x, 'a', 'c', ['weeks']);
  house1(x);
  const plant = name => async () => {
    await putAt(x.ks, `grant/${x.c.account}/${name}.k1`, (await docAt(x.ks, `grant/${x.c.account}/weeks.k1`)).body);
    await editRoster1(x, now => ({ members: now.members.map(m => (m.account === x.c.account ? { ...m, collections: [...m.collections, name] } : m)) }));
    return true;
  };
  const out = await rekey(x, 'a', { confirmKit: plant('pantry') });
  assert.deepEqual([out.inForce, out.reason?.code, plain(x.a.asked).map(l => l[0])], ['old', 'conflict', ['weeks']]);
  // The next question has it. Another account under a name that was asked already is a change too, also when the person had left it out.
  const again = await rekey(x, 'a', { confirmShared: without('pantry'), confirmKit: async () => {
    await putAt(x.ks, `grant/${x.b.account}/pantry.k1`, (await docAt(x.ks, `grant/${x.c.account}/weeks.k1`)).body);
    await editRoster1(x, now => ({ members: now.members.map(m => (m.account === x.b.account ? { ...m, collections: [...m.collections, 'pantry'] } : m)) }));
    return true;
  } });
  assert.deepEqual([again.inForce, again.reason?.code, plain(x.a.asked)[0]], ['old', 'conflict', ['pantry', null, 'pantry', [x.c.account]]]);
  assert.equal((await rekey(x, 'a', { confirmShared: without('pantry') })).inForce, 'new');
  assert.equal((await ring(x, 'a')).keys.pantry.shared, undefined);
});
test('R81: a group: the question names each app, and an app that the person leaves out stays his', async () => {
  const x = await home({ group: true, everywhere: true });
  const pages = await open(x, 'a', {}, 'pages');
  await on(x.a.p, () => U.addCollections(pages, { collections: only('weeks') }));
  await open(x, 'a', only('weeks'), 'pages');   // the promise gives B the pages app
  house1(x);
  await rekey(x, 'a', { confirmShared: without('pages_weeks') });
  assert.deepEqual(plain(x.a.asked), [['kitchen_weeks', x.ns, 'weeks', [x.b.account]], ['pages_weeks', x.other, 'weeks', [x.b.account]]]);
  await rekey(x, 'b'); await pair(x, 'a', 'b');
  for (const slot of ['kitchen', 'pages', 'kitchen']) await open(x, 'a', only('weeks'), slot);
  const { keys } = await ring(x, 'a');
  assert.deepEqual([keys.kitchen_weeks.shared, keys.pages_weeks.shared, keys.pages_weeks.split], [true, undefined, undefined]);
  assert.ok(!Object.values((await ring(x, 'b')).keys).some(e => Object.values(e.all).includes(keys.pages_weeks.all[keys.pages_weeks.newest])));
  assert.ok(!names2(await roster2(x, 'a'))[x.a.account].includes('pages_weeks'));
});
test('R81: a promise for every app that the older records hold is not one after the rekey', async () => {
  const x = await home({ group: true });
  const pages = await open(x, 'b', {}, 'pages');
  await on(x.b.p, () => U.addCollections(pages, { collections: only('weeks'), start: true }));
  await open(x, 'b');
  house1(x);
  await rekey(x, 'a');
  await person(x, 'c', {});
  // A lets C in. B never promised her anything. She has B's old keys, and writes the record in B's name.
  await rekey(x, 'c'); await pair(x, 'a', 'c', { collections: ['weeks'] });
  await plantShare(x, held(x.b.s), { v: 1, member: x.c.account, pub: await pubText(held(x.c.s).publicKey), from: 'kitchen' });
  await rekey(x, 'b'); await pair(x, 'a', 'b');
  for (const slot of ['pages', 'kitchen', 'pages']) await open(x, 'b', only('weeks'), slot);
  const { keys } = await ring(x, 'b'), hers = await ring(x, 'c');
  assert.ok(!names2(await roster2(x, 'a'))[x.c.account].includes('pages_weeks'));
  assert.ok(!Object.keys(await listDocs(x.ks, `grant/${x.c.account}/`)).some(k => k.includes('pages_weeks')) && !hers.keys.pages_weeks);
  assert.equal(keys.pages_weeks.shared, undefined);
});
// A self wrap of the share record, as putWrap makes it, by whoever has the main key of `me`.
async function plantShare(x, me, body) {
  const { vault } = house1(x), kid = body.member, collection = '_share', enc = t => new TextEncoder().encode(t), raw = b64(enc(JSON.stringify(body)));
  const { wrappingKey, epk } = await U.wrapCollectionKey(me.publicKey, me.account, collection, kid);
  const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: me.publicKey }, me.privateKey, 256), material = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
  const auth = await crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt: enc(me.account), info: enc('ds-wrap-auth-v1') }, material, { name: 'HMAC', hash: 'SHA-256', length: 256 }, false, ['sign']);
  const tag = b64(await crypto.subtle.sign('HMAC', auth, enc(JSON.stringify({ account: me.account, collection, epk, kid, raw, vault })))), key = `wrap/${me.account}/${collection}.${kid}`;
  await putAt(x.ks, key, await sealBody({ key: wrappingKey, kid: 'ecdh', vault: me.account, clear: ['epk'], writer: me.account }, 'keyring', key, 1, [], { v: 1, collection, kid, raw, epk, tag, vault }));
}
for (const call of ['share', 'addCollections', 'grant', 'rotate']) test(`R81: a v1 phone of A on replaced keys: ${call} is keys_replaced before any write, and B keeps every document`, async () => {
  const x = await home();
  await person(x, 'c', {});
  house1(x);
  x.a2 = { ...x.a, p: phone() }; await open(x, 'a2', only('weeks', 'pantry'));
  let kit; __test.stop = 'commit';
  try { await assert.rejects(rekey(x, 'a', { confirmKit: async k => { kit = k; return true; } })); } finally { __test.stop = null; }   // the page goes away right after the commit
  x.a.kit = kit;
  const before = await listDocs(x.ks), joining = await on(x.c.p, () => U.joinCode(x.c.s));
  const old = { addCollections: () => U.addCollections(x.a2.s, { collections: only('meals') }), grant: () => U.grant(x.a2.s, joining, { collections: ['weeks'] }), rotate: () => U.rotate(x.a2.s, 'weeks') }[call] ?? (() => U.share(x.a2.s, x.b.account, { collections: ['pantry'] }));
  await assert.rejects(on(x.a2.p, () => intercepting((url, opts) => (url.includes('/person/') ? busy() : undefined), old)), e => e.status === 503);   // the store cannot say
  assert.deepEqual(await listDocs(x.ks), before);
  await assert.rejects(on(x.a2.p, old), code('keys_replaced'));
  assert.deepEqual(await listDocs(x.ks), before);
  await write(x, 'b', 'b2', 'by B');
  for (const who of ['a', 'b', 'a', 'b']) await open(x, who);
  await reads(x, 'b', { a1: 'his first', b1: 'her first', b2: 'by B' }); await reads(x, 'a', { b2: 'by B' });
});
// B's rekey stops right after the commit, and `then` runs before her household moves.
async function between(x, then) {
  let kit; __test.stop = 'commit';
  try { await assert.rejects(rekey(x, 'b', { confirmKit: async k => { kit = k; return true; } })); } finally { __test.stop = null; }
  const was = held(x.b.s);
  x.b.kit = kit;
  return then(was);
}
test('R81 F4: a grant that comes after the commit is asked of nobody, so it makes no entry, and lists nobody', async () => {
  const x = await home(), raw = b64(bytes(32));
  await person(x, 'c', {}); await give(x, 'a', 'c', ['weeks']); await add(x, 'b', 'diary');
  house1(x);
  const mine = m => m.account === x.b.account, named = held(x.b.s).raws.weeks.k1;
  // C has B's old keys and the roster key. A grant of a name that B does not have, one under a private name of hers, and one of `weeks`, that C did not give.
  await between(x, async () => {
    const c = { ...held(x.c.s), account: x.c.account };
    await editRoster1(x, now => ({ members: now.members.map(m => (mine(m) ? { ...m, collections: [...m.collections, 'meals', 'diary'] } : m.account === x.c.account ? { ...m, collections: [] } : m)) }));
    await grant1(x, c, 'b', 'meals', 'k1', raw); await grant1(x, c, 'b', 'diary', 'k9', raw); await grant1(x, c, 'b', 'weeks', 'k1', named);
  });
  await open(x, 'b'); await open(x, 'b');
  const { keys } = await ring(x, 'b'), r = await roster2(x, 'b');
  assert.deepEqual([keys.meals, Object.values(keys).some(e => Object.values(e.all).includes(raw)), keys.weeks.gave?.includes(x.c.account) ?? false], [undefined, false, false]);
  assert.deepEqual([names2(r)[x.b.account], names2(r)[x.c.account], 'meals' in r.newest], [['weeks'], [], false]);
  await add(x, 'b', 'meals'); await write(x, 'b', 'm1', 'hers', 'meals');
  assert.equal(await keyOf(x, 'meals', 'm1'), (await ring(x, 'b')).keys.meals.newest);
  assert.ok(!Object.values((await ring(x, 'b')).keys.meals.all).includes(raw));
});
test('R81 F4: a collection that a member shares between the commit and the move loses no document, and comes in by a share after the pairing', async () => {
  for (const phone2 of [false, true]) {
    const x = await home(), all = only('weeks', 'meals');
    await person(x, 'c', {}); await give(x, 'a', 'c', ['weeks']);
    await add(x, 'c', 'meals'); await write(x, 'c', 'm1', 'by C', 'meals');
    house1(x);
    for (const who of ['b2', 'b3']) { x[who] = { ...x.b, p: phone() }; await open(x, who); }   // one for each call: the refusal locks the tab
    await between(x, async () => {
      await on(x.c.p, () => U.share(x.c.s, x.b.account, { collections: ['meals'] }));   // before the mark
      if (!phone2) return;
      // Her other phone would take it as a v1 wrap. The clean-up makes a private collection of a late wrap, and C could read nothing of it any more.
      const print = await on(x.c.p, () => U.joinCode(x.c.s)), before = await listDocs(x.ks);
      for (const [p, take] of [[x.b2.p, () => U.acceptGrants(x.b2.s, { from: print })], [x.b3.p, () => U.addCollections(x.b3.s, { collections: only('meals') })]]) {
        await assert.rejects(on(p, () => intercepting(url => (url.includes('/person/') ? busy() : undefined), take)), e => e.status === 503);   // the store cannot say
        await assert.rejects(on(p, take), code('keys_replaced'));
        assert.deepEqual(await listDocs(x.ks), before);
      }
    });
    await open(x, 'b'); await open(x, 'b');
    const docs = { m1: 'by C' };
    await open(x, 'c', all); await reads(x, 'c', docs, 'meals');
    await rekey(x, 'c'); await pair(x, 'b', 'c', { open: all });
    await open(x, 'a'); await rekey(x, 'a'); await pair(x, 'b', 'a');
    for (const who of ['b', 'c']) await open(x, who, who === 'c' ? all : only('weeks'));
    await reads(x, 'c', docs, 'meals');
    await on(x.c.p, () => U.share(x.c.s, x.b.account, { collections: ['meals'] }));
    await open(x, 'b', all); await write(x, 'b', 'm3', 'by B, later', 'meals'); await write(x, 'c', 'm4', 'by C, later', 'meals');
    for (const who of ['b', 'c']) await reads(x, who, { ...docs, m3: 'by B, later', m4: 'by C, later' }, 'meals');
  }
});
test('R81 F4: a member who rotates between the commit and the move gives an older key, and it seals nothing', async () => {
  const x = await home();
  house1(x);
  await between(x, async () => { await on(x.a.p, () => U.rotate(x.a.s, 'weeks')); await write(x, 'a', 'a2', 'under k2'); });
  await open(x, 'b');
  const { weeks } = (await ring(x, 'b')).keys;
  assert.deepEqual([weeks.newest, weeks.shared, sorted(Object.keys(weeks.all)), (await roster2(x, 'b')).newest], ['k1', true, ['k1', 'k2'], { weeks: 'k1' }]);
  await reads(x, 'b', { a1: 'his first', a2: 'under k2' });
});
test('R81 F4: a new app that a member gives between the commit and the move does not come in, and a share gives it', async () => {
  const x = await home({ group: true, everywhere: true });
  house1(x);
  await between(x, async () => {
    const pages = await open(x, 'a', {}, 'pages');
    await on(x.a.p, () => U.addCollections(pages, { collections: only('weeks') }));
    await open(x, 'a', only('weeks'), 'pages');   // his promise writes the grants to her
  });
  assert.ok(`grant/${x.b.account}/_slot.pages` in await listDocs(x.ks));
  await open(x, 'b');
  const { keys } = await ring(x, 'b');
  assert.deepEqual([keys['_slot.pages'], keys.pages_weeks, keys['_slot.kitchen'].shared], [undefined, undefined, true]);
  await open(x, 'a'); await rekey(x, 'a'); await pair(x, 'b', 'a');
  for (const slot of ['pages', 'kitchen']) await open(x, 'a', only('weeks'), slot);
  await on(x.a.p, async () => U.share(await open(x, 'a', only('weeks'), 'pages'), x.b.account, { collections: ['weeks'] }));
  assert.ok((await open(x, 'b', only('weeks'), 'pages')).seals.has('weeks'));
});

// --- restartHousehold (spec §8): what a split or a race with an old phone left is healed by a new household ---
const restart = (x, who) => on(x[who].p, async () => { const r = await U.restartHousehold(x[who].s); await finishing(); return r; });
// Both open twice, write, and read all of `docs` and each other's new writes.
async function together(x, [me, you], col, docs, all) {
  for (const who of [you, me, you, me]) await open(x, who, all);
  await write(x, me, 'n1', `next, ${me}`, col); await write(x, you, 'n2', `next, ${you}`, col);
  for (const who of [me, you]) await reads(x, who, { ...docs, n1: `next, ${me}`, n2: `next, ${you}` }, col);
}
test('restart: after a split (R80) the member whose collection was split starts again and both have everything; a restart by the other does not', async () => {
  for (const by of ['c', 'b']) {
    const x = await stripped('b', 'c');
    await pair(x, 'b', 'c'); await on(x.b.p, () => U.share(x.b.s, x.c.account, { collections: ['meals'] }));
    await open(x, 'c', x.all);
    const you = by === 'c' ? 'b' : 'c';
    await restart(x, by);
    await pair(x, by, you, { collections: ['weeks', 'meals'] });
    if (by === 'c') await together(x, ['c', 'b'], 'meals', { mb: 'by B', mc: 'by C' }, x.all);
    else { for (const who of ['c', 'b', 'c']) await open(x, who, x.all); await assert.rejects(read(x, 'c', 'mb', 'meals'), { code: 'seal_failed' }); }
  }
});
test('restart: the conflict of a member who has her own keys for the name says the way back, and it works', async () => {
  const x = await stripped('b', 'c');
  await pair(x, 'b', 'c'); await on(x.b.p, () => U.share(x.b.s, x.c.account, { collections: ['meals'] }));
  assert.deepEqual((await open(x, 'c', x.all)).told.ownKeys, ['meals']);
  const says = e => code('conflict')(e) && /its own keys for meals/.test(e.hint) && /restartHousehold on this account/.test(e.hint) && /name meals in/.test(e.hint);
  await assert.rejects(on(x.c.p, () => U.share(x.c.s, x.b.account, { collections: ['meals'] })), says);
  await assert.rejects(pair(x, 'c', 'a', { collections: ['meals'] }), says);
  // So she does it, and not the member whose keys the household uses.
  await restart(x, 'c');
  await pair(x, 'c', 'b', { collections: ['weeks', 'meals'] });
  await together(x, ['c', 'b'], 'meals', { mb: 'by B', mc: 'by C' }, x.all);
});
test('restart: two whose collection a clash with A split share it again: the one with the split entry starts, and gives it', async () => {
  for (const [order, by] of [[['a', 'b', 'c'], 'c'], [['b', 'a', 'c'], 'b'], [['a', 'c', 'b'], 'c']]) {
    const x = await twoPantries(), all = only('weeks', 'pantry'), you = by === 'c' ? 'b' : 'c';
    await everyoneIn(x, order, all);
    const { split } = (await ring(x, by)).keys.pantry, kid = await keyOf(x, 'pantry', 'pb');
    await restart(x, by); await open(x, by, all);
    if (split) assert.equal(await keyOf(x, 'pantry', 'pb'), kid, 'a split entry stays out of the reseal');
    assert.deepEqual((await pair(x, by, you, { collections: ['weeks', 'pantry'] })).missing, []);
    await together(x, [by, you], 'pantry', { pb: 'hers', pc: 'and C\'s' }, all);
    await reads(x, 'a', { pa: 'his pantry' }, 'pantry');
  }
});
test('restart: with both entries split, the other one shares it first, and then the first starts again', async () => {
  const x = await threeWithMeals(), r1 = (await ring(x, 'a')).roster, ks = held(x.a.s).ring.ks, now = await readRoster(ks, r1), { meals: _, ...newest } = now.newest;
  await writeRoster(ks, r1, { ...now, n: now.n + 1, newest, due: [], members: now.members.map(m => ({ ...m, collections: m.collections.filter(n => n !== 'meals') })) }, now.version);
  await rekey(x, 'a');
  for (const who of ['b', 'c']) { await pair(x, 'a', who); await open(x, who, x.all); }
  for (const who of ['b', 'c']) { const { meals } = (await ring(x, who)).keys; assert.ok(meals.split && !meals.shared); }
  await on(x.c.p, () => U.share(x.c.s, x.b.account, { collections: ['meals'] }));
  await open(x, 'b', x.all);
  assert.deepEqual((await restart(x, 'b')).collections, ['weeks'], 'hers is private until she gives it');
  assert.deepEqual((await pair(x, 'b', 'c', { collections: ['weeks', 'meals'] })).missing, []);
  await together(x, ['b', 'c'], 'meals', { mb: 'by B', mc: 'by C' }, x.all);
});
test('restart: a v1 household whose move did not end: the late key is taken, nothing of the older form is left, and B comes in', async () => {
  const x = await home(); house1(x);
  let live = false;
  await intercepting((url, opts) => { live ||= is('person')(url, opts); return live && is('roster')(url, opts) ? busy() : undefined; }, () => rekey(x, 'a'));
  assert.ok((await ring(x, 'a')).roster.from.keys);
  await on(x.b.p, () => U.rotate(x.b.s, 'weeks')); await write(x, 'b', 'late', 'under k2');
  assert.deepEqual(await restart(x, 'a'), { collections: ['weeks'], before: [x.b.account] });
  const { roster, keys: { weeks }, todo } = await ring(x, 'a');
  assert.deepEqual([roster.written, 'from' in roster, todo, await v1Left(x, 'a'), 'k2' in weeks.all, (await roster1(x)).replaced.gen], [true, false, [], [], true, roster.gen]);
  await reads(x, 'a', { a1: 'his first', b1: 'her first', late: 'under k2' });
  assert.equal((await open(x, 'b')).told.notice, 'pair_needed');
  await write(x, 'a', 'new', 'his alone'); await assert.rejects(read(x, 'b', 'new'), { code: 'seal_failed' });
  await rekey(x, 'b'); await pair(x, 'a', 'b', { collections: ['weeks'] });
  await together(x, ['a', 'b'], 'weeks', { a1: 'his first', b1: 'her first', late: 'under k2', new: 'his alone' }, only('weeks'));
});
test('restart: a name that a person left out, and that others listed, is free again', async () => {
  const x = await home(); await add(x, 'b', 'meals'); await person(x, 'c', {}); await give(x, 'b', 'c', ['weeks', 'meals']); house1(x);
  await write(x, 'b', 'd1', 'hers', 'meals');
  const all = only('weeks', 'meals');
  await rekey(x, 'a'); await open(x, 'b', all); await rekey(x, 'b', { confirmShared: without('meals') });
  await pair(x, 'a', 'b'); await open(x, 'b', all); await open(x, 'a');
  assert.ok((await roster2(x, 'a')).due.includes('meals'));
  await assert.rejects(on(x.b.p, () => U.share(x.b.s, x.a.account, { collections: ['meals'] })), code('conflict'));
  await restart(x, 'a');
  assert.ok(!('meals' in (await roster2(x, 'a')).newest));
  await pair(x, 'a', 'b', { collections: ['weeks'] }); await open(x, 'b', all);
  await on(x.b.p, () => U.share(x.b.s, x.a.account, { collections: ['meals'] }));
  await open(x, 'a', all);
  await write(x, 'b', 'd2', 'for him too', 'meals');
  await reads(x, 'a', { d2: 'for him too' }, 'meals');
});
test('R78: a random key of the old household that is collected after a split is on its list too', async () => {
  const x = await alone2({ rekeyed: false }), theirs = newKid(), raw = b64(bytes(32));
  await editRing(x, 'a', d => { d.keys.weeks.split = ['k0']; return d; });
  const me = held(x.a.s), old = { ks: me.ring.ks, account: me.account, v2: me.v2 };
  await rekey(x, 'a', { confirmKit: async () => { await changeRing(old.ks, old.account, old.v2, d => { d.keys.weeks.all[theirs] = raw; d.keys.weeks.shared = true; return d; }); return true; } });
  const { weeks } = (await ring(x, 'a')).keys;
  assert.deepEqual([weeks.split.includes('k0'), weeks.split.includes(theirs), weeks.split.includes(weeks.newest), weeks.all[theirs]], [true, true, false, raw]);
});
test('J18: a tab that was open before its account made or joined a household follows it', async () => {
  const x = { ns: await fresh(), other: null }; x.ks = x.ns;
  __test.format = 2;
  try { await person(x, 'a', only('weeks', 'pantry')); await person(x, 'b', {}); } finally { __test.format = 1; }
  const early = x.a.s; await open(x, 'a');
  await pair(x, 'a', 'b', { collections: ['weeks'], open: only('weeks') });
  const next = await on(x.b.p, () => U.rotate(x.b.s, 'weeks'));
  await old(() => write(x, 'a', 'w', 'after the check', 'weeks', early));
  assert.equal(await kidOfDoc(x, 'w'), next);
});
test('R85 F3: a v1 phone shares between the last check of a rekey and its commit: a new household by him, who holds both keys, gives both everything', async () => {
  const x = await home(), all = only('weeks', 'pantry'); await write(x, 'a', 'p1', 'by A', 'pantry'); house1(x);
  x.a2 = { ...x.a, p: phone() }; await open(x, 'a2', all); let once = false;
  await intercepting(async (url, opts) => {   // the new person copy is on its way: every check is over
    if (!is('person')(url, opts) || once) return undefined;
    once = true; await on(x.a2.p, () => U.share(x.a2.s, x.b.account, { collections: ['pantry'] }));
    await open(x, 'b', all); await reads(x, 'b', { p1: 'by A' }, 'pantry'); await write(x, 'b', 'p2', 'by B', 'pantry'); return undefined;
  }, () => rekey(x, 'a'));
  assert.ok(once && held(x.a.s).v2);
  for (let i = 0; i < 2; i++) await open(x, 'a', all);
  const docs = { p1: 'by A', p2: 'by B' }, { pantry } = (await ring(x, 'a')).keys;
  assert.equal(pantry.shared, undefined); await reads(x, 'a', docs, 'pantry');
  await open(x, 'b', all); for (const id of ['p1', 'p2']) await assert.rejects(read(x, 'b', id, 'pantry'), { code: 'seal_failed' });   // he sealed both again, as his own
  await rekey(x, 'b'); await restart(x, 'a');
  await pair(x, 'a', 'b', { collections: ['weeks', 'pantry'] });
  await together(x, ['a', 'b'], 'pantry', docs, all);
  await together(x, ['b', 'a'], 'weeks', { a1: 'his first', b1: 'her first' }, all);
});
