// The offline queue. Two promises matter most: an entry reaches only the store it was written for, and a sealed
// collection's text never sits in plain form on the device. fetch is replaced only where a test says the network is down.
import assert from 'node:assert/strict';
import { test, beforeEach, afterEach } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);
const realFetch = globalThis.fetch, realNow = Date.now;
const K = 'notes/one', K2 = 'notes/two', W = 'weeks/2026-11-09', W2 = 'weeks/2026-11-16';
const CANARY = 'canary-soup-7f3a';
let items;

// A real Storage has key() and length, and the queue finds its entries with them.
function device() {
  items = new Map();
  globalThis.localStorage = {
    get length() { return items.size; },
    key: i => [...items.keys()][i] ?? null,
    getItem: k => items.get(k) ?? null,
    setItem: (k, v) => { items.set(k, String(v)); },
    removeItem: k => { items.delete(k); },
  };
}
beforeEach(device);
afterEach(() => {
  globalThis.fetch = realFetch; Date.now = realNow;
  for (const name of ['localStorage', 'sessionStorage', 'location', 'history']) delete globalThis[name];
});

async function api(method, path, body) {
  const r = await realFetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
const MANIFEST = app => ({ app, schema: 1, needs: { docs: {
  notes: { key: 'notes/{id}', sealed: false },
  weeks: { key: 'weeks/{monday}', clear: ['monday'] },
} } });
async function fresh() {
  const ns = `conf/app-${unique()}/i-${unique()}`;
  await api('POST', `/ns/${ns}/init`, MANIFEST(ns.split('/')[1]));
  return ns;
}
const grant = async (ns, rights = ['write']) => (await api('POST', '/grants', { ns, principal: { kind: 'device', name: `d-${unique()}` }, rights })).connection_string;
const stored = (ns, key = K) => api('GET', `/ns/${ns}/docs/${key.split('/')[0]}/${key}`);
const again = cs => new Store(Store.parse(cs));   // a reload: a new object, the same localStorage

// The network is down: fetch itself rejects, as it does in a browser. Every attempt is recorded.
function down() {
  const asked = [];
  globalThis.fetch = async (url, init = {}) => { asked.push(`${init.method ?? 'GET'} ${new URL(String(url)).pathname}`); throw new TypeError('fetch failed'); };
  return asked;
}
const up = () => { globalThis.fetch = realFetch; };
const outboxKeys = () => [...items.keys()].filter(k => k.startsWith('ds-outbox'));

// A store that has answered once, so this device knows the plain collection is plain.
async function online(ns = null) {
  const space = ns ?? await fresh(), cs = await grant(space), store = await Store.connect(cs);
  await store.docs('notes').set('notes/seed', { seed: true });
  return { ns: space, cs, store };
}
const newKey = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
const sealed = (store, ns, key, kid = 'k1', older) => store.useKeys({ weeks: { key, kid, clear: ['monday'], ...(older ? { older } : {}) } }, { vault: `v-${ns}`, plain: ['notes'] });

test('a write with no option still rejects when the store cannot be reached', async () => {
  const { store } = await online();
  down();
  await assert.rejects(store.docs('notes').update(K, { n: 1 }), e => e instanceof TypeError && e.status === undefined);
  assert.deepEqual(outboxKeys(), []);
});

test('a write that the store answers resolves to the version', async () => {
  const { store } = await online();
  assert.equal(await store.docs('notes').update(K, { n: 1 }, { offline: 'queue' }), 1);
  assert.deepEqual(store.outbox.pending(), []);
});

test('a refusal from the store rejects at once and queues nothing', async () => {
  const ns = await fresh(), reader = await Store.connect(await grant(ns, ['read']));
  await assert.rejects(reader.docs('notes').update(K, { n: 1 }, { offline: 'queue' }), e => e.status === 403);
  assert.deepEqual(outboxKeys(), []);
});

test('a queued write survives a new Store on the same device', async () => {
  const { cs, store } = await online();
  down();
  const answer = await store.docs('notes').update(K, { n: 1 }, { offline: 'queue' });
  assert.equal(answer.queued, true);
  const [entry, ...rest] = again(cs).outbox.pending();
  assert.deepEqual(rest, []);
  assert.deepEqual(Object.keys(entry).sort(), ['col', 'id', 'key', 'queued_at'], 'pending lists no bodies');
  assert.equal(entry.id, answer.id);
  assert.equal(entry.col, 'notes');
  assert.equal(entry.key, K);
});

test('flush sends in order, and pending is then empty', async () => {
  const { ns, cs, store } = await online();
  down();
  for (const patch of [{ n: 1, first: true }, { n: 2 }, { n: 3 }]) await store.docs('notes').update(K, patch, { offline: 'queue' });
  up();
  const later = again(cs);
  assert.deepEqual(await later.outbox.flush(), { sent: 3, failed: 0, remaining: 0 });
  assert.deepEqual(later.outbox.pending(), []);
  const doc = await stored(ns);
  assert.deepEqual(doc.body, { n: 3, first: true });
  assert.equal(doc.version, 3);
});

test('order holds when the clock stands still or runs back', async () => {
  // Two writes in one millisecond, and a phone whose clock is corrected between two others.
  const { store } = await online();
  down();
  const ids = [];
  Date.now = () => 5_000_000;
  for (let n = 0; n < 8; n++) ids.push((await store.docs('notes').update(`notes/k${n}`, { n }, { offline: 'queue' })).id);
  Date.now = () => 1_000;
  for (let n = 8; n < 12; n++) ids.push((await store.docs('notes').update(`notes/k${n}`, { n }, { offline: 'queue' })).id);
  Date.now = realNow;
  assert.deepEqual(store.outbox.pending().map(e => e.id), ids);
  assert.deepEqual([...ids].sort(), ids);
});

test('a write behind a queued one on the same document joins the queue', async () => {
  // If it went straight to the store, the older queued patch would land on top of it at the next flush.
  const { ns, store } = await online();
  const asked = down();
  await store.docs('notes').update(K, { n: 'older' }, { offline: 'queue' });
  up();
  asked.length = 0;
  const answer = await store.docs('notes').update(K, { n: 'newer' }, { offline: 'queue' });
  assert.equal(answer.queued, true);
  assert.equal(store.outbox.pending().length, 2);
  await store.outbox.flush();
  assert.equal((await stored(ns)).body.n, 'newer');
});

test('a replay after a lost reply leaves the same body', async () => {
  const { ns, store } = await online();
  await store.docs('notes').set(K, { kept: true });   // so the second flush sends a stale version, and has to get past it
  down();
  await store.docs('notes').update(K, { n: 1, gone: null }, { offline: 'queue' });
  globalThis.fetch = async (url, init) => {
    const r = await realFetch(url, init);
    if (init?.method === 'PATCH') { assert.ok(r.ok); throw new TypeError('the reply was lost'); }
    return r;
  };
  assert.deepEqual(await store.outbox.flush(), { sent: 0, failed: 0, remaining: 1 });
  assert.deepEqual((await stored(ns)).body, { kept: true, n: 1 }, 'the store applied it, and this device does not know');
  up();
  assert.deepEqual(await store.outbox.flush(), { sent: 1, failed: 0, remaining: 0 });
  assert.deepEqual((await stored(ns)).body, { kept: true, n: 1 });
});

test('a refusal moves the entry to failed, and the next entry still goes', async () => {
  const { ns, store } = await online();
  down();
  const bad = await store.docs('notes').update('wrong/shape', { n: 1 }, { offline: 'queue' });
  await store.docs('notes').update(K, { n: 2 }, { offline: 'queue' });
  up();
  assert.deepEqual(await store.outbox.flush(), { sent: 1, failed: 1, remaining: 0 });
  assert.deepEqual(store.outbox.pending(), []);
  assert.equal((await stored(ns)).body.n, 2);
  const failed = store.outbox.failed();
  assert.equal(failed.length, 1);
  assert.deepEqual(Object.keys(failed[0]).sort(), ['col', 'error', 'id', 'key']);
  assert.equal(failed[0].id, bad.id);
  assert.deepEqual(Object.keys(failed[0].error).sort(), ['code', 'message', 'status']);
  assert.ok(failed[0].error.status >= 400);
  assert.equal(typeof failed[0].error.code, 'string');
  // A failed entry is kept until a person lets it go, and a later flush does not send it.
  assert.deepEqual(await store.outbox.flush(), { sent: 0, failed: 0, remaining: 0 });
  assert.equal(store.outbox.failed().length, 1);
  store.outbox.discard(bad.id);
  assert.deepEqual(store.outbox.failed(), []);
  assert.deepEqual(outboxKeys(), []);
});

test('a 413 tenant_limit moves the entry to failed, and the next entry still goes', async () => {
  // The store is full, and waiting does not make room. Only a person deleting data does, so the entry must not block the queue.
  const { ns, store } = await online();
  down();
  const full = await store.docs('notes').update(K, { a: 1 }, { offline: 'queue' });
  await store.docs('notes').update(K2, { b: 2 }, { offline: 'queue' });
  globalThis.fetch = async (url, init = {}) => init.method === 'PATCH' && String(url).endsWith(K)
    ? new Response('{"error":"tenant_limit","message":"full","hint":"Delete data."}', { status: 413 }) : realFetch(url, init);
  assert.deepEqual(await store.outbox.flush(), { sent: 1, failed: 1, remaining: 0 });
  assert.equal(store.outbox.failed()[0].id, full.id);
  assert.equal(store.outbox.failed()[0].error.code, 'tenant_limit');
  assert.equal(store.outbox.failed()[0].error.status, 413);
  assert.equal((await stored(ns, K2)).body.b, 2);
});

test('a 429 or 5xx stops flush and the entry stays pending', async () => {
  for (const [status, text] of [[429, '{"error":"busy"}'], [500, '{"error":"internal"}'], [502, 'Bad Gateway'], [503, '{}']]) {
    const { ns, store } = await online();
    down();
    await store.docs('notes').update(K, { a: 1 }, { offline: 'queue' });
    await store.docs('notes').update(K2, { b: 2 }, { offline: 'queue' });
    const heard = [];
    globalThis.fetch = async (url, init = {}) => {
      if (init.method !== 'PATCH') return realFetch(url, init);
      heard.push(String(url));
      return new Response(text, { status });
    };
    assert.deepEqual(await store.outbox.flush(), { sent: 0, failed: 0, remaining: 2 }, `status ${status}`);
    assert.equal(heard.length, 1, 'it stopped at the first entry, so order holds');
    assert.deepEqual(store.outbox.failed(), []);
    assert.deepEqual(store.outbox.pending().map(e => e.key), [K, K2]);
    up();
    assert.deepEqual(await store.outbox.flush(), { sent: 2, failed: 0, remaining: 0 });
    assert.equal((await stored(ns)).body.a, 1);
  }
});

test('a 502 that the adapter makes itself is not temporary, so it does not block the queue', async () => {
  // seal_failed and rollback are verdicts on one document, with the status of a bad gateway. Waiting would never end.
  const ns = await fresh(), key = await newKey(), store = sealed(await Store.connect(await grant(ns)), ns, key);
  await store.docs('weeks').set(W, { a: 1 });
  down();
  await store.docs('weeks').update(W, { a: 2 }, { offline: 'queue' });
  await store.docs('notes').update(K, { n: 1 }, { offline: 'queue' });
  up();
  localStorage.setItem(`ds-high:${ns}:weeks/${W}`, '99');   // this device has seen a newer version, so the store's reply reads as a rollback
  store.high.clear();
  assert.deepEqual(await store.outbox.flush(), { sent: 1, failed: 1, remaining: 0 });
  assert.equal(store.outbox.failed()[0].error.code, 'rollback');
});

test('retry sends a failed entry on the next flush', async () => {
  const { ns, cs, store } = await online();
  down();
  const refused = await store.docs('notes').update(K, { a: 1 }, { offline: 'queue' });
  const other = await store.docs('notes').update(K2, { b: 2 }, { offline: 'queue' });
  globalThis.fetch = async (url, init = {}) => init.method === 'PATCH' && String(url).endsWith(K)
    ? new Response('{"error":"forbidden"}', { status: 403 }) : realFetch(url, init);
  assert.deepEqual(await store.outbox.flush(), { sent: 1, failed: 1, remaining: 0 });
  assert.equal(store.outbox.failed()[0].id, refused.id);
  assert.equal(other.queued, true);
  down();
  const later = await store.docs('notes').update('notes/three', { c: 3 }, { offline: 'queue' });
  up();
  assert.equal(store.outbox.retry(refused.id), true);
  assert.deepEqual(store.outbox.failed(), []);
  assert.deepEqual(store.outbox.pending().map(e => e.id), [refused.id, later.id], 'it keeps its first id, so it goes before a later write');
  assert.deepEqual(Object.keys(store.outbox.pending()[0]).sort(), ['col', 'id', 'key', 'queued_at']);
  assert.ok(!items.get(outboxKeys().find(k => k.endsWith(refused.id))).includes('"error"'), 'a pending entry carries no old refusal');
  assert.deepEqual(await again(cs).outbox.flush(), { sent: 2, failed: 0, remaining: 0 });
  assert.equal((await stored(ns)).body.a, 1);
  assert.equal(store.outbox.retry(refused.id), false, 'nothing is left to retry');
  assert.equal(store.outbox.retry('no-such-id'), false);
  assert.deepEqual(store.outbox.pending(), []);
});

test('retry takes only an entry of this store', async () => {
  const net = twoStores(), a = await Store.connect('ds://t@a.example:8443/home/app/main'), b = new Store(Store.parse('ds://t@a.example/8443:home/app/main'));
  await a.docs('notes').set('notes/seed', { seed: true });
  net.setReachable(false);
  const { id } = await a.docs('notes').update(K, { n: 1 }, { offline: 'queue' });
  const [name] = outboxKeys(), failedName = name.replace('ds-outbox:', 'ds-outbox-failed:');
  items.set(failedName, JSON.stringify({ ...JSON.parse(items.get(name)), error: { status: 403, code: 'forbidden', message: 'no' } }));
  items.delete(name);
  assert.equal(b.outbox.retry(id), false);
  assert.ok(items.has(failedName));
  assert.deepEqual(b.outbox.pending(), []);
});

test('a retried sealed entry still opens, because its id and its ciphertext did not change', async () => {
  const ns = await fresh(), key = await newKey(), store = sealed(await Store.connect(await grant(ns)), ns, key);
  down();
  const { id } = await store.docs('weeks').update(W, { dinner: CANARY }, { offline: 'queue' });
  globalThis.fetch = async (url, init = {}) => init.method === 'PUT' ? new Response('{"error":"forbidden"}', { status: 403 }) : realFetch(url, init);
  assert.deepEqual(await store.outbox.flush(), { sent: 0, failed: 1, remaining: 0 });
  up();
  assert.equal(store.outbox.retry(id), true);
  assert.deepEqual(await store.outbox.flush(), { sent: 1, failed: 0, remaining: 0 });
  assert.equal((await store.docs('weeks').get(W)).data().dinner, CANARY);
});

test('discard does not remove a pending entry', async () => {
  const { store } = await online();
  down();
  const { id } = await store.docs('notes').update(K, { n: 1 }, { offline: 'queue' });
  store.outbox.discard(id);
  assert.equal(store.outbox.pending().length, 1);
});

// A write that always draws a 5xx stays pending and blocks the entries behind it. Only a person can say it will never pass.
const alwaysFails = key => { globalThis.fetch = async (url, init = {}) => init.method === 'PATCH' && String(url).endsWith(key)
  ? new Response('{"error":"internal"}', { status: 500 }) : realFetch(url, init); };

test('fail moves a stuck pending entry to failed, and the entries behind it are sent', async () => {
  const { ns, store } = await online();
  down();
  const stuck = await store.docs('notes').update(K, { a: 1 }, { offline: 'queue' });
  await store.docs('notes').update(K2, { b: 2 }, { offline: 'queue' });
  alwaysFails(K);
  assert.deepEqual(await store.outbox.flush(), { sent: 0, failed: 0, remaining: 2 }, 'a 5xx blocks the entry behind it');
  assert.equal(await store.outbox.fail(stuck.id), true);
  assert.deepEqual(store.outbox.pending().map(e => e.key), [K2]);
  assert.deepEqual(store.outbox.failed(), [{ id: stuck.id, col: 'notes', key: K, error: { status: null, code: 'gave_up', message: store.outbox.failed()[0].error.message } }]);
  assert.match(store.outbox.failed()[0].error.message, /gave up/i);
  assert.deepEqual(await store.outbox.flush(), { sent: 1, failed: 0, remaining: 0 });
  assert.equal((await stored(ns, K2)).body.b, 2);
});

test('a retried entry that fail moved is sent again, with its body and its place', async () => {
  const { ns, store } = await online();
  down();
  const stuck = await store.docs('notes').update(K, { a: 1 }, { offline: 'queue' });
  const later = await store.docs('notes').update(K2, { b: 2 }, { offline: 'queue' });
  const before = JSON.parse(items.get(outboxKeys().find(k => k.endsWith(stuck.id))));
  await store.outbox.fail(stuck.id);
  const { error, ...kept } = JSON.parse(items.get(outboxKeys().find(k => k.startsWith('ds-outbox-failed:'))));
  assert.deepEqual(kept, before, 'the record keeps the entry exactly as it was stored');
  assert.equal(store.outbox.retry(stuck.id), true);
  assert.deepEqual(store.outbox.pending().map(e => e.id), [stuck.id, later.id]);
  up();
  assert.deepEqual(await store.outbox.flush(), { sent: 2, failed: 0, remaining: 0 });
  assert.equal((await stored(ns, K)).body.a, 1);
});

test('after fail, a later patch on the same document is sent without it, and a retried patch lands on top', async () => {
  // The guide says so: fail lets the entries behind it go first, and retry then puts the given-up patch over them.
  const { ns, store } = await online();
  down();
  const a = await store.docs('notes').update(K, { who: 'A', a: 1 }, { offline: 'queue' });
  await store.docs('notes').update(K, { who: 'B', b: 2 }, { offline: 'queue' });
  await store.outbox.fail(a.id);
  up();
  assert.deepEqual(await store.outbox.flush(), { sent: 1, failed: 0, remaining: 0 });
  assert.deepEqual((await stored(ns, K)).body, { who: 'B', b: 2 }, 'B went without A');
  assert.equal(store.outbox.retry(a.id), true);
  assert.deepEqual(await store.outbox.flush(), { sent: 1, failed: 0, remaining: 0 });
  assert.deepEqual((await stored(ns, K)).body, { who: 'A', a: 1, b: 2 }, 'A landed on top of B');
});

test('discard removes an entry that fail moved', async () => {
  const { store } = await online();
  down();
  const { id } = await store.docs('notes').update(K, { a: 1 }, { offline: 'queue' });
  await store.outbox.fail(id);
  store.outbox.discard(id);
  assert.deepEqual([store.outbox.pending(), store.outbox.failed(), outboxKeys()], [[], [], []]);
});

test('fail on an unknown id, or on an entry already failed, does nothing', async () => {
  const { store } = await online();
  down();
  const { id } = await store.docs('notes').update(K, { a: 1 }, { offline: 'queue' });
  assert.equal(await store.outbox.fail('no-such-id'), false);
  assert.equal(store.outbox.pending().length, 1);
  assert.equal(await store.outbox.fail(id), true);
  assert.equal(await store.outbox.fail(id), false, 'a second call finds nothing pending');
  assert.equal(store.outbox.failed().length, 1);
});

test('fail takes only an entry of this store', async () => {
  const net = twoStores(), a = await Store.connect('ds://t@a.example:8443/home/app/main'), b = new Store(Store.parse('ds://t@a.example/8443:home/app/main'));
  await a.docs('notes').set('notes/seed', { seed: true });
  net.setReachable(false);
  const { id } = await a.docs('notes').update(K, { n: 1 }, { offline: 'queue' });
  assert.equal(await b.outbox.fail(id), false);
  assert.equal(a.outbox.pending().length, 1);
});

test('a sealed entry that fail moved stays encrypted, and retry sends it', async () => {
  const ns = await fresh(), key = await newKey(), store = sealed(await Store.connect(await grant(ns)), ns, key);
  down();
  const { id } = await store.docs('weeks').update(W, { dinner: CANARY }, { offline: 'queue' });
  assert.equal(await store.outbox.fail(id), true);
  const kept = [...items].find(([name]) => name.startsWith('ds-outbox-failed:'));
  assert.ok(kept && JSON.parse(kept[1]).sealed.ct, 'the failed record keeps the ciphertext');
  for (const [name, value] of items) assert.ok(!name.includes(CANARY) && !value.includes(CANARY), `${name} holds the plain text`);
  assert.deepEqual(Object.keys(store.outbox.failed()[0]).sort(), ['col', 'error', 'id', 'key'], 'failed lists no body');
  up();
  assert.equal(store.outbox.retry(id), true);
  assert.deepEqual(await store.outbox.flush(), { sent: 1, failed: 0, remaining: 0 });
  assert.equal((await store.docs('weeks').get(W)).data().dinner, CANARY);
});

test('fail waits for a flush that holds the lock, and takes the lock named for this store', async () => {
  // A fake lock queue: one holder at a time, as the browser's is. If fail skipped it, the entry would move while flush sends it.
  const { store, cs } = await online();
  down();
  const { id } = await store.docs('notes').update(K, { a: 1 }, { offline: 'queue' });
  const names = [], order = [];
  let tail = Promise.resolve();
  globalThis.navigator = { locks: { request: (name, run) => { names.push(name); const turn = tail.then(run); tail = turn.catch(() => {}); return turn; } } };
  try {
    let release; const gate = new Promise(r => { release = r; });
    globalThis.fetch = async (url, init = {}) => { if (init.method === 'PATCH') { order.push('flush sending'); await gate; } return realFetch(url, init); };
    const flushing = store.outbox.flush();
    await new Promise(r => setTimeout(r, 20));
    const failing = store.outbox.fail(id).then(r => { order.push('fail ran'); return r; });
    await new Promise(r => setTimeout(r, 20));
    assert.deepEqual(order, ['flush sending'], 'fail has not run while flush holds the lock');
    release();
    assert.deepEqual(await flushing, { sent: 1, failed: 0, remaining: 0 });
    assert.equal(await failing, false, 'the entry was sent, so nothing was pending when fail got the lock');
    assert.deepEqual(store.outbox.failed(), []);
    const { host } = Store.parse(cs);
    assert.deepEqual([...new Set(names)], [`ds-outbox:http://${host}:${store.ns}`]);
  } finally { delete globalThis.navigator; }
});

test('a transport failure stops flush, and order holds on the next one', async () => {
  const { ns, store } = await online();
  down();
  await store.docs('notes').update(K, { a: 1 }, { offline: 'queue' });
  await store.docs('notes').update(K2, { b: 2 }, { offline: 'queue' });
  await store.docs('notes').update('notes/three', { c: 3 }, { offline: 'queue' });
  let patches = 0;
  const heard = [];
  globalThis.fetch = async (url, init = {}) => {
    if (init.method === 'PATCH') { heard.push(new URL(String(url)).pathname.split('/').pop()); if (++patches === 2) throw new TypeError('down again'); }
    return realFetch(url, init);
  };
  assert.deepEqual(await store.outbox.flush(), { sent: 1, failed: 0, remaining: 2 });
  assert.deepEqual(heard, ['one', 'two'], 'it stopped at the failure, and the third entry was not tried');
  assert.deepEqual(store.outbox.failed(), []);
  assert.deepEqual(store.outbox.pending().map(e => e.key), [K2, 'notes/three']);
  assert.deepEqual(await store.outbox.flush(), { sent: 2, failed: 0, remaining: 0 });
  assert.deepEqual(heard, ['one', 'two', 'two', 'three']);
  assert.equal((await stored(ns, 'notes/three')).body.c, 3);
});

test('flush takes a lock named for this store, when the browser has one', async () => {
  const { store, cs } = await online();
  const names = [], { host } = Store.parse(cs);
  globalThis.navigator = { locks: { request: async (name, run) => { names.push(name); assert.equal(typeof run, 'function'); return run(); } } };
  try {
    assert.deepEqual(await store.outbox.flush(), { sent: 0, failed: 0, remaining: 0 });
    assert.deepEqual(names, [`ds-outbox:http://${host}:${store.ns}`]);
  } finally { delete globalThis.navigator; }
});

// Two stores on one device, with the same namespace, so only the store's address tells them apart.
function twoStores() {
  const heard = [];
  let reachable = true;
  globalThis.fetch = async (url, init = {}) => {
    const u = new URL(String(url));
    heard.push(`${init.method ?? 'GET'} ${u.host}${u.pathname}`);
    if (!reachable) throw new TypeError('fetch failed');
    const body = u.pathname === '/whoami' ? { grants: [{ ns: 'home/app/main', rights: ['write'] }] }
      : u.pathname.endsWith('/manifest') ? { needs: { docs: { notes: { sealed: false } } } }
      : { version: 1 };
    return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  return { heard, setReachable: value => { reachable = value; } };
}

test('an entry never reaches another store', async () => {
  const net = twoStores(), A = 'ds://token-a@a.example/home/app/main', B = 'ds://token-b@b.example/home/app/main';
  const a = await Store.connect(A);
  await a.docs('notes').set('notes/seed', { seed: true });
  net.setReachable(false);
  await a.docs('notes').update(K, { secret: 'for a' }, { offline: 'queue' });
  net.setReachable(true);
  net.heard.length = 0;
  const b = await Store.connect(B);
  assert.deepEqual(b.outbox.pending(), []);
  assert.deepEqual(await b.outbox.flush(), { sent: 0, failed: 0, remaining: 0 });
  assert.deepEqual(net.heard, ['GET b.example/whoami'], 'B hears only the connection itself');
  // The entry is still there, and A still gets it. An outbox that stored nothing would pass the lines above.
  assert.equal(a.outbox.pending().length, 1);
  assert.deepEqual(await a.outbox.flush(), { sent: 1, failed: 0, remaining: 0 });
  assert.ok(net.heard.includes(`PATCH a.example/ns/home/app/main/docs/notes/${K}`));
});

test('an entry does not reach another store whose key text looks the same', async () => {
  // A colon in a namespace can make the stored key of one store start with the prefix of another.
  const net = twoStores(), A = 'ds://t@a.example:8443/home/app/main', B = 'ds://t@a.example/8443:home/app/main';
  const a = await Store.connect(A);
  await a.docs('notes').set('notes/seed', { seed: true });
  net.setReachable(false);
  await a.docs('notes').update(K, { n: 1 }, { offline: 'queue' });
  net.setReachable(true);
  net.heard.length = 0;
  const b = new Store(Store.parse(B));
  assert.equal(outboxKeys().length, 1);
  assert.deepEqual(b.outbox.pending(), []);
  assert.deepEqual(await b.outbox.flush(), { sent: 0, failed: 0, remaining: 0 });
  assert.deepEqual(net.heard, []);
});

test('a full localStorage rejects with outbox_full', async () => {
  const { cs, store } = await online();
  down();
  const real = localStorage.setItem;
  localStorage.setItem = (k, v) => { if (k.startsWith('ds-outbox')) throw new DOMException('full', 'QuotaExceededError'); real(k, v); };
  await assert.rejects(store.docs('notes').update(K, { n: 1 }, { offline: 'queue' }), e => e.code === 'outbox_full');
  assert.deepEqual(again(cs).outbox.pending(), []);
});

test('a device with no localStorage rejects with outbox_full, and does not say queued', async () => {
  const ns = await fresh(), store = await Store.connect(await grant(ns));
  sealed(store, ns, await newKey());
  delete globalThis.localStorage;
  down();
  await assert.rejects(store.docs('notes').update(K, { n: 1 }, { offline: 'queue' }), e => e.code === 'outbox_full');
});

test('a function patch or ifVersion with queue is refused before any request', async () => {
  const ns = await fresh(), store = await Store.connect(await grant(ns));
  sealed(store, ns, await newKey());
  const asked = [];
  globalThis.fetch = async (url, init) => { asked.push(url); return realFetch(url, init); };
  const refused = e => e.code === 'invalid_body';
  await assert.rejects(store.docs('notes').update(K, () => ({ n: 1 }), { offline: 'queue' }), refused);
  await assert.rejects(store.docs('weeks').update(W, () => ({ n: 1 }), { offline: 'queue' }), refused);
  await assert.rejects(store.docs('notes').update(K, { n: 1 }, { offline: 'queue', ifVersion: 0 }), refused);
  await assert.rejects(store.docs('weeks').update(W, { n: 1 }, { offline: 'queue', ifVersion: 3 }), refused);
  assert.deepEqual(asked, []);
  assert.deepEqual(outboxKeys(), []);
});

test('a bad key is refused and never queued', async () => {
  const { store } = await online();
  down();
  await assert.rejects(store.docs('notes').update('notes/../x', { n: 1 }, { offline: 'queue' }), e => e.code === 'invalid_key');
  assert.deepEqual(outboxKeys(), []);
});

test('a refused entry on a full device stays pending, and nothing is lost', async () => {
  const { store } = await online();
  down();
  await store.docs('notes').update('wrong/shape', { n: 1 }, { offline: 'queue' });
  up();
  const real = localStorage.setItem;
  localStorage.setItem = (k, v) => { if (k.startsWith('ds-outbox-failed')) throw new DOMException('full', 'QuotaExceededError'); real(k, v); };
  assert.deepEqual(await store.outbox.flush(), { sent: 0, failed: 0, remaining: 1 });
  assert.equal(store.outbox.pending().length, 1);
});

test('fail on a full device returns false, and the entry stays pending', async () => {
  const { store } = await online();
  down();
  const { id } = await store.docs('notes').update(K, { n: 1 }, { offline: 'queue' });
  const real = localStorage.setItem;
  localStorage.setItem = (k, v) => { if (k.startsWith('ds-outbox-failed')) throw new DOMException('full', 'QuotaExceededError'); real(k, v); };
  assert.equal(await store.outbox.fail(id), false);
  assert.deepEqual(store.outbox.pending().map(e => e.id), [id], 'no room to record it, so the write is not lost');
});

test('a sealed entry holds no plain text on the device', async () => {
  const ns = await fresh(), key = await newKey(), cs = await grant(ns);
  const store = sealed(await Store.connect(cs), ns, key);
  down();
  const answer = await store.docs('weeks').update(W, { dinner: CANARY, monday: CANARY }, { offline: 'queue' });
  assert.equal(answer.queued, true);
  assert.equal(outboxKeys().length, 1, 'nothing was queued, so the search below proves nothing');
  for (const [name, value] of items) assert.ok(!name.includes(CANARY) && !value.includes(CANARY), `${name} holds the plain text`);
  assert.equal(JSON.parse(items.get(outboxKeys()[0])).sealed.kid, 'k1', 'the entry names its key');
  up();
  const later = sealed(again(cs), ns, key);
  assert.deepEqual(await later.outbox.flush(), { sent: 1, failed: 0, remaining: 0 });
  assert.equal((await later.docs('weeks').get(W)).data().dinner, CANARY);
  assert.ok(!JSON.stringify((await stored(ns, W)).body.sealed).includes(CANARY));
});

test('a failed sealed entry holds no plain text on the device', async () => {
  const ns = await fresh(), key = await newKey();
  const store = sealed(await Store.connect(await grant(ns)), ns, key);
  down();
  await store.docs('weeks').update(W, { dinner: CANARY, monday: 7 }, { offline: 'queue' });   // a clear field must be text, so this cannot be sent
  up();
  assert.deepEqual(await store.outbox.flush(), { sent: 0, failed: 1, remaining: 0 });
  const [entry] = store.outbox.failed();
  assert.equal(entry.error.code, 'invalid_clear');
  assert.deepEqual(Object.keys(entry).sort(), ['col', 'error', 'id', 'key'], 'failed lists no body');
  const kept = [...items].find(([name]) => name.startsWith('ds-outbox-failed:'));
  assert.ok(kept, 'no failed record, so the search below proves nothing');
  assert.ok(JSON.parse(kept[1]).sealed.ct, 'the record keeps the ciphertext, so retry can send it');
  for (const [name, value] of items) assert.ok(!name.includes(CANARY) && !value.includes(CANARY), `${name} holds the plain text`);
});

test('a sealed entry moved to another document does not open', async () => {
  // The additional data names the document, so a changed entry is refused and not written anywhere.
  const ns = await fresh(), key = await newKey();
  const store = sealed(await Store.connect(await grant(ns)), ns, key);
  down();
  await store.docs('weeks').update(W, { dinner: CANARY }, { offline: 'queue' });
  const [name] = outboxKeys();
  items.set(name, JSON.stringify({ ...JSON.parse(items.get(name)), key: W2 }));
  up();
  assert.deepEqual(await store.outbox.flush(), { sent: 0, failed: 1, remaining: 0 });
  assert.equal(store.outbox.failed()[0].error.code, 'seal_failed');
  const r = await realFetch(`${BASE}/ns/${ns}/docs/weeks/${W2}`, { headers: { Authorization: `Bearer ${ROOT}` } });
  assert.equal(r.status, 404);
});

test('a sealed entry with an unknown kid stays queued', async () => {
  const ns = await fresh(), k1 = await newKey(), k2 = await newKey(), cs = await grant(ns);
  const store = sealed(await Store.connect(cs), ns, k1);
  down();
  await store.docs('weeks').update(W, { step: 1, a: 1 }, { offline: 'queue' });
  await store.docs('weeks').update(W, { step: 2 }, { offline: 'queue' });
  up();
  // No key for this collection on the device.
  const none = again(cs).useKeys({}, { vault: `v-${ns}`, plain: ['notes', 'weeks'] });
  assert.deepEqual(await none.outbox.flush(), { sent: 0, failed: 0, remaining: 2 });
  // Only a newer key. The entries wait, and a later entry for the same document waits behind them, or order is lost.
  const newer = sealed(again(cs), ns, k2, 'k2');
  await newer.docs('weeks').set(W2, { other: true });
  assert.deepEqual(await newer.outbox.flush(), { sent: 0, failed: 0, remaining: 2 });
  assert.deepEqual(newer.outbox.failed(), []);
  assert.equal((await realFetch(`${BASE}/ns/${ns}/docs/weeks/${W}`, { headers: { Authorization: `Bearer ${ROOT}` } })).status, 404, 'nothing was sent');
  // When the old key arrives, both go, in order, and each is sealed with the current key.
  const rotated = sealed(again(cs), ns, k2, 'k2', { k1 });
  assert.deepEqual(await rotated.outbox.flush(), { sent: 2, failed: 0, remaining: 0 });
  assert.deepEqual((await rotated.docs('weeks').get(W)).data(), { step: 2, a: 1 });
  assert.equal((await stored(ns, W)).body.sealed.kid, 'k2');
});

test('an entry this device can open waits behind one on the same document that it cannot', async () => {
  // Sent first, the newer patch would then lie under the older one when the old key arrives.
  const ns = await fresh(), k1 = await newKey(), k2 = await newKey(), cs = await grant(ns);
  const store = sealed(await Store.connect(cs), ns, k1);
  down();
  await store.docs('weeks').update(W, { step: 'older' }, { offline: 'queue' });
  const newer = sealed(again(cs), ns, k2, 'k2');
  await newer.docs('weeks').update(W, { step: 'newer' }, { offline: 'queue' });
  up();
  assert.deepEqual(await newer.outbox.flush(), { sent: 0, failed: 0, remaining: 2 });
  const rotated = sealed(again(cs), ns, k2, 'k2', { k1 });
  assert.deepEqual(await rotated.outbox.flush(), { sent: 2, failed: 0, remaining: 0 });
  assert.equal((await rotated.docs('weeks').get(W)).data().step, 'newer');
});

test('an entry for a key this device lacks does not hold back another document', async () => {
  const ns = await fresh(), k1 = await newKey(), k2 = await newKey(), cs = await grant(ns);
  const store = sealed(await Store.connect(cs), ns, k1);
  down();
  await store.docs('weeks').update(W, { from: 'k1' }, { offline: 'queue' });
  up();
  const newer = sealed(again(cs), ns, k2, 'k2');
  down();
  await newer.docs('weeks').update(W2, { from: 'k2' }, { offline: 'queue' });
  up();
  assert.deepEqual(await newer.outbox.flush(), { sent: 1, failed: 0, remaining: 1 });
  assert.deepEqual(newer.outbox.pending().map(e => e.key), [W]);
});

test('a collection this device cannot show to be plain is not queued', async () => {
  // No useKeys and no manifest answer: it may be sealed. Queueing it would leave its text on the device in plain form.
  const ns = await fresh(), store = await Store.connect(await grant(ns));
  down();
  await assert.rejects(store.docs('weeks').update(W, { dinner: CANARY }, { offline: 'queue' }), e => e.code === 'no_keys');
  await assert.rejects(store.docs('notes').update(K, { dinner: CANARY }, { offline: 'queue' }), e => e.code === 'no_keys');
  assert.deepEqual(outboxKeys(), []);
  for (const value of items.values()) assert.ok(!value.includes(CANARY));
});

// Finding: an unanswered manifest was recorded as plain for this Store, so the same call, once the store came back, carried the text.
for (const [name, write] of [
  ['update', d => d.update(W, { dinner: CANARY })],
  ['update with queue', d => d.update(W, { dinner: CANARY }, { offline: 'queue' })],
  ['set', d => d.set(W, { dinner: CANARY })],
]) {
  test(`${name} on a sealed collection sends no text after the network was down, on the same Store`, async () => {
    const ns = await fresh(), store = await Store.connect(await grant(ns)), bodies = [];
    down();
    await assert.rejects(write(store.docs('weeks')));
    globalThis.fetch = async (url, init = {}) => { if (init.body !== undefined) bodies.push(String(init.body)); return realFetch(url, init); };
    await assert.rejects(write(store.docs('weeks')), e => e.code === 'no_keys', 'the manifest answers now, and says sealed');
    assert.deepEqual(bodies, [], 'no request carried a body');
    for (const value of items.values()) assert.ok(!value.includes(CANARY));
  });
}

test('the no_keys refusal of the queue does not tell a person to write to the collection', async () => {
  const ns = await fresh(), store = await Store.connect(await grant(ns));
  down();
  await assert.rejects(store.docs('weeks').update(W, { n: 1 }, { offline: 'queue' }), e => e.code === 'no_keys' && !/write to it/i.test(e.hint));
});

test('a manifest that cannot be reached throws, unless this device has seen the collection called plain', async () => {
  const { cs } = await online();                    // the seed made notes known as plain, and left weeks unknown
  const asked = down();
  await assert.rejects(again(cs).docs('weeks').set(W, { n: 1 }), e => e instanceof TypeError);
  assert.ok(!asked.some(a => a.startsWith('PUT')), 'it stopped at the manifest, before the write');
  asked.length = 0;
  await assert.rejects(again(cs).docs('notes').set(K, { n: 1 }), e => e instanceof TypeError);
  assert.ok(asked.some(a => a.startsWith('PUT')), 'with evidence on record the write is tried');
});

test('an unanswered manifest is asked again on the same Store', async () => {
  const { ns, cs } = await online(), store = again(cs);
  down();
  await assert.rejects(store.docs('notes').set(K, { n: 1 }), e => e instanceof TypeError);
  let manifests = 0;
  globalThis.fetch = async (url, init = {}) => { if (String(url).endsWith('/manifest')) manifests++; return realFetch(url, init); };
  assert.equal(await store.docs('notes').set(K, { n: 1 }), 1);
  assert.equal(manifests, 1);
  assert.equal((await stored(ns)).body.n, 1);
});

// Finding: a manifest reply with an HTTP error let the text go, every time for a grant that cannot read the manifest.
const writes = [
  ['set', d => d.set(W, { dinner: CANARY })],
  ['update', d => d.update(W, { dinner: CANARY })],
  ['update with queue', d => d.update(W, { dinner: CANARY }, { offline: 'queue' })],
];
const recordBodies = () => {
  const bodies = [];
  globalThis.fetch = async (url, init = {}) => { if (init.body !== undefined) bodies.push(String(init.body)); return realFetch(url, init); };
  return bodies;
};
const SCOPED = { 'a scoped grant': { rights: ['write'], collections: { weeks: ['write'] } }, 'an insert grant': { rights: ['insert'] } };
for (const [who, spec] of Object.entries(SCOPED)) {
  for (const [name, write] of writes) {
    test(`${who} with no useKeys sends no text: ${name}`, async () => {
      const ns = await fresh(), g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `d-${unique()}` }, ...spec });
      const store = await Store.connect(g.connection_string), bodies = recordBodies();
      await assert.rejects(write(store.docs('weeks')), e => e.code === 'no_keys' && /useKeys/.test(e.hint));
      assert.deepEqual(bodies, []);
      assert.deepEqual(outboxKeys(), []);
    });
  }
}

test('a scoped grant reads its manifest: a plain collection writes, a sealed one still sends no text without keys', async () => {
  // CONTRACT §6 (d8bb24e): a collections grant reads its own instance's manifest, so the manifest's answer decides, as for any grant.
  const ns = await fresh(), g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `d-${unique()}` }, rights: ['write'], collections: { notes: ['write'], weeks: ['write'] } });
  const store = await Store.connect(g.connection_string), bodies = recordBodies();
  await assert.rejects(store.docs('weeks').set(W, { dinner: CANARY }), e => e.code === 'no_keys' && /useKeys/.test(e.hint));
  assert.deepEqual(bodies, []);
  assert.equal(await store.docs('notes').set(K, { n: 1 }), 1);
  assert.equal((await stored(ns)).body.n, 1);
});

for (const status of [500, 429, 502]) {
  for (const [name, write] of writes) {
    test(`a ${status} on the manifest sends no text: ${name}`, async () => {
      const ns = await fresh(), store = await Store.connect(await grant(ns)), bodies = [];
      globalThis.fetch = async (url, init = {}) => {
        if (String(url).endsWith('/manifest')) return new Response(status === 502 ? 'Bad Gateway' : '{"error":"busy"}', { status });
        if (init.body !== undefined) bodies.push(String(init.body));
        return realFetch(url, init);
      };
      await assert.rejects(write(store.docs('weeks')), e => e.status === status);
      assert.deepEqual(bodies, []);
      assert.deepEqual(outboxKeys(), []);
      // Not recorded: when the manifest answers, it is asked again, and it says sealed.
      up();
      await assert.rejects(write(store.docs('weeks')), e => e.code === 'no_keys');
    });
  }
}

test('another HTTP error on the manifest sends no text either', async () => {
  const ns = await fresh(), store = await Store.connect(await grant(ns)), bodies = [];
  globalThis.fetch = async (url, init = {}) => {
    if (String(url).endsWith('/manifest')) return new Response('{"error":"not_found"}', { status: 404 });
    if (init.body !== undefined) bodies.push(String(init.body));
    return realFetch(url, init);
  };
  await assert.rejects(store.docs('weeks').set(W, { dinner: CANARY }), e => e.status === 404);
  assert.deepEqual(bodies, []);
});

// The whole rule, with no useKeys: only a manifest that names the collection with sealed: false permits a write.
const manifestSays = (answer, status = 200) => {
  const bodies = [];
  globalThis.fetch = async (url, init = {}) => {
    if (String(url).endsWith('/manifest')) return typeof answer === 'string' ? new Response(answer, { status }) : new Response(JSON.stringify(answer), { status });
    if (init.body !== undefined) bodies.push(String(init.body));
    return realFetch(url, init);
  };
  return bodies;
};
const SAID = (cs, col = 'notes') => { const s = again(cs); return `ds-plain:${s.base}:${s.ns}:${col}`; };

test('stale evidence and a 502 on the manifest send no text', async () => {
  const { cs } = await online();                   // evidence on record, and the collection could be sealed by now
  assert.equal(localStorage.getItem(SAID(cs)), '1');
  for (const [name, write] of [['set', d => d.set(K, { dinner: CANARY })], ['update', d => d.update(K, { dinner: CANARY })], ['queue', d => d.update(K, { dinner: CANARY }, { offline: 'queue' })]]) {
    const bodies = manifestSays('Bad Gateway', 502);
    await assert.rejects(write(again(cs).docs('notes')), e => e.status === 502, name);
    assert.deepEqual(bodies, [], name);
  }
  assert.deepEqual(outboxKeys(), []);
});

test('stale evidence and a scoped grant send no text: the manifest says sealed, and it wins', async () => {
  const ns = await fresh(), g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `d-${unique()}` }, rights: ['write'], collections: { weeks: ['write'] } });
  const store = await Store.connect(g.connection_string), bodies = recordBodies();
  localStorage.setItem(`ds-plain:${store.base}:${store.ns}:weeks`, '1');
  await assert.rejects(store.docs('weeks').update(W, { dinner: CANARY }), e => e.code === 'no_keys');
  await assert.rejects(store.docs('weeks').set(W, { dinner: CANARY }), e => e.code === 'no_keys');
  assert.deepEqual(bodies, []);
});

test('evidence permits a write only when the manifest gets no reply at all', async () => {
  const { ns, cs } = await online(), store = again(cs);
  const asked = [];
  globalThis.fetch = async (url, init = {}) => {
    if (String(url).endsWith('/manifest')) throw new TypeError('fetch failed');
    asked.push(init.method);
    return realFetch(url, init);
  };
  assert.equal(await store.docs('notes').set(K, { n: 1 }), 1);
  assert.deepEqual(asked, ['PUT']);
  assert.equal((await stored(ns)).body.n, 1);
});

test('a 200 that is not a manifest sends no text, clears the evidence, and takes a text reply too', async () => {
  for (const reply of [{}, { needs: {} }, [], 'null', '<html>sign in to the wifi</html>']) {
    const { cs } = await online();
    const bodies = manifestSays(reply);
    for (let n = 0; n < 2; n++) await assert.rejects(again(cs).docs('notes').set(K, { dinner: CANARY }));
    assert.deepEqual(bodies, [], JSON.stringify(reply));
    up();
  }
  const { cs } = await online();
  manifestSays({ needs: { docs: {} } });
  await assert.rejects(again(cs).docs('notes').set(K, { dinner: CANARY }), e => e.code === 'no_keys');
  assert.equal(localStorage.getItem(SAID(cs)), null, 'an answer that does not say plain clears the evidence');
});

test('a collection absent from the manifest, then migrated to sealed, sends no text on the same Store', async () => {
  const ns = await fresh(), store = await Store.connect(await grant(ns));
  const bodies = recordBodies();
  await assert.rejects(store.docs('later').set('later/a', { dinner: CANARY }), e => e.code === 'no_keys');
  assert.deepEqual(bodies, []);
  const after = manifestSays({ needs: { docs: { later: { key: 'later/{id}' } } } });
  await assert.rejects(store.docs('later').set('later/a', { dinner: CANARY }), e => e.code === 'no_keys');
  assert.deepEqual(after, []);
});

test('a typo in a collection name sends no text', async () => {
  const ns = await fresh(), store = await Store.connect(await grant(ns)), bodies = recordBodies();
  await assert.rejects(store.docs('wekes').set('wekes/a', { dinner: CANARY }), e => e.code === 'no_keys');
  await assert.rejects(store.docs('wekes').update('wekes/a', { dinner: CANARY }), e => e.code === 'no_keys');
  assert.deepEqual(bodies, []);
});

test('a 404 not_initialized manifest sends no text, and is not recorded', async () => {
  const ns = `conf/app-${unique()}/i-${unique()}`, store = await Store.connect(await grant(ns)), bodies = recordBodies();
  await assert.rejects(store.docs('notes').set(K, { dinner: CANARY }), e => e.code === 'not_initialized');
  assert.deepEqual(bodies, []);
  up();
  await api('POST', `/ns/${ns}/init`, MANIFEST(ns.split('/')[1]));
  const after = recordBodies();
  assert.equal(await store.docs('notes').set(K, { n: 1 }), 1, 'it asks again, and the manifest now says plain');
  assert.equal(after.length, 1);
});

test('a stale plain entry refused as sealed stays in failed and discard removes its text', async () => {
  // A limit, by ruling, and the guide states it: the text was queued while the collection was plain, and only discard takes it off the device.
  const { cs, store } = await online();
  down();
  const { id } = await store.docs('notes').update(K, { dinner: CANARY }, { offline: 'queue' });
  const bodies = manifestSays({ needs: { docs: { notes: { key: 'notes/{id}' } } } });
  const later = again(cs);
  assert.deepEqual(await later.outbox.flush(), { sent: 0, failed: 1, remaining: 0 });
  assert.deepEqual(bodies, [], 'the store did not hear it');
  assert.equal(later.outbox.failed()[0].error.code, 'no_keys');
  assert.ok([...items.values()].some(value => value.includes(CANARY)), 'this is the limit: the text is still on the device');
  later.outbox.discard(id);
  assert.ok(![...items.values()].some(value => value.includes(CANARY)));
});

test('a 502 at write time with queue rejects, and pending stays empty', async () => {
  const { store } = await online();
  globalThis.fetch = async (url, init = {}) => init.method === 'PATCH' ? new Response('Bad Gateway', { status: 502 }) : realFetch(url, init);
  await assert.rejects(store.docs('notes').update(K, { n: 1 }, { offline: 'queue' }), e => e.status === 502);
  assert.deepEqual(store.outbox.pending(), []);
  assert.deepEqual(outboxKeys(), []);
});

test('a collection the manifest marks sealed is not queued after useKeys leaves it out, or with no useKeys', async () => {
  const ns = await fresh(), cs = await grant(ns), store = await Store.connect(cs);
  await assert.rejects(store.docs('weeks').set(W, { dinner: CANARY }), e => e.code === 'no_keys');   // the manifest answered: sealed
  down();
  await assert.rejects(again(cs).docs('weeks').update(W, { dinner: CANARY }, { offline: 'queue' }), e => e.code === 'no_keys');
  const keyed = again(cs).useKeys({}, { vault: `v-${ns}` });
  await assert.rejects(keyed.docs('notes').update(K, { dinner: CANARY }, { offline: 'queue' }), e => e.code === 'no_keys');
  assert.deepEqual(outboxKeys(), []);
});

test('what the manifest said about a plain collection survives a reload with no network', async () => {
  // The case the queue is for: a phone opens the page in a shop, with no signal.
  const { cs } = await online();
  down();
  const answer = await again(cs).docs('notes').update(K, { n: 1 }, { offline: 'queue' });
  assert.equal(answer.queued, true);
});

test('a manifest that later marks a collection sealed ends its queueing', async () => {
  const { cs } = await online();
  const name = [...items.keys()].find(k => k.startsWith('ds-plain:'));
  assert.ok(name, 'the answer was kept');
  // The stub answers for the same namespace, with the collection now sealed.
  globalThis.fetch = async (url, init = {}) => String(url).endsWith('/manifest')
    ? new Response(JSON.stringify({ needs: { docs: { notes: { key: 'notes/{id}' } } } }), { status: 200 })
    : realFetch(url, init);
  await assert.rejects(again(cs).docs('notes').set(K, { n: 1 }), e => e.code === 'no_keys');
  down();
  await assert.rejects(again(cs).docs('notes').update(K, { n: 1 }, { offline: 'queue' }), e => e.code === 'no_keys');
});

// --- fromLocation ---
function aPage() {
  globalThis.sessionStorage = { getItem: () => null, setItem: () => {}, removeItem: () => {} };
  globalThis.location = { href: 'https://app.example/page', pathname: '/page', search: '', hash: '', origin: 'https://app.example' };
  globalThis.history = { replaceState: () => {} };
}

test('fromLocation with offline returns a store with last known rights, and without it still throws', async () => {
  aPage();
  const ns = await fresh(), cs = await grant(ns, ['read']);
  localStorage.setItem('ds', cs);
  const seen = await Store.fromLocation('default.example');   // the last good answer
  assert.equal(seen.offline, false);
  const host = Store.parse(cs).host, asked = down();
  await assert.rejects(Store.fromLocation('default.example'), e => e instanceof TypeError);
  asked.length = 0;
  const store = await Store.fromLocation('default.example', { offline: true });
  assert.equal(store.offline, true);
  assert.deepEqual(store.rights, ['read']);
  assert.equal(store.can('write'), false);
  assert.equal(store.ns, ns);
  assert.equal(store.base, `http://${host}`, 'it stays on the saved store');
  assert.deepEqual(asked, [`GET /whoami`], 'only the saved store was asked, once');
});

test('fromLocation with offline still throws on a refusal, and with no last answer', async () => {
  aPage();
  localStorage.setItem('ds', `ds://no_such_token@${new URL(BASE).host}/conf/app/main`);
  await assert.rejects(Store.fromLocation('default.example', { offline: true }), e => e.status === 401);
  // A revoked token with rights on record: a store that refuses is not a store that is down.
  const { base, ns } = new Store(Store.parse(localStorage.getItem('ds')));
  localStorage.setItem(`ds-rights:${base}:${ns}`, JSON.stringify(['write']));
  await assert.rejects(Store.fromLocation('default.example', { offline: true }), e => e.status === 401);
  localStorage.removeItem(`ds-rights:${base}:${ns}`);
  down();
  await assert.rejects(Store.fromLocation('default.example', { offline: true }), e => e instanceof TypeError, 'nothing to show for rights, so nothing to offer');
});

test('fromLocation with offline and no saved store connects to nothing', async () => {
  aPage();
  const asked = down();
  assert.equal(await Store.fromLocation('default.example', { offline: true }), null);
  assert.deepEqual(asked, []);
});

test('fromLocation with offline also holds when a code belongs to another call', async () => {
  // This call leaves the code for the call that asked, and opens its own saved store.
  aPage();
  const session = new Map([['ds_state', 'x'], ['ds_state_for', 'ds_other']]);
  globalThis.sessionStorage = { getItem: k => session.get(k) ?? null, setItem: (k, v) => session.set(k, v), removeItem: k => session.delete(k) };
  const cs = await grant(await fresh());
  localStorage.setItem('ds', cs);
  await Store.connect(cs);
  location.search = '?ds_state=x'; location.hash = '#code=later';
  down();
  assert.equal((await Store.fromLocation('default.example', { offline: true })).offline, true);
  assert.equal(session.get('ds_state'), 'x', 'the code is still there for its own call');
});

test('rights are kept per store and namespace', async () => {
  aPage();
  const ns = await fresh(), other = await fresh();
  const reader = await grant(ns, ['read']), writer = await grant(other, ['write']);
  await Store.connect(reader);
  await Store.connect(writer);
  localStorage.setItem('ds', reader);
  down();
  assert.deepEqual((await Store.fromLocation('default.example', { offline: true })).rights, ['read']);
});

// A real freeze, set by the owner while the entry waits. fetch is not replaced, so this is what a page meets after a move.
const freeze = ns => api('POST', `/ns/${ns}/moved`);

test('a 410 moved moves every queued entry to failed, and none is retried', async () => {
  // The home froze itself. Waiting does not thaw it, so the entry must not block the queue and must not be retried.
  const { ns, store } = await online();
  down();
  const entry = await store.docs('notes').update(K, { a: 1 }, { offline: 'queue' });
  await store.docs('notes').update(K2, { b: 2 }, { offline: 'queue' });
  up();
  await freeze(ns);
  assert.deepEqual(await store.outbox.flush(), { sent: 0, failed: 2, remaining: 0 });
  const failed = store.outbox.failed();
  assert.equal(failed[0].id, entry.id);
  assert.deepEqual([failed[0].error.status, failed[0].error.code], [410, 'moved']);
  for (const key of [K, K2]) assert.equal((await realFetch(`${BASE}/ns/${ns}/docs/notes/${key}`, { headers: { Authorization: `Bearer ${ROOT}` } })).status, 404);
});

test('a direct write to a moved store rejects with code moved, and a hint that names no place', async () => {
  const { ns, store } = await online();
  await freeze(ns);
  await assert.rejects(store.docs('notes').update(K, { a: 1 }), e => e.status === 410 && e.code === 'moved' && /settings/i.test(e.hint) && !/https?:/.test(`${e.message} ${e.hint}`));
  assert.deepEqual(outboxKeys(), [], 'a direct write with no option leaves nothing in the queue');
});
