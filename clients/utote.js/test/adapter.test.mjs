// The adapter against a real daemon. CONTRACT §8 and the S2 acceptance items: two tabs converge, a stale write is refused.
import assert from 'node:assert/strict';
import { test, after } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';
import { firestoreLikeShim } from '../firestore-shim.js';

globalThis.crypto ??= webcrypto;   // browsers and Node 20+ have this already
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN, HOST = new URL(BASE).host;
const unique = () => Math.random().toString(36).slice(2, 12);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const POLL = 60;
const open = [];

async function api(method, path, body, token = ROOT) {
  const r = await fetch(BASE + path, { method, headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
const MANIFEST = app => ({ app, schema: 1, needs: { kv: {}, docs: { checks: { key: 'checks/{monday}', sealed: false }, weeks: { key: 'weeks/{monday}', sealed: false }, odd: { key: '{a}/{b}', sealed: false } }, blobs: { pics: { prefix: 'pics/', types: ['image/*'] } } } });

async function fresh() {
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  await api('POST', `/ns/${ns}/init`, MANIFEST(app));
  return ns;
}
async function tab(ns, rights = ['write'], name = `tab-${unique()}`) {
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name }, rights });
  return Store.connect(g.connection_string);
}
const K = 'checks/2026-11-02';
function collect(store, key = K, col = 'checks') {
  const calls = [];
  const stop = store.docs(col).subscribe(key, (s, e) => calls.push(e ? { error: e } : s), { intervalMs: POLL });
  open.push(stop);
  return { calls, stop };
}
async function until(fn, ms = 10000) {   // returns when fn is true: a long limit costs nothing unless the test fails, and a loaded machine is slow
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return true; await sleep(10); }
  return false;
}
after(() => open.forEach(stop => stop()));

test('connect reads ns and rights', async () => {
  const ns = await fresh(), reader = await tab(ns, ['read']);
  assert.equal(reader.ns, ns);
  assert.equal(reader.can('read'), true);
  assert.equal(reader.can('write'), false);
  await assert.rejects(reader.docs('checks').set(K, {}), e => e.status === 403 && e.code === 'forbidden');
});

test('two tabs converge within a few polls', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  const seen = collect(b);
  await a.docs('checks').set(K, { items: { milk: true } });
  assert.ok(await until(() => seen.calls.some(s => s.exists && s.data()?.items?.milk === true)), 'tab b never saw the write');
});

test('a stale set is refused and the other edit survives', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  await a.docs('checks').set(K, { who: 'first' });
  await b.docs('checks').get(K);
  await a.docs('checks').set(K, { who: 'a' });
  await assert.rejects(b.docs('checks').set(K, { who: 'b' }), e => e.code === 'conflict' && e.current.body.who === 'a');
  assert.equal((await a.docs('checks').get(K)).data().who, 'a');
});

test('fresh shim handles still send the version', async () => {
  // The page calls db.doc(key) for every operation, so the version cannot live on the handle.
  const ns = await fresh(), a = firestoreLikeShim(await tab(ns)), b = firestoreLikeShim(await tab(ns));
  await a.doc(K).set({ who: 'first' });
  await b.doc(K).get();
  await a.doc(K).get();
  await a.doc(K).set({ who: 'a' });
  await assert.rejects(b.doc(K).set({ who: 'b' }), e => e.code === 'conflict');
  assert.equal((await a.doc(K).get()).data().who, 'a');
});

test('resending a set after a conflict does not erase the other edit', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  await a.docs('checks').set(K, { n: 1 });
  await b.docs('checks').get(K);
  await a.docs('checks').set(K, { n: 2 });
  await assert.rejects(b.docs('checks').set(K, { n: 3 }), e => e.code === 'conflict');
  await assert.rejects(b.docs('checks').set(K, { n: 3 }), e => e.code === 'conflict', 'the same call must not succeed the second time');
  assert.equal((await a.docs('checks').get(K)).data().n, 2);
});

test('after a conflict, a read or an explicit version lets the write through', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  await a.docs('checks').set(K, { n: 1 });
  await b.docs('checks').get(K);
  await a.docs('checks').set(K, { n: 2 });
  const e = await b.docs('checks').set(K, { n: 3 }).catch(x => x);
  await b.docs('checks').set(K, { ...e.current.body, n: 4 }, { ifVersion: e.current.version });
  assert.equal((await a.docs('checks').get(K)).data().n, 4);
  await a.docs('checks').set(K, { n: 5 });
  await assert.rejects(b.docs('checks').set(K, { n: 6 }));
  await b.docs('checks').get(K);
  await b.docs('checks').set(K, { n: 6 });
  assert.equal((await a.docs('checks').get(K)).data().n, 6);
});

test('update with a stale ifVersion throws and changes nothing', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  await a.docs('checks').set(K, { who: 'first' });
  await a.docs('checks').set(K, { who: 'second' });
  await assert.rejects(b.docs('checks').update(K, { who: 'stale' }, { ifVersion: 1 }), e => e.code === 'conflict');
  assert.equal((await a.docs('checks').get(K)).data().who, 'second');
  assert.equal(await b.docs('checks').update(K, { who: 'fresh' }, { ifVersion: 2 }), 3);
});

test('a plain client will not send a document to a sealed collection', async () => {
  const ns = `conf/app-${unique()}/i-${unique()}`;
  await api('POST', `/ns/${ns}/init`, { app: ns.split('/')[1], schema: 1, needs: { docs: { secret: { key: 's/{id}' }, open: { key: 'o/{id}', sealed: false } } } });
  const a = await tab(ns), sent = [], real = globalThis.fetch;
  globalThis.fetch = (url, init = {}) => { if ((init.method ?? 'GET') !== 'GET') sent.push(init.body); return real(url, init); };
  try {
    await assert.rejects(a.docs('secret').set('s/1', { text: 'plain text' }), e => e.code === 'no_keys' && e.hint.includes('useKeys'));
    await assert.rejects(a.docs('secret').update('s/1', { text: 'plain text' }), e => e.code === 'no_keys');
    assert.deepEqual(sent, [], 'nothing left the device');
    assert.equal(await a.docs('open').set('o/1', { text: 'fine' }), 1);
  } finally { globalThis.fetch = real; }
});

test('create from a seen-missing key refuses a racing create', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  assert.equal((await a.docs('checks').get(K)).exists, false);
  await b.docs('checks').set(K, { who: 'b' });
  await assert.rejects(a.docs('checks').set(K, { who: 'a' }), e => e.code === 'conflict');
});

test('two tabs tick different items and both survive, with a retry', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  await a.docs('checks').set(K, { items: {} });
  await b.docs('checks').get(K);
  await a.docs('checks').update(K, { items: { milk: true } });
  await b.docs('checks').update(K, { items: { eggs: true } });   // stale, so it retries once
  assert.deepEqual((await a.docs('checks').get(K)).data().items, { milk: true, eggs: true });
});

test('first callback fires for a missing document', async () => {
  const ns = await fresh(), a = await tab(ns), seen = collect(a);
  assert.ok(await until(() => seen.calls.length > 0));
  assert.equal(seen.calls[0].exists, false);
  assert.equal(seen.calls[0].data(), null);
});

test('own writes cause no callback, and remote writes do', async () => {
  // The page replaces its plan on a callback, so an echo would overwrite an unsaved edit.
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), seen = collect(a);
  assert.ok(await until(() => seen.calls.length === 1));
  await a.docs('checks').set(K, { n: 1 });
  await a.docs('checks').update(K, { n: 2 });
  await sleep(POLL * 4);
  assert.equal(seen.calls.length, 1, 'own write caused a callback');
  await a.docs('checks').remove(K);
  await sleep(POLL * 4);
  assert.equal(seen.calls.length, 1, 'own delete caused a callback');
  await b.docs('checks').set(K, { n: 3 });
  assert.ok(await until(() => seen.calls.length === 2));
  assert.equal(seen.calls[1].data().n, 3);
});

test('a poll that lands between a write and its reply does not call back for that write', async () => {
  // The store has committed the write when the poll reads it, but the reply has not reached the page, so the page cannot yet know that the
  // version is its own. This is the order that a slow machine produces by chance. Here the reply is held until a poll has finished.
  const ns = await fresh(), a = await tab(ns), seen = collect(a);
  assert.ok(await until(() => seen.calls.length === 1));
  const realFetch = globalThis.fetch;
  let polls = 0;
  globalThis.fetch = async (url, opts) => {
    const r = await realFetch(url, opts);
    if (String(url).includes(ns) && String(url).includes('since=')) polls++;
    if ((opts?.method === 'PUT' || opts?.method === 'PATCH') && String(url).includes(ns)) {
      const before = polls;
      assert.ok(await until(() => polls > before, 3000), 'no poll finished while the reply was held');
      await sleep(POLL);   // and the adapter has handled that poll
    }
    return r;
  };
  try {
    await a.docs('checks').set(K, { n: 1 });
    await sleep(POLL * 3);
    assert.equal(seen.calls.length, 1, 'a poll between the set and its reply caused a callback for the own write');
    await a.docs('checks').update(K, { n: 2 });
    await sleep(POLL * 3);
    assert.equal(seen.calls.length, 1, 'a poll between the update and its reply caused a callback for the own write');
  } finally { globalThis.fetch = realFetch; }
});

test('a version that another writer made while this page was writing is delivered when its write fails', async () => {
  // The subscription holds back what it reads while its own write is in flight (the test above). That hold must not swallow another
  // writer's change: here b writes first, so the write of a is refused, and a poll read b's version while a's write was still in flight.
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), seen = collect(a);
  assert.ok(await until(() => seen.calls.length === 1));
  const realFetch = globalThis.fetch;
  let polls = 0, once = true;
  globalThis.fetch = async (url, opts) => {
    if (String(url).includes(ns) && String(url).includes('since=')) polls++;
    if (opts?.method === 'PUT' && String(url).includes(ns) && once) {
      once = false;                                   // so b's write, which comes through here too, goes straight on
      await b.docs('checks').set(K, { n: 1 });
      const before = polls;
      const r = await realFetch(url, opts);           // a's write, which the store now refuses
      assert.ok(await until(() => polls > before, 3000), 'no poll finished while the reply was held');
      await sleep(POLL);
      return r;
    }
    return realFetch(url, opts);
  };
  try {
    await assert.rejects(a.docs('checks').set(K, { n: 2 }), e => e.status === 409);
    assert.ok(await until(() => seen.calls.length === 2), 'the version that b wrote was never delivered');
    assert.equal(seen.calls[1].data().n, 1);
  } finally { globalThis.fetch = realFetch; }
});

test('a write that merged over another writer still reaches its own subscriber', async () => {
  // A's update gets 409, merges B's version and writes version 3. Version 3 holds B's change, which A has never drawn.
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  await a.docs('checks').set(K, { n: 1 });
  const seen = collect(a);
  assert.ok(await until(() => seen.calls.length === 1));
  await b.docs('checks').update(K, { theirs: true });   // version 2, which a has not read
  await a.docs('checks').update(K, { mine: true });     // 409, then version 3
  assert.ok(await until(() => seen.calls.some(s => s.version === 3 && s.data()?.theirs === true && s.data()?.mine === true)), 'a never drew the merged version');
});

test('a plain update with no remembered version that merged another writer\'s change is drawn by its own subscriber', async () => {
  // A prefix subscription never reads the document, so a sends no If-Version and gets no 409. The store merges b's change in.
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), batches = [];
  const stop = a.docs('checks').subscribe({ prefix: 'checks/' }, (items, e) => { if (!e) batches.push(items); }, { intervalMs: POLL });
  open.push(stop);
  await sleep(POLL * 3);
  await b.docs('checks').set(K, { theirs: true });
  const version = await a.docs('checks').update(K, { mine: true });
  assert.ok(await until(() => batches.some(items => items.some(i => i.key === K && i.version === version))), 'a never drew the written version');
});

test('a first-attempt own update does not draw again', async () => {
  const ns = await fresh(), a = await tab(ns);
  await a.docs('checks').set(K, { n: 1 });
  const seen = collect(a);
  assert.ok(await until(() => seen.calls.length === 1));
  await a.docs('checks').update(K, { n: 2 });
  await sleep(POLL * 4);
  assert.equal(seen.calls.length, 1, 'own update caused a callback');
});

test('a remote delete reaches the subscriber', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  await b.docs('checks').set(K, { n: 1 });
  const seen = collect(a);
  assert.ok(await until(() => seen.calls.length === 1));
  await b.docs('checks').remove(K);
  assert.ok(await until(() => seen.calls.length === 2));
  assert.equal(seen.calls[1].exists, false);
});

test('data() holds the body only', async () => {
  const ns = await fresh(), a = await tab(ns);
  await a.docs('checks').set(K, { n: 1 });
  assert.deepEqual((await a.docs('checks').get(K)).data(), { n: 1 });
});

test('unsubscribe stops polling', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), seen = collect(a);
  assert.ok(await until(() => seen.calls.length === 1));
  seen.stop();
  await b.docs('checks').set(K, { n: 1 });
  await sleep(POLL * 4);
  assert.equal(seen.calls.length, 1);
});

test('hidden pauses polling, and visibility changes never multiply the loop', async () => {
  // The handoff's sketch started one more loop on every visibilitychange.
  const listeners = new Set();
  globalThis.document = { hidden: false, addEventListener: (_, f) => listeners.add(f), removeEventListener: (_, f) => listeners.delete(f) };
  const realFetch = globalThis.fetch;
  let polls = 0, ns = null;
  globalThis.fetch = (url, opts) => { if (ns && String(url).includes(ns) && String(url).includes('since=')) polls++; return realFetch(url, opts); };
  try {
    ns = await fresh();
    const a = await tab(ns), seen = collect(a);
    assert.ok(await until(() => seen.calls.length === 1));
    for (let i = 0; i < 10; i++) { document.hidden = i % 2 === 0; listeners.forEach(f => f()); await sleep(1); }
    document.hidden = false; listeners.forEach(f => f());
    await sleep(POLL); polls = 0;
    const from = Date.now();
    await sleep(POLL * 10);
    // One loop starts at most one poll per interval, so more than the time that passed allows means several loops. How many polls a slow
    // store lets through is not the question (measured: 1 or 2 in this window on a loaded machine), so the check that polling goes on waits.
    const passed = Date.now() - from;
    assert.ok(polls <= Math.ceil(passed / POLL) + 1, `${polls} polls in ${passed} ms means several loops`);
    assert.ok(await until(() => polls >= 3, 10000), `${polls} polls means polling stalled`);
    document.hidden = true; listeners.forEach(f => f());
    await sleep(POLL * 2); polls = 0;
    await sleep(POLL * 4);
    assert.equal(polls, 0, 'polled while hidden');
    document.hidden = false; polls = 0; listeners.forEach(f => f());
    assert.ok(await until(() => polls >= 1, 3000), 'no poll on return to visible');
    seen.stop();
    assert.equal(listeners.size, 0, 'unsubscribe left a listener');
  } finally { globalThis.fetch = realFetch; delete globalThis.document; }
});

test('prefix subscription reports changed items', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), batches = [];
  const stop = a.docs('checks').subscribe({ prefix: 'checks/' }, (items, e) => { if (!e) batches.push(items); }, { intervalMs: POLL });
  open.push(stop);
  await sleep(POLL * 2);
  await b.docs('checks').set(K, {});
  assert.ok(await until(() => batches.flat().some(i => i.key === K)));
});

test('list and shim list', async () => {
  const ns = await fresh(), a = await tab(ns), db = firestoreLikeShim(a);
  await a.docs('checks').set(K, { s: 'x' });
  await a.docs('checks').set('checks/2026-11-09', { s: 'y' });
  assert.deepEqual((await db.list('checks/')).sort(), ['checks/2026-11-02', 'checks/2026-11-09']);
  assert.deepEqual((await a.docs('checks').list({ where: { s: 'y' }, bodies: true })).map(i => i.data()), [{ s: 'y' }]);
  assert.throws(() => db.list(''));
});

test('odd keys, kv and blobs travel intact', async () => {
  const ns = await fresh(), a = await tab(ns);
  await a.docs('odd').set('x y/ü?#', { ok: 1 });
  assert.equal((await a.docs('odd').get('x y/ü?#')).data().ok, 1);
  await a.kv.set('habit/run?week=1 #2', '[1,2]');
  assert.equal((await a.kv.get('habit/run?week=1 #2')).data(), '[1,2]');
  assert.equal((await a.kv.get('absent')).exists, false);
  assert.deepEqual((await a.kv.list()).map(i => [i.key, i.data()]), [['habit/run?week=1 #2', '[1,2]']]);
  const blob = new Blob([new Uint8Array([1, 2, 3])], { type: 'image/png' });
  assert.equal((await a.blobs.put('pics/a b.png', blob)).bytes, 3);
  assert.deepEqual([...new Uint8Array(await (await a.blobs.get('pics/a b.png')).data().arrayBuffer())], [1, 2, 3]);
  assert.equal((await a.blobs.list({ prefix: 'pics/' })).length, 1);
});

test('cached copy serves when the network fails', async () => {
  const items = new Map();
  globalThis.localStorage = { getItem: k => items.get(k) ?? null, setItem: (k, v) => items.set(k, v), removeItem: k => items.delete(k) };
  const realFetch = globalThis.fetch;
  try {
    const ns = await fresh(), a = await tab(ns);
    await a.docs('checks').set(K, { n: 1 });
    await a.docs('checks').get(K);
    assert.equal(a.docs('checks').cached(K).data().n, 1);
    globalThis.fetch = () => Promise.reject(new TypeError('offline'));
    const s = await a.docs('checks').get(K);
    assert.equal(s.fromCache, true);
    assert.equal(s.data().n, 1);
    await assert.rejects(a.docs('checks').get('checks/2026-01-05'));
  } finally { globalThis.fetch = realFetch; delete globalThis.localStorage; }
});

test('a connect redirect is accepted only with the state this tab started', async () => {
  // Without this, a link could connect a victim's app to an attacker's store, and the victim would save data there.
  const session = new Map(), local = new Map(), realFetch = globalThis.fetch, urls = [];
  globalThis.sessionStorage = { getItem: k => session.get(k) ?? null, setItem: (k, v) => session.set(k, v), removeItem: k => session.delete(k) };
  globalThis.localStorage = { getItem: k => local.get(k) ?? null, setItem: (k, v) => local.set(k, v), removeItem: k => local.delete(k) };
  globalThis.history = { replaceState: (_, __, url) => { globalThis.location.hash = ''; urls.push(url); } };
  globalThis.fetch = (url, opts) => { if (/\/connect\/redeem|\/oauth\/token/.test(String(url))) throw new Error('redeemed an unrequested code'); return realFetch(url, opts); };
  try {
    globalThis.location = { href: 'https://app.example/page', pathname: '/page', search: '', hash: '#code=attacker', origin: 'https://app.example' };
    assert.equal(await Store.fromLocation(HOST), null, 'a code with no state must be ignored');
    assert.equal(location.hash, '', 'the code must leave the URL');
    const start = Store.connectUrl(HOST, 'my-app');
    const target = new URL(new URL(start).searchParams.get('return'));
    assert.equal(target.origin, 'https://app.example');
    const state = target.searchParams.get('ds_state');
    assert.ok(state && state.length >= 16, 'state must be unguessable');
    location.search = '?ds_state=wrong'; location.hash = '#code=attacker';
    assert.equal(await Store.fromLocation(HOST), null, 'a wrong state must be ignored');
    let redeemed = null;
    globalThis.fetch = async (url) => { redeemed = String(url); throw Object.assign(new Error('stop here'), { stop: true }); };
    location.search = `?ds_state=${state}`; location.hash = '#code=real';
    await assert.rejects(Store.fromLocation(HOST), e => e.stop);
    assert.ok(redeemed.endsWith('/oauth/token'));
    assert.equal(sessionStorage.getItem('ds_state'), null, 'state is single use');
  } finally {
    globalThis.fetch = realFetch;
    for (const name of ['sessionStorage', 'localStorage', 'history', 'location']) delete globalThis[name];
  }
});

test('a key cannot leave its route, because a URL parser collapses dot segments', async t => {
  const seen = [];
  const real = globalThis.fetch;
  globalThis.fetch = (url, options) => { seen.push(String(url)); return real(url, options); };
  t.after(() => { globalThis.fetch = real; });
  const store = new Store({ token: 'x', host: '127.0.0.1:9', ns: 'a/b/c' });
  for (const [what, run] of Object.entries({
    get: () => store.docs('items').get('../../../../grants'),
    set: () => store.docs('items').set('a/../../b', {}),
    remove: () => store.docs('items').remove('..'),
    collection: () => store.docs('..').get('whoami'),
    collection2: () => store.docs('a/../..').get('whoami'),
    kv: () => store.kv.get('../../inspect'),
    kvSet: () => store.kv.set('.', 'v'),
    blob: () => store.blobs.get('p/../../../export'),
    empty: () => store.kv.get('a//b'),
  })) {
    await assert.rejects(run, e => e.code === 'invalid_key', what);
  }
  assert.deepEqual(seen, [], 'nothing may be sent');
});

// Final review I1. A callback that throws is the app's bug. It must not turn a write that the store committed into a failure, or into a queued
// entry that flush would send again. The race: a poll reads the write's version while the write's reply is still on its way.
async function racedUpdate(subscribe, extra = {}, gap = POLL * 4) {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  const stops = subscribe(a);
  open.push(...stops);
  await sleep(POLL * 3);
  await b.docs('checks').set(K, { theirs: true });
  await sleep(gap);
  const realFetch = globalThis.fetch;
  let polls = 0;
  globalThis.fetch = async (url, opts) => {
    if (String(url).includes(ns) && String(url).includes('since=')) polls++;
    const r = await realFetch(url, opts);
    if (opts?.method === 'PATCH' && String(url).includes(ns)) {   // hold the reply until a poll has read the new version
      const before = polls;
      await until(() => polls > before, 3000);
      await sleep(POLL);
    }
    return r;
  };
  let outcome;
  try { outcome = await a.docs('checks').update(K, { mine: true }, extra).then(v => ({ ok: v }), e => ({ err: e })); } finally { globalThis.fetch = realFetch; }
  const stored = await api('GET', `/ns/${ns}/docs/checks/${K}`);
  await sleep(POLL * 4);
  return { outcome, stored, a };
}
const sawNewVersion = items => Array.isArray(items) ? items.some(i => i.version >= 2) : typeof items?.data === 'function' && items.data().mine === true;   // a list item, or a key's snapshot
const throwing = calls => (items, e) => { if (!e && sawNewVersion(items)) { calls.threw++; throw new TypeError('app bug in callback'); } };

test('a subscriber that throws does not fail a write that the store committed', async () => {
  const calls = { threw: 0 };
  const { outcome, stored } = await racedUpdate(a => [a.docs('checks').subscribe({ prefix: 'checks/' }, throwing(calls), { intervalMs: POLL })]);
  assert.equal(stored.version, 2, 'the store holds the write');
  assert.ok('ok' in outcome, `the committed write rejected with ${outcome.err}`);
});

test('a subscriber that throws does not queue a write that the store committed', async () => {
  const shelf = new Map();
  globalThis.localStorage = { get length() { return shelf.size; }, key: i => [...shelf.keys()][i] ?? null, getItem: k => shelf.get(k) ?? null, setItem: (k, v) => shelf.set(k, String(v)), removeItem: k => shelf.delete(k) };
  try {
    const calls = { threw: 0 };
    const { outcome, stored, a } = await racedUpdate(s => [s.docs('checks').subscribe({ prefix: 'checks/' }, throwing(calls), { intervalMs: POLL })], { offline: 'queue' });
    assert.equal(stored.version, 2);
    assert.ok('ok' in outcome && !outcome.ok?.queued, `the committed write came back as ${outcome.err ?? 'queued'}`);
    assert.deepEqual(a.outbox.pending(), [], 'nothing may wait to be sent again');
  } finally { delete globalThis.localStorage; }
});

test('a single-key subscriber that throws makes no unhandled rejection', async () => {
  const rejected = [], on = e => rejected.push(e), calls = { threw: 0 };
  process.on('unhandledRejection', on);
  try {
    // This page's own poll must not read b's write before a's update goes out, or the update would not merge (a would hold b's version).
    const { outcome } = await racedUpdate(a => [a.docs('checks').subscribe(K, throwing(calls), { intervalMs: 400 })], {}, 0);
    assert.ok('ok' in outcome, `the write rejected with ${outcome.err}`);
    assert.ok(calls.threw > 0, 'the race did not happen: the callback never threw');
    assert.deepEqual(rejected.map(String), [], 'a callback error escaped as an unhandled rejection');
  } finally { process.off('unhandledRejection', on); }
});

test('a subscriber that throws does not stop the other subscribers from hearing about another writer', async () => {
  const calls = { threw: 0 }, got = [], heard = (n, items) => items.some(i => i.version >= 2) && got.push(n);
  const { outcome } = await racedUpdate(a => [   // the throwing one sits between two others: whatever the order of the loop, one comes after it
    a.docs('checks').subscribe({ prefix: 'checks/' }, (items, e) => { if (!e) heard(1, items); }, { intervalMs: POLL }),
    a.docs('checks').subscribe({ prefix: 'checks/' }, throwing(calls), { intervalMs: POLL }),
    a.docs('checks').subscribe({ prefix: 'checks/' }, (items, e) => { if (!e) heard(3, items); }, { intervalMs: POLL })]);
  assert.ok('ok' in outcome, `the write rejected with ${outcome.err}`);
  assert.ok(calls.threw > 0, 'the race did not happen: the callback never threw');
  assert.deepEqual([...new Set(got)].sort(), [1, 3], 'a subscriber was cut off by another one\'s throw');
});
