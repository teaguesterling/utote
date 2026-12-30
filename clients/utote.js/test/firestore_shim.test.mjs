// The Firestore-like shim as its own file, a view over docs, with cached. Roadmap B4, the planner app's ask 2.5.
// Why: the shim was inside adapter.js, so it was part of core's surface, and it had no cached. the planner app patched
// `shim.cached` itself to draw the week before the network answers. Now firestore-shim.js is an add-on: it takes store first,
// imports nothing, and uses only documented calls. onSnapshot is how a second phone sees a change to the week, so it is tested
// through the new file against another writer.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as core from '../adapter.js';
import { firestoreLikeShim } from '../firestore-shim.js';

const { Store } = core;
globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);
const sleep = ms => new Promise(r => setTimeout(r, ms));
const K = 'checks/2026-11-02';

async function api(method, path, body) {
  const r = await fetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
const MANIFEST = app => ({ app, schema: 1, needs: { docs: { checks: { key: 'checks/{monday}', sealed: false }, weeks: { key: 'weeks/{monday}', sealed: false } } } });
async function fresh() {
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  await api('POST', `/ns/${ns}/init`, MANIFEST(app));
  return ns;
}
async function tab(ns) {
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  return Store.connect(g.connection_string);
}
async function until(fn, ms = 10000) {   // a long limit costs nothing unless the test fails, and a loaded machine is slow
  const end = Date.now() + ms;
  while (Date.now() < end) { if (await fn()) return true; await sleep(10); }
  return false;
}
function withStorage(fn) {
  return async () => {
    const items = new Map();
    globalThis.localStorage = { getItem: k => items.get(k) ?? null, setItem: (k, v) => items.set(k, v), removeItem: k => items.delete(k) };
    try { await fn(); } finally { delete globalThis.localStorage; }
  };
}

test('cached is null before any read, and after a get it is the copy, synchronously, on a plain collection', withStorage(async () => {
  const store = await tab(await fresh()), db = firestoreLikeShim(store);
  await store.docs('checks').set(K, { n: 1 });
  assert.equal(db.cached('checks/2026-01-05'), null);
  await db.doc(K).get();
  const c = db.cached(K);
  assert.equal(typeof c?.then, 'undefined', 'a plain collection answers at once, so a page can draw first');
  assert.equal(c.fromCache, true);
  assert.equal(c.exists, true);
  assert.deepEqual(c.data(), { n: 1 });
}));

test('shim.cached is docs(col).cached: the same copy, from the collection the key names', withStorage(async () => {
  const store = await tab(await fresh()), db = firestoreLikeShim(store);
  await store.docs('checks').set(K, { n: 1 });
  await store.docs('weeks').set('weeks/2026-11-02', { n: 2 });
  await db.doc(K).get();
  await db.doc('weeks/2026-11-02').get();
  assert.deepEqual(db.cached(K).data(), store.docs('checks').cached(K).data());
  assert.deepEqual(db.cached('weeks/2026-11-02').data(), { n: 2 });
}));

test('a key without <collection>/ throws, on doc, list and cached alike', () => {
  const db = firestoreLikeShim({ docs: () => { throw new Error('must not be reached'); }, can: () => true });
  for (const call of [() => db.doc('nocollection'), () => db.list('nocollection'), () => db.cached('nocollection')]) {
    assert.throws(call, /<collection>\//);
  }
});

test('onSnapshot through the new file delivers another writer\'s change', async () => {
  const ns = await fresh(), a = firestoreLikeShim(await tab(ns)), b = firestoreLikeShim(await tab(ns));
  const seen = [];
  const stop = b.doc(K).onSnapshot(s => seen.push(s), e => seen.push({ error: e }));
  try {
    await a.doc(K).set({ items: { milk: true } });
    assert.ok(await until(() => seen.some(s => s.exists && s.data()?.items?.milk === true)), 'tab b never saw the write');
    assert.ok(!seen.some(s => s.error), JSON.stringify(seen.filter(s => s.error)));
  } finally { stop(); }
});

test('adapter.js no longer exports the shim: it is an add-on, not core', () => {
  assert.equal('firestoreLikeShim' in core, false);
});

test('firestore-shim.js imports nothing: it uses only the store it is given', () => {
  const src = readFileSync(new URL('../firestore-shim.js', import.meta.url), 'utf8');
  assert.equal((src.match(/^export function firestoreLikeShim\(store\)/gm) || []).length, 1, 'the scan found the shim');
  assert.equal((src.match(/^\s*import\b|\bimport\s*\(/gm) || []).length, 0);
});
