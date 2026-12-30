// Store.open(ns): open this device's saved connection only if it is for that namespace. Roadmap B5, the planner app's ask 2.1.
// Why: a page that keeps two stores apart (the planner app's preview opens only example/week-planner/check for one collection)
// read localStorage 'ds' itself, parsed the string and compared the namespace before Store.reopen. So the page knew the storage key
// and the string's format. open does that here. It reads only the saved string: never the fragment or location, and it redeems
// nothing, because a store's host is never read from a link. A saved string for another namespace, or a malformed one, gives null
// and sends nothing.
import assert from 'node:assert/strict';
import { test, beforeEach, afterEach } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN, HOST = new URL(BASE).host;
const unique = () => Math.random().toString(36).slice(2, 12);

async function api(method, path, body) {
  const r = await fetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
async function grant() {
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  await api('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { docs: { checks: { key: 'checks/{monday}', sealed: false } } } });
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  return { ns, cs: g.connection_string };
}

// A localStorage stand-in, and a fetch that records every request the adapter sends after setup.
let items, sent, realFetch;
beforeEach(() => {
  items = new Map();
  globalThis.localStorage = { getItem: k => items.get(k) ?? null, setItem: (k, v) => items.set(k, v), removeItem: k => items.delete(k) };
  realFetch = globalThis.fetch; sent = [];
  globalThis.fetch = (url, init) => { sent.push(String(url)); return realFetch(url, init); };
});
afterEach(() => { globalThis.fetch = realFetch; delete globalThis.localStorage; delete globalThis.location; });

test('the saved string for this namespace opens, with the rights the store gives', async () => {
  const { ns, cs } = await grant();
  items.set('ds', cs);
  const store = await Store.open(ns);
  assert.ok(store instanceof Store);
  assert.equal(store.ns, ns);
  assert.equal(store.can('write'), true);   // the store reports a write grant as ['read', 'write']
  assert.equal(store.offline, false);
});

test('no saved string: null, and no request', async () => {
  assert.equal(await Store.open('conf/app/i-1'), null);
  assert.deepEqual(sent, []);
});

test('a saved string for another namespace, a prefix of it, or a longer one: null, and no request', async () => {
  for (const saved of ['conf/app/i-2', 'conf/app', 'conf/app/i-10']) {
    items.set('ds', `ds://tok@${HOST}/${saved}`);
    assert.equal(await Store.open('conf/app/i-1'), null, saved);
  }
  assert.deepEqual(sent, []);
});

test('a malformed saved string, or one whose host is not a host name: null, and no request', async () => {
  for (const saved of ['not a connection string', 'ds://tok@evil.example:99999/conf/app/i-1', 'ds://tok@a_b/conf/app/i-1']) {
    items.set('ds', saved);
    assert.equal(await Store.open('conf/app/i-1'), null, saved);
  }
  assert.deepEqual(sent, []);
});

test('key names where the string is saved', async () => {
  const { ns, cs } = await grant();
  items.set('other', cs);
  assert.equal(await Store.open(ns), null, 'the default key is ds');
  assert.equal((await Store.open(ns, { key: 'other' }))?.ns, ns);
});

test('a #code fragment is not read: open returns the saved store and leaves the fragment alone', async () => {
  const { ns, cs } = await grant();
  items.set('ds', cs);
  const hash = '#code=from-a-link&invite=1&host=evil.example';
  globalThis.location = { hash, search: '', pathname: '/', origin: 'https://app.example', href: 'https://app.example/' + hash };
  const store = await Store.open(ns);
  assert.equal(store?.ns, ns);
  assert.equal(globalThis.location.hash, hash);
  assert.ok(sent.every(u => u.startsWith(BASE) && !u.includes('/oauth/')), sent.join(' '));
});

test('offline: an unreachable store opens with the rights of its last answer', async () => {
  const ns = 'conf/app/i-offline', host = '127.0.0.1:9';   // the discard port: nothing answers
  items.set('ds', `ds://tok@${host}/${ns}`);
  items.set(`ds-rights:http://${host}:${ns}`, '["read"]');
  const store = await Store.open(ns, { offline: true });
  assert.equal(store?.offline, true);
  assert.deepEqual(store.rights, ['read']);
  await assert.rejects(Store.open(ns), 'without offline, an unreachable store is an error');
});

test('a namespace that is not a non-empty string is refused with invalid_namespace', async () => {
  for (const ns of [undefined, '', 42, null]) {
    await assert.rejects(Store.open(ns), e => e.status === 422 && e.code === 'invalid_namespace', String(ns));
  }
});
