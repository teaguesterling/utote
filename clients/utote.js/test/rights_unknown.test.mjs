// What "rights not known yet" means: store.offline. Roadmap B7, the planner app's ask 2.4.
// Why: a store reopened while unreachable carries the rights of the last answer this device saw (adapter.js reopen). The page must
// not lock or unlock its controls on that guess, and the server still decides every request. the planner app kept its own
// `store.rightsUnknown = store.offline`; this pins the documented meaning so a page can read store.offline directly.
// Test 3 pins today's limit on purpose: the roadmap's "refresh rights when the store answers again" item changes it.
import assert from 'node:assert/strict';
import { test, beforeEach, afterEach } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);

async function grant(rights) {
  const root = (method, path, body) => fetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then(r => r.json());
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  await root('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { docs: { checks: { key: 'checks/{monday}', sealed: false } } } });
  const g = await root('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights });
  return { ns, cs: g.connection_string };
}
// Reopen while every request fails as a network error would, then let requests through again.
async function reopenWhileUnreachable(cs) {
  const real = globalThis.fetch;
  globalThis.fetch = () => Promise.reject(new TypeError('offline'));
  try { return await Store.reopen(cs, true); } finally { globalThis.fetch = real; }
}

let items;
beforeEach(() => {
  items = new Map();
  globalThis.localStorage = { getItem: k => items.get(k) ?? null, setItem: (k, v) => items.set(k, v), removeItem: k => items.delete(k) };
});
afterEach(() => { delete globalThis.localStorage; });

test('a connected store: offline is false, and its rights are the store\'s answer', async () => {
  const { cs } = await grant(['read']);
  const store = await Store.connect(cs);
  assert.equal(store.offline, false);
  assert.equal(store.can('read'), true);
  assert.equal(store.can('write'), false);
});

test('reopened while unreachable: offline is true, and can() answers from the rights this device saved', async () => {
  const { ns, cs } = await grant(['read', 'write']);
  const store0 = await Store.connect(cs);   // saves ds-rights for this store
  items.set(`ds-rights:${store0.base}:${ns}`, JSON.stringify(['read']));   // the last answer this device saw, older than the grant
  const store = await reopenWhileUnreachable(cs);
  assert.equal(store.offline, true);
  assert.deepEqual(store.rights, ['read']);
  assert.equal(store.can('write'), false, 'a guess from the saved answer, not the grant');
});

test('today: an offline store keeps its saved rights after the store answers again (B7; the roadmap\'s refresh item changes this)', async () => {
  const { ns, cs } = await grant(['read', 'write']);
  const store0 = await Store.connect(cs);
  items.set(`ds-rights:${store0.base}:${ns}`, JSON.stringify(['read']));
  const store = await reopenWhileUnreachable(cs);
  assert.equal((await store.docs('checks').get('checks/2026-11-02')).exists, false, 'the store answers again');
  assert.equal(store.offline, true);
  assert.deepEqual(store.rights, ['read']);
  assert.equal((await Store.reopen(cs, true)).can('write'), true, 'reopening confirms the rights');
});

test('can() offline is a guess, never a permission: a write it allows is still refused by the store', async () => {
  const { ns, cs } = await grant(['read']);
  const store0 = await Store.connect(cs);
  items.set(`ds-rights:${store0.base}:${ns}`, JSON.stringify(['read', 'write']));   // a stale yes
  const store = await reopenWhileUnreachable(cs);
  assert.equal(store.can('write'), true);
  await assert.rejects(store.docs('checks').set('checks/2026-11-02', { n: 1 }), e => e.status === 403 && e.code === 'forbidden');
});
