// A missing item means not_found only (roadmap, "A missing item means not_found only"; datastore, 2026-11-11; B10).
// Why: get on docs, kv and blobs answered exists:false for any 404. On a relay, kv is undeclared, so kv.get said "no such
// key" where the truth is "this store has no kv". A page then writes defaults that can never be saved, or shows an empty
// state for a store that cannot hold the data at all. Only not_found means the item is missing. Every other 404 code
// (capability_not_declared, unknown_collection, not_initialized) is a fault in the store or the app, and get throws it.
// A missing item still reads as exists:false: test/one_shape.test.mjs pins that.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);

async function api(method, path, body) {
  const r = await fetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
// Docs only, as on a relay: no kv and no blobs.
const MANIFEST = app => ({ app, schema: 1, needs: { docs: { checks: { key: 'checks/{monday}', sealed: false } } } });
async function store({ init = true } = {}) {
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  if (init) await api('POST', `/ns/${ns}/init`, MANIFEST(app));
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  return Store.connect(g.connection_string);
}
const code = c => e => e.code === c && e.status === 404;

test('kv.get on a store that does not declare kv throws capability_not_declared, not exists:false', async () => {
  const s = await store();
  await assert.rejects(s.kv.get('theme'), code('capability_not_declared'));
});

test('blobs.get on a store that does not declare blobs throws capability_not_declared, not exists:false', async () => {
  const s = await store();
  await assert.rejects(s.blobs.get('pics/a.png'), code('capability_not_declared'));
});

test('docs.get on a collection the manifest does not declare throws unknown_collection, not exists:false', async () => {
  const s = await store();
  await assert.rejects(s.docs('nosuch').get('nosuch/1'), code('unknown_collection'));
});

test('docs.get before init throws not_initialized, not exists:false', async () => {
  const s = await store({ init: false });
  await assert.rejects(s.docs('checks').get('checks/2026-11-02'), code('not_initialized'));
});

test('a missing doc in a declared collection still reads as exists:false', async () => {
  const s = await store();
  const snap = await s.docs('checks').get('checks/2026-11-02');
  assert.equal(snap.exists, false);
  assert.equal(snap.data(), null);
});

// A 404 with no JSON code, such as a proxy's own page for a wrong host or path, is not "no such item". It throws.
test('a bare 404 with no error code throws on docs, kv and blobs get, and does not read as missing', async () => {
  const transport = async () => new Response('<html>404 Not Found</html>', { status: 404, headers: { 'Content-Type': 'text/html' } });
  const s = new Store({ token: 't', host: 'stub.example', ns: 'a/b/c', transport });
  for (const [what, call] of [['docs', () => s.docs('checks').get('checks/2026-11-02')], ['kv', () => s.kv.get('theme')], ['blobs', () => s.blobs.get('pics/a.png')]])
    await assert.rejects(call(), e => e.status === 404 && e.code !== 'not_found', what);
});
