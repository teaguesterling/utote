// A paged list reads a change feed, so one key can come back twice, and a delete can arrive after the key was returned.
// The promise: each key appears once, at its newest version, and a deleted key does not appear.
import assert from 'node:assert/strict';
import { test, afterEach } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';

globalThis.crypto ??= webcrypto;
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

const item = (key, version, deleted) => ({ key, version, ...(deleted ? { deleted: true } : {}) });
// Each GET gets the next page. The last page says there is no more.
async function listOf(pages, opts) {
  let n = 0;
  globalThis.fetch = async () => {
    const items = pages[n++];
    return new Response(JSON.stringify({ items, cursor: String(n), has_more: n < pages.length }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  const got = await new Store({ token: 't', host: 'x.example', ns: 'h/a/m' }).docs('c').list(opts);
  assert.equal(n, pages.length, 'every page was read');
  return got.map(({ key, version }) => ({ key, version }));
}

test('a key changed during paging appears once, at its newest version', async () => {
  assert.deepEqual(await listOf([[item('a', 1), item('b', 1)], [item('a', 2)]]), [{ key: 'a', version: 2 }, { key: 'b', version: 1 }]);
});

test('a late tombstone removes a key already returned', async () => {
  assert.deepEqual(await listOf([[item('a', 1), item('b', 1)], [item('b', 2, true)]]), [{ key: 'a', version: 1 }]);
});

test('a key deleted then created again appears once', async () => {
  assert.deepEqual(await listOf([[item('a', 1)], [item('a', 2, true), item('a', 3)]]), [{ key: 'a', version: 3 }]);
});

test('an older repeat does not replace a newer version', async () => {
  assert.deepEqual(await listOf([[item('a', 3)], [item('a', 2)]]), [{ key: 'a', version: 3 }]);
});

// The daemon takes limit, which the adapter does not send, so this test adds it. A write lands between the two pages.
test('against the daemon: a key written between pages appears once', async () => {
  const { DS_BASE_URL: BASE, DS_ROOT_TOKEN: ROOT } = process.env;
  const call = async (method, path, body) => {
    const r = await realFetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
    assert.ok(r.ok, `${method} ${path} -> ${r.status}`);
    return r.json();
  };
  const app = `app-${Math.random().toString(36).slice(2, 10)}`, ns = `conf/${app}/i-1`;
  await call('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { docs: { checks: { key: 'checks/{day}', sealed: false } } } });
  const g = await call('POST', '/grants', { ns, principal: { kind: 'device', name: 'tab' }, rights: ['write'] });
  const store = await Store.connect(g.connection_string), checks = store.docs('checks');
  for (const day of ['01', '02', '03']) await checks.set(`checks/2026-11-${day}`, { day });
  let reads = 0;
  globalThis.fetch = async (url, init = {}) => {
    const r = await realFetch(String(url) + (String(url).includes('?') ? '&' : '?') + 'limit=2', init);
    if (reads++ === 0) await call('PUT', `/ns/${ns}/docs/checks/checks/2026-11-01`, { day: 'changed' });   // after page 1 was read
    return r;
  };
  const got = await checks.list();
  assert.ok(reads >= 2, 'the list needed more than one page');
  assert.deepEqual(got.map(i => i.key).sort(), ['checks/2026-11-01', 'checks/2026-11-02', 'checks/2026-11-03']);
});

// A sealed list opens each item. An item below the highest version this device saw is late or a rollback, and get decides.
// If get finds no document, a key that an earlier page returned must go.
test('a sealed list drops a key whose repeat below the floor has no document', async () => {
  const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  const store = new Store({ token: 't', host: 'x.example', ns: 'h/a/m' });
  store.useKeys({ c: { key: await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']), kid: 'k1' } }, { vault: 'v-1' });
  let envelope, version;
  globalThis.fetch = async (url, init = {}) => {
    if (init.method === 'PUT') { envelope = JSON.parse(init.body); version = envelope.meta.ver; return json(200, { version }); }
    return json(404, { error: 'not_found' });
  };
  await store.docs('c').set('a', { x: 1 });
  assert.ok(envelope, 'the write produced a sealed body');
  let n = 0;
  globalThis.fetch = async (url) => {
    if (!String(url).includes('/docs/c?')) return json(404, { error: 'not_found' });   // get finds no document
    n++;
    if (n === 2) store.high.set('c/a', version + 5);   // after page 1: this device has now seen a newer version
    return json(200, { items: [{ key: 'a', version, body: envelope }], cursor: String(n), has_more: n < 2 });
  };
  const got = await store.docs('c').list({ bodies: true });
  assert.equal(n, 2, 'both pages were read');
  assert.deepEqual(got.map(i => i.key), [], 'a key with no document must not stay in the result');
});
