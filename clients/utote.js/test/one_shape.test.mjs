// One shape for get, a missing item and list, on docs, kv and blobs. Roadmap B3.
// Why: docs.get gave {exists, version, data()}, kv.get a bare value or null, and blobs.get a Blob or a not_found throw. A caller had to
// remember three ways to ask "is it there?". Now get gives {exists, data()} on all three, and a missing item never throws. list takes
// { prefix } on all three and gives [{key, …}]. An old blobs.list('pics/') would read as no prefix and list everything, silently, so
// a string is refused before any request. The break no guard can see, a bare `if (v)` on kv.get, is first in CHANGELOG.md.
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
// Two blob prefixes and two kv key families, so a list that ignores its prefix returns too much.
const MANIFEST = app => ({ app, schema: 1, needs: { kv: {}, docs: { checks: { key: 'checks/{monday}', sealed: false } },
  blobs: { pics: { prefix: 'pics/', types: ['image/*'] }, notes: { prefix: 'notes/', types: ['text/*'] } } } });
async function store() {
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  await api('POST', `/ns/${ns}/init`, MANIFEST(app));
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  return Store.connect(g.connection_string);
}
// A store whose requests go to a stub that records them, so a refusal can be shown to send nothing.
function stubbed() {
  const sent = [];
  const transport = async (url, init) => { sent.push({ url, method: init.method }); return new Response('{"items":[]}', { status: 200, headers: { 'Content-Type': 'application/json' } }); };
  return { store: new Store({ token: 't', host: 'stub.example', ns: 'a/b/c', transport }), sent };
}
const png = bytes => new Blob([new Uint8Array(bytes)], { type: 'image/png' });

test('get on a present item: exists is true and data() is the item, on docs, kv and blobs', async () => {
  const s = await store();
  await s.docs('checks').set('checks/2026-11-02', { n: 1 });
  await s.kv.set('theme', 'dark');
  const put = await s.blobs.put('pics/a.png', png([1, 2, 3]));
  const d = await s.docs('checks').get('checks/2026-11-02'), k = await s.kv.get('theme'), b = await s.blobs.get('pics/a.png');
  assert.equal(d.exists, true); assert.deepEqual(d.data(), { n: 1 });
  assert.equal(k.exists, true); assert.equal(k.data(), 'dark');
  assert.equal(b.exists, true);
  assert.ok(b.data() instanceof Blob);
  assert.deepEqual([...new Uint8Array(await b.data().arrayBuffer())], [1, 2, 3]);
  // The server's names, the same as on a list item: one naming in both places.
  assert.equal(b.sha256, put.sha256);
  assert.equal(b.content_type, 'image/png');
});

test('an empty string still reads as present: exists, not the value, says it is there', async () => {
  const s = await store();   // a kv value is a string (CONTRACT §3), so '' is the one falsy value
  await s.kv.set('empty', '');
  const k = await s.kv.get('empty');
  assert.equal(k.exists, true);
  assert.equal(k.data(), '');
});

test('get on a missing item: exists is false, data() is null, and nothing throws, on docs, kv and blobs', async () => {
  const s = await store();
  for (const snap of [await s.docs('checks').get('checks/2026-01-05'), await s.kv.get('absent'), await s.blobs.get('pics/absent.png')]) {
    assert.equal(snap.exists, false);
    assert.equal(snap.data(), null);
  }
});

test('every get snapshot has exists and data(), as docs.get does', async () => {
  const s = await store();
  await s.kv.set('theme', 'dark');
  await s.blobs.put('pics/a.png', png([1]));
  const shape = snap => ({ exists: typeof snap.exists, data: typeof snap.data });
  const want = shape(await s.docs('checks').get('checks/2026-11-02'));
  assert.deepEqual(want, { exists: 'boolean', data: 'function' });
  for (const snap of [await s.kv.get('theme'), await s.kv.get('absent'), await s.blobs.get('pics/a.png'), await s.blobs.get('pics/absent.png')]) {
    assert.deepEqual(shape(snap), want);
  }
});

test('kv.list({ prefix }) returns only that prefix, as [{key, data()}] sorted by key', async () => {
  const s = await store();
  for (const [k, v] of [['habit/run', '3'], ['habit/bike', '1'], ['theme', 'dark'], ['habitual', 'x']]) await s.kv.set(k, v);
  const items = await s.kv.list({ prefix: 'habit/' });
  assert.deepEqual(items.map(i => i.key), ['habit/bike', 'habit/run']);
  assert.deepEqual(items.map(i => i.data()), ['1', '3']);
  assert.deepEqual((await s.kv.list()).map(i => i.key), ['habit/bike', 'habit/run', 'habitual', 'theme']);
  assert.deepEqual(await s.kv.list({ prefix: 'none/' }), []);
});

test('kv.list sorts by key even when the server sends its map in another order', async () => {
  // utotepy happens to send keys in order, so a real daemon cannot show this. The contract does not specify the order (§3).
  const transport = async () => new Response('{"items":{"b":"2","c":"3","a":"1"}}', { status: 200, headers: { 'Content-Type': 'application/json' } });
  const s = new Store({ token: 't', host: 'stub.example', ns: 'a/b/c', transport });
  assert.deepEqual((await s.kv.list()).map(i => i.key), ['a', 'b', 'c']);
});

test('kv.all is gone: list replaces it', async () => {
  const s = await store();
  assert.equal(s.kv.all, undefined);
});

test('blobs.list({ prefix }) returns only that prefix, with the server fields unchanged', async () => {
  const s = await store();
  const put = await s.blobs.put('pics/a.png', png([1, 2]));
  await s.blobs.put('notes/n.txt', new Blob(['hi'], { type: 'text/plain' }));
  const items = await s.blobs.list({ prefix: 'pics/' });
  assert.deepEqual(items.map(i => i.key), ['pics/a.png']);
  assert.equal(items[0].bytes, 2);
  assert.equal(items[0].sha256, put.sha256);
  assert.equal(items[0].content_type, 'image/png');
  assert.equal(typeof items[0].updated_at, 'string');
  assert.deepEqual((await s.blobs.list()).map(i => i.key).sort(), ['notes/n.txt', 'pics/a.png']);
});

test('list accepts { prefix } with no prototype, as req and raw accept their options', async () => {
  const transport = async () => new Response('{"items":{"a/1":"x","b/1":"y"}}', { status: 200, headers: { 'Content-Type': 'application/json' } });
  const s = new Store({ token: 't', host: 'stub.example', ns: 'a/b/c', transport });
  const options = Object.assign(Object.create(null), { prefix: 'a/' });
  assert.deepEqual((await s.kv.list(options)).map(i => i.key), ['a/1']);
  const { store: b, sent } = stubbed();
  await b.blobs.list(options);
  assert.equal(sent.length, 1);
  assert.match(sent[0].url, /prefix=a%2F/);
});

test('list given a string, the old blobs.list shape, is refused with invalid_options and sends nothing', async () => {
  const { store: s, sent } = stubbed();
  await assert.rejects(s.blobs.list('pics/'), e => e.status === 422 && e.code === 'invalid_options');
  await assert.rejects(s.kv.list('habit/'), e => e.status === 422 && e.code === 'invalid_options');
  await assert.rejects(s.blobs.list({ prefix: 'pics/', bodies: true }), e => e.code === 'invalid_options');
  assert.equal(sent.length, 0);
});
