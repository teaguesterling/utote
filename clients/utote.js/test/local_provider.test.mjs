// The browser provider against the reference daemon. The same requests go to both, and the replies must agree, so the
// provider cannot drift from the contract. Then the adapter runs on it, and an archive moves from it to the daemon unsealed by nobody.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';
import { LocalProvider, memoryBackend } from '../local-provider.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 10);
const realFetch = globalThis.fetch;
const manifestFor = app => ({ app, schema: 1, needs: { kv: {}, docs: {
  open: { key: 'open/{id}', sealed: false },
  sealed: { key: 'sealed/{id}', clear: ['status'] },
  free: { key: '{topic}/{name}', sealed: false },
} } });
const envelope = (ver, clear = {}, parents = []) => ({ clear, meta: { ver, parents }, sealed: { v: 1, alg: 'A256GCM', kid: 'k', iv: 'aXY=', ct: 'Y3Q=' } });
const stamps = v => Array.isArray(v) ? v.map(stamps) : v && typeof v === 'object'
  ? Object.fromEntries(Object.entries(v).filter(([k]) => !['updated_at', 'updated_by', 'message', 'hint', 'cursor'].includes(k)).map(([k, x]) => [k, stamps(x)])) : v;

// [method, path after the namespace, body, headers]. Each one is a promise of the contract.
const SCRIPT = [
  ['GET', '/docs/open/open/a'], ['PUT', '/docs/open/open/a', { n: 1 }], ['GET', '/docs/open/open/a'],
  ['PUT', '/docs/open/open/a', { n: 2 }, { 'If-Version': '1' }], ['PUT', '/docs/open/open/a', { n: 3 }, { 'If-Version': '1' }],
  ['PUT', '/docs/open/open/a', { n: 3 }, { 'If-Version': '0' }], ['PUT', '/docs/open/open/never', { n: 1 }, { 'If-Version': '4' }],
  ['PATCH', '/docs/open/open/a', { m: { x: 1 }, n: null }], ['PATCH', '/docs/open/open/b', { fresh: true }], ['GET', '/docs/open/open/a'],
  ['PUT', '/docs/open/nope', { n: 1 }], ['PUT', '/docs/open/open/a/b', { n: 1 }], ['PUT', '/docs/missing/x', { n: 1 }], ['PUT', '/docs/free/caf%C3%A9/one%20two', { n: 1 }],
  ['GET', '/docs/open?bodies=1'], ['GET', '/docs/open?prefix=open/b'], ['GET', '/docs/open?where=%7B%22fresh%22%3Atrue%7D'], ['GET', '/docs/open?limit=1'], ['GET', '/docs/open?limit=0'],
  ['DELETE', '/docs/open/open/b'], ['DELETE', '/docs/open/open/b'], ['GET', '/docs/open/open/b'], ['GET', '/docs/open?since=0'], ['GET', '/docs/open'],
  ['PUT', '/docs/open/open/b', { again: 1 }, { 'If-Version': '0' }], ['DELETE', '/docs/open/open/a', undefined, { 'If-Version': '1' }],
  ['PUT', '/docs/sealed/sealed/a', envelope(1)], ['PUT', '/docs/sealed/sealed/a', { plain: 1 }, { 'If-Version': '0' }],
  ['PUT', '/docs/sealed/sealed/a', envelope(2), { 'If-Version': '0' }], ['PUT', '/docs/sealed/sealed/a', envelope(1, { other: 'x' }), { 'If-Version': '0' }],
  ['PUT', '/docs/sealed/sealed/a', envelope(1, { status: 1 }), { 'If-Version': '0' }], ['PUT', '/docs/sealed/sealed/a', envelope(1, { status: 'open' }), { 'If-Version': '0' }],
  ['PUT', '/docs/sealed/sealed/a', { ...envelope(2), note: 'x' }, { 'If-Version': '1' }], ['PUT', '/docs/sealed/sealed/a', { ...envelope(2), meta: { ver: 2, parents: [], extra: 1 } }, { 'If-Version': '1' }],
  ['PATCH', '/docs/sealed/sealed/a', { n: 1 }], ['GET', '/docs/sealed?where=%7B%22status%22%3A%22open%22%7D'], ['GET', '/docs/sealed?where=%7B%22other%22%3A%22x%22%7D'], ['GET', '/docs/sealed?where=%7B%22status%22%3A1%7D'],
  ['DELETE', '/docs/sealed/sealed/a', undefined, { 'If-Version': '1' }], ['PUT', '/docs/sealed/sealed/a', envelope(1), { 'If-Version': '0' }], ['PUT', '/docs/sealed/sealed/a', envelope(3), { 'If-Version': '2' }],
  ['PUT', '/docs/sealed/sealed/later', { ...envelope(1), sealed: { v: 2, alg: 'X', kid: 'k', iv: 'a', ct: 'b', epk: 'c' } }, { 'If-Version': '0' }],
  ['PUT', '/kv/theme', { value: 'dark' }], ['PUT', '/kv/theme', { value: 1 }], ['GET', '/kv/theme'], ['GET', '/kv/none'], ['GET', '/kv'], ['DELETE', '/kv/theme'], ['DELETE', '/kv/theme'], ['GET', '/kv'],
  ['GET', '/blobs'], ['POST', '/sql', { sql: 'SELECT 1' }],
];

test('the browser provider answers the contract as the daemon does', async () => {
  const app = `lp-${unique()}`, path = `conf/${app}/one`, manifest = manifestFor(app), provider = new LocalProvider(memoryBackend());
  const call = async (fetcher, base, token, method, rest, body, headers = {}) => {
    const r = await fetcher(`${base}/ns/${path}${rest}`, { method, headers: { Authorization: `Bearer ${token}`, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers }, body: body === undefined ? undefined : JSON.stringify(body) });
    return { status: r.status, body: stamps(await r.json().catch(() => null)) };
  };
  const both = async (...request) => [await call(realFetch, BASE, ROOT, ...request), await call(provider.fetch, 'https://local.invalid', 'local', ...request)];
  for (const pair of [await both('GET', '/docs/open/open/a'), await both('POST', '/init', manifest), await both('POST', '/init', manifest), await both('GET', '/manifest')]) {
    assert.equal(pair[1].status, pair[0].status, JSON.stringify(pair));
  }
  for (const request of SCRIPT) {
    const [daemon, local] = await both(...request);
    if (request[1].startsWith('/blobs') || request[1].startsWith('/sql')) { assert.equal(local.body.error, 'capability_not_declared'); continue; }   // the daemon's manifest here declares neither either
    assert.deepEqual(local, daemon, `${request[0]} ${request[1]} ${JSON.stringify(request[2] ?? '')}`);
  }
});

const localStore = async (ns = 'demo/list/one', backend = memoryBackend(), manifest = { app: 'list', schema: 1, needs: { docs: { items: { key: '{id}' } } } }) => {
  const provider = new LocalProvider(backend);
  await provider.init(ns, manifest);
  const store = new Store({ token: 'local', host: 'local.invalid', ns, transport: provider.fetch });
  store.rights = ['write'];
  return { store, provider };
};
const key = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);

test('the adapter seals, merges and detects a conflict on the browser provider', async () => {
  const k = await key(), backend = memoryBackend(), a = await localStore('demo/list/one', backend), b = await localStore('demo/list/one', backend);
  for (const s of [a.store, b.store]) s.useKeys({ items: { key: k, kid: 'k1' } }, { vault: 'v', writer: 'w' });
  await a.store.docs('items').set('milk', { name: 'milk', done: false });
  assert.deepEqual((await b.store.docs('items').get('milk')).data(), { name: 'milk', done: false });
  await b.store.docs('items').update('milk', d => ({ ...d, done: true }));
  await assert.rejects(a.store.docs('items').set('milk', { name: 'stale' }), e => e.code === 'conflict');
  assert.equal((await a.store.docs('items').list({ bodies: true }))[0].data().done, true);
  assert.ok(!JSON.stringify([...(await backend.entries())]).includes('milk":') && !JSON.stringify((await a.provider.stored('demo/list/one')).map(d => d.body)).includes('"name"'), 'no plain text in what the provider stores');
});

test('two tabs on one store cannot both win a version', async () => {
  const k = await key(), plain = memoryBackend(), backend = { ...plain, get: async id => { await new Promise(done => setTimeout(done, 2)); return plain.get(id); } }, a = await localStore('demo/list/one', backend), b = await localStore('demo/list/one', backend);
  for (const s of [a.store, b.store]) s.useKeys({ items: { key: k, kid: 'k1' } }, { vault: 'v', writer: 'w' });
  const results = await Promise.allSettled([a.store.docs('items').set('x', { from: 'a' }), b.store.docs('items').set('x', { from: 'b' })]);
  assert.equal(results.filter(r => r.status === 'fulfilled').length, 1);
});

test('an archive restores on the browser provider, with the same bytes', async () => {
  const k = await key(), a = await localStore();
  a.store.useKeys({ items: { key: k, kid: 'k1' } }, { vault: 'v', writer: 'w' });
  await a.store.docs('items').set('milk', { name: 'milk' });
  const archive = await a.provider.exportTar('demo/list/one'), other = new LocalProvider(memoryBackend());
  await other.importTar('demo/list/two', archive);
  const store = new Store({ token: 'local', host: 'local.invalid', ns: 'demo/list/two', transport: other.fetch });
  store.useKeys({ items: { key: k, kid: 'k1' } }, { vault: 'v', writer: 'w' });
  assert.deepEqual((await store.docs('items').get('milk')).data(), { name: 'milk' });
});

test('a list made in the browser moves to a real server and opens, without sealing it again', async () => {
  const k = await key(), a = await localStore();
  a.store.useKeys({ items: { key: k, kid: 'k1' } }, { vault: 'v', writer: 'w' });
  await a.store.docs('items').set('milk', { name: 'milk' });
  await a.store.docs('items').update('milk', d => ({ ...d, done: true }));
  await a.store.docs('items').set('gone', { name: 'gone' });
  await a.store.docs('items').remove('gone');
  const before = (await a.provider.stored('demo/list/one')).find(d => d.key === 'milk').body;
  const ns = `conf/list/moved-${unique()}`;
  const r = await realFetch(`${BASE}/ns/${ns}/import`, { method: 'POST', headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/x-tar' }, body: await a.provider.exportTar('demo/list/one') });
  assert.equal(r.status, 200, await r.clone().text());
  const g = await (await realFetch(`${BASE}/grants`, { method: 'POST', headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ ns, principal: { kind: 'device', name: 'd' }, rights: ['write'] }) })).json();
  const server = await Store.connect(g.connection_string);
  server.useKeys({ items: { key: k, kid: 'k1' } }, { vault: 'v', writer: 'w' });
  assert.deepEqual((await server.docs('items').get('milk')).data(), { name: 'milk', done: true });
  assert.deepEqual((await realFetch(`${BASE}/ns/${ns}/docs/items/milk`, { headers: { Authorization: `Bearer ${ROOT}` } }).then(x => x.json())).body, before, 'the bytes did not change');
  assert.equal((await server.docs('items').update('milk', d => ({ ...d, done: false }))), 3, 'and the history continues');
  const asRoot = path => realFetch(`${BASE}/ns/${ns}${path}`, { headers: { Authorization: `Bearer ${ROOT}` } }).then(x => x.json());
  assert.equal((await asRoot('/docs/items?since=0')).items.find(i => i.key === 'gone')?.deleted, true, 'the delete moved too, so that key keeps its count');
  assert.ok(!('sealed' in (await asRoot('/manifest')).needs.docs.items), 'the collection is still sealed on the server');
});

test('an archive that holds plain text in a sealed collection is refused, and nothing is written', async () => {
  const backend = memoryBackend(), { provider } = await localStore('demo/list/one', backend);
  await backend.put('doc:demo/list/one:items:x', { collection: 'items', key: 'x', version: 1, body: { name: 'plain text' }, deleted: false, updated_at: 'now', updated_by: 'me', seq: 1 });
  const archive = await provider.exportTar('demo/list/one'), other = new LocalProvider(memoryBackend());
  await assert.rejects(other.importTar('demo/list/two', archive), e => e.error === 'not_sealed');
  assert.equal(await other.info('demo/list/two'), undefined);
});

test('a key that would leave its route is refused', async () => {
  const { provider } = await localStore();
  const r = await provider.fetch('https://local.invalid/ns/demo/list/one/docs/items/a%2F..', { method: 'GET' });
  assert.equal(r.status, 422);
});

// --- Key-bound tokens leave the server-free store alone. A store in the page has no token to bind, so no key, no ds-keys, no DPoP. ---
const PLAIN = app => ({ app, schema: 1, needs: { docs: { notes: { key: 'notes/{id}', sealed: false } } } });
const memoryShelf = () => {
  const items = new Map();
  return { items, shelf: { get length() { return items.size; }, key: i => [...items.keys()][i] ?? null, getItem: k => items.get(k) ?? null, setItem: (k, v) => { items.set(k, String(v)); }, removeItem: k => { items.delete(k); } } };
};
// Records every request that the page sends, and every IndexedDB database that it opens.
function recorder(inner, flag) {
  const sent = [], opened = [];
  const transport = async (url, init = {}) => {
    sent.push({ url: String(url), headers: Object.fromEntries(Object.entries(init.headers ?? {}).map(([k, v]) => [k.toLowerCase(), String(v)])) });
    if (flag.down) throw new TypeError('fetch failed');
    return inner(url, init);
  };
  return { sent, opened, transport, indexedDB: { open: name => { opened.push(name); throw new Error('no database should be opened'); } } };
}
// One run of the app's calls. The daemon and the provider must answer it alike.
async function scenario(make, flag) {
  const out = {}, { store, ns } = await make();
  store.rights = ['write'];
  out.created = await store.docs('notes').set('notes/a', { n: 1 });
  out.read = (await store.docs('notes').get('notes/a')).data();
  out.updated = await store.docs('notes').update('notes/a', { m: 2 });
  out.stale = await store.docs('notes').set('notes/a', { n: 9 }, { ifVersion: 1 }).catch(e => e.code);
  flag.down = true;
  out.queued = !!(await store.docs('notes').update('notes/a', { q: 3 }, { offline: 'queue' })).queued;
  out.pending = store.outbox.pending().map(e => e.key);
  flag.down = false;
  out.flushed = await store.outbox.flush();
  out.final = (await store.docs('notes').get('notes/a')).data();
  return { out, store, ns };
}

test('the server-free store sends no token class, key or DPoP, and gives the daemon\'s answers', async () => {
  const realIndexedDB = globalThis.indexedDB, realLocal = globalThis.localStorage;
  try {
    // The daemon run: a connect on a bearer grant.
    const daemonShelf = memoryShelf(); globalThis.localStorage = daemonShelf.shelf; delete globalThis.indexedDB;
    const flagD = { down: false };
    const daemon = await scenario(async () => {
      const ns = `conf/lp-${unique()}/one`;
      await realFetch(`${BASE}/ns/${ns}/init`, { method: 'POST', headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: JSON.stringify(PLAIN(ns.split('/')[1])) });
      const g = await (await realFetch(`${BASE}/grants`, { method: 'POST', headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ ns, principal: { kind: 'device', name: 'd' }, rights: ['write'] }) })).json();
      const store = await Store.connect(g.connection_string);
      const fetchThrough = (u, i) => flagD.down ? Promise.reject(new TypeError('fetch failed')) : realFetch(u, i);
      globalThis.fetch = fetchThrough;
      return { store, ns };
    }, flagD);
    globalThis.fetch = realFetch;

    // The page run: a provider as transport, with IndexedDB a recorder that refuses.
    const { items, shelf } = memoryShelf(); globalThis.localStorage = shelf;
    const backend = memoryBackend(), provider = new LocalProvider(backend), flag = { down: false };
    const rec = recorder(provider.fetch, flag); globalThis.indexedDB = rec.indexedDB;
    const ns = 'demo/lp/one', build = () => new Store({ token: 'local', host: 'local.invalid', ns, transport: rec.transport, key: { privateKey: {}, publicKey: {} } });
    await provider.init(ns, PLAIN('lp'));
    const local = await scenario(async () => ({ store: build(), ns }), flag);
    assert.deepEqual(local.out, daemon.out, 'the provider and the daemon answer the same calls alike');
    assert.equal(local.store.key, undefined, 'a key given with a transport is dropped');

    // A reload is a new Store on the same backend and the same shelf. It reads what the first one wrote.
    const reopened = build(); reopened.rights = ['write'];
    assert.deepEqual((await reopened.docs('notes').get('notes/a')).data(), local.out.final);
    // Forget with no connection string on the device opens nothing.
    await Store.forget();

    assert.ok(rec.sent.length >= 8, `only ${rec.sent.length} requests were recorded, so the checks below say little`);
    for (const r of rec.sent) {
      assert.ok(!('dpop' in r.headers), `${r.url} carries a DPoP header`);
      assert.ok(!/^dpop /i.test(r.headers.authorization ?? ''), `${r.url} uses the DPoP scheme`);
    }
    assert.deepEqual(rec.opened, [], 'no IndexedDB database was opened, so ds-keys was not either');
    assert.ok(![...items.keys(), ...items.values()].some(x => /ds-keys|dpop|jkt/i.test(x)), 'Web Storage names no key');
  } finally {
    globalThis.fetch = realFetch;
    if (realIndexedDB === undefined) delete globalThis.indexedDB; else globalThis.indexedDB = realIndexedDB;
    if (realLocal === undefined) delete globalThis.localStorage; else globalThis.localStorage = realLocal;
  }
});

test('a server-free page stores no connection string, so Store.forget has no key to delete and opens nothing', async () => {
  const realIndexedDB = globalThis.indexedDB, realLocal = globalThis.localStorage, { items, shelf } = memoryShelf(), opened = [];
  try {
    globalThis.localStorage = shelf; globalThis.indexedDB = { open: name => { opened.push(name); throw new Error('refused'); } };
    const provider = new LocalProvider(memoryBackend());
    await provider.init('demo/lp/two', PLAIN('lp'));
    const store = new Store({ token: 'local', host: 'local.invalid', ns: 'demo/lp/two', transport: provider.fetch });
    store.rights = ['write']; await store.docs('notes').set('notes/x', { n: 1 });
    assert.equal(items.get('ds'), undefined, 'the store wrote no connection string');
    await Store.forget();
    assert.deepEqual(opened, []);
  } finally {
    if (realIndexedDB === undefined) delete globalThis.indexedDB; else globalThis.indexedDB = realIndexedDB;
    if (realLocal === undefined) delete globalThis.localStorage; else globalThis.localStorage = realLocal;
  }
});
