// The sealed client against a real daemon. The server is trusted only to store bytes, so these tests
// change its replies on the way back: a client that accepts a changed reply has no seal at all.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash, webcrypto } from 'node:crypto';
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Store } from '../adapter.js';
import { firestoreLikeShim } from '../firestore-shim.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);
const MONDAY = '2026-11-09', K = `weeks/${MONDAY}`, K2 = 'weeks/2026-11-16';
const realFetch = globalThis.fetch;

async function api(method, path, body, headers = {}) {
  const r = await realFetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json', ...headers }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
const MANIFEST = app => ({ app, schema: 1, needs: { docs: {
  weeks: { key: 'weeks/{monday}', clear: ['monday'] },
  notes: { key: 'notes/{id}' },
  plain: { key: 'plain/{id}', sealed: false },
  meta: { key: 'meta/{id}', clear: ['b', 'a', 'sealed'] },
  topics: { key: '{topic}/{name}', clear: ['topic'] },
} } });
const newKey = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
const keysFor = key => ({ weeks: { key, kid: 'k1', clear: ['monday'] }, notes: { key, kid: 'k1' } });

async function fresh(path = `conf/app-${unique()}/i-${unique()}`) {
  await api('POST', `/ns/${path}/init`, MANIFEST(path.split('/')[1]));
  return path;
}
const vaultOf = ns => `v-${ns}`;       // made with the key, and kept with it. Each instance has its own.
async function tab(ns, key, rights = ['write'], options) {
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights });
  const store = await Store.connect(g.connection_string);
  store.useKeys(keysFor(key), { vault: vaultOf(ns), plain: ['plain'], ...options });
  return store;
}
const raw = (ns, key = K, col = 'weeks') => api('GET', `/ns/${ns}/docs/${col}/${key}`);

// Replaces the server's JSON reply to requests that match. Everything else reaches the daemon.
async function withReply(match, change, run) {
  globalThis.fetch = async (url, init = {}) => {
    const r = await realFetch(url, init);
    if (!match(String(url), init.method ?? 'GET') || !r.ok) return r;
    const out = change(await r.json());
    return new Response(JSON.stringify(out), { status: r.status, headers: { 'Content-Type': 'application/json' } });
  };
  try { return await run(); } finally { globalThis.fetch = realFetch; }
}
const readOf = key => (url, method) => method === 'GET' && url.split('?')[0].endsWith(`/docs/weeks/${key}`);
function withStorage(run, items = new Map()) {
  globalThis.localStorage = { getItem: k => items.get(k) ?? null, setItem: (k, v) => items.set(k, String(v)), removeItem: k => items.delete(k) };
  return Promise.resolve(run(items)).finally(() => { delete globalThis.localStorage; });
}
const sealFailed = e => e.code === 'seal_failed';

// --- the ordinary path ---

test('the server receives only clear fields and an envelope', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  assert.equal(await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'marker-soup' }), 1);
  const stored = await raw(ns);
  assert.deepEqual(Object.keys(stored.body).sort(), ['clear', 'meta', 'sealed']);
  assert.deepEqual(stored.body.clear, { monday: MONDAY });
  assert.deepEqual(Object.keys(stored.body.meta).sort(), ['parents', 'ver']);
  assert.deepEqual(Object.keys(stored.body.sealed).sort(), ['alg', 'ct', 'iv', 'kid', 'v']);
  assert.equal(stored.body.meta.ver, 1);
  assert.equal(stored.body.sealed.alg, 'A256GCM');
  assert.ok(!JSON.stringify(stored).includes('marker-soup'), 'the plain text reached the server');
  assert.deepEqual((await a.docs('weeks').get(K)).data(), { monday: MONDAY, dinner: 'marker-soup' });
});

test('a second device with the same key reads it, and each write uses a new iv', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  const first = (await raw(ns, 'notes/1', 'notes')).body.sealed.iv;
  await a.docs('notes').set('notes/1', { n: 1 });
  const second = (await raw(ns, 'notes/1', 'notes')).body.sealed.iv;
  assert.notEqual(first, second);
  assert.equal((await b.docs('notes').get('notes/1')).data().n, 1);
});

test('a body of about 700 KiB survives', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), text = 'x'.repeat(700 * 1024);
  await a.docs('notes').set('notes/big', { text });
  assert.equal((await a.docs('notes').get('notes/big')).data().text.length, text.length);
});

test('a plain collection on the same store stays plain', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  await a.docs('plain').set('plain/1', { n: 1 });
  assert.equal((await raw(ns, 'plain/1', 'plain')).body.n, 1);
});

test('a body that is not an object is refused before any request', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  await assert.rejects(a.docs('notes').set('notes/1', [1]), e => e.code === 'invalid_body');
  assert.deepEqual((await a.docs('notes').list()), []);
});

test('a document may hold fields called clear, meta and sealed, because they never meet the envelope', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key);
  const doc = { clear: 'c', meta: { m: 1 }, sealed: true, _sealed: 'old name' };
  await a.docs('notes').set('notes/1', doc);
  assert.deepEqual((await a.docs('notes').get('notes/1')).data(), doc);
  a.useKeys({ meta: { key, kid: 'k1', clear: ['sealed'] } }, { vault: vaultOf(ns) });
  await a.docs('meta').set('meta/1', { sealed: 'readable', meta: 'hidden' });
  const stored = await raw(ns, 'meta/1', 'meta');
  assert.deepEqual(stored.body.clear, { sealed: 'readable' });
  assert.ok(!JSON.stringify(stored).includes('hidden'));
  assert.deepEqual((await a.docs('meta').get('meta/1')).data(), { sealed: 'readable', meta: 'hidden' });
});

test('where on a clear field finds the document', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('weeks');
  await d.set(K, { monday: MONDAY, dinner: 'one' });
  await d.set(K2, { monday: '2026-11-16', dinner: 'two' });
  assert.deepEqual((await d.list({ where: { monday: MONDAY }, bodies: true })).map(i => i.data().dinner), ['one']);
});

// --- the format, which another language must be able to produce ---

// Made with Python's cryptography package and json.dumps, not this adapter. Key bytes 0..31, iv bytes 100..111, then 112..123.
// CONTRACT.md holds the same values, and a test below compares them.
const VECTOR_AAD = '{"clear":{"monday":"2026-11-09"},"collection":"weeks","key":"weeks/2026-11-09","kid":"k1","meta":{"parents":[],"ver":1},"vault":"v-vector"}';
const VECTOR = {"clear": {"monday": "2026-11-09"}, "meta": {"ver": 1, "parents": []}, "sealed": {"v": 1, "alg": "A256GCM", "kid": "k1", "iv": "ZGVmZ2hpamtsbW5v", "ct": "Mzm6Bw2IdKQeGX2MswsEmDDgPCqpH5wH1/PRZNuB0jr9nSWybii7JoreDlqeNqW9OXe4xVc4KFyOlMKJjvWHsCiu6T7kfRY0ukLdcEW7A9xUSCUEl+u99u+rFLkngVmzGevo3XMF+xixV6zl"}};
const VECTOR_ID = 'fe355df8066b7d1e2febff39e15527cefa849274adaffd0d8753205fa8c68e63';
const VECTOR_2 = {"clear": {"monday": "2026-11-09"}, "meta": {"ver": 2, "parents": ["fe355df8066b7d1e2febff39e15527cefa849274adaffd0d8753205fa8c68e63"]}, "sealed": {"v": 1, "alg": "A256GCM", "kid": "k1", "iv": "cHFyc3R1dnd4eXp7", "ct": "bKXeRseovg5kURS2uC7fst8V/60m6Djf0qxEaGSVYUwGYh+j6eIWHObMBRpR9oeb2tGQaYlubsM4oG6yjm+DdxX5dZ56k3J3O+6gRPixwogyNLn9ySfthyY5AA93y5ESwKEzlTH5nUco94Ha"}};
const VECTOR_2_ID = '14e927db60f3534d2c9842183b41bd9f0a708dfdf93e3fdba30304f1afeb59a6';
// Text outside ASCII, written raw and not escaped. Python's default json.dumps escapes it, which is why the contract says so.
const VECTOR_3_AAD = '{"clear":{"topic":"café 😀"},"collection":"topics","key":"café/😀 1","kid":"k1","meta":{"parents":[],"ver":1},"vault":"v-vector"}';
const VECTOR_3 = {"clear": {"topic": "café 😀"}, "meta": {"ver": 1, "parents": []}, "sealed": {"v": 1, "alg": "A256GCM", "kid": "k1", "iv": "fH1+f4CBgoOEhYaH", "ct": "J0qbvyp5SHy0uyY2JlqktXpf9dtQqtGHUbFxpjYscI9m9m7+hBmTdoZzJ8lEpQr+M526I9rVMksAsiastI6Yo2E1e3pLBtudkIX+wYwvu8mLvSS+Wu+8rU3LKZrlGUDQOB0a3GVjJrPkGTEdccE="}};
const VECTOR_3_KEY = 'café/😀 1';
const VECTOR_3_ID = 'c97593729d32ac910ea6a57194c6396fcc6c828965add2c14e1702678c91206f';
const VECTOR_OPTIONS = { vault: 'v-vector', writer: 'w-vector' };
const vectorKey = usages => crypto.subtle.importKey('raw', Uint8Array.from({ length: 32 }, (_, i) => i), 'AES-GCM', false, usages);
const bytes = text => Uint8Array.from(Buffer.from(text, 'base64'));
const decrypts = async (e, aad) => new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes(e.iv), additionalData: new TextEncoder().encode(aad) }, await vectorKey(['decrypt']), bytes(e.ct)));
// The version id, worked out here without the adapter: sha256 of the whole body, with sorted keys and no spaces.
const sorted = v => Array.isArray(v) ? v.map(sorted) : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map(k => [k, sorted(v[k])])) : v;
const idOf = body => createHash('sha256').update(JSON.stringify(sorted(body))).digest('hex');

test('envelopes made by another implementation open, at any path', async () => {
  const ns = await fresh(), a = await tab(ns, await vectorKey(['encrypt', 'decrypt']), ['write'], VECTOR_OPTIONS);
  await api('PUT', `/ns/${ns}/docs/weeks/${K}`, VECTOR, { 'If-Version': '0' });
  assert.deepEqual((await a.docs('weeks').get(K)).data(), { monday: MONDAY, dinner: 'soup' });
  await api('PUT', `/ns/${ns}/docs/weeks/${K}`, VECTOR_2, { 'If-Version': '1' });
  assert.deepEqual((await a.docs('weeks').get(K)).data(), { monday: MONDAY, dinner: 'stew' });
});

test('a written envelope binds exactly the documented bytes', async () => {
  const ns = await fresh(), a = await tab(ns, await vectorKey(['encrypt', 'decrypt']), ['write'], VECTOR_OPTIONS);
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'soup' });
  const inner = JSON.parse(await decrypts((await raw(ns)).body.sealed, VECTOR_AAD));
  assert.deepEqual(inner.data, { dinner: 'soup' });
  assert.equal(inner.writer, 'w-vector');
  assert.deepEqual(Object.keys(inner).sort(), ['data', 'writer', 'written_at']);
});

test('a write names the hash of the version it replaces, by the same rule as another implementation', async () => {
  const ns = await fresh(), a = await tab(ns, await vectorKey(['encrypt', 'decrypt']), ['write'], VECTOR_OPTIONS);
  await api('PUT', `/ns/${ns}/docs/weeks/${K}`, VECTOR, { 'If-Version': '0' });
  await a.docs('weeks').update(K, () => ({ monday: MONDAY, dinner: 'stew' }));
  const { meta, sealed } = (await raw(ns)).body;
  assert.deepEqual(meta.parents, [VECTOR_ID]);
  const aad = VECTOR_AAD.replace('"parents":[]', `"parents":["${VECTOR_ID}"]`).replace('"ver":1', '"ver":2');
  assert.equal(JSON.parse(await decrypts(sealed, aad)).data.dinner, 'stew');
  assert.equal(idOf(VECTOR), VECTOR_ID, 'the rule in this test differs from the vector');
  assert.equal(idOf(VECTOR_2), VECTOR_2_ID, 'the rule in this test differs from the vector');
});

test('the binding sorts clear fields, in any order the app gives them', async () => {
  const ns = await fresh(), a = await tab(ns, await vectorKey(['encrypt', 'decrypt']), ['write'], VECTOR_OPTIONS);
  a.useKeys({ meta: { key: a.seals.get('weeks').key, kid: 'k1', clear: ['b', 'a'] } }, VECTOR_OPTIONS);
  await a.docs('meta').set('meta/1', { b: 'two', a: 'é', secret: 1 });
  const { sealed } = (await raw(ns, 'meta/1', 'meta')).body;
  const inner = await decrypts(sealed, '{"clear":{"a":"é","b":"two"},"collection":"meta","key":"meta/1","kid":"k1","meta":{"parents":[],"ver":1},"vault":"v-vector"}');
  assert.deepEqual(JSON.parse(inner).data, { secret: 1 });
});

test('text outside ASCII binds the same bytes in another implementation', async () => {
  const ns = await fresh(), key = await vectorKey(['encrypt', 'decrypt']), a = await tab(ns, key, ['write'], VECTOR_OPTIONS);
  a.useKeys({ topics: { key, kid: 'k1', clear: ['topic'] } }, VECTOR_OPTIONS);
  await api('PUT', `/ns/${ns}/docs/topics/${VECTOR_3_KEY.split('/').map(encodeURIComponent).join('/')}`, VECTOR_3, { 'If-Version': '0' });
  assert.deepEqual((await a.docs('topics').get(VECTOR_3_KEY)).data(), { topic: 'café 😀', note: 'thé' });
  assert.equal(idOf(VECTOR_3), VECTOR_3_ID, 'the rule in this test differs from the vector');
  await a.docs('topics').update(VECTOR_3_KEY, doc => ({ ...doc, note: 'thé 2' }));
  const { body } = await api('GET', `/ns/${ns}/docs/topics/${VECTOR_3_KEY.split('/').map(encodeURIComponent).join('/')}`);
  assert.deepEqual(body.meta.parents, [VECTOR_3_ID]);
  const aad = VECTOR_3_AAD.replace('"parents":[]', `"parents":["${VECTOR_3_ID}"]`).replace('"ver":1', '"ver":2');
  assert.equal(JSON.parse(await decrypts(body.sealed, aad)).data.note, 'thé 2');
});

test('the shim passes set options through, so a page can create only', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  const { doc } = firestoreLikeShim(a);
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'real' });
  await assert.rejects(doc(K).set({ monday: MONDAY, dinner: 'draft' }, { ifVersion: 0 }), e => e.code === 'conflict');
  assert.equal((await a.docs('weeks').get(K)).data().dinner, 'real');
});

test('update with a function on a plain collection throws, and writes nothing', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  await assert.rejects(a.docs('plain').update('plain/1', () => ({ n: 1 })), e => e.code === 'invalid_body' && e.status === 422 && e.hint.includes('merge patch'));
  await assert.rejects(api('GET', `/ns/${ns}/docs/plain/plain/1`));
});

test('update with a stale ifVersion throws and changes nothing, and a current one writes', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { who: 'first' });
  await a.docs('notes').update('notes/1', () => ({ who: 'second' }));
  await assert.rejects(b.docs('notes').update('notes/1', () => ({ who: 'stale' }), { ifVersion: 1 }), e => e.code === 'conflict' && e.current.version === 2);
  assert.equal((await a.docs('notes').get('notes/1')).data().who, 'second');
  assert.equal(await b.docs('notes').update('notes/1', doc => ({ ...doc, who: 'fresh' }), { ifVersion: 2 }), 3);
});

test('update with an ifVersion does not retry when another write lands first', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  let runs = 0;
  await assert.rejects(b.docs('notes').update('notes/1', async doc => { runs++; await a.docs('notes').update('notes/1', () => ({ n: 2 })); return { n: 99 }; }, { ifVersion: 1 }), e => e.code === 'conflict');
  assert.equal(runs, 1);
  assert.equal((await a.docs('notes').get('notes/1')).data().n, 2);
});

test('resending a sealed set after a conflict does not erase the other edit', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  await b.docs('notes').get('notes/1');
  await a.docs('notes').update('notes/1', () => ({ n: 2 }));
  const e = await b.docs('notes').set('notes/1', { n: 3 }).catch(x => x);
  assert.equal(e.code, 'conflict');
  await assert.rejects(b.docs('notes').set('notes/1', { n: 3 }), x => x.code === 'conflict', 'the same call must not succeed the second time');
  assert.equal((await a.docs('notes').get('notes/1')).data().n, 2);
  await b.docs('notes').set('notes/1', { ...e.current.body, n: 4 }, { ifVersion: e.current.version });
  assert.equal((await a.docs('notes').get('notes/1')).data().n, 4);
});

// Nothing may leave the device. The server's own refusal comes too late, because it has already received the text.
const writesDuring = async run => {
  const sent = [], real = globalThis.fetch;
  globalThis.fetch = (url, init = {}) => { if ((init.method ?? 'GET') !== 'GET') sent.push(String(init.body)); return real(url, init); };
  try { await run(); } finally { globalThis.fetch = real; }
  return sent;
};

test('after useKeys, a collection not named as sealed or plain sends nothing', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key);
  a.seals.delete('notes');
  const sent = await writesDuring(async () => {
    await assert.rejects(a.docs('notes').set('notes/1', { secret: 'plain text' }), e => e.code === 'no_keys');
    await assert.rejects(a.docs('notes').update('notes/1', { secret: 'plain text' }), e => e.code === 'no_keys');
  });
  assert.deepEqual(sent, []);
});

// A where travels in the query string of a GET, so it is the URL that must not leave.
const urlsDuring = async run => {
  const urls = [], real = globalThis.fetch;
  globalThis.fetch = (url, init = {}) => { urls.push(String(url)); return real(url, init); };
  try { await run(); } finally { globalThis.fetch = real; }
  return urls;
};
const carriesWhere = urls => urls.filter(u => new URL(u).searchParams.has('where'));

test('where on a field outside clear, or with a value that is not text, sends nothing', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  const urls = await urlsDuring(async () => {
    await assert.rejects(a.docs('weeks').list({ where: { dinner: 'marker-soup' } }), e => e.code === 'sealed_collection' && e.status === 422);
    await assert.rejects(a.docs('weeks').list({ where: { monday: MONDAY, dinner: 'marker-soup' } }), e => e.code === 'sealed_collection');
    for (const monday of [1, true, null]) await assert.rejects(a.docs('weeks').list({ where: { monday } }), e => e.code === 'sealed_collection', String(monday));
  });
  assert.deepEqual(carriesWhere(urls), []);
  assert.deepEqual(await a.docs('weeks').list({ where: { monday: MONDAY } }), [], 'a clear field with text still asks');
});

test('after useKeys, where on a collection named in neither sends nothing', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  a.seals.delete('notes');
  const urls = await urlsDuring(() => assert.rejects(a.docs('notes').list({ where: { secret: 'plain text' } }), e => e.code === 'no_keys'));
  assert.deepEqual(urls, [], 'not even the manifest: a client that named its keys never asks the server');
  assert.deepEqual(await a.docs('plain').list({ where: { n: 'x' } }), [], 'a collection named plain still filters');
});

test('with no keys, where on a sealed collection asks the manifest and sends nothing', async () => {
  const ns = await fresh(), g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['read'] });
  const a = await Store.connect(g.connection_string);
  const urls = await urlsDuring(async () => {
    await assert.rejects(a.docs('notes').list({ where: { secret: 'plain text' } }), e => e.code === 'no_keys');
    await assert.rejects(a.docs('undeclared').list({ where: { secret: 'plain text' } }), e => e.code === 'no_keys');
  });
  assert.deepEqual(carriesWhere(urls), []);
  assert.ok(urls.some(u => new URL(u).pathname.endsWith('/manifest')), 'the manifest decides');
  assert.deepEqual(await a.docs('plain').list({ where: { n: 'x' } }), [], 'sealed: false in the manifest permits it');
});

test('a collection named plain writes in the clear, and the server is not asked', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key);
  assert.equal(await a.docs('plain').set('plain/1', { n: 1 }), 1);
});

test('a handle made before useKeys seals its writes', async () => {
  const key = await newKey(), ns = await fresh(), g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  const store = await Store.connect(g.connection_string), early = store.docs('notes');
  store.useKeys(keysFor(key), { vault: vaultOf(ns), plain: ['plain'] });
  const sent = await writesDuring(() => early.set('notes/1', { secret: 'plain text' }));
  assert.ok(!sent.join('').includes('plain text'), sent.join(''));
  assert.deepEqual((await early.get('notes/1')).data(), { secret: 'plain text' }, 'and opens its reads');
});

// The guide's examples run as written, so they cannot drift from the code.
const guide = () => readFileSync(new URL('../../../docs/guides/app-authors.md', import.meta.url), 'utf8');
const example = name => { const code = new RegExp(`<!-- ${name} example -->\\s*\`\`\`js\\n([\\s\\S]*?)\`\`\``).exec(guide())?.[1]; assert.ok(code, `no marked ${name} example`); return code; };
const AsyncFunction = (async () => {}).constructor;

test('the guide shows how a second device gets the key', async () => {
  const ns = await fresh(), mint = async () => { const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `d-${unique()}` }, rights: ['write'] }); return Store.connect(g.connection_string); };
  const seen = await new AsyncFunction('deviceA', 'deviceB', `${example('key handover')}\nreturn (await deviceB.docs('notes').get('notes/1')).data();`)(await mint(), await mint());
  assert.deepEqual(seen, { text: 'from A' });
});

test('the guide shows a claim that only one writer wins, on plain and sealed collections', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('plain').set('plain/1', { status: 'open' });
  await a.docs('notes').set('notes/1', { status: 'open' });
  const claim = new AsyncFunction('docs', 'key', 'me', example('claim'));
  const plain = await Promise.all([claim(a.docs('plain'), 'plain/1', 'a'), claim(b.docs('plain'), 'plain/1', 'b')]);
  assert.equal(plain.filter(Boolean).length, 1, 'one winner on a plain collection');
  const sealed = await Promise.all([claim(a.docs('notes'), 'notes/1', 'a'), claim(b.docs('notes'), 'notes/1', 'b')]);
  assert.equal(sealed.filter(Boolean).length, 1, 'one winner on a sealed collection');
  assert.equal((await a.docs('notes').get('notes/1')).data().by, sealed[0] ? 'a' : 'b');
});

test('a Node script from the guide runs as written', async () => {
  const ns = await fresh(), g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `d-${unique()}` }, rights: ['write'] });
  const code = /<!-- node example -->\s*```js\n([\s\S]*?)```/.exec(guide())?.[1];
  assert.ok(code, 'no marked node example');
  const dir = mkdtempSync(join(tmpdir(), 'ds-guide-')), file = join(dir, 'script.mjs');
  writeFileSync(file, code.replace("'./adapter.js'", `'${new URL('../adapter.js', import.meta.url).href}'`));
  const out = await new Promise((done, fail) => execFile(process.execPath, [file], { env: { ...process.env, DS_CONNECTION: g.connection_string } }, (e, stdout, stderr) => e ? fail(new Error(stderr)) : done(stdout)));
  assert.match(out, /saved version 1/);
});

test('the guide names every error code that the adapter and the sealed rules can raise', () => {
  const text = guide();
  for (const code of ['no_keys', 'no_vault', 'invalid_clear', 'invalid_body', 'seal_failed', 'rollback', 'too_many_matches', 'version_required', 'not_sealed', 'sealed_collection', 'not_found', 'invalid_key']) {
    assert.ok(text.includes(`\`${code}\` (`), `the error table has no ${code}`);
  }
  assert.match(text, /network failure has no `status`/i, 'a network failure must be described, because it has no code');
});

test('a network failure has no status or code, as the guide says', async () => {
  const a = await Store.connect((await api('POST', '/grants', { ns: await fresh(), principal: { kind: 'device', name: `d-${unique()}` }, rights: ['write'] })).connection_string);
  const real = globalThis.fetch;
  globalThis.fetch = () => Promise.reject(new TypeError('fetch failed'));
  try { await assert.rejects(a.docs('plain').set('plain/1', { n: 1 }), e => e.status === undefined && e.code === undefined); } finally { globalThis.fetch = real; }
});

test('CONTRACT.md holds the vector and the rule that this suite tests', () => {
  const contract = readFileSync(new URL('../../../spec/CONTRACT.md', import.meta.url), 'utf8');
  for (const text of [VECTOR_AAD, VECTOR.sealed.ct, VECTOR_ID, VECTOR_2.sealed.ct, VECTOR_2_ID, VECTOR_3_AAD, VECTOR_3.sealed.ct, VECTOR_3_ID]) assert.ok(contract.includes(text), `CONTRACT.md does not hold ${text}`);
});

test('the example in the app guide runs as written', async () => {
  const guide = readFileSync(new URL('../../../docs/guides/app-authors.md', import.meta.url), 'utf8');
  const code = /<!-- sealed example -->\s*```js\n([\s\S]*?)```/.exec(guide)?.[1];
  assert.ok(code, 'docs/guides/app-authors.md has no marked sealed example');
  const ns = await fresh(), g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `guide-${unique()}` }, rights: ['write'] });
  const store = await Store.connect(g.connection_string);
  const AsyncFunction = (async () => {}).constructor;
  const shown = await new AsyncFunction('store', 'KEY', `${code}\nreturn current;`)(store, K);
  assert.deepEqual(shown, { ticks: { milk: true }, cook: 'me' });
  assert.equal((await raw(ns)).body.meta.ver, 2, 'a claim writes once');
});

test('a body from another collection fails, under the same key name', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key);
  a.useKeys({ meta: { key, kid: 'k1', clear: ['b', 'a'] } }, { vault: vaultOf(ns) });
  await a.docs('notes').set('notes/1', { n: 1 });
  await a.docs('meta').set('meta/1', { n: 2 });
  const other = (await raw(ns, 'meta/1', 'meta')).body;
  await withReply((url, m) => m === 'GET' && url.endsWith('/docs/notes/notes/1'), d => ({ ...d, body: other }), () => assert.rejects(a.docs('notes').get('notes/1'), sealFailed));
});

// --- a server that lies ---

test('a body served under another key fails', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'one' });
  await a.docs('weeks').set(K2, { monday: MONDAY, dinner: 'two' });
  const other = (await raw(ns, K2)).body;
  await withReply(readOf(K), d => ({ ...d, body: other }), () => assert.rejects(a.docs('weeks').get(K), sealFailed));
});

test('a body from another vault fails, with the same key', async () => {
  const key = await newKey(), ns1 = await fresh(), ns2 = await fresh(), a = await tab(ns1, key), b = await tab(ns2, key);
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'one' });
  await b.docs('weeks').set(K, { monday: MONDAY, dinner: 'two' });
  const other = (await raw(ns2)).body;
  await withReply(readOf(K), d => ({ ...d, body: other }), () => assert.rejects(a.docs('weeks').get(K), sealFailed));
});

test('any change to meta fails, and so does a field that a server adds there', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('weeks');
  await d.set(K, { monday: MONDAY, dinner: 'one' });
  await d.set(K, { monday: MONDAY, dinner: 'two' });
  const metaWith = change => r => ({ ...r, body: { ...r.body, meta: { ...r.body.meta, ...change } } });
  for (const change of [{ parents: ['f'.repeat(64)] }, { parents: [] }, { added: 1 }]) {
    await withReply(readOf(K), metaWith(change), () => assert.rejects(d.get(K), sealFailed));
  }
});

test('an envelope with no parents or no meta is refused, and the message says so', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('weeks');
  await d.set(K, { monday: MONDAY, dinner: 'one' });
  await withReply(readOf(K), r => ({ ...r, body: { ...r.body, meta: { ver: r.body.meta.ver } } }), () => assert.rejects(d.get(K), e => sealFailed(e) && e.message.includes('parents')));
  await withReply(readOf(K), r => { const { meta, ...rest } = r.body; return { ...r, body: rest }; }, () => assert.rejects(d.get(K), sealFailed));
});

test('writer and written_at stay inside the ciphertext, and a sealed part without them is refused', async () => {
  const key = await vectorKey(['encrypt', 'decrypt']), ns = await fresh(), a = await tab(ns, key, ['write'], VECTOR_OPTIONS);
  const aad = new TextEncoder().encode(VECTOR_AAD), iv = new Uint8Array(12);
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'soup' });
  for (const [name, inner] of [['data', { writer: 'w', written_at: 't' }], ['writer', { data: {}, written_at: 't' }], ['written_at', { data: {}, writer: 'w' }]]) {
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, new TextEncoder().encode(JSON.stringify(inner)));
    const forged = { ...VECTOR, sealed: { ...VECTOR.sealed, iv: Buffer.from(iv).toString('base64'), ct: Buffer.from(ct).toString('base64') } };
    await withReply(readOf(K), () => ({ key: K, version: 1, body: forged }), () => assert.rejects(a.docs('weeks').get(K), e => sealFailed(e) && e.message.includes(name)));
  }
  assert.ok(!JSON.stringify((await raw(ns)).body).includes('w-vector'), 'the writer id is readable');
  assert.ok(!JSON.stringify((await raw(ns)).body).includes('written_at'), 'the time of the write is readable');
});

test('an old body served under a new version number fails', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'old' });
  const old = (await raw(ns)).body;
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'new' });
  const b = await tab(ns, a.seals.get('weeks').key);
  await withReply(readOf(K), d => ({ ...d, body: old }), () => assert.rejects(b.docs('weeks').get(K), sealFailed));
});

test('an old body with its true old version is refused once a newer one was seen', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'old' });
  const old = await raw(ns);
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'new' });
  await a.docs('weeks').get(K);
  await withReply(readOf(K), () => old, () => assert.rejects(a.docs('weeks').get(K), e => e.code === 'rollback'));
});

test('the highest version seen survives a page reload', () => withStorage(async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key);
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'old' });
  const old = await raw(ns);
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'new' });
  await a.docs('weeks').get(K);
  const reloaded = await tab(ns, key);
  await withReply(readOf(K), () => old, () => assert.rejects(reloaded.docs('weeks').get(K), e => e.code === 'rollback'));
}));

test('a reply that left before our write is not called a rollback', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('weeks');
  await d.set(K, { monday: MONDAY, dinner: 'one' });
  const old = await raw(ns);
  let release;
  const held = new Promise(r => { release = r; });
  globalThis.fetch = async (url, init = {}) => {
    if (readOf(K)(String(url), init.method ?? 'GET')) {
      await held;
      return new Response(JSON.stringify(old), { status: 200 });
    }
    return realFetch(url, init);
  };
  try {
    const reading = d.get(K);
    await d.set(K, { monday: MONDAY, dinner: 'two' });
    release();
    assert.equal((await reading).data().dinner, 'one');
  } finally { globalThis.fetch = realFetch; }
});

test('a changed clear field fails', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'soup' });
  await withReply(readOf(K), d => ({ ...d, body: { ...d.body, clear: { monday: '2026-11-16' } } }), () => assert.rejects(a.docs('weeks').get(K), sealFailed));
  await withReply(readOf(K), d => ({ ...d, body: { ...d.body, clear: {} } }), () => assert.rejects(a.docs('weeks').get(K), sealFailed));
});

test('a field the server adds beside the envelope does not reach the app', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'soup' });
  const s = await withReply(readOf(K), d => ({ ...d, body: { ...d.body, dinner: 'poison', added: 1 } }), () => a.docs('weeks').get(K));
  assert.deepEqual(s.data(), { monday: MONDAY, dinner: 'soup' });
});

test('a clear field the server adds fails, because the tag covers clear as stored', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'soup' });
  await withReply(readOf(K), d => ({ ...d, body: { ...d.body, clear: { ...d.body.clear, dinner: 'poison' } } }), () => assert.rejects(a.docs('weeks').get(K), sealFailed));
});

// An older cached page and a newer one run at the same time, and a later app may not know the list at all.
const twoLists = async () => {
  const key = await newKey(), ns = await fresh(), newer = await tab(ns, key), older = await tab(ns, key);
  newer.useKeys({ meta: { key, kid: 'k1', clear: ['a', 'b'] } }, { vault: vaultOf(ns) });
  older.useKeys({ meta: { key, kid: 'k1', clear: ['a'] } }, { vault: vaultOf(ns) });
  return { ns, newer, older };
};

test('a page with a shorter clear list reads and lists a document from a longer one', async () => {
  const { newer, older } = await twoLists();
  await newer.docs('meta').set('meta/1', { a: 'x', b: 'y', secret: 1 });
  assert.deepEqual((await older.docs('meta').get('meta/1')).data(), { a: 'x', b: 'y', secret: 1 });
  assert.deepEqual((await older.docs('meta').list({ bodies: true })).map(i => i.data()), [{ a: 'x', b: 'y', secret: 1 }]);
});

test('an older page keeps a field it does not list when it writes, and that field then leaves where', async () => {
  const { ns, newer, older } = await twoLists();
  await newer.docs('meta').set('meta/1', { a: 'x', b: 'y', secret: 1 });
  await older.docs('meta').update('meta/1', doc => ({ ...doc, secret: 2 }));
  assert.deepEqual((await newer.docs('meta').get('meta/1')).data(), { a: 'x', b: 'y', secret: 2 }, 'nothing is lost');
  assert.deepEqual((await raw(ns, 'meta/1', 'meta')).body.clear, { a: 'x' }, 'this is the known cost: where on b no longer finds it');
});

test('a clear value that is not text is refused before anything is sent', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  for (const monday of [1, 1.0, true, null, ['m'], { m: 'm' }]) {
    await assert.rejects(a.docs('weeks').set(K, { monday }), e => e.code === 'invalid_clear' && e.status === 422, String(monday));
  }
  await assert.rejects(api('GET', `/ns/${ns}/docs/weeks/${K}`));
});

test('a wrong key, another kid, a plain body and another algorithm all fail', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), wrong = await tab(ns, await newKey());
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'soup' });
  await assert.rejects(wrong.docs('weeks').get(K), sealFailed);
  const sealedWith = change => d => ({ ...d, body: { ...d.body, sealed: { ...d.body.sealed, ...change } } });
  await withReply(readOf(K), sealedWith({ kid: 'k2' }), () => assert.rejects(a.docs('weeks').get(K), e => sealFailed(e) && e.message.includes('k2')));   // a person must see which key is missing
  await withReply(readOf(K), sealedWith({ alg: 'none' }), () => assert.rejects(a.docs('weeks').get(K), sealFailed));
  await withReply(readOf(K), d => ({ ...d, body: { monday: MONDAY, dinner: 'poison' } }), () => assert.rejects(a.docs('weeks').get(K), sealFailed));
});

test('list with bodies opens each one and refuses a swapped one', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('weeks');
  await d.set(K, { monday: MONDAY, dinner: 'one' });
  await d.set(K2, { monday: MONDAY, dinner: 'two' });
  assert.deepEqual((await d.list({ bodies: true })).map(i => i.data().dinner).sort(), ['one', 'two']);
  const other = (await raw(ns, K2)).body;
  const isList = (url, method) => method === 'GET' && url.includes('/docs/weeks?');
  const swap = page => ({ ...page, items: page.items.map(i => (i.key === K ? { ...i, body: other } : i)) });
  const items = await withReply(isList, swap, () => d.list({ bodies: true }));
  const bad = items.find(i => i.key === K), good = items.find(i => i.key === K2);
  assert.equal(good.data().dinner, 'two', 'one bad document must not hide the others');
  assert.ok(sealFailed(bad.error));
  assert.throws(() => bad.data(), sealFailed, 'a page that reads the refused item must not get a body');
});

test('a list item below the highest version seen is refused, and only that item', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('weeks');
  await d.set(K, { monday: MONDAY, dinner: 'one' });
  const old = await raw(ns);
  await d.set(K, { monday: MONDAY, dinner: 'newer' });
  await d.set(K2, { monday: MONDAY, dinner: 'two' });
  const isList = (url, method) => method === 'GET' && url.includes('/docs/weeks?');
  const back = page => ({ ...page, items: page.items.map(i => (i.key === K ? { ...i, version: old.version, body: old.body } : i)) });
  const items = await withReply((url, m) => isList(url, m) || readOf(K)(url, m), r => (r.items ? back(r) : { ...r, version: old.version, body: old.body }), () => d.list({ bodies: true }));
  assert.equal(items.find(i => i.key === K).error.code, 'rollback');
  assert.throws(() => items.find(i => i.key === K).data(), e => e.code === 'rollback');
  assert.equal(items.find(i => i.key === K2).data().dinner, 'two');
});

test('a server error during a list stays a failure of the whole list', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('weeks');
  await d.set(K, { monday: MONDAY, dinner: 'one' });
  const old = await raw(ns);
  await d.set(K, { monday: MONDAY, dinner: 'newer' });
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url), r = await realFetch(url, init);
    if (u.includes('/docs/weeks?')) { const p = await r.json(); return new Response(JSON.stringify({ ...p, items: p.items.map(i => ({ ...i, version: old.version, body: old.body })) }), { status: 200 }); }
    return new Response(JSON.stringify({ error: 'busy', message: 'busy', hint: 'later' }), { status: 503 });
  };
  try { await assert.rejects(d.list({ bodies: true }), e => e.status === 503); } finally { globalThis.fetch = realFetch; }
});

test('where that the store cuts short throws, for a sealed and a plain collection', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'one' });
  await api('PUT', `/ns/${ns}/docs/plain/plain/1`, { s: 'y' });
  const more = page => ({ ...page, has_more: true });
  const isList = col => (url, m) => m === 'GET' && url.includes(`/docs/${col}?`);
  await withReply(isList('weeks'), more, () => assert.rejects(a.docs('weeks').list({ where: { monday: MONDAY }, bodies: true }), e => e.code === 'too_many_matches' && e.hint.includes('narrow')));
  await withReply(isList('plain'), more, () => assert.rejects(a.docs('plain').list({ where: { s: 'y' } }), e => e.code === 'too_many_matches'));
  assert.equal((await a.docs('weeks').list({ where: { monday: MONDAY } })).length, 1, 'a complete answer still returns');
});

// --- a keyring ---

const rotated = async () => {
  const ns = await fresh(), k1 = await newKey(), k2 = await newKey(), before = await tab(ns, k1);
  await before.docs('notes').set('notes/1', { n: 1, keep: 'x' });
  await before.docs('notes').set('notes/2', { n: 2 });
  const after = await tab(ns, k1);
  after.useKeys({ notes: { key: k2, kid: 'k2', older: { k1 } } }, { vault: vaultOf(ns) });
  return { ns, k1, k2, before, after };
};

test('after a rotation a client reads and lists old documents, and writes with the new key', async () => {
  const { ns, after } = await rotated(), d = after.docs('notes');
  assert.equal((await d.get('notes/1')).data().n, 1);
  await d.set('notes/3', { n: 3 });
  assert.equal((await raw(ns, 'notes/3', 'notes')).body.sealed.kid, 'k2');
  assert.deepEqual((await d.list({ bodies: true })).map(i => i.data().n).sort(), [1, 2, 3]);
});

test('an update of an old document seals it again with the current key', async () => {
  const { ns, k2, after } = await rotated();
  await after.docs('notes').update('notes/1', doc => ({ ...doc, n: 9 }));
  assert.equal((await raw(ns, 'notes/1', 'notes')).body.sealed.kid, 'k2');
  const fresh2 = await tab(ns, k2);
  fresh2.useKeys({ notes: { key: k2, kid: 'k2' } }, { vault: vaultOf(ns) });
  assert.deepEqual((await fresh2.docs('notes').get('notes/1')).data(), { n: 9, keep: 'x' }, 'the old key is no longer needed for this document');
});

test('an older key does not open a document under the wrong name, and a missing key is named', async () => {
  const { ns, k2, before, after } = await rotated();
  await after.docs('notes').set('notes/3', { n: 3 });
  await assert.rejects(before.docs('notes').get('notes/3'), e => sealFailed(e) && e.message.includes('k2'));
  const wrong = await tab(ns, k2);
  wrong.useKeys({ notes: { key: k2, kid: 'k2', older: { k1: k2 } } }, { vault: vaultOf(ns) });
  await assert.rejects(wrong.docs('notes').get('notes/1'), sealFailed);
  const named = r => ({ ...r, body: { ...r.body, sealed: { ...r.body.sealed, kid: 'toString' } } });
  await withReply((url, m) => m === 'GET' && url.endsWith('/docs/notes/notes/1'), named, () => assert.rejects(after.docs('notes').get('notes/1'), e => sealFailed(e) && e.message.includes('toString') && e.message.includes('k1')));
});

test('a client that lost an old key still lists what it can open', async () => {
  const { ns, k2, after } = await rotated();
  await after.docs('notes').set('notes/3', { n: 3 });
  const partial = await tab(ns, k2);
  partial.useKeys({ notes: { key: k2, kid: 'k2' } }, { vault: vaultOf(ns) });
  const items = await partial.docs('notes').list({ bodies: true });
  assert.deepEqual(items.filter(i => !i.error).map(i => i.data().n), [3]);
  assert.deepEqual(items.filter(i => i.error).map(i => i.key).sort(), ['notes/1', 'notes/2']);
});

test('a subscriber receives opened documents', async () => {
  const ns = await fresh(), key = await newKey(), a = await tab(ns, key), b = await tab(ns, key), seen = [];
  const stop = b.docs('weeks').subscribe(K, (s, e) => seen.push(e ?? s), { intervalMs: 40 });
  try {
    await new Promise(r => setTimeout(r, 120));
    await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'soup' });
    for (let i = 0; i < 100 && !seen.some(s => s.exists); i++) await new Promise(r => setTimeout(r, 20));
    assert.equal(seen.find(s => s.exists).data().dinner, 'soup');
  } finally { stop(); }
});

// --- a write that merged another writer's change must still be drawn here ---

const watch = (store, key = K) => {
  const calls = [], stop = store.docs('weeks').subscribe(key, (s, e) => calls.push(e ?? s), { intervalMs: 40 });
  return { calls, stop };
};
const until = async (fn, ms = 10000) => { for (const end = Date.now() + ms; Date.now() < end; ) { if (fn()) return true; await new Promise(r => setTimeout(r, 10)); } return false; };
const merged = s => s.version === 3 && s.data()?.theirs === true && s.data()?.mine === true;

test('a sealed update that lost a race, merged and retried is drawn by its own subscriber', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('weeks').set(K, { monday: MONDAY, n: 1 });
  const stale = await raw(ns), seen = watch(a);
  try {
    assert.ok(await until(() => seen.calls.length === 1));
    await b.docs('weeks').update(K, { theirs: true });   // version 2, which a has not drawn
    let used = false;   // a's read gets the old reply once, so its first write is a 409
    await withReply(readOf(K), r => used ? r : (used = true, stale), () => a.docs('weeks').update(K, { mine: true }));
    assert.ok(await until(() => seen.calls.some(merged)), 'a never drew the merged version');
  } finally { seen.stop(); }
});

test('a sealed update that read another writer\'s change and wrote at once is drawn by its own subscriber', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('weeks').set(K, { monday: MONDAY, n: 1 });
  const seen = watch(a);
  try {
    assert.ok(await until(() => seen.calls.length === 1));
    await b.docs('weeks').update(K, { theirs: true });
    await a.docs('weeks').update(K, { mine: true });   // update reads first, so this is no 409
    assert.ok(await until(() => seen.calls.some(merged)), 'a never drew the merged version');
  } finally { seen.stop(); }
});

test('a sealed update from a tab that never read the document, over a change it never drew, is drawn by its own subscriber', async () => {
  // A prefix subscription never reads the document, so this tab holds no version of it. It cannot tell that the version it wrote is its own.
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key), batches = [];
  const stop = a.docs('weeks').subscribe({ prefix: 'weeks/' }, (items, e) => { if (!e) batches.push(items); }, { intervalMs: 40 });
  try {
    await new Promise(r => setTimeout(r, 200));
    await b.docs('weeks').set(K, { monday: MONDAY, theirs: true });
    const version = await a.docs('weeks').update(K, { mine: true });
    assert.equal(version, 2);
    assert.ok(await until(() => batches.some(items => items.some(i => i.key === K && i.version === version))), 'a never drew the version it wrote');
  } finally { stop(); }
});

test('a sealed update over the version this device held does not draw again', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key);
  await a.docs('weeks').set(K, { monday: MONDAY, n: 1 });
  const seen = watch(a);
  try {
    assert.ok(await until(() => seen.calls.length === 1));
    await a.docs('weeks').update(K, { mine: true });
    await new Promise(r => setTimeout(r, 400));
    assert.equal(seen.calls.length, 1, 'own update caused a callback');
  } finally { seen.stop(); }
});

// --- this device's copy ---

test('this device keeps sealed bytes only, and opens them offline', () => withStorage(async items => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('weeks');
  await d.set(K, { monday: MONDAY, dinner: 'marker-soup' });
  await d.get(K);
  assert.ok(items.size > 0, 'nothing was cached, so this proves nothing');
  assert.ok(![...items.values()].some(v => v.includes('marker-soup')), 'plain text reached localStorage');
  assert.equal((await d.cached(K)).data().dinner, 'marker-soup');
  globalThis.fetch = () => Promise.reject(new TypeError('offline'));
  try {
    const s = await d.get(K);
    assert.equal(s.fromCache, true);
    assert.equal(s.data().dinner, 'marker-soup');
  } finally { globalThis.fetch = realFetch; }
}));

test('a write updates the sealed copy, and a refused reply does not replace it', () => withStorage(async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('weeks');
  await d.set(K, { monday: MONDAY, dinner: 'mine' });
  assert.equal((await d.cached(K)).data().dinner, 'mine');
  await withReply(readOf(K), r => ({ ...r, body: { ...r.body, clear: { monday: 'changed' } } }), () => assert.rejects(d.get(K), sealFailed));
  assert.equal((await d.cached(K)).data().dinner, 'mine');
}));

test('a full localStorage does not turn a stored write into a failure', () => withStorage(async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('notes');
  globalThis.localStorage.setItem = () => { throw new DOMException('full', 'QuotaExceededError'); };
  assert.equal(await d.set('notes/1', { n: 1 }), 1);                            // the store took it: saying otherwise invites a resend
  assert.equal(await d.update('notes/1', doc => ({ n: doc.n + 1 })), 2);
  assert.equal((await d.get('notes/1')).data().n, 2);
}));

// --- update: read, change, write ---

test('update with a function creates, then changes, and retries when another device wins', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  const tick = name => doc => ({ monday: MONDAY, ticks: { ...doc?.ticks, [name]: true } });
  await a.docs('weeks').update(K, tick('milk'));
  await Promise.all(['eggs', 'rice', 'tofu', 'kale'].map((n, i) => (i % 2 ? a : b).docs('weeks').update(K, tick(n))));
  assert.deepEqual(Object.keys((await a.docs('weeks').get(K)).data().ticks).sort(), ['eggs', 'kale', 'milk', 'rice', 'tofu']);
});

test('update uses the opened body in a 409, with no extra read', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  const seen = [];
  let reads = 0;
  globalThis.fetch = (url, init = {}) => { if ((init.method ?? 'GET') === 'GET') reads++; return realFetch(url, init); };
  try {
    await b.docs('notes').update('notes/1', async doc => {
      seen.push(doc.n);
      if (seen.length === 1) await a.docs('notes').set('notes/1', { n: 2 });
      return { n: doc.n + 10 };
    });
  } finally { globalThis.fetch = realFetch; }
  assert.deepEqual(seen, [1, 2]);
  assert.equal(reads, 1);
  assert.equal((await a.docs('notes').get('notes/1')).data().n, 12);
});

test('update writes nothing when the function returns undefined', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey());
  await a.docs('notes').set('notes/1', { n: 1 });
  assert.equal(await a.docs('notes').update('notes/1', () => undefined), 1);
  assert.equal((await raw(ns, 'notes/1', 'notes')).version, 1);
});

test('update gives up after its retries, and says conflict', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 0 });
  let calls = 0;
  await assert.rejects(a.docs('notes').update('notes/1', async doc => {
    calls++;
    await b.docs('notes').update('notes/1', other => ({ n: other.n + 1 }));   // another device always wins
    return { n: doc.n + 100 };
  }), e => e.code === 'conflict');
  assert.ok(calls > 1 && calls < 20, `${calls} attempts`);
});

test('update with an object merges in the client, as the shim needs', async () => {
  const ns = await fresh(), store = await tab(ns, await newKey()), db = firestoreLikeShim(store);
  await db.doc('notes/1').set({ a: 1, nested: { x: 1, y: 2 }, gone: true });
  await db.doc('notes/1').update({ nested: { y: 3 }, gone: null });
  assert.deepEqual((await db.doc('notes/1').get()).data(), { a: 1, nested: { x: 1, y: 3 } });
});

// --- versions around a delete, where the count continues ---

test('a device writes again after its own delete', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('notes');
  await d.set('notes/1', { n: 1 });
  await d.remove('notes/1');
  assert.equal(await d.set('notes/1', { n: 2 }), 3);
  assert.equal((await d.get('notes/1')).data().n, 2);
});

test('a key seen as missing can be written over a tombstone, on the first call', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  await a.docs('notes').remove('notes/1');
  assert.equal((await b.docs('notes').get('notes/1')).exists, false);
  assert.equal(await b.docs('notes').set('notes/1', { n: 2 }), 3);
  assert.equal((await a.docs('notes').update('notes/2', () => ({ n: 1 }))), 1);
});

test('update recreates over a tombstone, and hands the function null', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('notes');
  await d.set('notes/1', { n: 1 });
  await d.remove('notes/1');
  const seen = [];
  assert.equal(await d.update('notes/1', doc => { seen.push(doc); return { n: 2 }; }), 3);
  assert.ok(seen.every(doc => doc === null));
});

test('an edit of a document that another device deleted is a conflict, not a silent recreate', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  await b.docs('notes').get('notes/1');
  await a.docs('notes').remove('notes/1');
  await assert.rejects(b.docs('notes').set('notes/1', { n: 2 }), e => e.code === 'conflict' && e.current.deleted === true);
});

// --- writes that must not replace what this device has not seen ---

test('a set with no version seen never replaces a live document', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  await assert.rejects(b.docs('notes').set('notes/1', { n: 2 }), e => e.code === 'conflict' && e.current.body.n === 1);
  assert.equal((await a.docs('notes').get('notes/1')).data().n, 1);
});

test('a conflict carries the other edit opened, and refuses a changed one', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  await b.docs('notes').get('notes/1');
  await a.docs('notes').set('notes/1', { n: 2 });
  await assert.rejects(b.docs('notes').set('notes/1', { n: 3 }), e => e.code === 'conflict' && e.current.body.n === 2 && !('sealed' in e.current.body));
});

test('an insert right creates once, and learns nothing from the conflict', async () => {
  const key = await newKey(), ns = await fresh(), owner = await tab(ns, key);
  const g = await api('POST', '/grants', { ns, principal: { kind: 'agent', name: `planner-${unique()}` }, rights: ['insert'], collections: { notes: ['insert'] } });
  const planner = await Store.connect(g.connection_string);
  planner.useKeys(keysFor(key), { vault: vaultOf(ns) });
  assert.equal(await planner.docs('notes').set('notes/draft', { n: 1 }), 1);
  await owner.docs('notes').get('notes/draft');
  await assert.rejects(planner.docs('notes').set('notes/draft', { n: 2 }), e => e.code === 'conflict' && !e.current.body);
  assert.equal((await owner.docs('notes').get('notes/draft')).data().n, 1);
});

// --- the version chain: unused for now, and it must be right when sync comes ---

const stored = async (ns, key = 'notes/1') => (await raw(ns, key, 'notes')).body;

test('each write names the one before it, across several writes and a second device', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  const first = await stored(ns);
  assert.deepEqual(first.meta.parents, []);
  await a.docs('notes').set('notes/1', { n: 2 });                  // this device's own write is the parent, with no read between
  const second = await stored(ns);
  assert.deepEqual(second.meta.parents, [idOf(first)]);
  await b.docs('notes').get('notes/1');
  await b.docs('notes').set('notes/1', { n: 3 });
  assert.deepEqual((await stored(ns)).meta.parents, [idOf(second)]);
});

test('list with bodies is enough to name a parent', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  const first = await stored(ns);
  await b.docs('notes').list({ bodies: true });
  await b.docs('notes').set('notes/1', { n: 2 }, { ifVersion: 1 });
  assert.deepEqual((await stored(ns)).meta.parents, [idOf(first)]);
});

test('after a conflict, the retry names the version that won and not the one it first read', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  const seen = [];
  await b.docs('notes').update('notes/1', async doc => {
    if (!seen.length) await a.docs('notes').set('notes/1', { n: 2 });
    seen.push(await stored(ns));
    return { n: doc.n + 10 };
  });
  assert.equal(seen.length, 2);
  assert.deepEqual((await stored(ns)).meta.parents, [idOf(seen[1])]);
});

test('parents is empty when this device never held the version it replaces', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  await b.docs('notes').get('notes/1');
  await a.docs('notes').set('notes/1', { n: 2 });
  await b.docs('notes').set('notes/1', { n: 3 }, { ifVersion: 2 });  // it holds version 1, and must not name that
  const e = await stored(ns);
  assert.equal(e.meta.ver, 3);
  assert.deepEqual(e.meta.parents, []);
});

test('a late reply does not move the parent back', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('notes');
  await d.set('notes/1', { n: 1 });
  const old = await raw(ns, 'notes/1', 'notes');
  let release;
  const held = new Promise(r => { release = r; });
  globalThis.fetch = async (url, init = {}) => {
    if ((init.method ?? 'GET') === 'GET' && String(url).endsWith('/docs/notes/notes/1')) { await held; return new Response(JSON.stringify(old), { status: 200 }); }
    return realFetch(url, init);
  };
  try {
    const reading = d.get('notes/1');
    await d.set('notes/1', { n: 2 });
    const second = await stored(ns);
    release();
    await reading;
    globalThis.fetch = realFetch;
    await d.set('notes/1', { n: 3 }, { ifVersion: 2 });
    assert.deepEqual((await stored(ns)).meta.parents, [idOf(second)]);
  } finally { globalThis.fetch = realFetch; }
});

test('parents is empty over a tombstone, which has no envelope to name', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('notes');
  await d.set('notes/1', { n: 1 });
  await d.remove('notes/1');
  await d.set('notes/1', { n: 2 });
  const e = await stored(ns);
  assert.equal(e.meta.ver, 3);
  assert.deepEqual(e.meta.parents, []);
});

test('a field that a server adds to the envelope changes the parent, so a relay can see that two copies differ', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('notes');
  await d.set('notes/1', { n: 1 });
  const first = await stored(ns);
  const added = r => ({ ...r, body: { ...r.body, sealed: { ...r.body.sealed, extra: 1 } } });
  await withReply((url, m) => m === 'GET' && url.endsWith('/docs/notes/notes/1'), added, () => d.get('notes/1'));
  await d.set('notes/1', { n: 2 });
  assert.deepEqual((await stored(ns)).meta.parents, [idOf({ ...first, sealed: { ...first.sealed, extra: 1 } })]);
  assert.notDeepEqual((await stored(ns)).meta.parents, [idOf(first)]);
});

test('the version id changes when clear changes', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('weeks');
  await d.set(K, { monday: MONDAY, dinner: 'soup' });
  const first = (await raw(ns)).body;
  assert.notEqual(idOf(first), idOf({ ...first, clear: { monday: 'other' } }));
  await d.set(K, { monday: MONDAY, dinner: 'stew' });
  assert.deepEqual((await raw(ns)).body.meta.parents, [idOf(first)]);
});

test('a refused reply does not become a parent', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('notes');
  await d.set('notes/1', { n: 1 });
  const first = await stored(ns);
  const forged = r => ({ ...r, body: { ...r.body, sealed: { ...r.body.sealed, iv: 'AAAAAAAAAAAAAAAA' } } });
  await withReply((url, m) => m === 'GET' && url.endsWith('/docs/notes/notes/1'), forged, () => assert.rejects(d.get('notes/1'), sealFailed));
  await d.set('notes/1', { n: 2 });
  assert.deepEqual((await stored(ns)).meta.parents, [idOf(first)]);
});

test('this device holds only an id for each version it has read, not the bytes', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('notes');
  await d.set('notes/big', { text: 'x'.repeat(100 * 1024) });
  await d.list({ bodies: true });
  assert.ok(JSON.stringify([...a.heads.values()]).length < 500, 'a large copy stays in memory for each key read');
});

test('written_at is the time of the write', async () => {
  const ns = await fresh(), a = await tab(ns, await vectorKey(['encrypt', 'decrypt']), ['write'], VECTOR_OPTIONS);
  const before = Date.now();
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'soup' });
  const at = Date.parse(JSON.parse(await decrypts((await raw(ns)).body.sealed, VECTOR_AAD)).written_at);
  assert.ok(at >= before && at <= Date.now(), 'written_at is not the time of the write');
});

// --- update's retries ---

test('update retries at once, then waits a random, growing time and reads again', async () => {
  const ns = await fresh(), a = await tab(ns, await newKey()), d = a.docs('notes');
  await d.set('notes/1', { n: 1 });
  const realSetTimeout = globalThis.setTimeout, waits = [];
  globalThis.setTimeout = (fn, ms, ...rest) => { waits.push(ms); return realSetTimeout(fn, 0, ...rest); };
  const current = await raw(ns, 'notes/1', 'notes');   // a real body, so a stale retry could use it and skip the read
  const conflict = () => new Response(JSON.stringify({ error: 'conflict', message: 'x', current }), { status: 409 });
  const plain = realFetch;
  let reads = 0;
  globalThis.fetch = (url, init = {}) => { if (init.method === 'GET') reads++; return init.method === 'PUT' ? Promise.resolve(conflict()) : plain(url, init); };
  try {
    await assert.rejects(d.update('notes/1', () => ({ n: 2 })), e => e.code === 'conflict');
    assert.equal(reads, 7, 'the first read, none for the first retry, then one after each of the 6 waits');
  } finally { globalThis.fetch = realFetch; globalThis.setTimeout = realSetTimeout; }
  assert.equal(waits.length, 6, 'the first retry waits for nothing, and the other 6 wait');
  assert.ok(waits.every(ms => ms >= 0 && ms <= 1600), waits.join());
  assert.ok(waits.slice(0, 2).every(ms => ms <= 100), `an early wait is too long: ${waits}`);
  assert.ok(waits.slice(4).every(ms => ms <= 1600), waits.join());
  assert.ok(waits.some(ms => ms % 25 !== 0), `the wait is not random: ${waits}`);
});

test('writers on one document lose nothing: each write reported as stored is there', async () => {
  const key = await newKey(), ns = await fresh();
  const devices = await Promise.all(Array.from({ length: 8 }, () => tab(ns, key)));
  const results = await Promise.allSettled(devices.flatMap((dev, i) => [0, 1, 2].map(j => dev.docs('notes').update('notes/1', doc => ({ ...doc, [`d${i}-${j}`]: true })))));
  assert.ok(results.every(r => r.status === 'fulfilled' || r.reason.code === 'conflict'), 'a write failed with something other than conflict');
  const stored = (await devices[0].docs('notes').get('notes/1')).data();
  assert.equal(Object.keys(stored).length, results.filter(r => r.status === 'fulfilled').length);
});

// --- the writer id ---

// Opens a stored document in the test, without the adapter, to read what a provider cannot.
const writerOf = async (ns, key, keyName = 'notes') => {
  const { clear, meta, sealed } = (await raw(ns, key, keyName)).body;
  const aad = JSON.stringify({ clear, collection: keyName, key, kid: 'k1', meta: { parents: meta.parents, ver: meta.ver }, vault: vaultOf(ns) });
  return JSON.parse(await decrypts(sealed, aad)).writer;
};
const keyForWriters = () => vectorKey(['encrypt', 'decrypt']);

test('the writer id stays the same across a reload, and differs between vaults', () => withStorage(async items => {
  const key = await keyForWriters(), ns = await fresh(), ns2 = await fresh(), a = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  const writer = await writerOf(ns, 'notes/1');
  assert.match(writer, /^[0-9a-f-]{36}$/);
  const reloaded = await tab(ns, key);
  await reloaded.docs('notes').set('notes/2', { n: 1 });
  assert.equal(await writerOf(ns, 'notes/2'), writer);
  const other = await tab(ns2, key);
  await other.docs('notes').set('notes/1', { n: 1 });
  assert.notEqual(await writerOf(ns2, 'notes/1'), writer, 'one id across vaults would link them');
  assert.ok(items.has(`ds-writer:${vaultOf(ns)}`));
}));

test('with no storage, two devices still get different writer ids', async () => {
  const key = await keyForWriters(), ns = await fresh(), a = await tab(ns, key), b = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  await b.docs('notes').set('notes/2', { n: 1 });
  assert.notEqual(await writerOf(ns, 'notes/1'), await writerOf(ns, 'notes/2'));
});

// --- the vault id, which replaces the path in the binding ---

test('useKeys refuses to run with no vault id', async () => {
  const ns = await fresh(), g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  const store = await Store.connect(g.connection_string), key = await newKey();
  assert.throws(() => store.useKeys(keysFor(key)), e => e.code === 'no_vault');
  assert.throws(() => store.useKeys(keysFor(key), { vault: '' }), e => e.code === 'no_vault');
  assert.equal(store.seals.size, 0);
});

test('an instance imported at another path opens with no change, and a wrong vault id still fails', async () => {
  const key = await newKey(), ns = await fresh(), a = await tab(ns, key);
  await a.docs('notes').set('notes/1', { n: 1 });
  const archive = await (await realFetch(`${BASE}/ns/${ns}/export`, { headers: { Authorization: `Bearer ${ROOT}` } })).arrayBuffer();
  const moved = `${ns.split('/').slice(0, 2).join('/')}/i-moved`;
  const r = await realFetch(`${BASE}/ns/${moved}/import`, { method: 'POST', headers: { Authorization: `Bearer ${ROOT}` }, body: archive });
  assert.ok(r.ok, await r.clone().text());
  const here = await tab(moved, key, ['write'], { vault: vaultOf(ns) });
  assert.equal((await here.docs('notes').get('notes/1')).data().n, 1);
  await assert.rejects((await tab(moved, key)).docs('notes').get('notes/1'), sealFailed);
});

test('the same vault at two paths is one set of documents: a body from one opens at the other', async () => {
  const key = await newKey(), ns1 = await fresh(), ns2 = await fresh(), options = { vault: 'v-shared' };
  const a = await tab(ns1, key, ['write'], options), b = await tab(ns2, key, ['write'], options);
  await a.docs('notes').set('notes/1', { n: 1 });
  const envelope = (await raw(ns1, 'notes/1', 'notes')).body;
  await api('PUT', `/ns/${ns2}/docs/notes/notes/1`, envelope, { 'If-Version': '0' });   // a provider copied sealed bytes, with no key
  assert.equal((await b.docs('notes').get('notes/1')).data().n, 1);
});
