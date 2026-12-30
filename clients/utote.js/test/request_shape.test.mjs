// One argument shape for req and raw, and path exported beside segment. Roadmap B2.
// Why: req(method, url, body, headers) and raw(method, url, { body, headers }) took the same things in two shapes, so a caller had to
// remember which. Now both take { body, headers }. An old positional body would be read as options and send nothing, silently, so
// both refuse a third argument that is not options, before any request. Two cases the guard cannot see are in CHANGELOG.md.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store, path, ERRORS } from '../adapter.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);

// A store whose requests go to a stub that records them and answers {}.
function stubbed() {
  const sent = [];
  const transport = async (url, init) => { sent.push({ url, method: init.method, headers: init.headers, body: init.body }); return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } }); };
  return { store: new Store({ token: 't', host: 'stub.example', ns: 'a/b/c', transport }), sent };
}

test('req and raw, given the same options, send the same request', async () => {
  const one = stubbed(), two = stubbed();
  const options = { body: { n: 1 }, headers: { 'If-Version': '3' } };
  await one.store.req('PUT', '/ns/a/b/c/kv/x', options);
  await two.store.raw('PUT', '/ns/a/b/c/kv/x', options);
  assert.equal(one.sent.length, 1);
  assert.deepEqual(one.sent, two.sent);
  assert.equal(one.sent[0].body, '{"n":1}');
  assert.equal(one.sent[0].headers['If-Version'], '3');
  assert.equal(one.sent[0].headers['Content-Type'], 'application/json');
});

test('req with no options sends no body, and {} as options is valid', async () => {
  const { store, sent } = stubbed();
  await store.req('GET', '/whoami');
  await store.req('GET', '/whoami', {});
  await store.req('GET', '/whoami', { headers: {} });
  assert.equal(sent.length, 3);
  assert.ok(sent.every(s => s.body === undefined && !('Content-Type' in s.headers)));
});

test('a third argument that is not options is refused, before any request', async () => {
  const { store, sent } = stubbed();
  const old = [
    ['an old positional body', { value: 1 }],
    ['options with an unknown key beside body', { body: 1, ifVersion: 0 }],
    ['text', 'hello'],
    ['a number', 0],
    ['null', null],
    ['an array', [1, 2]],
    ['a Map', new Map([['body', 1]])],
    ['a Blob', new Blob(['x'])],
    ['an object made by a class', new (class Opts { constructor() { this.body = 1; } })()],
  ];
  for (const [what, third] of old) {
    for (const call of ['req', 'raw']) {
      await assert.rejects(store[call]('PUT', '/ns/a/b/c/kv/x', third), e => e.code === 'invalid_options' && e.status === 422 && !!e.hint, `${call}: ${what}`);
    }
  }
  assert.equal(sent.length, 0, 'nothing reached the transport');
  assert.ok(ERRORS.includes('invalid_options'));
});

test('an object with no prototype is valid options', async () => {
  const { store, sent } = stubbed();
  await store.req('PUT', '/ns/a/b/c/kv/x', Object.assign(Object.create(null), { body: { n: 2 } }));
  assert.equal(sent[0].body, '{"n":2}');
});

test('against a store: req stores a body, and passes its headers', async t => {
  if (!BASE) return t.skip('needs run_adapter.sh');
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  const root = async (method, p, body) => { const r = await fetch(BASE + p, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) }); assert.ok(r.ok, `${p} ${r.status}`); return r.json(); };
  await root('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { kv: {}, docs: { checks: { key: 'checks/{monday}', sealed: false } } } });
  const g = await root('POST', '/grants', { ns, principal: { kind: 'device', name: `shape-${unique()}` }, rights: ['write'] });
  const store = await Store.connect(g.connection_string);
  await store.req('PUT', store.nsPath('/kv/shape'), { body: { value: 'kept' } });
  assert.deepEqual(await store.req('GET', store.nsPath('/kv/shape')), { value: 'kept' });
  const doc = store.nsPath(`/docs/checks/${path('checks/2026-11-09')}`);
  await store.req('PUT', doc, { body: { n: 1 }, headers: { 'If-Version': '0' } });
  await assert.rejects(store.req('PUT', doc, { body: { n: 2 }, headers: { 'If-Version': '0' } }), e => e.code === 'conflict');
});

test('path is exported, encodes each segment, and refuses . and ..', async () => {
  assert.equal(path('a/b c'), 'a/b%20c');
  assert.equal(path('checks/2026-11-09'), 'checks/2026-11-09');
  assert.throws(() => path('a/../b'), e => e.code === 'invalid_key');
  assert.throws(() => path('a//b'), e => e.code === 'invalid_key');
  // docs() builds its URLs with the same path.
  const { store, sent } = stubbed();
  await store.docs('checks').get('checks/a b').catch(() => {});
  assert.ok(sent.length >= 1 && sent[0].url.endsWith('/docs/checks/' + path('checks/a b')), sent[0]?.url);
});
