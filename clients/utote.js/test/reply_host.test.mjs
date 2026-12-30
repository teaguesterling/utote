// The reply to a redeem names the store that every later request, with its token, goes to. The person chose one store, by typing it or by
// saying yes to an invite. A reply that names another one is refused, before anything is kept or sent there.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';

globalThis.crypto ??= webcrypto;
const bag = () => { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k) }; };

/** Opens a link at `asked`, whose reply names `answered`. -> { error, saved, hosts } */
async function open(asked, answered, { how = 'invite', alias = false, saved = null, bare = false } = {}) {
  const hosts = [], redirects = [];
  globalThis.localStorage = bag(); globalThis.sessionStorage = bag();
  if (saved) localStorage.setItem('ds', saved);
  globalThis.history = { replaceState() {} };
  globalThis.location = new URL(how === 'invite' ? `https://app.example/#code=c0de&invite=1&host=${asked}` : 'https://app.example/?ds_state=s1#code=c0de');
  if (how === 'state') { sessionStorage.setItem('ds_state', 's1'); sessionStorage.setItem('ds_state_host', asked); }
  const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
  globalThis.fetch = async (url, init) => {
    const u = new URL(url); hosts.push(u.host);
    if (init?.method === 'POST') redirects.push(init.redirect);
    if (bare) return json(200, { access_token: 't', token_type: 'Bearer' });
    if (u.pathname === '/oauth/token') return alias ? json(404, {}) : json(200, { access_token: 't', token_type: 'Bearer', connection_string: `ds://t@${answered}/home/app/main` });
    if (u.pathname === '/connect/redeem') return json(200, { connection_string: `ds://t@${answered}/home/app/main` });
    if (u.pathname === '/whoami') return json(200, { principal: {}, grants: [{ ns: 'home/app/main', rights: ['write'] }] });
    return json(404, {});
  };
  let error = null;
  try { how === 'redeem' ? await Store.redeem(asked, 'c0de') : await Store.fromLocation('home.example', { confirmInvite: () => true }); } catch (e) { error = e; }
  return { error, saved: localStorage.getItem('ds'), hosts: [...new Set(hosts)], redirects };
}

for (const [name, options] of Object.entries({ 'an invite': {}, 'a connect flow': { how: 'state' }, 'Store.redeem': { how: 'redeem' }, 'an invite on an old store': { alias: true } })) {
  test(`${name}: a reply that names another store is refused, and nothing is kept or sent there`, async () => {
    const before = 'ds://old@first.test/home/app/main';
    const r = await open('good.test', 'other.test', { ...options, saved: before });
    assert.equal(r.error?.code, 'host_changed');
    assert.deepEqual(r.hosts, ['good.test']);
    assert.equal(r.saved, before);
  });
}

for (const [asked, answered] of [['good.test', 'good.test'], ['good.test', 'GOOD.test'], ['good.test:443', 'good.test'], ['good.test', 'good.test:443'], ['localhost:8787', 'localhost:8787']]) {
  test(`${asked} that answers as ${answered} is the same store`, async () => {
    const r = await open(asked, answered);
    assert.equal(r.error, null);
    assert.equal(r.saved, `ds://t@${answered}/home/app/main`);
  });
}

for (const [asked, answered] of [['good.test', 'good.test:8443'], ['good.test', 'good.test.evil.test'], ['good.test', 'evil.test#good.test'], ['localhost:8787', '127.0.0.1:8787'], ['localhost:8787', 'LOCALHOST:8787'],
  ['good.test', 'good.test#x'], ['good.test', 'a@good.test']]) {
  test(`${asked} that answers as ${answered} is another store`, async () => {
    const r = await open(asked, answered);
    assert.ok(r.error); assert.equal(r.saved, null);
    assert.ok(r.hosts.every(h => h === asked), r.hosts.join());
  });
}

test('Store.redeem at an address that no person can type, but a page can pass, still works when the store repeats it', async () => {
  for (const host of ['[::1]:8787', 'my_store:8787']) assert.equal((await open(host, host, { how: 'redeem' })).error, null, host);
});

test('a reply that names no store is refused as one, not as a store that did not answer', async () => {
  const r = await open('good.test', 'x', { bare: true });
  assert.equal(r.error?.code, 'host_changed');
});

test('a reply whose address cannot be read is refused as one, not as a store that did not answer', async () => {
  for (const answered of ['1.2.3.999', 'foo.123']) {
    const r = await open('good.test', answered);
    assert.equal(r.error?.code, 'host_changed', answered); assert.equal(r.saved, null);
  }
});

test('a redirect from the store does not take the code to another host', async () => {
  const r = await open('good.test', 'good.test');
  assert.deepEqual(r.redirects, ['error']);
  assert.deepEqual((await open('good.test', 'good.test', { alias: true })).redirects, ['error', 'error']);
});
