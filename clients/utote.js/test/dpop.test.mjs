// Key-bound tokens (DPoP, RFC 9449 subset) from the adapter's side, against a real daemon. The key here is passed in, as a Node
// script passes it. The browser keeps it in IndexedDB instead; e2e/test_dpop_browser.py covers that.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store, makeKeyPair, thumbprintOf, dpopProof } from '../adapter.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);
const b64url = bytes => Buffer.from(bytes).toString('base64url');
const part = text => JSON.parse(Buffer.from(text, 'base64url').toString());

async function api(method, path, body) {
  const r = await fetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
async function bound(rights = ['write']) {
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  await api('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { kv: {}, docs: { checks: { key: 'checks/{monday}', sealed: false } } } });
  const key = await makeKeyPair();
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `d-${unique()}` }, rights, jkt: await thumbprintOf(key.publicKey) });
  return { ns, key, cs: g.connection_string, token: g.token };
}
const K = 'checks/2026-11-02';

test('the private key cannot leave the device', async () => {
  const key = await makeKeyPair();
  assert.equal(key.privateKey.extractable, false);
  await assert.rejects(crypto.subtle.exportKey('jwk', key.privateKey));
});

test('a thumbprint is RFC 7638 over crv, kty, x and y, in that order', async () => {
  const key = await makeKeyPair();
  const { crv, kty, x, y } = await crypto.subtle.exportKey('jwk', key.publicKey);
  const expected = b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(JSON.stringify({ crv, kty, x, y }))));
  assert.equal(await thumbprintOf(key.publicKey), expected);
  assert.equal(expected.length, 43);
});

test('a proof has the header and claims the store checks, and htu drops the query and fragment', async () => {
  const key = await makeKeyPair();
  const proof = await dpopProof(key, 'GET', `${BASE}/ns/a/b/c/docs/checks?prefix=checks%2F&since=0#x`, 'ds_token');
  const [h, p, sig] = proof.split('.');
  const header = part(h), payload = part(p);
  assert.equal(header.typ, 'dpop+jwt');
  assert.equal(header.alg, 'ES256');
  assert.deepEqual(Object.keys(header.jwk).sort(), ['crv', 'kty', 'x', 'y']);
  assert.equal(payload.htm, 'GET');
  assert.equal(payload.htu, `${BASE}/ns/a/b/c/docs/checks`);
  assert.equal(payload.ath, b64url(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('ds_token'))));
  assert.ok(Math.abs(payload.iat - Date.now() / 1000) < 5 && Number.isInteger(payload.iat));
  assert.ok(Buffer.from(payload.jti, 'base64url').length >= 16);
  assert.equal(Buffer.from(sig, 'base64url').length, 64);
  const again = part((await dpopProof(key, 'GET', `${BASE}/x`, 'ds_token')).split('.')[1]);
  assert.notEqual(again.jti, payload.jti, 'a fresh jti each call');
  const redeem = part((await dpopProof(key, 'POST', `${BASE}/connect/redeem`)).split('.')[1]);
  assert.equal('ath' in redeem, false, 'no ath without a token');
});

test('a store with its key reads and writes a bound grant', async () => {
  const { cs, key, ns } = await bound();
  const store = await Store.connect(cs, { key });
  assert.equal(store.ns, ns);
  assert.equal(store.can('write'), true);
  assert.equal((await store.req('GET', '/whoami')).bound, true);
  assert.equal(await store.docs('checks').set(K, { n: 1 }), 1);
  assert.equal((await store.docs('checks').get(K)).data().n, 1);
  assert.equal(await store.docs('checks').update(K, { m: 2 }), 2);
  await store.kv.set('café one', 'yes');     // a path that needs percent-encoding
  assert.equal((await store.kv.get('café one')).data(), 'yes');
});

test('the same string without its key gets dpop_required', async () => {
  const { cs } = await bound();
  await assert.rejects(Store.connect(cs), e => e.status === 401 && e.code === 'dpop_required');
});

test('two identical requests in a row both pass, because each gets a fresh proof', async () => {
  const { cs, key } = await bound();
  const store = await Store.connect(cs, { key });
  await store.docs('checks').set(K, { n: 1 });
  assert.equal((await store.docs('checks').get(K)).version, 1);
  assert.equal((await store.docs('checks').get(K)).version, 1);
});

test('a list with a prefix is signed without its query', async () => {
  const { cs, key } = await bound();
  const store = await Store.connect(cs, { key });
  await store.docs('checks').set(K, { n: 1 });
  assert.deepEqual((await store.docs('checks').list({ prefix: 'checks/' })).map(i => i.key), [K]);
});

test('a store with a transport sends no DPoP header, even when given a key', async () => {
  const seen = [];
  const transport = async (url, init) => {
    seen.push(init.headers);
    return new Response(JSON.stringify({ principal: { kind: 'device', name: 'x' }, grants: [{ ns: 'p/a/i', rights: ['write'] }], bound: false }), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  const store = new Store({ token: 'ds_local', host: 'localhost:1', ns: 'p/a/i', transport, key: await makeKeyPair() });
  await store.req('GET', '/whoami');
  await store.docs('checks').get(K);
  assert.equal(seen.length, 2);
  for (const h of seen) {
    assert.equal(Object.keys(h).some(n => n.toLowerCase() === 'dpop'), false);
    assert.equal(h.Authorization, 'Bearer ds_local');
  }
});
