// The Node key file for key-bound device grants, against a real daemon.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, statSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Store, thumbprintOf } from '../adapter.js';
import { makeDeviceKey, loadDeviceKey } from '../device-key.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);
const dir = mkdtempSync(join(tmpdir(), 'dk-'));

async function api(method, path, body) {
  const r = await fetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
async function grant(jkt) {
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  await api('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { kv: {}, docs: { checks: { key: 'checks/{monday}', sealed: false } } } });
  return api('POST', '/grants', { ns, principal: { kind: 'device', name: `d-${unique()}` }, rights: ['write'], ...(jkt ? { jkt } : {}) });
}

test('the key file has mode 0600 and a second make refuses to overwrite it', async () => {
  const path = join(dir, `k-${unique()}.jwk`);
  const { jkt } = await makeDeviceKey(path);
  assert.equal(jkt.length, 43);
  assert.equal(statSync(path).mode & 0o777, 0o600);
  const before = readFileSync(path, 'utf8');
  await assert.rejects(makeDeviceKey(path), e => e.code === 'EEXIST');
  assert.equal(readFileSync(path, 'utf8'), before);
});

test('a loaded key has the same thumbprint, and its private half cannot be exported', async () => {
  const path = join(dir, `k-${unique()}.jwk`);
  const { jkt } = await makeDeviceKey(path);
  const key = await loadDeviceKey(path);
  assert.equal(await thumbprintOf(key.publicKey), jkt);
  assert.equal(key.privateKey.extractable, false);
  await assert.rejects(crypto.subtle.exportKey('jwk', key.privateKey));
});

test('the CLI prints only the thumbprint and a newline', () => {
  const path = join(dir, `k-${unique()}.jwk`);
  const out = execFileSync('node', ['clients/utote.js/device-key.js', 'new', path], { encoding: 'utf8' });
  assert.match(out, /^[A-Za-z0-9_-]{43}\n$/);
});

test('a bound grant refuses Bearer and accepts the key file', async () => {
  const path = join(dir, `k-${unique()}.jwk`);
  const { jkt } = await makeDeviceKey(path);
  const g = await grant(jkt);
  const bearer = await fetch(`${BASE}/whoami`, { headers: { Authorization: `Bearer ${g.token}` } });
  assert.equal(bearer.status, 401);
  assert.equal((await bearer.json()).error, 'dpop_required');
  const store = await Store.connect(g.connection_string, { key: await loadDeviceKey(path) });
  assert.ok(await store.docs('checks').set('checks/2026-11-02', { ok: true }));
});

test('a clock 400 seconds ahead gives dpop_invalid naming iat', async () => {
  const path = join(dir, `k-${unique()}.jwk`);
  const { jkt } = await makeDeviceKey(path);
  const g = await grant(jkt), key = await loadDeviceKey(path);
  const real = Date.now;
  Date.now = () => real() + 400_000;
  try {
    await assert.rejects(Store.connect(g.connection_string, { key }), e => e.code === 'dpop_invalid' && /iat/.test(e.message));
  } finally { Date.now = real; }
});

test('a bearer grant still works with no key', async () => {
  const g = await grant();
  const store = await Store.connect(g.connection_string);
  assert.ok(await store.docs('checks').set('checks/2026-11-02', { ok: true }));
});
