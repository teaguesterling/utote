// Device join (spec 2026-11-20): the Secret Key copy, a self wrap `_sk` sealed to the main key.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store, sealBody, fromBase64, toBase64 } from '../adapter.js';
import { setUp, unlock, held, makeSecretKey, normalizeSecretKey, __test } from '../unlock.js';
import { memoryIdb, withIdb } from './memory_idb.mjs';
__test.format = 1;   // this suite is about the older form of an account, which goes on working (spec 2026-12-21-rekey-and-pairing)

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);
const realFetch = globalThis.fetch;
const COLLECTIONS = { weeks: { clear: ['monday'] } };
const PASSWORD = 'correct horse battery staple';

async function api(method, path, body, headers = {}, ok = true) {
  const r = await realFetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json', ...headers }, body: body && JSON.stringify(body) });
  if (ok) assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r;
}
const KEYRING = { key: '{kind}/{who}/{what}', clear: ['pub', 'epk'] };
const manifest = (app, keyring = KEYRING, extra = {}) => ({ app, schema: 1, needs: { docs: { weeks: { key: 'weeks/{monday}', clear: ['monday'] }, ...extra, ...(keyring ? { keyring } : {}) } } });
async function fresh(keyring = KEYRING, extra = {}) {
  const path = `conf/app-${unique()}/i-${unique()}`;
  await api('POST', `/ns/${path}/init`, manifest(path.split('/')[1], keyring, extra));
  return path;
}
async function keysSpace() {
  const path = `conf/keys/i-${unique()}`;
  await api('POST', `/ns/${path}/init`, { app: 'keys', schema: 1, needs: { docs: { keyring: KEYRING } } });
  return path;
}
async function tab(ns) {
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  return Store.connect((await g.json()).connection_string);
}
const ui = kit => ({ askSecret: async () => ({ account: kit.account, password: PASSWORD, secretKey: kit.secretKey }) });
// Every keyring document of a namespace, as key -> version, read with the root token (one page is enough for these tests).
const keyring = async ns => Object.fromEntries((await (await api('GET', `/ns/${ns}/docs/keyring`)).json()).items.map(i => [i.key, i.version]));
async function group({ slot = 'kitchen' } = {}) {
  const appNs = await fresh(), ksNs = await keysSpace();
  const a = await tab(appNs), k = await tab(ksNs);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD, keys: { store: k, slot } });
  return { appNs, ksNs, a, k, account, kit };
}
// The canonical text of a Secret Key: what a person is shown, from the bytes normalizeSecretKey returns.
const canonical = secretKey => 'DS1-' + [...normalizeSecretKey(secretKey)].map(b => b.toString(2).padStart(8, '0')).join('').match(/.{5}/g).map(c => '0123456789ABCDEFGHJKMNPQRSTVWXYZ'[parseInt(c, 2)]).join('').match(/.{4}/g).join('-');

test('setUp writes the Secret Key copy, and the holder of the main key reads it back', async () => {
  const ns = await fresh(), a = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const wrap = `wrap/${account}/_sk.k1`;
  assert.ok(wrap in await keyring(ns), 'the keyring has the _sk wrap');
  const doc = await (await api('GET', `/ns/${ns}/docs/keyring/${wrap}`)).json();
  assert.ok(!JSON.stringify(doc).includes(kit.secretKey), 'the body holds no Secret Key');
  assert.ok(!Object.values(doc.body ?? {}).some(v => v === kit.secretKey));
  assert.equal(await __test.readSecretKey({ ks: a }, { account, privateKey: held(a).privateKey, publicKey: held(a).publicKey }), canonical(kit.secretKey));
  assert.equal(canonical(kit.secretKey), kit.secretKey);   // a made key is already canonical
});

test('a password unlock writes a missing Secret Key copy', async () => {
  // An account from before the copy existed: the store never receives the _sk wrap (a delete would leave a tombstone, and a tombstone blocks a create).
  const ns = await fresh(), a = await tab(ns);
  const skipped = [];
  globalThis.fetch = async (url, init = {}) => {
    if (init.method === 'PUT' && String(url).includes('/_sk.k1')) { skipped.push(String(url)); return new Response('{"version":1}', { status: 200, headers: { 'Content-Type': 'application/json' } }); }
    return realFetch(url, init);
  };
  let made;
  try { made = await setUp(a, { collections: COLLECTIONS, password: PASSWORD }); } finally { globalThis.fetch = realFetch; }
  const { account, kit } = made, wrap = `wrap/${account}/_sk.k1`;
  assert.equal(skipped.length, 1);
  assert.ok(!(wrap in await keyring(ns)));
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) });
  assert.ok(wrap in await keyring(ns), 'unlock wrote the copy');
  const before = (await keyring(ns))[wrap];
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) });
  assert.equal((await keyring(ns))[wrap], before, 'an existing copy is never replaced');
});

test('in a group the Secret Key copy is in the keys space, not qualified', async () => {
  const { appNs, ksNs, account, kit } = await group();
  const ks = await keyring(ksNs);
  assert.ok(`wrap/${account}/_sk.k1` in ks);
  assert.ok(!(`wrap/${account}/kitchen__sk.k1` in ks));
  assert.deepEqual(Object.keys(await keyring(appNs)), []);
  assert.ok(kit.secretKey);
});


test('writeSecretKey keeps a copy unless replace is asked, and replace moves its version on', async () => {
  const ns = await fresh(), a = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const me = { account, privateKey: held(a).privateKey, publicKey: held(a).publicKey }, ring = { ks: a }, wrap = `wrap/${account}/_sk.k1`, other = makeSecretKey();
  await __test.writeSecretKey(ring, me, other);
  assert.equal(await __test.readSecretKey(ring, me), canonical(kit.secretKey), 'create-only keeps the copy');
  await __test.writeSecretKey(ring, me, other, { replace: true });
  assert.equal(await __test.readSecretKey(ring, me), other);
  assert.equal((await keyring(ns))[wrap], 2);
});

test('a password unlock with a read-only token succeeds and reads the sealed week', async () => {
  const ns = await fresh(), a = await tab(ns);
  const { kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  await a.docs('weeks').set('weeks/2026-11-09', { monday: '2026-11-09', dinner: 'marker-soup' });
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `ro-${unique()}` }, rights: ['read'] });
  const ro = await Store.connect((await g.json()).connection_string);
  await unlock(ro, { collections: COLLECTIONS, ui: ui(kit) });
  assert.equal((await ro.docs('weeks').get('weeks/2026-11-09')).data().dinner, 'marker-soup');
});

test('a password unlock with a read-only token on an account with no Secret Key copy still succeeds, and writes none', async () => {
  const ns = await fresh(), a = await tab(ns), skipped = [];
  globalThis.fetch = async (url, init = {}) => {
    if (init.method === 'PUT' && String(url).includes('/_sk.k1')) { skipped.push(1); return new Response('{"version":1}', { status: 200, headers: { 'Content-Type': 'application/json' } }); }
    return realFetch(url, init);
  };
  let made;
  try { made = await setUp(a, { collections: COLLECTIONS, password: PASSWORD }); } finally { globalThis.fetch = realFetch; }
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `ro-${unique()}` }, rights: ['read'] });
  const ro = await Store.connect((await g.json()).connection_string);
  await unlock(ro, { collections: COLLECTIONS, ui: ui(made.kit) });
  assert.ok(!(`wrap/${made.account}/_sk.k1` in await keyring(ns)), 'the copy is written later, by a tab that can write');
});

// --- Task 2: a device key, a request sealed to the account, and its short code. The new names come through U, so this file still
// loads before they exist and the Task 1 tests keep running. ---
import * as U from '../unlock.js';
const CODE = /^DSD-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/;
const devkeyOf = fake => [...fake.rows].filter(([k]) => k.startsWith('devkey|')).map(([, v]) => v);
// A fingerprint in the right form for a call that fails before it is compared.
const ANY_FP = 'DSJ-0000-0000-0000-0000-0000-0000';

test('requestDevice on a locked tab writes a request the account can read, and returns its code', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), fake = memoryIdb();
  const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const { id, code } = await withIdb(fake, async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8', grants: ['g1'] }));
  const doc = await (await api('GET', `/ns/${ns}/docs/keyring/device/${account}/${id}`)).json();
  const [entry] = devkeyOf(fake);
  assert.equal(entry.kind, 'devkey');
  assert.equal(entry.id, id);
  assert.equal(entry.account, account);
  assert.equal(entry.privateKey.extractable, false, 'the private half never leaves the device');
  assert.deepEqual(Object.keys(doc.body.clear), ['epk'], 'the device key is sealed, not clear');
  assert.ok(!JSON.stringify(doc).includes(entry.pub), 'the store never sees the device key');
  assert.equal(await U.deviceCode(entry.pub), code);
  assert.match(code, CODE);
  assert.equal(id.length, 22);
  const [p, ...rest] = await U.pendingDevices(a);
  assert.deepEqual(rest, []);
  assert.deepEqual({ id: p.id, label: p.label, code: p.code, grants: p.grants, conflict: p.conflict }, { id, label: 'Pixel 8', code, grants: ['g1'], conflict: false });
});

test('the store cannot read the label', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const { id } = await withIdb(memoryIdb(), async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8', grants: ['g1'] }));
  const doc = await (await api('GET', `/ns/${ns}/docs/keyring/device/${account}/${id}`)).json();
  assert.deepEqual(Object.keys(doc.body.clear), ['epk']);
  const { sealed, ...outside } = doc.body;
  assert.ok(!JSON.stringify(outside).includes('Pixel'), 'no label outside sealed');
  assert.ok(!JSON.stringify(doc).includes('Pixel 8'));
});

test('a second requestDevice on the same device reuses its device key and id', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), fake = memoryIdb();
  const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const first = await withIdb(fake, async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8' }));
  const c = await tab(ns), second = await withIdb(fake, async () => U.requestDevice(c, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8' }));
  assert.deepEqual(second, first);
  assert.equal(devkeyOf(fake).length, 1);
  await withIdb(fake, () => U.forgetDevice(b, { all: true }));
  assert.deepEqual(devkeyOf(fake), [], 'forgetDevice deletes the device key too (final review I2 ruling: forget makes the device forget)');
});

test('an expired request is not listed', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const { id } = await withIdb(memoryIdb(), async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8' }));
  assert.deepEqual((await U.pendingDevices(a)).map(p => p.id), [id]);
  const saved = __test.now, at = Date.now();
  __test.now = () => at + 16 * 60 * 1000;
  try { assert.deepEqual(await U.pendingDevices(a), []); } finally { __test.now = saved; }
});

test('requestDevice for an unknown account is 404 no_account, and with no IndexedDB 422 no_device_store', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  await assert.rejects(withIdb(memoryIdb(), () => U.requestDevice(b, { account: 'nobody-here', fingerprint: ANY_FP })), { status: 404, code: 'no_account' });
  const sent = [];
  globalThis.fetch = async (url, init) => { sent.push(String(url)); return realFetch(url, init); };
  try { await assert.rejects(U.requestDevice(b, { account: 'nobody-here', fingerprint: ANY_FP }), { status: 422, code: 'no_device_store' }); } finally { globalThis.fetch = realFetch; }
  assert.deepEqual(sent, [], 'refused before any request');
});

test('in a group the request is in the keys space, and the app Store lists it', async () => {
  const { appNs, ksNs, a, account } = await group();
  const b = await tab(appNs), bk = await tab(ksNs);
  const { id } = await withIdb(memoryIdb(), async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8', keys: { store: bk, slot: 'kitchen' } }));
  assert.ok(`device/${account}/${id}` in await keyring(ksNs));
  assert.deepEqual(Object.keys(await keyring(appNs)), []);
  assert.deepEqual((await U.pendingDevices(a)).map(p => p.id), [id]);
});

test('two requests naming one grant id are both marked conflict', async () => {
  const ns = await fresh(), a = await tab(ns);
  const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const b = await tab(ns), c = await tab(ns), d = await tab(ns);
  await withIdb(memoryIdb(), async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'B', grants: ['g1'] }));
  await withIdb(memoryIdb(), async () => U.requestDevice(c, { account, fingerprint: await U.joinCode(a), label: 'C', grants: ['g2', 'g1'] }));
  await withIdb(memoryIdb(), async () => U.requestDevice(d, { account, fingerprint: await U.joinCode(a), label: 'D', grants: ['g3'] }));
  const byLabel = Object.fromEntries((await U.pendingDevices(a)).map(p => [p.label, p.conflict]));
  assert.deepEqual(byLabel, { B: true, C: true, D: false });
});

// --- Fix round 1: requestDevice refreshes its own request (controller ruling 2026-11-20). ---
const docOf = async (ns, key) => (await api('GET', `/ns/${ns}/docs/keyring/${key}`)).json();
test('an expired request is refreshed with a fresh at and listed again; a live one with a new label or grants is rewritten', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), fake = memoryIdb();
  const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const first = await withIdb(fake, async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8', grants: ['g1'] }));
  const saved = __test.now, at = Date.now();
  __test.now = () => at + 16 * 60 * 1000;
  try {
    assert.deepEqual(await U.pendingDevices(a), []);
    assert.deepEqual(await withIdb(fake, async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8', grants: ['g1'] })), first);
    assert.equal((await docOf(ns, `device/${account}/${first.id}`)).version, 2, 'rewritten at its read version');
    assert.deepEqual((await U.pendingDevices(a)).map(p => [p.id, p.at]), [[first.id, at + 16 * 60 * 1000]]);
    assert.deepEqual(await withIdb(fake, async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 9', grants: ['g2'] })), first);
    const [p] = await U.pendingDevices(a);
    assert.deepEqual([p.id, p.label, p.grants], [first.id, 'Pixel 9', ['g2']]);
    assert.equal((await docOf(ns, `device/${account}/${first.id}`)).version, 3);
  } finally { __test.now = saved; }
});

test('a deleted request gives a new device id, never the old one', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), fake = memoryIdb();
  const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const first = await withIdb(fake, async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8' }));
  await api('DELETE', `/ns/${ns}/docs/keyring/device/${account}/${first.id}`, undefined, { 'If-Version': '1' });
  const second = await withIdb(fake, async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8' }));
  assert.notEqual(second.id, first.id);
  assert.equal(devkeyOf(fake).length, 1);
  assert.equal(devkeyOf(fake)[0].id, second.id);
  assert.deepEqual((await U.pendingDevices(a)).map(p => p.id), [second.id]);
});

test('an approved request is never rewritten', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), fake = memoryIdb();
  const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const first = await withIdb(fake, async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8' }));
  // A stand-in seal (Task 3 writes the real one): the store checks only the envelope's shape.
  await api('PUT', `/ns/${ns}/docs/keyring/seal/${account}/${first.id}`, { clear: { epk: 'AAAA' }, meta: { ver: 1, parents: [] }, sealed: { v: 1, alg: 'A256GCM', kid: 'ecdh', iv: 'AAAAAAAAAAAAAAAA', ct: 'AAAA' } }, { 'If-Version': '0' });
  const saved = __test.now, at = Date.now();
  __test.now = () => at + 16 * 60 * 1000;
  try { assert.deepEqual(await withIdb(fake, async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 9' })), first); } finally { __test.now = saved; }
  assert.equal((await docOf(ns, `device/${account}/${first.id}`)).version, 1);
});

// --- Task 3: approveDevice seals the Secret Key to the new device's key; unlock opens the seal and asks only for the password. ---
const WEEK = 'weeks/2026-11-09';
// The new device's prompt: it answers with the account and the password only, never a Secret Key.
const asker = (account, password = PASSWORD, reasons = []) => ({ askSecret: async ({ reason }) => { reasons.push(reason); return { account, password }; } });
const dropSecretKeyCopy = async (ns, account) => api('DELETE', `/ns/${ns}/docs/keyring/wrap/${account}/_sk.k1`, undefined, { 'If-Version': '1' });
// An account with a sealed week, and a new device B (its own tab and IndexedDB) that has asked to join.
async function joining({ grants = [] } = {}) {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), fake = memoryIdb();
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  await a.docs('weeks').set(WEEK, { monday: '2026-11-09', dinner: 'marker-soup' });
  const { id, code } = await withIdb(fake, async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8', grants }));
  return { ns, a, b, fake, account, kit, id, code };
}
// What the person compared: the code and the version of the pendingDevices entry. approveDevice needs both.
const compared = async (a, id) => { const p = (await U.pendingDevices(a)).find(r => r.id === id); assert.ok(p, `${id} is pending`); return { code: p.code, version: p.version }; };
const approve = async (a, id, opts = {}) => U.approveDevice(a, id, { ...await compared(a, id), ...opts });
// The new device's prompt in both steps: the password at 'approved', the password and the Secret Key after that.
const both = (account, kit, reasons, password = PASSWORD) => ({ askSecret: async ({ reason }) => { reasons.push(reason); return reason === 'approved' ? { account, password } : { account, password, secretKey: kit.secretKey }; } });

test('a new device joins with an approval and the password, never the Secret Key', async () => {
  const { ns, a, b, fake, account, kit, id, code } = await joining();
  assert.deepEqual((await U.pendingDevices(a)).map(p => [p.id, p.code]), [[id, code]]);
  assert.deepEqual(await approve(a, id), { code });
  const seal = await docOf(ns, `seal/${account}/${id}`);
  assert.deepEqual(Object.keys(seal.body.clear), ['epk']);
  assert.ok(!JSON.stringify(seal).includes(kit.secretKey), 'the store never sees the Secret Key');
  assert.deepEqual(await U.pendingDevices(a), [], 'an approved request is no longer pending');
  const reasons = [];
  assert.deepEqual(await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: asker(account, PASSWORD, reasons) })), { account, method: 'approved' });
  assert.deepEqual(reasons, ['approved']);
  assert.equal((await b.docs('weeks').get(WEEK)).data().dinner, 'marker-soup');
});

test('a request with no approval opens nothing', async () => {
  const { b, fake, kit } = await joining(), reasons = [];
  const ask = { askSecret: async ({ reason }) => { reasons.push(reason); return { account: kit.account, password: PASSWORD, secretKey: kit.secretKey }; } };
  assert.equal((await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: ask }))).method, 'password');
  assert.deepEqual(reasons, ['new_device']);
});

test('an account from before 0.13.0: approveDevice needs the Secret Key once, normalizes it, and writes the copy', async () => {
  const { ns, a, b, fake, account, kit, id } = await joining();
  await dropSecretKeyCopy(ns, account);
  await assert.rejects(approve(a, id), e => e.status === 404 && e.code === 'no_secret_key' && e.hint.length > 0);
  const typed = ' ' + kit.secretKey.toLowerCase().replaceAll('-', ' ') + ' ';
  await approve(a, id, { secretKey: typed });
  const me = { account, privateKey: held(a).privateKey, publicKey: held(a).publicKey };
  assert.equal(await __test.readSecretKey({ ks: a }, me), kit.secretKey, 'the copy holds the canonical text');
  assert.equal((await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: asker(account) }))).method, 'approved');
});

test('two requests on one invite grant id cannot be approved', async () => {
  const { ns, a, account, id } = await joining({ grants: ['g1'] });
  const c = await tab(ns), other = await withIdb(memoryIdb(), async () => U.requestDevice(c, { account, fingerprint: await U.joinCode(a), label: 'C', grants: ['g1'] }));
  assert.deepEqual((await U.pendingDevices(a)).map(p => p.conflict), [true, true]);
  for (const one of [id, other.id]) await assert.rejects(approve(a, one), e => e.status === 409 && e.code === 'conflict');
  assert.ok(!(`seal/${account}/${id}` in await keyring(ns)) && !(`seal/${account}/${other.id}` in await keyring(ns)), 'no seal written');
});

test('a swapped seal does not open, and unlock falls back', async () => {
  const { ns, a, b, fake, account, kit, id } = await joining();
  const c = await tab(ns), other = await withIdb(memoryIdb(), async () => U.requestDevice(c, { account, fingerprint: await U.joinCode(a), label: 'C' }));
  await approve(a, other.id);
  const theirs = await docOf(ns, `seal/${account}/${other.id}`);
  await api('PUT', `/ns/${ns}/docs/keyring/seal/${account}/${id}`, theirs.body, { 'If-Version': '0' });
  const reasons = [], ask = { askSecret: async ({ reason }) => { reasons.push(reason); return { account, password: PASSWORD, secretKey: kit.secretKey }; } };
  assert.equal((await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: ask }))).method, 'password');
  assert.deepEqual(reasons, ['new_device']);
  for (const one of [id, other.id]) assert.equal((await docOf(ns, `seal/${account}/${one}`)).version, 1, 'both seals still exist');
});

test('a wrong Secret Key at approval fails on the new device, and replace fixes it', async () => {
  const { ns, a, b, fake, account, kit, id } = await joining();
  await dropSecretKeyCopy(ns, account);
  const seen = await compared(a, id), reasons = [];
  await U.approveDevice(a, id, { ...seen, secretKey: makeSecretKey() });
  assert.equal((await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: both(account, kit, reasons) }))).method, 'password');
  assert.deepEqual(reasons, ['approved', 'approval_failed'], 'the sealed key failed, so both secrets are asked for');
  assert.equal((await withIdb(fake, async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8' }))).id, id, 'an approved request keeps its id');
  await U.approveDevice(a, id, { ...seen, secretKey: kit.secretKey, replace: true });
  assert.equal((await docOf(ns, `seal/${account}/${id}`)).version, 2, 'the seal was replaced');
  assert.equal(await __test.readSecretKey({ ks: a }, { account, privateKey: held(a).privateKey, publicKey: held(a).publicKey }), kit.secretKey);
  const c = await tab(ns);
  assert.deepEqual(await withIdb(fake, () => unlock(c, { collections: COLLECTIONS, ui: asker(account) })), { account, method: 'approved' });
});

test('an approved request is not approved again without replace', async () => {
  const { a, id } = await joining(), seen = await compared(a, id);
  await U.approveDevice(a, id, seen);
  await assert.rejects(U.approveDevice(a, id, seen), e => e.status === 409 && e.code === 'conflict');
});

test('the password is still needed', async () => {
  const { a, b, fake, account, kit, id } = await joining(), reasons = [];
  await approve(a, id);
  await assert.rejects(withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: both(account, kit, reasons, 'wrong horse') })), e => e.status === 401 && e.code === 'wrong_secret');
  assert.deepEqual(reasons, ['approved', 'approval_failed']);
  assert.equal(held(b), null);
});

// App B (slot pages) joins the group of app A by the join path (copied from group.test.mjs).
async function join(appNs, kit, ksNs, slot = 'pages') {
  const b = await tab(appNs), keys = { store: await tab(ksNs), slot };
  await assert.rejects(unlock(b, { collections: COLLECTIONS, ui: ui(kit), keys }), e => e.code === 'no_wrap');
  await unlock(b, { collections: {}, ui: ui(kit), keys });
  return b;
}
test('in a group, one approval opens two apps on the same origin', async () => {
  const { appNs, ksNs, a, account, kit } = await group();
  const pagesNs = await fresh(), pages = await join(pagesNs, kit, ksNs);
  await U.addCollections(pages, { collections: COLLECTIONS });
  await a.docs('weeks').set(WEEK, { monday: '2026-11-09', dinner: 'kitchen-soup' });
  await pages.docs('weeks').set(WEEK, { monday: '2026-11-09', dinner: 'pages-soup' });
  const fake = memoryIdb(), kitchenB = await tab(appNs), kitchenK = await tab(ksNs), pagesB = await tab(pagesNs), pagesK = await tab(ksNs);
  const { id } = await withIdb(fake, async () => U.requestDevice(kitchenB, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8', keys: { store: kitchenK, slot: 'kitchen' } }));
  await approve(a, id);
  assert.ok(`seal/${account}/${id}` in await keyring(ksNs));
  assert.deepEqual(Object.keys(await keyring(appNs)), []);
  assert.deepEqual(await withIdb(fake, () => unlock(kitchenB, { collections: COLLECTIONS, ui: asker(account), keys: { store: kitchenK, slot: 'kitchen' } })), { account, method: 'approved' });
  assert.deepEqual(await withIdb(fake, () => unlock(pagesB, { collections: COLLECTIONS, ui: asker(account), keys: { store: pagesK, slot: 'pages' } })), { account, method: 'approved' });
  assert.equal((await kitchenB.docs('weeks').get(WEEK)).data().dinner, 'kitchen-soup');
  assert.equal((await pagesB.docs('weeks').get(WEEK)).data().dinner, 'pages-soup');
});

test('approveDevice for an expired or unknown id is 404 no_request', async () => {
  const { a, id } = await joining(), seen = await compared(a, id);
  await assert.rejects(U.approveDevice(a, 'A'.repeat(22), seen), e => e.status === 404 && e.code === 'no_request' && e.hint.length > 0);
  await assert.rejects(U.approveDevice(a, 'not an id', seen), e => e.status === 404 && e.code === 'no_request');
  const saved = __test.now, at = Date.now();
  __test.now = () => at + 16 * 60 * 1000;
  try { await assert.rejects(U.approveDevice(a, id, seen), e => e.status === 404 && e.code === 'no_request'); } finally { __test.now = saved; }
});

test('a seal for an older write of the request does not open', async () => {
  const { a, b, fake, kit, id } = await joining();
  await approve(a, id);
  const [entry] = devkeyOf(fake);
  entry.request = { ...entry.request, version: entry.request.version + 1 };   // as if this device rewrote its request after the approval
  const reasons = [], ask = { askSecret: async ({ reason }) => { reasons.push(reason); return { account: kit.account, password: PASSWORD, secretKey: kit.secretKey }; } };
  assert.equal((await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: ask }))).method, 'password');
  assert.deepEqual(reasons, ['new_device']);
});

test('a seal with the right Secret Key and a forged tag is 502 seal_failed, and the Store stays locked', async () => {
  const { ns, b, fake, account, kit, id } = await joining();
  const [entry] = devkeyOf(fake), key = `seal/${account}/${id}`;
  const devicePub = await crypto.subtle.importKey('raw', fromBase64(entry.pub), { name: 'ECDH', namedCurve: 'P-256' }, true, []);
  const { wrappingKey, epk } = await U.wrapCollectionKey(devicePub, account, '_seal', id);
  const body = await sealBody({ key: wrappingKey, kid: 'ecdh', vault: account, clear: ['epk'], writer: account }, 'keyring', key, 1, [], { v: 1, sk: kit.secretKey, tag: 'AAAA', request: entry.request.version, epk });
  await api('PUT', `/ns/${ns}/docs/keyring/${key}`, body, { 'If-Version': '0' });
  await assert.rejects(withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: asker(account) })), e => e.status === 502 && e.code === 'seal_failed');
  assert.equal(held(b), null);
});

// --- Task 3 fix round 1 (controller rulings): the seal goes only to the request the person compared; an invite is single use; a device
// approved with a wrong Secret Key is not stuck. ---
const ECDH_P256 = { name: 'ECDH', namedCurve: 'P-256' };
// A request at B's id with a device key that is not B's, written with the root token over `version`: what a link holder or the store can do.
async function forgeRequest(ns, account, id, version) {
  const person = await docOf(ns, `person/${account}/self`);
  const accountPub = await crypto.subtle.importKey('raw', fromBase64(person.body.clear.pub), ECDH_P256, true, []);
  const pair = await crypto.subtle.generateKey(ECDH_P256, true, ['deriveBits']);
  const pub = toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', pair.publicKey))), key = `device/${account}/${id}`;
  const { wrappingKey, epk } = await U.wrapCollectionKey(accountPub, account, '_device', id);
  const body = await sealBody({ key: wrappingKey, kid: 'ecdh', vault: account, clear: ['epk'], writer: account }, 'keyring', key, version + 1, [], { v: 1, pub, label: 'Pixel 8', grants: [], at: Date.now(), epk });
  await api('PUT', `/ns/${ns}/docs/keyring/${key}`, body, { 'If-Version': String(version) });
}

test('approveDevice seals only the request the person compared', async () => {
  const { ns, a, account, id } = await joining(), seen = await compared(a, id);
  assert.equal(seen.version, 1);
  for (const opts of [{}, { code: seen.code }, { version: seen.version }]) await assert.rejects(U.approveDevice(a, id, opts), e => e.status === 422 && e.code === 'bad_input');
  // After the list was shown, the request at B's id is rewritten with another device key.
  await forgeRequest(ns, account, id, seen.version);
  await assert.rejects(U.approveDevice(a, id, seen), e => e.status === 409 && e.code === 'conflict');
  // The same version as the one passed, and another device key: its code is not the one the person compared.
  const now = await compared(a, id);
  assert.equal(now.version, seen.version + 1);
  assert.notEqual(now.code, seen.code);
  await assert.rejects(U.approveDevice(a, id, { code: seen.code, version: now.version }), e => e.status === 409 && e.code === 'conflict');
  assert.ok(!(`seal/${account}/${id}` in await keyring(ns)), 'no seal written');
});

test('an invite cannot be used again after an approval', async () => {
  const { ns, a, account, id } = await joining({ grants: ['g1'] });
  await approve(a, id);
  const c = await tab(ns), other = await withIdb(memoryIdb(), async () => U.requestDevice(c, { account, fingerprint: await U.joinCode(a), label: 'C', grants: ['g1'] }));
  const listed = await U.pendingDevices(a);
  assert.deepEqual(listed.map(p => [p.id, p.conflict]), [[other.id, true]]);
  await assert.rejects(U.approveDevice(a, other.id, { code: listed[0].code, version: listed[0].version }), e => e.status === 409 && e.code === 'conflict');
  assert.ok(!(`seal/${account}/${other.id}` in await keyring(ns)), 'no seal written');
});

test('a device approved with a wrong Secret Key is not stuck once its request expires', async () => {
  const { ns, a, b, fake, account, kit, id } = await joining();
  await dropSecretKeyCopy(ns, account);
  await approve(a, id, { secretKey: makeSecretKey() });
  const saved = __test.now, at = Date.now(), reasons = [];
  __test.now = () => at + 16 * 60 * 1000;
  try { assert.deepEqual(await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: both(account, kit, reasons) })), { account, method: 'password' }); } finally { __test.now = saved; }
  assert.deepEqual(reasons, ['approved', 'approval_failed']);
  assert.equal((await docOf(ns, `seal/${account}/${id}`)).version, 1, 'the seal is kept');
  assert.equal((await b.docs('weeks').get(WEEK)).data().dinner, 'marker-soup');
});

// --- Task 4: devices lists this account's devices, a device lists itself at its next unlock, removeDevice removes one. ---
test('devices lists the approving and the approved device', async () => {
  const { ns, b, fake, account, kit, id } = await joining({ grants: ['g-b'] });
  const fakeA = memoryIdb(), a2 = await tab(ns);
  await withIdb(fakeA, () => unlock(a2, { collections: COLLECTIONS, ui: ui(kit) }));   // A lists itself here
  await approve(a2, id);
  const list = await withIdb(fakeA, () => U.devices(a2));
  assert.equal(list.length, 2);
  assert.ok(list.every(d => d.approved));
  assert.deepEqual(list.filter(d => d.current).map(d => d.id), [devkeyOf(fakeA)[0].id]);
  const bOne = list.find(d => d.id === id);
  assert.deepEqual({ label: bOne.label, current: bOne.current, code: bOne.code }, { label: 'Pixel 8', current: false, code: await U.deviceCode(devkeyOf(fake)[0].pub) });
  assert.ok(Number.isInteger(bOne.version) && Number.isFinite(bOne.at));
  const t = await tab(ns);
  await withIdb(fake, () => unlock(t, { collections: COLLECTIONS, ui: asker(account) }));
  assert.deepEqual((await withIdb(fake, () => U.devices(t))).filter(d => d.current).map(d => d.id), [id], 'on B, B is the current device');
});

test('devices needs an unlocked Store, and lists a sealed request so a page can approve it again', async () => {
  const { a, id } = await joining();
  const first = await compared(a, id);
  await approve(a, id);
  assert.deepEqual((await U.devices(a)).map(d => [d.id, d.approved, d.code, d.version]), [[id, true, first.code, first.version]]);
  await U.approveDevice(a, id, { ...first, secretKey: makeSecretKey(), replace: true });
  await assert.rejects(U.devices(await tab(await fresh())), { status: 401, code: 'locked' });
});

test('an existing device lists itself at its next unlock, and the next unlock needs only the password', async () => {
  const ns = await fresh(), a = await tab(ns), fake = memoryIdb();
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  assert.deepEqual(await U.devices(a), [], 'setUp lists nothing');
  const t1 = await tab(ns), labels = [];
  const ui1 = { ...ui(kit), deviceLabel: () => (labels.push(1), 'Laptop, Firefox') };
  assert.equal((await withIdb(fake, () => unlock(t1, { collections: COLLECTIONS, ui: ui1 }))).method, 'password');
  const [d] = await withIdb(fake, () => U.devices(t1));
  assert.deepEqual({ label: d.label, approved: d.approved, current: d.current }, { label: 'Laptop, Firefox', approved: true, current: true });
  assert.equal(await U.deviceCode(devkeyOf(fake)[0].pub), d.code);
  const doc = await docOf(ns, `seal/${account}/${d.id}`);
  assert.ok(!JSON.stringify(doc).includes(kit.secretKey));
  const reasons = [], t2 = await tab(ns);
  assert.equal((await withIdb(fake, () => unlock(t2, { collections: COLLECTIONS, ui: asker(account, PASSWORD, reasons) }))).method, 'approved');
  assert.deepEqual(reasons, ['approved']);
  assert.equal(labels.length, 1, 'the label is asked once, when the device lists itself');
});

test('a device that lists itself with no Secret Key copy on the store is not approved', async () => {
  const ns = await fresh(), a = await tab(ns), fake = memoryIdb();
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  await dropSecretKeyCopy(ns, account);
  // The unlock writes the copy back from the typed key; stop that so the seal has no source.
  globalThis.fetch = async (url, init = {}) => init.method === 'PUT' && String(url).includes('/_sk.k1') ? new Response('{"version":1}', { status: 200, headers: { 'Content-Type': 'application/json' } }) : realFetch(url, init);
  const t = await tab(ns);
  try { assert.equal((await withIdb(fake, () => unlock(t, { collections: COLLECTIONS, ui: ui(kit) }))).method, 'password'); } finally { globalThis.fetch = realFetch; }
  assert.ok(!Object.keys(await keyring(ns)).some(k => k.startsWith('seal/')), 'no seal');
});

test('a failure while a device lists itself never fails the unlock', async () => {
  const ns = await fresh(), a = await tab(ns), fake = memoryIdb();
  const { kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  globalThis.fetch = async (url, init = {}) => String(url).includes('/device/') ? new Response('{"error":"boom"}', { status: 500, headers: { 'Content-Type': 'application/json' } }) : realFetch(url, init);
  let t;
  try { t = await tab(ns); assert.equal((await withIdb(fake, () => unlock(t, { collections: COLLECTIONS, ui: ui(kit) }))).method, 'password'); } finally { globalThis.fetch = realFetch; }
  assert.ok(held(t), 'the Store is unlocked');
  const none = await tab(ns);   // no IndexedDB at all: nothing to list, nothing to fail
  assert.equal((await unlock(none, { collections: COLLECTIONS, ui: ui(kit) })).method, 'password');
});

test('removeDevice deletes the request and the seal, and returns the grant ids', async () => {
  const { ns, a, b, fake, account, kit, id } = await joining({ grants: ['g-b'] });
  await approve(a, id);
  assert.deepEqual(await U.removeDevice(a, id), { grants: ['g-b'] });
  const ks = await keyring(ns);
  assert.ok(!(`seal/${account}/${id}` in ks) && !(`device/${account}/${id}` in ks), 'both gone');
  assert.deepEqual(await U.devices(a), []);
  const reasons = [];
  assert.equal((await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: both(account, kit, reasons) }))).method, 'password');
  assert.deepEqual(reasons, ['new_device'], 'B is asked for both secrets again');
  assert.deepEqual(await U.devices(a), [], 'a removed device does not list itself again');
  await assert.rejects(U.removeDevice(a, id), { status: 404, code: 'no_request' });
  await assert.rejects(U.removeDevice(a, 'short'), { status: 404, code: 'no_request' });
});

test('removeDevice removes a request that was never approved', async () => {
  const { ns, a, account, id } = await joining({ grants: ['g1'] });
  assert.deepEqual(await U.removeDevice(a, id), { grants: ['g1'] });
  assert.ok(!(`device/${account}/${id}` in await keyring(ns)));
});

test('removeDevice of the current device forgets it here too', async () => {
  const ns = await fresh(), a = await tab(ns), fake = memoryIdb();
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const t = await tab(ns);
  await withIdb(fake, async () => {
    await unlock(t, { collections: COLLECTIONS, ui: ui(kit) });
    fake.rows.set(`${t.base}|${t.ns}|${account}`, { kind: 'device' });   // a kept copy of this device
    const [d] = await U.devices(t);
    assert.ok(d.current);
    await U.removeDevice(t, d.id);
    assert.deepEqual(await U.devices(t), []);
  });
  assert.deepEqual(devkeyOf(fake), [], 'the device key is gone');
  assert.ok(![...fake.rows.keys()].some(k => k.endsWith(account)), 'no kept copy for the account');
});

// --- Final review fixes (2026-11-20). ---
// C1: the new device checks the account key the store serves against the fingerprint in the invite, before it writes anything.
test('requestDevice refuses an account key that does not match the invite fingerprint, and writes nothing', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), fake = memoryIdb();
  const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const fingerprint = await U.joinCode(a);
  const theirs = toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', (await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits'])).publicKey)));
  const writes = [];
  globalThis.fetch = async (url, init = {}) => {
    if (init.method && init.method !== 'GET') writes.push(`${init.method} ${url}`);
    const r = await realFetch(url, init);
    if ((init.method ?? 'GET') !== 'GET' || !String(url).includes(`/docs/keyring/person/${account}/self`)) return r;
    const doc = await r.json();
    doc.body.clear.pub = theirs;   // the store serves a key it holds as the account's
    return new Response(JSON.stringify(doc), { status: r.status, headers: r.headers });
  };
  try { await assert.rejects(withIdb(fake, () => U.requestDevice(b, { account, fingerprint, label: 'Pixel 8' })), { status: 502, code: 'pub_mismatch' }); } finally { globalThis.fetch = realFetch; }
  assert.deepEqual(writes, [], 'no write to the store');
  assert.ok(!Object.keys(await keyring(ns)).some(k => k.startsWith('device/')), 'no request');
  assert.deepEqual(devkeyOf(fake), [], 'no device key made');
  const { id } = await withIdb(fake, () => U.requestDevice(b, { account, fingerprint: fingerprint.toLowerCase().replaceAll('-', ' '), label: 'Pixel 8' }));
  assert.deepEqual((await U.pendingDevices(a)).map(p => p.id), [id], 'the honest key, with the fingerprint typed loosely, works');
});

test('requestDevice with no fingerprint, or a malformed one, is 422 bad_input before any request', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), sent = [];
  const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  globalThis.fetch = async (url, init) => { sent.push(String(url)); return realFetch(url, init); };
  try {
    await assert.rejects(withIdb(memoryIdb(), () => U.requestDevice(b, { account })), { status: 422, code: 'bad_input' });
    await assert.rejects(withIdb(memoryIdb(), () => U.requestDevice(b, { account, fingerprint: 'DSJ-1234' })), { status: 422, code: 'bad_input' });
  } finally { globalThis.fetch = realFetch; }
  assert.deepEqual(sent, []);
});

// I2: accept governs the approval path too. With 'approved' not accepted, unlock asks for both secrets, and a device does not list itself.
test('accept: [] on an approved device asks for both secrets, and deletes nothing', async () => {
  const { ns, a, b, fake, account, kit, id } = await joining();
  await approve(a, id);
  const reasons = [];
  assert.equal((await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, accept: [], ui: both(account, kit, reasons) }))).method, 'password');
  assert.deepEqual(reasons, ['new_device'], 'the seal path is not used');
  assert.ok(`seal/${account}/${id}` in await keyring(ns), 'the seal stays');
  const again = [], c = await tab(ns);
  assert.equal((await withIdb(fake, () => unlock(c, { collections: COLLECTIONS, accept: ['approved'], ui: asker(account, PASSWORD, again) }))).method, 'approved');
  assert.deepEqual(again, ['approved']);
});

test('a password unlock with accept: [] does not list the device', async () => {
  const ns = await fresh(), a = await tab(ns), fake = memoryIdb();
  const { kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const t = await tab(ns);
  assert.equal((await withIdb(fake, () => unlock(t, { collections: COLLECTIONS, accept: ['device', 'passkey'], ui: ui(kit) }))).method, 'password');
  assert.ok(!Object.keys(await keyring(ns)).some(k => k.startsWith('seal/') || k.startsWith('device/')), 'no request and no seal');
  assert.deepEqual(devkeyOf(fake), [], 'no device key');
});

test('forgetDevice deletes the device key, so the seal is not used', async () => {
  const { ns, a, b, fake, account, kit, id } = await joining();
  await approve(a, id);
  await withIdb(fake, () => U.forgetDevice(b, { all: true }));
  assert.deepEqual(devkeyOf(fake), []);
  const reasons = [];
  assert.equal((await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: both(account, kit, reasons) }))).method, 'password');
  assert.deepEqual(reasons, ['new_device']);
  // The other form: forgetDevice on an unlocked Store, with no all, deletes it too.
  assert.equal(devkeyOf(fake).length, 1, 'the password unlock listed the device again');
  await withIdb(fake, () => U.forgetDevice(b));
  assert.deepEqual(devkeyOf(fake), []);
});
