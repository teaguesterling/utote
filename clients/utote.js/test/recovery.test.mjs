// The recovery pack (spec 2026-11-24 §3, §5): makeRecoveryPack and showKit, against a real daemon.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store, openBody } from '../adapter.js';
import { setUp, unlock, held, joinCode, grant, acceptGrants, keepOnDevice, makeRecoveryPack, showKit, recover, makeSecretKey, normalizeSecretKey, __test } from '../unlock.js';
import { memoryIdb, withIdb } from './memory_idb.mjs';
// This suite is about the older form of an account, which goes on working (spec 2026-12-21-rekey-and-pairing). run_adapter.sh runs it a second time with
// UTOTE_TEST_FORMAT=2, for the form that a new account has. The tests marked OLDER_* are skipped there.
const V2 = process.env.UTOTE_TEST_FORMAT === '2';
__test.format = V2 ? 2 : 1;
const OLDER_WRAPS = { skip: V2 && 'the Secret Key copy is a wrap/ document, and a v2 account keeps it in its ring' };
const OLDER_JOIN = { skip: V2 && 'calls the older join calls, which are use_pairing on a v2 account' };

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
async function tab(ns) {
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  return Store.connect((await g.json()).connection_string);
}
const ui = (kit, password = PASSWORD, secretKey = kit.secretKey, reasons = []) => ({ askSecret: async ({ reason }) => { reasons.push(reason); return { account: kit.account, password, secretKey }; } });
const rootGet = async (ns, col, key) => (await api('GET', `/ns/${ns}/docs/${col}/${key}`, undefined, {}, false));
const shelf = () => { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k), keys: () => [...m.keys()], all: () => [...m.entries()] }; };
// A device is a localStorage. `onDevice(shelf, fn)` runs fn with that shelf as the page's localStorage.
const onDevice = async (device, fn) => { globalThis.localStorage = device; try { return await fn(); } finally { delete globalThis.localStorage; } };
const json = body => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
// Replaces fetch for the length of fn. `answer(url, init)` returns a Response to take over, or undefined to pass through.
const intercepting = async (answer, fn) => { globalThis.fetch = async (url, init = {}) => (await answer(String(url), init)) ?? realFetch(url, init); try { return await fn(); } finally { globalThis.fetch = realFetch; } };
const isGet = init => !init.method || init.method === 'GET';

const CODE = /^DSR-[0-9A-HJKMNP-TV-Z]{4}(-[0-9A-HJKMNP-TV-Z]{4}){5}-[0-9A-HJKMNP-TV-Z]{2}$/;
const recoveryDoc = async (ns, account) => (await rootGet(ns, 'keyring', `person/${account}/recovery`)).json();
async function made() {
  const ns = await fresh(), a = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  return { ns, a, account, kit };
}

test('makeRecoveryPack after setUp returns the pack and writes one sealed copy with no clear fields', OLDER_JOIN, async () => {
  const { ns, a, account, kit } = await made();
  const pack = await makeRecoveryPack(a);
  assert.equal(pack.account, account);
  assert.equal(pack.host, kit.host);
  assert.match(pack.fingerprint, /^DSJ-/);
  assert.equal(pack.fingerprint, await joinCode(a));
  assert.match(pack.code, CODE);
  assert.ok(!Number.isNaN(Date.parse(pack.made)));
  const r = await rootGet(ns, 'keyring', `person/${account}/recovery`);
  assert.equal(r.status, 200);
  const doc = await r.json();
  assert.equal(doc.version, 1);
  assert.deepEqual(doc.body.clear ?? {}, {});
});

test('a second pack replaces the first: the copy is at version 2', async () => {
  const { ns, a, account } = await made();
  const first = await makeRecoveryPack(a), second = await makeRecoveryPack(a);
  assert.notEqual(first.code, second.code);
  assert.equal((await recoveryDoc(ns, account)).version, 2);
});

test('makeRecoveryPack and showKit on a locked Store are 401 locked', async () => {
  const b = await tab(await fresh());
  for (const call of [makeRecoveryPack, showKit]) await assert.rejects(call(b), e => e.code === 'locked' && e.status === 401);
});

test('showKit returns the kit setUp gave, on the same Store and on one unlocked with the password', async () => {
  const { ns, a, kit } = await made();
  assert.deepEqual(await showKit(a), kit);
  const b = await tab(ns);
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
  assert.deepEqual(await showKit(b), kit);
});

test('showKit with no Secret Key copy is 404 no_secret_key', OLDER_WRAPS, async () => {
  // A password unlock writes a missing copy again, so the second Store unlocks from a kept device copy, which does not.
  const fake = memoryIdb(), { ns, a, account } = await made();
  await withIdb(fake, () => keepOnDevice(a));
  await api('DELETE', `/ns/${ns}/docs/keyring/wrap/${account}/_sk.k1`, undefined, { 'If-Version': '1' });
  const b = await tab(ns);
  assert.equal((await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: { askSecret: async () => { throw new Error('asked'); } } }))).method, 'device');
  await assert.rejects(showKit(b), e => e.code === 'no_secret_key' && e.status === 404);
});

test('two devices making a pack at once: one gets 409 conflict, and the copy opens with the other code', async () => {
  const { ns, a, account, kit } = await made(), b = await tab(ns);
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
  let packA, puts = 0;
  const answer = async (url, init) => {
    if (init.method !== 'PUT' || !url.includes('/recovery') || puts++) return undefined;
    packA = await makeRecoveryPack(a);   // B's GET has returned (no copy); A writes before B's PUT goes out
  };
  await intercepting(answer, () => assert.rejects(makeRecoveryPack(b), e => e.code === 'conflict' && e.status === 409));
  assert.ok(packA, 'A made its pack in between');
  const doc = await recoveryDoc(ns, account), key = await __test.recoveryKey(packA.code, account);
  const opened = await openBody({ key, kid: 'rc', vault: account, clear: [], writer: account }, 'keyring', `person/${account}/recovery`, doc.version, doc.body);
  assert.equal(opened.v, V2 ? 2 : 1);
  assert.ok(opened.private.d);
});

test('a pack over a deleted copy is written at the tombstone version plus one', async () => {
  const { ns, a, account } = await made();
  await makeRecoveryPack(a);
  await api('DELETE', `/ns/${ns}/docs/keyring/person/${account}/recovery`, undefined, { 'If-Version': '1' });
  const tomb = await recoveryDoc(ns, account).catch(() => null);
  const pack = await makeRecoveryPack(a);
  const doc = await recoveryDoc(ns, account);
  assert.equal(doc.version, 3, `the delete made version 2, so the pack is 3 (tombstone read: ${JSON.stringify(tomb)})`);
  const key = await __test.recoveryKey(pack.code, account);
  assert.equal((await openBody({ key, kid: 'rc', vault: account, clear: [], writer: account }, 'keyring', `person/${account}/recovery`, 3, doc.body)).vault, held(a).ownVault);
});

test('a device unlocked from a kept device copy makes a pack', OLDER_JOIN, async () => {
  const fake = memoryIdb(), { ns, a, account } = await made();
  await withIdb(fake, () => keepOnDevice(a));
  const b = await tab(ns);
  await withIdb(fake, async () => {
    assert.equal((await unlock(b, { collections: COLLECTIONS, ui: { askSecret: async () => { throw new Error('asked'); } } })).method, 'device');
    const pack = await makeRecoveryPack(b);
    assert.match(pack.code, CODE);
    assert.equal(pack.fingerprint, await joinCode(a));
  });
  assert.equal((await recoveryDoc(ns, account)).version, 1);
});

test('a recovery copy below this device floor is rollback', async () => {
  const { ns, a, account } = await made();
  await makeRecoveryPack(a);
  const old = await recoveryDoc(ns, account);
  await makeRecoveryPack(a);
  await intercepting((url, init) => isGet(init) && url.includes(`/person/${account}/recovery`) ? json(old) : undefined,
    () => assert.rejects(makeRecoveryPack(a), e => e.code === 'rollback' && e.status === 502));
});

test('nothing secret reaches the store or localStorage', async () => {
  const bodies = [], seen = [], device = shelf();
  globalThis.fetch = async (url, init = {}) => { if (init.body) bodies.push(String(init.body)); seen.push(String(url)); return realFetch(url, init); };
  let pack, kit, jwk;
  try {
    await onDevice(device, async () => {
      const ns = await fresh(), a = await tab(ns);
      ({ kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD }));
      pack = await makeRecoveryPack(a);
      await showKit(a);
      jwk = await crypto.subtle.exportKey('jwk', held(a).privateKey);
    });
  } finally { globalThis.fetch = realFetch; }
  const all = bodies.join('\n') + '\n' + seen.join('\n');
  const plain = pack.code.slice(4).replaceAll('-', '');
  for (const secret of [PASSWORD, kit.secretKey, kit.secretKey.slice(4).replaceAll('-', ''), pack.code, plain, jwk.d, Buffer.from(normalizeSecretKey(kit.secretKey)).toString('base64')])
    assert.ok(!all.includes(secret), `a request carried ${secret.slice(0, 6)}...`);
  assert.ok(!/"d"\s*:/.test(all), 'a JWK d field reached the store');
  const floors = device.all().filter(([k]) => k.startsWith('ds-high:'));
  assert.ok(floors.some(([k]) => k.endsWith('/recovery')), 'the recovery floor was raised');
  for (const [, v] of floors) assert.match(v, /^\d+$/, 'a floor holds a number only');
  for (const [k, v] of device.all()) for (const secret of [PASSWORD, kit.secretKey, pack.code, plain, jwk.d]) assert.ok(!k.includes(secret) && !v.includes(secret), 'a secret reached Web Storage');   // the adapter keeps ds-rights and ds-writer here too
});

// --- recover (spec §3, §8) ---
const MONDAY = '2026-11-09', WEEK = `weeks/${MONDAY}`, NEW = 'a brand new password 2026';
const status = (code, error) => new Response(JSON.stringify({ error, message: 'refused by the test' }), { status: code, headers: { 'Content-Type': 'application/json' } });
const copyDoc = async (ns, account) => (await rootGet(ns, 'keyring', `person/${account}/self`)).json();
async function packed() {
  const m = await made();
  await m.a.docs('weeks').set(WEEK, { monday: MONDAY, dinner: 'marker-soup' });
  m.pack = await makeRecoveryPack(m.a);
  return m;
}
const asRecover = (b, m, over = {}) => recover(b, { account: m.account, code: m.pack.code, password: NEW, collections: COLLECTIONS, ...over });

test('recover on a fresh Store gives a new kit, the data reads back, and the old secrets fail', async () => {
  const m = await packed(), b = await tab(m.ns);
  const out = await onDevice(shelf(), async () => asRecover(b, m));
  assert.equal(out.account, m.account);
  assert.notEqual(out.kit.secretKey, m.kit.secretKey);
  assert.match(out.kit.secretKey, /^DS1-/);
  assert.equal((await b.docs('weeks').get(WEEK)).data().dinner, 'marker-soup');
  const c = await tab(m.ns);
  await assert.rejects(unlock(c, { collections: COLLECTIONS, ui: ui(m.kit, PASSWORD, m.kit.secretKey) }), e => e.code === 'wrong_secret');
  const d = await tab(m.ns);
  assert.equal((await unlock(d, { collections: COLLECTIONS, ui: ui(out.kit, NEW) })).method, 'password');
  assert.equal((await d.docs('weeks').get(WEEK)).data().dinner, 'marker-soup');
});

test('after recover, showKit gives the new kit', async () => {
  const m = await packed(), b = await tab(m.ns);
  const out = await onDevice(shelf(), async () => asRecover(b, m));
  assert.deepEqual(await showKit(b), out.kit);
});

test('a wrong code is 401 wrong_code and writes nothing', async () => {
  const m = await packed(), b = await tab(m.ns), before = await copyDoc(m.ns, m.account);
  await onDevice(shelf(), async () => assert.rejects(asRecover(b, m, { code: (await makeCode()) }), e => e.code === 'wrong_code' && e.status === 401));
  assert.deepEqual(await copyDoc(m.ns, m.account), before);
  assert.deepEqual(await showKit(m.a), m.kit);
});
const makeCode = async () => (await import('../unlock.js')).makeRecoveryCode();

test('the first code fails after a second pack', async () => {
  const m = await packed(), second = await makeRecoveryPack(m.a);
  await onDevice(shelf(), async () => assert.rejects(asRecover(await tab(m.ns), m), e => e.code === 'wrong_code'));
  const out = await onDevice(shelf(), async () => asRecover(await tab(m.ns), m, { code: second.code }));
  assert.equal(out.account, m.account);
});

test('no pack is 404 no_recovery', async () => {
  const m = await made();
  await onDevice(shelf(), async () => assert.rejects(recover(await tab(m.ns), { account: m.account, code: await makeCode(), password: NEW, collections: COLLECTIONS }), e => e.code === 'no_recovery' && e.status === 404));
});

test('a lowercase, spaced code recovers', async () => {
  const m = await packed();
  const typed = m.pack.code.toLowerCase().replaceAll('-', ' ');
  const out = await onDevice(shelf(), async () => asRecover(await tab(m.ns), m, { code: typed }));
  assert.equal(out.account, m.account);
});

test('an empty password or a malformed code is 422 bad_input before any request', async () => {
  const m = await packed(), b = await tab(m.ns);
  let calls = 0;
  await onDevice(shelf(), async () => intercepting(() => { calls++; }, async () => {
    await assert.rejects(asRecover(b, m, { password: '   ' }), e => e.code === 'bad_input' && e.status === 422);
    await assert.rejects(asRecover(b, m, { code: 'DSR-NOPE' }), e => e.code === 'bad_input' && e.status === 422);
    await assert.rejects(asRecover(b, m, { account: ' ' }), e => e.code === 'bad_input' && e.status === 422);
  }));
  assert.equal(calls, 0);
});

test('a recover that stops before the store copy leaves the old secrets working, and a second recover finishes', async () => {
  const m = await packed();
  let refused = 0;
  const answer = (url, init) => init.method === 'PUT' && url.includes(`/person/${m.account}/self`) && !refused++ ? status(503, 'unavailable') : undefined;
  const dev = shelf();
  await onDevice(dev, async () => intercepting(answer, async () => assert.rejects(asRecover(await tab(m.ns), m), e => e.status === 503)));
  const old = await tab(m.ns);
  assert.equal((await unlock(old, { collections: COLLECTIONS, ui: ui(m.kit) })).method, 'password');
  assert.deepEqual(await showKit(old), m.kit, 'the stopped run left a new Secret Key in _sk, and the unlock put the old one back');
  const out = await onDevice(dev, async () => asRecover(await tab(m.ns), m));
  assert.equal(out.account, m.account);
  assert.deepEqual(await showKit(m.a).catch(() => null), out.kit);
});

test('other devices keep working after recover', async () => {
  const m = await packed();
  await onDevice(shelf(), async () => asRecover(await tab(m.ns), m));
  assert.equal((await m.a.docs('weeks').get(WEEK)).data().dinner, 'marker-soup');
  await m.a.docs('weeks').set(WEEK, { monday: MONDAY, dinner: 'after' });
  assert.equal((await m.a.docs('weeks').get(WEEK)).data().dinner, 'after');
});

test('a pack still works after recover', async () => {
  const m = await packed();
  const one = await onDevice(shelf(), async () => asRecover(await tab(m.ns), m, { password: 'first new password' }));
  const two = await onDevice(shelf(), async () => asRecover(await tab(m.ns), m, { password: 'second new password' }));
  assert.notEqual(one.kit.secretKey, two.kit.secretKey);
  assert.equal((await unlock(await tab(m.ns), { collections: COLLECTIONS, ui: ui(two.kit, 'second new password') })).method, 'password');
});

test('a replayed older recovery copy is rollback', async () => {
  const m = await packed(), dev = shelf();
  const old = await recoveryDoc(m.ns, m.account);
  await onDevice(dev, async () => {
    const second = await makeRecoveryPack(m.a);
    await intercepting((url, init) => isGet(init) && url.includes(`/person/${m.account}/recovery`) ? json(old) : undefined,
      async () => assert.rejects(asRecover(await tab(m.ns), m, { code: second.code }), e => e.code === 'rollback' && e.status === 502));
  });
});

test('nothing secret reaches the store during recover', async () => {
  const m = await packed(), bodies = [], seen = [], dev = shelf();
  const jwk = await crypto.subtle.exportKey('jwk', held(m.a).privateKey);
  globalThis.fetch = async (url, init = {}) => { if (init.body) bodies.push(String(init.body)); seen.push(String(url)); return realFetch(url, init); };
  let out;
  try { out = await onDevice(dev, async () => asRecover(await tab(m.ns), m)); } finally { globalThis.fetch = realFetch; }
  const all = bodies.join('\n') + '\n' + seen.join('\n'), plainCode = m.pack.code.slice(4).replaceAll('-', '');
  const secrets = [m.pack.code, plainCode, NEW, out.kit.secretKey, out.kit.secretKey.slice(4).replaceAll('-', ''), jwk.d, Buffer.from(normalizeSecretKey(out.kit.secretKey)).toString('base64')];
  for (const secret of secrets) assert.ok(!all.includes(secret), `a request carried ${secret.slice(0, 6)}...`);
  assert.ok(!/"d"\s*:/.test(all), 'a JWK d field reached the store');
  for (const [k, v] of dev.all()) for (const secret of secrets) assert.ok(!k.includes(secret) && !v.includes(secret), 'a secret reached Web Storage');
});

test('an unlock with the password and the Secret Key replaces a _sk copy that holds another Secret Key', OLDER_WRAPS, async () => {
  const m = await packed(), b = await tab(m.ns);
  await unlock(b, { collections: COLLECTIONS, ui: ui(m.kit) });
  await __test.writeSecretKey(held(b).ring, held(b), makeSecretKey(), { replace: true });
  assert.notDeepEqual(await showKit(b), m.kit);
  const c = await tab(m.ns);
  await unlock(c, { collections: COLLECTIONS, ui: ui(m.kit) });
  assert.deepEqual(await showKit(c), m.kit);
});

// --- a household member's own vault (final review I1) ---
// A member's device copy holds the household's vault, not her own, so a pack made from it would seal the wrong vault.
async function member() {
  const ns = await fresh(), granter = await tab(ns), b = await tab(ns);
  await setUp(granter, { collections: COLLECTIONS, password: PASSWORD });
  const her = await setUp(b, { collections: {}, password: 'her own long password' });
  const { fingerprint } = await grant(granter, await joinCode(b), { collections: ['weeks'] });
  await acceptGrants(b, { from: fingerprint });
  return { ns, b, account: her.account, kit: her.kit, ownVault: held(b).ownVault };
}

test('a household member unlocked from a device copy cannot make a pack: needs_password, and nothing is written', OLDER_JOIN, async () => {
  const fake = memoryIdb(), m = await member();
  assert.notEqual(held(m.b).vault, held(m.b).ownVault);
  await withIdb(fake, () => keepOnDevice(m.b));
  const c = await tab(m.ns);
  await withIdb(fake, async () => {
    assert.equal((await unlock(c, { collections: COLLECTIONS, ui: { askSecret: async () => { throw new Error('asked'); } } })).method, 'device');
    await assert.rejects(makeRecoveryPack(c), e => e.code === 'needs_password' && e.status === 422);
  });
  assert.equal((await rootGet(m.ns, 'keyring', `person/${m.account}/recovery`)).status, 404);
});

test('a household member unlocked with the password makes a pack, and recover keeps her own vault', OLDER_JOIN, async () => {
  const m = await member(), pack = await makeRecoveryPack(m.b), c = await tab(m.ns);
  await onDevice(shelf(), () => recover(c, { account: m.account, code: pack.code, password: NEW, collections: COLLECTIONS }));
  const d = await tab(m.ns), kit = (await showKit(c));
  await unlock(d, { collections: COLLECTIONS, ui: ui({ account: m.account }, NEW, kit.secretKey) });
  assert.equal(held(d).ownVault, m.ownVault);
});

test('an account alone with a kept device copy still makes a pack (the vault is its own)', async () => {
  const fake = memoryIdb(), { ns, a } = await made();
  await withIdb(fake, () => keepOnDevice(a));
  const b = await tab(ns);
  await withIdb(fake, async () => {
    await unlock(b, { collections: COLLECTIONS, ui: { askSecret: async () => { throw new Error('asked'); } } });
    assert.match((await makeRecoveryPack(b)).code, CODE);
  });
});
