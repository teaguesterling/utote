// First run and unlock with the password and Secret Key, against a real daemon. The store is trusted to keep bytes and nothing else.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto, createECDH, hkdfSync, createHmac } from 'node:crypto';
import { Store, openBody, sealBody, toBase64, fromBase64 } from '../adapter.js';
import { setUp, unlock, held, rotate, changePassword, addPasskey, deriveUnlockKey, makeSecretKey, newAccountId, normalizeSecretKey, wrapCollectionKey, unwrapCollectionKey, __test } from '../unlock.js';
import { memoryIdb, withIdb } from './memory_idb.mjs';
// This suite is about the older form of an account, which goes on working (spec 2026-12-21-rekey-and-pairing). run_adapter.sh runs it a second time with
// UTOTE_TEST_FORMAT=2, for the form that a new account has. The tests marked OLDER_* are skipped there. rekey.test.mjs and default_v2.test.mjs have the ring's own.
const V2 = process.env.UTOTE_TEST_FORMAT === '2';
__test.format = V2 ? 2 : 1;
const OLDER_WRAPS = { skip: V2 && 'reads or changes wrap/ documents, and a v2 account has none' };
const OLDER_NAMES = { skip: V2 && 'expects the key names k1 and k2, and a ring names its keys at random' };

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);
const realFetch = globalThis.fetch;
const MONDAY = '2026-11-09', K = `weeks/${MONDAY}`;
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
const code = c => e => e.code === c;
const shelf = () => { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k), keys: () => [...m.keys()], all: () => [...m.entries()] }; };
// A device is a localStorage. `onDevice(shelf, fn)` runs fn with that shelf as the page's localStorage.
const onDevice = async (device, fn) => { globalThis.localStorage = device; try { return await fn(); } finally { delete globalThis.localStorage; } };
const json = body => new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
// Replaces fetch for the length of fn. `answer(url, init)` returns a Response to take over, or undefined to pass through.
const intercepting = async (answer, fn) => { globalThis.fetch = async (url, init = {}) => (await answer(String(url), init)) ?? realFetch(url, init); try { return await fn(); } finally { globalThis.fetch = realFetch; } };
const isGet = init => !init.method || init.method === 'GET';

test('setUp then a second Store unlocks with the kit and reads what the first wrote', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  assert.match(account, /^[A-Za-z0-9_-]{22}$/);
  assert.equal(kit.account, account);
  assert.match(kit.secretKey, /^DS1-/);
  assert.equal(kit.ns, ns);
  assert.match(kit.host, /^127\.0\.0\.1:\d+$/);
  assert.equal(typeof kit.note, 'string');
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'marker-soup' });

  const reasons = [];
  assert.deepEqual(await unlock(b, { collections: COLLECTIONS, ui: ui(kit, PASSWORD, kit.secretKey, reasons) }), { account, method: 'password' });
  assert.deepEqual(reasons, ['new_device']);
  assert.deepEqual((await b.docs('weeks').get(K)).data(), { monday: MONDAY, dinner: 'marker-soup' });
  await b.docs('weeks').set(K.replace(MONDAY, '2026-11-16'), { monday: '2026-11-16', dinner: 'from B' });
  assert.equal((await a.docs('weeks').get('weeks/2026-11-16')).data().dinner, 'from B');
  assert.equal(held(b).account, account);
  assert.equal(held(a).account, account);
  assert.equal(held(await tab(ns)), null);
});

test('a messy Secret Key still unlocks', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  const { kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const messy = ' ds1 ' + kit.secretKey.slice(4).toLowerCase().replaceAll('-', ' ').replaceAll('0', 'o').replaceAll('1', 'l') + ' ';
  assert.notEqual(messy, kit.secretKey);
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit, PASSWORD, messy) });
  assert.ok(held(b));
});

test('a wrong password or a wrong Secret Key throws wrong_secret and names the three causes', async () => {
  const ns = await fresh(), a = await tab(ns);
  const { kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const other = (await setUp(await tab(await fresh()), { collections: COLLECTIONS, password: PASSWORD })).kit.secretKey;
  for (const [password, secretKey] of [['wrong horse', kit.secretKey], [PASSWORD, other]]) {
    const b = await tab(ns);
    await assert.rejects(unlock(b, { collections: COLLECTIONS, ui: ui(kit, password, secretKey) }), e => {
      assert.equal(e.code, 'wrong_secret');
      assert.match(e.message, /password/); assert.match(e.message, /Secret Key/); assert.match(e.message, /store/);
      return true;
    });
    assert.equal(held(b), null);
    assert.equal(b.seals.size, 0, 'a failed unlock must not leave keys on the store');
  }
});

test('an unknown account throws no_account', async () => {
  const ns = await fresh(), b = await tab(ns);
  const kit = { account: newAccountId(), secretKey: 'DS1-0000-0000-0000-0000-0000-0000-0000-0001' };
  await assert.rejects(unlock(b, { collections: COLLECTIONS, ui: ui(kit) }), code('no_account'));
});

// Only 404 not_found means "no such account" (B10's rule, applied to the unlock layer). Any other 404, such as a proxy's own page,
// is not an answer: setUp must not take it as "free to set up" and write a new account, and unlock must not call it no_account.
test('a 404 that is not not_found on the store copy is never "no account": setUp writes nothing, and unlock throws it as it came', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), account = newAccountId();
  const bare = async (url, init) => url.includes(`/docs/keyring/person/${account}/self`) && isGet(init)
    ? new Response('<html>404 Not Found</html>', { status: 404, headers: { 'Content-Type': 'text/html' } }) : undefined;
  await intercepting(bare, () => assert.rejects(setUp(a, { collections: COLLECTIONS, password: PASSWORD, account }), e => e.status === 404 && e.code === 404));
  assert.equal((await rootGet(ns, 'keyring', `wrap/${account}/weeks.k1`)).status, 404, 'setUp wrote no wrap');
  assert.equal((await rootGet(ns, 'keyring', `person/${account}/self`)).status, 404, 'setUp wrote no store copy');
  const kit = { account, secretKey: 'DS1-0000-0000-0000-0000-0000-0000-0000-0001' };
  await intercepting(bare, () => assert.rejects(unlock(b, { collections: COLLECTIONS, ui: ui(kit) }), e => e.status === 404 && e.code === 404));
});

test('a manifest with no keyring throws no_keyring and never calls ui', async () => {
  const ns = await fresh(null), b = await tab(ns);
  const never = { askSecret: async () => { throw new Error('ui was called'); } };
  await assert.rejects(unlock(b, { collections: COLLECTIONS, ui: never }), code('no_keyring'));
  await assert.rejects(setUp(b, { collections: COLLECTIONS, password: PASSWORD }), code('no_keyring'));
});

test('setUp twice for one account throws account_exists and the first copy still opens', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), c = await tab(ns);
  const account = newAccountId();
  const { kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD, account });
  const before = await (await rootGet(ns, 'keyring', `person/${account}/self`)).json();
  await assert.rejects(setUp(b, { collections: COLLECTIONS, password: 'another password', account }), code('account_exists'));
  assert.deepEqual(await (await rootGet(ns, 'keyring', `person/${account}/self`)).json(), before);
  await unlock(c, { collections: COLLECTIONS, ui: ui(kit) });
  assert.equal(held(c).account, account);
});

test('a store copy written last: with its PUT refused, the wraps exist, the copy does not, and unlock says no_account', OLDER_WRAPS, async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), account = newAccountId();
  globalThis.fetch = async (url, init = {}) => String(url).includes(`/docs/keyring/person/${account}/self`) && init.method === 'PUT'
    ? new Response(JSON.stringify({ error: 'unavailable', message: 'refused by the test' }), { status: 503, headers: { 'Content-Type': 'application/json' } })
    : realFetch(url, init);
  try { await assert.rejects(setUp(a, { collections: COLLECTIONS, password: PASSWORD, account }), e => e.status === 503); } finally { globalThis.fetch = realFetch; }
  assert.equal((await rootGet(ns, 'keyring', `wrap/${account}/weeks.k1`)).status, 200, 'the wrap should exist');
  assert.equal((await rootGet(ns, 'keyring', `person/${account}/self`)).status, 404, 'the store copy should not');
  await assert.rejects(unlock(b, { collections: COLLECTIONS, ui: ui({ account }, PASSWORD, 'DS1-0000-0000-0000-0000-0000-0000-0000-0001') }), code('no_account'));
  // the retry with the same account meets the orphan wrap: its own code, not "unlock it instead"
  await assert.rejects(setUp(await tab(ns), { collections: COLLECTIONS, password: PASSWORD, account }), e => e.code === 'orphan_wrap' && e.status === 409 && /new account/i.test(e.hint) && !/Unlock it instead/.test(e.message));
  assert.equal((await rootGet(ns, 'keyring', `person/${account}/self`)).status, 404, 'the retry wrote no store copy');
});

test('a swapped clear.pub fails to open, whether the store rewrites it or only changes the reply', async () => {
  const ns = await fresh(), a = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const mine = await (await rootGet(ns, 'keyring', `person/${account}/self`)).json();
  const other = structuredClone(mine);
  other.body = { ...mine.body, clear: { pub: Buffer.from(new Uint8Array(65).fill(4)).toString('base64') } };
  // 1. the reply changes on the way back
  globalThis.fetch = async (url, init = {}) => {
    const r = await realFetch(url, init);
    if (init.method && init.method !== 'GET' || !String(url).includes(`/docs/keyring/person/${account}/self`)) return r;
    return new Response(JSON.stringify(other), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  try { await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) }), code('wrong_secret')); } finally { globalThis.fetch = realFetch; }
  // 2. the store rewrites the stored document, through the root token (version 2, as a store would)
  await api('PUT', `/ns/${ns}/docs/keyring/person/${account}/self`, { ...other.body, meta: { ...mine.body.meta, ver: 2 } }, { 'If-Version': '1' });
  await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) }), code('wrong_secret'));
});

test('a wrap that names another collection or kid is refused as seal_failed', OLDER_WRAPS, async () => {
  const ns = await fresh(), a = await tab(ns);
  const { account, kit } = await setUp(a, { collections: { weeks: { clear: ['monday'] } }, password: PASSWORD });
  // the store moves the weeks.k1 wrap to the key of weeks.k2: its binding names k1, so it cannot open as k2, and a re-sealed copy cannot be made without the key
  const wrap = await (await rootGet(ns, 'keyring', `wrap/${account}/weeks.k1`)).json();
  await api('PUT', `/ns/${ns}/docs/keyring/wrap/${account}/weeks.k2`, wrap.body, { 'If-Version': '0' });
  await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) }), e => e.code === 'seal_failed');
});

test('a wrap that opens, with a VALID tag, but names another kid is refused as seal_failed', OLDER_WRAPS, async () => {
  const ns = await fresh(), a = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  // A correctly sealed document at weeks.k2 whose data says it is weeks.k1, and whose tag is genuine for weeks.k2 (made here with
  // the person's key, as only the person's device can). The tag check passes, so only the check on the opened data can catch it.
  const { wrappingKey, epk } = await wrapCollectionKey(held(a).publicKey, account, 'weeks', 'k2');
  const seal = { key: wrappingKey, kid: 'ecdh', vault: account, clear: ['epk'], writer: account };
  const key = `wrap/${account}/weeks.k2`, raw = toBase64(new Uint8Array(32));
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(Buffer.from((await crypto.subtle.exportKey('jwk', held(a).privateKey)).d, 'base64url'));
  const shared = ecdh.computeSecret(Buffer.from(new Uint8Array(await crypto.subtle.exportKey('raw', held(a).publicKey))));
  const authKey = Buffer.from(hkdfSync('sha256', shared, account, 'ds-wrap-auth-v1', 32));
  const message = `{"account":${JSON.stringify(account)},"collection":"weeks","epk":${JSON.stringify(epk)},"kid":"k2","raw":${JSON.stringify(raw)}}`;
  const tag = createHmac('sha256', authKey).update(message).digest('base64');
  const envelope = await sealBody(seal, 'keyring', key, 1, [], { v: 1, collection: 'weeks', kid: 'k1', raw, epk, tag });
  await api('PUT', `/ns/${ns}/docs/keyring/${key}`, envelope, { 'If-Version': '0' });
  await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) }), e => e.code === 'seal_failed' && /does not name weeks\.k2/.test(e.message));
});

test('a consistent wrap that the store minted with the public key is refused, with no tag or a forged one, and its key is never used', OLDER_WRAPS, async () => {
  for (const tag of [undefined, toBase64(new Uint8Array(32).fill(7))]) {
    const ns = await fresh(), a = await tab(ns);
    const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
    // The store reads clear.pub, so it can make a valid ECDH seal for weeks.k2 with a key of its own.
    const { wrappingKey, epk } = await wrapCollectionKey(held(a).publicKey, account, 'weeks', 'k2');
    const seal = { key: wrappingKey, kid: 'ecdh', vault: account, clear: ['epk'], writer: account };
    const key = `wrap/${account}/weeks.k2`;
    const envelope = await sealBody(seal, 'keyring', key, 1, [], { v: 1, collection: 'weeks', kid: 'k2', raw: toBase64(new Uint8Array(32).fill(9)), epk, ...(tag ? { tag } : {}) });
    await api('PUT', `/ns/${ns}/docs/keyring/${key}`, envelope, { 'If-Version': '0' });
    const b = await tab(ns);
    await assert.rejects(unlock(b, { collections: COLLECTIONS, ui: ui(kit) }), e => e.code === 'seal_failed' && /weeks\.k2/.test(e.message));
    assert.equal(b.seals.size, 0, 'the planted key must not reach useKeys');
    assert.equal(held(b), null);
  }
});

test('nothing secret reaches the store', OLDER_WRAPS, async () => {
  const bodies = [], seen = [];
  globalThis.fetch = async (url, init = {}) => { if (init.body) bodies.push(String(init.body)); seen.push(String(url)); return realFetch(url, init); };
  let a, b, kit, account;
  try {
    const ns = await fresh(); a = await tab(ns); b = await tab(ns);
    ({ account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD }));
    await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'marker-soup' });
    await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
    await b.docs('weeks').set('weeks/2026-11-16', { monday: '2026-11-16', dinner: 'from B' });
    var wrapDoc = await (await rootGet(ns, 'keyring', `wrap/${account}/weeks.k1`)).json();
  } finally { globalThis.fetch = realFetch; }
  // the raw collection key and the private key's d, as the person would find them
  const jwk = await crypto.subtle.exportKey('jwk', held(a).privateKey);
  const seal = { key: await unwrapCollectionKey(held(a).privateKey, account, 'weeks', 'k1', wrapDoc.body.clear.epk), kid: 'ecdh', vault: account, clear: ['epk'], writer: account };
  const rawKey = (await openBody(seal, 'keyring', `wrap/${account}/weeks.k1`, 1, wrapDoc.body)).raw;
  assert.equal(fromBase64(rawKey).length, 32);
  const all = bodies.join('\n') + '\n' + seen.join('\n');
  const body = kit.secretKey.slice(4).replaceAll('-', '');
  for (const secret of [PASSWORD, kit.secretKey, body, Buffer.from(normalizeSecretKey(kit.secretKey)).toString('base64'), jwk.d, rawKey, 'marker-soup']) {
    assert.ok(!all.includes(secret), `a request carried ${secret.slice(0, 6)}...`);
  }
  assert.ok(!/"d"\s*:/.test(all), 'a JWK d field reached the store');
  assert.ok(bodies.length >= 4);
});

test('the example in the app guide runs as written', async () => {
  const guide = (await import('node:fs')).readFileSync(new URL('../../../docs/guides/app-authors.md', import.meta.url), 'utf8');
  const code = /<!-- unlock example -->\s*```js\n([\s\S]*?)```/.exec(guide)?.[1];
  assert.ok(code, 'docs/guides/app-authors.md has no marked unlock example');
  assert.match(guide, /autocomplete="username"/);
  assert.match(guide, /autocomplete="current-password"/);
  const ns = await fresh(), store = await tab(ns), shown = [];
  const asked = { account: newAccountId(), password: 'whatever', secretKey: 'DS1-0000-0000-0000-0000-0000-0000-0000-0001' };
  const stub = { askSecret: async () => asked, confirmNewAccount: async e => e.code === 'no_account', choosePassword: async () => PASSWORD, showKit: async kit => { shown.push(kit); } };
  const AsyncFunction = (async () => {}).constructor;
  await new AsyncFunction('store', 'ui', 'setUp', 'unlock', code)(store, stub, setUp, unlock);
  assert.equal(shown.length, 1);
  await store.docs('weeks').set(K, { monday: MONDAY, dinner: 'guide' });
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(shown[0]) });   // the kit the example showed does unlock
});

test('the wrap tag matches an HMAC computed independently with node:crypto', OLDER_WRAPS, async () => {
  const ns = await fresh(), a = await tab(ns);
  const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const doc = await (await rootGet(ns, 'keyring', `wrap/${account}/weeks.k1`)).json();
  const seal = { key: await unwrapCollectionKey(held(a).privateKey, account, 'weeks', 'k1', doc.body.clear.epk), kid: 'ecdh', vault: account, clear: ['epk'], writer: account };
  const data = await openBody(seal, 'keyring', `wrap/${account}/weeks.k1`, 1, doc.body);
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(Buffer.from((await crypto.subtle.exportKey('jwk', held(a).privateKey)).d, 'base64url'));
  const shared = ecdh.computeSecret(Buffer.from(new Uint8Array(await crypto.subtle.exportKey('raw', held(a).publicKey))));   // ECDH(private, own public)
  const authKey = Buffer.from(hkdfSync('sha256', shared, account, 'ds-wrap-auth-v1', 32));
  const message = `{"account":${JSON.stringify(account)},"collection":"weeks","epk":${JSON.stringify(data.epk)},"kid":"k1","raw":${JSON.stringify(data.raw)}}`;
  assert.equal(data.tag, createHmac('sha256', authKey).update(message).digest('base64'));
});

test('after rotate, a second device reads old and new documents', OLDER_NAMES, async () => {
  const ns = await fresh(), a = await tab(ns);
  const { kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'before' });
  assert.equal(await rotate(a, 'weeks'), 'k2');
  assert.equal(a.seals.get('weeks').kid, 'k2');
  assert.deepEqual(Object.keys(a.seals.get('weeks').older), ['k1']);
  await a.docs('weeks').set('weeks/2026-11-16', { monday: '2026-11-16', dinner: 'after' });
  assert.equal(await rotate(a, 'weeks'), 'k3', 'the next kid is the highest number plus one');
  const b = await tab(ns);
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
  assert.equal(b.seals.get('weeks').kid, 'k3');
  assert.equal((await b.docs('weeks').get(K)).data().dinner, 'before');
  assert.equal((await b.docs('weeks').get('weeks/2026-11-16')).data().dinner, 'after');
  await assert.rejects(rotate(await tab(ns), 'weeks'), code('locked'));
});

test('rotate does not replace a wrap that already exists', OLDER_WRAPS, async () => {
  const ns = await fresh(), a = await tab(ns);
  const { account } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  assert.equal((await rootGet(ns, 'keyring', `wrap/${account}/weeks.k2`)).status, 404, 'no k2 yet');
  const doc = await (await rootGet(ns, 'keyring', `wrap/${account}/weeks.k1`)).json();
  await api('PUT', `/ns/${ns}/docs/keyring/wrap/${account}/weeks.k2`, doc.body, { 'If-Version': '0' });   // a k2 that is already there
  await assert.rejects(rotate(a, 'weeks'), e => e.code === 'conflict' && /rotat/i.test(e.message) && !/Unlock it instead/.test(e.message));
  assert.equal(a.seals.get('weeks').kid, 'k1', 'a refused rotation leaves the keys as they were');
});

test('after changePassword the old password throws wrong_secret and the new one unlocks', async () => {
  const ns = await fresh(), a = await tab(ns);
  const { kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'kept' });
  await changePassword(a, { oldPassword: PASSWORD, password: 'a brand new password', secretKey: kit.secretKey });
  await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit, PASSWORD) }), code('wrong_secret'));
  const b = await tab(ns);
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit, 'a brand new password') });
  assert.equal((await b.docs('weeks').get(K)).data().dinner, 'kept');
  await changePassword(a, { oldPassword: 'a brand new password', password: 'and a third one', secretKey: kit.secretKey });   // twice in a row
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit, 'and a third one') });
});

test('a mistyped Secret Key in changePassword throws wrong_secret and the old password still unlocks', async () => {
  const ns = await fresh(), a = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const before = await (await rootGet(ns, 'keyring', `person/${account}/self`)).json();
  await assert.rejects(changePassword(a, { oldPassword: PASSWORD, password: 'a brand new password', secretKey: makeSecretKey() }), code('wrong_secret'));
  assert.deepEqual(await (await rootGet(ns, 'keyring', `person/${account}/self`)).json(), before, 'nothing was written');
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) });
});

test('a wrong old password throws wrong_secret and writes nothing', async () => {
  const ns = await fresh(), a = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const before = await (await rootGet(ns, 'keyring', `person/${account}/self`)).json();
  await assert.rejects(changePassword(a, { oldPassword: 'not the password', password: 'a brand new password', secretKey: kit.secretKey }), code('wrong_secret'));
  assert.deepEqual(await (await rootGet(ns, 'keyring', `person/${account}/self`)).json(), before);
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) });
});

test('changePassword after another device changed it first throws wrong_secret and the winning password opens', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  const { kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
  await changePassword(b, { oldPassword: PASSWORD, password: 'the first new password', secretKey: kit.secretKey });
  await assert.rejects(changePassword(a, { oldPassword: PASSWORD, password: 'the second new password', secretKey: kit.secretKey }), code('wrong_secret'));
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit, 'the first new password') });
  await assert.rejects(changePassword(await tab(ns), { oldPassword: 'x', password: 'x y z w', secretKey: kit.secretKey }), code('locked'));
});

test('changePassword with another device writing between its GET and PUT throws conflict and leaves the copy openable', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
  let raced = false;
  globalThis.fetch = async (url, init = {}) => {
    if (!raced && init.method === 'PUT' && String(url).includes(`/docs/keyring/person/${account}/self`)) {
      raced = true;
      await changePassword(b, { oldPassword: PASSWORD, password: 'the first new password', secretKey: kit.secretKey });
    }
    return realFetch(url, init);
  };
  try { await assert.rejects(changePassword(a, { oldPassword: PASSWORD, password: 'the second new password', secretKey: kit.secretKey }), code('conflict')); } finally { globalThis.fetch = realFetch; }
  assert.ok(raced);
  await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit, 'the first new password') });
});

test('collections weeks and weeks.x do not lock the person out (a wrap prefix is not a collection name)', OLDER_NAMES, async () => {
  const ns = await fresh(KEYRING, { 'weeks.x': { key: 'x/{id}' } }), collections = { weeks: {}, 'weeks.x': {} };
  const a = await tab(ns), { kit } = await setUp(a, { collections, password: PASSWORD });
  await a.docs('weeks').set(K, { dinner: 'w' });
  await a.docs('weeks.x').set('x/1', { dinner: 'x' });
  const b = await tab(ns);
  await unlock(b, { collections, ui: ui(kit) });
  assert.equal((await b.docs('weeks').get(K)).data().dinner, 'w');
  assert.equal((await b.docs('weeks.x').get('x/1')).data().dinner, 'x');
  assert.equal(b.seals.get('weeks').kid, 'k1');
});

test('every unlock error code carries a status and a hint, so the guide\'s error contract holds', async () => {
  const seen = new Set();
  const check = want => e => {
    assert.equal(e.code, want, `${want}: got ${e.code} ${e.message}`);
    assert.equal(typeof e.status, 'number', e.code); assert.ok(e.status >= 400 && e.status < 600, e.code);
    assert.equal(typeof e.hint, 'string', `${e.code} has no hint`); assert.ok(e.hint.length > 0, e.code);
    seen.add(e.code); return true;
  };
  assert.throws(() => normalizeSecretKey('DS1-short'), check('bad_secret_key'));
  await assert.rejects(deriveUnlockKey('', 'pw', makeSecretKey()), check('bad_input'));
  const ns = await fresh(), a = await tab(ns), account = newAccountId();
  const { kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD, account });
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { credentials: { create: async () => ({ rawId: new Uint8Array(4), getClientExtensionResults: () => ({}) }) } } });
  try { await assert.rejects(addPasskey(a, { rp: 'localhost' }), check('no_prf')); }
  finally { saved ? Object.defineProperty(globalThis, 'navigator', saved) : delete globalThis.navigator; }
  await assert.rejects(keepOnDevice(a), check('no_device_store'));   // node has no IndexedDB
  await assert.rejects(unlock(await tab(await fresh(null)), { collections: COLLECTIONS, ui: ui(kit) }), check('no_keyring'));
  await assert.rejects(setUp(await tab(ns), { collections: COLLECTIONS, password: PASSWORD, account }), check('account_exists'));
  await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui({ account: newAccountId() }, PASSWORD, kit.secretKey) }), check('no_account'));
  await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit, 'wrong horse') }), check('wrong_secret'));
  await assert.rejects(unlock(await tab(ns), { collections: { other: {} }, ui: ui(kit) }), check('no_wrap'));
  await assert.rejects(rotate(await tab(ns), 'weeks'), check('locked'));
  await assert.rejects(rotate(a, 'nothing'), check('no_keys'));
  if (V2) {
    // The older join calls, a pairing that nobody began, a ring with no Secret Key, a password change that lost a race, and a ring that the store changed.
    const join = await import('../unlock.js'), { changeRing } = await import('../ring.js'), other = await tab(ns);
    await assert.rejects(join.joinCode(a), check('use_pairing'));
    await assert.rejects(withIdb(memoryIdb(), () => join.finishPairing(a, { collections: COLLECTIONS })), check('no_request'));
    await unlock(other, { collections: COLLECTIONS, ui: ui(kit) });
    globalThis.fetch = async (url, init = {}) => {
      if (init.method === 'PUT' && String(url).includes(`/person/${account}/self`)) { globalThis.fetch = realFetch; await changePassword(other, { oldPassword: PASSWORD, password: 'the first', secretKey: kit.secretKey }); }
      return realFetch(url, init);
    };
    try { await assert.rejects(changePassword(a, { oldPassword: PASSWORD, password: 'the second', secretKey: kit.secretKey }), check('conflict')); } finally { globalThis.fetch = realFetch; }
    const me = held(a), ring = `ring/${account}/${me.v2.gen}`;
    await changeRing(me.ring.ks, account, me.v2, data => ({ ...data, sk: [] }));
    await assert.rejects(join.showKit(a), check('no_secret_key'));
    const { version, body } = await (await rootGet(ns, 'keyring', ring)).json();
    await api('PUT', `/ns/${ns}/docs/keyring/${ring}`, { ...body, meta: { ...body.meta, ver: version + 1 } }, { 'If-Version': String(version) });   // the same bytes as another version
    await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit, 'the first') }), check('seal_failed'));
  } else {
    // Device join (0.13.0): an unknown request, and a request on an account with no Secret Key copy and no secretKey given.
    const join = await import('../unlock.js'), newcomer = await tab(ns);
    const { id: joinId, code: joinCode } = await withIdb(memoryIdb(), async () => join.requestDevice(newcomer, { account, fingerprint: await join.joinCode(a) }));
    await assert.rejects(join.approveDevice(a, 'A'.repeat(22), { code: joinCode, version: 1 }), check('no_request'));
    await api('DELETE', `/ns/${ns}/docs/keyring/wrap/${account}/_sk.k1`, undefined, { 'If-Version': '1' });
    await assert.rejects(join.approveDevice(a, joinId, { code: joinCode, version: 1 }), check('no_secret_key'));
    const wrap = await (await rootGet(ns, 'keyring', `wrap/${account}/weeks.k1`)).json();
    await api('PUT', `/ns/${ns}/docs/keyring/wrap/${account}/weeks.k2`, wrap.body, { 'If-Version': '0' });
    await assert.rejects(rotate(a, 'weeks'), check('conflict'));   // k2 is there already; the same document at k2 is also a wrap that cannot open
    await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) }), check('seal_failed'));
    // orphan_wrap: a wrap with no store copy
    const orphan = newAccountId();
    globalThis.fetch = async (url, init = {}) => String(url).includes(`/docs/keyring/person/${orphan}/self`) && init.method === 'PUT' ? new Response(JSON.stringify({ error: 'unavailable', message: 'refused' }), { status: 503, headers: { 'Content-Type': 'application/json' } }) : realFetch(url, init);
    try { await assert.rejects(setUp(await tab(ns), { collections: COLLECTIONS, password: PASSWORD, account: orphan }), e => e.status === 503); } finally { globalThis.fetch = realFetch; }
    await assert.rejects(setUp(await tab(ns), { collections: COLLECTIONS, password: PASSWORD, account: orphan }), check('orphan_wrap'));
  }
  // rollback: a copy older than the one this device wrote
  const shelf1 = shelf(); globalThis.localStorage = shelf1;
  try {
    const ns2 = await fresh(), b = await tab(ns2), { kit: kit2, account: acc2 } = await setUp(b, { collections: COLLECTIONS, password: PASSWORD });
    const v1 = await (await rootGet(ns2, 'keyring', `person/${acc2}/self`)).json();
    await changePassword(b, { oldPassword: PASSWORD, password: 'new password here', secretKey: kit2.secretKey });
    globalThis.fetch = async (url, init = {}) => String(url).includes(`/docs/keyring/person/${acc2}/self`) && (!init.method || init.method === 'GET') ? new Response(JSON.stringify(v1), { status: 200, headers: { 'Content-Type': 'application/json' } }) : realFetch(url, init);
    await assert.rejects(unlock(await tab(ns2), { collections: COLLECTIONS, ui: ui(kit2) }), check('rollback'));
  } finally { globalThis.fetch = realFetch; delete globalThis.localStorage; }
  // slot_taken: a slot of a keys space set up from one app space, asked for from another
  const ksNs = `conf/keys/i-${unique()}`;
  await api('POST', `/ns/${ksNs}/init`, { app: 'keys', schema: 1, needs: { docs: { keyring: KEYRING } } });
  const { kit: kit3 } = await setUp(await tab(await fresh()), { collections: COLLECTIONS, password: PASSWORD, keys: { store: await tab(ksNs), slot: 'kitchen' } });
  await assert.rejects(unlock(await tab(await fresh()), { collections: COLLECTIONS, ui: ui(kit3), keys: { store: await tab(ksNs), slot: 'kitchen' } }), check('slot_taken'));
  // bad_device never reaches the caller: unlock catches it and falls back to the password, so it is not asserted here.
  for (const want of ['bad_secret_key', 'bad_input', 'no_prf', 'no_keyring', 'account_exists', 'no_account', 'wrong_secret', 'no_wrap', 'locked', 'no_keys', 'conflict', 'seal_failed', 'rollback', 'slot_taken', 'no_device_store', 'no_request', 'no_secret_key', ...(V2 ? ['use_pairing'] : ['orphan_wrap'])]) assert.ok(seen.has(want), `${want} was not exercised`);
});

test('several device copies and no account: unlock asks with the reason choose_account', async () => {
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'indexedDB');
  const rows = [{ account: 'a1' }, { account: 'a2' }];
  const fake = { open: () => { const o = {}; setTimeout(() => { o.result = { createObjectStore() {}, close() {}, transaction: () => { const tx = { objectStore: () => ({ getAll: () => { const r = { result: rows }; setTimeout(() => tx.oncomplete()); return r; } }) }; return tx; } }; o.onsuccess(); }); return o; } };
  Object.defineProperty(globalThis, 'indexedDB', { configurable: true, value: fake });
  const globalRange = globalThis.IDBKeyRange; globalThis.IDBKeyRange = { bound: () => null };
  const reasons = [];
  try { await unlock(await tab(await fresh()), { collections: COLLECTIONS, ui: { askSecret: async ({ reason }) => { reasons.push(reason); throw new Error('stop'); } } }).catch(() => {}); }
  finally { saved ? Object.defineProperty(globalThis, 'indexedDB', saved) : delete globalThis.indexedDB; globalThis.IDBKeyRange = globalRange; }
  assert.deepEqual(reasons, ['choose_account']);
});

// --- review fixes ---

test('same device: after changePassword, a replayed older store copy throws rollback; a device with no floor is not stopped', async () => {
  const ns = await fresh(), A = shelf(), a = await tab(ns);
  const { account, kit } = await onDevice(A, () => setUp(a, { collections: COLLECTIONS, password: PASSWORD }));
  const old = await (await rootGet(ns, 'keyring', `person/${account}/self`)).json();
  await onDevice(A, () => changePassword(a, { oldPassword: PASSWORD, password: 'the new password', secretKey: kit.secretKey }));
  const replay = (url, init) => url.includes(`/docs/keyring/person/${account}/self`) && isGet(init) ? json(old) : undefined;
  // device A wrote version 2. Its next load (a new Store, same localStorage) and its next changePassword both see version 1.
  await onDevice(A, () => intercepting(replay, async () => {
    await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit, PASSWORD) }), e => e.code === 'rollback' && e.status === 502 && typeof e.hint === 'string' && e.hint.length > 0);
    await assert.rejects(changePassword(a, { oldPassword: PASSWORD, password: 'another one here', secretKey: kit.secretKey }), code('rollback'));
  }));
  // device C only SEES version 2 (it unlocks with the new password), and then version 1 comes back
  const C = shelf();
  await onDevice(C, async () => {
    await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit, 'the new password') });
    await intercepting(replay, async () => assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit, PASSWORD) }), code('rollback')));
  });
  // a device with no floor takes the old copy, as the spec says: the old password opens it
  await onDevice(shelf(), () => intercepting(replay, async () => assert.equal((await unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit, PASSWORD) })).method, 'password')));
  // the floor is a number, and nothing else, in localStorage
  assert.ok(A.keys().some(k => k.startsWith('ds-high:') && k.includes(`person/${account}/self`)), A.keys().join());
  for (const [, v] of [...A.all(), ...C.all()].filter(([k]) => k.startsWith('ds-high:'))) assert.match(v, /^\d+$/, 'a floor holds a version or kid number only');
});

test('same device: after rotate to k2, a list that hides k2 throws rollback; a device that never saw k2 is not stopped', OLDER_NAMES, async () => {
  const ns = await fresh(), A = shelf(), a = await tab(ns);
  const { kit } = await onDevice(A, () => setUp(a, { collections: COLLECTIONS, password: PASSWORD }));
  assert.equal(await onDevice(A, () => rotate(a, 'weeks')), 'k2');
  const hide = async (url, init) => {
    if (!isGet(init) || !/\/docs\/keyring\?/.test(url)) return undefined;
    const page = await (await realFetch(url, init)).json();
    return json({ ...page, items: page.items.filter(i => !i.key.endsWith('weeks.k2')) });
  };
  await onDevice(A, () => intercepting(hide, async () => {
    await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) }), e => e.code === 'rollback' && e.status === 502 && !!e.hint);
  }));
  // device B sees k2, then k2 is hidden from B
  const B = shelf();
  await onDevice(B, async () => {
    const b = await tab(ns); await unlock(b, { collections: COLLECTIONS, ui: ui(kit) });
    assert.equal(b.seals.get('weeks').kid, 'k2');
    await intercepting(hide, async () => assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) }), code('rollback')));
  });
  // no floor: the documented rollback to the older key that is still secret
  await onDevice(shelf(), () => intercepting(hide, async () => {
    const d = await tab(ns); await unlock(d, { collections: COLLECTIONS, ui: ui(kit) });
    assert.equal(d.seals.get('weeks').kid, 'k1');
  }));
  for (const [, v] of [...A.all(), ...B.all()].filter(([k]) => k.startsWith('ds-high:'))) assert.match(v, /^\d+$/);
});

test('unlock checks the account and the Secret Key before it sends any request', async () => {
  const ns = await fresh(), a = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const cases = [
    [newAccountId(), PASSWORD, 'DS1-short', 'bad_secret_key'],     // unknown account and a malformed key: the key is the mistake to report
    ['../person/x/self', PASSWORD, kit.secretKey, 'bad_input'],
    ['a/b', PASSWORD, kit.secretKey, 'bad_input'],
    ['..', PASSWORD, kit.secretKey, 'bad_input'],
    ['   ', PASSWORD, kit.secretKey, 'bad_input'],
    [account, '   ', kit.secretKey, 'bad_input'],
  ];
  for (const [who, password, secretKey, want] of cases) {
    const sent = []; let mark = -1;
    await intercepting((url, init) => { sent.push(`${init.method ?? 'GET'} ${url}`); return undefined; }, async () => {
      const asking = { askSecret: async () => { mark = sent.length; return { account: who, password, secretKey }; } };
      await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: asking }), e => e.code === want && e.status === 422 && !!e.hint);
    });
    assert.ok(mark >= 0, 'ui was asked');
    assert.deepEqual(sent.slice(mark), [], `${JSON.stringify(who)}: requests after the question`);
  }
  // an account pasted with spaces around it is the same account
  assert.equal(held(await (async () => { const t = await tab(ns); await unlock(t, { collections: COLLECTIONS, ui: ui({ account: `  ${account} ` }, PASSWORD, kit.secretKey) }); return t; })()).account, account);
});

test('setUp with an existing account and a new collection writes no wrap, and the account still unlocks and reads every collection', async () => {
  const ns = await fresh(KEYRING, { notes: { key: 'notes/{id}' }, extra: { key: 'extra/{id}' } }), a = await tab(ns), account = newAccountId();
  const both = { weeks: {}, notes: {} };
  const { kit } = await setUp(a, { collections: both, password: PASSWORD, account });
  await a.docs('weeks').set(K, { dinner: 'w' }); await a.docs('notes').set('notes/1', { text: 'n' });
  const before = await (await rootGet(ns, 'keyring', `wrap/${account}/weeks.k1`)).json();
  await assert.rejects(setUp(await tab(ns), { collections: { ...both, extra: {} }, password: 'another password', account }), e => e.code === 'account_exists' && e.status === 409 && !!e.hint);
  assert.equal((await rootGet(ns, 'keyring', `wrap/${account}/extra.k1`)).status, 404, 'no wrap for the new collection');
  assert.deepEqual(await (await rootGet(ns, 'keyring', `wrap/${account}/weeks.k1`)).json(), before, 'the existing wrap is untouched');
  const b = await tab(ns);
  await unlock(b, { collections: both, ui: ui(kit) });
  assert.equal((await b.docs('weeks').get(K)).data().dinner, 'w');
  assert.equal((await b.docs('notes').get('notes/1')).data().text, 'n');
});

test('a wrap that is live on one page and a tombstone on a later page is not fetched', OLDER_WRAPS, async () => {
  const ns = await fresh(), a = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const wrap = `wrap/${account}/weeks.k1`, fetched = [];
  let pages = 0;
  const b = await tab(ns);
  await intercepting((url, init) => {
    if (!isGet(init)) return undefined;
    if (url.includes(`/docs/keyring/${wrap}`)) { fetched.push(url); return undefined; }
    // Only the list of weeks wraps: unlock also lists the roster keys (share with a person), which this test does not page.
    if (/\/docs\/keyring\?/.test(url) && new URL(url).searchParams.get('prefix') === `wrap/${account}/weeks.`) {
      pages++;
      return pages === 1 ? json({ items: [{ key: wrap, version: 1 }], has_more: true, cursor: 7 }) : json({ items: [{ key: wrap, version: 2, deleted: true }], has_more: false });
    }
    return undefined;
  }, async () => { await assert.rejects(unlock(b, { collections: COLLECTIONS, ui: ui(kit) }), code('no_wrap')); });
  assert.equal(pages, 2, 'both pages were read');
  assert.deepEqual(fetched, [], 'the deleted wrap was fetched');
});

test('a manifest whose keyring is not sealed throws no_keyring', async () => {
  const ns = await fresh({ key: KEYRING.key, sealed: false }), b = await tab(ns);
  await assert.rejects(setUp(b, { collections: COLLECTIONS, password: PASSWORD }), e => e.code === 'no_keyring' && !!e.hint);
});

test('a store copy with the wrong format fields is seal_failed, not wrong_secret; so is one with an empty vault', async () => {
  const ns = await fresh(), a = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const mine = await (await rootGet(ns, 'keyring', `person/${account}/self`)).json();
  const edits = { 'wrong v': b => { b.sealed.v = 2; }, 'wrong kid': b => { b.sealed.kid = 'other'; }, 'wrong meta.ver': b => { b.meta.ver = 5; } };
  for (const [name, edit] of Object.entries(edits)) {
    const body = structuredClone(mine.body); edit(body);
    await intercepting((url, init) => url.includes(`/docs/keyring/person/${account}/self`) && isGet(init) ? json({ ...mine, body }) : undefined, async () => {
      await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) }), e => e.code === 'seal_failed' && e.status === 502 && !!e.hint, name);
      await assert.rejects(changePassword(a, { oldPassword: PASSWORD, password: 'a new password here', secretKey: kit.secretKey }), e => e.code === 'seal_failed', name);
    });
  }
  // a real decryption failure is still wrong_secret
  await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit, 'wrong horse') }), code('wrong_secret'));
  // an empty vault, sealed correctly under the right key
  const seal = { key: await deriveUnlockKey(account, PASSWORD, kit.secretKey), kid: 'pw', vault: account, clear: ['pub'], writer: account };
  const data = await openBody(seal, 'keyring', `person/${account}/self`, 1, mine.body);
  await api('PUT', `/ns/${ns}/docs/keyring/person/${account}/self`, await sealBody(seal, 'keyring', `person/${account}/self`, 2, [], { ...data, vault: '' }), { 'If-Version': '1' });
  await assert.rejects(unlock(await tab(ns), { collections: COLLECTIONS, ui: ui(kit) }), e => e.code === 'seal_failed' && /vault/.test(e.message));
});

test('setUp on a pinned store checks agreement before any write to the store', async () => {
  const ns = await fresh(), a = await tab(ns);
  await a.pin({ app: 'x', schema: 1, needs: { docs: { weeks: { key: 'weeks/{monday}', clear: ['monday'] }, keyring: KEYRING } } });
  const sent = [];
  await intercepting(async (url, init) => { if (!isGet(init)) sent.push(`${init.method} ${url}`); }, async () => {
    // the page lists weeks as plain, and the bundle calls it sealed
    await assert.rejects(setUp(a, { collections: COLLECTIONS, plain: ['weeks'], password: PASSWORD }), code('manifest_mismatch'));
  });
  assert.deepEqual(sent, []);
});

test('unlock on a pinned store checks agreement before any read of the keyring', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns);
  const { kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  await b.pin({ app: 'x', schema: 1, needs: { docs: { weeks: { key: 'weeks/{monday}', clear: ['monday'] }, keyring: KEYRING } } });
  const asked = [];
  await assert.rejects(unlock(b, { collections: COLLECTIONS, plain: ['weeks'], ui: ui(kit, PASSWORD, kit.secretKey, asked) }), code('manifest_mismatch'));
  assert.deepEqual(asked, []);   // a person is not asked for a secret that cannot be used
});

test('no_wrap names the collection in e.collection, so an app can say which one is waiting without matching the message', async () => {
  const ns = await fresh(), account = newAccountId();
  const { kit } = await setUp(await tab(ns), { collections: COLLECTIONS, password: PASSWORD, account });
  await assert.rejects(unlock(await tab(ns), { collections: { other: {} }, ui: ui(kit) }), e => {
    assert.equal(e.code, 'no_wrap');
    assert.equal(e.collection, 'other');
    return true;
  });
});

// --- keepOnDevice (0.12.0, spec 2026-11-20-device-key): the private key, wrapped under a non-extractable key kept beside it in IndexedDB,
// so a later unlock on this device asks for nothing. Imported late, so a missing export fails these tests only. Tabs are made outside
// withIdb: the adapter keeps its own keys in IndexedDB (ds-keys), which the fake does not serve. ---
const keepOnDevice = async (...args) => (await import('../unlock.js')).keepOnDevice(...args);
const forgetDevice = async (...args) => (await import('../unlock.js')).forgetDevice(...args);
const never = { askSecret: async ({ reason }) => { throw new Error(`asked for a secret (${reason}) on a device that keeps its key`); } };
const rowKey = (store, account) => `${store.base}|${store.ns}|${account}`;
// A person set up on one tab, with a sealed week written and the key kept on the device.
async function kept(fake) {
  const ns = await fresh(), a = await tab(ns);
  const { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  await a.docs('weeks').set(K, { monday: MONDAY, dinner: 'kept' });
  await withIdb(fake, () => keepOnDevice(a));
  return { ns, a, account, kit };
}

test('keepOnDevice: a new tab unlocks with no prompt, method device, and reads sealed data', async () => {
  const fake = memoryIdb(), { ns, account } = await kept(fake);
  const b = await tab(ns);
  assert.deepEqual(await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: never })), { account, method: 'device' });
  assert.equal((await b.docs('weeks').get(K)).data().dinner, 'kept');
});

test('the stored wrapping key cannot be exported, and no secret is in the device copy', async () => {
  const fake = memoryIdb(), { a, account, kit } = await kept(fake);
  assert.deepEqual([...fake.rows.keys()], [rowKey(a, account)]);
  const row = fake.rows.get(rowKey(a, account));
  assert.equal(row.kind, 'device');
  assert.ok(row.kek instanceof webcrypto.CryptoKey, 'the wrapping key is a CryptoKey');   // node 18 has no global CryptoKey
  assert.equal(row.kek.extractable, false);
  await assert.rejects(crypto.subtle.exportKey('raw', row.kek));
  for (const field of ['private', 'd', 'jwk']) assert.ok(!(field in row), `the row has no ${field} field`);
  for (const [field, value] of Object.entries(row)) assert.ok(value !== kit.secretKey && value !== PASSWORD, `${field} holds a secret`);
});

test('a device copy that fails to open falls back to the password, and stays', async () => {
  for (const [what, change] of [['account', r => ({ ...r, account: newAccountId() })], ['vault', r => ({ ...r, vault: 'another-vault' })], ['kek', r => ({ ...r, kek: {} })]]) {
    const fake = memoryIdb(), { ns, a, account, kit } = await kept(fake), at = rowKey(a, account);
    fake.rows.set(at, change(fake.rows.get(at)));
    const reasons = [];
    const b = await tab(ns), opened = await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: ui(kit, PASSWORD, kit.secretKey, reasons) }));
    assert.equal(opened.method, 'password', what);
    assert.deepEqual(reasons, ['passkey_failed'], what);
    assert.ok(fake.rows.has(at), `${what}: the device copy is not deleted`);
  }
});

test('keepOnDevice refuses a locked Store and writes nothing', async () => {
  const fake = memoryIdb(), locked = await tab(await fresh());
  await assert.rejects(withIdb(fake, () => keepOnDevice(locked)), e => e.code === 'locked' && e.status === 401);
  assert.equal(fake.rows.size, 0);
});

test('keepOnDevice on a page with no IndexedDB is 422 no_device_store', async () => {
  const a = await tab(await fresh());
  await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  assert.equal(typeof globalThis.indexedDB, 'undefined', 'node has no IndexedDB');
  await assert.rejects(keepOnDevice(a), e => e.code === 'no_device_store' && e.status === 422 && e.hint.length > 0);
});

test('after changePassword the device copy still opens', async () => {
  const fake = memoryIdb(), { ns, a, account, kit } = await kept(fake);
  await changePassword(a, { oldPassword: PASSWORD, password: 'a brand new password', secretKey: kit.secretKey });
  const b = await tab(ns);
  assert.deepEqual(await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: never })), { account, method: 'device' });
});

test('a passkey device copy from 0.11.0 (no kind) still takes the passkey path', async () => {
  const ns = await fresh(), a = await tab(ns), { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  const fake = memoryIdb();
  fake.rows.set(rowKey(a, account), { account, rp: 'localhost', vault: 'v1', credentialId: 'AAAA', salt: 'AAAA', iv: 'AAAA', wrapped: 'AAAA' });
  let asked = 0;
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { credentials: { get: async () => { asked++; return { getClientExtensionResults: () => ({}) }; } } } });
  const reasons = [];
  const b = await tab(ns);
  try { await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: ui(kit, PASSWORD, kit.secretKey, reasons) })); }
  finally { saved ? Object.defineProperty(globalThis, 'navigator', saved) : delete globalThis.navigator; }
  assert.equal(asked, 1, 'the passkey was asked');
  assert.deepEqual(reasons, ['passkey_failed']);
});

test('one device copy per account, and forgetDevice removes it', async () => {
  const fake = memoryIdb(), { ns, a, account, kit } = await kept(fake);
  await withIdb(fake, () => keepOnDevice(a));   // again: the same row, the key addPasskey also writes, so the latest call replaces the other
  assert.deepEqual([...fake.rows.keys()], [rowKey(a, account)]);
  await withIdb(fake, () => forgetDevice(a));
  assert.equal(fake.rows.size, 0);
  const reasons = [];
  const b = await tab(ns);
  await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: ui(kit, PASSWORD, kit.secretKey, reasons) }));
  assert.deepEqual(reasons, ['new_device']);
});

// --- final review C1: a device copy is tied to the account. Script on the origin can write IndexedDB with no prompt, so it can plant
// a kind 'device' entry whose key it made itself. unlock must check that key against the account's published pub, and fall back. ---
async function plantKept(fake, store, account, vault) {
  const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const kek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const additionalData = new TextEncoder().encode(`ds-device-key-v1|${store.base}|${store.ns}|${account}|${vault}`);
  const wrapped = await crypto.subtle.wrapKey('pkcs8', pair.privateKey, kek, { name: 'AES-GCM', iv, additionalData });
  fake.rows.set(rowKey(store, account), { kind: 'device', account, vault, kek, iv: toBase64(iv), wrapped: toBase64(new Uint8Array(wrapped)) });
}

test('C1: a planted device copy with a key the account never held falls back to the password, with or without collections', async () => {
  for (const collections of [{}, COLLECTIONS]) {
    const ns = await fresh(), a = await tab(ns), { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
    const fake = memoryIdb();
    await plantKept(fake, a, account, held(a).vault);
    const reasons = [], b = await tab(ns);
    const opened = await withIdb(fake, () => unlock(b, { collections, ui: ui(kit, PASSWORD, kit.secretKey, reasons) }));
    assert.equal(opened.method, 'password', `collections ${Object.keys(collections)}`);
    assert.deepEqual(reasons, ['passkey_failed']);
  }
});

// --- final review I2: the app chooses which device copies unlock may use. A passkey app passes accept: ['passkey'], so a kept copy
// (written by another app on the origin, or by script) never opens it with no prompt. The copy is not deleted. ---
test('I2: unlock with accept: [passkey] or [] ignores a kept copy and asks, and the copy stays', async () => {
  for (const accept of [['passkey'], []]) {
    const fake = memoryIdb(), { ns, a, account, kit } = await kept(fake);
    const reasons = [], b = await tab(ns);
    const opened = await withIdb(fake, () => unlock(b, { collections: COLLECTIONS, ui: ui(kit, PASSWORD, kit.secretKey, reasons), accept }));
    assert.equal(opened.method, 'password', JSON.stringify(accept));
    assert.deepEqual(reasons, ['new_device']);
    assert.ok(fake.rows.has(rowKey(a, account)), 'the kept copy is not deleted');
  }
});

test('I2: a bad accept is 422 bad_input before ui is called', async () => {
  const b = await tab(await fresh());
  for (const accept of ['passkey', ['pin'], [1]]) await assert.rejects(unlock(b, { collections: COLLECTIONS, ui: never, accept }), e => e.code === 'bad_input' && e.status === 422, JSON.stringify(accept));
});

// --- 0.12.1: forgetDevice(store, { all: true }) deletes every device copy for the store's keys space, even on an unlocked Store, so an
// app can keep one account per device without building a second Store handle. ---
test('forgetDevice with all: true on an unlocked Store deletes every copy for its keys space, and only those', async () => {
  const fake = memoryIdb(), { a, account } = await kept(fake);
  const other = `${a.base}|${a.ns}|${newAccountId()}`, elsewhere = `${a.base}|conf/other/ns|${account}`;
  fake.rows.set(other, { account: 'x' }); fake.rows.set(elsewhere, { account });
  await withIdb(fake, () => forgetDevice(a, { all: true }));
  assert.deepEqual([...fake.rows.keys()], [elsewhere], 'only the copy of another namespace stays');
});

test('forgetDevice with a bad all is 422 bad_input', async () => {
  const fake = memoryIdb(), { a } = await kept(fake);
  await assert.rejects(withIdb(fake, () => forgetDevice(a, { all: 'yes' })), e => e.code === 'bad_input' && e.status === 422);
  assert.equal(fake.rows.size, 1, 'nothing deleted');
});

// --- 0.12.2 (asked by the planner app): a rollback found while checking a device copy is a hostile store, not a failed copy. It must
// reach the page as rollback, never turn into passkey_failed and a quiet password prompt. ---
test('a rolled-back store copy behind a kept copy throws rollback, not a fallback', async () => {
  const fake = memoryIdb(), device = shelf();
  const ns = await fresh(), a = await tab(ns);
  const { account, kit } = await onDevice(device, () => setUp(a, { collections: COLLECTIONS, password: PASSWORD }));
  const v1 = await (await rootGet(ns, 'keyring', `person/${account}/self`)).json();
  await onDevice(device, () => changePassword(a, { oldPassword: PASSWORD, password: 'a brand new password', secretKey: kit.secretKey }));
  const b = await tab(ns);
  await onDevice(device, () => unlock(b, { collections: COLLECTIONS, ui: ui(kit, 'a brand new password') }));   // this device's floor is now v2
  await withIdb(fake, () => keepOnDevice(b));
  const c = await tab(ns), asked = [];
  await assert.rejects(intercepting((url, init) => url.includes(`/docs/keyring/person/${account}/self`) && isGet(init) ? json(v1) : undefined,
    () => onDevice(device, () => withIdb(fake, () => unlock(c, { collections: COLLECTIONS, ui: { askSecret: async ({ reason }) => { asked.push(reason); throw new Error('asked'); } } })))),
    e => e.code === 'rollback');
  assert.deepEqual(asked, [], 'no prompt: the page shows the rollback');
});
