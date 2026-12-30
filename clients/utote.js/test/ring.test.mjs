// The ring (spec 2026-12-21-rekey-and-pairing §5): every key of an account in one sealed document, against a real daemon.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createHash, webcrypto, hkdfSync } from 'node:crypto';
import { Store, sealBody, openBody } from '../adapter.js';
import { newRoot, newKid, emptyRing, readRing, createRing, changeRing } from '../ring.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);
const realFetch = globalThis.fetch;
const code = c => e => e.code === c && Number.isInteger(e.status) && typeof e.hint === 'string';

async function api(method, path, body) {
  const r = await realFetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
async function fresh() {
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  await api('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { docs: { keyring: { key: '{kind}/{who}/{what}', clear: ['pub', 'epk'] } } } });
  return ns;
}
async function tab(ns) {
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  return Store.connect(g.connection_string);
}
// The id of a generation comes from its root key. Worked out here a second time, with node:crypto, so the format is pinned.
const genFor = root => createHash('sha256').update('ds-gen-v2:').update(Buffer.from(root, 'base64')).digest().subarray(0, 16).toString('base64url');
const who = () => { const root = newRoot(); return { root, gen: genFor(root) }; };
const url = (ks, account, gen) => ks.nsPath(`/docs/keyring/ring/${account}/${gen}`);
// Replaces fetch for the length of fn. `answer(url, init)` returns a Response to take over, or undefined to pass through.
const intercepting = async (answer, fn) => { globalThis.fetch = async (at, init = {}) => (await answer(String(at), init)) ?? realFetch(at, init); try { return await fn(); } finally { globalThis.fetch = realFetch; } };
const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const isGet = init => !init.method || init.method === 'GET';
const isRing = at => at.includes('/docs/keyring/ring/');
const serving = (stored, fn) => intercepting((at, init) => isGet(init) && isRing(at) ? reply(200, stored) : undefined, fn);
const added = name => data => { data.keys[name] = { newest: 'k', vault: 'v', all: { k: 'raw' } }; return data; };

test('new roots and key names have the stated sizes and differ each time', () => {
  assert.equal(Buffer.from(newRoot(), 'base64').length, 32);
  assert.match(newKid(), /^k-[A-Za-z0-9_-]{22}$/);
  for (const make of [newRoot, newKid]) assert.notEqual(make(), make());
  assert.deepEqual(emptyRing(), { v: 2, keys: {}, sk: [], devices: [], past: [], todo: [], roster: null, pack: null });
  assert.notEqual(emptyRing().keys, emptyRing().keys);
});

test('genOf gives the first 16 bytes of SHA-256(ds-gen-v2: then the root bytes)', async () => {
  const { genOf } = await import('../ring.js');
  for (const { root, gen } of [who(), { root: Buffer.alloc(32).toString('base64'), gen: 'FAP1G2Kk6lqJZVAZmy1L3g' }]) assert.equal(await genOf(root), gen);
  for (const bad of ['x', '', null, undefined, 7, Buffer.alloc(31).toString('base64')]) assert.equal(await genOf(bad), null);
});

test('a root and a gen that do not belong together are refused before any request', async () => {
  const ks = await tab(await fresh()), account = unique(), wrong = { root: newRoot(), gen: who().gen };
  let asked = 0;
  await intercepting(at => { if (isRing(at)) asked++; }, async () => {
    for (const call of [() => createRing(ks, account, wrong, emptyRing()), () => readRing(ks, account, wrong), () => changeRing(ks, account, wrong, added('a'))]) await assert.rejects(call(), code('seal_failed'));
  });
  assert.equal(asked, 0);
});

test('a ring reads back what createRing wrote, and a second create is a conflict', async () => {
  const ks = await tab(await fresh()), account = unique(), me = who(), data = added('weeks')(emptyRing());
  await createRing(ks, account, me, data);
  assert.deepEqual(await readRing(ks, account, me), { version: 1, data });
  await assert.rejects(createRing(ks, account, me, emptyRing()), code('conflict'));
  assert.deepEqual((await readRing(ks, account, me)).data, data);
});

test('a ring opens only with its own root, gen, account and version', async () => {
  const ks = await tab(await fresh()), account = unique(), me = who();
  await createRing(ks, account, me, emptyRing());
  const stored = await ks.req('GET', url(ks, account, me.gen));
  await serving(stored, async () => {
    await readRing(ks, account, me);   // as served here, unchanged, it opens
    await assert.rejects(readRing(ks, account, { ...me, root: newRoot() }), code('seal_failed'));
    await assert.rejects(readRing(ks, account, { ...me, gen: who().gen }), code('seal_failed'));
    await assert.rejects(readRing(ks, account, who()), code('seal_failed'));
    await assert.rejects(readRing(ks, unique(), me), code('seal_failed'));
  });
  await serving({ ...stored, version: stored.version + 1 }, () => assert.rejects(readRing(ks, account, me), code('seal_failed')));
});

test('two changes at once both land', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), account = unique(), me = who();
  await createRing(a, account, me, emptyRing());
  await Promise.all([changeRing(a, account, me, added('a')), changeRing(b, account, me, added('b'))]);
  const { version, data } = await readRing(a, account, me);
  assert.deepEqual(Object.keys(data.keys).sort(), ['a', 'b']);
  assert.equal(version, 3);
});

// The race is forced: a competing change lands between this change's read and its write.
test('a change that meets one conflict runs edit again, and both changes land', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), account = unique(), me = who();
  await createRing(a, account, me, emptyRing());
  let runs = 0;
  const changed = await changeRing(a, account, me, async data => {
    if (++runs === 1) await changeRing(b, account, me, added('b'));
    return added('a')(data);
  });
  assert.equal(runs, 2);
  assert.deepEqual(Object.keys(changed.data.keys).sort(), ['a', 'b']);
  assert.deepEqual(await readRing(a, account, me), changed);
  assert.equal(changed.version, 3);
});

test('an edit that changes its data in place and returns null changes nothing that the caller gets', async () => {
  const ks = await tab(await fresh()), account = unique(), me = who();
  await createRing(ks, account, me, emptyRing());
  const found = await changeRing(ks, account, me, data => { added('a')(data); return null; });
  assert.deepEqual(found, { version: 1, data: emptyRing() });
});

test('changeRing returns what it wrote, and an edit that returns null writes nothing', async () => {
  const ks = await tab(await fresh()), account = unique(), me = who();
  await createRing(ks, account, me, emptyRing());
  const changed = await changeRing(ks, account, me, added('a'));
  assert.deepEqual(changed, await readRing(ks, account, me));
  assert.equal(changed.version, 2);
  assert.deepEqual(await changeRing(ks, account, me, () => null), changed);
  assert.equal((await readRing(ks, account, me)).version, 2);
});

test('a change that loses 5 times is a conflict', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), account = unique(), me = who();
  await createRing(a, account, me, emptyRing());
  let tries = 0;
  await assert.rejects(changeRing(a, account, me, async data => {
    await changeRing(b, account, me, added(`b${++tries}`));
    return added('a')(data);
  }), code('conflict'));
  assert.equal(tries, 5);
  assert.ok(!('a' in (await readRing(a, account, me)).data.keys));
});

test('a change to a deleted ring is keys_replaced', async () => {
  const ks = await tab(await fresh()), account = unique(), me = who();
  await createRing(ks, account, me, emptyRing());
  await ks.req('DELETE', url(ks, account, me.gen), { headers: { 'If-Version': '1' } });
  await assert.rejects(changeRing(ks, account, me, added('a')), code('keys_replaced'));
  await assert.rejects(readRing(ks, account, me), code('rollback'));
  await assert.rejects(createRing(ks, account, me, emptyRing()), code('conflict'));   // create-only: never back over a deleted ring
  await assert.rejects(createRing(ks, account, me, emptyRing()), /exists or was deleted/);   // the store's 409 is the same for both, so the message names both
});

test('a ring deleted between the read and the write is keys_replaced', async () => {
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), account = unique(), me = who();
  await createRing(a, account, me, emptyRing());
  await assert.rejects(changeRing(a, account, me, async data => {
    await b.req('DELETE', url(b, account, me.gen), { headers: { 'If-Version': '1' } });
    return added('a')(data);
  }), code('keys_replaced'));
});

test('a ring the store hides is rollback', async () => {
  const ks = await tab(await fresh()), account = unique(), me = who();
  await assert.rejects(readRing(ks, account, me), code('rollback'));   // never written
  await assert.rejects(changeRing(ks, account, me, added('a')), code('rollback'));
  await createRing(ks, account, me, emptyRing());
  await intercepting((at, init) => isGet(init) && isRing(at) ? reply(404, { error: 'not_found' }) : undefined, async () => {
    await assert.rejects(readRing(ks, account, me), code('rollback'));
    await assert.rejects(changeRing(ks, account, me, added('a')), code('rollback'));
  });
});

test('the ring key is HKDF-SHA-256 with info ds-ring-v2:<gen>', async () => {
  const ks = await tab(await fresh()), account = unique(), me = who();
  // derived a second way with node:crypto, so the encoding of root, the salt and the info string are pinned
  const reference = await crypto.subtle.importKey('raw', Buffer.from(hkdfSync('sha256', Buffer.from(me.root, 'base64'), account, `ds-ring-v2:${me.gen}`, 32)), 'AES-GCM', false, ['encrypt', 'decrypt']);
  const seal = { key: reference, kid: 'root', vault: account, clear: [], writer: account }, key = `ring/${account}/${me.gen}`;
  await createRing(ks, account, me, added('weeks')(emptyRing()));
  const stored = await ks.req('GET', url(ks, account, me.gen));
  assert.deepEqual(stored.body.clear, {});
  assert.deepEqual(await openBody(seal, 'keyring', key, stored.version, stored.body), added('weeks')(emptyRing()));
  // and the other way round: a ring sealed with the reference key opens
  await ks.req('PUT', url(ks, account, me.gen), { body: await sealBody(seal, 'keyring', key, 2, [], added('meals')(emptyRing())), headers: { 'If-Version': '1' } });
  assert.deepEqual((await readRing(ks, account, me)).data, added('meals')(emptyRing()));
});
