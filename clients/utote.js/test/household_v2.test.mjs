// A household of v2 accounts (spec 2026-12-21-rekey-and-pairing §7, §8): a member joins by QR, and the roster names the newest shared key. Against a real
// daemon. The store is untrusted. `one` is A's phone, `two` is C's and `three` is D's: each has its own IndexedDB and Web Storage.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { hkdfSync, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { mixedKey, grantPsk, readLink, makeLink } from '../pairing.js';
import { readRing, changeRing, newKid, genOf } from '../ring.js';
import { Store, openBody, sealBody } from '../adapter.js';
import * as U from '../unlock.js';
import { memoryIdb, withIdb } from './memory_idb.mjs';
U.__test.format = 1;   // the v1 tests of this suite use the plain setUp, also when one runs alone by name; setUp2 makes the v2 accounts

globalThis.crypto ??= webcrypto;
const { setUp, unlock, held, __test } = U, BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN, realFetch = globalThis.fetch;
const WEEKS = { weeks: { clear: ['monday'] } }, MEALS = { meals: {} }, BOTH = { ...WEEKS, ...MEALS }, PASSWORD = 'correct horse battery staple', APP = 'https://app.example/';
const bytes = n => crypto.getRandomValues(new Uint8Array(n)), b64 = v => Buffer.from(v).toString('base64'), b64url = v => Buffer.from(v).toString('base64url'), unique = () => Math.random().toString(36).slice(2, 12);
async function api(method, path, body, headers = {}) {
  const r = await realFetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json', ...headers }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
const KEYRING = { key: '{kind}/{who}/{what}', clear: ['pub', 'epk'] };
const init = async (app, docs) => { const ns = `conf/${app}/i-${unique()}`; await api('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { docs } }); return ns; };
const fresh = () => init(`app-${unique()}`, { weeks: { key: 'weeks/{id}', clear: ['monday'] }, meals: { key: 'meals/{id}' }, keyring: KEYRING });
async function tab(ns) {
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] }), idb = globalThis.indexedDB;   // the adapter would keep its own key there
  delete globalThis.indexedDB;
  try { return await Store.connect(g.connection_string); } finally { if (idb) globalThis.indexedDB = idb; }
}
const setUp2 = async (store, opts = {}) => { __test.format = 2; try { return await setUp(store, { collections: BOTH, password: PASSWORD, ...opts }); } finally { __test.format = 1; } };
const shelf = () => { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k), key: i => [...m.keys()][i] ?? null, get length() { return m.size; }, all: () => [...m.entries()] }; };
const phone = () => ({ idb: memoryIdb(), web: shelf() });
const on = (p, fn) => withIdb(p.idb, async () => { const was = globalThis.localStorage; globalThis.localStorage = p.web; try { return await fn(); } finally { if (was) globalThis.localStorage = was; else delete globalThis.localStorage; } });
const intercepting = async (answer, fn) => { const was = globalThis.fetch; globalThis.fetch = async (url, opts = {}) => (await answer(String(url), opts)) ?? realFetch(url, opts); try { return await fn(); } finally { globalThis.fetch = was; } };
const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }), notFound = () => reply(404, { error: 'not_found', message: 'no' });
const isGet = opts => !opts.method || opts.method === 'GET', at = part => (url, opts, method) => (opts.method ?? 'GET') === method && url.includes(`/docs/keyring/${part}/`);
const isRoster = at('roster'), isGrant = at('grant'), isRing = at('ring'), isPerson = at('person'), isAnswer = at('pairok');
const isList = (url, prefix) => url.includes('/docs/keyring?') && new URL(url).searchParams.get('prefix')?.startsWith(prefix);
const later = async (ms, fn) => { const saved = __test.now; __test.now = () => Date.now() + ms; try { return await fn(); } finally { __test.now = saved; } };
const code = c => e => { assert.equal(e.code, c, e.stack); assert.ok(Number.isInteger(e.status)); assert.equal(typeof e.hint, 'string'); return true; };
const keyring = async ns => { const out = {}; for (let since; ;) { const p = await api('GET', `/ns/${ns}/docs/keyring${since === undefined ? '' : `?since=${since}`}`); for (const i of p.items) if (i.deleted) delete out[i.key]; else out[i.key] = i.version; if (!p.has_more) return out; since = p.cursor; } };
const docAt = (ns, key) => api('GET', `/ns/${ns}/docs/keyring/${key}`), putAt = (ns, key, body, version = 0) => api('PUT', `/ns/${ns}/docs/keyring/${key}`, body, { 'If-Version': String(version) });
const graves = new Map(), versionAt = async (ns, key) => (await keyring(ns))[key] ?? graves.get(`${ns}/${key}`) ?? 0;   // a write goes over the tombstone that dropGrant left
const secretsOf = p => p.idb.db('ds-pair').size, stateOf = p => [...p.idb.rows].filter(([k]) => k.startsWith('pairing|')).map(([, v]) => v);
const typed = (kit, password = PASSWORD) => ({ askSecret: async () => ({ account: kit.account, password, secretKey: kit.secretKey }) });
const EC = { name: 'ECDH', namedCurve: 'P-256' }, pubText = async key => b64(await crypto.subtle.exportKey('raw', key)), pubOf = text => crypto.subtle.importKey('raw', Buffer.from(text, 'base64'), EC, true, []);
const pairOfKeys = () => crypto.subtle.generateKey(EC, true, ['deriveBits']), ecdh = (privateKey, publicKey) => crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);

// The ring and the roster of an unlocked Store, read by hand.
const ringData = async s => { const me = held(s); return (await readRing(me.ring.ks, me.account, me.v2)).data; };
const editData = (s, edit) => { const me = held(s); return changeRing(me.ring.ks, me.account, me.v2, edit); };
const rosterAt = r => `roster/${r.vault}/${r.gen}`;
const rosterSeal = async r => ({ key: await crypto.subtle.importKey('raw', Buffer.from(hkdfSync('sha256', Buffer.from(r.key, 'base64'), r.vault, `ds-roster-v2:${r.gen}`, 32)), 'AES-GCM', false, ['encrypt', 'decrypt']), kid: 'roster', vault: r.vault, clear: [], writer: 'by hand' });
async function rosterOf(x, s = x.a) {
  const r = (await ringData(s)).roster, key = rosterAt(r), found = await docAt(x.ks, key);
  const { v, n, members, newest, replaced, due, ...rest } = await openBody(await rosterSeal(r), 'keyring', key, found.version, found.body);
  assert.deepEqual([v, rest], [2, {}]);
  return { n, members, newest, replaced, due, version: found.version };
}
// What somebody with the roster key and write access can do to the roster.
async function editRoster(x, edit) {
  const r = (await ringData(x.a)).roster, { version, ...now } = await rosterOf(x), key = rosterAt(r);
  await putAt(x.ks, key, await sealBody(await rosterSeal(r), 'keyring', key, version + 1, [], { v: 2, ...now, n: now.n + 1, ...edit(now) }), version);
}
// A grant made by hand: by `privateKey` with `from`, to the account of `to` (a Store), under names of the test's choosing.
async function grantBy(x, { by = x.a, to = x.c, collection, kid, raw = b64(bytes(32)), vault, names = {}, data = {}, psk, toPub, fromKeys }) {
  const mine = fromKeys ?? held(by), you = held(to), r = (await ringData(x.a)).roster, key = `grant/${you.account}/${collection}.${kid}`, pub = toPub ?? you.publicKey;
  const secret = psk ?? await grantPsk(new Uint8Array(Buffer.from(r.key, 'base64')), you.account);
  const seal = { key: await mixedKey(await ecdh(mine.privateKey, pub), secret, { purpose: 'grant', account: you.account, collection, kid, from: await pubText(mine.publicKey), to: await pubText(pub), ...names }, 'seal'), kid: 'mix', vault: you.account, clear: [], writer: 'by hand' };
  const version = await versionAt(x.ks, key);
  await putAt(x.ks, key, await sealBody(seal, 'keyring', key, version + 1, [], { v: 2, collection, kid, raw, vault: vault ?? r.vault, ...data }), version);
  return { key, raw, seal };
}

// A, unlocked, and C with an account of her own and no collections. Both v2, in one keyring.
async function two({ collections = BOTH, hers = {} } = {}) {
  const ns = await fresh(), one = phone(), two_ = phone(), a = await tab(ns), c = await tab(ns);
  const A = await on(one, () => setUp2(a, { collections })), C = await on(two_, () => setUp2(c, { collections: hers }));
  return { ns, ks: ns, one, two: two_, a, c, A, C };
}
// A shows a code to the phone `p` of Store `s`, whose person joins. `by` and `q` are the Store and phone of the member who is in.
const show = (x, { by = x.a, q = x.one, kind = 'member' } = {}) => on(q, () => U.startPairing(by, { appUrl: APP, invite: '', kind }));
const ask = (x, link, { s = x.c, p = x.two } = {}) => on(p, () => U.joinPairing(s, link, { label: 'Her phone' }));
const listed = async (x, id, { by = x.a, q = x.one } = {}) => (await on(q, () => U.pendingPairings(by))).find(r => r.id === id);
// What a person who says yes to all that the page shows passes for a member who is listed already.
const confirmed = ({ account, listed, newKey }) => (listed ? { account, collections: listed.map(l => l.name), newKey } : undefined);
async function approve(x, id, { by = x.a, q = x.one, ...more } = {}) {
  const r = await listed(x, id, { by, q });
  assert.ok(r, 'the request is listed');
  return on(q, () => U.approvePairing(by, id, { code: r.code, version: r.version, collections: ['weeks'], again: confirmed(r), everywhere: r.everywhere, ...more }));
}
const finish = (x, { s = x.c, p = x.two, ...more } = {}) => on(p, () => U.finishPairing(s, { collections: WEEKS, ...more }));
async function asked(opts) { const x = await two(opts), shown = await show(x); return { ...x, ...shown, ...await ask(x, shown.link) }; }
async function approved(opts, how) { const x = await asked(opts); await approve(x, x.id, how); return x; }
async function joined(opts, how) { const x = await approved(opts, how); await finish(x); return x; }
const again = async (x, who, collections = WEEKS) => { const s = await tab(x.ns), [p, kit] = who === 'a' ? [x.one, x.A.kit] : who === 'c' ? [x.two, x.C.kit] : [x.three, x.D.kit]; await on(p, () => unlock(s, { collections, ui: typed(kit), account: kit.account })); return s; };
const write = (p, s, id, dinner) => on(p, () => s.docs('weeks').set(`weeks/${id}`, { monday: id, dinner }));
const dinner = async (p, s, id) => (await on(p, () => s.docs('weeks').get(`weeks/${id}`))).data().dinner;
const sorted = o => Object.keys(o).sort();

test('a member pairs with one scan, and both read and write', async () => {
  const x = await two();
  await write(x.one, x.a, 'm1', 'his soup');
  const { link, id } = await show(x);
  assert.equal(readLink(link).kind, 'member');
  const got = await ask(x, link), r = await listed(x, id);
  assert.deepEqual(r, { id, kind: 'member', account: x.C.account, listed: null, newKey: false, everywhere: false, label: 'Her phone', code: got.code, version: 1 });
  await assert.rejects(finish(x), code('no_grant'));
  assert.deepEqual(await approve(x, id), { code: got.code });
  const kid = (await ringData(x.a)).keys.weeks.newest;
  assert.deepEqual(await finish(x), { account: x.C.account, method: 'member', collections: { weeks: [kid] }, missing: [] });
  assert.equal(await dinner(x.two, x.c, 'm1'), 'his soup');
  await write(x.two, x.c, 'm2', 'her curry');
  assert.equal(await dinner(x.one, x.a, 'm2'), 'her curry');
  assert.equal(await dinner(x.one, await again(x, 'a'), 'm2'), 'her curry');
  assert.equal(await dinner(x.two, await again(x, 'c'), 'm1'), 'his soup');
  // The other collection was not given, and nothing of the pairing is left.
  await assert.rejects(again(x, 'c', BOTH), code('no_wrap'));
  assert.deepEqual(Object.keys(await keyring(x.ns)).filter(k => /^pair(ok)?\//.test(k)), []);
  assert.deepEqual([secretsOf(x.one), secretsOf(x.two), stateOf(x.two).length], [0, 0, 0]);
  assert.ok(!Object.keys(await keyring(x.ns)).some(k => /^(wrap|device)\//.test(k)), 'nothing under P-256 alone');
});

test('the forms of the ring, the roster, the request, the answer and a grant', async () => {
  const x = await asked(), s = readLink(x.link, 0).secret, pubA = await pubText(held(x.a).publicKey), pubC = await pubText(held(x.c).publicKey), mix = async (bits, names, clear = []) => ({ key: await mixedKey(bits, s, { account: x.A.account, collection: '_pair', kid: x.id, ...names }, 'seal'), kid: 'mix', vault: x.A.account, clear, writer: '' });
  const request = await docAt(x.ns, `pair/${x.A.account}/${x.id}`), { epk } = request.body.clear;
  const asks = await openBody(await mix(await ecdh(held(x.a).privateKey, await pubOf(epk)), { purpose: 'pair-request', from: epk, to: pubA }, ['epk']), 'keyring', `pair/${x.A.account}/${x.id}`, 1, request.body);
  assert.deepEqual({ ...asks, at: 0 }, { v: 1, kind: 'member', account: x.C.account, pub: pubC, label: 'Her phone', at: 0, epk });
  assert.deepEqual(sorted(stateOf(x.two)[0]), ['account', 'fingerprint', 'floors', 'id', 'kind', 'label', 'member', 'request', 'until', 'version']);
  await approve(x, x.id);
  const data = await ringData(x.a), { roster } = data, { weeks, meals } = data.keys, own = (await docAt(x.ns, `person/${x.A.account}/self`)).body.clear.pub;
  assert.equal(own, pubA);
  assert.deepEqual(sorted(roster), ['gen', 'key', 'shares', 'vault', 'written']);
  assert.equal(Buffer.from(roster.key, 'base64').length, 32);
  assert.equal(roster.gen, await genOf(roster.key));
  assert.deepEqual([roster.vault, roster.written, roster.shares, weeks.shared, meals.shared], [held(x.a).ownVault, true, [], true, undefined]);
  const { version, ...now } = await rosterOf(x);
  assert.deepEqual(now, { n: 2, members: [{ account: x.A.account, pub: pubA, collections: ['weeks'], paired: true }, { account: x.C.account, pub: pubC, collections: ['weeks'], paired: true }], newest: { weeks: weeks.newest }, replaced: null, due: [] });
  const answer = await docAt(x.ns, `pairok/${x.A.account}/${x.id}`);
  const says = await openBody(await mix(await ecdh(held(x.c).privateKey, held(x.a).publicKey), { purpose: 'pair-answer', from: pubA, to: pubC }), 'keyring', `pairok/${x.A.account}/${x.id}`, 1, answer.body);
  assert.deepEqual(says, { v: 1, kind: 'member', roster: { vault: roster.vault, gen: roster.gen, key: roster.key }, n: 2, given: ['weeks'], request: 1 });
  const key = `grant/${x.C.account}/weeks.${weeks.newest}`, grant = await docAt(x.ns, key);
  assert.deepEqual([grant.body.clear, grant.body.sealed.kid], [{}, 'mix']);
  const seal = { key: await mixedKey(await ecdh(held(x.c).privateKey, held(x.a).publicKey), await grantPsk(new Uint8Array(Buffer.from(roster.key, 'base64')), x.C.account), { purpose: 'grant', account: x.C.account, collection: 'weeks', kid: weeks.newest, from: pubA, to: pubC }, 'seal'), kid: 'mix', vault: x.C.account, clear: [], writer: '' };
  assert.deepEqual(await openBody(seal, 'keyring', key, 1, grant.body), { v: 2, collection: 'weeks', kid: weeks.newest, raw: weeks.all[weeks.newest], vault: weeks.vault });
  await finish(x);
  const hers = await ringData(x.c);
  assert.deepEqual([hers.roster, hers.keys], [roster, { weeks }]);
});

test('the store\'s rows plus both main private keys open no grant', async () => {
  const x = await approved(), { keys, roster } = await ringData(x.a), kid = keys.weeks.newest, key = `grant/${x.C.account}/weeks.${kid}`, grant = await docAt(x.ns, key), A = held(x.a), C = held(x.c);
  const open = async (psk, bits) => openBody({ key: await mixedKey(bits, psk, { purpose: 'grant', account: x.C.account, collection: 'weeks', kid, from: await pubText(A.publicKey), to: await pubText(C.publicKey) }, 'seal'), kid: 'mix', vault: x.C.account, clear: [], writer: '' }, 'keyring', key, 1, grant.body);
  const bits = new Uint8Array(await ecdh(A.privateKey, C.publicKey)), rosterKey = new Uint8Array(Buffer.from(roster.key, 'base64'));
  assert.equal((await open(await grantPsk(rosterKey, x.C.account), bits)).raw, keys.weeks.all[kid], 'with the roster key it opens, so the probe is right');
  for (const psk of [new Uint8Array(32), bits, rosterKey, await grantPsk(bits, x.C.account), await grantPsk(new Uint8Array(32), x.C.account), await grantPsk(rosterKey, x.A.account)]) await assert.rejects(open(psk, bits), code('seal_failed'));
  // And the roster key alone, with every public key, opens none either.
  const other = await pairOfKeys();
  for (const pub of [A.publicKey, C.publicKey]) await assert.rejects(open(await grantPsk(rosterKey, x.C.account), await ecdh(other.privateKey, pub)), code('seal_failed'));
});

test('an answer whose tag is not from the fingerprint in the link is refused', async () => {
  const x = await approved(), s = readLink(x.link, 0).secret, { roster } = await ringData(x.a), pubA = await pubText(held(x.a).publicKey), pubC = await pubText(held(x.c).publicKey), other = await pairOfKeys(), key = `pairok/${x.A.account}/${x.id}`, before = await keyring(x.ns);
  const made = async ({ privateKey = held(x.a).privateKey, publicKey = held(x.c).publicKey, names = {}, data = {}, psk = s }) => sealBody({ key: await mixedKey(await ecdh(privateKey, publicKey), psk, { purpose: 'pair-answer', account: x.A.account, collection: '_pair', kid: x.id, from: pubA, to: pubC, ...names }, 'seal'), kid: 'mix', vault: x.A.account, clear: [], writer: '' }, 'keyring', key, 1, [], { v: 1, kind: 'member', roster: { vault: roster.vault, gen: roster.gen, key: roster.key }, n: 2, given: ['weeks'], request: 1, ...data });
  const serving = async (how, fn, more = () => undefined) => { const body = await made(how); return intercepting((url, opts) => isAnswer(url, opts, 'GET') ? reply(200, { key, version: 1, body }) : more(url, opts), fn); };
  const otherPub = await pubText(other.publicKey), bad = { 'a forged key': { privateKey: other.privateKey }, 'a forged key that says so': { privateKey: other.privateKey, names: { from: otherPub } }, 'another to': { names: { to: otherPub } }, 'another id': { names: { kid: b64url(bytes(16)) } }, 'another purpose': { names: { purpose: 'grant' } }, 'no secret': { psk: bytes(32) },
    'another kind': { data: { kind: 'device' } }, 'another request': { data: { request: 2 } }, 'n 0': { data: { n: 0 } }, 'no n': { data: { n: undefined } }, 'no given': { data: { given: undefined } }, 'a given that is no name': { data: { given: [7] } }, 'no roster': { data: { roster: null } }, 'a gen of another key': { data: { roster: { ...roster, gen: b64url(bytes(16)) } } }, 'a key of another gen': { data: { roster: { ...roster, key: b64(bytes(32)) } } }, 'no vault': { data: { roster: { ...roster, vault: '' } } } };
  for (const [why, how] of Object.entries(bad)) await serving(how, () => assert.rejects(finish(x), code('seal_failed'), why));
  // The store serves its own key for A, and an answer that is right for it.
  const person = await docAt(x.ns, `person/${x.A.account}/self`);
  await serving({ privateKey: other.privateKey, names: { from: otherPub } }, () => assert.rejects(finish(x), code('pub_mismatch')),
    (url, opts) => isPerson(url, opts, 'GET') && url.includes(x.A.account) ? reply(200, { ...person, body: { ...person.body, clear: { pub: otherPub } } }) : undefined);
  // An older roster than the answer names, and an answer that names a later one.
  await serving({ data: { n: 3 } }, () => assert.rejects(finish(x), code('rollback')));
  assert.equal((await ringData(x.c)).roster, null);
  assert.deepEqual(await keyring(x.ns), before, 'nothing was written');
  await serving({}, () => finish(x));   // the same by hand, from A's key
});

test('later grants need no scan', async () => {
  const x = await joined();
  await on(x.one, () => x.a.docs('meals').set('meals/1', { dish: 'stew' }));
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] }));
  const c = await again(x, 'c', BOTH);
  assert.equal((await on(x.two, () => c.docs('meals').get('meals/1'))).data().dish, 'stew');
  const kid = await on(x.one, () => U.rotate(x.a, 'weeks'));
  assert.equal(x.a.seals.get('weeks').kid, kid);
  await write(x.one, x.a, 'm3', 'new key');
  assert.equal((await rosterOf(x)).newest.weeks, kid);
  const c2 = await again(x, 'c');
  assert.equal(c2.seals.get('weeks').kid, kid);
  assert.equal(await dinner(x.two, c2, 'm3'), 'new key');
  // And back: she rotates, and he follows. `meals` keeps its key.
  const next = await on(x.two, () => U.rotate(c2, 'weeks')), a2 = await again(x, 'a', BOTH);
  assert.equal(a2.seals.get('weeks').kid, next);
  assert.equal(a2.seals.get('meals').kid, x.a.seals.get('meals').kid);
  await write(x.two, c2, 'm4', 'hers');
  assert.equal(await dinner(x.one, a2, 'm4'), 'hers');
  const list = await on(x.one, () => U.members(x.a)), pub = readLink(x.link, 0).fingerprint;
  assert.deepEqual(list.map(m => [m.account, m.collections, m.paired]), [[x.A.account, ['weeks', 'meals'], true], [x.C.account, ['weeks', 'meals'], true]]);
  assert.equal(list[0].fingerprint, pub);
});

test('a collection that is not shared rotates as before, and no member hears of it', async () => {
  const x = await joined(), before = await rosterOf(x), was = await keyring(x.ns), kid = await on(x.one, () => U.rotate(x.a, 'meals'));
  assert.equal((await ringData(x.a)).keys.meals.newest, kid);
  assert.equal(x.a.seals.get('meals').kid, kid);
  assert.deepEqual(await rosterOf(x), before);
  assert.deepEqual(sorted(await keyring(x.ns)), sorted(was));
});

test('both rotate at once: one newest in the roster, both kids open, and a second unlock writes nothing', async () => {
  const x = await joined(), old = (await rosterOf(x)).newest.weeks;
  let hers = null;
  const his = await intercepting(async (url, opts) => { if (isRoster(url, opts, 'PUT') && !hers) { hers = 'on its way'; hers = await on(x.two, () => U.rotate(x.c, 'weeks')); } }, () => on(x.one, () => U.rotate(x.a, 'weeks')));
  assert.equal(his, hers, 'his call gives the key that won');
  const { newest } = await rosterOf(x);
  assert.equal(newest.weeks, hers);
  assert.equal(x.a.seals.get('weeks').kid, hers);
  await write(x.one, x.a, 'm1', 'after both');
  const c = await again(x, 'c'), a = await again(x, 'a'), [ra, rc] = [await ringData(a), await ringData(c)];
  assert.equal(await dinner(x.two, c, 'm1'), 'after both');
  const kids = sorted(ra.keys.weeks.all);
  assert.equal(kids.length, 3);
  const shared = ({ own: _, ...entry }) => entry;   // `own`: each one notes which of its keys it gave to whom
  assert.deepEqual(shared(ra.keys.weeks), shared(rc.keys.weeks));
  assert.ok(kids.includes(old));
  const before = await keyring(x.ns);
  for (const who of ['a', 'c']) { const s = await again(x, who); assert.equal(s.seals.get('weeks').kid, hers); assert.equal(Object.keys(s.seals.get('weeks').older).length, 2); }
  assert.deepEqual(await keyring(x.ns), before);
});

test('rotate that stops after the grants leaves the old newest in use', async () => {
  const x = await joined(), old = (await rosterOf(x)).newest.weeks, busy = () => reply(503, { error: 'busy' });
  await intercepting((url, opts) => isRoster(url, opts, 'PUT') ? busy() : undefined, () => assert.rejects(on(x.one, () => U.rotate(x.a, 'weeks')), e => e.status === 503));
  assert.equal(x.a.seals.get('weeks').kid, old);
  for (const who of ['a', 'c']) {
    const s = await again(x, who);
    assert.equal(s.seals.get('weeks').kid, old, who);
    assert.equal(Object.keys(s.seals.get('weeks').older).length, 1, 'the new key is there, for reading');
  }
  // The roster lands and the page goes away: the next unlock of each one takes the new key.
  await intercepting(async (url, opts) => { if (isRoster(url, opts, 'PUT')) { assert.ok((await realFetch(url, opts)).ok); return busy(); } }, () => assert.rejects(on(x.one, () => U.rotate(x.a, 'weeks'))));
  const { newest } = await rosterOf(x);
  assert.notEqual(newest.weeks, old);
  assert.equal((await ringData(x.a)).keys.weeks.newest, old, 'the ring comes after the roster');
  for (const who of ['a', 'c']) assert.equal((await again(x, who)).seals.get('weeks').kid, newest.weeks);
  // Grants come before the roster: with none written, nothing is named.
  const seen = [];
  await intercepting((url, opts) => { for (const [n, is] of [['ring', isRing], ['grant', isGrant], ['roster', isRoster]]) if (is(url, opts, 'PUT')) seen.push(n); }, () => on(x.one, () => U.rotate(x.a, 'weeks')));
  assert.deepEqual(seen, ['ring', 'grant', 'roster', 'ring']);
});

test('a roster the store hides is rollback', async () => {
  const x = await joined(), r = (await ringData(x.a)).roster, key = rosterAt(r), old = await docAt(x.ns, key);
  await on(x.one, () => U.rotate(x.a, 'weeks'));
  await again(x, 'c');
  const p = x.two;
  for (const [why, served, where] of [['none', notFound(), phone()], ['an older one, on a phone that saw the newer', reply(200, old), p]]) {
    const s = await tab(x.ns);
    await intercepting((url, opts) => isRoster(url, opts, 'GET') ? served.clone() : undefined, () => assert.rejects(on(where, () => unlock(s, { collections: WEEKS, ui: typed(x.C.kit) })), code('rollback'), why));
    assert.equal(held(s), null);
    assert.equal(s.seals.size, 0);
  }
  await intercepting((url, opts) => isRoster(url, opts, 'GET') ? notFound() : undefined, async () => { for (const call of [() => U.members(x.a), () => U.rotate(x.a, 'weeks'), () => U.share(x.a, x.C.account, { collections: ['meals'] })]) await assert.rejects(on(x.one, call), code('rollback')); });
  // A newest key whose grant the store hides. The new key is not in her ring yet.
  const kid = await on(x.one, () => U.rotate(x.a, 'weeks'));
  const hide = async (url, opts) => { if (!isList(url, 'grant/')) return undefined; const page = await (await realFetch(url, opts)).json(); return reply(200, { ...page, items: page.items.filter(i => !i.key.includes(kid)) }); };
  await intercepting(hide, () => assert.rejects(again(x, 'c'), code('rollback')));
  assert.equal((await again(x, 'c')).seals.get('weeks').kid, kid);
  // A roster that is not sealed under the roster key, or not in the form.
  const now = await docAt(x.ns, key), serve = (body, c) => intercepting((url, opts) => isRoster(url, opts, 'GET') ? reply(200, { ...now, body }) : undefined, () => assert.rejects(again(x, 'c'), code(c)));
  const good = await rosterOf(x), sealed = async (over, seal) => sealBody(seal ?? await rosterSeal(r), 'keyring', key, now.version, [], { v: 2, n: good.n, members: good.members, newest: good.newest, replaced: null, due: [], ...over });
  await serve(await sealed({}, { ...await rosterSeal(r), key: await crypto.subtle.importKey('raw', Buffer.from(r.key, 'base64'), 'AES-GCM', false, ['encrypt', 'decrypt']) }), 'seal_failed');
  for (const over of [{ v: 1 }, { n: 0 }, { n: 1.5 }, { members: {} }, { members: [{ ...good.members[0], paired: 'yes' }] }, { newest: {} }, { newest: [] }, { newest: { weeks: 5 } }, { replaced: undefined }, { replaced: 7 }, { replaced: 'a-gen' }, { replaced: { gen: 'g', account: x.C.account } }, { due: undefined }, { due: ['nothing'] }, { due: 'weeks' }, { members: [good.members[0], { ...good.members[1], waits: 'yes' }] }, { members: [good.members[0]] }, { members: [good.members[0], { ...good.members[1], pub: good.members[0].pub }] }]) await serve(await sealed(over), 'seal_failed');
});

test('a third member pairs with the second', async () => {
  const x = await joined(), d = await tab(x.ns), three = phone(), D = await on(three, () => setUp2(d, { collections: {} })), y = { ...x, d, three, D };
  await write(x.one, x.a, 'm1', 'for all');
  const her = { by: x.c, q: x.two }, { link, id } = await show(y, her);
  await ask(y, link, { s: d, p: three });
  await approve(y, id, her);
  await finish(y, { s: d, p: three });
  assert.equal(await dinner(three, d, 'm1'), 'for all');
  assert.deepEqual((await rosterOf(y)).members.map(m => m.account), [x.A.account, x.C.account, D.account]);
  // D rotates, and both others follow, A too, who has not heard of D before.
  const kid = await on(three, () => U.rotate(d, 'weeks'));
  for (const who of ['a', 'c', 'd']) assert.equal((await again(y, who)).seals.get('weeks').kid, kid, who);
  const before = await keyring(x.ns);
  for (const who of ['a', 'c', 'd']) await again(y, who);
  assert.deepEqual(await keyring(x.ns), before);
});

test('a private collection stays private, by a grant and by the roster', async () => {
  const x = await joined(), was = (await ringData(x.a)).keys.meals, kid = newKid(), vault = was.vault;
  // C holds the roster key and is a member. She lists `meals` for A, with a key of her own as the newest.
  await grantBy(x, { by: x.c, to: x.a, collection: 'meals', kid, vault });
  await editRoster(x, now => ({ members: now.members.map(m => ({ ...m, collections: ['weeks', 'meals'] })), newest: { ...now.newest, meals: kid } }));
  const a = await again(x, 'a', BOTH);
  assert.deepEqual((await ringData(a)).keys.meals, was);
  assert.equal(a.seals.get('meals').kid, was.newest);
  assert.deepEqual(a.seals.get('meals').older, {});
  const next = await on(x.one, () => U.rotate(a, 'meals'));
  assert.equal((await rosterOf(x)).newest.meals, kid, 'his rotate is private');
  assert.equal((await again(x, 'a', BOTH)).seals.get('meals').kid, next);
  // He cannot share it any more under that name, and no key of it leaves.
  const before = await keyring(x.ns);
  await assert.rejects(on(x.one, () => U.share(a, x.C.account, { collections: ['meals'] })), code('conflict'));
  assert.deepEqual(await keyring(x.ns), before);
  // The newest names A's own present key: still private.
  await editRoster(x, now => ({ newest: { ...now.newest, meals: next } }));
  await assert.rejects(on(x.one, () => U.share(a, x.C.account, { collections: ['meals'] })), code('conflict'));
  // Names that are no collection are passed over.
  await editRoster(x, now => ({ members: now.members.map(m => ({ ...m, collections: ['weeks', '_sk', '_roster'] })), newest: { ...now.newest, _sk: 'x', _roster: 'y' } }));
  await again(x, 'a', BOTH);
});

test('a grant that is there for an older key, or from another member, is written over', async () => {
  const x = await asked(), { weeks } = (await ringData(x.a)).keys, kid = weeks.newest, key = `grant/${x.C.account}/weeks.${kid}`, junk = { clear: {}, meta: { ver: 1, parents: [] }, sealed: { v: 1, alg: 'A256GCM', kid: 'mix', iv: 'AAAA', ct: 'AAAA' } };
  await putAt(x.ns, key, junk);
  await approve(x, x.id);
  assert.equal((await keyring(x.ns))[key], 2);
  await finish(x);
  const r = (await ringData(x.a)).roster, old = await pairOfKeys();
  assert.ok(r);
  await grantBy(x, { collection: 'weeks', kid, raw: weeks.all[kid], vault: weeks.vault, toPub: old.publicKey });   // for an older `pub` of hers
  assert.equal((await keyring(x.ns))[key], 3);
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['weeks'] }));
  assert.equal((await keyring(x.ns))[key], 4);
  await editData(x.c, data => ({ ...data, keys: {} }));   // she holds nothing, so she must take the grant
  assert.equal((await again(x, 'c')).seals.get('weeks').kid, kid);
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['weeks'] }));
  assert.equal((await keyring(x.ns))[key], 4, 'one that is right is left alone');
  // One under his own key with other content is not done either.
  for (const over of [{ data: { raw: b64(bytes(32)) } }, { data: { vault: 'other' } }, { data: { v: 1 } }]) {
    await grantBy(x, { collection: 'weeks', kid, raw: weeks.all[kid], vault: weeks.vault, ...over });
    const { [key]: version } = await keyring(x.ns);
    await on(x.one, () => U.share(x.a, x.C.account, { collections: ['weeks'] }));
    assert.equal((await keyring(x.ns))[key], version + 1);
  }
  // A grant that was deleted: over its tombstone.
  const { version } = await docAt(x.ns, key);
  await api('DELETE', `/ns/${x.ns}/docs/keyring/${key}`, undefined, { 'If-Version': String(version) });
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['weeks'] }));
  assert.ok(key in await keyring(x.ns));
});

for (const first of ['the rotate', 'the member']) test(`a member is added while another rotates, and ${first} lands first`, async () => {
  const x = await joined(), d = await tab(x.ns), three = phone(), D = await on(three, () => setUp2(d, { collections: {} })), y = { ...x, d, three, D }, { link, id } = await show(y);
  await ask(y, link, { s: d, p: three });
  const add = () => approve(y, id), turn = () => on(x.two, () => U.rotate(x.c, 'weeks'));
  let done = false, kid;
  const inner = async () => { done = true; const got = await (first === 'the rotate' ? turn() : add()); if (first === 'the rotate') kid = got; };
  const got = await intercepting(async (url, opts) => { if (isRoster(url, opts, 'PUT') && !done) await inner(); }, first === 'the rotate' ? add : turn);
  if (first !== 'the rotate') kid = got;
  const { newest, members } = await rosterOf(y);
  assert.equal(newest.weeks, kid);
  assert.ok(members.some(m => m.account === D.account && m.collections.includes('weeks')));
  await finish(y, { s: d, p: three });
  assert.equal(d.seals.get('weeks').kid, kid);
  for (const who of ['a', 'c', 'd']) assert.equal((await again(y, who)).seals.get('weeks').kid, kid);
});

// Web Locks of its own for a page that is cut, as in pairing.test.mjs: a browser frees the locks of a page that goes away.
const cut = async (n, p, fn) => {
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'navigator'), fetchWas = globalThis.fetch, open = p.idb.indexedDB.open;
  let count = 0, dead = false, die;
  const never = new Promise(() => {}), died = new Promise(done => { die = () => { dead = true; done('cut'); }; });
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { locks: { request: async (name, run) => run() } } });
  p.idb.indexedDB.open = name => {
    if (dead) return {};
    const request = open(name), from = request.result;
    request.result = { ...from, transaction: (store, mode) => {
      if (dead) return { objectStore: () => ({ get: () => ({}), getAll: () => ({}), put: () => ({}), delete: () => ({}), openCursor: () => ({}) }) };
      const tx = from.transaction(store, mode), out = { objectStore: name => tx.objectStore(name) };
      tx.oncomplete = () => { if (dead) return; if (mode === 'readwrite' && ++count === n) die(); else out.oncomplete(); };
      return out;
    } };
    return request;
  };
  try {
    return await on(p, () => {
      globalThis.fetch = async (url, opts = {}) => {
        if (dead) return never;
        const r = await realFetch(url, opts);
        if (!isGet(opts) && !dead && ++count === n) die();
        return dead ? never : r;
      };
      return Promise.race([fn().then(() => 'done'), died]);
    }) === 'cut';
  } finally { dead = true; globalThis.fetch = fetchWas; p.idb.indexedDB.open = open; if (saved) Object.defineProperty(globalThis, 'navigator', saved); else delete globalThis.navigator; }
};
async function works(x, a, c) {
  await write(x.one, a, 'm1', 'his');
  assert.equal(await dinner(x.two, c, 'm1'), 'his');
  await write(x.two, c, 'm2', 'hers');
  assert.equal(await dinner(x.one, a, 'm2'), 'hers');
  const before = await keyring(x.ns);
  await again(x, 'a', BOTH);
  await again(x, 'c');
  assert.deepEqual(await keyring(x.ns), before, 'a second unlock writes nothing');
}

test('a stop after each write of the first approval, then an unlock and a second try, ends in one household', async () => {
  let n = 1;
  for (; ; n++) {
    const x = await asked(), seen = await listed(x, x.id), go = s => U.approvePairing(s, x.id, { code: seen.code, version: seen.version, collections: ['weeks'] });
    if (!await cut(n, x.one, () => go(x.a))) break;
    const { roster } = await ringData(x.a), a = await again(x, 'a', BOTH), after = (await ringData(a)).roster;
    if (n === 1) assert.equal(roster.written, false);
    assert.deepEqual(after, { ...roster, written: true }, `${n}: the unlock keeps the roster key, and finishes the roster`);
    assert.ok((await rosterOf(x, a)).members.some(m => m.account === x.A.account));
    try { assert.deepEqual(await on(x.one, () => go(a)), { code: x.code }); } catch (e) { assert.ok(secretsOf(x.one) === 0 && e.code === 'pair_expired', `${n}: ${e.stack}`); }
    assert.equal(secretsOf(x.one), 0);
    await finish(x);
    assert.equal(Object.keys(await keyring(x.ns)).filter(k => k.startsWith('roster/')).length, 1);
    await works(x, a, x.c);
  }
  assert.ok(n > 7, `the ring, the roster, the ring, the grant, the roster, the answer and the secret: ${n - 1} writes`);
});

test('a stop after each write of the finish, then a second try, ends in a member', async () => {
  let n = 1;
  for (; ; n++) {
    const x = await approved();
    if (!await cut(n, x.two, () => U.finishPairing(x.c, { collections: WEEKS }))) break;
    const c = await again(x, 'c', {});
    try { assert.equal((await finish(x, { s: c })).method, 'member'); } catch (e) { assert.ok(stateOf(x.two).length === 0 && e.code === 'no_request', `${n}: ${e.stack}`); }
    assert.deepEqual([secretsOf(x.two), stateOf(x.two).length], [0, 0]);
    await works(x, x.a, await again(x, 'c'));
  }
  assert.ok(n > 4, `the ring, the secret, both documents and the state: ${n - 1} writes`);
});

test('the first household is written in order: ring, roster, ring, grants, roster, answer', async () => {
  const x = await asked(), seen = [];
  await intercepting((url, opts) => { if (opts.method === 'PUT') seen.push(/keyring\/([a-z]+)\//.exec(url)[1]); }, () => approve(x, x.id));
  assert.deepEqual(seen, ['ring', 'roster', 'ring', 'grant', 'roster', 'pairok']);
});

test('a second device that starts the household at the same moment makes no second one', async () => {
  const x = await asked(), a2 = await again(x, 'a', BOTH), seen = await listed(x, x.id);
  let once = false;
  const slow = intercepting(async (url, opts) => { if (isRing(url, opts, 'PUT') && !once) { once = true; await on(x.one, () => U.approvePairing(a2, x.id, { code: seen.code, version: seen.version, collections: ['meals'] })); } }, () => on(x.one, () => U.approvePairing(x.a, x.id, { code: seen.code, version: seen.version, collections: ['weeks'] })));
  await assert.rejects(slow, code('member_listed'));   // she was new when the person looked, and she is on the roster now
  assert.equal(Object.keys(await keyring(x.ns)).filter(k => k.startsWith('roster/')).length, 1);
  await finish(x, { collections: MEALS });
  assert.deepEqual((await rosterOf(x)).members[1].collections, ['meals']);
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['weeks'] }));
  assert.deepEqual((await rosterOf(x)).members[1].collections.sort(), ['meals', 'weeks']);
});

test('a request of another kind than the code was shown for is not listed, and gets nothing', async () => {
  const x = await two(), pubA = held(x.a).publicKey, before = async () => { const { roster, devices } = await ringData(x.a); return { roster, devices }; }, was = await before();
  for (const [shown, claims] of [['member', 'device'], ['device', 'member']]) {
    const { link, id } = await show(x, { kind: shown }), s = readLink(link).secret, eph = await pairOfKeys(), mine = await pairOfKeys(), epk = await pubText(eph.publicKey), key = `pair/${x.A.account}/${id}`, pub = claims === 'member' ? await pubText(held(x.c).publicKey) : await pubText(mine.publicKey);
    const seal = { key: await mixedKey(await ecdh(eph.privateKey, pubA), s, { purpose: 'pair-request', account: x.A.account, collection: '_pair', kid: id, from: epk, to: await pubText(pubA) }, 'seal'), kid: 'mix', vault: x.A.account, clear: ['epk'], writer: '' };
    const put = (kind, version) => sealBody(seal, 'keyring', key, version + 1, [], { v: 1, kind, device: b64url(bytes(16)), account: x.C.account, pub, label: 'thief', at: Date.now(), epk }).then(body => putAt(x.ns, key, body, version));
    await put(claims, 0);
    assert.equal(await listed(x, id), undefined);
    const { pairCode } = await import('../pairing.js');
    await assert.rejects(on(x.one, () => U.approvePairing(x.a, id, { code: await0, version: 1, collections: ['weeks'] })), code('no_request'));
    await assert.rejects(on(x.one, async () => U.approvePairing(x.a, id, { code: await pairCode(pub), version: 1, collections: ['weeks'] })), code('no_request'));
    assert.deepEqual(await before(), was);
    assert.ok(!Object.keys(await keyring(x.ns)).some(k => k.startsWith('pairok/')));
    // The kind at rest cannot be changed.
    const rows = x.one.idb.db('ds-pair');
    rows.set(id, { ...rows.get(id), kind: claims });
    assert.equal(await listed(x, id), undefined);
    rows.set(id, { ...rows.get(id), kind: shown });
    await put(shown, 1);
    assert.equal((await listed(x, id)).kind, shown, 'the same by hand, with the right kind');
  }
});
const await0 = 'DSD-0000-0000-0000';

test('who cannot join as a member is refused before any write', async () => {
  const x = await two(), { link } = await show(x), empty = phone(), snapshot = p => JSON.stringify([[...p.idb.rows.keys()], secretsOf(p)]);
  const locked = await tab(x.ns), v1 = await tab(x.ns), was = await keyring(x.ns);
  await assert.rejects(ask(x, link, { s: locked, p: empty }), code('locked'));
  await on(empty, () => setUp(v1, { collections: {}, password: PASSWORD, accept: [] }));
  const before = await keyring(x.ns), kept = snapshot(empty);
  await assert.rejects(ask(x, link, { s: v1, p: empty }), e => code('bad_input')(e) && /rekey/.test(e.hint));
  await assert.rejects(ask(x, link, { s: x.a, p: x.one }), code('bad_input'));   // A's own code
  assert.deepEqual(await keyring(x.ns), before);
  assert.equal(snapshot(empty), kept);
  assert.ok(was);
  // C is in the household of D already.
  const d = await tab(x.ns), three = phone();
  await on(three, () => setUp2(d));
  const other = await show(x, { by: d, q: three });
  await ask(x, other.link);
  await approve(x, other.id, { by: d, q: three });
  await finish(x);
  const now = await keyring(x.ns);
  await assert.rejects(ask(x, link), code('conflict'));
  assert.deepEqual(await keyring(x.ns), now);
  // The same household again: a new code works, and changes nothing that is there.
  const more = await show(x, { by: d, q: three });
  await ask(x, more.link);
  await approve(x, more.id, { by: d, q: three, collections: ['meals'] });
  assert.deepEqual(sorted((await finish(x, { collections: BOTH })).collections), ['meals', 'weeks']);
});

test('a member who took another household between the scan and the finish is refused', async () => {
  const x = await approved(), r = { vault: 'v', key: b64(bytes(32)) };
  r.gen = await genOf(r.key);
  await editData(x.c, data => ({ ...data, roster: { ...r, written: true, shares: [] } }));
  const before = await keyring(x.ns);
  await assert.rejects(finish(x), code('conflict'));
  assert.deepEqual(await keyring(x.ns), before);
  await editData(x.c, data => ({ ...data, roster: null }));
  // Another account of this phone cannot finish it.
  const d = await tab(x.ns);
  await on(x.two, () => setUp2(d, { collections: {} }));
  await assert.rejects(finish(x, { s: d }), code('no_request'));
  await assert.rejects(finish(x, { s: await tab(x.ns) }), code('locked'));
  await finish(x);
});

test('the time limits and one use hold for a member', async () => {
  const x = await asked(), three = phone(), d = await tab(x.ns);
  await on(three, () => setUp2(d, { collections: {} }));
  await assert.rejects(ask(x, x.link, { s: d, p: three }), code('pair_expired'));
  assert.deepEqual([secretsOf(three), stateOf(three).length], [0, 0]);
  assert.ok([...three.idb.rows.values()].some(e => e.kind === 'devkey'), 'her phone keeps its device key');
  assert.deepEqual(await ask(x, x.link), { id: x.id, code: x.code }, 'the same phone again');
  await approve(x, x.id);
  await later(20 * 60000, () => finish(x));
  const y = await approved();
  await later(31 * 60000, () => assert.rejects(finish(y), code('pair_expired')));
  assert.equal(stateOf(y.two).length, 0);
  assert.equal((await ringData(y.c)).roster, null);
});

test('approvePairing refuses a member before any write', async () => {
  const x = await asked(), before = await keyring(x.ns), other = await pubText((await pairOfKeys()).publicKey), quiet = async (fn, c, why) => { await assert.rejects(fn(), code(c), why); assert.deepEqual(await keyring(x.ns), before, why); assert.equal((await ringData(x.a)).roster, null); };
  await quiet(() => approve(x, x.id, { collections: undefined }), 'bad_input', 'no collections');
  await quiet(() => approve(x, x.id, { collections: [] }), 'bad_input', 'an empty list');
  await quiet(() => approve(x, x.id, { collections: ['nothing'] }), 'no_keys', 'an unknown collection');
  await quiet(() => approve(x, x.id, { everywhere: true }), 'bad_input', 'everywhere with no group');
  // The store serves another key for her.
  const person = await docAt(x.ns, `person/${x.C.account}/self`), served = r => intercepting((url, opts) => isPerson(url, opts, 'GET') && url.includes(x.C.account) ? r.clone() : undefined, () => approve(x, x.id));
  await quiet(() => served(reply(200, { ...person, body: { ...person.body, clear: { pub: other } } })), 'pub_mismatch', 'another key');
  await quiet(() => served(notFound()), 'pub_mismatch', 'no account');
  await approve(x, x.id);
  await finish(x);
  // The roster lists her with another key: she may have run rekey. The scan, the code and her person copy prove the new one.
  await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, pub: other } : m)) }));
  const next = await show(x), s = readLink(next.link).secret, eph = await pairOfKeys(), epk = await pubText(eph.publicKey), A = held(x.a);
  const request = async (id, secret, account, pub) => { const key = `pair/${x.A.account}/${id}`; await putAt(x.ns, key, await sealBody({ key: await mixedKey(await ecdh(eph.privateKey, A.publicKey), secret, { purpose: 'pair-request', account: x.A.account, collection: '_pair', kid: id, from: epk, to: await pubText(A.publicKey) }, 'seal'), kid: 'mix', vault: x.A.account, clear: ['epk'], writer: '' }, 'keyring', key, 1, [], { v: 1, kind: 'member', account, pub, label: '', at: Date.now(), epk })); };
  await request(next.id, s, x.C.account, await pubText(held(x.c).publicKey));
  await approve(x, next.id);
  assert.equal((await rosterOf(x)).members[1].pub, await pubText(held(x.c).publicKey));
  // A's own account.
  const own = await show(x);
  await request(own.id, readLink(own.link).secret, x.A.account, await pubText(A.publicKey));
  const now = await keyring(x.ns);
  await assert.rejects(approve(x, own.id), code('pub_mismatch'));
  assert.deepEqual(await keyring(x.ns), now);
});

test('an approval of a member whose reply was lost can run again, also when the roster moved since', async () => {
  const x = await asked(), seen = await listed(x, x.id), go = () => on(x.one, () => U.approvePairing(x.a, x.id, { ...seen, collections: ['weeks'] }));
  await intercepting(async (url, opts) => { if (isAnswer(url, opts, 'PUT')) { assert.ok((await realFetch(url, opts)).ok); throw new TypeError('fetch failed'); } }, () => assert.rejects(go()));
  await on(x.one, () => U.rotate(x.a, 'weeks'));
  assert.deepEqual(await go(), { code: x.code });
  await finish(x);
  // An answer under his own key that gives another roster is not this one.
  const z = await asked();
  await approve(z, z.id);
  const { roster } = await ringData(z.a), pubA = await pubText(held(z.a).publicKey), pubC = await pubText(held(z.c).publicKey), next = await show(z), other = b64(bytes(32));
  await ask(z, next.link);
  const bits = await ecdh(held(z.a).privateKey, held(z.c).publicKey), at2 = `pairok/${z.A.account}/${next.id}`;
  await putAt(z.ns, at2, await sealBody({ key: await mixedKey(bits, readLink(next.link).secret, { purpose: 'pair-answer', account: z.A.account, collection: '_pair', kid: next.id, from: pubA, to: pubC }, 'seal'), kid: 'mix', vault: z.A.account, clear: [], writer: '' }, 'keyring', at2, 1, [], { v: 1, kind: 'member', roster: { vault: roster.vault, gen: await genOf(other), key: other }, n: 2, request: 1 }));
  await assert.rejects(approve(z, next.id), code('conflict'));
  // Somebody else's answer is conflict.
  const y = await asked();
  await putAt(y.ns, `pairok/${y.A.account}/${y.id}`, { clear: {}, meta: { ver: 1, parents: [] }, sealed: { v: 1, alg: 'A256GCM', kid: 'mix', iv: 'AAAA', ct: 'AAAA' } });
  await assert.rejects(approve(y, y.id), code('conflict'));
});

test('a member with a collection of her own is told which one is in the way, and nothing is written', async () => {
  for (const hers of [WEEKS, MEALS]) {   // the same name, and another one: alone, one vault names all documents
    const x = await asked(), name = Object.keys(hers)[0];
    await on(x.two, () => U.addCollections(x.c, { collections: hers }));   // after the request: joinPairing refuses an account that has one
    await approve(x, x.id);
    const before = await keyring(x.ns);
    await assert.rejects(finish(x), e => code('conflict')(e) && e.message.includes(name) && e.hint.includes(name));
    assert.deepEqual(await keyring(x.ns), before);
    assert.equal((await ringData(x.c)).roster, null);
    assert.equal(x.c.seals.get(name).vault, held(x.c).ownVault);
  }
});

test('finishPairing refuses a roster that does not list both, and one that is older than the answer', async () => {
  const x = await asked(), first = async () => docAt(x.ns, rosterAt((await ringData(x.a)).roster));
  let old;
  await intercepting(async (url, opts) => { if (isGrant(url, opts, 'PUT') && !old) old = await first(); }, () => approve(x, x.id));
  const before = await keyring(x.ns), r = (await ringData(x.a)).roster, now = await docAt(x.ns, rosterAt(r)), good = await rosterOf(x), other = await pubText((await pairOfKeys()).publicKey);
  const serve = (doc, c, why) => intercepting((url, opts) => isRoster(url, opts, 'GET') ? reply(200, doc) : undefined, () => assert.rejects(finish(x), code(c), why));
  await serve(old, 'rollback', 'the roster from before she was listed');
  const [a, c] = good.members;
  for (const members of [[a], [c], [{ ...a, pub: other }, c], [a, { ...c, pub: other }], [{ ...a, paired: false }, c], [a, { ...c, paired: false }]])
    await serve({ ...now, body: await sealBody(await rosterSeal(r), 'keyring', rosterAt(r), now.version, [], { v: 2, n: good.n, members, newest: good.newest, replaced: null, due: [] }) }, 'pub_mismatch', JSON.stringify(members));
  assert.deepEqual(await keyring(x.ns), before);
  assert.equal((await ringData(x.c)).roster, null);
  assert.equal(x.c.seals.size, 0);
  // A collection that nobody gave stops it too, before the write.
  await assert.rejects(finish(x, { collections: BOTH }), code('no_wrap'));
  assert.deepEqual(await keyring(x.ns), before);
  // A link's floor for the person copy.
  await finish(x);
});

test('a link\'s floor for the account holds for a member', async () => {
  const x = await two(), { link, id } = await show(x), high = makeLink(APP, { ...readLink(link), floors: { person: 9, ring: 1 } });
  await ask(x, high);
  await approve(x, id);
  await assert.rejects(finish(x), code('rollback'));
  assert.equal((await ringData(x.c)).roster, null);
});

test('a grant that was moved to another member, collection or kid does not open', async () => {
  const x = await joined({}, { collections: ['weeks', 'meals'] }), d = await tab(x.ns), D = await on(phone(), () => setUp2(d, { collections: {} })), keys = (await ringData(x.a)).keys, { weeks, meals } = keys;
  assert.ok(D);
  const from = await docAt(x.ns, `grant/${x.C.account}/weeks.${weeks.newest}`), bad = async (key, body) => {
    const version = await versionAt(x.ns, key);
    await putAt(x.ns, key, { ...body, meta: { ...body.meta, ver: version + 1 } }, version);
    await editData(x.c, data => ({ ...data, keys: {} }));
    await assert.rejects(again(x, 'c'), code('seal_failed'), key);
    await on(x.one, () => U.share(x.a, x.C.account, { collections: ['weeks', 'meals'] }));   // writes the right ones again
  };
  await bad(`grant/${x.C.account}/meals.${meals.newest}`, from.body);
  // Sealed by A himself, under the names of another place.
  for (const names of [{ account: D.account }, { collection: 'meals' }, { kid: newKid() }, { purpose: 'pair-answer' }, { from: await pubText(held(d).publicKey) }, { to: await pubText(held(d).publicKey) }]) {
    await grantBy(x, { collection: 'weeks', kid: weeks.newest, raw: weeks.all[weeks.newest], vault: weeks.vault, names });
    await editData(x.c, data => ({ ...data, keys: {} }));
    await assert.rejects(again(x, 'c'), code('seal_failed'), JSON.stringify(names));
  }
  for (const data of [{ collection: 'meals' }, { kid: 'k' }, { v: 1 }, { raw: undefined }, { raw: b64(bytes(31)) }, { raw: '%' }, { vault: 'another' }]) {
    await grantBy(x, { collection: 'weeks', kid: weeks.newest, raw: weeks.all[weeks.newest], vault: weeks.vault, data });
    await editData(x.c, now => ({ ...now, keys: {} }));
    await assert.rejects(again(x, 'c'), code('seal_failed'), JSON.stringify(data));
  }
  await grantBy(x, { collection: 'weeks', kid: weeks.newest, raw: weeks.all[weeks.newest], vault: weeks.vault });
  assert.equal((await again(x, 'c')).seals.get('weeks').kid, weeks.newest, 'the same by hand, with the right names');
});

test('a grant by a roster member who is not paired, or by nobody of the roster, is refused', async () => {
  const x = await joined(), thief = await pairOfKeys(), kid = newKid(), pub = await pubText(thief.publicKey);
  const taken = async () => Object.hasOwn((await ringData(await again(x, 'c'))).keys.weeks.all, kid);   // a kid that is not the newest is skipped (R66)
  await grantBy(x, { fromKeys: thief, collection: 'weeks', kid });
  assert.equal(await taken(), false);
  await editRoster(x, now => ({ members: [...now.members, { account: 'thief', pub, collections: [], paired: false }] }));
  assert.equal(await taken(), false);
  await editRoster(x, now => ({ members: now.members.map(m => ({ ...m, paired: true })) }));
  assert.ok(Object.hasOwn((await ringData(await again(x, 'c'))).keys.weeks.all, kid), 'a paired one is a member');
  // Nobody grants to one who is not paired.
  await editRoster(x, now => ({ members: now.members.map(m => (m.account === 'thief' ? { ...m, paired: false, collections: ['weeks'] } : m)) }));
  await on(x.one, () => U.rotate(x.a, 'weeks'));
  assert.ok(!Object.keys(await keyring(x.ns)).some(k => k.startsWith('grant/thief/')));
  await assert.rejects(on(x.one, () => U.share(x.a, 'thief', { collections: ['meals'] })), code('no_account'));
});

// --- How far a bad grant reaches (R66) ---
const putJunk = async (x, to, tail) => { const key = `grant/${to.account}/${tail}`, version = await versionAt(x.ks, key); await putAt(x.ks, key, { clear: {}, meta: { ver: version + 1, parents: [] }, sealed: { v: 1, alg: 'A256GCM', kid: 'mix', iv: 'AAAA', ct: 'AAAA' } }, version); };
const dropGrant = async (x, to, tail) => { const key = `grant/${to.account}/${tail}`, version = await versionAt(x.ks, key); await api('DELETE', `/ns/${x.ks}/docs/keyring/${key}`, undefined, { 'If-Version': String(version) }); graves.set(`${x.ks}/${key}`, version + 1); };

test('a bad grant of an older key is skipped, and one that is repaired is taken at the next unlock', async () => {
  const x = await joined(), { weeks } = (await ringData(x.a)).keys, kids = [newKid(), newKid(), newKid(), newKid()], [junk, vault, form, gone] = kids;
  await putJunk(x, x.C, `weeks.${junk}`);
  await grantBy(x, { collection: 'weeks', kid: vault, vault: 'another' });
  await grantBy(x, { collection: 'weeks', kid: form, raw: b64(bytes(31)), vault: weeks.vault });
  const good = await grantBy(x, { collection: 'weeks', kid: gone, vault: weeks.vault }), before = await keyring(x.ns);
  const c = await intercepting((url, opts) => isGrant(url, opts, 'GET') && url.includes(gone) ? notFound() : undefined, () => again(x, 'c'));   // deleted after the list
  assert.deepEqual((await ringData(c)).keys.weeks, weeks);
  assert.deepEqual(await keyring(x.ns), before, 'nothing is written');
  await write(x.two, c, 'm1', 'goes on');
  assert.equal(await dinner(x.one, x.a, 'm1'), 'goes on');
  // Her ring lacks a key that the others can have: she gives the collection to nobody. She can still rotate it, for each member has the older keys already.
  await on(x.two, () => U.addCollections(c, { collections: MEALS }));
  const now = async () => { const { [`ring/${x.C.account}/${held(c).v2.gen}`]: _, ...rest } = await keyring(x.ns); return rest; }, was = await now();
  await assert.rejects(on(x.two, () => U.share(c, x.A.account, { collections: ['weeks'] })), e => code('no_keys')(e) && e.message.includes('weeks'));
  assert.deepEqual(await now(), was);
  const kid = await on(x.two, () => U.rotate(c, 'weeks'));
  assert.equal((await again(x, 'a')).seals.get('weeks').kid, kid);
  // Repaired, one by one.
  const raws = {};
  for (const k of [junk, vault, form]) ({ raw: raws[k] } = await grantBy(x, { collection: 'weeks', kid: k, vault: weeks.vault }));
  const { all, newest } = (await ringData(await again(x, 'c'))).keys.weeks;
  assert.deepEqual([newest, all[junk], all[vault], all[form], all[gone]], [kid, raws[junk], raws[vault], raws[form], good.raw]);
  await on(x.two, () => U.share(c, x.A.account, { collections: ['weeks'] }));
});

test('good grants on both sides of a bad one are taken', async () => {
  const x = await joined(), { vault } = (await ringData(x.a)).keys.weeks;
  await grantBy(x, { collection: 'weeks', kid: 'k-0first', vault });
  await putJunk(x, x.C, 'weeks.k-5bad');
  await grantBy(x, { collection: 'weeks', kid: 'k-zlast', vault });
  const { all } = (await ringData(await again(x, 'c'))).keys.weeks;
  assert.deepEqual(['k-0first', 'k-5bad', 'k-zlast'].map(kid => Object.hasOwn(all, kid)), [true, false, true]);
});

test('a member finishes without a bad older key, and not without the newest', async () => {
  const x = await two(), old = x.a.seals.get('weeks').kid, newest = await on(x.one, () => U.rotate(x.a, 'weeks')), { link, id } = await show(x);
  await ask(x, link);
  await approve(x, id);
  const { all, vault } = (await ringData(x.a)).keys.weeks;
  await putJunk(x, x.C, `weeks.${old}`);
  await putJunk(x, x.C, `weeks.${newest}`);
  await assert.rejects(finish(x), code('seal_failed'));
  await dropGrant(x, x.C, `weeks.${newest}`);
  await assert.rejects(finish(x), code('rollback'));
  assert.equal((await ringData(x.c)).roster, null);
  await grantBy(x, { collection: 'weeks', kid: newest, raw: all[newest], vault });
  assert.deepEqual((await finish(x)).collections, { weeks: [newest] });
  await grantBy(x, { collection: 'weeks', kid: old, raw: all[old], vault });
  assert.deepEqual((await ringData(await again(x, 'c'))).keys.weeks.all, all);
  // The newest of this app at a later unlock.
  const next = await on(x.one, () => U.rotate(x.a, 'weeks'));
  await putJunk(x, x.C, `weeks.${next}`);
  await assert.rejects(again(x, 'c'), code('seal_failed'));
  await dropGrant(x, x.C, `weeks.${next}`);
  await assert.rejects(again(x, 'c'), code('rollback'));
});

test('an error that is not about the grant is thrown, and is no skip', async () => {
  const x = await joined(), kid = newKid();
  await grantBy(x, { collection: 'weeks', kid });
  for (const [answer, is] of [[() => reply(503, { error: 'busy' }), e => e.status === 503], [() => reply(401, { error: 'unauthorized' }), e => e.status === 401], [() => { throw new TypeError('fetch failed'); }, e => e.code !== 'seal_failed' && e.code !== 'rollback']])
    await intercepting((url, opts) => isGrant(url, opts, 'GET') && url.includes(kid) ? answer() : undefined, () => assert.rejects(again(x, 'c'), is));
  assert.ok(Object.hasOwn((await ringData(await again(x, 'c'))).keys.weeks.all, kid));
});

test('two keys for one kid: a member who pairs again keeps her own', async () => {
  const x = await joined(), { weeks } = (await ringData(x.a)).keys, kid = weeks.newest, { link, id } = await show(x);
  await ask(x, link);
  await approve(x, id);
  await grantBy(x, { collection: 'weeks', kid, vault: weeks.vault });   // another raw
  await assert.rejects(finish(x), code('seal_failed'));
  assert.equal((await ringData(x.c)).keys.weeks.all[kid], weeks.all[kid]);
});

test('a member gets the older keys of a collection too', async () => {
  const x = await two();
  await write(x.one, x.a, 'm1', 'old key');
  await on(x.one, () => U.rotate(x.a, 'weeks'));
  await write(x.one, x.a, 'm2', 'new key');
  const { link, id } = await show(x);
  await ask(x, link);
  await approve(x, id);
  assert.equal((await finish(x)).collections.weeks.length, 2);
  assert.deepEqual([await dinner(x.two, x.c, 'm1'), await dinner(x.two, x.c, 'm2')], ['old key', 'new key']);
});

test('an account that rekey brought to v2 takes in a member, and her second phone gets the household too', async () => {
  const ns = await fresh(), x = { ns, ks: ns, one: phone(), two: phone(), a: await tab(ns), c: await tab(ns) }, NEW = 'another long one 2026';
  await on(x.one, () => setUp(x.a, { collections: BOTH, password: PASSWORD, accept: [] }));
  await write(x.one, x.a, 'm0', 'from v1');
  x.A = { account: held(x.a).account, ...await on(x.one, () => U.rekey(x.a, { password: PASSWORD, newPassword: NEW, confirmKit: async () => true })) };
  x.C = await on(x.two, () => setUp2(x.c, { collections: {} }));
  const { link, id } = await show(x);
  await ask(x, link);
  await approve(x, id);
  await finish(x);
  assert.equal(await dinner(x.two, x.c, 'm0'), 'from v1');
  const three = phone(), d = await tab(ns), next = await show(x, { by: x.c, q: x.two, kind: 'device' }), got = await on(three, () => U.joinPairing(d, next.link, { label: 'Her tablet' })), r = await listed(x, next.id, { by: x.c, q: x.two });
  assert.deepEqual([r.kind, r.code], ['device', got.code]);
  await on(x.two, () => U.approvePairing(x.c, next.id, { code: r.code, version: r.version }));
  await on(three, () => U.finishPairing(d, { password: PASSWORD, collections: WEEKS }));
  assert.equal(await dinner(three, d, 'm0'), 'from v1');
  const kid = await on(three, () => U.rotate(d, 'weeks'));
  assert.equal((await rosterOf(x)).newest.weeks, kid);
  assert.equal((await again(x, 'c')).seals.get('weeks').kid, kid);
});

test('share and members on v2, and a household whose keys were replaced', async () => {
  const x = await two(), solo = await on(x.one, () => U.members(x.a));
  assert.deepEqual(solo, [{ account: x.A.account, fingerprint: readLink((await show(x)).link).fingerprint, collections: ['weeks', 'meals'], paired: true }]);
  const none = await keyring(x.ns);
  await assert.rejects(on(x.one, () => U.share(x.a, x.C.account, { collections: ['weeks'] })), e => code('no_account')(e) && e.status === 404 && /startPairing/.test(e.hint));
  assert.deepEqual(await keyring(x.ns), none);
  const y = await joined();
  await assert.rejects(on(y.one, () => U.share(y.a, 'nobody', { collections: ['meals'] })), code('no_account'));
  await assert.rejects(on(y.one, () => U.share(y.a, y.C.account, { collections: [] })), code('bad_input'));
  await assert.rejects(on(y.one, () => U.share(y.a, y.C.account, { collections: ['nothing'] })), code('no_keys'));
  const next = await show(y), d = await tab(y.ns), three = phone();
  await on(three, () => setUp2(d, { collections: {} }));
  await ask(y, next.link, { s: d, p: three });
  // Somebody else on the roster replaced it.
  const d3 = { account: 'another member' };
  await editRoster(y, now => ({ members: [...now.members, { account: d3.account, pub: 'her old key', collections: [], paired: true }] }));
  await editRoster(y, () => ({ replaced: { gen: 'another-gen', account: d3.account, pub: 'her old key' } }));
  const before = await keyring(y.ns);
  for (const [name, call] of Object.entries({ share: () => on(y.one, () => U.share(y.a, y.C.account, { collections: ['meals'] })), rotate: () => on(y.one, () => U.rotate(y.a, 'weeks')), approvePairing: () => approve(y, next.id) }))
    await assert.rejects(call(), e => code('pair_needed')(e) && e.status === 409, name);
  assert.deepEqual(await keyring(y.ns), before);
  assert.equal((await again(y, 'c')).seals.get('weeks').kid, (await rosterOf(y)).newest.weeks, 'she still reads and writes');
  await on(y.one, () => U.rotate(y.a, 'meals'));   // his private one goes on
});

test('a new collection of a member is her own until she shares it, and uses the household\'s vault', async () => {
  const x = await joined(), c = await again(x, 'c', {});
  await on(x.two, () => U.addCollections(c, { collections: MEALS }));
  const mine = (await ringData(c)).keys.meals;
  assert.deepEqual([mine.shared, mine.vault], [undefined, (await ringData(x.a)).roster.vault]);
  await again(x, 'c', BOTH);
  // A has `meals` of his own too. He shares his: hers stays, and neither can take the other's name.
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] }));
  const c2 = await again(x, 'c', BOTH);
  assert.equal(c2.seals.get('meals').kid, mine.newest);
  await assert.rejects(on(x.two, () => U.share(c2, x.A.account, { collections: ['meals'] })), code('conflict'));
  // addCollections takes a grant that came since, and makes no key.
  const y = await joined(), c3 = await again(y, 'c', {});
  await on(y.one, () => U.share(y.a, y.C.account, { collections: ['meals'] }));
  assert.deepEqual(await on(y.two, () => U.addCollections(c3, { collections: MEALS })), { added: [], ownKeys: [] });
  assert.equal(c3.seals.get('meals').kid, y.a.seals.get('meals').kid);
});

// What unlock itself gives, on a new tab.
const unlocked = async (x, who, collections) => { const s = await tab(x.ns), [p, kit] = who === 'a' ? [x.one, x.A.kit] : [x.two, x.C.kit]; return on(p, () => unlock(s, { collections, ui: typed(kit), account: kit.account })); };

test('two members with one name under two keys are told so', async () => {
  const x = await two({ collections: WEEKS });
  assert.ok(!('ownKeys' in await unlocked(x, 'a', WEEKS)), 'in no household there is nothing to tell');
  await intercepting(() => assert.fail('no request is needed'), async () => assert.deepEqual(await on(x.one, () => U.addCollections(x.a, { collections: WEEKS })), { added: [] }));
  const { link, id } = await show(x);
  await ask(x, link);
  await approve(x, id);
  await finish(x);
  // Both start `meals`, each before the other shares it.
  for (const [p, s] of [[x.one, x.a], [x.two, x.c]]) assert.deepEqual(await on(p, () => U.addCollections(s, { collections: MEALS })), { added: ['meals'], ownKeys: [] });
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] }));
  const hers = (await ringData(x.c)).keys.meals, before = await keyring(x.ns);
  assert.deepEqual((await unlocked(x, 'c', WEEKS)).ownKeys, ['meals'], 'also when the page did not ask for it');
  assert.deepEqual((await unlocked(x, 'c', BOTH)).ownKeys, ['meals']);
  assert.deepEqual((await unlocked(x, 'a', BOTH)).ownKeys, []);
  const c = await again(x, 'c', BOTH);   // addCollections of names that the Store holds gives what its last unlock or change found, with no request
  for (const collections of [{}, MEALS]) assert.deepEqual(await on(x.two, () => U.addCollections(c, { collections })), { added: [], ownKeys: ['meals'] });
  assert.deepEqual((await ringData(x.c)).keys.meals, hers);
  assert.deepEqual(await keyring(x.ns), before);
});

test('addCollections of names that the Store holds needs no request in a household', async () => {
  const x = await joined(), offline = fn => intercepting(() => assert.fail('no request is needed'), fn);
  const none = (p, s, collections) => offline(() => on(p, () => U.addCollections(s, { collections })));
  assert.deepEqual(await none(x.two, x.c, WEEKS), { added: [], ownKeys: [] }, 'after the finish');
  assert.deepEqual(await none(x.one, x.a, BOTH), { added: [], ownKeys: [] }, 'after the approval');
  assert.deepEqual(await none(x.two, await again(x, 'c'), {}), { added: [], ownKeys: [] }, 'after an unlock');
  await on(x.one, () => U.rotate(x.a, 'weeks'));
  assert.deepEqual(await none(x.one, x.a, BOTH), { added: [], ownKeys: [] }, 'after a rotate');
});

test('addCollections makes no key for a name that the household has already', async () => {
  const x = await joined(), d = await tab(x.ns), three = phone(), y = { ...x, d, three, D: await on(three, () => setUp2(d, { collections: {} })) }, { link, id } = await show(y);
  await ask(y, link, { s: d, p: three });
  await approve(y, id, { collections: ['meals'] });   // A and D have it, and C does not
  const before = await keyring(x.ns);
  for (const more of [{ collections: MEALS }, { collections: MEALS, start: true }, { collections: { notes: {}, ...MEALS } }])
    await assert.rejects(on(x.two, () => U.addCollections(x.c, more)), e => code('no_grant')(e) && e.status === 404 && e.message.includes('meals') && /share/.test(e.hint));
  assert.deepEqual(await keyring(x.ns), before);
  assert.deepEqual(Object.keys((await ringData(x.c)).keys), ['weeks']);
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] }));
  assert.deepEqual(await on(x.two, () => U.addCollections(x.c, { collections: MEALS })), { added: [], ownKeys: [] });
  assert.equal(x.c.seals.get('meals').kid, x.a.seals.get('meals').kid);
});

test('a rotate that meets the first share of its collection makes a new key', async () => {
  const x = await joined(), a2 = await again(x, 'a', BOTH), old = x.a.seals.get('meals').kid;
  let puts = 0, got, arrived, done;
  const second = new Promise(r => { arrived = r; }), first = new Promise(r => { done = r; });
  await intercepting(async (url, opts) => {   // the share's roster lands while the rotate is on its way with its own
    if (!isRoster(url, opts, 'PUT')) return undefined;
    puts++;
    if (puts === 1) { got = U.rotate(a2, 'meals'); await second; const r = await realFetch(url, opts); done(); return r; }
    if (puts === 2) { arrived(); await first; }
    return undefined;
  }, () => on(x.one, async () => { await U.share(x.a, x.C.account, { collections: ['meals'] }); got = await got; }));
  assert.ok(puts >= 2, 'they met');
  assert.notEqual(got, old);
  assert.equal((await rosterOf(x)).newest.meals, got);
  assert.equal(a2.seals.get('meals').kid, got);
  assert.equal((await again(x, 'c', BOTH)).seals.get('meals').kid, got);
});

test('an account with a collection of its own is told so at the scan, and nothing is written or kept', async () => {
  const x = await two({ hers: MEALS }), { link, id } = await show(x), before = await keyring(x.ns);
  await assert.rejects(ask(x, link), e => code('conflict')(e) && e.message.includes('meals') && e.hint.includes('meals'));
  assert.deepEqual(await keyring(x.ns), before);
  assert.deepEqual([secretsOf(x.two), stateOf(x.two).length], [0, 0]);
  // The code is not used up: another account can still scan it.
  const d = await tab(x.ns), three = phone();
  await on(three, () => setUp2(d, { collections: {} }));
  await ask(x, link, { s: d, p: three });
  await approve(x, id);
  await finish(x, { s: d, p: three });
  // One who is in the household already, and has a new collection of her own there, can scan again.
  await on(three, () => U.addCollections(d, { collections: MEALS }));
  const more = await show(x);
  await ask(x, more.link, { s: d, p: three });
});

// --- rekey in a household (spec §8): A replaces his keys, and C and D pair again. `r1` is the roster before, as A's ring held it. ---
const finishing = () => __test.finishing;
async function rosterIn(x, r) {
  const key = rosterAt(r), found = await docAt(x.ks, key), { v, ...now } = await openBody(await rosterSeal(r), 'keyring', key, found.version, found.body);
  return { ...now, version: found.version };
}
// What a thief with K1 and a grant that still writes can do to a roster.
async function editRosterIn(x, r, edit) { const { version, ...now } = await rosterIn(x, r), key = rosterAt(r); await putAt(x.ks, key, await sealBody(await rosterSeal(r), 'keyring', key, version + 1, [], { v: 2, ...now, n: now.n + 1, ...edit(now) }), version); }
const person = { a: x => [x.one, x.a, x.A], c: x => [x.two, x.c, x.C], d: x => [x.three, x.d, x.D] };
// The same password, so that `again` works on. What a run left to do in the background is waited for.
async function replace(x, { who = 'a', s, confirmKit = async () => true } = {}) {
  const [p, store, P] = person[who](x), out = await on(p, async () => { const r = await U.rekey(s ?? store, { password: PASSWORD, newPassword: PASSWORD, confirmKit }); await finishing(); return r; });
  if (out.inForce === 'new') P.kit = out.kit;
  return out;
}
const open2 = async (x, who, collections = WEEKS) => { const s = await again(x, who, collections); await on(person[who](x)[0], finishing); return s; };
// `s` on phone `p` scans a code of `by` and finishes.
async function pairAgain(x, { s = x.c, p = x.two, by = x.a, q = x.one, collections, ...more } = {}) {
  const { link, id } = await show(x, { by, q });
  await ask(x, link, { s, p });
  await approve(x, id, { by, q, collections });
  const got = await finish(x, { s, p, ...more });
  await on(p, finishing);
  return got;
}
async function three(opts) {
  const x = await joined(opts);
  x.d = await tab(x.ns); x.three = phone(); x.D = await on(x.three, () => setUp2(x.d, { collections: {} }));
  const { link, id } = await show(x);
  await ask(x, link, { s: x.d, p: x.three });
  await approve(x, id);
  await finish(x, { s: x.d, p: x.three });
  return x;
}
async function replaced(opts, make = joined) { const x = await make(opts); await write(x.one, x.a, 'm1', 'before'); const before = await ringData(x.a); x.r1 = before.roster; x.old = { ...held(x.a) }; x.before = before; assert.equal((await replace(x)).inForce, 'new'); return x; }
const reads = async (x, who, s, dinners) => { for (const [id, d] of Object.entries(dinners)) assert.equal(await dinner(person[who](x)[0], s, id), d, `${who} reads ${id}`); };
const kidOf = async (x, id) => (await docAt2(x.ns, id)).body.sealed.kid, docAt2 = (ns, id) => api('GET', `/ns/${ns}/docs/weeks/weeks/${id}`);
const status = (x, s = x.a, p = x.one) => on(p, () => U.rekeyStatus(s));

test('after A\'s rekey C reads and writes shared documents, and A reads them; his private collection has a new key at once', async () => {
  const x = await replaced(), now = await ringData(x.a), { r1, before } = x, pubA = await pubText(held(x.a).publicKey), pubC = await pubText(held(x.c).publicKey), oldPub = await pubText(x.old.publicKey);
  assert.equal(now.keys.weeks.newest, before.keys.weeks.newest);
  assert.notEqual(now.keys.meals.newest, before.keys.meals.newest);
  assert.deepEqual([now.keys.weeks.shared, now.keys.meals.shared], [true, undefined]);
  assert.deepEqual(sorted(now.roster), ['gen', 'key', 'shares', 'vault', 'written']);
  assert.equal(now.roster.written, true);
  assert.notEqual(now.roster.key, r1.key);
  assert.equal(now.roster.vault, r1.vault);
  const { version, ...two } = await rosterOf(x);
  assert.deepEqual(two, { n: 1, members: [{ account: x.A.account, pub: pubA, collections: ['weeks'], paired: true }, { account: x.C.account, pub: pubC, collections: ['weeks'], paired: false }], newest: { weeks: before.keys.weeks.newest }, replaced: null, due: ['weeks'] });
  const one = await rosterIn(x, r1);
  assert.deepEqual(one.replaced, { gen: now.roster.gen, account: x.A.account, pub: oldPub });
  assert.deepEqual(await status(x), { left: 0, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [x.C.account], oldKeys: ['weeks'] });
  const c = await open2(x, 'c');
  await reads(x, 'c', c, { m1: 'before' });
  await write(x.two, c, 'm2', 'hers');
  await write(x.one, x.a, 'm3', 'his');
  await reads(x, 'a', x.a, { m2: 'hers' });
  await reads(x, 'a', await open2(x, 'a'), { m1: 'before', m2: 'hers' });
  await reads(x, 'c', c, { m3: 'his' });
  const all = await keyring(x.ns);
  await open2(x, 'a', BOTH); await open2(x, 'c');
  assert.deepEqual(await keyring(x.ns), all, 'a second unlock writes nothing');
});

test('C is told pair_needed, and rotate, share and pairing are refused with it, also when a thief takes the mark away', async () => {
  const x = await replaced(), s = await tab(x.ns), result = await on(x.two, () => unlock(s, { collections: WEEKS, ui: typed(x.C.kit), account: x.C.account }));
  assert.deepEqual(result, { account: x.C.account, method: 'approved', ownKeys: [], notice: 'pair_needed' });
  assert.deepEqual((await ringData(s)).roster.replaced, (await rosterIn(x, x.r1)).replaced);
  await on(x.two, () => U.addCollections(s, { collections: MEALS }));
  await on(x.two, () => U.rotate(s, 'meals'));
  const d = await tab(x.ns), third = phone();
  await on(third, () => setUp2(d, { collections: {} }));
  const refused = async why => {
    const { link, id } = await show(x, { by: s, q: x.two });
    await ask(x, link, { s: d, p: third });
    const before = await keyring(x.ns);
    for (const call of [() => on(x.two, () => U.rotate(s, 'weeks')), () => on(x.two, () => U.share(s, x.A.account, { collections: ['meals'] })), () => approve(x, id, { by: s, q: x.two })]) await assert.rejects(call(), code('pair_needed'), why);
    assert.deepEqual(await keyring(x.ns), before, why);
  };
  await refused('marked');
  await editRosterIn(x, x.r1, () => ({ replaced: null }));
  await refused('the mark is gone from the roster');
  assert.equal((await on(x.two, async () => unlock(await tab(x.ns), { collections: WEEKS, ui: typed(x.C.kit) }))).notice, 'pair_needed');
  assert.ok(!('notice' in await on(x.one, async () => unlock(await tab(x.ns), { collections: WEEKS, ui: typed(x.A.kit) }))));
});

test('R71.2: A rotated and C has not unlocked since: she reads everything after his rekey, and seals under the key that all have', async () => {
  const x = await joined(), first = x.a.seals.get('weeks').kid;
  await write(x.one, x.a, 'm1', 'first');
  const kid = await on(x.one, () => U.rotate(x.a, 'weeks'));
  x.r1 = (await ringData(x.a)).roster; x.old = { ...held(x.a) };
  await replace(x);
  assert.equal(await kidOf(x, 'm1'), kid, 'step 8 sealed it again');
  for (let i = 0; i < 2; i++) {
    const c = await open2(x, 'c');
    await reads(x, 'c', c, { m1: 'first' });
    const { newest, all } = (await ringData(c)).keys.weeks;
    assert.deepEqual([newest, kid in all, c.seals.get('weeks').kid], [first, true, first], 'an older key, now and later');
    await write(x.two, c, `n${i}`, 'hers');
    await reads(x, 'a', x.a, { [`n${i}`]: 'hers' });
  }
  // A key that the thief plants as A opens documents, and seals none. Under a new name it gives nothing.
  const made = newKid(), name = newKid();
  const by = async (collection, k) => { const secret = await grantPsk(new Uint8Array(Buffer.from(x.r1.key, 'base64')), x.C.account), to = await pubText(held(x.c).publicKey), key = `grant/${x.C.account}/${collection}.${k}`;
    const seal = { key: await mixedKey(await ecdh(x.old.privateKey, held(x.c).publicKey), secret, { purpose: 'grant', account: x.C.account, collection, kid: k, from: await pubText(x.old.publicKey), to }, 'seal'), kid: 'mix', vault: x.C.account, clear: [], writer: '' };
    await putAt(x.ns, key, await sealBody(seal, 'keyring', key, 1, [], { v: 2, collection, kid: k, raw: b64(bytes(32)), vault: x.r1.vault })); };
  await by('weeks', made); await by('meals', name);
  await editRosterIn(x, x.r1, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, collections: ['weeks', 'meals'] } : m)), newest: { weeks: made, meals: name } }));
  const { keys } = await ringData(await open2(x, 'c'));
  assert.deepEqual([keys.weeks.newest, made in keys.weeks.all, keys.meals], [first, true, undefined]);
});

test('the last pairing changes every shared key, and old documents are sealed again; the second is paired by the first', async () => {
  const x = await replaced({}, three), first = x.a.seals.get('weeks').kid, c = await open2(x, 'c'), d = await open2(x, 'd');
  assert.deepEqual((await status(x)).waitingFor, [x.C.account, x.D.account]);
  await assert.rejects(on(x.one, () => U.rotate(x.a, 'weeks')), code('pair_needed'));
  await assert.rejects(on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] })), code('pair_needed'));
  assert.deepEqual(await pairAgain(x, { s: c }), { account: x.C.account, method: 'member', collections: { weeks: [first] }, missing: [] });
  assert.equal((await ringData(c)).roster.gen, (await ringData(x.a)).roster.gen);
  assert.deepEqual((await status(x)).waitingFor, [x.D.account]);
  await assert.rejects(on(x.one, () => U.rotate(x.a, 'weeks')), code('pair_needed'));
  await write(x.three, d, 'm2', 'from the last one');
  await reads(x, 'c', c, { m1: 'before', m2: 'from the last one' });
  await pairAgain(x, { s: d, p: x.three, by: c, q: x.two });
  const r2 = await rosterOf(x);
  assert.notEqual(r2.newest.weeks, first);
  assert.deepEqual([r2.due, r2.members.map(m => [m.paired, m.waits])], [[], [[true, undefined], [true, undefined], [true, undefined]]]);
  assert.equal(d.seals.get('weeks').kid, r2.newest.weeks, 'the phone that finished last made it');
  const a = await open2(x, 'a', BOTH), c2 = await open2(x, 'c');
  assert.deepEqual([a.seals.get('weeks').kid, c2.seals.get('weeks').kid], [r2.newest.weeks, r2.newest.weeks]);
  for (const id of ['m1', 'm2']) assert.equal(await kidOf(x, id), r2.newest.weeks);
  assert.deepEqual(await status(x, a), { left: 0, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: [] });
  for (const [who, s] of [['a', a], ['c', c2], ['d', d]]) await reads(x, who, s, { m1: 'before', m2: 'from the last one' });
  await on(x.one, () => U.rotate(a, 'weeks'));
  await on(x.one, () => U.share(a, x.C.account, { collections: ['meals'] }));
  await open2(x, 'c', BOTH);
  assert.ok(!('notice' in await on(x.two, async () => unlock(await tab(x.ns), { collections: BOTH, ui: typed(x.C.kit) }))));
  // Nothing is left that opens under the old roster only.
  const grants = Object.keys(await keyring(x.ns)).filter(k => k.startsWith(`grant/${x.A.account}/`));
  assert.ok(grants.every(k => k in a || Object.hasOwn((held(a).raws.weeks), k.split('.').at(-1))));
});

test('R71.5: the shared keys change after the finish and not at the approval, and a stop in between is mended by the next unlock', async () => {
  const x = await replaced(), first = x.a.seals.get('weeks').kid, c = await open2(x, 'c');
  const { link, id } = await show(x);
  await ask(x, link, { s: c });
  await approve(x, id, { collections: undefined });
  const [, hers] = (await rosterOf(x)).members;
  assert.deepEqual([hers.paired, hers.waits], [true, true]);
  const a = await open2(x, 'a', BOTH);
  assert.equal(a.seals.get('weeks').kid, first, 'she has not finished');
  assert.deepEqual((await status(x, a)).waitingFor, [x.C.account]);
  await assert.rejects(on(x.one, () => U.rotate(a, 'weeks')), code('pair_needed'));
  await write(x.one, a, 'm2', 'meanwhile');
  await reads(x, 'c', await open2(x, 'c'), { m1: 'before', m2: 'meanwhile' });
  await later(40 * 60000, () => assert.rejects(finish(x, { s: c }), code('pair_expired')));
  await reads(x, 'c', await open2(x, 'c'), { m1: 'before', m2: 'meanwhile' });
  // Again. The ring lands, and the page goes away before the roster. The approval can write the roster too: only what comes after its answer stops.
  let answered = false;
  await intercepting((url, opts) => { answered ||= isAnswer(url, opts, 'PUT'); return answered && isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined; }, () => pairAgain(x, { s: c }));
  assert.equal((await rosterOf(x)).members[1].waits, true);
  assert.equal((await ringData(c)).roster.gen, (await ringData(a)).roster.gen);
  const c2 = await open2(x, 'c'), r2 = await rosterOf(x);
  assert.deepEqual([r2.members[1].waits, r2.due], [undefined, []]);
  assert.notEqual(r2.newest.weeks, first);
  assert.equal((await open2(x, 'c')).seals.get('weeks').kid, r2.newest.weeks);
  await reads(x, 'c', c2, { m1: 'before', m2: 'meanwhile' });
  await reads(x, 'a', await open2(x, 'a'), { m1: 'before', m2: 'meanwhile' });
});

test('R71.1: a private collection with a mark that no roster names gets a new key and loses the mark', async () => {
  const x = await joined();
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), () => assert.rejects(on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] }))));
  const old = (await ringData(x.a)).keys.meals;
  assert.equal(old.shared, true);
  await replace(x);
  const { meals, weeks } = (await ringData(x.a)).keys;
  assert.ok(!(meals.newest in old.all) && old.newest in meals.all);
  assert.deepEqual([meals.shared, weeks.shared], [undefined, true]);
  // A share that finishes while the kit is shown is seen before the commit.
  const y = await joined();
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), () => assert.rejects(on(y.one, () => U.share(y.a, y.C.account, { collections: ['meals'] }))));
  const a2 = await again(y, 'a', BOTH), out = await replace(y, { confirmKit: async () => { await on(y.one, () => U.share(a2, y.C.account, { collections: ['meals'] })); return true; } });
  assert.deepEqual([out.inForce, out.reason?.code], ['old', 'conflict']);
});

test('R71.3: a false key that a thief gave C does not stop her finish: the true one takes its place', async () => {
  const x = await joined(), kid = await on(x.one, () => U.rotate(x.a, 'weeks')), planted = await grantBy(x, { collection: 'weeks', kid });   // by A's main key and K1, over a grant that she has not taken
  const c = await again(x, 'c');
  assert.equal((await ringData(c)).keys.weeks.all[kid], planted.raw);
  await replace(x);
  const mine = (await ringData(x.a)).keys.weeks.all[kid];
  await pairAgain(x, { s: c });
  assert.equal((await ringData(c)).keys.weeks.all[kid], mine);
  await write(x.one, await open2(x, 'a'), 'm1', 'his');
  await reads(x, 'c', await open2(x, 'c'), { m1: 'his' });
});

test('R71.4: a collection that A does not hold stops nobody: C keeps her key, and D is told what is missing', async () => {
  const x = await three({ collections: WEEKS });
  await on(x.two, () => U.addCollections(x.c, { collections: MEALS }));
  await on(x.two, () => U.share(x.c, x.D.account, { collections: ['meals'] }));
  const c = await again(x, 'c', BOTH), kid = c.seals.get('meals').kid;
  await on(x.two, () => c.docs('meals').set('meals/1', { d: 'hers' }));
  await replace(x);
  // A thief lists one that nobody holds.
  await editRoster(x, now => ({ members: now.members.map(m => ({ ...m, collections: [...m.collections, 'ghost'].filter(n => m.account !== x.A.account || n !== 'ghost') })), newest: { ...now.newest, ghost: newKid() }, due: [...now.due, 'ghost'] }));
  assert.deepEqual((await rosterOf(x)).members.map(m => m.collections), [['weeks'], ['weeks', 'meals', 'ghost'], ['weeks', 'meals', 'ghost']]);
  // D has not unlocked since C shared. The grant under K1 is still there, and she takes it before she goes over.
  const got = await pairAgain(x, { s: x.d, p: x.three });
  assert.deepEqual([sorted(got.collections), got.missing], [['meals', 'weeks'], ['ghost']]);
  assert.ok(kid in (await ringData(x.d)).keys.meals.all);
  assert.deepEqual((await rosterOf(x)).members[2].collections, ['weeks', 'meals']);
  const d = await open2(x, 'd', BOTH);
  assert.deepEqual((await on(x.three, () => d.docs('meals').get('meals/1'))).data(), { d: 'hers' });
  const hers = await pairAgain(x, { s: c, by: d, q: x.three });
  assert.deepEqual(hers.missing, ['ghost']);
  const r2 = await rosterOf(x);
  assert.deepEqual(r2.due, ['ghost'], 'nobody can change that one, and nothing waits for it');
  assert.ok(r2.newest.meals !== kid && r2.newest.weeks);
  for (const [who, s] of [['c', await open2(x, 'c', BOTH)], ['d', await open2(x, 'd', BOTH)]]) assert.deepEqual((await on(person[who](x)[0], () => s.docs('meals').get('meals/1'))).data(), { d: 'hers' });
  assert.deepEqual((await status(x)).waitingFor, []);
});

test('R71.4: a collection that the member lacks for good leaves her own listing, also when the page asks for it', async () => {
  const x = await replaced(), c = await open2(x, 'c');
  await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, collections: [...m.collections, 'meals'] } : m)), newest: { ...now.newest, meals: newKid() } }));
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), async () => {
    await assert.rejects(pairAgain(x, { s: c }), e => e.status === 503);   // the approval needs the roster too
  });
  const got = await pairAgain(x, { s: c, collections: undefined });
  assert.deepEqual(got.missing, ['meals']);
  const y = await replaced(), c2 = await open2(y, 'c');
  await editRoster(y, now => ({ members: now.members.map(m => (m.account === y.C.account ? { ...m, collections: [...m.collections, 'meals'] } : m)), newest: { ...now.newest, meals: newKid() } }));
  const { link, id } = await show(y);
  await ask(y, link, { s: c2 }); await approve(y, id);
  const out = await intercepting((url, opts) => (isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), () => finish(y, { s: c2, collections: BOTH }));
  assert.deepEqual(out.missing, ['meals']);
  assert.ok(c2.seals.has('weeks') && !c2.seals.has('meals'));
  await open2(y, 'c');
  assert.deepEqual((await rosterOf(y)).members[1].collections, ['weeks']);
  // One that A gave every key of is strict: a store that hides it is told.
  const z = await replaced(), c3 = await open2(z, 'c'), s = await show(z), kid = z.a.seals.get('weeks').kid;
  await ask(z, s.link, { s: c3 }); await approve(z, s.id);
  await editData(c3, data => { delete data.keys.weeks; return data; });
  await intercepting(async (url, opts) => { if (!isList(url, 'grant/')) return undefined; const page = await (await realFetch(url, opts)).json(); return reply(200, { ...page, items: page.items.filter(i => !i.key.includes(kid)) }); }, () => assert.rejects(finish(z, { s: c3 }), code('rollback')));
  await finish(z, { s: c3 });
});

test('R71.6: another tab of A rotates while the kit is shown: the move takes the key from the old ring', async () => {
  const x = await joined(), a2 = await again(x, 'a', BOTH);
  await write(x.one, x.a, 'm1', 'before');
  const r1 = (await ringData(x.a)).roster;
  let kid;
  const out = await replace(x, { confirmKit: async () => { kid = await on(x.one, () => U.rotate(a2, 'weeks')); await write(x.one, a2, 'm2', 'on the other tab'); return true; } });
  assert.equal(out.inForce, 'new');
  assert.equal((await rosterOf(x)).newest.weeks, kid);
  assert.equal((await rosterIn(x, r1)).replaced.gen, (await ringData(x.a)).roster.gen);
  assert.equal(x.a.seals.get('weeks').kid, kid);
  await reads(x, 'a', x.a, { m1: 'before', m2: 'on the other tab' });
  await reads(x, 'c', await open2(x, 'c'), { m1: 'before', m2: 'on the other tab' });
});

test('a grant that arrives after step 1 is collected, and the grants under the old roster are deleted', async () => {
  const x = await joined();
  await write(x.one, x.a, 'm1', 'before');
  let kid;
  const out = await replace(x, { confirmKit: async () => { kid = await on(x.two, () => U.rotate(x.c, 'weeks')); await write(x.two, x.c, 'm2', 'hers'); await putJunk(x, x.A, `weeks.${newKid()}`); return true; } });
  assert.equal(out.inForce, 'new');
  assert.equal(x.a.seals.get('weeks').kid, kid);
  await reads(x, 'a', x.a, { m1: 'before', m2: 'hers' });
  const live = await keyring(x.ns);
  assert.ok(!Object.keys(live).some(k => k.startsWith(`grant/${x.A.account}/`)));
  assert.equal(Object.keys(live).filter(k => k.startsWith('roster/')).length, 2, 'the others use the old one');
  assert.ok(Object.keys(live).some(k => k.startsWith(`grant/${x.C.account}/`)));
  assert.equal(Object.keys(live).filter(k => k.startsWith(`ring/${x.A.account}/`)).length, 1, 'the old ring is gone');
  await pairAgain(x);
  await reads(x, 'c', x.c, { m1: 'before', m2: 'hers' });
});

test('J5: a member who comes in on another tab while the kit is shown stops the commit', async () => {
  const x = await asked(), a2 = await again(x, 'a', BOTH);
  const out = await replace(x, { confirmKit: async () => { await approve(x, x.id, { by: a2 }); await finish(x); return true; } });
  assert.deepEqual([out.inForce, out.reason?.code, out.reason?.status], ['old', 'conflict', 409]);
  assert.match(out.reason.hint, /rekey/);
  const a = await again(x, 'a', BOTH);
  await works(x, a, x.c);
  x.a = a;
  assert.equal((await replace(x)).inForce, 'new');
  assert.equal((await rosterOf(x)).members.length, 2);
  // The other side: C finishes on a second tab while her own rekey waits.
  const y = await approved(), c2 = await again(y, 'c', {});
  const hers = await replace(y, { who: 'c', confirmKit: async () => { await finish(y, { s: c2 }); return true; } });
  assert.deepEqual([hers.inForce, hers.reason?.code], ['old', 'conflict']);
  await works(y, y.a, await again(y, 'c'));
  // A share of one more collection changes the set too.
  const z = await joined();
  const a3 = await again(z, 'a', BOTH), third = await replace(z, { confirmKit: async () => { await on(z.one, () => U.share(a3, z.C.account, { collections: ['meals'] })); return true; } });
  assert.deepEqual([third.inForce, third.reason?.code], ['old', 'conflict']);
});

test('a stop after each write of a rekey in a household: the next unlock works and goes on, and nobody loses a document', async () => {
  let n = 1, seen = new Set();
  for (; ; n++) {
    const x = await joined(), r1 = (await ringData(x.a)).roster, c = x.c;
    await write(x.one, x.a, 'm1', 'before');
    let kit;
    const done = !await cut(n, x.one, async () => { await U.rekey(x.a, { password: PASSWORD, newPassword: 'the next one 2027', confirmKit: async k => { kit = k; return true; } }); await finishing(); });
    let a = await tab(x.ns), old = false;
    const go = async (k, password) => { await on(x.one, async () => { await unlock(a, { collections: BOTH, ui: typed(k, password), account: k.account, accept: [] }); await finishing(); }); };
    if (kit) try { await go(kit, 'the next one 2027'); } catch (e) { assert.equal(e.code, 'wrong_secret', `${n}: ${e.stack}`); old = true; }
    if (!kit || old) { await go(x.A.kit, PASSWORD); assert.equal((await rosterIn(x, r1)).replaced, null); }
    else {
      const now = (await ringData(a)).roster;
      assert.deepEqual([now.written, 'from' in now], [true, false], `${n}`);
      assert.equal((await rosterIn(x, r1)).replaced.gen, now.gen);
      assert.deepEqual((await status(x, a)).waitingFor, [x.C.account]);
      x.a = a;
      await pairAgain(x);
      assert.deepEqual((await rosterOf(x, a)).due, [], `${n}`);
      a = await tab(x.ns); await go(kit, 'the next one 2027');
      seen.add(n);
    }
    await reads(x, 'a', a, { m1: 'before' }); await reads(x, 'c', c, { m1: 'before' });
    if (done) break;
  }
  assert.ok(seen.size > 5, `the stops after the commit: ${[...seen]}`);
});

test('a stop after each write of the last finish and the change of keys: the next unlocks end it', async () => {
  let n = 1;
  for (; ; n++) {
    const x = await replaced(), first = x.a.seals.get('weeks').kid, { link, id } = await show(x);
    await ask(x, link); await approve(x, id);
    const done = !await cut(n, x.two, async () => { await U.finishPairing(x.c, { collections: WEEKS }); await finishing(); });
    let c = await open2(x, 'c');
    if ((await ringData(c)).roster.replaced) await pairAgain(x, { s: c });
    c = await open2(x, 'c');
    const a = await open2(x, 'a'), r2 = await rosterOf(x, a);
    assert.deepEqual([r2.due, r2.members.some(m => m.waits)], [[], false], `${n}`);
    assert.notEqual(r2.newest.weeks, first);
    await reads(x, 'a', await open2(x, 'a'), { m1: 'before' }); await reads(x, 'c', c, { m1: 'before' });
    await write(x.two, c, 'm2', 'hers'); await reads(x, 'a', a, { m2: 'hers' });
    if (done) break;
  }
  assert.ok(n > 7, `the ring, the roster, the ring, a grant, the roster and more: ${n - 1}`);
});

test('a move that cannot finish fails no unlock, and share, rotate and pairing say why', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster, noMark = (url, opts) => (isRoster(url, opts, 'PUT') && url.includes(r1.gen) ? reply(503, { error: 'busy' }) : undefined);
  await write(x.one, x.a, 'm1', 'before');
  await intercepting(noMark, async () => {
    assert.equal((await replace(x)).inForce, 'new');
    const a = await open2(x, 'a', BOTH), next = await show(x, { by: a });
    await reads(x, 'a', a, { m1: 'before' });
    assert.equal((await ringData(a)).roster.written, false);
    assert.deepEqual((await status(x, a)).waitingFor, [x.C.account]);
    assert.deepEqual((await on(x.one, () => U.members(a))).map(m => m.paired), [true, false]);
    await ask(x, next.link);
    for (const call of [() => on(x.one, () => U.rotate(a, 'weeks')), () => on(x.one, () => U.share(a, x.C.account, { collections: ['meals'] })), () => approve(x, next.id, { by: a })]) await assert.rejects(call(), e => e.status === 503);
    await on(x.one, () => U.rotate(a, 'meals'));
    assert.deepEqual(await on(x.one, () => U.addCollections(a, { collections: {} })), { added: [], ownKeys: [] });
  });
  await assert.rejects(on(x.one, async () => U.share(await again(x, 'a', BOTH), x.C.account, { collections: ['meals'] })), code('pair_needed'));
  assert.equal((await ringData(x.a)).roster.written, true);
  // Our mark on the old roster, and no new one on the store.
  const y = await joined(), r = (await ringData(y.a)).roster;
  await intercepting((url, opts) => (isRing(url, opts, 'PUT') && y.stop ? reply(503, { error: 'busy' }) : isRoster(url, opts, 'PUT') && url.includes(r.gen) ? (y.stop = true, undefined) : undefined), () => replace(y));
  const mine = (await ringData(y.a)).roster;
  assert.equal(mine.written, false);
  await intercepting((url, opts) => (isRoster(url, opts, 'GET') && url.includes(mine.gen) ? notFound() : undefined), async () => {
    const a = await open2(y, 'a', BOTH);
    assert.equal((await ringData(a)).roster.written, false, 'the store hides the new roster');
    await assert.rejects(on(y.one, () => U.share(a, y.C.account, { collections: ['meals'] })), code('rollback'));
  });
  // The same on a phone that never saw it, so it has no floor.
  const fresh = await tab(y.ns);
  await intercepting((url, opts) => (isRoster(url, opts, 'GET') && url.includes(mine.gen) ? notFound() : undefined), () => on(phone(), async () => {
    await unlock(fresh, { collections: BOTH, ui: typed(y.A.kit), account: y.A.kit.account }); await finishing();
    await assert.rejects(U.share(fresh, y.C.account, { collections: ['meals'] }), code('rollback'));
  }));
  assert.equal((await ringData(fresh)).roster.written, false);
  await open2(y, 'a');
  assert.equal((await ringData(y.a)).roster.written, true);
});

test('both rekey at once: one roster wins, and the other pairs as a member', async () => {
  const x = await joined();
  await write(x.one, x.a, 'm1', 'before');
  await write(x.two, x.c, 'm2', 'hers');
  let theirs;
  const his = await replace(x, { confirmKit: async () => { theirs = await replace(x, { who: 'c' }); return true; } });
  assert.deepEqual([his.inForce, theirs.inForce], ['new', 'new']);
  const { roster } = await ringData(x.a), hers = (await ringData(x.c)).roster;
  assert.deepEqual([roster.gen, roster.key, roster.vault, roster.replaced.gen, roster.replaced.account], [null, null, hers.vault, hers.gen, x.C.account]);
  assert.equal(hers.written, true);
  assert.equal(Object.keys(await keyring(x.ns)).filter(k => k.startsWith('roster/')).length, 2, 'the first, and hers');
  // Apart: he reads and writes, and is told.
  const s = await tab(x.ns), told = await on(x.one, () => unlock(s, { collections: BOTH, ui: typed(x.A.kit) }));
  assert.deepEqual([told.notice, told.ownKeys], ['pair_needed', []]);
  await reads(x, 'a', s, { m1: 'before', m2: 'hers' });
  await write(x.one, s, 'm3', 'his'); await reads(x, 'c', x.c, { m3: 'his' });
  for (const call of [() => U.rotate(s, 'weeks'), () => U.share(s, x.C.account, { collections: ['meals'] }), () => U.members(s)]) await assert.rejects(on(x.one, call), code('pair_needed'));
  await on(x.one, () => U.rotate(s, 'meals'));
  assert.deepEqual((await status(x, s)).waitingFor, []);
  // He pairs with her, and keeps what is his own.
  const got = await pairAgain(x, { s, p: x.one, by: x.c, q: x.two });
  assert.deepEqual(sorted(got.collections), ['weeks']);
  const now = await ringData(s);
  assert.deepEqual([now.roster.gen, now.roster.replaced, now.keys.meals.shared], [hers.gen, undefined, undefined]);
  const c = await open2(x, 'c');
  assert.equal(c.seals.get('weeks').kid, s.seals.get('weeks').kid);
  assert.ok(!(c.seals.get('weeks').kid in x.c.seals.get('weeks').older));
  await reads(x, 'c', c, { m1: 'before', m2: 'hers', m3: 'his' });
  assert.deepEqual((await on(x.one, () => U.members(s))).map(m => m.paired), [true, true]);
});

test('the marks that a thief can write: one that names A or nobody is written over', async () => {
  for (const mark of [x => ({ gen: 'false', account: x.A.account, pub: 'x' }), () => ({ gen: 'false', account: 'nobody', pub: 'x' })]) {
    const x = await joined(), r1 = (await ringData(x.a)).roster;
    await write(x.one, x.a, 'm1', 'before');
    await editRoster(x, () => ({ replaced: mark(x) }));
    await on(x.one, () => U.rotate(x.a, 'weeks'));   // not stopped by it
    await editRoster(x, () => ({ replaced: mark(x) }));
    assert.equal((await replace(x)).inForce, 'new');
    const now = (await ringData(x.a)).roster;
    assert.deepEqual([(await rosterIn(x, r1)).replaced.gen, now.written], [now.gen, true]);
    await pairAgain(x);
    await reads(x, 'c', x.c, { m1: 'before' });
  }
  // One that names C sets A apart. C is not told so by it, and takes him in again.
  const x = await joined(), r1 = (await ringData(x.a)).roster, meals = (await ringData(x.a)).keys.meals;
  await editRoster(x, () => ({ replaced: { gen: 'false', account: x.C.account, pub: 'x' } }));
  await replace(x);
  const data = await ringData(x.a);
  assert.equal(data.roster.gen, null);
  assert.ok(!(data.keys.meals.newest in meals.all), 'what is his alone is safe');
  assert.ok(!('notice' in await on(x.two, async () => unlock(await tab(x.ns), { collections: WEEKS, ui: typed(x.C.kit) }))));
  await pairAgain(x, { s: x.a, p: x.one, by: x.c, q: x.two });
  assert.equal((await rosterIn(x, r1)).replaced, null, 'the false mark is written over');
  assert.ok(!('notice' in await on(x.one, async () => unlock(await tab(x.ns), { collections: WEEKS, ui: typed(x.A.kit) }))));
  assert.ok(!((await ringData(x.a)).keys.meals.newest in meals.all));
  await write(x.two, x.c, 'm5', 'hers'); await reads(x, 'a', x.a, { m5: 'hers' });
});

test('a private collection of A stays private whatever the thief writes to the old roster and the old ring', async () => {
  const x = await joined(), a2 = held(await again(x, 'a', BOTH)), r1 = (await ringData(x.a)).roster, kid = newKid(), raw = b64(bytes(32));
  const plant = async () => {
    await grantBy(x, { by: x.c, to: { ...x.a }, fromKeys: held(x.c), toPub: a2.publicKey, collection: 'meals', kid, raw, vault: r1.vault }).catch(() => {});
    await editRosterIn(x, r1, now => ({ members: now.members.map(m => ({ ...m, collections: ['weeks', 'meals'] })), newest: { ...now.newest, meals: kid } }));
    await changeRing(a2.ring.ks, a2.account, a2.v2, data => { data.keys.meals.all[kid] = raw; return data; });
  };
  const seen = [];
  const out = await intercepting(async (url, opts) => { if (isPerson(url, opts, 'PUT') && !seen.length) { seen.push(1); const r = await realFetch(url, opts); await plant(); return r; } }, () => replace(x));
  assert.equal(out.inForce, 'new');
  assert.equal(seen.length, 1);
  const { meals } = (await ringData(x.a)).keys;
  assert.deepEqual([meals.shared, meals.newest === kid, meals.newest in (a2.raws.meals)], [undefined, false, false]);
  await pairAgain(x);
  const after = (await ringData(await open2(x, 'a', BOTH))).keys.meals;
  assert.equal(after.newest, meals.newest);
  assert.deepEqual(sorted(after.all), sorted(meals.all), 'the change of the shared keys passes it over');
  const hers = (await ringData(await open2(x, 'c'))).keys.meals;
  assert.ok(!hers || !Object.keys(hers.all).includes(after.newest));
});

for (const at of ['the new', 'the old']) test(`two devices of A in the move: the slow one stops before it reads ${at} roster, and writes over no pairing`, async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster;
  await write(x.one, x.a, 'm1', 'before');
  const noMark = (url, opts) => (isRoster(url, opts, 'PUT') && url.includes(r1.gen) ? reply(503, { error: 'busy' }) : undefined);
  await intercepting(noMark, () => replace(x));
  const { gen } = (await ringData(x.a)).roster;
  // The slow one has read its ring, and in the second run the new roster too. The other ends the move, C pairs, and a thief takes the mark away.
  let once = false;
  const slow = await tab(x.ns);
  await intercepting(async (url, opts) => {
    if (!isRoster(url, opts, 'GET') || !url.includes(at === 'the new' ? gen : r1.gen) || once) return undefined;
    once = true;
    const r = at === 'the old' ? await realFetch(url, opts) : undefined;
    await open2(x, 'a', BOTH); await pairAgain(x); await editRosterIn(x, r1, () => ({ replaced: null }));
    return r;
  }, () => on(x.one, async () => { await unlock(slow, { collections: BOTH, ui: typed(x.A.kit) }); await finishing(); }));
  assert.ok(once);
  const now = await rosterOf(x, slow);
  assert.deepEqual([(await ringData(slow)).roster.gen, now.members.map(m => m.paired), now.due], [gen, [true, true], []]);
  assert.ok(`grant/${x.A.account}/weeks.${now.newest.weeks}` in await keyring(x.ns), 'what C gave under the new roster is not cleaned up as an old grant');
  await reads(x, 'c', await open2(x, 'c'), { m1: 'before' }); await reads(x, 'a', await open2(x, 'a'), { m1: 'before' });
});

test('J5: a member who pairs again on another tab while her own kit is shown stops the commit', async () => {
  const x = await replaced(), c = await open2(x, 'c'), c2 = await open2(x, 'c');
  const out = await replace(x, { who: 'c', s: c, confirmKit: async () => { await pairAgain(x, { s: c2 }); return true; } });
  assert.deepEqual([out.inForce, out.reason?.code], ['old', 'conflict'], 'the same shared names, and another roster');
  await reads(x, 'c', await open2(x, 'c'), { m1: 'before' });
});

test('J8: a share that changes nothing else still takes a false mark off the roster', async () => {
  const x = await joined();
  await editRoster(x, () => ({ replaced: { gen: 'false', account: 'nobody', pub: 'x' } }));
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['weeks'] }));
  assert.equal((await rosterOf(x)).replaced, null);
});

test('J9: grants to A that come during the move, and those of an account that goes apart, are deleted', async () => {
  const mine = async x => Object.keys(await keyring(x.ns)).filter(k => k.startsWith(`grant/${x.A.account}/`));
  const x = await joined(), r1 = (await ringData(x.a)).roster;
  let late = false;
  await intercepting(async (url, opts) => {
    if (isRoster(url, opts, 'PUT') && !url.includes(r1.gen) && !late) { late = true; await putJunk(x, x.A, `weeks.${newKid()}`); }
    return undefined;
  }, () => replace(x));
  assert.deepEqual([late, await mine(x)], [true, []]);
  const y = await joined(), c = await open2(y, 'c');
  await putJunk(y, y.A, `weeks.${newKid()}`);
  let once = false;
  await intercepting(async (url, opts) => {
    if (!isPerson(url, opts, 'PUT') || once) return undefined;
    once = true;
    const r = await realFetch(url, opts);
    await replace(y, { who: 'c', s: c });
    return r;
  }, () => replace(y));
  assert.equal((await ringData(y.a)).roster.gen, null);
  assert.deepEqual(await mine(y), []);
});

// --- What the person confirms of a member who is listed already (R74, F1) ---
const word = (x, more = {}) => ({ account: x.C.account, collections: ['weeks'], newKey: false, ...more });
// `call` is refused, and nothing changed on the store or in his ring.
async function untouched(x, call, c, why) {
  const before = [await keyring(x.ns), await ringData(x.a)];
  await assert.rejects(call(), e => { assert.equal(e.code, c, why ?? e.stack); assert.equal(e.status, c === 'member_listed' ? 409 : e.status); assert.ok(e.hint); return true; });
  assert.deepEqual([await keyring(x.ns), await ringData(x.a)], before, why);
}
const relist = (x, collections, more = {}) => editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, collections, ...more } : m)), newest: { ...Object.fromEntries(collections.map(n => [n, x.a.seals.get(n)?.kid ?? newKid()])), ...now.newest } }));

test('F1: a member who is listed already is let in only with what the person confirmed, word for word', async () => {
  const x = await joined({ collections: BOTH });
  const { link, id } = await show(x);
  await ask(x, link);
  const r = await listed(x, id);
  assert.deepEqual([r.account, r.listed, r.newKey], [x.C.account, [{ name: 'weeks', app: null, collection: 'weeks' }], false]);
  for (const [why, again] of Object.entries({ missing: undefined, null: null, 'another account': word(x, { account: x.A.account }), 'a name that is not listed': word(x, { collections: ['weeks', 'meals'] }), 'no names': word(x, { collections: undefined }),
    'a new key': word(x, { newKey: true }), 'nothing about the key': word(x, { newKey: undefined }) })) for (const collections of [['weeks'], ['weeks', 'meals'], undefined]) await untouched(x, () => approve(x, id, { collections, again }), 'member_listed', why);
  // Her key changes between the page and the yes.
  const other = await pubText((await pairOfKeys()).publicKey);
  await relist(x, ['weeks'], { pub: other });
  assert.equal((await listed(x, id)).newKey, true);
  await untouched(x, () => approve(x, id, { again: word(x) }), 'member_listed');
  await approve(x, id, { again: word(x, { newKey: true }) });
  assert.equal((await rosterOf(x)).members[1].pub, await pubText(held(x.c).publicKey));
  await finish(x);
  // A word for somebody who is not listed is refused too, also when there is no household yet.
  const y = await asked();
  await untouched(y, () => approve(y, y.id, { again: word(y, { collections: [] }) }), 'member_listed');
  assert.equal((await ringData(y.a)).roster, null);
  await approve(y, y.id);
});

test('F1: a member who lists herself for a collection gets it only if the person says so, with and without a rekey', async () => {
  for (const rekeys of [false, true]) for (const says of [false, true]) {
    const x = await three({ collections: BOTH }), why = `rekey: ${rekeys}, says: ${says}`;
    await on(x.one, () => U.share(x.a, x.D.account, { collections: ['meals'] }));   // with D only
    const kid = x.a.seals.get('meals').kid;
    await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, collections: ['weeks', 'meals'] } : m)) }));
    if (rekeys) await replace(x);
    const { link, id } = await show(x);
    await ask(x, link);
    assert.deepEqual((await listed(x, id)).listed.map(l => l.name), ['weeks', 'meals'], why);
    await approve(x, id, { collections: undefined, again: word(x, { collections: says ? ['weeks', 'meals'] : ['weeks'] }) });
    await finish(x); await on(x.two, finishing);
    assert.equal(kid in ((await ringData(x.c)).keys.meals?.all ?? {}), says, why);
    if (!says) assert.ok(!Object.keys(await keyring(x.ns)).some(k => k.startsWith(`grant/${x.C.account}/meals.`)), why);
    assert.deepEqual((await rosterOf(x)).members.map(m => m.collections.includes('meals')), [true, says, true], why);
  }
});

test('F1: what comes on her listing during the approval is not given, and a key that changes then is refused', async () => {
  for (const late of ['a name', 'a key']) {
    const x = await joined({ collections: BOTH }), other = await pubText((await pairOfKeys()).publicKey), { link, id } = await show(x);
    await on(x.one, () => U.rotate(x.a, 'weeks'));
    await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, everywhere: undefined, collections: ['weeks', 'ghost'] } : m)), newest: { ...now.newest, ghost: 'g' } }));
    await ask(x, link);
    let once = false;
    const go = intercepting(async (url, opts) => {
      if (!isRoster(url, opts, 'PUT') || once) return undefined;
      once = true;
      await editRoster(x, now => ({ members: now.members.map(m => (m.account !== x.C.account ? m : late === 'a name' ? { ...m, collections: ['weeks', 'ghost', 'meals'] } : { ...m, pub: other })), newest: { ...now.newest, meals: x.a.seals.get('meals').kid } }));
      return undefined;
    }, () => approve(x, id, { again: word(x) }));
    if (late === 'a name') { await go; assert.deepEqual((await rosterOf(x)).members[1].collections, ['weeks']); }
    else { await assert.rejects(go, code('member_listed')); assert.equal((await rosterOf(x)).members[1].pub, other); }
    assert.ok(once);
  }
});

test('F1: the same approval works again after each stop, and only while the roster says what it wrote', async () => {
  const busy = () => reply(503, { error: 'busy' }), fails = (is, call) => intercepting((url, opts) => (is(url, opts, 'PUT') ? busy() : undefined), () => assert.rejects(call(), e => e.status === 503));
  // A listed member with a new key. One name is taken off, and one is added.
  const x = await joined({ collections: BOTH }), other = await pubText((await pairOfKeys()).publicKey);
  await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, pub: other, collections: ['weeks', 'ghost'] } : m)), newest: { ...now.newest, ghost: 'g' } }));
  const { link, id } = await show(x);
  await ask(x, link);
  const again = word(x, { newKey: true }), call = () => approve(x, id, { collections: ['meals'], again });
  for (const is of [isGrant, isRoster, isAnswer, isAnswer]) await fails(is, call);
  assert.deepEqual((await rosterOf(x)).members[1].collections, ['weeks', 'meals']);
  // Somebody adds a name now: that is not what the person confirmed.
  await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, collections: ['weeks', 'meals', 'ghost'] } : m)) }));
  await untouched(x, call, 'member_listed');
  await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, collections: ['weeks', 'meals'] } : m)) }));
  await call();
  assert.deepEqual(sorted((await finish(x)).collections), ['meals', 'weeks']);
  // Somebody new, with no word: the first try listed her.
  const y = await asked(), first = () => approve(y, y.id, { again: undefined });
  await fails(isAnswer, first);
  assert.equal((await rosterOf(y)).members.length, 2);
  await first();
  await finish(y);
  // Another request does not have that, also when her listing is just what is chosen now.
  const next = await show(y);
  await ask(y, next.link);
  await untouched(y, () => approve(y, next.id, { again: undefined }), 'member_listed');
});

test('F2: a shared collection that the new roster does not name gets a new key and is hers alone', async () => {
  const x = await joined({ collections: WEEKS });
  await on(x.two, () => U.addCollections(x.c, { collections: MEALS }));
  const kid = x.c.seals.get('meals').kid;
  // Her share stops before the roster. The grant to his old key is on the store, so a thief can open it.
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), () => assert.rejects(on(x.two, () => U.share(x.c, x.A.account, { collections: ['meals'] }))));
  await on(x.two, () => x.c.docs('meals').set('meals/1', { d: 'hers' }));
  await replace(x);
  await pairAgain(x, { collections: undefined });
  const { meals } = (await ringData(x.c)).keys;
  assert.ok(meals.shared === undefined && meals.newest !== kid && kid in meals.all);
  assert.equal(x.c.seals.get('meals').kid, meals.newest, 'the open Store has it too');
  const c = await open2(x, 'c', BOTH);
  await on(x.two, () => U.share(c, x.A.account, { collections: ['meals'] }));
  assert.equal((await rosterOf(x)).newest.meals, meals.newest);
  const a = await open2(x, 'a', BOTH);
  assert.deepEqual((await on(x.one, () => a.docs('meals').get('meals/1'))).data(), { d: 'hers' });
});

test('F2: ownKeys names every collection of the household for which her key is not the one in use', async () => {
  const x = await joined(), own = async () => (await unlocked(x, 'c', WEEKS)).ownKeys;
  assert.deepEqual(await own(), []);
  await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, collections: [] } : m)) }));
  assert.deepEqual(await own(), ['weeks'], 'she has the newest key, and the next one will not come to her');
  await on(x.one, () => U.rotate(x.a, 'weeks'));
  assert.deepEqual(await own(), ['weeks'], 'an older key');
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['weeks'] }));
  assert.deepEqual(await own(), []);
});

// A second phone of A, unlocked before the rekey.
async function otherPhone(x) { const four = phone(), a2 = await tab(x.ns); await on(four, () => unlock(a2, { collections: BOTH, ui: typed(x.A.kit), account: x.A.kit.account })); return [four, a2]; }

test('F3: a phone on the old keys cannot share or rotate a shared collection after the commit', async () => {
  const x = await joined(), [four, a2] = await otherPhone(x);
  let out;   // looked at below: rekey takes an error in here for a lost reply
  await intercepting(async (url, opts) => {
    if (!isPerson(url, opts, 'PUT') || out) return undefined;
    const r = await realFetch(url, opts), before = await keyring(x.ns);
    out = [];
    for (const call of [() => U.share(a2, x.C.account, { collections: ['meals'] }), () => U.rotate(a2, 'weeks')]) out.push(await on(four, call).then(() => 'done', e => e.code));
    out.push(before, await keyring(x.ns));
    return r;
  }, () => replace(x));
  assert.deepEqual(out.slice(0, 2), ['keys_replaced', 'keys_replaced']);
  assert.deepEqual(out[3], out[2], 'before any write');
  assert.equal((await ringData(x.a)).roster.written, true);
});

test('F3: what that phone shares between the check and the write does not stop the move: it is private, and he is told', async () => {
  for (const add of ['a new collection', 'a grant that does not open']) {
    const x = await joined(), [four, a2] = await otherPhone(x), old = (await docAt(x.ns, `person/${x.A.account}/self`));
    let step = 0, kid;
    await intercepting(async (url, opts) => {
      if (step === 1 && isPerson(url, opts, 'GET') && url.includes(x.A.account)) return reply(200, old);
      if (!isPerson(url, opts, 'PUT') || step) return undefined;
      const r = await realFetch(url, opts); step = 1;
      await on(four, async () => { await U.addCollections(a2, { collections: SNACKS }); await U.share(a2, x.C.account, { collections: ['snacks'] }); });
      kid = a2.seals.get('snacks').kid;
      if (add !== 'a new collection') await putJunk(x, x.A, `snacks.${kid}`);
      step = 2;
      return r;
    }, () => replace(x));
    const { roster, keys: { snacks } } = await ringData(x.a);
    if (add !== 'a new collection') { assert.equal(roster.written, false, 'a grant that is there is a fault, as before'); continue; }
    assert.equal(roster.written, true);
    const r2 = await rosterOf(x);
    assert.deepEqual(r2.members.map(m => m.collections), [['weeks'], ['weeks', 'snacks']]);
    assert.ok(snacks.shared === undefined && snacks.newest !== kid && kid in snacks.all, 'collected as his own');
    assert.deepEqual((await unlocked(x, 'a', BOTH)).ownKeys, ['snacks']);
    // C cannot take it from a grant on the marked roster either. So nobody has the shared key now, and the name stays taken: that is the limit.
    assert.deepEqual((await pairAgain(x, { collections: undefined })).missing, ['snacks']);
    const a = await open2(x, 'a', BOTH), now = await rosterOf(x);
    assert.deepEqual([now.due, now.members.map(m => m.collections)], [['snacks'], [['weeks'], ['weeks']]]);
    await on(x.one, () => U.addCollections(a, { collections: SNACKS }));
    await assert.rejects(on(x.one, () => U.share(a, x.C.account, { collections: ['snacks'] })), code('conflict'));
    await on(x.one, () => U.rotate(a, 'weeks'));   // the rest of the household goes on
  }
});

test('F3: a grant of another member that the store hides still stops the move', async () => {
  const x = await joined({ collections: WEEKS });
  await on(x.two, () => U.addCollections(x.c, { collections: MEALS }));
  let hidden = false;
  await intercepting(async (url, opts) => {
    if (hidden && isList(url, 'grant/')) { const page = await (await realFetch(url, opts)).json(); return reply(200, { ...page, items: page.items.filter(i => !i.key.includes('/meals.')) }); }
    if (!isPerson(url, opts, 'PUT') || hidden) return undefined;
    const r = await realFetch(url, opts);
    await on(x.two, () => U.share(x.c, x.A.account, { collections: ['meals'] }));
    hidden = true;
    return r;
  }, async () => {
    await replace(x);
    assert.ok(hidden);
    assert.equal((await ringData(x.a)).roster.written, false);
    await assert.rejects(on(x.one, () => U.share(x.a, x.C.account, { collections: ['weeks'] })), code('rollback'));
  });
  await open2(x, 'a', BOTH);
  const { roster, keys: { meals } } = await ringData(x.a);
  assert.deepEqual([roster.written, meals.shared, (await rosterOf(x)).members[0].collections.sort()], [true, true, ['meals', 'weeks']]);
});

test('F4: a phone on the old keys does not take his own mark off the old roster', async () => {
  const x = await joined(), [four, a2] = await otherPhone(x), [five, a3] = await otherPhone(x), r1 = (await ringData(x.a)).roster, old = await docAt(x.ns, `person/${x.A.account}/self`);   // a tab for each call: the refusal locks it
  __test.stop = 'collect';   // the page goes away after the move, before the old ring is deleted
  try { await replace(x); } finally { __test.stop = null; }
  const { gen } = (await ringData(x.a)).roster, before = await keyring(x.ns);
  assert.equal((await rosterIn(x, r1)).replaced.gen, gen);
  // Its first look at the person copy was before the commit.
  for (const [p, call] of [[four, () => U.rotate(a2, 'weeks')], [five, () => U.share(a3, x.C.account, { collections: ['meals'] })]]) {
    let once = false;
    await intercepting((url, opts) => (isPerson(url, opts, 'GET') && url.includes(x.A.account) && !once ? (once = true, reply(200, old)) : undefined), () => assert.rejects(on(p, call), code('keys_replaced')));
    assert.ok(once);
  }
  assert.deepEqual(await keyring(x.ns), before);
  assert.equal((await unlocked(x, 'c', WEEKS)).notice, 'pair_needed');
});

test('F4: the move does not take a mark with his name off either, when the person copy is not his any more', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster, old = await docAt(x.ns, `person/${x.A.account}/self`), mark = { gen: r1.gen, account: x.A.account, pub: await pubText(held(x.a).publicKey) };
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), () => replace(x));
  await editRosterIn(x, r1, () => ({ replaced: mark }));
  let seen = 0;   // the check of `share` is right, and the copy changes after it
  await intercepting((url, opts) => (isPerson(url, opts, 'GET') && url.includes(x.A.account) && ++seen > 1 ? reply(200, old) : undefined), () => assert.rejects(on(x.one, () => U.share(x.a, x.C.account, { collections: ['weeks'] }))));
  assert.ok(seen > 1);
  assert.deepEqual((await rosterIn(x, r1)).replaced, mark);
  await open2(x, 'a', BOTH);   // with the true copy the mark is false, and the move ends
  assert.equal((await ringData(x.a)).roster.written, true);
  assert.notEqual((await rosterIn(x, r1)).replaced.gen, mark.gen);
});

test('F5: while the move is not done, a new collection is refused with the error of the move', async () => {
  const x = await three({ collections: WEEKS });
  await on(x.two, async () => { await U.addCollections(x.c, { collections: SNACKS }); await U.share(x.c, x.D.account, { collections: ['snacks'] }); });
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), async () => {
    await replace(x);
    for (const collections of [SNACKS, MEALS]) await assert.rejects(on(x.one, () => U.addCollections(x.a, { collections })), e => e.status === 503);
    assert.deepEqual(await on(x.one, () => U.addCollections(x.a, { collections: WEEKS })), { added: [], ownKeys: [] });
    const s = await again(x, 'a', {});   // a name that the ring has, and this Store not
    assert.deepEqual(await on(x.one, () => U.addCollections(s, { collections: WEEKS })), { added: [], ownKeys: [] });
  });
  assert.deepEqual(Object.keys((await ringData(x.a)).keys), ['weeks']);
  await assert.rejects(on(x.one, async () => U.addCollections(await again(x, 'a'), { collections: SNACKS })), code('no_grant'));
});

test('J11: a member who goes over keeps the promises that she made', async () => {
  const x = await replaced(), c = await open2(x, 'c'), shares = [{ account: 'friend', pub: 'p', from: 'kitchen' }];
  await editData(c, data => { data.roster.shares = shares; return data; });
  await pairAgain(x, { s: c });
  assert.deepEqual((await ringData(c)).roster.shares, shares);
});

test('J12: a member who pairs again gets a listed collection that she lacks, also when only another one is named', async () => {
  const x = await joined(), kid = x.a.seals.get('meals').kid;
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] }));
  await putJunk(x, x.C, `meals.${kid}`);
  await replace(x);
  const got = await pairAgain(x, { collections: ['weeks'] });
  assert.deepEqual([sorted(got.collections), got.missing], [['meals', 'weeks'], []]);
  assert.ok(kid in (await ringData(x.c)).keys.meals.all);
});

test('J12: a phone that lacks one key of a listed collection does not say that it gave every key', async () => {
  const x = await replaced({}, three), c = await open2(x, 'c'), d = await open2(x, 'd', {});
  await pairAgain(x, { s: c });
  await putJunk(x, x.A, `weeks.${newKid()}`);
  await editData(d, data => { delete data.keys.weeks; return data; });
  assert.deepEqual((await pairAgain(x, { s: d, p: x.three })).missing, ['weeks']);
});

test('J13: a share with a member who is approved and has not finished is refused, and writes nothing', async () => {
  const x = await replaced(), c = await open2(x, 'c'), { link, id } = await show(x);
  await ask(x, link, { s: c });
  await approve(x, id);
  const before = await keyring(x.ns);
  await assert.rejects(on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] })), code('pair_needed'));
  assert.deepEqual(await keyring(x.ns), before);
});

// `more` runs just after the commit, before anything else of the rekey.
const afterCommit = async (more, fn) => {
  let once = false;
  const out = await intercepting(async (url, opts) => { if (!isPerson(url, opts, 'PUT') || once) return undefined; once = true; const r = await realFetch(url, opts); await more(); return r; }, fn);
  assert.ok(once);
  return out;
};
const SNACKS = { snacks: {} };

// A call of a tab on the old keys that looked just before the commit: here the live person copy gives it no answer, so it goes on. With an answer it is keys_replaced (open_tab.test.mjs).
const unasked = fn => intercepting((url, opts) => (isPerson(url, opts, 'GET') ? reply(503, { error: 'busy' }) : undefined), fn);
test('J9: a collection that an old tab of a member makes after her commit is collected, under the vault of the household', async () => {
  const x = await joined(), c = await open2(x, 'c'), c2 = await open2(x, 'c');
  await afterCommit(() => unasked(() => on(x.two, () => U.addCollections(c2, { collections: SNACKS }))), () => replace(x, { who: 'c', s: c }));
  const { keys, todo } = await ringData(c);
  assert.ok(c2.seals.get('snacks').kid in keys.snacks.all);
  assert.deepEqual([keys.snacks.shared, todo], [undefined, []]);
});

test('R72.3: a thief who takes a shared collection out of the old roster does not keep its key in use', async () => {
  const off = (now, who) => now.members.map(m => (who.includes(m.account) ? { ...m, collections: m.collections.filter(n => n !== 'weeks') } : m));
  const cases = {
    'after the commit': (x, r1) => afterCommit(() => editRosterIn(x, r1, now => ({ members: off(now, [x.A.account, x.C.account]), newest: {} })), () => replace(x)),
    'only from the listing of A': (x, r1) => afterCommit(() => editRosterIn(x, r1, now => ({ members: off(now, [x.A.account]) })), () => replace(x)),
    'with the move stopped halfway': async (x, r1) => {
      await intercepting((url, opts) => (isRoster(url, opts, 'PUT') && url.includes(r1.gen) ? reply(503, { error: 'busy' }) : undefined), () => replace(x));
      assert.equal((await ringData(x.a)).roster.written, false);
      await editRosterIn(x, r1, now => ({ members: off(now, [x.A.account, x.C.account]), newest: {} }));
      x.a = await open2(x, 'a', BOTH);
    },
  };
  for (const [why, run] of Object.entries(cases)) for (const collections of [['weeks'], undefined]) {
    const x = await joined(), r1 = (await ringData(x.a)).roster, kid = x.a.seals.get('weeks').kid;
    await write(x.one, x.a, 'm1', 'before');
    await run(x, r1);
    const mid = await rosterOf(x), listing = who => mid.members.find(m => m.account === who).collections;
    assert.deepEqual([mid.newest, mid.due, listing(x.A.account)], [{ weeks: kid }, ['weeks'], ['weeks']], why);
    assert.deepEqual(listing(x.C.account), why.startsWith('only') ? ['weeks'] : [], why);
    const got = await pairAgain(x, { collections }), listed = Boolean(collections) || why.startsWith('only');
    assert.deepEqual(got.missing, listed ? [] : ['weeks'], why);
    const a = await open2(x, 'a', BOTH), now = await rosterOf(x);   // A changes the key when C is not listed
    assert.ok(now.newest.weeks !== kid && !now.due.length, why);
    assert.equal(a.seals.get('weeks').kid, now.newest.weeks, why);
    if (listed) await reads(x, 'c', await open2(x, 'c'), { m1: 'before' });
    assert.deepEqual((await unlocked(x, 'c', WEEKS)).ownKeys, listed ? [] : ['weeks'], why);
    if (listed) continue;
    await on(x.one, () => U.share(a, x.C.account, { collections: ['weeks'] }));   // a share heals it
    assert.equal((await open2(x, 'c')).seals.get('weeks').kid, now.newest.weeks);
    assert.deepEqual((await unlocked(x, 'c', WEEKS)).ownKeys, []);
    await reads(x, 'c', await open2(x, 'c'), { m1: 'before' });
  }
});

// Not solved, and not wanted: this pins what a thief with the old roster key can do, so that a change of it is seen (design §8, R72.4).
test('R72.4: a false mark during the move that names a real member sets A apart: his private keys are new, the shared ones stay, and he is told', async () => {
  const x = await joined(), before = await ringData(x.a), r1 = before.roster;
  await write(x.one, x.a, 'm1', 'before');
  await afterCommit(() => editRosterIn(x, r1, () => ({ replaced: { gen: 'false', account: x.C.account, pub: 'x' } })), () => replace(x));
  const { keys, roster } = await ringData(x.a);
  assert.deepEqual([roster.gen, roster.key, roster.replaced], [null, null, { gen: 'false', account: x.C.account, pub: 'x' }]);
  assert.ok(!(keys.meals.newest in before.keys.meals.all));
  assert.deepEqual([keys.weeks.newest, keys.weeks.shared], [before.keys.weeks.newest, true]);
  assert.deepEqual(Object.keys(await keyring(x.ns)).filter(k => k.startsWith('roster/')), [rosterAt(r1)], 'no new roster');
  const s = await tab(x.ns), told = await on(x.one, () => unlock(s, { collections: BOTH, ui: typed(x.A.kit) }));
  assert.equal(told.notice, 'pair_needed');
  await reads(x, 'a', s, { m1: 'before' });
  await assert.rejects(on(x.one, () => U.rotate(s, 'weeks')), code('pair_needed'));
  // A second rekey does not bring him back in either.
  await replace(x, { s });
  assert.equal((await ringData(s)).roster.gen, null);
  // The way out: C takes him in again, on the old roster. If the thief writes no mark then, his next rekey starts a new one.
  await pairAgain(x, { s, p: x.one, by: x.c, q: x.two });
  assert.equal((await ringData(s)).roster.gen, r1.gen);
  await replace(x, { s });
  const next = (await ringData(s)).roster;
  assert.ok(next.gen && next.gen !== r1.gen && next.written);
  assert.equal((await rosterIn(x, r1)).replaced.gen, next.gen);
});

test('R72.4: the member whom a false mark names can start a new roster herself', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster;
  await afterCommit(() => editRosterIn(x, r1, () => ({ replaced: { gen: 'false', account: x.C.account, pub: 'x' } })), () => replace(x));
  await replace(x, { who: 'c' });
  const hers = (await ringData(x.c)).roster;
  assert.ok(hers.gen !== r1.gen && hers.written);
  await pairAgain(x, { s: x.a, p: x.one, by: x.c, q: x.two });
  assert.equal((await ringData(x.a)).roster.gen, hers.gen);
});

test('J9: an unlock before the move does not make a private collection of one that the old ring shares', async () => {
  const x = await joined(), a2 = await again(x, 'a', BOTH), r1 = (await ringData(x.a)).roster;
  let stop = false;
  await intercepting(async (url, opts) => {
    if (stop) return isRoster(url, opts, 'GET') && url.includes(r1.gen) ? reply(503, { error: 'busy' }) : undefined;
    if (!isPerson(url, opts, 'PUT')) return undefined;
    const r = await realFetch(url, opts);
    await on(x.two, async () => { await U.addCollections(x.c, { collections: SNACKS }); await U.share(x.c, x.A.account, { collections: ['snacks'] }); });
    await unasked(() => on(x.one, () => U.addCollections(a2, { collections: SNACKS })));
    stop = true;
    return r;
  }, async () => {
    await replace(x);
    await assert.rejects(again(x, 'a', SNACKS), code('no_wrap'));
    assert.equal((await ringData(x.a)).keys.snacks, undefined);
  });
  await open2(x, 'a', BOTH);
  const { snacks } = (await ringData(x.a)).keys;
  assert.deepEqual([snacks.shared, snacks.newest], [true, x.c.seals.get('snacks').kid]);
});

test('J6: a private collection in the old ring does not become a shared one because the old roster lists it', async () => {
  const x = await joined(), a2 = await again(x, 'a', BOTH), r1 = (await ringData(x.a)).roster;
  let once = false;
  await intercepting(async (url, opts) => {
    if (!isPerson(url, opts, 'PUT') || once) return undefined;
    once = true;
    const r = await realFetch(url, opts);
    await unasked(() => on(x.one, () => U.addCollections(a2, { collections: { snacks: {} } })));
    const kid = a2.seals.get('snacks').kid;
    await editRosterIn(x, r1, now => ({ members: now.members.map(m => ({ ...m, collections: [...m.collections, 'snacks'] })), newest: { ...now.newest, snacks: kid } }));
    return r;
  }, () => replace(x));
  assert.ok(once);
  const { keys: { snacks }, roster } = await ringData(x.a), r2 = await rosterOf(x);
  assert.equal(roster.written, true);
  assert.ok(snacks && !snacks.shared && snacks.newest !== r2.newest.snacks, 'his own, under a new key');
  assert.ok(!r2.members[0].collections.includes('snacks'));
});

test('a rotate of C between the two rosters makes the move try again', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster;
  let kid;
  await intercepting(async (url, opts) => { if (isRoster(url, opts, 'PUT') && !url.includes(r1.gen) && !kid) { kid = 'on its way'; const r = await realFetch(url, opts); kid = await on(x.two, () => U.rotate(x.c, 'weeks')); return r; } }, () => replace(x));
  assert.deepEqual([(await rosterOf(x)).newest.weeks, x.a.seals.get('weeks').kid, (await rosterIn(x, r1)).newest.weeks], [kid, kid, kid]);
  assert.equal((await rosterIn(x, r1)).replaced.gen, (await ringData(x.a)).roster.gen);
});

test('the mark of C lands between the two writes of A: he is apart, and his new roster is deleted', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster, seen = [];
  await intercepting(async (url, opts) => {
    if (!isRoster(url, opts, 'PUT') || seen.length > 1) return undefined;
    seen.push(url);
    if (seen.length === 2) { assert.ok(url.includes(r1.gen)); await replace(x, { who: 'c' }); }
    return undefined;
  }, () => replace(x));
  const { roster } = await ringData(x.a), hers = (await ringData(x.c)).roster;
  assert.deepEqual([roster.gen, roster.replaced.gen], [null, hers.gen]);
  assert.deepEqual(Object.keys(await keyring(x.ns)).filter(k => k.startsWith('roster/')).sort(), [rosterAt(r1), rosterAt(hers)].sort());
  assert.equal(x.a.seals.get('weeks').kid, x.c.seals.get('weeks').kid);
});

test('R71.6: a collection that C shares after the commit, and that an old tab of A rotates, comes as a shared one', async () => {
  const x = await joined({ collections: WEEKS }), a2 = await again(x, 'a'), old = await docAt(x.ns, `person/${x.A.account}/self`);
  let kid, once = false, late = false;   // `late`: the tab looked at the person copy just before the commit
  await on(x.two, () => U.addCollections(x.c, { collections: MEALS }));
  await intercepting(async (url, opts) => {
    if (late && isPerson(url, opts, 'GET') && url.includes(x.A.account)) return reply(200, old);
    if (!isPerson(url, opts, 'PUT') || once) return undefined;
    once = true;
    const r = await realFetch(url, opts);
    await on(x.two, () => U.share(x.c, x.A.account, { collections: ['meals'] }));
    late = true;
    await on(x.one, async () => { await U.addCollections(a2, { collections: MEALS }); kid = await U.rotate(a2, 'meals'); });
    late = false;
    return r;
  }, () => replace(x));
  assert.ok(kid);
  const { meals } = (await ringData(x.a)).keys;
  assert.deepEqual([meals.newest, meals.shared, Object.keys(meals.all).length], [kid, true, 2]);
  const a = await open2(x, 'a', BOTH), c = await open2(x, 'c', BOTH);
  await on(x.one, () => a.docs('meals').set('meals/1', { d: 1 }));
  assert.deepEqual((await on(x.two, () => c.docs('meals').get('meals/1'))).data(), { d: 1 });
});

test('a member with earlier keys leaves the shared documents of a replaced household alone', async () => {
  const x = await two();
  await replace(x, { who: 'c' });
  await pairAgain(x, { collections: ['weeks'] });
  await write(x.one, x.a, 'm1', 'his');
  const kid = await on(x.one, () => U.rotate(x.a, 'weeks'));
  await replace(x);
  assert.equal(await kidOf(x, 'm1'), kid);
  const c = await open2(x, 'c');
  assert.notEqual(c.seals.get('weeks').kid, kid);
  assert.equal(await kidOf(x, 'm1'), kid, 'she does not seal it under her older key');
  await reads(x, 'c', c, { m1: 'his' });
  assert.deepEqual(await status(x, c, x.two), { left: 0, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: ['weeks'] });
});

test('grants of the old roster that a member has waiting are deleted when she goes over', async () => {
  const x = await replaced(), junk = [`weeks.${newKid()}`, `meals.${newKid()}`];
  for (const tail of junk) await putJunk(x, x.C, tail);
  await pairAgain(x);
  const live = Object.keys(await keyring(x.ns));
  for (const tail of junk) assert.ok(!live.includes(`grant/${x.C.account}/${tail}`), tail);
  await on(x.two, () => U.share(x.c, x.A.account, { collections: ['weeks'] }));
});

test('a second rekey of A while C still waits on the first roster', async () => {
  const x = await replaced(), c = await open2(x, 'c');
  await write(x.two, c, 'm2', 'hers');
  await replace(x);
  await reads(x, 'a', x.a, { m1: 'before', m2: 'hers' });
  assert.deepEqual((await status(x)).waitingFor, [x.C.account]);
  await pairAgain(x, { s: c });
  const a = await open2(x, 'a');
  assert.equal(c.seals.get('weeks').kid, a.seals.get('weeks').kid);
  await reads(x, 'c', c, { m1: 'before', m2: 'hers' });
  // The one who joined replaces hers too.
  x.c = c; x.a = a;
  assert.equal((await replace(x, { who: 'c' })).inForce, 'new');
  await reads(x, 'a', await open2(x, 'a'), { m1: 'before' });
  await pairAgain(x, { s: a, p: x.one, by: x.c, q: x.two });
  await reads(x, 'a', a, { m1: 'before', m2: 'hers' });
});

test('C runs rekey between her approval and her finish: a new code repairs it', async () => {
  const x = await approved();
  await write(x.one, x.a, 'm1', 'his');
  assert.equal((await replace(x, { who: 'c' })).inForce, 'new');
  await assert.rejects(finish(x), e => ['seal_failed', 'pub_mismatch'].includes(e.code));
  await pairAgain(x, { collections: ['weeks'] });
  await reads(x, 'c', x.c, { m1: 'his' });
  assert.equal((await rosterOf(x)).members[1].pub, await pubText(held(x.c).publicKey));
  const kid = await on(x.one, () => U.rotate(x.a, 'weeks'));
  assert.equal((await open2(x, 'c')).seals.get('weeks').kid, kid);
});

test('a member goes over only within her household, and not to one of another vault', async () => {
  const x = await replaced(), c = await open2(x, 'c'), before = await ringData(c);
  // Another household on the same store: a person there shows her a code, and her roster is replaced.
  const e = await tab(x.ns), four = phone(), E = await on(four, () => setUp2(e, { collections: MEALS }));
  const { link, id } = await show({ ...x, A: E }, { by: e, q: four });
  await ask(x, link, { s: c });
  await approve(x, id, { by: e, q: four, collections: ['meals'] });
  await assert.rejects(finish(x, { s: c }), code('conflict'));
  assert.deepEqual((await ringData(c)).roster, before.roster);
});

test('an entry of her own under a listed name does not stop a member who pairs again', async () => {
  const x = await joined({ collections: WEEKS });
  for (const [p, s] of [[x.one, x.a], [x.two, x.c]]) await on(p, () => U.addCollections(s, { collections: MEALS }));
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] }));
  const mine = (await ringData(await again(x, 'c', BOTH))).keys.meals.newest;
  await replace(x);
  await pairAgain(x);
  assert.equal((await ringData(x.c)).keys.meals.newest, mine);
  assert.deepEqual((await on(x.two, async () => unlock(await tab(x.ns), { collections: BOTH, ui: typed(x.C.kit) }))).ownKeys, ['meals']);
});

test('no secret of a rekey in a household is in a request or in Web Storage', async () => {
  const sent = [], x = await intercepting((url, opts) => { sent.push([url, String(opts.body ?? '')].join('\n')); }, async () => { const y = await replaced(); y.k2 = (await ringData(y.a)).roster.key; await pairAgain(y); await open2(y, 'a'); return y; });
  const data = await ringData(x.a), web = [x.one, x.two].flatMap(p => p.web.all().map(e => e.join('=')));
  const secrets = [x.r1.key, x.k2, held(x.a).v2.root, x.old.v2.root, ...Object.values(data.keys).flatMap(e => Object.values(e.all))];
  for (const secret of secrets) for (const form of [secret, b64url(Buffer.from(secret, 'base64')), Buffer.from(secret, 'base64').toString('hex')]) assert.ok([...sent, ...web].every(t => !t.includes(form)));
});

// --- A group of apps: the keyring is in a keys space, and each app has a slot with its own vault ---
async function group() {
  const ns = await fresh(), other = await fresh(), ks = await init('keys', { keyring: KEYRING }), keys = async (slot = 'kitchen') => ({ store: await tab(ks), slot });
  const x = { ns, other, ks, keys, one: phone(), two: phone(), a: await tab(ns), c: await tab(ns) };
  x.A = await on(x.one, async () => setUp2(x.a, { collections: WEEKS, keys: await keys() }));
  x.C = await on(x.two, async () => setUp2(x.c, { collections: {}, keys: await keys() }));
  return x;
}
const open = async (x, who, { slot = 'kitchen', collections = WEEKS } = {}) => { const s = await tab(slot === 'kitchen' ? x.ns : x.other), [p, kit] = who === 'a' ? [x.one, x.A.kit] : [x.two, x.C.kit], keys = await x.keys(slot); await on(p, () => unlock(s, { collections, keys, ui: typed(kit), account: kit.account })); return s; };
async function together(more = {}) { const x = await group(), { link, id } = await show(x); await ask(x, link); await approve(x, id, more); x.got = await finish(x); return x; }

test('a group: the slot record comes with the grant, and everywhere reaches the next app', async () => {
  const x = await together({ everywhere: true });
  assert.deepEqual(sorted(x.got.collections), ['weeks']);
  await write(x.one, x.a, 'm1', 'kitchen soup');
  assert.equal(await dinner(x.two, x.c, 'm1'), 'kitchen soup');
  const [his, hers] = [await ringData(x.a), await ringData(x.c)], slot = '_slot.kitchen';
  assert.equal(hers.keys[slot].vault, his.keys[slot].vault);
  assert.deepEqual(JSON.parse(Buffer.from(hers.keys[slot].all.kitchen, 'base64')), { ns: x.ns, house: his.roster.vault });
  assert.deepEqual(his.roster.shares, [{ account: x.C.account, pub: await pubText(held(x.c).publicKey), from: 'kitchen' }]);
  assert.deepEqual(sorted(hers.keys), [slot, 'kitchen_weeks']);
  assert.equal((await rosterOf(x)).members[1].everywhere, true);
  assert.equal((await rosterOf(x)).members[0].everywhere, undefined);
  // The next app. She was promised it, so she does not start a slot of her own.
  const early = await open(x, 'c', { slot: 'pages', collections: {} }), b = await open(x, 'a', { slot: 'pages', collections: {} });
  await assert.rejects(on(x.two, () => U.addCollections(early, { collections: WEEKS })), e => code('no_grant')(e) && e.status === 404);
  await on(x.one, () => U.addCollections(b, { collections: WEEKS }));
  await write(x.one, b, 'm1', 'pages soup');
  assert.equal((await ringData(x.a)).keys.pages_weeks.shared, undefined, 'not given yet');
  const b2 = await open(x, 'a', { slot: 'pages' }), before = await keyring(x.ks);
  assert.deepEqual((await on(x.one, () => U.members(b2))).map(m => m.collections), [['weeks'], ['weeks']]);
  await open(x, 'a', { slot: 'pages' });
  await open(x, 'a');
  assert.deepEqual(await keyring(x.ks), before, 'a second unlock writes nothing');
  const her = await open(x, 'c', { slot: 'pages' });
  assert.equal(await dinner(x.two, her, 'm1'), 'pages soup');
  assert.equal(await dinner(x.two, await open(x, 'c'), 'm1'), 'kitchen soup');
  // She passes the slot on as she got it, and a rotate reaches him.
  const kid = await on(x.two, () => U.rotate(her, 'weeks'));
  assert.equal((await open(x, 'a', { slot: 'pages' })).seals.get('weeks').kid, kid);
});

test('a group: without everywhere the next app stays private, and start makes a slot of her own', async () => {
  const x = await together(), b = await open(x, 'a', { slot: 'pages', collections: {} });
  assert.deepEqual((await ringData(x.a)).roster.shares, []);
  await on(x.one, () => U.addCollections(b, { collections: WEEKS }));
  await open(x, 'a', { slot: 'pages' });
  assert.ok(!(await rosterOf(x)).members[1].collections.includes('pages_weeks'));
  // She starts the same app for herself. Now he shares his: hers stays, and no unlock breaks.
  const c = await open(x, 'c', { slot: 'pages', collections: {} });
  await on(x.two, () => U.addCollections(c, { collections: WEEKS }));
  const mine = c.seals.get('weeks').kid;
  await on(x.one, () => U.share(b, x.C.account, { collections: ['weeks'] }));
  const c2 = await open(x, 'c', { slot: 'pages' });
  assert.equal(c2.seals.get('weeks').kid, mine);
  await assert.rejects(on(x.two, () => U.share(c2, x.A.account, { collections: ['weeks'] })), code('conflict'));
  // A grant that names the vault of her private slot adds nothing to it.
  const own = (await ringData(c2)).keys['_slot.pages'].vault, planted = newKid();
  await grantBy(x, { collection: 'pages_meals', kid: planted, vault: own });
  await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, collections: [...m.collections, 'pages_meals'] } : m)), newest: { ...now.newest, pages_meals: planted } }));
  await open(x, 'c', { slot: 'pages' });
  assert.equal((await ringData(c2)).keys.pages_meals, undefined);
  await editRoster(x, ({ members, newest: { pages_meals, ...newest } }) => ({ members: members.map(m => ({ ...m, collections: m.collections.filter(n => n !== 'pages_meals') })), newest }));
  // Also under a name that nobody shares: the slot is the household's, under another vault.
  await on(x.two, () => U.addCollections(c2, { collections: MEALS }));
  await assert.rejects(on(x.two, () => U.share(c2, x.A.account, { collections: ['meals'] })), code('conflict'));
  // A mark that an earlier try left does not change that, and stops no unlock.
  await editData(c2, data => { for (const name of ['pages_weeks', 'pages_meals', '_slot.pages']) data.keys[name].shared = true; return data; });
  const c3 = await open(x, 'c', { slot: 'pages', collections: BOTH });
  assert.equal(c3.seals.get('weeks').kid, mine);
  const before = await rosterOf(x);
  for (const name of ['weeks', 'meals']) await on(x.two, () => U.rotate(c3, name));
  assert.deepEqual(await rosterOf(x), before);
  await open(x, 'a', { slot: 'pages' });
});

test('a group: a promised member can start an app with start, and a store that lies to share once leaves the Store locked', async () => {
  const x = await together({ everywhere: true }), c = await open(x, 'c', { slot: 'pages', collections: {} });
  await on(x.two, () => U.addCollections(c, { collections: WEEKS, start: true }));
  assert.equal((await ringData(c)).keys['_slot.pages'].shared, undefined);
  const y = await together({ everywhere: true }), b = await open(y, 'a', { slot: 'pages', collections: {} });
  await on(y.one, () => U.addCollections(b, { collections: WEEKS }));
  let reads = 0;
  const lie = (url, opts) => (isRoster(url, opts, 'GET') && ++reads > 1 ? notFound() : undefined), keys = await y.keys('pages');
  await intercepting(lie, () => assert.rejects(on(y.one, () => unlock(b, { collections: WEEKS, keys, ui: typed(y.A.kit) })), code('rollback')));
  assert.equal(held(b), null);
  assert.equal(b.seals.size, 0);
  // Any other failure there is skipped, and the next unlock shares.
  const b2 = await tab(y.other);
  await intercepting((url, opts) => (isGrant(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), () => on(y.one, () => unlock(b2, { collections: WEEKS, keys, ui: typed(y.A.kit) })));
  assert.ok(!(await rosterOf(y)).members[1].collections.includes('pages_weeks'));
  await open(y, 'a', { slot: 'pages' });
  assert.ok((await rosterOf(y)).members[1].collections.includes('pages_weeks'));
  // A share for a member with another key now is passed over, and so is one for nobody on the roster.
  await editData(y.a, data => { data.roster.shares[0].pub = 'other'; data.roster.shares.push({ account: 'nobody', pub: 'other', from: 'kitchen' }); return data; });
  const b3 = await open(y, 'a', { slot: 'pages' });
  await on(y.one, () => U.addCollections(b3, { collections: MEALS }));
  await open(y, 'a', { slot: 'pages', collections: BOTH });
  assert.ok(!(await rosterOf(y)).members[1].collections.includes('pages_meals'));
});

test('a group: a slot of her own is told, and a name in it needs no grant', async () => {
  const x = await together(), told = async (slot, collections = WEEKS) => { const s = await tab(slot === 'kitchen' ? x.ns : x.other), keys = await x.keys(slot); return (await on(x.two, () => unlock(s, { collections, keys, ui: typed(x.C.kit), account: x.C.account }))).ownKeys; };
  const c = await open(x, 'c', { slot: 'pages', collections: {} }), b = await open(x, 'a', { slot: 'pages', collections: {} });
  assert.deepEqual(await on(x.two, () => U.addCollections(c, { collections: WEEKS })), { added: ['weeks'], ownKeys: [] });
  await on(x.one, () => U.addCollections(b, { collections: WEEKS }));
  await on(x.one, () => U.share(b, x.C.account, { collections: ['weeks'] }));
  assert.deepEqual([await told('pages'), await told('kitchen')], [['weeks'], []], 'by the app that it is about');
  // The household has `pages_meals` too. Her slot is another one, so she makes her own, and she is told, listed or not.
  const kid = newKid(), listMeals = yes => editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, collections: [...m.collections.filter(n => n !== 'pages_meals'), ...(yes ? ['pages_meals'] : [])] } : m)), newest: { ...now.newest, pages_meals: kid } }));
  await listMeals(true);
  assert.deepEqual(await told('pages'), ['weeks'], 'she has no key for the other one');
  await listMeals(false);
  assert.deepEqual(await on(x.two, () => U.addCollections(c, { collections: MEALS })), { added: ['meals'], ownKeys: ['weeks', 'meals'] });
  // Also with the marks that a stopped share left.
  await editData(c, data => { for (const name of ['pages_weeks', '_slot.pages']) data.keys[name].shared = true; delete data.keys.pages_meals; return data; });
  assert.deepEqual(await told('pages'), ['weeks']);
  const c2 = await open(x, 'c', { slot: 'pages' });
  assert.deepEqual(await on(x.two, () => U.addCollections(c2, { collections: MEALS })), { added: ['meals'], ownKeys: ['weeks', 'meals'] });
});

test('a group: a name that the household has needs a grant, in the slot that it shares and in an app that she has not', async () => {
  const x = await together(), before = async () => (await keyring(x.ks));
  // A made the kitchen slot. A member's new collection in it is not A's to make again.
  const list = name => editRoster(x, now => ({ newest: { ...now.newest, [name]: newKid() } }));
  await list('kitchen_meals');
  await list('pages_weeks');
  const was = await before(), c = await open(x, 'c', { slot: 'pages', collections: {} });
  for (const start of [false, true]) {
    await assert.rejects(on(x.one, () => U.addCollections(x.a, { collections: MEALS, start })), code('no_grant'));
    await assert.rejects(on(x.two, () => U.addCollections(x.c, { collections: MEALS, start })), code('no_grant'));
    await assert.rejects(on(x.two, () => U.addCollections(c, { collections: WEEKS, start })), code('no_grant'));
  }
  assert.deepEqual(await before(), was);
  assert.equal((await ringData(c)).keys['_slot.pages'], undefined);
  assert.deepEqual((await on(x.two, () => U.addCollections(c, { collections: MEALS }))).added, ['meals'], 'a name that nobody has is hers to start');
});

// A has a second app, `pages`, and its unlock gave it to C.
async function twoApps(x) {
  const b = await open(x, 'a', { slot: 'pages', collections: {} });
  await on(x.one, () => U.addCollections(b, { collections: WEEKS }));
  return open(x, 'a', { slot: 'pages' });
}

test('a group: a bad grant of another app leaves that app as it was, and this one goes on', async () => {
  const x = await together({ everywhere: true }), b = await twoApps(x), { keys, roster } = await ringData(b), { pages_weeks: weeks, '_slot.pages': slot } = keys, kid = weeks.newest;
  const raw = b64(JSON.stringify({ ns: x.other, house: roster.vault })), right = { [`pages_weeks.${kid}`]: { collection: 'pages_weeks', kid, raw: weeks.all[kid], vault: weeks.vault }, '_slot.pages': { collection: '_slot', kid: 'pages', raw, vault: slot.vault } };
  for (const [tail, good] of Object.entries(right)) {
    const faults = [[() => putJunk(x, x.C, tail), 'seal_failed'], [() => dropGrant(x, x.C, tail), 'rollback'], [() => grantBy(x, { ...good, ...(tail === '_slot.pages' ? { raw: b64(JSON.stringify({ ns: x.other, house: 'other' })) } : { vault: 'another' }) }), 'seal_failed']];
    for (const [spoil, c] of faults) {
      await spoil();
      const before = await keyring(x.ks), s = await open(x, 'c'), now = await ringData(s);
      assert.deepEqual([now.keys.pages_weeks, now.keys['_slot.pages']], [undefined, undefined], `${tail} ${c}`);
      assert.deepEqual(await keyring(x.ks), before);
      await assert.rejects(open(x, 'c', { slot: 'pages' }), code(c), tail);
    }
    await intercepting((url, opts) => isGrant(url, opts, 'GET') && url.includes('pages') ? reply(503, { error: 'busy' }) : undefined, async () => { await grantBy(x, good); await assert.rejects(open(x, 'c'), e => e.status === 503); });
  }
  const c = await open(x, 'c');
  assert.equal((await ringData(c)).keys.pages_weeks.newest, kid, 'repaired: taken from any app');
  // She holds that app now. A newer key that she cannot take leaves her entry as it is, also when this app writes her ring.
  const was = (await ringData(c)).keys.pages_weeks, next = await on(x.one, () => U.rotate(b, 'weeks')), older = newKid(), tail = `pages_weeks.${next}`;
  await grantBy(x, { collection: 'pages_weeks', kid: older, vault: weeks.vault });
  await putJunk(x, x.C, tail);
  const c2 = await open(x, 'c'), turned = await on(x.two, () => U.rotate(c2, 'weeks'));
  assert.deepEqual((await ringData(c2)).keys.pages_weeks, was);
  assert.equal((await open(x, 'a')).seals.get('weeks').kid, turned);
  assert.equal((await rosterOf(x)).newest.pages_weeks, next);
  await assert.rejects(open(x, 'c', { slot: 'pages' }), code('seal_failed'));
  await on(x.one, () => U.share(b, x.C.account, { collections: ['weeks'] }));
  assert.equal((await open(x, 'c', { slot: 'pages' })).seals.get('weeks').kid, next);
});

test('a group: the finish needs the newest key and the slot record of each app', async () => {
  const x = await group(), { link, id } = await show(x);
  await ask(x, link);
  await approve(x, id, { everywhere: true });
  const b = await twoApps(x), kid = b.seals.get('weeks').kid;
  for (const tail of [`pages_weeks.${kid}`, '_slot.pages']) {
    await putJunk(x, x.C, tail);
    await assert.rejects(finish(x), code('seal_failed'), tail);
    await dropGrant(x, x.C, tail);
    await assert.rejects(finish(x), code('rollback'), tail);
    assert.equal((await ringData(x.c)).roster, null);
    await on(x.one, () => U.share(b, x.C.account, { collections: ['weeks'] }));   // writes over it
  }
  await finish(x);
  assert.equal((await open(x, 'c', { slot: 'pages' })).seals.get('weeks').kid, kid);
});

test('a group: share once leaves out a collection with a key that did not open, and gives the others', async () => {
  const x = await together({ everywhere: true }), b = await twoApps(x), kid = newKid(), forC = async () => (await rosterOf(x)).members[1].collections.filter(n => n.startsWith('pages_')).sort();
  await on(x.one, () => U.addCollections(b, { collections: MEALS }));
  await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, collections: ['kitchen_weeks'] } : m)) }));
  await putJunk(x, x.A, `pages_weeks.${kid}`);
  assert.ok(held(await open(x, 'a', { slot: 'pages', collections: BOTH })), 'the Store is unlocked');
  assert.deepEqual(await forC(), ['pages_meals']);
  const { raw } = await grantBy(x, { by: x.c, to: x.a, collection: 'pages_weeks', kid, vault: b.seals.get('weeks').vault });
  await open(x, 'a', { slot: 'pages', collections: BOTH });
  assert.deepEqual(await forC(), ['pages_meals', 'pages_weeks']);
  assert.equal((await ringData(await open(x, 'c'))).keys.pages_weeks.all[kid], raw, 'every key comes with it');
});

test('a group: a slot record of another household or another app space is refused', async () => {
  const x = await group(), { link, id } = await show(x);
  await ask(x, link);
  await approve(x, id);
  const slotVault = (await ringData(x.a)).keys['_slot.kitchen'].vault, r = (await ringData(x.a)).roster, before = async () => (await ringData(x.c)).roster;
  const plant = raw => grantBy(x, { collection: '_slot', kid: 'kitchen', raw: b64(raw), vault: slotVault });
  for (const [raw, c] of [[JSON.stringify({ ns: x.ns, house: 'other' }), 'seal_failed'], [x.ns, 'seal_failed'], [JSON.stringify({ ns: 'conf/other/x', house: r.vault }), 'slot_taken']]) {
    await plant(raw);
    await assert.rejects(finish(x), code(c), raw);
    assert.equal(await before(), null);
  }
  await intercepting(async (url, opts) => { if (!isList(url, 'grant/')) return undefined; const page = await (await realFetch(url, opts)).json(); return reply(200, { ...page, items: page.items.filter(i => !i.key.includes('_slot')) }); }, () => assert.rejects(finish(x), code('rollback')));
  await plant(JSON.stringify({ ns: x.ns, house: r.vault }));
  await finish(x);
  // C with a slot of her own there cannot join.
  const y = await group(), own = await show(y);
  await on(y.two, () => U.addCollections(y.c, { collections: MEALS }));
  await ask(y, own.link);
  await approve(y, own.id);
  await assert.rejects(finish(y), code('conflict'));
});

// --- rekey in a group of apps ---
const settledOpen = async (x, who, opts) => { const s = await open(x, who, opts); await on(who === 'a' ? x.one : x.two, finishing); return s; };
async function twoSlots() {
  const x = await together({ everywhere: true }), b = await open(x, 'a', { slot: 'pages', collections: {} });
  await on(x.one, () => U.addCollections(b, { collections: WEEKS }));
  x.b = await open(x, 'a', { slot: 'pages' });
  x.d2 = await open(x, 'c', { slot: 'pages' });
  await write(x.one, x.a, 'm1', 'kitchen'); await write(x.one, x.b, 'm1', 'pages');
  return x;
}
test('a group: one rekey covers both apps, a new code gives both, and the last finish changes the keys of both', async () => {
  const x = await twoSlots(), before = await ringData(x.a);
  await replace(x);
  const mid = await ringData(x.a);
  for (const n of ['kitchen_weeks', 'pages_weeks']) assert.deepEqual([mid.keys[n].newest, mid.keys[n].shared], [before.keys[n].newest, true]);
  assert.deepEqual([mid.keys['_slot.kitchen'], mid.keys['_slot.pages']], [before.keys['_slot.kitchen'], before.keys['_slot.pages']]);
  assert.deepEqual(mid.roster.shares, before.roster.shares);
  await reads(x, 'c', await settledOpen(x, 'c', { slot: 'pages' }), { m1: 'pages' });
  const got = await pairAgain(x);
  assert.deepEqual([sorted(got.collections), got.missing], [['weeks'], []]);
  const r2 = await rosterOf(x), hers = await ringData(x.c);
  assert.deepEqual([r2.due, r2.members[1].everywhere], [[], true]);
  for (const n of ['kitchen_weeks', 'pages_weeks']) assert.ok(r2.newest[n] !== before.keys[n].newest && hers.keys[n].newest === r2.newest[n], n);
  assert.equal(hers.keys['_slot.pages'].vault, before.keys['_slot.pages'].vault);
  for (const slot of ['kitchen', 'pages']) for (const who of ['a', 'c']) await reads(x, who, await settledOpen(x, who, { slot }), { m1: slot });
  const sealedUnder = async ns => (await api('GET', `/ns/${ns}/docs/weeks/weeks/m1`)).body.sealed.kid;
  assert.deepEqual([await sealedUnder(x.ns), await sealedUnder(x.other)], [r2.newest.kitchen_weeks, r2.newest.pages_weeks]);
  // everywhere goes on for the next collection.
  const b3 = await open(x, 'a', { slot: 'pages' });
  await on(x.one, () => U.addCollections(b3, { collections: MEALS }));
  await open(x, 'a', { slot: 'pages', collections: BOTH });
  await open(x, 'c', { slot: 'pages', collections: BOTH });
});
test('a group: a waiting grant for another slot is kept, and a private app gets a new key', async () => {
  const x = await twoSlots();
  // C rotates pages, and A opens only kitchen since.
  const kid = await on(x.two, () => U.rotate(x.d2, 'weeks'));
  await write(x.two, x.d2, 'm2', 'hers');
  assert.ok(!(kid in (await ringData(x.a)).keys.pages_weeks.all));
  await replace(x);
  const { keys } = await ringData(x.a);
  assert.equal(keys.pages_weeks.newest, kid);
  await reads(x, 'a', await settledOpen(x, 'a', { slot: 'pages' }), { m1: 'pages', m2: 'hers' });
});
test('a group: a member whose slot came from the household runs rekey: her old ring is read and deleted', async () => {
  const x = await twoSlots(), old = (await ringData(x.c)).keys['_slot.kitchen'];
  await replace(x, { who: 'c' });
  const { keys, todo } = await ringData(x.c);
  assert.deepEqual([keys['_slot.kitchen'], todo], [old, []]);
  assert.equal(Object.keys(await keyring(x.ks)).filter(k => k.startsWith(`ring/${x.C.account}/`)).length, 1);
  // The keys of a slot that an old tab got after the move are collected too.
  const y = await together(), late = await open(y, 'c', { slot: 'pages', collections: {} }), b = await open(y, 'a', { slot: 'pages', collections: {} });
  await on(y.one, () => U.addCollections(b, { collections: WEEKS }));
  let once = false;
  await intercepting(async (url, opts) => {
    if (!isPerson(url, opts, 'PUT') || once) return undefined;
    once = true;
    const r = await realFetch(url, opts);
    await on(y.one, () => U.share(b, y.C.account, { collections: ['weeks'] }));
    await on(y.two, () => U.addCollections(late, { collections: WEEKS }));
    return r;
  }, () => replace(y, { who: 'c' }));
  const now = (await ringData(y.c)).keys;
  assert.deepEqual([now['_slot.pages'].shared, now.pages_weeks.shared, now.pages_weeks.newest], [true, true, b.seals.get('weeks').kid]);
});
test('a group: R72.2: a promise holds for the key that the person let in, and not for one that the roster names later', async () => {
  // The thief has the roster key. He puts his own key in her entry: before the unlock, or between its reads of the roster.
  for (const late of [false, true]) {
    const x = await together({ everywhere: true }), b = await open(x, 'a', { slot: 'pages', collections: {} }), thief = await pubText((await pairOfKeys()).publicKey);
    await on(x.one, () => U.addCollections(b, { collections: WEEKS }));
    const swap = () => editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, pub: thief } : m)) }));
    let reads = 0;
    if (!late) await swap();
    await intercepting(async (url, opts) => { if (late && isRoster(url, opts, 'GET') && ++reads === 2) await swap(); return undefined; }, () => open(x, 'a', { slot: 'pages' }));
    const now = await rosterOf(x);
    assert.equal(now.members[1].pub, thief);
    if (late) assert.ok(reads >= 2);
    assert.deepEqual([now.members[1].collections, now.newest.pages_weeks], [['kitchen_weeks'], undefined], `late: ${late}`);
    assert.deepEqual(Object.keys(await keyring(x.ks)).filter(k => k.startsWith(`grant/${x.C.account}/`) && k.includes('pages')), []);
    // A plain share gives what the person names, and does not move the promise.
    const [promise] = (await ringData(x.a)).roster.shares;
    await on(x.one, () => U.share(x.a, x.C.account, { collections: ['weeks'] }));
    assert.deepEqual((await ringData(x.a)).roster.shares, [promise]);
    assert.notEqual(promise.pub, thief);
  }
});

test('a group: R72.2: an approval of her new key with everywhere moves the promise to it', async () => {
  const x = await together({ everywhere: true }), r1 = (await ringData(x.a)).roster;
  await replace(x, { who: 'c' });
  await editRosterIn(x, r1, () => ({ replaced: null }));
  await pairAgain(x);
  assert.deepEqual((await ringData(x.a)).roster.shares, [{ account: x.C.account, from: 'kitchen', pub: await pubText(held(x.c).publicKey) }]);
  const b = await open(x, 'a', { slot: 'pages', collections: {} });
  await on(x.one, () => U.addCollections(b, { collections: WEEKS }));
  await open(x, 'a', { slot: 'pages' });
  assert.ok((await rosterOf(x)).members[1].collections.includes('pages_weeks'));
});

test('a group: F1: the page is told the app of each listed collection, and she keeps what the person confirms', async () => {
  const x = await twoSlots();
  await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, collections: [...m.collections, 'attic_old_tools'] } : m)), newest: { ...now.newest, attic_old_tools: newKid() } }));
  await replace(x);
  const { link, id } = await show(x);
  await ask(x, link);
  assert.deepEqual((await listed(x, id)).listed, [{ name: 'kitchen_weeks', app: x.ns, collection: 'weeks' }, { name: 'pages_weeks', app: x.other, collection: 'weeks' }, { name: 'attic_old_tools', app: 'attic', collection: 'old_tools' }]);
  await approve(x, id, { collections: undefined, again: word(x, { collections: ['pages_weeks'] }) });
  assert.deepEqual((await rosterOf(x)).members[1].collections, ['pages_weeks']);
  const got = await finish(x);
  assert.deepEqual([got.collections, got.missing], [{}, ['weeks']]);
});

// --- An approval decides the promise too (R75) ---
const sharesOf = async s => (await ringData(s)).roster.shares, hers = async x => (await rosterOf(x)).members[1].collections;
const kitchenOnly = (x, more = {}) => ({ collections: undefined, everywhere: false, again: word(x, { collections: ['kitchen_weeks'], ...more }) });
const pagesGrants = async x => Object.entries(await keyring(x.ks)).filter(([k]) => k.startsWith(`grant/${x.C.account}/`) && k.includes('pages')).sort();

test('a group: R75: an app that the person leaves out does not come back, unless everywhere is said again', async () => {
  for (const newKey of [false, true]) for (const everywhere of [false, true]) {
    const x = await twoSlots(), r1 = (await ringData(x.a)).roster, why = JSON.stringify({ newKey, everywhere });
    if (newKey) { await replace(x, { who: 'c' }); await editRosterIn(x, r1, () => ({ replaced: null })); }
    const { link, id } = await show(x);
    await ask(x, link);
    const r = await listed(x, id), grants = await pagesGrants(x);
    assert.deepEqual([r.everywhere, r.newKey], [true, newKey], why);
    await approve(x, id, { ...kitchenOnly(x, { newKey }), everywhere });
    assert.deepEqual(await sharesOf(x.a), everywhere ? [{ account: x.C.account, pub: await pubText(held(x.c).publicKey), from: 'kitchen' }] : [], why);
    assert.deepEqual(await hers(x), ['kitchen_weeks'], why);
    await finish(x);
    for (const slot of ['pages', 'kitchen', 'pages']) await open(x, 'a', { slot });
    assert.deepEqual(await hers(x), everywhere ? ['kitchen_weeks', 'pages_weeks'] : ['kitchen_weeks'], why);
    if (!everywhere) assert.deepEqual(await pagesGrants(x), grants, why);
    const next = await show(x);
    await ask(x, next.link);
    assert.equal((await listed(x, next.id)).everywhere, everywhere, why);
  }
});

test('a group: R75: everywhere, said in another app than before, is a promise from that app', async () => {
  const x = await twoSlots();
  await editData(x.a, data => { data.roster.shares[0].from = 'pages'; return data; });
  const { link, id } = await show(x);
  await ask(x, link);
  await approve(x, id, { ...kitchenOnly(x), everywhere: true });
  assert.equal((await sharesOf(x.a))[0].from, 'kitchen');
  await open(x, 'a', { slot: 'pages' });
  assert.deepEqual(await hers(x), ['kitchen_weeks', 'pages_weeks']);
});

test('a group: R75: the promise goes before any grant or roster write, and the same approval works after a stop', async () => {
  for (const is of [isGrant, isRoster, isAnswer]) {
    const x = await twoSlots(), { link, id } = await show(x);
    await ask(x, link);
    const r = await listed(x, id), call = () => on(x.one, () => U.approvePairing(x.a, id, { code: r.code, version: r.version, ...kitchenOnly(x) }));
    if (is === isGrant) await dropGrant(x, x.C, `kitchen_weeks.${x.a.seals.get('weeks').kid}`);   // so that one is written
    const seen = [];
    await intercepting(async (url, opts) => {
      if ([isGrant, isRoster].some(f => f(url, opts, 'PUT'))) seen.push((await sharesOf(x.a)).length);
      return is(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined;
    }, () => assert.rejects(call(), e => e.status === 503));
    assert.ok(seen.length && seen.every(n => n === 0), 'gone at the first of these writes');
    assert.deepEqual(await sharesOf(x.a), []);
    await call();
    assert.deepEqual([await sharesOf(x.a), await hers(x)], [[], ['kitchen_weeks']]);
    await finish(x);
    await open(x, 'a', { slot: 'pages' });
    assert.deepEqual(await hers(x), ['kitchen_weeks']);
  }
});

test('a group: R75: a share changes no promise, and the promises of and to another member stay', async () => {
  const x = await twoSlots(), d = await tab(x.ns), four = phone(), keys = await x.keys();
  await on(four, () => setUp2(d, { collections: {}, keys }));
  const first = await show(x);
  await ask(x, first.link, { s: d, p: four });
  await approve(x, first.id, { everywhere: true });
  await finish(x, { s: d, p: four });
  const toD = { account: held(d).account, pub: await pubText(held(d).publicKey), from: 'kitchen' }, promise = { account: x.C.account, pub: await pubText(held(x.c).publicKey), from: 'kitchen' };
  await editData(d, data => { data.roster.shares = [promise]; return data; });
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['weeks'] }));
  assert.deepEqual(await sharesOf(x.a), [promise, toD]);
  const { link, id } = await show(x);
  await ask(x, link);
  await approve(x, id, kitchenOnly(x));
  await finish(x);
  assert.deepEqual([await sharesOf(x.a), await sharesOf(d)], [[toD], [promise]]);
  assert.equal((await rosterOf(x)).members[1].everywhere, true, 'the mark on the roster is not only his');
  const next = await show(x);
  await ask(x, next.link);
  assert.equal((await listed(x, next.id)).everywhere, false, 'only his own promise is told');
});

test('a group: R75: an unlock that runs during the approval does not give the app back', async () => {
  for (const [when, method, nth] of [['before it reads the roster', 'GET', 2], ['before it writes the roster', 'PUT', 1]]) {
    const x = await twoSlots(), a2 = await open(x, 'a'), { link, id } = await show(x);
    await ask(x, link);
    await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, collections: ['kitchen_weeks'] } : m)) }));   // so that the unlock has something to give
    let n = 0;
    await intercepting(async (url, opts) => {
      if (isRoster(url, opts, method) && ++n === nth) await approve(x, id, { by: a2, ...kitchenOnly(x) });
      return undefined;
    }, () => open(x, 'a', { slot: 'pages' }));
    assert.ok(n >= nth, when);
    assert.deepEqual([await sharesOf(x.a), await hers(x)], [[], ['kitchen_weeks']], when);
  }
});

test('a group: P2: an approval that stopped at its roster write and runs again writes the roster, so a running unlock does not give the app back', async () => {
  const x = await twoSlots(), a2 = await open(x, 'a'), { link, id } = await show(x);
  await ask(x, link);
  await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.C.account ? { ...m, collections: ['kitchen_weeks'] } : m)) }));   // her listing is what the approval writes, so nothing else in it changes
  const call = () => approve(x, id, { by: a2, ...kitchenOnly(x) });
  let n = 0, busy = false;
  await intercepting(async (url, opts) => {
    if (!isRoster(url, opts, 'PUT')) return undefined;
    if (busy) return reply(503, { error: 'busy' });
    if (++n === 1) {   // the unlock has checked the promise, and its write is on its way
      busy = true;
      await assert.rejects(call(), e => e.status === 503);
      busy = false;
      assert.deepEqual(await sharesOf(x.a), [], 'the first try ended the promise');
      await call();
    }
    return undefined;
  }, () => open(x, 'a', { slot: 'pages' }));
  assert.ok(n > 1, 'the second try wrote the roster');
  assert.deepEqual([await sharesOf(x.a), await hers(x)], [[], ['kitchen_weeks']]);
  await finish(x);
  await open(x, 'a', { slot: 'pages' });
  assert.deepEqual(await hers(x), ['kitchen_weeks']);
});

test('a group: R75: a rekey does not bring back a promise that ended while the kit was shown', async () => {
  const x = await twoSlots(), a2 = await open(x, 'a'), { link, id } = await show(x);
  await ask(x, link);
  const out = await replace(x, { confirmKit: async () => { await approve(x, id, { by: a2, ...kitchenOnly(x) }); return true; } });
  assert.deepEqual([out.inForce, out.reason?.code], ['old', 'conflict']);
  assert.deepEqual(await sharesOf(a2), []);
});

test('a group: R75: an approval of an account that the roster lists no more drops an old promise too', async () => {
  const x = await together({ everywhere: true }), r1 = (await ringData(x.a)).roster;
  await replace(x, { who: 'c' });
  await editRosterIn(x, r1, now => ({ replaced: null, members: now.members.filter(m => m.account !== x.C.account) }));
  const { link, id } = await show(x);
  await ask(x, link);
  assert.equal((await listed(x, id)).listed, null);
  await assert.rejects(approve(x, id, { again: word(x, { collections: [] }) }), code('member_listed'));   // a word for somebody who is not listed
  assert.equal((await ringData(x.a)).roster.shares.length, 1, 'a refused call changes nothing');
  await approve(x, id, { everywhere: false });
  assert.deepEqual((await ringData(x.a)).roster.shares, []);
});

test('a group: F2: a slot that the new roster names no more is hers alone, with new keys', async () => {
  const x = await twoSlots(), before = (await ringData(x.c)).keys, r1 = (await ringData(x.a)).roster;
  await replace(x);
  await editRoster(x, now => ({ members: now.members.map(m => ({ ...m, collections: ['kitchen_weeks'] })), newest: { kitchen_weeks: now.newest.kitchen_weeks }, due: ['kitchen_weeks'] }));
  await pairAgain(x);
  const { keys } = await ringData(x.c);
  assert.deepEqual([keys['_slot.kitchen'].shared, keys['_slot.pages'].shared, keys.pages_weeks.shared, keys.kitchen_weeks.shared], [true, undefined, undefined, true]);
  assert.ok(keys.pages_weeks.newest !== before.pages_weeks.newest && before.pages_weeks.newest in keys.pages_weeks.all);
  assert.deepEqual(keys['_slot.pages'].all, before['_slot.pages'].all, 'the record is no key');
  await reads(x, 'c', await settledOpen(x, 'c', { slot: 'pages' }), { m1: 'pages' });
});

test('a group: F3: an app that a phone on the old keys started and shared after the commit does not stop the move', async () => {
  const x = await together(), r1 = (await ringData(x.a)).roster, old = await docAt(x.ks, `person/${x.A.account}/self`);
  let step = 0;
  await intercepting(async (url, opts) => {
    if (step === 1 && isPerson(url, opts, 'GET') && url.includes(x.A.account)) return reply(200, old);
    if (!isPerson(url, opts, 'PUT') || step) return undefined;
    const r = await realFetch(url, opts); step = 1;
    const b = await twoApps(x);
    await on(x.one, () => U.share(b, x.C.account, { collections: ['weeks'] }));
    step = 2;
    return r;
  }, () => replace(x));
  const { roster, keys } = await ringData(x.a);
  assert.equal(roster.written, true);
  assert.ok(keys.pages_weeks && !keys.pages_weeks.shared && !keys['_slot.pages'].shared);
  assert.deepEqual((await rosterOf(x)).members.map(m => m.collections), [['kitchen_weeks'], ['kitchen_weeks', 'pages_weeks']]);
  assert.ok((await rosterIn(x, r1)).replaced);
});

test('a group: J9: a slot record of the household that only the old ring has is collected with its keys', async () => {
  const x = await together(), old = await open(x, 'c'), me = held(old), { vault } = (await ringData(old)).roster, kid = newKid();
  const slot = v => ({ newest: 'attic', vault: 'v9', all: { attic: b64(new TextEncoder().encode(JSON.stringify({ ns: 'attic-ns', house: v }))) }, shared: true });
  const plant = () => changeRing(me.ring.ks, me.account, me.v2, data => { data.keys['_slot.attic'] = slot(vault); data.keys['_slot.cellar'] = slot('another household'); data.keys.attic_tools = { newest: kid, vault: 'v9', all: { [kid]: b64(bytes(32)) } }; return data; });
  let once = false;
  await intercepting(async (url, opts) => { if (!isPerson(url, opts, 'PUT') || once) return undefined; once = true; const r = await realFetch(url, opts); await plant(); return r; }, () => replace(x, { who: 'c' }));
  const { keys } = await ringData(x.c);
  assert.deepEqual([keys['_slot.attic']?.shared, kid in keys.attic_tools.all, keys['_slot.cellar']], [true, true, undefined]);
});

test('a group: a private slot loses a mark that no roster names, and a bad newest grant of another app stops rekey', async () => {
  const x = await together(), b = await open(x, 'a', { slot: 'pages', collections: {} });
  await on(x.one, () => U.addCollections(b, { collections: WEEKS }));
  await editData(x.a, data => { data.keys['_slot.pages'].shared = data.keys.pages_weeks.shared = true; return data; });
  const before = (await ringData(x.a)).keys;
  await replace(x);
  const { keys } = await ringData(x.a);
  assert.deepEqual([keys['_slot.pages'].shared, keys.pages_weeks.shared, keys['_slot.kitchen'].shared], [undefined, undefined, true]);
  assert.ok(!(keys.pages_weeks.newest in before.pages_weeks.all));
  const y = await twoSlots(), kid = await on(y.two, () => U.rotate(y.d2, 'weeks'));
  await putJunk(y, y.A, `pages_weeks.${kid}`);
  const was = await keyring(y.ks);
  await assert.rejects(replace(y), code('seal_failed'));
  assert.deepEqual(await keyring(y.ks), was);
});

test('the roster key is in no request and in no Web Storage', async () => {
  const sent = [], said = [], x = await intercepting((url, opts) => { sent.push([url, JSON.stringify(opts.headers ?? {}), String(opts.body ?? '')].join('\n')); }, async () => {
    const y = await asked();
    await assert.rejects(finish(y), e => said.push([e.message, e.hint, e.stack, JSON.stringify(e)].join('\n')) > 0);
    await approve(y, y.id);
    await assert.rejects(finish(y, { collections: BOTH }), e => said.push([e.message, e.hint, e.stack, JSON.stringify(e)].join('\n')) > 0);
    await finish(y);
    await on(y.one, () => U.rotate(y.a, 'weeks'));
    await on(y.one, () => U.share(y.a, y.C.account, { collections: ['meals'] }));
    await again(y, 'c', BOTH);
    return y;
  });
  assert.ok(sent.length > 40 && said.length === 2);
  const data = await ringData(x.a), s = readLink(x.link, 0).secret, raws = Object.values(data.keys).flatMap(e => Object.values(e.all)), jwk = await crypto.subtle.exportKey('jwk', held(x.a).privateKey);
  const web = [x.one, x.two].flatMap(p => p.web.all().map(e => e.join('='))), rows = [x.one, x.two].map(p => JSON.stringify([...p.idb.rows]));
  for (const secret of [data.roster.key, b64(s), ...raws, jwk.d]) for (const form of [secret, b64url(Buffer.from(secret, 'base64')), Buffer.from(secret, 'base64').toString('hex')]) assert.ok([...sent, ...said, ...web, ...rows].every(t => !t.includes(form)));
  for (const p of [x.one, x.two]) for (const [k, v] of p.web.all()) if (!k.startsWith('ds-writer:')) assert.match(v, /^\d+$/, k);
});

test('every code household.js raises is in UNLOCK_ERRORS', () => {
  const src = readFileSync(new URL('../household.js', import.meta.url), 'utf8'), raised = [...src.matchAll(/\brefuse\(\d{3}, '([a-z_]+)'/g)].map(m => m[1]);
  assert.ok(raised.length >= 2);
  assert.deepEqual(raised.filter(c => !U.UNLOCK_ERRORS.includes(c)), []);
  assert.ok(U.UNLOCK_ERRORS.includes('pair_needed'));
});

// --- Start the household again: restartHousehold (design §8). One account begins a new household alone, with new shared keys at once ---
const restart = (x, { s = x.a, p = x.one } = {}) => on(p, async () => { const r = await U.restartHousehold(s); await finishing(); return r; });
const code2 = c => e => e.code === c;   // of a read, whose error has no hint of ours
const sealedNow = async (x, id) => [await kidOf(x, id), (await ringData(x.a)).keys.weeks.newest];
// C reads what was there, and nothing that A writes from now on.
async function shutOut(x, id = 'secret') {
  await write(x.one, x.a, id, 'only his');
  const [kid, newest] = await sealedNow(x, id);
  assert.equal(kid, newest);
  await assert.rejects(dinner(x.two, x.c, id), code2('seal_failed'));
}
async function bothRead(x, a, c) {
  const [n, m] = [unique(), unique()];
  await write(x.one, a, n, 'his next'); await write(x.two, c, m, 'her next');
  for (const [who, s] of [['a', a], ['c', c]]) await reads(x, who, s, { [n]: 'his next', [m]: 'her next' });
}

test('restart: the forms, and C goes on reading what was there until she has paired again', async () => {
  const x = await joined(); await write(x.one, x.a, 'm1', 'before'); await write(x.two, x.c, 'm2', 'hers');
  const before = await ringData(x.a), r1 = before.roster, person = await docAt(x.ns, `person/${x.A.account}/self`), first = before.keys.weeks.newest;
  assert.deepEqual(await restart(x), { collections: ['weeks'], before: [x.C.account] });
  const now = await ringData(x.a), { version, ...r3 } = await rosterOf(x), pub = await pubText(held(x.a).publicKey);
  assert.deepEqual([now.roster.vault, now.roster.written, now.roster.shares, sorted(now.roster)], [r1.vault, true, [], ['gen', 'key', 'shares', 'vault', 'written']]);
  assert.ok(now.roster.gen !== r1.gen && now.roster.key !== r1.key);
  const { weeks } = now.keys;
  assert.ok(!(weeks.newest in before.keys.weeks.all) && first in weeks.all && weeks.shared === true && weeks.stays === now.roster.gen);
  assert.deepEqual(now.keys.meals, before.keys.meals, 'a private one stays as it is');
  assert.deepEqual(r3, { n: 1, members: [{ account: x.A.account, pub, collections: ['weeks'], paired: true }], newest: { weeks: weeks.newest }, replaced: null, due: [] });
  assert.deepEqual((await rosterIn(x, r1)).replaced, { gen: now.roster.gen, account: x.A.account, pub });
  assert.deepEqual(await docAt(x.ns, `person/${x.A.account}/self`), person, 'the main key does not change');
  assert.deepEqual(now.todo, []);
  await shutOut(x);
  await write(x.two, x.c, 'm3', 'under the old key');
  await reads(x, 'a', x.a, { m1: 'before', m2: 'hers', m3: 'under the old key' });
  await reads(x, 'c', x.c, { m1: 'before' });
  const s = await tab(x.ns);
  assert.equal((await on(x.two, () => unlock(s, { collections: WEEKS, ui: typed(x.C.kit), account: x.C.account }))).notice, 'pair_needed');
  const old = await keyring(x.ns); await open2(x, 'a', BOTH);
  assert.deepEqual(await keyring(x.ns), old, 'a second unlock writes nothing');
  await pairAgain(x, { collections: ['weeks'] });
  await reads(x, 'c', x.c, { secret: 'only his', m1: 'before' });
  await bothRead(x, x.a, x.c);
  await bothRead(x, await open2(x, 'a'), await open2(x, 'c'));
});

test('restart: who cannot call it is refused, and nothing is written', async () => {
  const x = await two(), before = await keyring(x.ns);
  await assert.rejects(restart(x), code('bad_input'), 'in no household');
  await assert.rejects(on(x.one, async () => U.restartHousehold(await tab(x.ns))), code('locked'));
  const v1 = await tab(x.ns), p = phone();
  await on(p, () => setUp(v1, { collections: {}, password: PASSWORD }));
  const now = await keyring(x.ns);
  await assert.rejects(on(p, () => U.restartHousehold(v1)), e => code('bad_input')(e) && /rekey/.test(e.hint));
  assert.deepEqual(await keyring(x.ns), now);
  assert.ok(Object.keys(before).every(k => now[k] === before[k]));
  // A phone on replaced keys, which still finds its old ring.
  const y = await joined(), [four, a2] = await otherPhone(y);
  __test.stop = 'collect';
  try { await replace(y); } finally { __test.stop = null; }
  const there = await keyring(y.ns);
  await assert.rejects(on(four, () => U.restartHousehold(a2)), code('keys_replaced'));
  assert.deepEqual(await keyring(y.ns), there);
});

test('restart: a member who never pairs, or one that a thief invented, no longer holds up the keys', async () => {
  for (const invented of [false, true]) {
    const x = await joined(), r1 = (await ringData(x.a)).roster; await write(x.one, x.a, 'm1', 'before');
    if (invented) await editRoster(x, now => ({ members: [...now.members, { account: 'nobody', pub: now.members[1].pub, collections: ['weeks'], paired: true }] }));
    await replace(x);
    const r2 = (await ringData(x.a)).roster, first = x.a.seals.get('weeks').kid;
    assert.deepEqual((await status(x)).oldKeys, ['weeks']);
    if (invented) { x.c = await open2(x, 'c'); await pairAgain(x, { collections: undefined }); }
    assert.equal((await rosterOf(x)).newest.weeks, first, 'the key did not change');
    const { before } = await restart(x);
    assert.deepEqual([...before].sort(), (invented ? [x.C.account, 'nobody'] : [x.C.account]).sort());
    { const { waitingFor, oldKeys, moving } = await status(x); assert.deepEqual([waitingFor, oldKeys, moving], [[], [], false]); }
    assert.equal((await rosterIn(x, r2)).replaced.gen, (await ringData(x.a)).roster.gen);
    assert.ok((await rosterIn(x, r1)).replaced);
    await shutOut(x);
    x.c = await open2(x, 'c');
    await reads(x, 'c', x.c, { m1: 'before' });
    await pairAgain(x, { collections: ['weeks'] });
    await bothRead(x, await open2(x, 'a'), await open2(x, 'c'));
  }
});

test('restart: an account that a false mark set apart, before or during its move, begins a new household', async () => {
  for (const during of [false, true]) {
    const x = await joined(), r1 = (await ringData(x.a)).roster, mark = { gen: 'false', account: x.C.account, pub: 'x' };
    await write(x.one, x.a, 'm1', 'before');
    if (during) await afterCommit(() => editRosterIn(x, r1, () => ({ replaced: mark })), () => replace(x));
    else { await editRosterIn(x, r1, () => ({ replaced: mark })); x.a = await open2(x, 'a', BOTH); }
    assert.deepEqual([(await ringData(x.a)).roster.gen === null, (await status(x)).oldKeys, (await status(x)).waitingFor], [during, ['weeks'], []]);
    await assert.rejects(on(x.one, () => U.rotate(x.a, 'weeks')), code('pair_needed'));
    assert.deepEqual(await restart(x), { collections: ['weeks'], before: during ? [] : [x.C.account] });
    assert.deepEqual((await rosterIn(x, r1)).replaced, mark, 'a mark that counts stays');
    await shutOut(x);
    await reads(x, 'c', x.c, { m1: 'before' });
    await pairAgain(x, { collections: ['weeks'] });   // she has seen no mark: it names her
    await bothRead(x, await open2(x, 'a'), await open2(x, 'c'));
    assert.ok(!('notice' in await on(x.one, async () => unlock(await tab(x.ns), { collections: WEEKS, ui: typed(x.A.kit) }))));
  }
});

test('restart: the member who replaced the household is lost, and another one begins again', async () => {
  const x = await joined(); await write(x.one, x.a, 'm1', 'before');
  await replace(x, { who: 'c' });   // and her phone falls in the lake
  x.a = await open2(x, 'a', BOTH);
  assert.deepEqual((await status(x)).oldKeys, ['weeks']);
  const r1 = (await ringData(x.a)).roster, { gen, pub } = r1.replaced;
  await restart(x);
  assert.deepEqual((await rosterIn(x, r1)).replaced, { gen, account: x.C.account, pub }, 'hers stays');
  await shutOut(x);
  const d = await tab(x.ns), third = phone();
  await on(third, () => setUp2(d, { collections: {} }));
  await pairAgain(x, { s: d, p: third, collections: ['weeks'] });
  assert.equal(await dinner(third, d, 'secret'), 'only his');
  // She finds her phone, and pairs: R2 of hers has him, unpaired.
  await pairAgain(x, { collections: ['weeks'] });
  await bothRead(x, x.a, x.c);
});

test('restart: a stop after each write: the household is the old one or the new one, and the next unlock goes on', async () => {
  for (const moving of [false, true]) {
    let n = 1, fresh = 0;
    for (; ; n++) {
      const x = await joined(); await write(x.one, x.a, 'm1', 'before'); await write(x.two, x.c, 'm2', 'hers');
      const kid = await on(x.two, () => U.rotate(x.c, 'weeks')); await write(x.two, x.c, 'm3', 'under her new key');   // A has not taken it yet
      if (moving) await intercepting((url, opts) => (isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), () => replace(x));
      const was = (await ringData(x.a)).roster;
      const done = !await cut(n, x.one, async () => { await U.restartHousehold(x.a); });
      const a = await open2(x, 'a', BOTH), { roster, keys, todo } = await ringData(a);
      if (n === 1 || roster.gen !== was.gen) { fresh++; assert.deepEqual([roster.written, 'from' in roster, todo, (await rosterOf(x, a)).members.map(m => m.account), keys.weeks.stays], [true, false, [], [x.A.account], roster.gen], `${moving} ${n}`); }
      assert.ok(kid in keys.weeks.all, 'the one copy of a key that waited is not lost');
      await reads(x, 'a', a, { m1: 'before', m2: 'hers', m3: 'under her new key' });
      const c = await open2(x, 'c'); await reads(x, 'c', c, { m1: 'before', m2: 'hers', m3: 'under her new key' });
      await pairAgain(x, { by: a, s: c, collections: ['weeks'] });
      await on(x.one, () => U.share(a, x.C.account, { collections: ['meals'] }));
      await bothRead(x, await open2(x, 'a', BOTH), await open2(x, 'c', BOTH));
      if (done) break;
    }
    assert.ok(fresh > 4, `the ring, the roster, the mark, a grant and the ring: ${fresh}`);
  }
});

test('restart: a store that cannot be reached, for all or for one read, stops it before any write', async () => {
  const x = await joined(), kid = await on(x.two, () => U.rotate(x.c, 'weeks')), before = await keyring(x.ns);
  await write(x.two, x.c, 'm3', 'under her new key');
  await intercepting(url => { throw new TypeError(`offline ${url}`); }, () => assert.rejects(restart(x)));
  // The old roster names who can have made a grant. With no answer, a key that waits would be deleted unread.
  for (const what of [isRoster, isGrant]) await intercepting((url, opts) => (what(url, opts, 'GET') ? reply(503, { error: 'busy' }) : undefined), () => assert.rejects(restart(x), e => e.status === 503));
  assert.deepEqual(await keyring(x.ns), before);
  await restart(x);
  assert.ok(kid in (await ringData(x.a)).keys.weeks.all);
  await reads(x, 'a', x.a, { m3: 'under her new key' });
});

test('restart: an old roster that is hidden, junk or older than before does not stop it, also in a move', async () => {
  for (const moving of [false, true]) for (const what of ['hidden', 'junk', 'older', 'without him']) {
    const x = await joined(), r1 = (await ringData(x.a)).roster, key = rosterAt(r1), old = await docAt(x.ns, key); await write(x.one, x.a, 'm1', 'before');
    if (moving) await intercepting((url, opts) => (isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), () => replace(x));
    if (what === 'without him') await editRosterIn(x, r1, now => ({ members: now.members.filter(m => m.account !== x.A.account) }));
    if (what === 'older') { await editRosterIn(x, r1, () => ({})); await on(x.one, () => U.members(x.a)); }   // this phone has seen a newer one
    if (what === 'junk') { const { version } = await docAt(x.ns, key); await putAt(x.ns, key, { clear: {}, meta: { ver: version + 1, parents: [] }, sealed: { ...old.body.sealed, ct: b64(bytes(64)) } }, version); }
    const serve = (url, opts) => (isRoster(url, opts, 'GET') && url.includes(r1.gen) ? (what === 'hidden' ? notFound() : what === 'older' ? reply(200, old) : undefined) : undefined);
    await intercepting(serve, async () => {
      if (moving && what !== 'without him') {   // the move is stuck, and it is told
        const s = await tab(x.ns), told = await on(x.one, () => unlock(s, { collections: BOTH, ui: typed(x.A.kit), account: x.A.account })); await on(x.one, finishing);
        assert.equal(told.moveError, what === 'junk' ? 'seal_failed' : 'rollback', what);
        await assert.rejects(on(x.one, () => U.share(s, x.C.account, { collections: ['meals'] })), e => code(told.moveError)(e) && /restartHousehold/.test(e.hint));
      }
      const got = await restart(x);
      assert.deepEqual([got.collections, got.before], [['weeks'], what === 'without him' ? [x.C.account] : []], `${moving} ${what}`);
    });
    const { roster } = await ringData(x.a);
    assert.deepEqual([roster.written, 'from' in roster, (await rosterOf(x)).members.length], [true, false, 1]);
    await shutOut(x);
    x.c = await open2(x, 'c').catch(() => x.c); await pairAgain(x, { collections: ['weeks'] });
    await bothRead(x, await open2(x, 'a'), x.c);
  }
});

test('restart: in a move, the half-made roster is deleted, and only after the ring is written', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster;
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') && url.includes(r1.gen) ? reply(503, { error: 'busy' }) : undefined), () => replace(x));
  const r2 = (await ringData(x.a)).roster, there = async () => rosterAt(r2) in await keyring(x.ns);
  assert.ok(r2.from && await there());
  assert.deepEqual([(await status(x)).moving, (await status(x)).oldKeys], [true, ['weeks']]);
  await intercepting((url, opts) => (isRing(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), () => assert.rejects(restart(x)));
  assert.ok(await there(), 'the ring still names it');
  assert.deepEqual((await restart(x)).before, [x.C.account]);
  assert.ok(!await there());
  assert.equal((await status(x)).moving, false);
  assert.equal((await rosterIn(x, r1)).replaced.gen, (await ringData(x.a)).roster.gen);
  { const { replaced, members } = await rosterIn(x, r1); assert.equal(replaced.pub, members[0].pub, 'the key that he had there'); }
});

test('restart: a grant that opens nothing does not block a later share, and one that waits is taken as an older key', async () => {
  const x = await joined(), kid = await on(x.two, () => U.rotate(x.c, 'weeks'));
  await putJunk(x, x.A, `weeks.${newKid()}`); await putJunk(x, x.A, 'snacks.k-x');
  await restart(x);
  assert.deepEqual(Object.keys(await keyring(x.ns)).filter(k => k.startsWith(`grant/${x.A.account}/`)), [], 'every old grant to him is gone');
  const { weeks, snacks } = (await ringData(x.a)).keys;
  assert.ok(kid in weeks.all && weeks.newest !== kid && !snacks);
  await pairAgain(x, { collections: ['weeks'] });
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] }));
  await bothRead(x, await open2(x, 'a', BOTH), await open2(x, 'c', BOTH));
});

test('restart: a clean-up that runs at the same time does not lose the list of old grants', async () => {
  const x = await joined(), s = await again(x, 'a', BOTH), seal = { key: `seal/${x.A.account}/${b64url(bytes(16))}`, version: 1 }; let once = false;
  await putJunk(x, x.A, `weeks.${newKid()}`);
  await editData(x.a, d => ({ ...d, todo: [seal] }));
  await intercepting(async (url, opts) => {   // the clean-up has read the ring, and another tab starts again, and goes away, before it writes
    if (opts.method === 'DELETE' && url.includes('/seal/') && !once) { once = true; await putJunk(x, x.A, `weeks.${newKid()}`); __test.stop = 'collect'; try { await U.restartHousehold(s); } finally { __test.stop = null; } }
    return undefined;
  }, () => restart(x));
  assert.ok(once);
  await open2(x, 'a');
  assert.deepEqual([Object.keys(await keyring(x.ns)).filter(k => k.startsWith(`grant/${x.A.account}/`)), (await ringData(x.a)).todo], [[], []]);
});

test('restart: a member who rotates before the mark lands: her key is taken first, and what comes late is deleted', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster; let kid;
  await intercepting(async (url, opts) => {
    if (!isRoster(url, opts, 'PUT') || !url.includes(r1.gen) || kid) return undefined;
    kid = 'soon'; kid = await on(x.two, () => U.rotate(x.c, 'weeks'));
    await write(x.two, x.c, 'm1', 'under her new key');
    return undefined;
  }, () => restart(x));
  const { roster, keys: { weeks }, todo } = await ringData(x.a);
  assert.equal((await rosterIn(x, r1)).replaced.gen, roster.gen);
  assert.ok(kid in weeks.all && weeks.newest !== kid && weeks.stays === roster.gen);
  assert.deepEqual([todo, Object.keys(await keyring(x.ns)).filter(k => k.startsWith(`grant/${x.A.account}/`))], [[], []]);
  await reads(x, 'a', x.a, { m1: 'under her new key' });
  assert.equal(x.a.seals.get('weeks').kid, weeks.newest);
});

test('restart: a mark that fails is no failure, and the others can pair all the same', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster;
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') && url.includes(r1.gen) ? reply(503, { error: 'busy' }) : undefined), () => restart(x));
  assert.equal((await rosterIn(x, r1)).replaced, null);
  assert.ok(!('notice' in await on(x.two, async () => unlock(await tab(x.ns), { collections: WEEKS, ui: typed(x.C.kit) }))));
  await shutOut(x);
  await pairAgain(x, { collections: ['weeks'] });
  await bothRead(x, x.a, x.c);
});

test('restart: a false mark with his own name does not count, and is written over', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster;
  for (const account of [x.A.account, 'nobody']) {
    await editRosterIn(x, r1, () => ({ replaced: { gen: 'false', account, pub: 'x' } }));
    if (account === 'nobody') { await restart(x); assert.deepEqual((await rosterIn(x, r1)).replaced, { gen: (await ringData(x.a)).roster.gen, account: x.A.account, pub: await pubText(held(x.a).publicKey) }); }
  }
});

test('restart: another tab of the account goes on under the new key after its check, also when it was in a move', async () => {
  const x = await joined(), other = await again(x, 'a', BOTH), first = other.seals.get('weeks').kid;
  await restart(x);
  await write(x.one, other, 'soon', 'no check yet');
  assert.equal(await kidOf(x, 'soon'), first);
  await later(6 * 60000, () => write(x.one, other, 'later', 'after the check'));
  assert.equal(...await sealedNow(x, 'later'));
  await reads(x, 'a', x.a, { soon: 'no check yet', later: 'after the check' });
  // A second phone moves the household while this one starts it again.
  const y = await joined(); await write(y.one, y.a, 'm1', 'before');
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), () => replace(y));
  const two_ = await again(y, 'a', BOTH); let once = false;
  await intercepting(async (url, opts) => { if (!isRing(url, opts, 'PUT') || once) return undefined; once = true; await on(y.one, () => U.share(two_, y.C.account, { collections: ['meals'] })).catch(e => e.code); return undefined; }, () => restart(y));
  assert.ok(once);
  const { roster } = await ringData(y.a);
  assert.deepEqual([roster.written, 'from' in roster, (await rosterOf(y)).members.length], [true, false, 1]);
  await shutOut(y);
  await pairAgain(y, { collections: ['weeks'] });
  await bothRead(y, await open2(y, 'a'), await open2(y, 'c'));
});

test('restart: while the kit of a rekey is shown, it stops that rekey', async () => {
  const x = await joined(), s = await again(x, 'a', BOTH);
  const out = await replace(x, { confirmKit: async () => { await on(x.one, () => U.restartHousehold(s)); return true; } });
  assert.deepEqual([out.inForce, out.reason?.code], ['old', 'conflict']);
  x.a = s; await shutOut(x);
});

test('restart: no shared document is sealed again, with and without an earlier rekey, until a later full change', async () => {
  for (const earlier of [false, true]) {
    const x = earlier ? await replaced() : await joined();
    if (earlier) { await pairAgain(x, { collections: undefined }); await open2(x, 'a'); }
    else await write(x.one, x.a, 'm1', 'before');
    await write(x.two, x.c = await open2(x, 'c'), 'm2', 'hers'); await on(x.one, () => x.a.docs('meals').set('meals/1', { d: 'private' }));
    const kid = await kidOf(x, 'm1');
    await restart(x);
    for (let i = 0; i < 2; i++) await open2(x, 'a', BOTH);
    assert.deepEqual([await kidOf(x, 'm1'), await kidOf(x, 'm2')], [kid, kid]);
    const { left, kept } = await status(x);
    assert.deepEqual([left, kept], [0, 2]);
    await reads(x, 'c', x.c, { m1: 'before', m2: 'hers' });
    // Each one gets the new key when he writes it.
    x.a = await open2(x, 'a', BOTH); await reads(x, 'a', x.a, { m1: 'before' }); await write(x.one, x.a, 'm1', 'his edit');
    assert.equal(...await sealedNow(x, 'm1'));
    // A later rekey of his does not seal them again either, before everybody has paired.
    await pairAgain(x, { collections: ['weeks'] });
    await replace(x); x.a = await open2(x, 'a', BOTH);
    assert.equal(await kidOf(x, 'm2'), kid);
    assert.ok((await ringData(x.a)).keys.weeks.stays);
    await pairAgain(x, { collections: undefined });
    x.a = await open2(x, 'a', BOTH);
    const { weeks } = (await ringData(x.a)).keys;
    assert.ok(!('stays' in weeks));
    for (const id of ['m1', 'm2']) assert.equal(await kidOf(x, id), weeks.newest, 'the full change seals them all');
    assert.deepEqual([(await status(x)).left, (await status(x)).kept], [0, 0]);
    await reads(x, 'c', await open2(x, 'c'), { m1: 'his edit', m2: 'hers' });
  }
});

test('restart: he goes over to the household of somebody else: the old documents still stay, until a full change there', async () => {
  const x = await replaced(); await pairAgain(x, { collections: undefined }); x.a = await open2(x, 'a');
  await restart(x); await pairAgain(x, { collections: ['weeks'] });
  await restart(x, { s: x.c, p: x.two });
  const kid = await kidOf(x, 'm1');
  await pairAgain(x, { s: x.a, p: x.one, by: x.c, q: x.two, collections: ['weeks'] });
  x.a = await open2(x, 'a');
  const { keys: { weeks }, roster } = await ringData(x.a);
  assert.deepEqual([weeks.stays, weeks.alone, weeks.reseal, await kidOf(x, 'm1')], [roster.gen, undefined, undefined, kid]);
  await replace(x); await pairAgain(x, { collections: undefined }); x.a = await open2(x, 'a');
  const now = (await ringData(x.a)).keys.weeks;
  assert.deepEqual([now.stays, await kidOf(x, 'm1')], [undefined, now.newest]);
});

test('restart: what C shared and the new roster does not name is hers alone after her finish, and she can share it again', async () => {
  const x = await joined({ collections: WEEKS });
  await on(x.two, () => U.addCollections(x.c, { collections: MEALS })); await on(x.two, () => x.c.docs('meals').set('meals/1', { d: 'hers' }));
  // The old household has the key. A does not take it over: his ring never had it, and his restart sees a grant that a thief spoiled.
  await on(x.two, () => U.share(x.c, x.A.account, { collections: ['meals'] }));
  const kid = x.c.seals.get('meals').kid; await putJunk(x, x.A, `meals.${kid}`);
  await restart(x);
  assert.deepEqual(Object.keys((await rosterOf(x)).newest), ['weeks']);
  await pairAgain(x, { collections: ['weeks'] });
  const { meals } = (await ringData(x.c)).keys;
  assert.deepEqual([meals.shared, meals.newest === kid, meals.split], [undefined, false, [kid]]);
  x.c = await open2(x, 'c', BOTH);
  await on(x.two, () => U.share(x.c, x.A.account, { collections: ['meals'] }));
  const a = await open2(x, 'a', BOTH);
  assert.deepEqual((await on(x.one, () => a.docs('meals').get('meals/1'))).data(), { d: 'hers' });
});

test('restart: a collection that a member shared and he has not opened yet comes along, under a new key', async () => {
  const x = await joined({ collections: WEEKS });
  await on(x.two, () => U.addCollections(x.c, { collections: MEALS })); await on(x.two, () => x.c.docs('meals').set('meals/1', { d: 'hers' }));
  await on(x.two, () => U.share(x.c, x.A.account, { collections: ['meals'] }));
  const kid = x.c.seals.get('meals').kid;
  assert.deepEqual((await restart(x)).collections.sort(), ['meals', 'weeks']);
  const { meals } = (await ringData(x.a)).keys, r3 = await rosterOf(x);
  assert.ok(kid in meals.all && meals.newest !== kid && meals.shared && r3.newest.meals === meals.newest);
});

test('restart: a second call begins again, and drops who has paired since', async () => {
  const x = await joined();
  await restart(x); await pairAgain(x, { collections: ['weeks'] });
  const r3 = (await ringData(x.a)).roster;
  assert.deepEqual(await restart(x), { collections: ['weeks'], before: [x.C.account] });
  const r4 = (await ringData(x.a)).roster;
  assert.ok(r4.gen !== r3.gen);
  assert.equal((await rosterIn(x, r3)).replaced.gen, r4.gen);
  assert.equal((await rosterOf(x)).members.length, 1);
  await shutOut(x);
  assert.equal((await on(x.two, async () => unlock(await tab(x.ns), { collections: WEEKS, ui: typed(x.C.kit) }))).notice, 'pair_needed');
});

test('restart: who holds the old roster key and his old main key can open nothing new, and no secret is in a request', async () => {
  const sent = [], x = await intercepting((url, opts) => { sent.push([url, String(opts.body ?? '')].join('\n')); }, async () => { const y = await replaced(); y.r2 = (await ringData(y.a)).roster; const web = new Map(y.one.web.all()); await restart(y); y.stored = y.one.web.all().filter(([k, v]) => web.get(k) !== v); await shutOut(y); return y; });
  const { keys, roster } = await ringData(x.a), fresh = keys.weeks.all[keys.weeks.newest];
  // Every roster and grant on the store, opened with the old roster keys: the new key is in none.
  for (const r of [x.r1, x.r2]) { const text = JSON.stringify(await rosterIn(x, r)); assert.ok(!text.includes(fresh) && !text.includes(keys.weeks.newest)); }
  await assert.rejects(rosterSeal({ ...x.r1, gen: roster.gen }).then(async seal => { const f = await docAt(x.ns, rosterAt(roster)); return openBody(seal, 'keyring', rosterAt(roster), f.version, f.body); }), code2('seal_failed'));
  assert.ok(!Object.keys(await keyring(x.ns)).some(k => k.startsWith('grant/') && k.endsWith(`.${keys.weeks.newest}`)), 'no grant of it before somebody pairs');
  const web = [x.one, x.two].flatMap(p => p.web.all().map(e => e.join('='))), jwk = await crypto.subtle.exportKey('jwk', held(x.a).privateKey);
  const secrets = [x.r1.key, x.r2.key, roster.key, held(x.a).v2.root, x.old.v2.root, jwk.d, ...Object.values(keys).flatMap(e => Object.values(e.all))];
  for (const secret of secrets) for (const form of [secret, b64url(Buffer.from(secret, 'base64')), Buffer.from(secret, 'base64').toString('hex')]) assert.ok([...sent, ...web].every(t => !t.includes(form)));
  assert.ok(x.stored.length); for (const [k, v] of x.stored) assert.match(v, /^\d+$/, k);
});

test('restart: a name that nobody holds after a race with an old phone can be shared again', async () => {
  const x = await joined(), [four, a2] = await otherPhone(x), old = (await docAt(x.ns, `person/${x.A.account}/self`));
  let step = 0;
  await intercepting(async (url, opts) => {
    if (step === 1 && isPerson(url, opts, 'GET') && url.includes(x.A.account)) return reply(200, old);
    if (!isPerson(url, opts, 'PUT') || step) return undefined;
    const r = await realFetch(url, opts); step = 1;
    await on(four, async () => { await U.addCollections(a2, { collections: SNACKS }); await U.share(a2, x.C.account, { collections: ['snacks'] }); });
    step = 2;
    return r;
  }, () => replace(x));
  await pairAgain(x, { collections: undefined });
  let a = await open2(x, 'a', BOTH); await on(x.one, () => U.addCollections(a, { collections: SNACKS }));
  await assert.rejects(on(x.one, () => U.share(a, x.C.account, { collections: ['snacks'] })), code('conflict'));
  await restart(x, { s: a });
  await pairAgain(x, { by: a, collections: ['weeks'] });
  await on(x.one, () => U.share(a, x.C.account, { collections: ['snacks'] }));
  const { snacks } = (await ringData(a)).keys;
  assert.equal((await rosterOf(x, a)).newest.snacks, snacks.newest);
  await open2(x, 'c');
  assert.ok(snacks.newest in (await ringData(x.c)).keys.snacks.all);
});

test('a group: restart: the shared keys of both apps change, no promise goes along, and the approval gives an app by its name', async () => {
  const x = await twoSlots(), before = await ringData(x.a);
  assert.ok(before.roster.shares.length);
  assert.deepEqual(await on(x.one, async () => { const r = await U.restartHousehold(x.a); await finishing(); return r; }), { collections: ['weeks'], before: [x.C.account] });
  const now = await ringData(x.a);
  for (const n of ['kitchen_weeks', 'pages_weeks']) assert.ok(now.keys[n].newest !== before.keys[n].newest && now.keys[n].stays === now.roster.gen, n);
  assert.deepEqual([now.keys['_slot.kitchen'], now.keys['_slot.pages'], now.roster.shares], [before.keys['_slot.kitchen'], before.keys['_slot.pages'], []]);
  for (const slot of ['kitchen', 'pages']) await reads(x, 'c', await settledOpen(x, 'c', { slot }), { m1: slot });
  const got = await pairAgain(x, { collections: ['weeks'], open: undefined });
  assert.deepEqual(got.missing, []);
  const r3 = await rosterOf(x);
  assert.deepEqual([r3.members[1].collections, sorted(r3.newest)], [['kitchen_weeks'], ['kitchen_weeks', 'pages_weeks']]);
  assert.ok(!Object.keys(await keyring(x.ks)).some(k => k === `grant/${x.C.account}/pages_weeks.${r3.newest.pages_weeks}`));
  x.b = await settledOpen(x, 'a', { slot: 'pages' });
  await on(x.one, () => U.share(x.b, x.C.account, { collections: ['weeks'] }));
  await write(x.one, x.b, 'm2', 'pages, new'); await write(x.one, x.a, 'm2', 'kitchen, new');
  for (const slot of ['kitchen', 'pages']) await reads(x, 'c', await settledOpen(x, 'c', { slot }), { m1: slot, m2: `${slot}, new` });
});

test('a group: restart: a slot record of another app space that a member gives does not lock this app', async () => {
  const x = await together(), { roster } = await ringData(x.a), vault = crypto.randomUUID(), kid = newKid();
  const s = await tab(x.ns), keys = await x.keys('pages');
  await grantBy(x, { by: x.c, to: x.a, collection: '_slot', kid: 'pages', raw: b64(new TextEncoder().encode(JSON.stringify({ ns: 'conf/x/other', house: roster.vault }))), vault });
  await grantBy(x, { by: x.c, to: x.a, collection: 'pages_weeks', kid, vault });
  await on(x.one, () => unlock(s, { collections: {}, keys, ui: typed(x.A.kit), account: x.A.account }));
  await editRoster(x, now => ({ members: now.members.map(m => (m.account === x.A.account ? { ...m, collections: [...m.collections, 'pages_weeks'] } : m)), newest: { ...now.newest, pages_weeks: kid } }));
  await on(x.one, () => U.restartHousehold(s));
  assert.equal((await ringData(x.a)).keys['_slot.pages'], undefined);
  await on(x.one, () => U.addCollections(s, { collections: WEEKS }));
});


// --- Who joins seals again only what nobody else can read (R84) ---
const readAll = async (x, whos, docs) => { for (const w of whos) await reads(x, w, x[w], docs); };
const reopen = async (x, ...whos) => { for (const w of whos) x[w] = await open2(x, w); };
test('R84: after a restart a member who has not paired yet reads every old document, before and after the others sealed again, and all of them after she paired', async () => {
  for (const earlier of [false, true]) {
    const x = await three(), docs = { m1: 'by A', m2: 'by C', m3: 'by D' };
    await write(x.one, x.a, 'm1', 'by A');
    await on(x.two, () => U.rotate(x.c, 'weeks')); await reopen(x, 'a', 'd');
    await write(x.two, x.c, 'm2', 'by C'); await write(x.three, x.d, 'm3', 'by D');
    if (earlier) {
      await replace(x, { who: 'c' });
      for (const w of ['a', 'd']) { const [p, s] = person[w](x); await pairAgain(x, { s, p, by: x.c, q: x.two, collections: undefined }); }
      await reopen(x, 'c', 'a', 'd');
      await write(x.three, x.d, 'm4', 'by D, late'); docs.m4 = 'by D, late';
    }
    const kids = await Promise.all(Object.keys(docs).map(id => kidOf(x, id)));
    await restart(x);
    await readAll(x, ['d'], docs);
    await pairAgain(x, { collections: ['weeks'] });
    await reopen(x, 'd'); await readAll(x, ['a', 'c', 'd'], docs);
    await reopen(x, 'c', 'a', 'c', 'd'); await readAll(x, ['a', 'c', 'd'], docs);
    assert.deepEqual(await Promise.all(Object.keys(docs).map(id => kidOf(x, id))), kids);
    await write(x.two, x.c, 'new', 'not for D yet');
    await assert.rejects(dinner(x.three, x.d, 'new'), code2('seal_failed'));
    await write(x.three, x.d, 'late', 'D, under the old key'); Object.assign(docs, { new: 'not for D yet', late: 'D, under the old key' });
    await pairAgain(x, { s: x.d, p: x.three, collections: ['weeks'] });
    await reopen(x, 'd', 'c', 'a'); await readAll(x, ['a', 'c', 'd'], docs);
  }
});
test('R84: a new member who once ran rekey does not close the old documents to one who has not paired yet', async () => {
  const x = await joined(); await write(x.one, x.a, 'm1', 'before');
  await restart(x);
  x.d = await tab(x.ns); x.three = phone(); x.D = await on(x.three, () => setUp2(x.d, { collections: {} }));
  await replace(x, { who: 'd' });
  await pairAgain(x, { s: x.d, p: x.three, collections: ['weeks'] });
  await reopen(x, 'd');
  await readAll(x, ['a', 'c', 'd'], { m1: 'before' });
});
test('R84: two who both started again become one household with one scan, and each reads what the other wrote alone', async () => {
  for (const past of [false, true]) {
    const x = past ? await replaced() : await joined(); if (!past) await write(x.one, x.a, 'm1', 'before');
    x.c = await open2(x, 'c'); await restart(x); await restart(x, { s: x.c, p: x.two });
    await write(x.one, x.a, 'his', 'A alone'); await write(x.two, x.c, 'hers', 'C alone');
    const own = await kidOf(x, 'hers'), old = await kidOf(x, 'm1');
    await on(x.two, () => U.rotate(x.c, 'weeks')); await write(x.two, x.c, 'hers2', 'C alone, next key');
    await pairAgain(x, { collections: ['weeks'] });
    const docs = { m1: 'before', his: 'A alone', hers: 'C alone', hers2: 'C alone, next key' }, { weeks } = (await ringData(x.c)).keys;
    assert.ok(weeks.alone.includes(own) && !weeks.alone.includes(old));
    assert.deepEqual([weeks.reseal, await kidOf(x, 'hers'), await kidOf(x, 'hers2'), await kidOf(x, 'm1')], [undefined, weeks.newest, weeks.newest, old]);
    await readAll(x, ['a', 'c'], docs);
    const lists = []; await intercepting(url => { if (url.includes('/docs/weeks?')) lists.push(url); }, () => reopen(x, 'c'));
    assert.deepEqual(lists, [], 'step 8 is through, and she never ran rekey');
    await reopen(x, 'a'); await readAll(x, ['a', 'c'], docs); await bothRead(x, x.a, x.c);
  }
});
test('R84: a step 8 that stops, or that the store refuses one document, goes on at the next unlock', async () => {
  for (const refused of [503, 413]) {
    const x = await joined(); await restart(x); await restart(x, { s: x.c, p: x.two });
    await write(x.two, x.c, 'hers', 'C alone');
    await intercepting((url, opts) => (opts.method === 'PUT' && url.includes('/docs/weeks/') ? reply(refused, { error: 'refused' }) : undefined), () => pairAgain(x, { collections: ['weeks'] }));
    assert.equal((await ringData(x.c)).keys.weeks.reseal, true);
    const { left, kept } = await status(x, x.c, x.two); assert.deepEqual([left, kept], [1, 0]);
    await reopen(x, 'c');
    assert.equal((await ringData(x.c)).keys.weeks.reseal, undefined);
    await readAll(x, ['a', 'c'], { hers: 'C alone' });
  }
});
test('R84: both scan and approve the other at the same time: one more pairing makes one household, and nothing is lost', async () => {
  for (const last of ['a', 'c']) {
    const x = await joined(); await write(x.one, x.a, 'm1', 'before');
    await restart(x); await restart(x, { s: x.c, p: x.two });
    await write(x.one, x.a, 'his', 'A alone'); await write(x.two, x.c, 'hers', 'C alone');
    const his = await show(x), hers = await show(x, { by: x.c, q: x.two });
    await ask(x, his.link); await ask(x, hers.link, { s: x.a, p: x.one });
    let once = false;   // his lands just before her first grant: a phone that sees such a grant first says no_keys, and only finishes
    await intercepting(async (url, opts) => { if (!isGrant(url, opts, 'PUT') || once) return undefined; once = true; await approve(x, his.id); return undefined; }, () => approve(x, hers.id, { by: x.c, q: x.two }));
    for (const [s, p] of [[x.c, x.two], [x.a, x.one]]) { await finish(x, { s, p }).catch(e => assert.equal(e.code, 'conflict')); await on(p, finishing); }
    await (last === 'c' ? pairAgain(x, { collections: ['weeks'] }) : pairAgain(x, { s: x.a, p: x.one, by: x.c, q: x.two, collections: ['weeks'] }));
    await reopen(x, 'a', 'c', 'a');
    assert.equal((await ringData(x.a)).roster.gen, (await ringData(x.c)).roster.gen);
    await readAll(x, ['a', 'c'], { m1: 'before', his: 'A alone', hers: 'C alone' }); await bothRead(x, x.a, x.c);
  }
});
test('R84: alone at the scan, and not at the finish: she stays with the member who came in meanwhile', async () => {
  const x = await joined(); await restart(x); await restart(x, { s: x.c, p: x.two });
  const { link, id } = await show(x); await ask(x, link);
  x.d = await tab(x.ns); x.three = phone(); x.D = await on(x.three, () => setUp2(x.d, { collections: {} }));
  await pairAgain(x, { s: x.d, p: x.three, by: x.c, q: x.two, collections: ['weeks'] });
  await approve(x, id);
  const before = await ringData(x.c);
  await assert.rejects(finish(x), code('conflict'));
  assert.deepEqual((await ringData(x.c)).roster, before.roster);
  await assert.rejects(ask(x, (await show(x)).link), code('conflict'));
});
test('R84: approved by the other, and not finished: she can let nobody in until she finishes, or starts again', async () => {
  for (const way of ['finish', 'restart']) {
    const x = await joined(); await restart(x); await restart(x, { s: x.c, p: x.two });
    const { link, id } = await show(x); await ask(x, link); await approve(x, id);
    x.d = await tab(x.ns); x.three = phone(); x.D = await on(x.three, () => setUp2(x.d, { collections: {} }));
    const join = () => pairAgain(x, { s: x.d, p: x.three, by: x.c, q: x.two, collections: ['weeks'] });
    await assert.rejects(join(), code('no_keys'));
    await (way === 'finish' ? finish(x) : restart(x, { s: x.c, p: x.two }));
    await join(); await bothRead(x, x[way === 'finish' ? 'a' : 'c'], x.c);
  }
});
test('R84: a key that she gave to somebody else stays, because that one can read it only there', async () => {
  const x = await joined(); await restart(x); await restart(x, { s: x.c, p: x.two });
  x.d = await tab(x.ns); x.three = phone(); x.D = await on(x.three, () => setUp2(x.d, { collections: {} }));
  await pairAgain(x, { s: x.d, p: x.three, by: x.c, q: x.two, collections: ['weeks'] });
  await write(x.two, x.c, 'theirs', 'C, for D too'); const kid = await kidOf(x, 'theirs');
  await restart(x, { s: x.d, p: x.three });   // the roster of C and D is replaced, so C is free
  await reopen(x, 'c'); await pairAgain(x, { collections: ['weeks'] }); await reopen(x, 'c');
  assert.equal(await kidOf(x, 'theirs'), kid);
  await readAll(x, ['c', 'd'], { theirs: 'C, for D too' });
});

test('a clean-up that cannot delete does not stop the change of the shared keys, nor the reseal', async () => {
  const x = await replaced(), first = x.a.seals.get('weeks').kid, stuck = (url, opts) => (opts.method === 'DELETE' && url.includes('/ring/') ? reply(503, { error: 'busy' }) : undefined);
  x.c = await open2(x, 'c');
  await intercepting(stuck, async () => { await replace(x, { who: 'c' }); await pairAgain(x, { collections: undefined }); });
  const { newest, due } = await rosterOf(x);
  assert.deepEqual([newest.weeks === first, due, await kidOf(x, 'm1'), (await ringData(x.c)).todo.length > 0], [false, [], newest.weeks, true]);
  await open2(x, 'c');
  assert.deepEqual((await ringData(x.c)).todo, []);
});
test('after a rekey, unlock and rekeyStatus tell of a move that is stuck, and of one that only waits', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster, open_ = async () => { const s = await tab(x.ns); return on(x.one, async () => { const r = await unlock(s, { collections: BOTH, ui: typed(x.A.kit), account: x.A.account }); await finishing(); x.a = s; return r; }); };
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), async () => {
    await replace(x);
    assert.ok(!('moveError' in await open_()), 'the network: a later try can do it');
    const { moving, oldKeys } = await status(x);
    assert.deepEqual([moving, oldKeys], [true, ['weeks']]);
  });
  await editRosterIn(x, r1, now => ({ members: now.members.map(m => (m.account === x.A.account ? { ...m, pub: 'x' } : m)) }));   // a thief with the old roster key (10a M4)
  assert.equal((await open_()).moveError, 'seal_failed');
  await restart(x);
  assert.ok(!('moveError' in await open_()));
  assert.equal((await status(x)).moving, false);
});
test('rekeyStatus names the collections that still use a key from before a rekey, on both sides, until everybody has paired', async () => {
  const x = await replaced(); x.c = await open2(x, 'c');
  for (const [s, p] of [[x.a, x.one], [x.c, x.two]]) assert.deepEqual((await status(x, s, p)).oldKeys, ['weeks']);
  assert.deepEqual((await status(x, x.c, x.two)).waitingFor, [], 'she must pair herself');
  await replace(x, { who: 'c' });
  assert.deepEqual((await status(x, x.c, x.two)).oldKeys, ['weeks'], 'apart');
  await pairAgain(x, { collections: undefined }); x.a = await open2(x, 'a');
  for (const [s, p] of [[x.a, x.one], [x.c, x.two]]) assert.deepEqual((await status(x, s, p)).oldKeys, []);
});
test('restart: a page that goes away just after the ring write leaves no old grant that would block a share', async () => {
  const x = await joined(), junk = `weeks.${newKid()}`; await putJunk(x, x.A, junk);
  let gone = false;
  await intercepting(async (url, opts) => {
    if (gone) throw new TypeError('the page went away');
    if (!isRing(url, opts, 'PUT')) return undefined;
    const r = await realFetch(url, opts); gone = true; return r;
  }, () => restart(x));
  assert.ok((await ringData(x.a)).todo.some(t => t.key.endsWith(junk)), 'the ring write names it');
  x.a = await open2(x, 'a', BOTH);
  await pairAgain(x, { collections: ['weeks'] });
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] }));
});
test('restart: a thief takes the mark off the old roster: a grant of the one whom it named still makes no new entry', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster, kid = newKid();
  await editRosterIn(x, r1, () => ({ replaced: { gen: 'false', account: x.C.account, pub: 'x' } }));
  x.a = await open2(x, 'a', BOTH);
  await grantBy(x, { by: x.c, to: x.a, collection: 'snacks', kid });
  await editRosterIn(x, r1, now => ({ replaced: null, members: now.members.map(m => ({ ...m, collections: [...m.collections, 'snacks'] })), newest: { ...now.newest, snacks: kid } }));
  await restart(x);
  assert.equal((await ringData(x.a)).keys.snacks, undefined);
});
test('restart: two tabs at once: the second one leaves the household that the first one made, and marks it', async () => {
  const x = await joined(), two_ = await again(x, 'a', BOTH); let mid = null;
  await intercepting(async (url, opts) => { if (!isRing(url, opts, 'PUT') || mid) return undefined; mid = 'on its way'; await restart(x, { s: two_ }); mid = (await ringData(two_)).roster; return undefined; }, () => restart(x));
  const { roster } = await ringData(x.a);
  assert.notEqual(roster.gen, mid.gen);
  assert.equal((await rosterIn(x, mid)).replaced?.gen, roster.gen);
});
test('restart: a collection that a member shares before the mark lands stays hers: the ring holds nothing that the roster does not name', async () => {
  const x = await joined({ collections: WEEKS }), r1 = (await ringData(x.a)).roster; let once = false;
  await on(x.two, () => U.addCollections(x.c, { collections: MEALS })); await on(x.two, () => x.c.docs('meals').set('meals/1', { d: 'hers' }));
  await intercepting(async (url, opts) => {
    if (!isRoster(url, opts, 'PUT') || !url.includes(r1.gen) || once) return undefined;
    once = true; await on(x.two, () => U.share(x.c, x.A.account, { collections: ['meals'] })); return undefined;
  }, () => restart(x));
  assert.ok(once);
  assert.deepEqual([(await ringData(x.a)).keys.meals, Object.keys((await rosterOf(x)).newest)], [undefined, ['weeks']]);
  await pairAgain(x, { collections: ['weeks'] }); x.c = await open2(x, 'c', BOTH);
  await on(x.two, () => U.share(x.c, x.A.account, { collections: ['meals'] }));
  const a = await open2(x, 'a', BOTH);
  assert.deepEqual((await on(x.one, () => a.docs('meals').get('meals/1'))).data(), { d: 'hers' });
});
test('restart: a grant that comes just before the mark, with no change of the old roster, is deleted too', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster, junk = `weeks.${newKid()}`; let once = false;
  await intercepting(async (url, opts) => { if (!isRoster(url, opts, 'PUT') || !url.includes(r1.gen) || once) return undefined; once = true; await putJunk(x, x.A, junk); return undefined; }, () => restart(x));
  assert.ok(once);
  assert.deepEqual(Object.keys(await keyring(x.ns)).filter(k => k.startsWith(`grant/${x.A.account}/`)), []);
});
test('restart: a member who pairs again and shares while the mark is on its way: her new grant is not one of the old household', async () => {
  for (const rotates of [false, true]) {   // a third member's rotate changes the old roster, so the mark meets a conflict
    const x = await (rotates ? three : joined)({ collections: WEEKS }), r1 = (await ringData(x.a)).roster; let done = null;
    await on(x.two, () => U.addCollections(x.c, { collections: MEALS })); await on(x.two, () => x.c.docs('meals').set('meals/1', { d: 'hers' }));
    await intercepting(async (url, opts) => {
      if (!isRoster(url, opts, 'PUT') || !url.includes(r1.gen) || done !== null) return undefined;
      done = false;
      await pairAgain(x, { by: await again(x, 'a'), collections: ['weeks'] }); x.c = await open2(x, 'c', BOTH);
      await on(x.two, () => U.share(x.c, x.A.account, { collections: ['meals'] }));
      if (rotates) await on(x.three, () => U.rotate(x.d, 'weeks'));
      done = true; return undefined;
    }, () => restart(x));
    assert.ok(done);
    const a = await open2(x, 'a', BOTH);
    assert.deepEqual((await on(x.one, () => a.docs('meals').get('meals/1'))).data(), { d: 'hers' });
  }
});
test('restart: a thief takes a collection off his listing: a key of it that waits is taken all the same', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster, kid = await on(x.two, () => U.rotate(x.c, 'weeks'));
  await write(x.two, x.c, 'm1', 'under her new key');
  await editRosterIn(x, r1, now => ({ members: now.members.map(m => (m.account === x.A.account ? { ...m, collections: m.collections.filter(n => n !== 'weeks') } : m)) }));
  await restart(x);
  assert.ok(kid in (await ringData(x.a)).keys.weeks.all);
  await reads(x, 'a', x.a, { m1: 'under her new key' });
});
test('R84: a store that does not answer for her own roster stops the scan: only a hidden or a spoiled one lets her through', async () => {
  const x = await joined(), { link } = await show(x);
  await intercepting((url, opts) => (isRoster(url, opts, 'GET') ? reply(503, { error: 'busy' }) : undefined), () => assert.rejects(ask(x, link), e => e.status === 503));
  await ask(x, link);
});
test('R84: a key that she made by a rotate after his restart, because the mark failed, stays: another member has it and he has not', async () => {
  const x = await three(), r1 = (await ringData(x.a)).roster;
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') && url.includes(r1.gen) ? reply(503, { error: 'busy' }) : undefined), () => restart(x));
  const kid = await on(x.two, () => U.rotate(x.c, 'weeks')); await write(x.two, x.c, 'm1', 'C, for D');
  await reopen(x, 'd'); await readAll(x, ['d'], { m1: 'C, for D' });
  await assert.rejects(pairAgain(x, { collections: ['weeks'] }), code2('no_keys'));   // her grant under the old roster waits. A second restart clears it
  await restart(x); await pairAgain(x, { collections: ['weeks'] }); await reopen(x, 'c');
  assert.equal(await kidOf(x, 'm1'), kid);
  await readAll(x, ['c', 'd'], { m1: 'C, for D' });
});
test('R84: a key that she made while alone is not on the `split` list of a collection that the new roster does not name', async () => {
  const x = await joined({ collections: WEEKS });
  await on(x.two, () => U.addCollections(x.c, { collections: MEALS })); await on(x.two, () => U.share(x.c, x.A.account, { collections: ['meals'] }));
  const kid = x.c.seals.get('meals').kid; await putJunk(x, x.A, `meals.${kid}`);   // so he never gets it
  await restart(x); await restart(x, { s: x.c, p: x.two });
  const alone = (await ringData(x.c)).keys.meals.newest;
  await pairAgain(x, { collections: ['weeks'] });
  const { meals } = (await ringData(x.c)).keys;
  assert.ok(alone !== kid && alone in meals.all && meals.newest !== alone);
  assert.deepEqual([meals.shared, meals.split], [undefined, [kid]]);
});
test('R84: so does a key that she made for everybody after a rekey of D, when he started again before and does not have it', async () => {
  const x = await three(); await replace(x, { who: 'd' });
  await pairAgain(x, { s: x.a, p: x.one, by: x.d, q: x.three, collections: undefined }); await reopen(x, 'a');
  const r2 = (await ringData(x.a)).roster, first = (await ringData(x.a)).keys.weeks.newest;
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') && url.includes(r2.gen) ? reply(503, { error: 'busy' }) : undefined), () => restart(x));
  await pairAgain(x, { by: x.d, q: x.three, collections: undefined }); await reopen(x, 'c', 'd');
  const kid = (await ringData(x.c)).keys.weeks.newest; assert.notEqual(kid, first);
  await write(x.two, x.c, 'm1', 'C, for D');
  await restart(x); await pairAgain(x, { collections: ['weeks'] }); await reopen(x, 'c');
  assert.equal(await kidOf(x, 'm1'), kid);
  await readAll(x, ['c', 'd'], { m1: 'C, for D' });
});
test('R84: step 8 after such a pairing leaves her private collections alone: a rotate never seals old documents again', async () => {
  const x = await joined({ collections: WEEKS }); await on(x.two, () => U.addCollections(x.c, { collections: MEALS }));
  await on(x.two, () => U.rotate(x.c, 'meals'));   // so `own` notes the key of the document
  await on(x.two, () => x.c.docs('meals').set('meals/1', { d: 'private' })); const kid = x.c.seals.get('meals').kid; await on(x.two, () => U.rotate(x.c, 'meals'));
  await restart(x); await restart(x, { s: x.c, p: x.two }); await write(x.two, x.c, 'hers', 'C alone');
  await pairAgain(x, { collections: ['weeks'] });
  assert.equal(await kidOf(x, 'hers'), (await ringData(x.c)).keys.weeks.newest);
  assert.equal((await api('GET', `/ns/${x.ns}/docs/meals/meals/1`)).body.sealed.kid, kid);
  assert.equal((await status(x, x.c, x.two)).left, 0, 'a private document under an older key is no document that the others miss');
});
// --- What a joiner wrote alone comes to the household, also later (R85) ---
const statusOf2 = async (x, who) => { const [p, s] = person[who](x), { left, kept } = await status(x, s, p); return [left, kept]; };
const meal = async (x, who, id) => { const [p] = person[who](x), s = await open2(x, who, BOTH); return (await on(p, () => s.docs('meals').get(`meals/${id}`))).data().d; };
const cook = (x, who, id, d) => { const [p, s] = person[who](x); return on(p, () => s.docs('meals').set(`meals/${id}`, { d })); };
const mealKid = async (x, id) => (await api('GET', `/ns/${x.ns}/docs/meals/meals/${id}`)).body.sealed.kid;
const restartIn = (s, p) => on(p, async () => { const r = await U.restartHousehold(s); await finishing(); return r; });
test('R85 F1: she starts again while he replaces his keys, and joins him: what she wrote alone is sealed again when the shared keys have changed', async () => {
  for (const past of [false, true]) {
    const x = await joined(); await write(x.one, x.a, 'm1', 'before');
    if (past) { await replace(x, { who: 'c' }); await pairAgain(x, { s: x.a, p: x.one, by: x.c, q: x.two, collections: undefined }); await reopen(x, 'c', 'a'); }
    await replace(x); await reopen(x, 'c');
    await restart(x, { s: x.c, p: x.two }); await write(x.two, x.c, 'hers', 'C alone');
    await pairAgain(x, { collections: undefined }); await reopen(x, 'c', 'a', 'c');
    const { weeks } = (await ringData(x.c)).keys;
    assert.deepEqual([await kidOf(x, 'hers'), weeks.stays, weeks.alone, weeks.reseal], [weeks.newest, undefined, undefined, undefined], `past ${past}`);
    await readAll(x, ['a', 'c'], { m1: 'before', hers: 'C alone' });
    assert.deepEqual([await statusOf2(x, 'a'), await statusOf2(x, 'c')], [[0, 0], [0, 0]]);
  }
});
test('R85 F1: until D has paired too, D reads every old document, and what C wrote alone counts in `left` of C', async () => {
  const x = await three(), old = { m1: 'by A', m2: 'by C' }, all = { ...old, hers: 'C alone' };
  await write(x.one, x.a, 'm1', 'by A'); await write(x.two, x.c, 'm2', 'by C'); const kid = await kidOf(x, 'm2');
  await replace(x); await reopen(x, 'c', 'd');
  await restart(x, { s: x.c, p: x.two }); await write(x.two, x.c, 'hers', 'C alone'); const own = await kidOf(x, 'hers');
  await readAll(x, ['d'], old);
  await pairAgain(x, { collections: undefined });
  for (let i = 0; i < 2; i++) { await reopen(x, 'c', 'a', 'd'); await readAll(x, ['a', 'c', 'd'], old); }
  assert.deepEqual([await kidOf(x, 'hers'), await kidOf(x, 'm2')], [own, kid], 'nothing is sealed again before the change');
  assert.deepEqual(await statusOf2(x, 'c'), [1, 0]);   // the old ones are under the key in use
  await pairAgain(x, { s: x.d, p: x.three, collections: undefined }); await reopen(x, 'd', 'c', 'a', 'c');
  const { newest } = (await ringData(x.c)).keys.weeks;
  for (const id of Object.keys(all)) assert.equal(await kidOf(x, id), newest);
  await readAll(x, ['a', 'c', 'd'], all); assert.deepEqual(await statusOf2(x, 'c'), [0, 0]);
});
test('R85 F1: her step 8 did not get through before he replaced his keys: it is done after the next change', async () => {
  const x = await joined(); await restart(x); await restart(x, { s: x.c, p: x.two }); await write(x.two, x.c, 'hers', 'C alone');
  await intercepting((url, opts) => (opts.method === 'PUT' && url.includes('/docs/weeks/') ? reply(503, { error: 'busy' }) : undefined), () => pairAgain(x, { collections: ['weeks'] }));
  await reopen(x, 'a'); await replace(x);
  await pairAgain(x, { collections: undefined }); await reopen(x, 'c', 'a', 'c');
  assert.equal(await kidOf(x, 'hers'), (await ringData(x.c)).keys.weeks.newest);
  await readAll(x, ['a', 'c'], { hers: 'C alone' }); assert.deepEqual(await statusOf2(x, 'c'), [0, 0]);
});
test('a group: R85 F1: each app does it when it is next opened', async () => {
  const x = await twoSlots(); x.c = await settledOpen(x, 'c', {});
  assert.equal((await replace(x)).inForce, 'new');
  x.c = await settledOpen(x, 'c', {}); await restartIn(x.c, x.two);
  const pages = await settledOpen(x, 'c', { slot: 'pages' });
  await write(x.two, x.c, 'hk', 'C alone, kitchen'); await write(x.two, pages, 'hp', 'C alone, pages');
  await pairAgain(x, { collections: undefined });
  await settledOpen(x, 'a', {}); await settledOpen(x, 'c', {});
  await assert.rejects(dinner(x.one, await settledOpen(x, 'a', { slot: 'pages' }), 'hp'), code2('seal_failed'));
  await settledOpen(x, 'c', { slot: 'pages' });
  assert.equal(await dinner(x.one, await settledOpen(x, 'a', {}), 'hk'), 'C alone, kitchen');
  assert.equal(await dinner(x.one, await settledOpen(x, 'a', { slot: 'pages' }), 'hp'), 'C alone, pages');
});
test('R85 F1: a change of the shared keys, while her own key is still the one she uses, closes no old document to the others', async () => {
  const x = await joined({}, { collections: ['weeks', 'meals'] }); x.c = await open2(x, 'c', BOTH);
  await cook(x, 'a', 'old', 'before');
  await restart(x); await restart(x, { s: x.c, p: x.two }); await cook(x, 'c', 'hers', 'C alone'); const own = await mealKid(x, 'hers');
  await pairAgain(x, { collections: ['weeks'] }); x.c = await open2(x, 'c', BOTH); x.a = await open2(x, 'a', BOTH);
  await replace(x); await pairAgain(x, { collections: undefined });
  for (const w of ['c', 'a', 'c', 'a']) x[w] = await open2(x, w, BOTH);
  const { meals } = (await ringData(x.c)).keys;
  assert.deepEqual([meals.newest, Boolean(meals.stays), (await rosterOf(x)).due], [own, true, []]);
  assert.equal(await meal(x, 'a', 'old'), 'before');
  await on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] }));
  for (const w of ['c', 'a', 'c']) x[w] = await open2(x, w, BOTH);
  assert.equal(await meal(x, 'a', 'hers'), 'C alone'); assert.equal(await meal(x, 'c', 'old'), 'before');
  assert.deepEqual(await statusOf2(x, 'c'), [0, 0]);
});
test('R85 F2: the approval names one of two collections, and he shares the other later: what she wrote alone in it is sealed again, and D reads the old ones', async () => {
  for (const past of [false, true]) {
    const x = await joined({}, { collections: ['weeks', 'meals'] }); x.c = await open2(x, 'c', BOTH);
    x.d = await tab(x.ns); x.three = phone(); x.D = await on(x.three, () => setUp2(x.d, { collections: {} }));
    await pairAgain(x, { s: x.d, p: x.three, collections: ['weeks', 'meals'] });
    if (past) { await replace(x, { who: 'c' }); for (const w of ['a', 'd']) { const [p, s] = person[w](x); await pairAgain(x, { s, p, by: x.c, q: x.two, collections: undefined }); } for (const w of ['c', 'a', 'd']) x[w] = await open2(x, w, BOTH); }
    await cook(x, 'a', 'old', 'before'); const kid = await mealKid(x, 'old');
    await restart(x); await restart(x, { s: x.c, p: x.two }); await cook(x, 'c', 'hers', 'C alone');
    await pairAgain(x, { collections: ['weeks'] });
    x.c = await open2(x, 'c', BOTH); await cook(x, 'c', 'hers2', 'C, before the share');
    assert.equal(await meal(x, 'd', 'old'), 'before');
    x.a = await open2(x, 'a', BOTH); await on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] }));
    for (const w of ['c', 'a', 'c', 'a']) x[w] = await open2(x, w, BOTH);
    const { meals } = (await ringData(x.c)).keys;
    assert.deepEqual([await mealKid(x, 'hers'), await mealKid(x, 'hers2'), await mealKid(x, 'old'), meals.reseal], [meals.newest, meals.newest, kid, undefined], `past ${past}`);
    for (const w of ['a', 'c']) { assert.equal(await meal(x, w, 'hers'), 'C alone'); assert.equal(await meal(x, w, 'hers2'), 'C, before the share'); }
    assert.equal(await meal(x, 'd', 'old'), 'before');
    assert.deepEqual(await statusOf2(x, 'c'), [0, 1]);
  }
});
test('a group: R85 F2: the second app is shared after the pairing', async () => {
  const x = await twoSlots(); x.c = await settledOpen(x, 'c', {}); await restartIn(x.a, x.one); await restartIn(x.c, x.two);
  const pages = await settledOpen(x, 'c', { slot: 'pages' });
  await write(x.two, x.c, 'hk', 'C alone, kitchen'); await write(x.two, pages, 'hp', 'C alone, pages');
  await pairAgain(x, { collections: ['weeks'], open: undefined });
  x.b = await settledOpen(x, 'a', { slot: 'pages' }); await on(x.one, () => U.share(x.b, x.C.account, { collections: ['weeks'] }));
  for (const slot of ['kitchen', 'pages']) await settledOpen(x, 'c', { slot });
  assert.equal(await dinner(x.one, await settledOpen(x, 'a', {}), 'hk'), 'C alone, kitchen');
  assert.equal(await dinner(x.one, await settledOpen(x, 'a', { slot: 'pages' }), 'hp'), 'C alone, pages');
  const { left, kept } = await status(x, await settledOpen(x, 'c', { slot: 'pages' }), x.two); assert.deepEqual([left, kept], [0, 1]);
});
test('R85 F2: her key stays when D got it before she went over, and when a grant of it waits: somebody can read only there', async () => {
  for (const way of ['D', 'a grant']) {
    const x = await joined({}, { collections: ['weeks', 'meals'] }); x.c = await open2(x, 'c', BOTH);
    await restart(x); await restart(x, { s: x.c, p: x.two });
    if (way === 'D') { x.d = await tab(x.ns); x.three = phone(); x.D = await on(x.three, () => setUp2(x.d, { collections: {} })); await pairAgain(x, { s: x.d, p: x.three, by: x.c, q: x.two, collections: ['weeks', 'meals'] }); }
    await cook(x, 'c', 'hers', 'C'); const kid = await mealKid(x, 'hers');
    if (way === 'D') { await restart(x, { s: x.d, p: x.three }); x.c = await open2(x, 'c', BOTH); }   // so she is free to go over
    await pairAgain(x, { collections: ['weeks'] });
    x.a = await open2(x, 'a', BOTH); if (way !== 'D') await putJunk(x, x.C, `meals.${kid}`);
    await on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] }));
    for (let i = 0; i < 2; i++) x.c = await open2(x, 'c', BOTH);
    assert.equal(await mealKid(x, 'hers'), kid, way); assert.notEqual((await ringData(x.c)).keys.meals.newest, kid);
    if (way === 'D') { assert.equal(await meal(x, 'd', 'hers'), 'C'); assert.deepEqual(await statusOf2(x, 'c'), [0, 1]); }
  }
});
test('R85 F2: he shares the second one while her step 8 is on its way for the first pairing: the new work is not lost', async () => {
  const x = await joined({}, { collections: ['weeks', 'meals'] }); x.c = await open2(x, 'c', BOTH);
  await restart(x); await cook(x, 'a', 'his', 'A'); await restart(x, { s: x.c, p: x.two });
  await cook(x, 'c', 'k1', 'C, first key'); await on(x.two, () => U.rotate(x.c, 'meals')); await cook(x, 'c', 'k2', 'C, second key');
  await pairAgain(x, { collections: ['weeks'] }); x.c = await open2(x, 'c', BOTH); x.a = await open2(x, 'a', BOTH);
  await on(x.two, () => editData(x.c, d => { d.keys.meals.reseal = true; return d; })); let once = false, pass;
  await intercepting(async (url, opts) => {   // a pass runs for `meals`, and another tab takes his key before it ends
    if (opts.method === 'PUT' && url.includes('/docs/meals/')) return reply(503, { error: 'busy' });   // the other tab's own pass stops
    if (once || !url.includes('/docs/meals?')) return undefined;
    once = true; pass = __test.finishing; await on(x.one, () => U.share(x.a, x.C.account, { collections: ['meals'] })); await open2(x, 'c', BOTH); return undefined;
  }, async () => { await open2(x, 'c', BOTH); await pass; });
  assert.ok(once);
  for (const w of ['c', 'a', 'c']) x[w] = await open2(x, w, BOTH);
  for (const [id, d] of [['k1', 'C, first key'], ['k2', 'C, second key']]) assert.equal(await meal(x, 'a', id), d);
});
test('R85 F4: a restart whose roster is not on the store yet stops no scan', async () => {
  const x = await joined(); await restart(x);
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), () => restart(x, { s: x.c, p: x.two }));
  assert.equal((await ringData(x.c)).roster.written, false);
  await pairAgain(x, { collections: ['weeks'] }); await bothRead(x, x.a, x.c);
});
test('R85 F5: the mark meets a conflict while a member who paired again is in the middle of a share: her grant stays, and his next unlock refuses nothing', async () => {
  const x = await three({ collections: WEEKS }), r1 = (await ringData(x.a)).roster; let did = false, share = null, gated = false, go, hit;
  const gate = new Promise(r => { go = r; }), reached = new Promise(r => { hit = r; });
  await on(x.two, () => U.addCollections(x.c, { collections: MEALS })); await cook(x, 'c', 1, 'hers');
  await intercepting(async (url, opts) => {
    if (!isRoster(url, opts, 'PUT')) return undefined;
    if (!url.includes(r1.gen)) { if (share && !gated) { gated = true; hit(); await gate; } return undefined; }
    if (did) return undefined;
    did = true;
    await pairAgain(x, { by: await again(x, 'a'), collections: ['weeks'] }); x.c = await open2(x, 'c', BOTH);
    await on(x.three, () => U.rotate(x.d, 'weeks'));
    share = {}; share.done = U.share(x.c, x.A.account, { collections: ['meals'] }).catch(e => e);
    await reached; return undefined;
  }, async () => { await restart(x); go(); assert.ok(!(await share.done instanceof Error)); });
  assert.ok(gated);
  await reopen(x, 'a'); assert.equal(await meal(x, 'a', 1), 'hers');
});
test('R85 F6: a document that a late tab writes under her own key counts in `left`, until it is written again', async () => {
  for (const full of [false, true]) {
    const x = await joined(); if (full) { await replace(x); await reopen(x, 'c'); } else await restart(x);
    await restart(x, { s: x.c, p: x.two }); const late = await again(x, 'c');
    await pairAgain(x, { collections: full ? undefined : ['weeks'] }); await reopen(x, 'c', 'a', 'c');
    await write(x.two, late, 'late', 'late'); await reopen(x, 'c');
    await assert.rejects(dinner(x.one, x.a, 'late'), code2('seal_failed'));
    assert.deepEqual(await statusOf2(x, 'c'), [1, 0], `full ${full}`);
    assert.equal(await dinner(x.two, x.c, 'late'), 'late'); await write(x.two, x.c, 'late', 'again');
    assert.deepEqual(await statusOf2(x, 'c'), [0, 0]); await readAll(x, ['a'], { late: 'again' });
  }
});
test('R85 F1: a late document under her own key, after `stays` has ended, is sealed again with the next full change', async () => {
  const x = await joined(); await replace(x); await reopen(x, 'c');
  await restart(x, { s: x.c, p: x.two }); const late = await again(x, 'c');
  await pairAgain(x, { collections: undefined }); await reopen(x, 'c', 'a', 'c');
  assert.equal((await ringData(x.c)).keys.weeks.stays, undefined);
  await write(x.two, late, 'late', 'late');
  await replace(x); await pairAgain(x, { collections: undefined }); await reopen(x, 'c', 'a', 'c');
  const { weeks } = (await ringData(x.c)).keys;
  assert.deepEqual([await kidOf(x, 'late'), weeks.alone, weeks.reseal], [weeks.newest, undefined, undefined]);
  await readAll(x, ['a', 'c'], { late: 'late' });
});
test('R85: what was hers alone in one household is decided anew when she goes over to another: A got the key since, and reads on', async () => {
  for (const later of [false, true]) {   // his approval names the collection, or he shares it later
    const x = await joined(), r1 = (await ringData(x.a)).roster;
    await intercepting((url, opts) => (isRoster(url, opts, 'PUT') && url.includes(r1.gen) ? reply(503, { error: 'busy' }) : undefined), () => restart(x));
    const kid = await on(x.two, () => U.rotate(x.c, 'weeks')), late = await again(x, 'c');   // noted as given to A, who starts again without it
    await restart(x); await pairAgain(x, { collections: ['weeks'] }); await reopen(x, 'c', 'a');
    assert.deepEqual((await ringData(x.c)).keys.weeks.alone ?? [], [kid]);
    await on(x.two, () => U.share(x.c, x.A.account, { collections: ['weeks'] })); await reopen(x, 'a');
    await write(x.two, late, 'late', 'late'); await readAll(x, ['a'], { late: 'late' });
    x.d = await tab(x.ns); x.three = phone(); x.D = await on(x.three, () => setUp2(x.d, { collections: {} }));
    await pairAgain(x, { s: x.d, p: x.three, collections: ['weeks'] }); await restart(x, { s: x.d, p: x.three });
    await reopen(x, 'c');
    if (later) await on(x.three, () => U.addCollections(x.d, { collections: MEALS }));
    await pairAgain(x, { by: x.d, q: x.three, collections: [later ? 'meals' : 'weeks'] }); await reopen(x, 'c');
    if (later) await on(x.three, () => U.share(x.d, x.C.account, { collections: ['weeks'] }));
    await reopen(x, 'c', 'c');
    assert.notEqual((await ringData(x.c)).keys.weeks.newest, kid); assert.equal((await ringData(x.c)).keys.weeks.newest, (await ringData(x.d)).keys.weeks.newest);
    assert.equal(await kidOf(x, 'late'), kid); await readAll(x, ['a', 'c'], { late: 'late' });
  }
});
test('R85 F1: the finish that ends the change of the shared keys also seals what she wrote alone, with no other unlock of hers', async () => {
  const x = await joined(); await replace(x); await reopen(x, 'c');
  await restart(x, { s: x.c, p: x.two }); await write(x.two, x.c, 'hers', 'C alone');
  await pairAgain(x, { collections: undefined });
  assert.equal(await kidOf(x, 'hers'), (await ringData(x.c)).keys.weeks.newest);
  await reopen(x, 'a'); await readAll(x, ['a'], { hers: 'C alone' });
});
test('R85 F2: another newest key before her step 8 got through: a key that was found to be hers alone stays so', async () => {
  const x = await joined(), r1 = (await ringData(x.a)).roster, refuseDocs = (url, opts) => (opts.method === 'PUT' && url.includes('/docs/weeks/') ? reply(503, { error: 'busy' }) : undefined);
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') && url.includes(r1.gen) ? reply(503, { error: 'busy' }) : undefined), () => restart(x));
  const kid = await on(x.two, () => U.rotate(x.c, 'weeks')); await write(x.two, x.c, 'hers', 'C alone');   // noted as given to A, who starts again without it
  await restart(x, { s: x.c, p: x.two }); await write(x.two, x.c, 'hers2', 'C, next key'); const next = await kidOf(x, 'hers2');
  await restart(x); await intercepting(refuseDocs, () => pairAgain(x, { collections: ['weeks'] }));
  assert.deepEqual((await ringData(x.c)).keys.weeks.alone.sort(), [kid, next].sort());
  await reopen(x, 'a'); await on(x.one, () => U.rotate(x.a, 'weeks')); await reopen(x, 'c', 'a');
  assert.equal(await kidOf(x, 'hers'), (await ringData(x.c)).keys.weeks.newest); await readAll(x, ['a', 'c'], { hers: 'C alone', hers2: 'C, next key' });
});
test('R85 F4: only a restart passes with no roster on the store: in a move after a rekey the old household still counts', async () => {
  const x = await three(); await restart(x, { s: x.d, p: x.three }); await reopen(x, 'a', 'c');
  await restart(x); await pairAgain(x, { collections: ['weeks'] }); await reopen(x, 'c');
  await intercepting((url, opts) => (isRoster(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined), () => replace(x, { who: 'c' }));
  const { roster } = await ringData(x.c); assert.ok(roster.from && !roster.written);
  await assert.rejects(ask(x, (await show(x, { by: x.d, q: x.three })).link), code('conflict'));
});
