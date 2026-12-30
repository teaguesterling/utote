// What a new account gets with no setting (spec 2026-12-21-rekey-and-pairing §3, §5): the v2 form. G1, the acceptance test of that spec, records every request
// of a full run, and then plays somebody who has all of it and every P-256 private key, main and device: nothing may open. The same probe on a v1 account must
// open the documents, which shows that it works. This file sets __test.format only for that v1 account. Against a real daemon.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';
import { mixedKey, readLink } from '../pairing.js';
import { readRing } from '../ring.js';
import * as U from '../unlock.js';
import { memoryIdb, withIdb } from './memory_idb.mjs';

globalThis.crypto ??= webcrypto;
const { setUp, unlock, held, __test } = U, BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN, realFetch = globalThis.fetch;
const WEEKS = { weeks: { clear: ['monday'] } }, PASSWORD = 'correct horse battery staple', NEW = 'a brand new password 2026', HERS = 'her own long password', APP = 'https://app.example/';
const unique = () => Math.random().toString(36).slice(2, 12), b64 = v => Buffer.from(v).toString('base64'), subtle = () => globalThis.crypto.subtle;
async function api(method, path, body) {
  const r = await realFetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
const KEYRING = { key: '{kind}/{who}/{what}', clear: ['pub', 'epk'] };
const init = async (app, docs) => { const ns = `conf/${app}/i-${unique()}`; await api('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { docs } }); return ns; };
const DOCS = { weeks: { key: 'weeks/{id}', clear: ['monday'] }, meals: { key: 'meals/{id}' }, keyring: KEYRING };
const fresh = () => init(`app-${unique()}`, DOCS);
async function tab(ns, rights = ['write']) {
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights }), idb = globalThis.indexedDB;   // the adapter would keep its own key there
  delete globalThis.indexedDB;
  try { return await Store.connect(g.connection_string); } finally { if (idb) globalThis.indexedDB = idb; }
}
const shelf = () => { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k), key: i => [...m.keys()][i] ?? null, get length() { return m.size; }, all: () => [...m.entries()] }; };
const phone = () => ({ idb: memoryIdb(), web: shelf() });
const on = (p, fn) => withIdb(p.idb, async () => { globalThis.localStorage = p.web; try { return await fn(); } finally { delete globalThis.localStorage; } });
const typed = (kit, password = PASSWORD) => ({ askSecret: async () => ({ account: kit.account, password, secretKey: kit.secretKey }) });
const code = c => e => { assert.equal(e.code, c, e.stack); assert.ok(Number.isInteger(e.status)); assert.equal(typeof e.hint, 'string'); return true; };
const write = (s, id, dinner) => s.docs('weeks').set(`weeks/${id}`, { monday: id, dinner }), dinner = async (s, id) => (await s.docs('weeks').get(`weeks/${id}`)).data().dinner;

// Every request that leaves the client during `fn`: { method, url, headers, body }, each as text.
async function recording(fn) {
  const sent = [];
  globalThis.fetch = async (url, opts = {}) => {
    sent.push({ method: opts.method ?? 'GET', url: String(url), headers: JSON.stringify([...new Headers(opts.headers)]), body: opts.body == null ? '' : typeof opts.body === 'string' ? opts.body : Buffer.from(opts.body).toString('latin1') });
    return realFetch(url, opts);
  };
  try { await fn(sent); } finally { globalThis.fetch = realFetch; }
  return sent;
}
// The sealed documents in them, each write of a document as its own row: { key: 'keyring/wrap/<account>/weeks.k1', body }.
const rowsOf = sent => sent.filter(r => r.method === 'PUT' && r.url.includes('/docs/')).map(r => ({ key: decodeURIComponent(new URL(r.url).pathname.split('/docs/')[1]), body: JSON.parse(r.body) })).filter(r => r.body?.sealed);

// --- The probe. ---
// AES-GCM without its tag: "encrypting" the ciphertext under the same iv gives the text back. So a wrong guess of the additional data cannot hide that a key fits.
async function peek(key, { iv, ct }) {
  const hidden = Buffer.from(ct, 'base64').subarray(0, -16), text = Buffer.from(await subtle().encrypt({ name: 'AES-GCM', iv: Buffer.from(iv, 'base64') }, key, hidden)).subarray(0, -16).toString();
  if (!text.startsWith('{"data":')) return null;
  try { return JSON.parse(text).data; } catch { return null; }
}
// What { privateKey, pub } pairs open in the rows: with the v1 unwrap, and with mixedKey under each of `secrets` in place of the pairing secret or the roster's. What opens
// can hold a key of the next one, so each text of 32 bytes in it is tried on every row too.
async function probe(rows, pairs, secrets = [new Uint8Array(32)]) {
  const opened = new Map(), parts = rows.map(r => r.key.split('/')), accounts = [...new Set(parts.filter(p => p[0] === 'keyring').map(p => p[2]))];
  const known = [...new Set([...pairs.map(p => p.pub), ...rows.map(r => r.body.clear?.pub).filter(Boolean)])], bits = new Map();
  const ecdh = async (pair, pub) => {
    const id = `${pair.pub} ${pub}`;
    if (!bits.has(id)) bits.set(id, new Uint8Array(await subtle().deriveBits({ name: 'ECDH', public: await subtle().importKey('raw', Buffer.from(pub, 'base64'), { name: 'ECDH', namedCurve: 'P-256' }, false, []) }, pair.privateKey, 256)));
    return bits.get(id);
  };
  let tried = 0;
  const look = async (i, key) => { tried++; const data = opened.has(i) ? null : await peek(key, rows[i].body.sealed); if (data) opened.set(i, data); };
  for (const [i, { body }] of rows.entries()) {
    const what = parts[i].at(-1), dot = what.lastIndexOf('.'), names = [['_device', what], ['_seal', what], ['_pair', what], ...(dot > 0 ? [[what.slice(0, dot), what.slice(dot + 1)]] : [])];
    const epk = body.clear?.epk, whose = parts[i][0] === 'keyring' ? [parts[i][2]] : accounts;
    for (const pair of pairs) for (const account of whose) for (const [collection, kid] of names) {
      if (epk) await look(i, await U.unwrapCollectionKey(pair.privateKey, account, collection, kid, epk));
      for (const pub of epk ? [epk, ...known] : known) for (const secret of secrets) for (const purpose of ['pair-request', 'pair-answer', 'grant']) for (const [from, to] of [[pub, pair.pub], [pair.pub, pub]])
        await look(i, await mixedKey(await ecdh(pair, pub), secret, { purpose, account, collection, kid, from, to }, 'seal'));
    }
  }
  const raws = new Set();
  for (let before = -1; before !== raws.size;) {
    before = raws.size;
    JSON.stringify([...opened.values()], (_, v) => { if (typeof v === 'string' && /^[A-Za-z0-9+/]{43}=$/.test(v)) raws.add(v); return v; });
    for (const raw of raws) { const key = await subtle().importKey('raw', Buffer.from(raw, 'base64'), 'AES-GCM', false, ['encrypt']); for (const i of rows.keys()) await look(i, key); }
  }
  assert.ok(tried > rows.length, 'the probe tried nothing');
  return new Map([...opened].map(([i, data]) => [`${rows[i].key}@${rows[i].body.meta.ver}`, data]));
}

// Every private key that the phones have now. Call it before a rekey too: it replaces them.
class Loot {
  pairs = new Map(); secrets = new Set([PASSWORD, NEW, HERS]);
  add(...texts) { for (const t of texts) { assert.ok(typeof t === 'string' && t.length > 7, `no secret: ${t}`); this.secrets.add(t); } }
  async take(stores, phones) {
    for (const s of stores) {
      const me = held(s), pub = b64(await subtle().exportKey('raw', me.publicKey));
      this.pairs.set(pub, { privateKey: me.privateKey, pub });
      this.add((await subtle().exportKey('jwk', me.privateKey)).d, ...Object.values(me.raws).flatMap(Object.values));
      if (me.v2) {
        const { data } = await readRing(me.ring.ks, me.account, me.v2);
        this.add(me.v2.root, ...data.sk.map(e => e.sk), ...(data.roster?.key ? [data.roster.key] : []), ...Object.values(data.keys).flatMap(e => Object.values(e.all)));
      }
    }
    for (const p of phones) for (const e of p.idb.rows.values()) if (e.kind === 'devkey') this.pairs.set(e.pub, { privateKey: e.privateKey, pub: e.pub });
  }
  get keys() { return [...this.pairs.values()]; }
}
// The text as it is, and as it reads once its percent, form and JSON quoting is undone, in any order and more than once.
const percentOff = t => t.replace(/%([0-9a-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16)));
const UNDO = [percentOff, t => percentOff(t.replaceAll('+', ' ')), t => t.replace(/\\(?:u([0-9a-f]{4})|(.))/gi, (_, u, c) => (u ? String.fromCharCode(parseInt(u, 16)) : c))];
function plain(text) {
  const seen = new Set([text]);
  for (let i = 0, last = [text]; i < 6 && last.length; i++) { last = [...new Set(last.flatMap(t => UNDO.map(u => u(t))))].filter(t => !seen.has(t)); last.forEach(t => seen.add(t)); }
  return [...seen];
}
// No request has a secret in its URL, its headers or its body, in the usual spellings of its bytes. `phones`: nor has their Web Storage.
function nothingSaid(sent, loot, phones) {
  const forms = [...loot.secrets].flatMap(t => {
    const raw = /^[A-Za-z0-9+/_-]{43}=?$/.test(t) ? Buffer.from(t.replaceAll('-', '+').replaceAll('_', '/'), 'base64') : null;
    return raw ? [raw.toString('base64'), raw.toString('base64').replace(/=+$/, ''), raw.toString('base64url'), raw.toString('hex')] : [t, t.replaceAll('-', '')];
  }), says = text => plain(text).some(t => forms.some(f => t.includes(f)));
  for (const [i, r] of sent.entries()) for (const part of ['url', 'headers', 'body']) assert.ok(!says(r[part]), `request ${i} (${r.method} ${new URL(r.url).pathname}) says a secret in its ${part}`);
  for (const p of phones) for (const [k, v] of p.web.all()) assert.ok(!says(k) && !says(v), `Web Storage has a secret at ${k}`);
}

test('the check for secrets finds one in each spelling, in a request and in Web Storage', () => {
  const loot = new Loot(), key = Buffer.from([...Array(10).fill([251, 255, 190]).flat(), 251, 239]).toString('base64'), url = 'http://store/docs?after=%20', clean = { method: 'PUT', url, headers: '[]', body: '{"sealed":1}' };
  assert.match(key, /\+.*\/.*=$/);
  loot.add(key);
  const kept = text => [{ web: { all: () => [['k', text]] } }];
  nothingSaid([clean], loot, kept('nothing'));
  const percent = t => encodeURIComponent(t), ways = { 'as it is': t => t, percent, form: t => percent(t).replaceAll('%20', '+'), 'percent, in small letters': t => percent(t).replace(/%../g, m => m.toLowerCase()), 'percent, twice': t => percent(percent(t)),
    'JSON, with each character escaped': t => [...t].map(c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join(''), 'JSON, with a slash escaped, in a URL': t => percent(t.replaceAll('/', '\\/')), 'JSON in JSON': t => JSON.stringify(JSON.stringify({ p: t.replaceAll('/', '\\/') })) };
  const secrets = [PASSWORD, key, key.replace('=', ''), Buffer.from(key, 'base64').toString('base64url'), `${Buffer.from(key, 'base64').toString('base64url')}=`];
  for (const [way, spell] of Object.entries(ways)) for (const secret of secrets) {
    const text = spell(secret);
    for (const part of [{ url: `${url}&q=${text}` }, { headers: JSON.stringify([['x-note', text]]) }, { body: `a=b&p=${text}` }]) assert.throws(() => nothingSaid([clean, { ...clean, ...part }], loot, []), /says a secret in its/, `${way}: ${secret} in ${Object.keys(part)}`);
    assert.throws(() => nothingSaid([clean], loot, kept(text)), /Web Storage has a secret/, `${way}: ${secret}`);
  }
});

// One pairing, with everything that it says noted in the loot. `by` shows the code on `q`; `s` scans it on `p`.
async function pair({ by, q, s, p, kind, loot, approve = {}, finish }) {
  const { link, id } = await on(q, () => U.startPairing(by, { appUrl: APP, kind }));
  loot.add(b64(readLink(link).secret), link.split('#')[1]);
  const { code: shown } = await on(p, () => U.joinPairing(s, link, { label: 'Pixel 8' }));
  loot.add(shown);
  const r = (await on(q, () => U.pendingPairings(by))).find(x => x.id === id);
  assert.equal(r.code, shown);
  await on(q, () => U.approvePairing(by, id, { code: r.code, version: r.version, ...(kind === 'member' ? { collections: ['weeks'] } : {}), ...(r.listed ? { again: { account: r.account, collections: r.listed.map(l => l.name), newKey: r.newKey } } : {}), ...approve }));
  await on(p, () => U.finishPairing(s, finish));
  await on(p, () => __test.finishing);
  return { link, secret: readLink(link).secret };
}

test('G1: the store\'s rows and every private key open nothing', async () => {
  const ns = await fresh(), one = phone(), two = phone(), hers = phone(), loot = new Loot(), a = await tab(ns), b = await tab(ns), c = await tab(ns);
  let first;
  const sent = await recording(async sent => {
    const { kit } = await on(one, () => setUp(a, { collections: WEEKS, password: PASSWORD }));
    await on(one, () => write(a, 'm1', 'marker-soup'));
    await loot.take([a], [one]);
    assert.deepEqual([...(await probe(rowsOf(sent), loot.keys)).keys()], [], 'after setUp');
    first = await pair({ by: a, q: one, s: b, p: two, kind: 'device', loot, finish: { password: PASSWORD, collections: WEEKS } });
    await on(two, () => write(b, 'm2', 'from the second phone'));
    const C = await on(hers, () => setUp(c, { collections: {}, password: HERS }));
    await pair({ by: a, q: one, s: c, p: hers, kind: 'member', loot, finish: { collections: WEEKS } });
    await on(hers, () => write(c, 'm3', 'her curry'));
    await on(one, () => U.rotate(a, 'weeks'));
    await on(one, () => write(a, 'm4', 'under the next key'));
    await on(one, () => U.keepOnDevice(a));
    loot.add((await on(one, () => U.makeRecoveryPack(a))).code, C.kit.secretKey, kit.secretKey);
    await loot.take([a, b, c], [one, two, hers]);
    const done = await on(one, async () => { const r = await U.rekey(a, { password: PASSWORD, newPassword: NEW, confirmKit: async () => true }); await __test.finishing; return r; });
    assert.equal(done.inForce, 'new');
    await on(one, () => write(a, 'm5', 'after the rekey'));
    await pair({ by: a, q: one, s: c, p: hers, kind: 'member', loot, finish: { collections: WEEKS } });
    await loot.take([a, c], [one, hers]);
    for (const [s, p] of [[a, one], [c, hers]]) for (const [id, text] of [['m1', 'marker-soup'], ['m2', 'from the second phone'], ['m3', 'her curry'], ['m4', 'under the next key'], ['m5', 'after the rekey']]) assert.equal(await on(p, () => dinner(s, id)), text);
  });
  const rows = rowsOf(sent), kinds = new Set(rows.map(r => r.key.split('/').slice(0, 2).join('/')));
  for (const kind of ['person', 'ring', 'seal', 'pair', 'pairok', 'roster', 'grant']) assert.ok(kinds.has(`keyring/${kind}`), `the run wrote no ${kind}/ document`);
  for (const kind of ['wrap', 'device']) assert.ok(!kinds.has(`keyring/${kind}`), `the run wrote a ${kind}/ document`);
  assert.ok(loot.keys.length >= 6, 'three main keys, A\'s second one included, and three device keys');
  assert.deepEqual([...(await probe(rows, loot.keys)).keys()], []);
  nothingSaid(sent, loot, [one, two, hers]);
  assert.ok(sent.every(r => /authorization/i.test(r.headers)), 'the headers were recorded');
  assert.throws(() => nothingSaid(sent, { secrets: new Set([held(a).account]) }, []), /says a secret in its url/);   // the check finds what is there
  // The part of the probe that uses mixedKey works: with the pairing secret it opens the request and the answer, and then what the Secret Key's phone was given.
  const with_s = [...(await probe(rows.filter(r => /^keyring\/pair(ok)?\//.test(r.key)), loot.keys, [first.secret])).keys()].map(k => k.split('/')[1]);
  assert.deepEqual(with_s.sort(), ['pair', 'pairok']);
});

test('G1 in a household of two, with a pairing and a restart', async () => {
  const ns = await fresh(), one = phone(), hers = phone(), loot = new Loot(), a = await tab(ns), c = await tab(ns);
  const sent = await recording(async () => {
    const { kit } = await on(one, () => setUp(a, { collections: WEEKS, password: PASSWORD })), C = await on(hers, () => setUp(c, { collections: {}, password: HERS }));
    loot.add(kit.secretKey, C.kit.secretKey);
    await on(one, () => write(a, 'm1', 'marker-soup'));
    await pair({ by: a, q: one, s: c, p: hers, kind: 'member', loot, finish: { collections: WEEKS } });
    await on(hers, () => write(c, 'm2', 'her curry'));
    await loot.take([a, c], [one, hers]);
    assert.deepEqual(await on(one, () => U.restartHousehold(a)), { collections: ['weeks'], before: [held(c).account] });
    await on(one, () => write(a, 'm3', 'after the restart'));
    await loot.take([a, c], [one, hers]);
  });
  const rows = rowsOf(sent);
  assert.equal(new Set(rows.filter(r => r.key.startsWith('keyring/roster/')).map(r => r.key)).size, 2, 'both rosters are in the rows');
  assert.ok(rows.some(r => r.key.startsWith('keyring/grant/')));
  assert.deepEqual([...(await probe(rows, loot.keys)).keys()], []);
  nothingSaid(sent, loot, [one, hers]);
});

test('the same probe opens a v1 account, so it works', async () => {
  const ns = await fresh(), one = phone(), two = phone(), hers = phone(), loot = new Loot(), a = await tab(ns), b = await tab(ns), c = await tab(ns), format = __test.format;
  __test.format = 1;
  try {
    const sent = await recording(async () => {
      const { account, kit } = await on(one, () => setUp(a, { collections: WEEKS, password: PASSWORD }));
      await on(one, () => write(a, 'm1', 'marker-soup'));
      const { id } = await on(two, async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a), label: 'Pixel 8' })), r = (await on(one, () => U.pendingDevices(a))).find(x => x.id === id);
      await on(one, () => U.approveDevice(a, id, { code: r.code, version: r.version, secretKey: kit.secretKey }));
      await on(hers, () => setUp(c, { collections: {}, password: HERS }));
      const { fingerprint } = await on(one, async () => U.grant(a, await U.joinCode(c), { collections: ['weeks'] }));
      await on(hers, () => U.acceptGrants(c, { from: fingerprint }));
      await on(one, () => U.rotate(a, 'weeks'));
      await on(one, () => write(a, 'm2', 'under k2'));
      await loot.take([a, c], [one, two, hers]);
    });
    const rows = rowsOf(sent), main = await probe(rows, loot.keys.slice(0, 1)), all = await probe(rows, loot.keys);
    assert.equal(main.get('weeks/weeks/m1@1')?.dinner, 'marker-soup', 'the main key alone gives the documents');
    assert.equal(main.get('weeks/weeks/m2@1')?.dinner, 'under k2');
    const kinds = new Set([...all.keys()].map(k => k.split('/').slice(0, 2).join('/')));
    for (const kind of ['keyring/wrap', 'keyring/device', 'keyring/seal', 'keyring/grant', 'weeks/weeks']) assert.ok(kinds.has(kind), `nothing of ${kind} opened`);
    assert.ok(!kinds.has('keyring/person'), 'the person copy needs the password and the Secret Key');
  } finally { __test.format = format; }
});

// --- Every call of unlock.js on a new account (K4 of task 11a), in each way that an app opens one. ---
const MEALS = { meals: {} };
// An authenticator that gives one PRF answer.
async function withPasskey(fn) {
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'navigator'), first = crypto.getRandomValues(new Uint8Array(32)), answer = { rawId: new Uint8Array(4), getClientExtensionResults: () => ({ prf: { enabled: true, results: { first } } }) };
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { credentials: { create: async () => answer, get: async () => answer } } });
  try { return await fn(); } finally { saved ? Object.defineProperty(globalThis, 'navigator', saved) : delete globalThis.navigator; }
}
const noIdb = fn => { assert.equal(globalThis.indexedDB, undefined); return fn(); };
// The calls of the older way to join. A v2 account cannot use them, and each names what takes its place.
const older = (s, account) => ({ joinCode: () => U.joinCode(s), grant: () => U.grant(s, `DSJ-${'0000-'.repeat(6).slice(0, -1)}`, { collections: ['weeks'] }), acceptGrants: () => U.acceptGrants(s, { from: `DSJ-${'0000-'.repeat(6).slice(0, -1)}` }),
  pendingDevices: () => U.pendingDevices(s), approveDevice: () => U.approveDevice(s, 'A'.repeat(22), { code: 'DSD-0000-0000', version: 1 }), requestDevice: () => U.requestDevice(s, { account, fingerprint: `DSJ-${'0000-'.repeat(6).slice(0, -1)}` }) });
const refuseOlder = async (s, account, but = {}) => { for (const [name, call] of Object.entries(older(s, account))) await assert.rejects(call(), e => code(but[name] ?? 'use_pairing')(e) && (but[name] !== undefined || /startPairing/.test(e.hint)), name); };
const fullKeyring = async ns => (await api('GET', `/ns/${ns}/docs/keyring`)).items.map(i => [i.key, i.version, Boolean(i.deleted)]);

const WAYS = {
  'with no group': {},
  'in a group': { group: true },
  'with a password only, and no IndexedDB': { inPage: noIdb, accept: [] },
  'with a pinned manifest': { pin: true },
  'with a passkey': { inPage: fn => withIdb(memoryIdb(), () => withPasskey(fn)), keep: s => U.addPasskey(s, { rp: 'localhost' }), method: 'passkey' },
  'with a kept copy': { inPage: fn => withIdb(memoryIdb(), fn), keep: s => U.keepOnDevice(s), method: 'device' },
};
for (const [way, { group, inPage = fn => withIdb(memoryIdb(), fn), accept, pin, keep, method }] of Object.entries(WAYS)) test(`a new account ${way} is v2, and each call works or names the right one`, () => inPage(async () => {
  const app = `app-${unique()}`, ns = await init(app, DOCS), ks = group ? await init('keys', { keyring: KEYRING }) : ns, more = accept ? { accept } : {};
  const open = async () => { const s = await tab(ns); if (pin) await s.pin({ app, schema: 1, needs: { docs: DOCS } }); return { s, opts: { ...more, ...(group ? { keys: { store: await tab(ks), slot: 'kitchen' } } : {}) } }; };
  const { s: a, opts } = await open(), { account, kit } = await setUp(a, { collections: WEEKS, password: PASSWORD, ...opts });
  assert.ok(held(a).v2, 'a new account keeps its keys in a ring');
  assert.ok(!(await fullKeyring(ks)).some(([key]) => /^(wrap|device)\//.test(key)), 'nothing is under P-256 alone');
  await write(a, 'm1', 'marker-soup');
  await refuseOlder(a, account, way.includes('no IndexedDB') ? { requestDevice: 'no_device_store' } : {});
  await assert.rejects(U.share(a, 'someone', { collections: ['weeks'] }), e => code('no_account')(e) && /startPairing/.test(e.hint));
  await keep?.(a);
  const { s: b, opts: bOpts } = await open(), asked = keep ? { askSecret: async () => { throw new Error('ui was called'); } } : typed(kit);
  assert.deepEqual(await unlock(b, { collections: WEEKS, ui: asked, ...bOpts }), { account, method: method ?? (accept ? 'password' : 'approved') });
  await __test.finishing;
  assert.equal(await dinner(b, 'm1'), 'marker-soup');
  await U.rotate(b, 'weeks');
  assert.deepEqual((await U.addCollections(b, { collections: MEALS })).added, ['meals']);
  await write(b, 'm2', 'under the next key');
  assert.deepEqual((await U.members(b)).map(m => [m.account, m.paired]), [[account, true]]);
  assert.equal((await U.devices(b)).length, accept ? 0 : 1);
  assert.equal((await U.showKit(b)).secretKey, kit.secretKey);
  assert.deepEqual(await U.rekeyStatus(b), { left: 0, kept: 0, cleaning: false, moving: false, pack: null, waitingFor: [], oldKeys: [] });
  await assert.rejects(U.restartHousehold(b), code('bad_input'));
  await U.changePassword(b, { oldPassword: PASSWORD, password: NEW, secretKey: kit.secretKey });
  const pack = await U.makeRecoveryPack(b), { s: c, opts: cOpts } = await open();
  const back = await U.recover(c, { account, code: pack.code, password: PASSWORD, collections: { ...WEEKS, ...MEALS }, ...(group ? { keys: cOpts.keys } : {}) });
  const done = await U.rekey(c, { password: PASSWORD, newPassword: NEW, confirmKit: async () => true });
  await __test.finishing;
  assert.equal(done.inForce, 'new');
  assert.notEqual(done.kit.secretKey, back.kit.secretKey);
  assert.equal((await U.rekeyStatus(c)).left, 0);
  const { s: d, opts: dOpts } = await open();
  await unlock(d, { collections: { ...WEEKS, ...MEALS }, ui: typed(done.kit, NEW), ...dOpts, accept: [] });
  assert.equal(await dinner(d, 'm1'), 'marker-soup');
  assert.equal(await dinner(d, 'm2'), 'under the next key');
  if (!accept) await U.forgetDevice(d, { all: true });   // with no IndexedDB there is nothing to forget
}));

test('with no IndexedDB a phone cannot pair, on either side, and the refusal says why', () => noIdb(async () => {
  const ns = await fresh(), one = phone(), a = await tab(ns), b = await tab(ns);
  await setUp(a, { collections: WEEKS, password: PASSWORD });
  await assert.rejects(U.startPairing(a, { appUrl: APP, kind: 'device' }), code('no_device_store'));
  await assert.rejects(U.keepOnDevice(a), code('no_device_store'));
  const { link } = await on(one, () => U.startPairing(a, { appUrl: APP, kind: 'device' })), before = await fullKeyring(ns);
  await assert.rejects(U.joinPairing(b, link), code('no_device_store'));
  await assert.rejects(U.finishPairing(b, { password: PASSWORD, collections: WEEKS }), code('no_request'));
  assert.deepEqual(await fullKeyring(ns), before);
}));

test('a read-only grant unlocks a new account and reads, and each call that writes is refused by the store with nothing changed', () => withIdb(memoryIdb(), async () => {
  const ns = await fresh(), a = await tab(ns), { account, kit } = await setUp(a, { collections: WEEKS, password: PASSWORD, accept: [] });
  await write(a, 'm1', 'marker-soup');
  const b = await tab(ns, ['read']), before = await fullKeyring(ns);
  assert.deepEqual(await unlock(b, { collections: WEEKS, ui: typed(kit) }), { account, method: 'password' });
  await __test.finishing;
  assert.equal(await dinner(b, 'm1'), 'marker-soup');
  assert.equal((await U.showKit(b)).secretKey, kit.secretKey);
  assert.equal((await U.rekeyStatus(b)).left, 0);
  await refuseOlder(b, account);
  let shown = 0;
  const refused = e => { assert.equal(e.status, 403, e.stack); assert.ok(e.hint); return true; };
  for (const [name, call] of Object.entries({ rotate: () => U.rotate(b, 'weeks'), addCollections: () => U.addCollections(b, { collections: MEALS }), makeRecoveryPack: () => U.makeRecoveryPack(b),
    changePassword: () => U.changePassword(b, { oldPassword: PASSWORD, password: NEW, secretKey: kit.secretKey }), rekey: () => U.rekey(b, { password: PASSWORD, newPassword: NEW, confirmKit: async () => { shown++; return true; } }),
    setUp: async () => setUp(await tab(ns, ['read']), { collections: WEEKS, password: PASSWORD }) })) await assert.rejects(call(), refused, name);
  assert.equal(shown, 0, 'no kit was shown that opens nothing');
  // A phone with a read-only grant can scan, and its request is refused.
  const one = phone(), { link } = await on(one, () => U.startPairing(a, { appUrl: APP, kind: 'device' }));
  await assert.rejects(U.joinPairing(await tab(ns, ['read']), link), refused);
  assert.deepEqual(await fullKeyring(ns), before);
  await U.keepOnDevice(b);
  assert.deepEqual(await unlock(await tab(ns, ['read']), { collections: WEEKS, ui: { askSecret: async () => { throw new Error('ui was called'); } } }), { account, method: 'device' });
}));

test('on a locked Store, a request to join a new account the older way names pairing, and the rest say locked', () => withIdb(memoryIdb(), async () => {
  const ns = await fresh(), a = await tab(ns), { account } = await setUp(a, { collections: WEEKS, password: PASSWORD, accept: [] }), b = await tab(ns), before = await fullKeyring(ns);
  const locked = Object.fromEntries(Object.keys(older(b, account)).filter(n => n !== 'requestDevice').map(n => [n, 'locked']));
  await refuseOlder(b, account, locked);
  assert.deepEqual(await fullKeyring(ns), before);
}));

// --- An app that has moved to 0.15.0: its owner has an account of the older form, and whoever comes new has a v2 one. ---
const olderSetUp = async (s, opts) => { const format = __test.format; __test.format = 1; try { return await setUp(s, { collections: WEEKS, password: PASSWORD, ...opts }); } finally { __test.format = format; } };
const rekeyFirst = e => assert.match(e.hint, /older form.* rekey first/) ?? assert.match(e.hint, /startPairing/) ?? true;
// The owner runs rekey, shows a code, and lets her in for weeks. Returns what finishPairing gives her.
async function rekeyThenPair({ a, his, c, hers }) {
  const done = await on(his, () => U.rekey(a, { password: PASSWORD, newPassword: NEW, confirmKit: async () => true, confirmShared: async list => list.map(e => e.name) }));
  await on(his, () => __test.finishing);
  assert.equal(done.inForce, 'new');
  const { link } = await on(his, () => U.startPairing(a, { appUrl: APP, kind: 'member' })), { code: shown } = await on(hers, () => U.joinPairing(c, link));
  const [r] = await on(his, () => U.pendingPairings(a));
  assert.equal(r.code, shown);
  await on(his, () => U.approvePairing(a, r.id, { code: shown, version: r.version, collections: ['weeks'] }));
  const got = await on(hers, () => U.finishPairing(c, { collections: WEEKS }));
  await on(hers, () => __test.finishing);
  return got;
}

test('an owner of the older form and a new member: each refusal names rekey, and then they pair', async () => {
  const ns = await fresh(), his = phone(), hers = phone(), a = await tab(ns), c = await tab(ns), { account } = await on(his, () => olderSetUp(a)), any = `DSJ-${'0000-'.repeat(6).slice(0, -1)}`;
  await on(his, () => write(a, 'm1', 'his soup'));
  const { account: she } = await on(hers, () => setUp(c, { collections: {}, password: HERS })), before = await fullKeyring(ns);
  for (const [name, call] of Object.entries({ joinCode: () => U.joinCode(c), acceptGrants: () => U.acceptGrants(c, { from: any }), grant: () => U.grant(c, any, { collections: ['weeks'] }) }))
    await assert.rejects(on(hers, call), e => code('use_pairing')(e) && rekeyFirst(e), name);
  await assert.rejects(on(his, () => U.startPairing(a, { appUrl: APP, kind: 'member' })), e => code('bad_input')(e) && rekeyFirst(e));
  await assert.rejects(on(his, () => U.share(a, she, { collections: ['weeks'] })), e => code('no_account')(e) && /join code and grant/.test(e.hint) && rekeyFirst(e));
  // A new phone of his own still joins the older way.
  await assert.rejects(on(his, () => U.startPairing(a, { appUrl: APP, kind: 'device' })), e => code('bad_input')(e) && /requestDevice and approveDevice/.test(e.hint) && !/rekey/.test(e.hint));
  assert.deepEqual(await fullKeyring(ns), before, 'no refusal changed anything');
  assert.equal(held(a).v2, null, 'and none upgraded his account');
  assert.equal((await rekeyThenPair({ a, his, c, hers })).method, 'member');
  assert.equal(await on(hers, () => dinner(c, 'm1')), 'his soup');
  await on(hers, () => write(c, 'm2', 'her curry'));
  assert.equal(await on(his, () => dinner(a, 'm2')), 'her curry');
  assert.deepEqual((await on(his, () => U.members(a))).map(m => m.account).sort(), [account, she].sort());
});

test('an owner of the older form with a member already: after rekey a new member pairs, and the old member goes on reading', async () => {
  const ns = await fresh(), his = phone(), old = phone(), hers = phone(), a = await tab(ns), m = await tab(ns), c = await tab(ns);
  await on(his, () => olderSetUp(a));
  await on(his, () => write(a, 'm1', 'his soup'));
  const { kit } = await on(old, () => olderSetUp(m, { collections: {}, password: HERS }));
  const { fingerprint } = await on(his, async () => U.grant(a, await U.joinCode(m), { collections: ['weeks'] }));
  await on(old, () => U.acceptGrants(m, { from: fingerprint }));
  await on(old, () => unlock(m, { collections: WEEKS, ui: typed(kit, HERS) }));
  assert.equal(await on(old, () => dinner(m, 'm1')), 'his soup');
  await on(hers, () => setUp(c, { collections: {}, password: HERS }));
  assert.equal((await rekeyThenPair({ a, his, c, hers })).method, 'member');
  assert.equal(await on(hers, () => dinner(c, 'm1')), 'his soup');
  assert.equal(await on(old, () => dinner(m, 'm1')), 'his soup', 'the design has no pause for who is in');
});

test('the tests above name every call that unlock.js exports', () => {
  const here = Object.keys(U).filter(n => typeof U[n] === 'function').sort();
  const calls = ['acceptGrants', 'addCollections', 'addPasskey', 'approveDevice', 'approvePairing', 'changePassword', 'devices', 'finishPairing', 'forgetDevice', 'grant', 'joinCode', 'joinPairing', 'keepOnDevice', 'makeRecoveryPack', 'members',
    'moveKeys', 'pendingDevices', 'pendingPairings', 'recover', 'rekey', 'rekeyStatus', 'removeDevice', 'requestDevice', 'restartHousehold', 'rotate', 'setUp', 'share', 'showKit', 'startPairing', 'unlock'];
  const helpers = ['deriveUnlockKey', 'deviceCode', 'held', 'makeRecoveryCode', 'makeSecretKey', 'newAccountId', 'normalizeRecoveryCode', 'normalizeSecretKey', 'readLink', 'unwrapCollectionKey', 'wrapCollectionKey'];
  assert.deepEqual(here, [...calls, ...helpers].sort(), 'a new call needs a line in the tests of a new account');
});

test('moveKeys and removeDevice work on a new account', () => withIdb(memoryIdb(), async () => {
  const ns = await fresh(), ks = await init('keys', { keyring: KEYRING }), a = await tab(ns), { account, kit } = await setUp(a, { collections: WEEKS, password: PASSWORD });
  await write(a, 'm1', 'marker-soup');
  const [mine] = await U.devices(a);
  assert.deepEqual(await U.removeDevice(a, mine.id), { grants: [] });
  assert.deepEqual(await U.devices(a), []);
  const keys = { store: await tab(ks), slot: 'kitchen' }, b = await tab(ns);
  assert.deepEqual(await U.moveKeys(a, { keys, ui: typed(kit) }), { moved: ['weeks'] });
  await unlock(b, { collections: WEEKS, keys, ui: typed(kit) });
  assert.equal(await dinner(b, 'm1'), 'marker-soup');
  assert.equal(held(b).account, account);
}));
