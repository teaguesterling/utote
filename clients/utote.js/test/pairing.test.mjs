// The pairing kit (spec 2026-12-21-rekey-and-pairing §7): the link, the pairing secret at rest, the mixed key and the short code.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createCipheriv, createHash, createHmac, hkdfSync, webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import * as P from '../pairing.js';
import { Store, openBody, sealBody } from '../adapter.js';
import * as U from '../unlock.js';
import { memoryIdb, withIdb } from './memory_idb.mjs';
U.__test.format = 1;   // the v1 tests of this suite use the plain setUp, also when one runs alone by name; setUp2 makes the v2 accounts

const { makeLink, readLink, mixedKey, pairCode, grantPsk, keepSecret, openSecret, dropSecret } = P, { UNLOCK_ERRORS } = U;
globalThis.crypto ??= webcrypto;
const bytes = n => crypto.getRandomValues(new Uint8Array(n));
const b64 = v => Buffer.from(v).toString('base64');
const b64url = v => Buffer.from(v).toString('base64url');
const refused = code => e => e.code === code && Number.isInteger(e.status) && typeof e.hint === 'string';
const bad = refused('bad_input');
// Everything an error says, to look for a secret in it.
const said = e => [e.message, e.hint, e.stack, String(e.cause ?? ''), JSON.stringify(e)].join('\n');
const errorOf = fn => { try { fn(); } catch (e) { return e; } assert.fail('nothing was refused'); };

const APP = 'https://app.example/kitchen/?lang=en';
const fields = (over = {}) => ({ invite: 'inv-123', host: 'store.example', account: 'acct-1', fingerprint: 'DSJ-AAAA-BBBB-CCCC-DDDD-EEEE-FFFF', kind: 'device',
  floors: { person: 3, ring: 7 }, id: 'pair-1', secret: bytes(32), until: Date.now() + 900000, ...over });
// A link made by hand, so that the form is pinned and a bad one can be made.
const rawLink = payload => `https://app.example/#ds-pair.${b64url(payload)}`;
const handLink = data => rawLink(JSON.stringify(data));
const wire = (over = {}) => ({ ...fields(), secret: b64url(bytes(32)), ...over });
const without = (object, name) => Object.fromEntries(Object.entries(object).filter(([k]) => k !== name));

test('a link round-trips, and its secret is only in the fragment', () => {
  for (const kind of ['device', 'member']) {
    const given = fields({ kind, floors: { person: 0, ring: 0 }, account: 'é account' });
    const link = makeLink(APP, given);
    const [before, after, ...rest] = link.split('#');
    assert.equal(before, APP);
    assert.equal(rest.length, 0);
    assert.match(after, /^ds-pair\.[A-Za-z0-9_-]+$/);
    for (const form of [b64url(given.secret), b64(given.secret), Buffer.from(given.secret).toString('hex')]) assert.ok(!before.includes(form));
    assert.deepEqual(JSON.parse(Buffer.from(after.slice(8), 'base64url').toString()), { ...given, secret: b64url(given.secret) });
    assert.deepEqual(readLink(link), given);
    assert.deepEqual(readLink(`  \n\t${link} \r\n`), given);
  }
});

test('a link survives the text that a messenger puts around it, and a cut one does not open', () => {
  const given = fields(), link = makeLink(APP, given);
  for (const text of [`Open this #1: ${link}`, `${link}.`, `${link}, please`, `<${link}>`, `(${link})`, `${link}&x=1`, `${link}?utm=1`, `${link}%20`, `${link}\nSent from my phone`]) assert.deepEqual(readLink(text), given, text.replace(link, 'LINK'));
  const start = link.indexOf('#ds-pair.') + 9;
  for (let end = start; end < link.length; end++) assert.throws(() => readLink(link.slice(0, end)), bad, `cut at ${end - start}`);
  assert.throws(() => readLink(`${link.slice(0, start + 40)}\n${link.slice(start + 40)}`), bad, 'broken over two lines');
});

test('a link can have no invite, for an app where both phones sign in another way', () => {
  const given = fields({ invite: '' });
  assert.deepEqual(readLink(makeLink(APP, given)), given);
});

test('an old link is pair_expired', () => {
  const given = fields({ until: 5000 }), link = makeLink(APP, given);
  assert.deepEqual(readLink(link, 5000), given);
  const e = errorOf(() => readLink(link, 5001));
  assert.ok(refused('pair_expired')(e));
  assert.equal(e.status, 410);
  assert.match(e.hint, /new code/);
  assert.ok(!said(e).includes(b64url(given.secret)));
  assert.throws(() => readLink(makeLink(APP, fields({ until: Date.now() - 1000 }))), refused('pair_expired'));   // now defaults to the clock
  assert.ok(UNLOCK_ERRORS.includes('pair_expired'));
});

const wrong = {
  invite: [undefined, null, 5], host: [undefined, '', null], account: [undefined, '', ['a']], fingerprint: [undefined, '', {}], id: [undefined, '', 1],
  kind: [undefined, '', 'owner', 'Device'],
  until: [undefined, -1, 1.5, '5000', 2 ** 53, null],
  floors: [undefined, null, 4, {}, { person: 1 }, { ring: 1 }, { person: -1, ring: 1 }, { person: 1, ring: 1.5 }, { person: '1', ring: 1 }, { person: 1, ring: 1, more: 1 }],
};

test('a link with a bad field is bad_input, when made and when read', () => {
  assert.deepEqual(readLink(handLink(wire({ until: 0 })), 0).until, 0);
  for (const [name, values] of Object.entries(wrong)) {
    for (const value of values) {
      assert.throws(() => readLink(handLink(wire({ [name]: value })), 0), bad, `read ${name}=${JSON.stringify(value)}`);
      assert.throws(() => makeLink(APP, fields({ [name]: value })), bad, `make ${name}=${JSON.stringify(value)}`);
    }
    assert.throws(() => readLink(handLink(without(wire(), name)), 0), bad, `read without ${name}`);
  }
  for (const secret of [undefined, '', 5, b64url(bytes(31)), b64url(bytes(33)), '!'.repeat(43)]) assert.throws(() => readLink(handLink(wire({ secret })), 0), bad);
  for (const secret of [undefined, '', 32, bytes(31), bytes(33), b64url(bytes(32)), Array.from(bytes(32))]) assert.throws(() => makeLink(APP, fields({ secret })), bad);
  assert.throws(() => readLink(handLink(without(wire(), 'secret')), 0), bad);
  assert.throws(() => readLink(handLink(wire({ more: 'x' })), 0), bad);
  assert.throws(() => makeLink(APP, fields({ more: 'x' })), bad);
  assert.throws(() => makeLink(APP, undefined), bad);
});

test('makeLink refuses an appUrl that has a fragment, or is empty', () => {
  for (const url of ['https://app.example/#', 'https://app.example/#page', '', undefined, 7]) assert.throws(() => makeLink(url, fields()), bad, String(url));
});

test('a text that is not a pairing link is bad_input, and the refusal does not quote it', () => {
  const secret = b64url(bytes(32)), good = handLink(wire({ secret }));
  const texts = [undefined, null, 5, '', 'https://app.example/', 'https://app.example/#', `https://app.example/#other=${b64url('{}')}`, `https://app.example/?ds-pair.${b64url(JSON.stringify(wire()))}`,
    'https://app.example/#ds-pair.', 'https://app.example/#ds-pair.%%%', good.slice(0, -9), good.replace('ds-pair.', 'ds-pair='),
    handLink(null), handLink([]), handLink('text'), handLink(5),
    handLink(wire({ secret, kind: 'SECRETMARK' })),   // this one parses, and fails on a field
    rawLink(`SECRETMARK ${secret}`), rawLink(`{"secret":"${secret}",SECRETMARK}`), rawLink(Buffer.from([0xff, 0xfe, 0x7b]))];
  for (const text of texts) {
    const e = errorOf(() => readLink(text, 0));
    assert.ok(bad(e), `${text}: ${e.message}`);
    assert.equal(e.cause, undefined);   // a parser's own error can quote the link in some browsers (Node 18's does not)
    const payload = typeof text === 'string' ? text.split(/ds-pair[.=]/)[1] ?? '' : '';
    for (const part of ['SECRETMARK', secret, secret.slice(0, 8), ...(payload.length > 8 ? [payload.slice(0, 12)] : [])]) {
      assert.ok(!said(e).includes(part), `the refusal quotes ${part}`);
    }
  }
  // Bytes that are not UTF-8 inside an otherwise good link are refused, and not read as other text.
  const [before, after] = JSON.stringify(wire({ host: 'HOSTMARK' })).split('HOSTMARK');
  assert.throws(() => readLink(rawLink(Buffer.concat([Buffer.from(before), Buffer.from([0xff]), Buffer.from(after)])), 0), bad);
  const e = errorOf(() => makeLink(APP, fields({ kind: 'x', secret: Buffer.from('SECRETMARK-SECRETMARK-SECRETMARK') })));
  assert.ok(!said(e).includes('SECRETMARK') && !said(e).includes(b64url('SECRETMARK-SECRETMARK-SECRETMARK')));
});

const NAMES = { purpose: 'grant', account: 'acct-1', collection: 'weeks', kid: 'k-1', from: 'PUB-FROM', to: 'PUB-TO' };
const INFO = use => `ds-mix-v2:{"account":"acct-1","collection":"weeks","from":"PUB-FROM","kid":"k-1","purpose":"grant","to":"PUB-TO","use":"${use}"}`;
const tagOf = async (key, text = 'message') => b64(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(text)));

test('the mixed key is HKDF-SHA-256 over ECDH then secret', async () => {
  const ecdh = bytes(32), psk = bytes(32);
  const expected = use => Buffer.from(hkdfSync('sha256', Buffer.concat([ecdh, psk]), 'acct-1', INFO(use), 32));
  const tagKey = await mixedKey(ecdh, psk, NAMES, 'tag');
  assert.equal(await tagOf(tagKey), createHmac('sha256', expected('tag')).update('message').digest('base64'));
  assert.ok(await crypto.subtle.verify('HMAC', tagKey, createHmac('sha256', expected('tag')).update('other').digest(), new TextEncoder().encode('other')));
  // deriveBits gives an ArrayBuffer
  assert.equal(await tagOf(await mixedKey(ecdh.slice().buffer, psk, NAMES, 'tag')), await tagOf(tagKey));
  const sealKey = await mixedKey(ecdh, psk, NAMES, 'seal'), iv = bytes(12);
  const cipher = createCipheriv('aes-256-gcm', expected('seal'), iv);
  const sealed = Buffer.concat([cipher.update('hello'), cipher.final(), cipher.getAuthTag()]);
  assert.equal(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, sealKey, sealed)), 'hello');
  assert.equal(sealKey.algorithm.name, 'AES-GCM');
  assert.equal(sealKey.algorithm.length, 256);
  assert.deepEqual([...sealKey.usages].sort(), ['decrypt', 'encrypt']);
  assert.equal(tagKey.algorithm.name, 'HMAC');
  assert.equal(tagKey.algorithm.hash.name, 'SHA-256');
  assert.deepEqual([...tagKey.usages].sort(), ['sign', 'verify']);
  assert.equal(sealKey.extractable, false);
  assert.equal(tagKey.extractable, false);
});

test('the mixed key changes when any input changes', async () => {
  const ecdh = bytes(32), psk = bytes(32);
  const base = await tagOf(await mixedKey(ecdh, psk, NAMES, 'tag'));
  assert.equal(await tagOf(await mixedKey(ecdh, psk, { ...NAMES }, 'tag')), base);
  const flipped = (v, at) => { const copy = v.slice(); copy[at] ^= 1; return copy; };
  const changed = [[flipped(ecdh, 0), psk, NAMES], [flipped(ecdh, 31), psk, NAMES], [ecdh, flipped(psk, 0), NAMES], [ecdh, flipped(psk, 31), NAMES], [psk, ecdh, NAMES],
    ...Object.keys(NAMES).map(name => [ecdh, psk, { ...NAMES, [name]: `${NAMES[name]}x` }]),
    [ecdh, psk, { ...NAMES, from: NAMES.to, to: NAMES.from }]];
  const seen = new Set([base]);
  for (const [e, p, names] of changed) seen.add(await tagOf(await mixedKey(e, p, names, 'tag')));
  assert.equal(seen.size, changed.length + 1);
});

test('a 31-byte secret is refused', async () => {
  const good = bytes(32);
  for (const other of [bytes(31), bytes(33), bytes(0), undefined, null, 32, b64(good), Array.from(good), new Uint16Array(32)]) {
    await assert.rejects(mixedKey(good, other, NAMES, 'seal'), bad, `secret ${other?.length ?? other}`);
    await assert.rejects(mixedKey(other, good, NAMES, 'seal'), bad, `ECDH ${other?.length ?? other}`);
  }
});

test('mixedKey wants exactly the named fields, as strings, and a known use', async () => {
  const run = (names, use = 'seal') => mixedKey(bytes(32), bytes(32), names, use);
  for (const name of Object.keys(NAMES)) {
    await assert.rejects(run(without(NAMES, name)), bad, `without ${name}`);
    for (const value of [undefined, null, 1, ['x']]) await assert.rejects(run({ ...NAMES, [name]: value }), bad, `${name}=${value}`);
  }
  await assert.rejects(run({ ...NAMES, use: 'tag' }), bad);
  await assert.rejects(run({ ...NAMES, more: 'x' }), bad);
  await assert.rejects(run(undefined), bad);
  for (const use of ['sign', '', undefined]) await assert.rejects(mixedKey(bytes(32), bytes(32), NAMES, use), bad, String(use));
});

test('grantPsk is HKDF-SHA-256 of the roster key, salted with the account', async () => {
  const roster = bytes(32);
  const got = await grantPsk(roster, 'acct-1');
  assert.ok(got instanceof Uint8Array);
  assert.deepEqual(Buffer.from(got), Buffer.from(hkdfSync('sha256', roster, 'acct-1', 'ds-grant-psk-v2', 32)));
  for (const [key, account] of [[bytes(31), 'a'], [bytes(33), 'a'], [b64(roster), 'a'], [undefined, 'a'], [roster, ''], [roster, undefined]]) await assert.rejects(grantPsk(key, account), bad);
});

test('pairCode is 12 characters', async () => {
  const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';
  for (let n = 0; n < 20; n++) {
    const pair = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits']);
    const raw = Buffer.from(await crypto.subtle.exportKey('raw', pair.publicKey));
    let top = createHash('sha256').update(raw).digest().readBigUInt64BE() >> 4n, text = '';
    for (let i = 0; i < 12; i++) { text = ALPHABET[Number(top & 31n)] + text; top >>= 5n; }
    const code = await pairCode(b64(raw));
    assert.match(code, /^DSD-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
    assert.equal(code, `DSD-${text.match(/.{4}/g).join('-')}`);
  }
  for (const not of [undefined, '', 5, 'not base64!']) await assert.rejects(pairCode(not), bad, String(not));
});

// Every string and byte string that a value holds.
const bytesIn = value => typeof value === 'string' ? [Buffer.from(value), Buffer.from(value, 'base64')] : ArrayBuffer.isView(value) || value instanceof ArrayBuffer ? [Buffer.from(value)]
  : value && typeof value === 'object' && !(value instanceof webcrypto.CryptoKey) ? Object.values(value).flatMap(bytesIn) : [];

test('a kept secret opens again, and is not readable in what IndexedDB holds', async () => {
  const fake = memoryIdb(), rows = fake.db('ds-pair'), secret = bytes(32), given = secret.slice(), until = Date.now() + 60000;
  await withIdb(fake, async () => {
    assert.equal(await openSecret('pair-1'), null);
    await keepSecret('pair-1', secret, until, 'device');
    await keepSecret('pair-2', secret, until, 'device');
    assert.deepEqual(await openSecret('pair-1'), given);
    assert.deepEqual(await openSecret('pair-2'), given);
    const [one, two] = [...rows.values()];
    assert.equal(fake.rows.size, 0, 'nothing in the database of the unlock layer');
    for (const row of [one, two]) {
      assert.ok(bytesIn(row).every(b => !b.includes(Buffer.from(given))), 'the secret is in the entry as plain bytes');
      const keys = Object.values(row).filter(v => v instanceof webcrypto.CryptoKey);
      assert.equal(keys.length, 1);
      assert.equal(keys[0].extractable, false);
      assert.equal(keys[0].algorithm.name, 'AES-GCM');
    }
    assert.notEqual(one.key, two.key);
    assert.notDeepEqual(one.iv, two.iv);   // the bytes, not the two objects
    await dropSecret('pair-1');
    assert.equal(await openSecret('pair-1'), null);
    assert.equal(rows.size, 1);
    assert.deepEqual(await openSecret('pair-2'), given);
  });
});

test('past its time a kept secret is deleted', async () => {
  const fake = memoryIdb(), rows = fake.db('ds-pair'), secret = bytes(32);
  await withIdb(fake, async () => {
    await keepSecret('a', secret, 5000, 'device');
    assert.deepEqual(await openSecret('a', 5000), secret);
    assert.equal(await openSecret('a', 5001), null);
    assert.equal(rows.size, 0);
    await keepSecret('b', secret, Date.now() - 1000, 'device');
    assert.equal(await openSecret('b'), null);   // now defaults to the clock
    assert.equal(rows.size, 0);
  });
});

test('a changed until or id at rest does not open', async () => {
  const fake = memoryIdb(), rows = fake.db('ds-pair');
  await withIdb(fake, async () => {
    await keepSecret('a', bytes(32), 5000, 'device');
    const [name, entry] = [...rows][0];
    rows.set(name, { ...entry, until: 999999 });
    assert.equal(await openSecret('a', 100), null);
    rows.set(name.replace(/a$/, 'b'), entry);
    assert.equal(await openSecret('b', 100), null);
    rows.set(name, entry);
    assert.ok(await openSecret('a', 100));
  });
});

test('keepSecret refuses what it cannot keep', async () => {
  const fake = memoryIdb();
  await withIdb(fake, async () => {
    for (const [id, secret, until] of [['', bytes(32), 1], [undefined, bytes(32), 1], ['a', bytes(31), 1], ['a', b64(bytes(32)), 1], ['a', bytes(32), -1], ['a', bytes(32), undefined], ['a', bytes(32), 1.5]]) {
      await assert.rejects(keepSecret(id, secret, until, 'device'), bad);
    }
    for (const kind of [undefined, null, '', 'other', 5, ['device']]) await assert.rejects(keepSecret('a', bytes(32), 1, kind), bad, String(kind));   // one kind gives the Secret Key, so none is the default
    assert.equal(fake.db('ds-pair').size, 0);
  });
  assert.equal(globalThis.indexedDB, undefined);
  await assert.rejects(keepSecret('a', bytes(32), 1, 'device'), refused('no_device_store'));
  assert.equal(await openSecret('a'), null);
  await dropSecret('a');
});

// A browser reports a failed request to the transaction first, when tx.error is still null, and then aborts it with the error.
const failingIdb = error => {
  const db = { close() {}, transaction: () => { const tx = { error: null, objectStore: () => ({ put: () => ({}), get: () => ({}), delete: () => ({}) }) }; setTimeout(() => { tx.onerror?.(); tx.error = error; tx.onabort?.(); }); return tx; } };
  return { indexedDB: { open: () => { const o = { result: db }; setTimeout(() => o.onsuccess()); return o; } } };
};
test('a failed IndexedDB request gives its error, and keepSecret says no_device_store', async () => {
  const full = new Error('the quota is used up');
  await withIdb(failingIdb(full), async () => {
    await assert.rejects(openSecret('a'), e => e === full);
    await assert.rejects(dropSecret('a'), e => e === full);
    await assert.rejects(keepSecret('a', bytes(32), 1, 'device'), refused('no_device_store'));
  });
  // The browser blocks site data: open fails, or throws at once.
  const blocked = { indexedDB: { open: () => { const o = { error: new Error('blocked') }; setTimeout(() => o.onerror()); return o; } } }, thrown = { indexedDB: { open: () => { throw new Error('blocked'); } } };
  for (const fake of [blocked, thrown]) await withIdb(fake, () => assert.rejects(keepSecret('a', bytes(32), 1, 'device'), refused('no_device_store')));
});

test('a sweep deletes every secret that is past its time, and no other', async () => {
  const fake = memoryIdb(), rows = fake.db('ds-pair');
  await withIdb(fake, async () => {
    for (const [id, until] of [['a', 4999], ['b', 5000], ['c', 1], ['d', 9000]]) await keepSecret(id, bytes(32), until, 'device');
    rows.set('e', { ...rows.get('d'), until: undefined });   // an entry with no time would stay for ever
    await P.sweepSecrets(5000);
    assert.deepEqual([...rows.keys()], ['b', 'd']);
    assert.ok(await openSecret('d', 5000));
    await P.sweepSecrets();   // now defaults to the clock
    assert.equal(rows.size, 0);
  });
  await P.sweepSecrets();   // no IndexedDB: nothing to delete
});

test('every code pairing.js raises is in UNLOCK_ERRORS', () => {
  const src = readFileSync(new URL('../pairing.js', import.meta.url), 'utf8');
  const raised = [...src.matchAll(/\brefuse\(\d{3}, '([a-z_]+)'/g)].map(m => m[1]);
  assert.ok(raised.length >= 3, `the scan found ${raised.length} refusal sites`);
  assert.deepEqual(raised.filter(c => !UNLOCK_ERRORS.includes(c)), []);
});

// --- A device joins by QR, against a real daemon. `one` is the phone that is in, with Store `a`. `two` is the new phone, with Store `b`. Each has
// its own IndexedDB and Web Storage. ---
const { setUp, unlock, held, rekey, __test } = U;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN, realFetch = globalThis.fetch;
const COLLECTIONS = { weeks: { clear: ['monday'] } }, PASSWORD = 'correct horse battery staple', NEW = 'a brand new password 2026', MINUTE = 60 * 1000;
const unique = () => Math.random().toString(36).slice(2, 12);
async function api(method, path, body, headers = {}) {
  const r = await realFetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json', ...headers }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
const KEYRING = { key: '{kind}/{who}/{what}', clear: ['pub', 'epk'] };
const init = async (app, docs) => { const ns = `conf/${app}/i-${unique()}`; await api('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { docs } }); return ns; };
const fresh = () => init(`app-${unique()}`, { weeks: { key: 'weeks/{id}', clear: ['monday'] }, meals: { key: 'meals/{id}' }, keyring: KEYRING });
async function tab(ns) {
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  const idb = globalThis.indexedDB;   // the adapter would keep its own key there
  delete globalThis.indexedDB;
  try { return await Store.connect(g.connection_string); } finally { if (idb) globalThis.indexedDB = idb; }
}
const setUp2 = async (store, opts = {}) => { __test.format = 2; try { return await setUp(store, { collections: COLLECTIONS, password: PASSWORD, ...opts }); } finally { __test.format = 1; } };
const shelf = () => { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k), key: i => [...m.keys()][i] ?? null, get length() { return m.size; }, all: () => [...m.entries()] }; };
const phone = () => ({ idb: memoryIdb(), web: shelf() });
const on = (p, fn) => withIdb(p.idb, async () => { globalThis.localStorage = p.web; try { return await fn(); } finally { delete globalThis.localStorage; } });
const intercepting = async (answer, fn) => { globalThis.fetch = async (url, opts = {}) => (await answer(String(url), opts)) ?? realFetch(url, opts); try { return await fn(); } finally { globalThis.fetch = realFetch; } };
const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
const isGet = opts => !opts.method || opts.method === 'GET', at = part => (url, opts, method) => (opts.method ?? 'GET') === method && url.includes(`/docs/keyring/${part}/`);
const isRequest = at('pair'), isAnswer = at('pairok'), isPerson = at('person'), isRing = at('ring'), isSeal = at('seal');
const later = async (ms, fn) => { const saved = __test.now; __test.now = () => Date.now() + ms; try { return await fn(); } finally { __test.now = saved; } };
const keyring = async ns => Object.fromEntries((await api('GET', `/ns/${ns}/docs/keyring`)).items.map(i => [i.key, i.version]));
const docAt = (ns, key) => api('GET', `/ns/${ns}/docs/keyring/${key}`), putAt = (ns, key, body, version = 0) => api('PUT', `/ns/${ns}/docs/keyring/${key}`, body, { 'If-Version': String(version) });
const code = c => e => { assert.equal(e.code, c, e.stack); assert.ok(Number.isInteger(e.status)); assert.equal(typeof e.hint, 'string'); return true; };
const isPairing = key => /^pair(ok)?\//.test(key);
const devkeyOf = p => [...p.idb.rows.values()].find(e => e.kind === 'devkey');
const secretsOf = p => p.idb.db('ds-pair').size, stateOf = p => [...p.idb.rows].filter(([k]) => k.startsWith('pairing|')).map(([, v]) => v);
const passwordOnly = (password = PASSWORD) => ({ askSecret: async ({ reason }) => { assert.equal(reason, 'approved', 'asked for the Secret Key too'); return { password }; } });
const typed = (kit, password = PASSWORD) => ({ askSecret: async () => ({ account: kit.account, password, secretKey: kit.secretKey }) });

// An account on phone one, a link that it shows, and a new phone that has done nothing yet.
async function shown(opts = {}) {
  const ns = await fresh(), one = phone(), two = phone(), a = await tab(ns), b = await tab(ns);
  const { account, kit } = await on(one, () => setUp2(a, opts));
  await on(one, () => a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'marker-soup' }));
  return { ns, one, two, a, b, account, kit, ...await on(one, () => U.startPairing(a, { appUrl: APP, invite: 'inv-1', kind: 'device' })) };
}
const ask = (x, link = x.link, more = {}) => on(x.two, () => U.joinPairing(x.b, link, { label: 'Pixel 9', ...more }));
async function asked(opts) { const x = await shown(opts); return { ...x, ...await ask(x) }; }
const pending = x => on(x.one, () => U.pendingPairings(x.a));
const approve = async (x, more = {}) => { const p = (await pending(x)).find(r => r.id === x.id); assert.ok(p, 'the request is listed'); return on(x.one, () => U.approvePairing(x.a, x.id, { code: p.code, version: p.version, ...more })); };
async function approved(opts) { const x = await asked(opts); await approve(x); return x; }
const finish = (x, more = {}, store = x.b) => on(x.two, () => U.finishPairing(store, { password: PASSWORD, collections: COLLECTIONS, ...more }));
const dinnerOf = async (p, s) => (await on(p, () => s.docs('weeks').get('weeks/m1'))).data().dinner;
// What a finished pairing leaves: a new tab of the new phone asks only for the password, and no secret, state or document of the pairing is left.
async function settled(x) {
  const c = await tab(x.ns);
  assert.deepEqual(await on(x.two, () => unlock(c, { collections: COLLECTIONS, ui: passwordOnly() })), { account: x.account, method: 'approved' });
  assert.equal(await dinnerOf(x.two, c), 'marker-soup');
  assert.deepEqual(Object.keys(await keyring(x.ns)).filter(isPairing), []);
  assert.deepEqual([secretsOf(x.one), secretsOf(x.two), stateOf(x.two).length], [0, 0, 0]);
}

// The two documents made by hand, so that their form is pinned and a bad one can be made.
const EC = { name: 'ECDH', namedCurve: 'P-256' }, pairOfKeys = () => crypto.subtle.generateKey(EC, true, ['deriveBits']);
const pubText = async key => b64(await crypto.subtle.exportKey('raw', key)), pubOf = text => crypto.subtle.importKey('raw', Buffer.from(text, 'base64'), EC, true, []);
const ecdh = (privateKey, publicKey) => crypto.subtle.deriveBits({ name: 'ECDH', public: publicKey }, privateKey, 256);
const mixSeal = async (bits, s, names, account, clear) => ({ key: await mixedKey(bits, s, names, 'seal'), kid: 'mix', vault: account, clear, writer: account });
const secretIn = x => readLink(x.link, 0).secret;
async function makeRequest(x, data = {}, { names = {}, id = x.id, s = secretIn(x), version = 0 } = {}) {
  const eph = await pairOfKeys(), theirs = await pairOfKeys(), epk = await pubText(eph.publicKey), account = x.account, to = held(x.a).publicKey, key = `pair/${account}/${id}`;
  const seal = await mixSeal(await ecdh(eph.privateKey, to), s, { purpose: 'pair-request', account, collection: '_pair', kid: id, from: epk, to: await pubText(to), ...names }, account, ['epk']);
  const body = { v: 1, kind: 'device', device: b64url(bytes(16)), pub: await pubText(theirs.publicKey), label: 'by hand', at: Date.now(), ...data, epk };
  await putAt(x.ns, key, await sealBody(seal, 'keyring', key, version + 1, [], body), version);
  return { ...theirs, body };
}
async function makeAnswer(x, { names = {}, s = secretIn(x), data = {}, privateKey = held(x.a).privateKey, publicKey } = {}) {
  const phonePub = devkeyOf(x.two).pub, key = `pairok/${x.account}/${x.id}`, account = x.account;
  const seal = await mixSeal(await ecdh(privateKey, publicKey ?? await pubOf(phonePub)), s, { purpose: 'pair-answer', account, collection: '_pair', kid: x.id, from: await pubText(held(x.a).publicKey), to: phonePub, ...names }, account, []);
  return { key, body: await sealBody(seal, 'keyring', key, 1, [], { v: 1, kind: 'device', sk: x.kit.secretKey, request: 1, ring: 1, ...data }) };
}

test('a device pairs, types only the password, and later unlocks the same way', async () => {
  const x = await shown();
  assert.match(x.id, /^[A-Za-z0-9_-]{22}$/);
  assert.ok(Math.abs(x.until - Date.now() - 15 * MINUTE) < 10000);
  const { secret: s, ...link } = readLink(x.link);
  assert.deepEqual(link, { invite: 'inv-1', host: BASE.replace('http://', ''), account: x.account, fingerprint: link.fingerprint, kind: 'device', floors: { person: 1, ring: (await docAt(x.ns, `ring/${x.account}/${held(x.a).v2.gen}`)).version }, id: x.id, until: x.until });
  assert.equal((await on(x.one, () => U.pendingPairings(x.a))).length, 0);
  const got = await ask(x), own = devkeyOf(x.two);
  assert.deepEqual(got, { id: x.id, code: await pairCode(own.pub) });
  assert.notEqual(own.id, x.id, 'the device id is not the pairing id');
  assert.deepEqual(await pending(x), [{ id: x.id, kind: 'device', label: 'Pixel 9', code: got.code, version: 1 }]);
  assert.deepEqual(await approve(x), { code: got.code });
  assert.deepEqual(await pending(x), [], 'an approved request is not listed again');
  assert.equal(secretsOf(x.one), 0, 'the phone that shows drops the secret with the answer');
  // The form of both documents.
  const mainPub = await pubText(held(x.a).publicKey), request = await docAt(x.ns, `pair/${x.account}/${x.id}`), answer = await docAt(x.ns, `pairok/${x.account}/${x.id}`);
  assert.deepEqual([Object.keys(request.body.clear), Object.keys(answer.body.clear), request.body.sealed.kid, answer.body.sealed.kid], [['epk'], [], 'mix', 'mix']);
  const names = { account: x.account, collection: '_pair', kid: x.id }, { epk } = request.body.clear;
  const asks = await openBody(await mixSeal(await ecdh(held(x.a).privateKey, await pubOf(epk)), s, { ...names, purpose: 'pair-request', from: epk, to: mainPub }, x.account, ['epk']), 'keyring', `pair/${x.account}/${x.id}`, 1, request.body);
  assert.deepEqual({ ...asks, at: 0 }, { v: 1, kind: 'device', device: own.id, pub: own.pub, label: 'Pixel 9', at: 0, epk });
  const says = await openBody(await mixSeal(await ecdh(own.privateKey, held(x.a).publicKey), s, { ...names, purpose: 'pair-answer', from: mainPub, to: own.pub }, x.account, []), 'keyring', `pairok/${x.account}/${x.id}`, 1, answer.body);
  assert.deepEqual(says, { v: 1, kind: 'device', sk: x.kit.secretKey, request: 1, ring: (await docAt(x.ns, `ring/${x.account}/${held(x.a).v2.gen}`)).version });
  assert.deepEqual(await finish(x), { account: x.account, method: 'approved' });
  assert.equal(await dinnerOf(x.two, x.b), 'marker-soup');
  await settled(x);
  const list = await on(x.two, () => U.devices(x.b));
  assert.deepEqual(list.filter(d => d.id === own.id).map(d => [d.label, d.approved, d.current]), [['Pixel 9', true, true]]);
  assert.ok(!Object.keys(await keyring(x.ns)).some(k => /^(device|wrap)\//.test(k)), 'nothing under P-256 alone');
  await on(x.one, () => U.removeDevice(x.a, own.id));
  assert.ok(!(await on(x.one, () => U.devices(x.a))).some(d => d.id === own.id));
});

test('the store\'s rows plus both private keys do not open the request or the answer', async () => {
  const x = await approved(), s = secretIn(x), main = held(x.a), own = devkeyOf(x.two), mainPub = await pubText(main.publicKey);
  const request = await docAt(x.ns, `pair/${x.account}/${x.id}`), answer = await docAt(x.ns, `pairok/${x.account}/${x.id}`), { epk } = request.body.clear;
  const secrets = [await ecdh(main.privateKey, await pubOf(epk)), await ecdh(own.privateKey, await pubOf(epk)), await ecdh(main.privateKey, await pubOf(own.pub))];
  const opened = async psk => {
    const out = [];
    for (const [purpose, doc, key, froms, tos, clear] of [['pair-request', request, 'pair', [epk], [mainPub], ['epk']], ['pair-answer', answer, 'pairok', [mainPub], [own.pub], []]])
      for (const bits of secrets) for (const from of froms) for (const to of tos)
        try { await openBody(await mixSeal(bits, psk, { purpose, account: x.account, collection: '_pair', kid: x.id, from, to }, x.account, clear), 'keyring', `${key}/${x.account}/${x.id}`, 1, doc.body); out.push(purpose); } catch (e) { assert.equal(e.code, 'seal_failed'); }
    return out;
  };
  assert.deepEqual(await opened(s), ['pair-request', 'pair-answer'], 'with the secret both open, so the probe is right');
  for (const guess of [new Uint8Array(32), ...secrets.map(v => new Uint8Array(v))]) assert.deepEqual(await opened(guess), []);
  // Nor does the older derivation, under P-256 alone.
  const info = kid => U.unwrapCollectionKey(main.privateKey, x.account, '_pair', kid, epk);
  await assert.rejects(openBody({ key: await info(x.id), kid: 'mix', vault: x.account, clear: ['epk'], writer: x.account }, 'keyring', `pair/${x.account}/${x.id}`, 1, request.body), code('seal_failed'));
});

test('a request made without the secret is not listed', async () => {
  const x = await shown();
  await makeRequest(x, {}, { s: bytes(32) });
  assert.deepEqual(await pending(x), []);
  await assert.rejects(on(x.one, () => U.approvePairing(x.a, x.id, { code: 'DSD-0000-0000-0000', version: 1 })), code('no_request'));
  assert.ok(!Object.keys(await keyring(x.ns)).some(k => k.startsWith('pairok/')));
});

test('a malformed request beside a good one does not stop the list', async () => {
  const x = await shown(), more = [];
  const next = async () => { const made = await on(x.one, () => U.startPairing(x.a, { appUrl: APP, invite: '', kind: 'device' })); return { ...x, ...made }; };
  const compressed = Buffer.from(await pubText((await pairOfKeys()).publicKey), 'base64');
  const spaced = await pubText((await pairOfKeys()).publicKey);
  for (const bad of [{ v: 2 }, { kind: 'member' }, { kind: undefined }, { device: 'short' }, { device: 7 }, { pub: 'AAAA' }, { pub: undefined }, { pub: b64(Buffer.concat([Buffer.from([2]), compressed.subarray(1, 33)])) }, { pub: `${spaced.slice(0, 8)} ${spaced.slice(8)}` }, { label: 5 }, { at: 'now' }]) { const y = await next(); await makeRequest(y, bad); more.push(y.id); }
  const junk = { meta: { ver: 1, parents: [] }, sealed: { v: 1, alg: 'A256GCM', kid: 'mix', iv: 'AAAA', ct: 'AAAA' } };
  for (const clear of [{ epk: 'AAAA' }, {}, { epk: '%' }]) await putAt(x.ns, `pair/${x.account}/${(await next()).id}`, { clear, ...junk });
  await putAt(x.ns, `pair/${x.account}/${b64url(bytes(16))}`, { clear: {}, ...junk });   // no secret here for this one
  await makeRequest(x);
  assert.deepEqual((await pending(x)).map(p => [p.id, p.label]), [[x.id, 'by hand']]);
  for (const id of more) await assert.rejects(on(x.one, () => U.approvePairing(x.a, id, { code: 'DSD-0000-0000-0000', version: 1 })), code('no_request'));
});

test('a request opens only under its own names', async () => {
  const x = await shown(), other = await pubText((await pairOfKeys()).publicKey);
  let version = 0;
  for (const names of [{ kid: b64url(bytes(16)) }, { account: U.newAccountId() }, { purpose: 'pair-answer' }, { collection: '' }, { from: other }, { to: other }]) {
    await makeRequest(x, {}, { names, version: version++ });
    assert.deepEqual(await pending(x), [], JSON.stringify(names));
  }
  await makeRequest(x, {}, { version });
  assert.equal((await pending(x)).length, 1, 'the same by hand, with the right names');
  // The store moves the whole document to the id of another pairing of the same account.
  const y = await on(x.one, () => U.startPairing(x.a, { appUrl: APP, invite: '', kind: 'device' }));
  await makeRequest({ ...x, id: y.id }, {}, { s: readLink(y.link).secret, names: { kid: x.id } });
  assert.deepEqual((await pending(x)).map(p => p.id), [x.id]);
});

test('an answer opens only from the main key, with the secret, and under its own names', async () => {
  const x = await asked(), other = await pairOfKeys(), otherPub = await pubText(other.publicKey), phonePub = await pubOf(devkeyOf(x.two).pub);
  const bad = {
    'another id': { names: { kid: b64url(bytes(16)) } }, 'another account': { names: { account: U.newAccountId() } }, 'another purpose': { names: { purpose: 'pair-request' } }, 'another collection': { names: { collection: '' } },
    'another from': { names: { from: otherPub } }, 'another to': { names: { to: otherPub } }, 'no secret': { s: bytes(32) },
    // Somebody with the secret, the store and every public key, but not the main key.
    'a forged key': { privateKey: other.privateKey }, 'a forged key that says so': { privateKey: other.privateKey, names: { from: otherPub } }, 'the public keys mixed': { privateKey: other.privateKey, publicKey: held(x.a).publicKey, names: { to: await pubText(held(x.a).publicKey) } },
    'another request': { data: { request: 2 } }, 'another kind': { data: { kind: 'member' } }, 'another v': { data: { v: 2 } }, 'no Secret Key': { data: { sk: 'DS1-x' } }, 'a Secret Key that is no text': { data: { sk: 5 } },
    'no ring version': { data: { ring: undefined } }, 'ring version 0': { data: { ring: 0 } }, 'half a ring version': { data: { ring: 1.5 } }, 'a ring version as text': { data: { ring: '1' } },
  };
  const serving = (made, fn) => intercepting((url, opts) => isAnswer(url, opts, 'GET') ? reply(200, { key: made.key, version: 1, body: made.body }) : undefined, fn), before = await keyring(x.ns);
  for (const [why, how] of Object.entries(bad)) {
    const made = await makeAnswer(x, { publicKey: phonePub, ...how });
    await serving(made, () => assert.rejects(finish(x), code('seal_failed'), why));
    assert.equal(held(x.b), null, why);
  }
  // A forged account key: the store serves its own `pub`, and an answer that is right for it.
  const person = await docAt(x.ns, `person/${x.account}/self`), theirs = await makeAnswer(x, { privateKey: other.privateKey, publicKey: phonePub, names: { from: otherPub } });
  await intercepting((url, opts) => isPerson(url, opts, 'GET') ? reply(200, { ...person, body: { ...person.body, clear: { pub: otherPub } } }) : isAnswer(url, opts, 'GET') ? reply(200, { version: 1, body: theirs.body }) : undefined, () => assert.rejects(finish(x), code('pub_mismatch')));
  assert.deepEqual(await keyring(x.ns), before, 'nothing was written');
  await approve(x);   // the ring must list the device, whoever made the answer
  await serving(await makeAnswer(x), () => finish(x));   // the same by hand, from the main key
  assert.equal(await dinnerOf(x.two, x.b), 'marker-soup');
});

test('a changed request is refused at approval', async () => {
  const x = await asked(), [seen] = await pending(x), go = over => on(x.one, () => U.approvePairing(x.a, x.id, { code: seen.code, version: seen.version, ...over }));
  const ring = async () => (await docAt(x.ns, `ring/${x.account}/${held(x.a).v2.gen}`)).version, before = await ring();
  for (const over of [{ code: undefined }, { version: undefined }, { version: '1' }]) await assert.rejects(go(over), code('bad_input'));
  await assert.rejects(go({ code: 'DSD-0000-0000-0000' }), code('conflict'));
  await assert.rejects(go({ version: 2 }), code('conflict'));
  // Rewritten by somebody with the secret, after the first read and before the writes.
  let reads = 0;
  await intercepting(async (url, opts) => { if (isRequest(url, opts, 'GET') && !url.includes('?') && ++reads === 2) await makeRequest(x, {}, { version: 1 }); }, () => assert.rejects(go(), code('conflict')));
  assert.equal(reads, 2);
  await assert.rejects(go(), code('conflict'));   // and before the first read
  const [now] = await pending(x);
  assert.equal(now.version, 2);
  assert.notEqual(now.code, seen.code);
  await assert.rejects(go({ version: 2 }), code('conflict'), 'the code of the other request');
  assert.equal(await ring(), before, 'no device record');
  assert.ok(!Object.keys(await keyring(x.ns)).some(k => k.startsWith('pairok/')));
});

test('a link used twice, or late, is pair_expired and writes nothing', async () => {
  const x = await asked(), three = phone(), c = await tab(x.ns), before = await keyring(x.ns), snapshot = p => JSON.stringify([[...p.idb.rows], secretsOf(p), p.web.all()]);
  const join = (p, link = x.link) => on(p, () => U.joinPairing(c, link, { label: 'C' }));
  await assert.rejects(join(three), code('pair_expired'));
  assert.equal(snapshot(three), JSON.stringify([[], 0, []]), 'nothing is kept on the second phone');
  await approve(x);
  await finish(x);
  await assert.rejects(join(three), code('pair_expired'));   // after it was used, with the request deleted
  assert.equal(snapshot(three), JSON.stringify([[], 0, []]));
  await assert.rejects(ask(x), code('pair_expired'));   // also on the phone that used it
  const y = await on(x.one, () => U.startPairing(x.a, { appUrl: APP, invite: 'i', kind: 'device' })), rest = Object.keys(before).filter(isPairing);
  await later(15 * MINUTE + 1000, () => assert.rejects(join(three, y.link), code('pair_expired')));
  assert.equal(snapshot(three), JSON.stringify([[], 0, []]));
  assert.ok(rest.length === 1 && !Object.keys(await keyring(x.ns)).some(isPairing));
});

test('a link that was used leaves another pairing and device key of the phone as they were', async () => {
  const x = await asked(), used = await shown(), rows = x.two.idb.rows;
  // The phone waits for account x, and scans a link of another store space that somebody used already.
  await on(phone(), async () => U.joinPairing(await tab(used.ns), used.link, { label: 'D' }));
  const before = [...rows];
  await assert.rejects(on(x.two, () => U.joinPairing(used.b, used.link, {})), code('pair_expired'));
  assert.deepEqual([...rows], before);
  const again = await on(x.one, () => U.startPairing(x.a, { appUrl: APP, invite: 'i', kind: 'device' }));
  const three = await on(phone(), async () => { const c = await tab(x.ns); return U.joinPairing(c, again.link, {}); });
  assert.equal(three.id, again.id);
  await assert.rejects(ask(x, again.link), code('pair_expired'));
  assert.deepEqual([...rows], before);
  await approve(x);
  await finish(x);
  // A newer link takes the place of one that was not finished, and drops its secret.
  const y = await asked(), next = await on(y.one, () => U.startPairing(y.a, { appUrl: APP, invite: 'i', kind: 'device' }));
  assert.equal((await ask(y, next.link)).id, next.id);
  assert.equal(secretsOf(y.two), 1);
  assert.equal(stateOf(y.two)[0].id, next.id);
});

test('after the first unlock the request and the answer are gone, and the secret is gone from IndexedDB on both sides', async () => {
  const x = await asked();
  assert.deepEqual([secretsOf(x.one), secretsOf(x.two)], [1, 1]);
  await approve(x);
  assert.deepEqual(Object.keys(await keyring(x.ns)).filter(isPairing).sort(), [`pair/${x.account}/${x.id}`, `pairok/${x.account}/${x.id}`]);
  await finish(x);
  await settled(x);
  assert.equal(__test.finishing instanceof Promise, true);
});

test('the link\'s floors make an older ring rollback on a new device', async () => {
  const x = await shown(), at = `ring/${x.account}/${held(x.a).v2.gen}`, old = await docAt(x.ns, at), oldPerson = await docAt(x.ns, `person/${x.account}/self`);
  await on(x.one, () => U.rotate(x.a, 'weeks'));
  await on(x.one, () => U.changePassword(x.a, { oldPassword: PASSWORD, password: NEW, secretKey: x.kit.secretKey }));
  const y = { ...x, ...await on(x.one, () => U.startPairing(x.a, { appUrl: APP, invite: 'i', kind: 'device' })) };
  assert.ok(readLink(y.link).floors.ring > old.version && readLink(y.link).floors.person === 2);
  await ask(y);
  await approve(y);
  const serve = (is, doc) => intercepting((url, opts) => is(url, opts, 'GET') ? reply(200, doc) : undefined, () => assert.rejects(finish(y, { password: NEW }), code('rollback')));
  await serve(isRing, old);
  await serve(isPerson, oldPerson);
  assert.equal(held(y.b), null);
  await finish(y, { password: NEW });
});

test('a link with too high floors is refused, and leaves no permanent floor', async () => {
  for (const [name, high] of [['person', { person: 99, ring: 1 }], ['ring', { person: 1, ring: 99 }]]) {
    const x = await shown(), bad = makeLink(APP, { ...readLink(x.link), floors: high });
    await ask(x, bad);
    await approve(x);
    await assert.rejects(finish(x), code('rollback'), name);
    assert.equal(held(x.b), null);
    assert.ok(x.two.web.all().every(([, v]) => Number(v) < 99), name);
    await on(x.two, () => unlock(x.b, { collections: COLLECTIONS, ui: typed(x.kit) }));
  }
});

test('the secret is in no request and in no Web Storage', async () => {
  const sent = [], said_ = [], x = await intercepting((url, opts) => { sent.push([url, JSON.stringify(opts.headers ?? {}), String(opts.body ?? '')].join('\n')); }, async () => {
    const y = await asked();
    for (const fail of [() => on(y.one, () => U.approvePairing(y.a, y.id, { code: 'x', version: 9 })), () => finish(y), () => on(phone(), async () => U.joinPairing(await tab(y.ns), y.link, {}))]) await assert.rejects(fail(), e => said_.push(said(e)) > 0);
    await approve(y);
    await assert.rejects(finish(y, { password: 'wrong' }), e => said_.push(said(e)) > 0);
    await finish(y);
    return y;
  });
  assert.ok(sent.length > 10 && said_.length === 4);
  const s = secretIn(x), texts = [...sent, ...said_, ...[x.one, x.two].flatMap(p => p.web.all().map(e => e.join('=')))], payload = x.link.split('#ds-pair.')[1];
  for (const form of [b64(s), b64url(s), Buffer.from(s).toString('hex'), payload, x.kit.secretKey, x.code]) assert.ok(texts.every(t => !t.includes(form)), 'a secret or a code leaves the phone in the clear');
  // Two kinds of entry are the adapter's own, from before pairing: its random name for this browser, and its sealed copy of the app's document.
  for (const p of [x.one, x.two]) for (const [k, v] of p.web.all()) if (!k.startsWith('ds-writer:') && k !== `ds:${x.ns}:weeks/weeks/m1`) assert.match(v, /^\d+$/, k);
  // The state of the new phone holds no secret either.
  const y = await asked();
  const [state] = stateOf(y.two);
  assert.deepEqual(Object.keys(state).sort(), ['account', 'device', 'fingerprint', 'floors', 'id', 'kind', 'label', 'request', 'until', 'version']);
  for (const form of [b64(secretIn(y)), b64url(secretIn(y)), y.link]) assert.ok(!JSON.stringify([...y.two.idb.rows]).includes(form));
});

test('the old join calls are use_pairing on v2, and work on v1', async () => {
  const x = await shown(), before = await keyring(x.ns), { fingerprint } = readLink(x.link), any = 'DSJ-0000-0000-0000-0000-0000-0000', empty = phone();
  const calls = { requestDevice: () => U.requestDevice(x.b, { account: x.account, fingerprint }), 'requestDevice, unlocked': () => U.requestDevice(x.a, { account: x.account, fingerprint }), pendingDevices: () => U.pendingDevices(x.a), approveDevice: () => U.approveDevice(x.a, x.id, { code: 'c', version: 1 }),
    joinCode: () => U.joinCode(x.a), grant: () => U.grant(x.a, any, { collections: ['weeks'] }), acceptGrants: () => U.acceptGrants(x.a, { from: any }) };
  for (const [name, call] of Object.entries(calls)) await assert.rejects(on(empty, call), e => code('use_pairing')(e) && e.status === 422, name);
  // A rekey changes the account's key, so an old invite has another fingerprint: that is no sign of a hostile store.
  await assert.rejects(on(empty, () => U.requestDevice(x.b, { account: x.account, fingerprint: any })), code('use_pairing'));
  assert.deepEqual(await keyring(x.ns), before);
  assert.equal(empty.idb.rows.size, 0);
  // An account that a rekey brought to v2, and whose old Secret Key copy is still there: the locked phone takes it for v1.
  await putAt(x.ns, `wrap/${x.account}/_sk.k1`, { clear: { epk: 'AAAA' }, meta: { ver: 1, parents: [] }, sealed: { v: 1, alg: 'A256GCM', kid: 'ecdh', iv: 'AAAA', ct: 'AAAA' } });
  const left = await keyring(x.ns);
  await assert.rejects(on(empty, () => U.requestDevice(x.b, { account: x.account, fingerprint: any })), code('use_pairing'));
  assert.deepEqual(await keyring(x.ns), left);
  assert.equal(empty.idb.rows.size, 0);
  const ns = await fresh(), a = await tab(ns), b = await tab(ns), { account, kit } = await setUp(a, { collections: COLLECTIONS, password: PASSWORD });
  await assert.rejects(on(phone(), () => U.requestDevice(b, { account, fingerprint: any })), code('pub_mismatch'));
  const { id } = await on(empty, async () => U.requestDevice(b, { account, fingerprint: await U.joinCode(a) })), [p] = await U.pendingDevices(a);
  await U.approveDevice(a, id, p);
  assert.equal((await on(empty, () => unlock(b, { collections: COLLECTIONS, ui: { askSecret: async () => ({ account, password: PASSWORD }) } }))).method, 'approved');
  for (const call of [() => U.startPairing(a, { appUrl: APP, invite: 'i', kind: 'device' }), () => U.pendingPairings(a), () => U.approvePairing(a, id, { code: 'c', version: 1 })]) await assert.rejects(on(phone(), call), e => code('bad_input')(e) && /requestDevice/.test(e.hint));
  assert.ok(kit);
});

// Web Locks as a browser gives them (Node 18 has none): one turn at a time for each name.
const webLocks = () => { const tails = new Map(); return { request: (name, run) => { const turn = (tails.get(name) ?? Promise.resolve()).then(() => run({ name })); tails.set(name, turn.catch(() => {})); return turn; } }; };
const withLocks = async (locks, fn) => {
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { locks } });
  try { return await fn(); } finally { saved ? Object.defineProperty(globalThis, 'navigator', saved) : delete globalThis.navigator; }
};
// A browser frees the locks of a page that goes away. So a page that is cut has a lock of its own, and never one that a later page waits for.
const cut = (n, p, fn) => withLocks({ request: async (name, run) => run() }, () => cutPage(n, p, fn));

// A page that goes away: after its n-th write (to the store, or to IndexedDB) lands, it gets no reply, and does nothing more. True if there was an n-th write.
async function cutPage(n, p, fn) {
  let count = 0, dead = false, die;
  const never = new Promise(() => {}), died = new Promise(done => { die = () => { dead = true; done('cut'); }; }), open = p.idb.indexedDB.open;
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
  const saved = globalThis.fetch;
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
  } finally { dead = true; globalThis.fetch = saved; p.idb.indexedDB.open = open; }
}

test('a stop after each write of approvePairing, then a second try, ends in a working device', async () => {
  let n = 1;
  for (; ; n++) {
    const x = await asked(), [seen] = await pending(x), a2 = await tab(x.ns), go = s => U.approvePairing(s, x.id, { code: seen.code, version: seen.version });
    if (!await cut(n, x.one, () => go(x.a))) break;
    await on(x.one, () => unlock(a2, { collections: COLLECTIONS, ui: passwordOnly() }));   // the page loads again
    try { assert.deepEqual(await on(x.one, () => go(a2)), { code: x.code }); } catch (e) { assert.ok(secretsOf(x.one) === 0 && e.code === 'pair_expired', `${n}: ${e.stack}`); }   // it was done, to the last write
    assert.equal(secretsOf(x.one), 0);
    await finish(x);
    await settled(x);
    assert.equal((await on(x.two, () => U.devices(x.b))).length, 2, 'one record for each phone');
  }
  assert.ok(n > 3, `the ring, the answer and the secret: ${n - 1} writes`);
});

test('a stop after each write of finishPairing, then a second try, ends in a working device', async () => {
  let n = 1;
  for (; ; n++) {
    const x = await approved(), c = await tab(x.ns);
    if (!await cut(n, x.two, () => U.finishPairing(x.b, { password: PASSWORD, collections: COLLECTIONS }))) break;
    try { assert.deepEqual(await finish(x, {}, c), { account: x.account, method: 'approved' }); } catch (e) { assert.ok(stateOf(x.two).length === 0 && e.code === 'no_request', `${n}: ${e.stack}`); }
    await settled(x);
  }
  assert.ok(n > 6, `the seal, its mark, both documents, the secret and the state: ${n - 1} writes`);
});

test('a stop after each write of joinPairing, then the same link again, gives the same request', async () => {
  let n = 1;
  for (; ; n++) {
    const x = await shown(), c = await tab(x.ns);
    if (!await cut(n, x.two, () => U.joinPairing(x.b, x.link, { label: 'Pixel 9' }))) break;
    const got = await on(x.two, () => U.joinPairing(c, x.link, { label: 'Pixel 9' }));
    assert.deepEqual((await pending(x)).map(p => [p.id, p.code]), [[got.id, got.code]]);
    await approve(x);
    await finish(x, {}, c);
    await settled(x);
  }
  assert.ok(n > 3, `${n - 1} writes`);
});

test('the same phone that joins twice, or reloads before it finishes, goes on', async () => {
  const x = await asked(), before = await keyring(x.ns);
  assert.deepEqual(await ask(x), { id: x.id, code: x.code });
  assert.deepEqual(await keyring(x.ns), before, 'the request is not written again');
  await approve(x);
  assert.deepEqual(await ask(x), { id: x.id, code: x.code });
  assert.deepEqual(await finish(x, {}, await tab(x.ns)), { account: x.account, method: 'approved' });
  await settled(x);
  // Another request at this id is not this phone's.
  const y = await asked();
  await makeRequest(y, {}, { version: 1 });
  await assert.rejects(ask(y), code('pair_expired'));
});

test('a wrong password is wrong_secret, and the right one then works', async () => {
  const x = await approved(), before = await keyring(x.ns);
  await assert.rejects(finish(x, { password: '  ' }), code('bad_input'));
  await assert.rejects(finish(x, { password: 'wrong horse' }), e => code('wrong_secret')(e) && !/type the password and the Secret Key/.test(e.hint));
  assert.equal(held(x.b), null);
  assert.deepEqual(await keyring(x.ns), before);
  await finish(x);
  await settled(x);
});

test('an approval in the last minute can be used after the link\'s time, and later it is pair_expired', async () => {
  for (const [after, works] of [[29, true], [31, false]]) {
    const x = await asked();
    await later(14.9 * MINUTE, () => approve(x));
    await later(after * MINUTE, async () => {
      if (works) { await finish(x); return settled(x); }
      await assert.rejects(finish(x), code('pair_expired'));
      assert.deepEqual([secretsOf(x.two), stateOf(x.two).length, held(x.b)], [0, 0, null]);
    });
  }
  const x = await asked(), [seen] = await pending(x);
  await later(15.1 * MINUTE, async () => {
    assert.deepEqual(await pending(x), []);
    await assert.rejects(on(x.one, () => U.approvePairing(x.a, x.id, seen)), e => code('pair_expired')(e) && e.status === 410);
  });
  assert.equal(secretsOf(x.one), 0, 'the list sweeps');
  assert.ok(!Object.keys(await keyring(x.ns)).some(k => k.startsWith('pairok/')));
});

test('a rekey between the link and the finish is refused, and nothing is half written', async () => {
  const replace = x => on(x.one, async () => { const out = await rekey(x.a, { password: PASSWORD, newPassword: NEW, confirmKit: async () => true }); await __test.finishing; assert.equal(out.inForce, 'new'); });
  const same = async (x, fn) => { const before = [await keyring(x.ns), JSON.stringify([...x.two.idb.rows])]; await fn(); assert.deepEqual([await keyring(x.ns), JSON.stringify([...x.two.idb.rows])], before); assert.equal(held(x.b), null); };
  const x = await shown();
  await replace(x);
  await same(x, () => assert.rejects(ask(x), code('pub_mismatch')));
  assert.equal(secretsOf(x.two), 0);
  const y = await asked(), [seen] = await pending(y);
  await replace(y);
  await same(y, async () => {
    assert.deepEqual(await pending(y), []);
    await assert.rejects(on(y.one, () => U.approvePairing(y.a, y.id, seen)), code('no_request'));
    await assert.rejects(finish(y), code('pub_mismatch'));
  });
  const z = await approved();
  await replace(z);
  for (const password of [PASSWORD, NEW]) await same(z, () => assert.rejects(finish(z, { password }), code('pub_mismatch')));
  // A new link after the rekey brings the phone in.
  const next = { ...z, ...await on(z.one, () => U.startPairing(z.a, { appUrl: APP, invite: 'i', kind: 'device' })) };
  await ask(next);
  await approve(next);
  await finish(next, { password: NEW });
  assert.equal(await dinnerOf(next.two, next.b), 'marker-soup');
});

test('a tab whose keys were replaced shows no code and approves nothing', async () => {
  const x = await asked(), [seen] = await pending(x), other = await tab(x.ns);
  await on(phone(), async () => { await unlock(other, { collections: COLLECTIONS, ui: typed(x.kit) }); await rekey(other, { password: PASSWORD, newPassword: NEW, confirmKit: async () => { return true; } }); });
  const before = await keyring(x.ns);
  await assert.rejects(on(x.one, () => U.startPairing(x.a, { appUrl: APP, invite: 'i', kind: 'device' })), code('keys_replaced'));
  await assert.rejects(on(x.one, () => U.approvePairing(x.a, x.id, seen)), code('keys_replaced'));
  assert.deepEqual(await keyring(x.ns), before);
  assert.equal(secretsOf(x.one), 1);
  // Here another tab of this device did it, so the mark tells it before anything is read.
  const y = await asked(), tab2 = await tab(y.ns);
  await on(y.one, async () => { await unlock(tab2, { collections: COLLECTIONS, ui: typed(y.kit) }); await rekey(tab2, { password: PASSWORD, newPassword: NEW, confirmKit: async () => true }); await __test.finishing; });
  await assert.rejects(pending(y), code('keys_replaced'));
});

test('a person copy whose private key is not the published one is refused', async () => {
  const x = await approved(), at = `person/${x.account}/self`, doc = await docAt(x.ns, at), before = await keyring(x.ns);
  const seal = { key: await U.deriveUnlockKey(x.account, PASSWORD, x.kit.secretKey), kid: 'pw', vault: x.account, clear: ['pub'], writer: x.account }, was = await openBody(seal, 'keyring', at, doc.version, doc.body);
  const body = await sealBody(seal, 'keyring', at, doc.version, [], { ...was, private: await crypto.subtle.exportKey('jwk', (await pairOfKeys()).privateKey) });
  await intercepting((url, opts) => isPerson(url, opts, 'GET') ? reply(200, { ...doc, body }) : undefined, () => assert.rejects(finish(x), code('pub_mismatch')));
  assert.equal(held(x.b), null);
  assert.deepEqual(await keyring(x.ns), before);
});

test('a password that changes between the approval and the finish is the one to type', async () => {
  const x = await approved();
  await on(x.one, () => U.changePassword(x.a, { oldPassword: PASSWORD, password: NEW, secretKey: x.kit.secretKey }));
  await assert.rejects(finish(x), code('wrong_secret'));
  await finish(x, { password: NEW });
  const c = await tab(x.ns);
  assert.equal((await on(x.two, () => unlock(c, { collections: COLLECTIONS, ui: passwordOnly(NEW) }))).method, 'approved');
});

test('a generation that this device knows as replaced stays refused', async () => {
  const x = await approved(), { gen } = held(x.a).v2;
  const mark = `ds-high:${x.b.base}:${x.b.ns}:keyring/replaced/${x.account}/${gen}`;
  x.two.web.setItem(mark, '1');
  await assert.rejects(finish(x), code('keys_replaced'));
  assert.equal(held(x.b), null);
  assert.equal(x.two.web.getItem(mark), '1');
  assert.ok(!Object.keys(await keyring(x.ns)).includes(`seal/${x.account}/${devkeyOf(x.two).id}`));
});

test('an approval that finds its own answer is done, and another answer is conflict', async () => {
  const x = await asked(), [seen] = await pending(x), go = () => on(x.one, () => U.approvePairing(x.a, x.id, seen));
  await intercepting(async (url, opts) => { if (isAnswer(url, opts, 'PUT')) { await realFetch(url, opts); throw new TypeError('fetch failed'); } }, () => assert.rejects(go()));
  assert.equal(secretsOf(x.one), 1, 'the secret stays until the answer is known to be there');
  assert.deepEqual(await go(), { code: x.code });
  assert.equal(secretsOf(x.one), 0);
  await finish(x);
  for (const how of [{ s: bytes(32) }, { data: { sk: U.makeSecretKey() } }, { data: { request: 2 } }, { data: { kind: 'member' } }]) {
    const y = await asked(), made = await makeAnswer(y, how), [p] = await pending(y);
    await putAt(y.ns, made.key, made.body);
    await assert.rejects(on(y.one, () => U.approvePairing(y.a, y.id, p)), code('conflict'), JSON.stringify(Object.keys(how)));
    assert.equal(secretsOf(y.one), 1);
  }
});

test('a device that the ring lists as joined keeps its record, and one from before a rekey gets a new one', async () => {
  const x = await approved();
  await finish(x);
  const id = devkeyOf(x.two).id, record = async () => (await on(x.one, () => U.devices(x.a))).filter(d => d.id === id), before = await record();
  const again = async (password = PASSWORD) => { const y = { ...x, b: await tab(x.ns), ...await on(x.one, () => U.startPairing(x.a, { appUrl: APP, invite: 'i', kind: 'device' })) }; await on(x.two, () => U.joinPairing(y.b, y.link, { label: 'Renamed' })); await approve(y); const [listed] = await record(); await finish(y, { password }); return listed; };
  await again();
  assert.deepEqual(await record(), before);
  await on(x.one, async () => { await rekey(x.a, { password: PASSWORD, newPassword: NEW, confirmKit: async () => true }); await __test.finishing; });
  assert.equal((await record())[0].joined, false);
  const listed = await again(NEW);
  assert.deepEqual([listed.label, listed.joined], ['Renamed', undefined], 'the approval lists it, before it finishes');
  const [now, ...more] = await record();
  assert.deepEqual([now.label, now.approved, now.joined, more.length], ['Renamed', true, undefined, 0]);
});

test('what startPairing and joinPairing cannot use is refused before anything is kept', async () => {
  const x = await shown(), four = phone(), start = opts => on(x.one, () => U.startPairing(x.a, { appUrl: APP, invite: 'i', kind: 'device', ...opts }));
  for (const opts of [{ kind: 'other' }, { appUrl: 'https://app.example/#x' }, { appUrl: undefined }, { invite: 5 }]) await assert.rejects(start(opts), code('bad_input'));
  assert.equal(secretsOf(x.one), 1);
  await assert.rejects(U.startPairing(x.b, { appUrl: APP, invite: 'i', kind: 'device' }), code('locked'));
  const link = over => makeLink(APP, { ...readLink(x.link), ...over }), before = await keyring(x.ns);
  const join = (l, opts) => on(four, () => U.joinPairing(x.b, l, opts));
  for (const l of ['nothing', link({ host: 'evil.example' }), link({ id: 'a/b' }), link({ account: 'a/b' })]) await assert.rejects(join(l, {}), code('bad_input'));
  await assert.rejects(join(link({ kind: 'member' }), {}), code('locked'));   // a member joins with an account of her own
  await assert.rejects(join(x.link, { label: 5 }), code('bad_input'));
  await assert.rejects(join(link({ account: U.newAccountId() }), {}), code('no_account'));
  await assert.rejects(join(link({ fingerprint: 'DSJ-0000-0000-0000-0000-0000-0000' }), {}), code('pub_mismatch'));
  assert.deepEqual([four.idb.rows.size, secretsOf(four)], [0, 0]);
  assert.deepEqual(await keyring(x.ns), before);
  await assert.rejects(U.joinPairing(x.b, x.link, {}), code('no_device_store'));
  assert.equal(U.readLink, readLink, 'the page reads the host and the invite before it has a Store');
});

test('finishPairing with no pairing is no_request, and before the approval it is no_grant', async () => {
  const x = await shown();
  await assert.rejects(finish(x), code('no_request'));
  await ask(x);
  await assert.rejects(finish(x), code('no_grant'));
  await assert.rejects(finish(x, { accept: ['pin'] }), code('bad_input'));
  // forgetDevice forgets the pairing too
  await on(x.two, () => U.forgetDevice(x.b, { all: true }));
  assert.deepEqual([x.two.idb.rows.size, secretsOf(x.two)], [0, 0]);
  await assert.rejects(finish(x), code('no_request'));
  // a device key that is not the one that asked
  const y = await approved();
  const row = [...y.two.idb.rows].find(([, v]) => v.kind === 'devkey');
  y.two.idb.rows.set(row[0], { ...row[1], id: 'A'.repeat(22) });
  await assert.rejects(finish(y), code('no_request'));
});

test('a delete that fails does not fail the unlock, and a seal that cannot be written leaves the Store locked', async () => {
  const x = await approved(), down = () => reply(503, { error: 'busy' });
  await intercepting((url, opts) => isSeal(url, opts, 'PUT') ? down() : undefined, () => assert.rejects(finish(x), e => e.status === 503));
  assert.equal(held(x.b), null);
  assert.equal(x.b.seals.size, 0);
  await assert.rejects(finish(x, { collections: { ...COLLECTIONS, meals: {} } }), code('no_wrap'));
  assert.deepEqual(await intercepting((url, opts) => opts.method === 'DELETE' ? down() : undefined, () => finish(x)), { account: x.account, method: 'approved' });
  assert.deepEqual([secretsOf(x.two), stateOf(x.two).length], [0, 0]);
  assert.equal((await on(x.two, async () => unlock(await tab(x.ns), { collections: COLLECTIONS, ui: passwordOnly() }))).method, 'approved');
});

test('an app that does not accept the seal finishes, and keeps none', async () => {
  const x = await approved();
  assert.deepEqual(await finish(x, { accept: [] }), { account: x.account, method: 'approved' });
  assert.ok(!Object.keys(await keyring(x.ns)).includes(`seal/${x.account}/${devkeyOf(x.two).id}`));
  assert.deepEqual([secretsOf(x.two), stateOf(x.two).length], [0, 0]);
});

test('each call sweeps old secrets, and a sweep that fails does not fail the call', async () => {
  const x = await shown(), stale = p => on(p, () => keepSecret('stale', bytes(32), 1, 'device')), has = p => p.idb.db('ds-pair').has('stale');
  const steps = [[x.one, () => on(x.one, () => U.startPairing(x.a, { appUrl: APP, invite: 'i', kind: 'device' }))], [x.two, () => ask(x)], [x.one, () => pending(x)], [x.two, async () => { await approve(x); await stale(x.two); await finish(x); }]];
  for (const [p, run] of steps) { await stale(p); await run(); assert.ok(!has(p), run.toString()); }
  // The cursor alone fails.
  const y = await shown(), broken = p => { const open = p.idb.indexedDB.open; p.idb.indexedDB.open = name => { const request = open(name), from = request.result; request.result = { ...from, transaction: (...args) => { const tx = from.transaction(...args), objectStore = tx.objectStore; tx.objectStore = n => ({ ...objectStore(n), openCursor: () => { throw new Error('no cursor'); } }); return tx; } }; return request; }; };
  broken(y.one); broken(y.two);
  await on(y.one, () => U.startPairing(y.a, { appUrl: APP, invite: 'i', kind: 'device' }));
  await ask(y); await approve(y); await finish(y);
  assert.equal(await dinnerOf(y.two, y.b), 'marker-soup');
});

test('shared keys: a device pairs through the keys space', async () => {
  const ksNs = await init('keys', { keyring: KEYRING }), ns = await fresh(), one = phone(), two = phone(), a = await tab(ns), b = await tab(ns), keys = async () => ({ store: await tab(ksNs), slot: 'kitchen' });
  const { account } = await on(one, async () => setUp2(a, { keys: await keys() }));
  await on(one, () => a.docs('weeks').set('weeks/m1', { monday: 'm1', dinner: 'marker-soup' }));
  const x = { ns, one, two, a, b, account, ...await on(one, () => U.startPairing(a, { appUrl: APP, invite: 'i', kind: 'device' })) }, k = await keys();
  await ask(x, x.link, { keys: k });
  assert.ok(`pair/${account}/${x.id}` in await keyring(ksNs));
  await approve(x);
  await finish(x, { keys: k });
  assert.equal(await dinnerOf(two, b), 'marker-soup');
  assert.deepEqual(await keyring(ns), {});
  const c = await tab(ns);
  await on(two, () => unlock(c, { collections: COLLECTIONS, ui: passwordOnly(), keys: k }));
});

// --- Fix round 1: a removal before the finish, calls at once, and what stays behind ---
// Something that another phone, or another tab, does in the middle of a call: with the real fetch, and the browser of the call put back after it.
const aside = async fn => {
  const saved = Object.fromEntries(['fetch', 'localStorage', 'indexedDB', 'IDBKeyRange'].map(k => [k, globalThis[k]]));
  globalThis.fetch = realFetch;
  try { return await fn(); } finally { for (const [k, v] of Object.entries(saved)) if (v === undefined) delete globalThis[k]; else globalThis[k] = v; }
};
const again = async x => ({ ...x, b: await tab(x.ns), ...await on(x.one, () => U.startPairing(x.a, { appUrl: APP, invite: 'i', kind: 'device' })) });
const idOf = x => devkeyOf(x.two).id, remove = x => on(x.one, () => U.removeDevice(x.a, idOf(x)));
const sealOf = async x => `seal/${x.account}/${idOf(x)}` in await keyring(x.ns), recordOf = async x => (await on(x.one, () => U.devices(x.a))).filter(d => d.id === idOf(x));
const wasRemoved = e => code('pair_expired')(e) && e.status === 410 && /removed/.test(e.hint) && /new code/.test(e.hint);
// The removed phone has no keys, no record and no seal, and nothing of the pairing is left.
async function out(x, store = x.b) {
  assert.equal(held(store), null);
  assert.equal(store.seals.size, 0);
  assert.deepEqual([await recordOf(x), await sealOf(x)], [[], false]);
  assert.deepEqual(Object.keys(await keyring(x.ns)).filter(isPairing), []);
  assert.deepEqual([secretsOf(x.two), stateOf(x.two).length], [0, 0]);
}

test('a device that was removed before its finish stays out', async () => {
  for (const accept of [undefined, []]) {
    const x = await approved();
    await remove(x);
    await assert.rejects(finish(x, { accept }), wasRemoved);
    await out(x);
    await assert.rejects(finish(x, { accept }), code('no_request'));
    // The same for a device that was in before, and paired again.
    const y = await approved();
    await finish(y);
    const z = await again(y);
    await ask(z);
    await approve(z);
    await remove(z);
    let seals = 0;
    await intercepting((url, opts) => { if (isSeal(url, opts, 'PUT')) seals++; }, () => assert.rejects(finish(z, { accept }), wasRemoved));
    assert.equal(seals, 0, 'the refusal comes before the seal');
    await out(z);
  }
});

test('a removed device stays out when nothing can be deleted, and on a second run', async () => {
  const x = await approved();
  await remove(x);
  await intercepting((url, opts) => opts.method === 'DELETE' ? reply(503, { error: 'busy' }) : undefined, () => assert.rejects(finish(x), wasRemoved));
  assert.deepEqual([held(x.b), await recordOf(x), secretsOf(x.two), stateOf(x.two).length], [null, [], 0, 0]);
  // A run that stopped after it wrote its own seal: `done`.
  const y = await approved(), [state] = stateOf(y.two), row = [...y.two.idb.rows.keys()].find(k => k.startsWith('pairing|')), c = await tab(y.ns);
  await finish(y);
  y.two.idb.rows.set(row, { ...state, done: true });
  await remove(y);
  await assert.rejects(finish(y, {}, c), wasRemoved);
  await out(y, c);
});

test('a removal in the middle of a finish, at any request, leaves no record and no seal', async () => {
  let refused_ = 0, n = 1;
  for (let ran = true; ran; n++) {
    const x = await approved();
    let i = 0, result;
    ran = false;
    await intercepting(async () => { if (!ran && ++i === n) { ran = true; await aside(() => remove(x)); } }, async () => { try { result = await finish(x); } catch (e) { assert.ok(wasRemoved(e), `${n}`); refused_++; } });
    if (!ran) break;
    await __test.finishing;
    if (!result) await out(x);
    assert.deepEqual([await recordOf(x), await sealOf(x)], [[], false], `${n}`);
  }
  assert.ok(refused_ > 3 && n > refused_ + 1, `${refused_} of ${n - 1} refused`);
});

test('a finish in the middle of a removal, at any request, leaves no record and no seal', async () => {
  let n = 1;
  for (let ran = true; ran; n++) {
    const x = await approved();
    let i = 0;
    ran = false;
    await on(x.one, () => intercepting(async () => { if (!ran && ++i === n) { ran = true; await aside(() => finish(x).catch(e => assert.ok(wasRemoved(e), `${n}: ${e.stack}`))); } }, () => U.removeDevice(x.a, idOf(x))));
    if (!ran) break;
    assert.deepEqual([await recordOf(x), await sealOf(x)], [[], false], `${n}`);
  }
  assert.ok(n > 4, `${n - 1} requests`);
});

for (const [name, locks] of [['Web Locks', webLocks], ['no Web Locks', () => undefined]]) {
  test(`${name}: two joins with one link at once give one request, and it finishes`, () => withLocks(locks(), async () => {
    for (const same of [true, false]) {
      const x = await shown(), c = same ? x.b : await tab(x.ns);
      const [p, q] = await on(x.two, () => Promise.all([x.b, c].map(s => U.joinPairing(s, x.link, { label: 'Pixel 9' }))));
      assert.deepEqual(p, q);
      assert.deepEqual((await pending(x)).map(r => [r.id, r.code]), [[p.id, p.code]]);
      await approve(x);
      await finish(x);
      await settled(x);
    }
  }));

  test(`${name}: two links at once leave one pairing that fits together`, () => withLocks(locks(), async () => {
    const x = await shown(), y = await again(x);
    const got = await on(x.two, () => Promise.all([U.joinPairing(x.b, x.link, {}), U.joinPairing(y.b, y.link, {})]));
    const [state, ...more] = stateOf(x.two), z = state.id === x.id ? x : y;
    assert.deepEqual([more.length, secretsOf(x.two), state.device], [0, 1, idOf(x)]);
    assert.ok(got.some(g => g.id === state.id && g.code === got[0].code));
    await approve(z);
    await finish(z);
    assert.deepEqual([secretsOf(x.two), stateOf(x.two).length], [0, 0]);
  }));

  test(`${name}: of two finishes at once one is approved, and the other is no_request`, () => withLocks(locks(), async () => {
    for (const same of [true, false]) {
      const x = await approved(), c = same ? x.b : await tab(x.ns);
      const all = await on(x.two, () => Promise.allSettled([x.b, c].map(s => U.finishPairing(s, { password: PASSWORD, collections: COLLECTIONS }))));
      assert.deepEqual(all.map(r => r.value?.method ?? r.reason.code), ['approved', 'no_request']);
      assert.match(all[1].reason.hint, /unlock it with the password/);
      await settled(x);
    }
  }));
}

test('a finish does not wait for what a rekey left to do', async () => {
  const x = await shown();
  await on(x.one, async () => { await rekey(x.a, { password: PASSWORD, newPassword: NEW, confirmKit: async () => true }); await __test.finishing; });
  const y = await again(x);
  await ask(y);
  await approve(y);
  // The background work never gets an answer. It holds no turn, so the finish ends, and so does the next call.
  let hung = 0;
  await intercepting((url, opts) => url.includes('/docs/weeks?') ? new Promise(() => { hung++; }) : undefined, async () => {
    await finish(y, { password: NEW });
    await assert.rejects(finish(y, { password: NEW }), code('no_request'));
    for (let i = 0; i < 100 && !hung; i++) await new Promise(done => setTimeout(done, 20));
  });
  assert.ok(hung > 0, 'the background work ran');
});

test('a used link undoes only what its own call wrote', async () => {
  const x = await shown();
  await on(phone(), async () => U.joinPairing(await tab(x.ns), x.link, {}));
  // Another tab of this phone, in a browser with no Web Locks, writes its own pairing meanwhile.
  const other = { id: 'other', device: 'other', request: 'other' };
  let row;
  await intercepting((url, opts) => { if (isRequest(url, opts, 'PUT')) { row = [...x.two.idb.rows.keys()].find(k => k.startsWith('pairing|')); x.two.idb.rows.set(row, other); } }, () => assert.rejects(ask(x), code('pair_expired')));
  assert.equal(x.two.idb.rows.get(row), other);
  assert.ok(devkeyOf(x.two), 'the device key stays with it');
});

test('a used link is pair_expired, also when the phone cannot clean up', async () => {
  for (const broken of ['ds-pair', 'ds-unlock']) {
    const x = await asked(), three = phone(), c = await tab(x.ns), open = three.idb.indexedDB.open;
    await on(three, () => intercepting((url, opts) => { if (isRequest(url, opts, 'PUT')) three.idb.indexedDB.open = name => { if (name === broken) throw new Error('blocked'); return open(name); }; }, () => assert.rejects(U.joinPairing(c, x.link, {}), code('pair_expired'), broken)));
  }
});

test('a finish names its Secret Key in the ring when others pushed it out, so the next unlock asks for the password only', async () => {
  const x = await approved();
  for (let i = 0; i < 4; i++) await intercepting((url, opts) => isPerson(url, opts, 'PUT') ? reply(503, { error: 'busy' }) : undefined, () => assert.rejects(on(x.one, () => U.changePassword(x.a, { oldPassword: PASSWORD, password: NEW + i, secretKey: x.kit.secretKey }))));
  await finish(x);
  await settled(x);
  assert.equal((await on(x.one, () => U.showKit(x.a))).secretKey, x.kit.secretKey, 'the ring names it again');
});

test('a finish that writes no seal does not say that it is done', async () => {
  const x = await approved(), { rows } = x.two.idb, [name, row] = [...rows].find(([, v]) => v.kind === 'devkey'), set = rows.set, seen = [];
  rows.set(name, { ...row, account: U.newAccountId(), listed: 'mark' });   // another account of this phone took the device key since, and is listed with it
  rows.set = (k, v) => { seen.push(v); return set.call(rows, k, v); };
  try { assert.equal((await finish(x)).method, 'approved'); } finally { delete rows.set; }
  assert.ok(!seen.some(v => v.done));
  assert.equal(await sealOf(x), false);
  assert.equal(rows.get(name).listed, 'mark', 'that account keeps its device key');
  assert.deepEqual([secretsOf(x.two), stateOf(x.two).length], [0, 0]);
});

test('old keys that somebody wrote back are rollback, not keys_replaced', async () => {
  const x = await asked(), [seen] = await pending(x), at = `person/${x.account}/self`, old = await docAt(x.ns, at);
  const seal = { key: await U.deriveUnlockKey(x.account, PASSWORD, x.kit.secretKey), kid: 'pw', vault: x.account, clear: ['pub'], writer: x.account }, data = await openBody(seal, 'keyring', at, old.version, old.body);
  await on(x.one, async () => { await rekey(x.a, { password: PASSWORD, newPassword: NEW, confirmKit: async () => true }); await __test.finishing; });
  const now = await docAt(x.ns, at);
  await putAt(x.ns, at, await sealBody(seal, 'keyring', at, now.version + 1, [], data), now.version);
  const theft = e => code('rollback')(e) && /old keys/.test(e.hint);
  await assert.rejects(on(x.one, () => U.startPairing(x.a, { appUrl: APP, invite: 'i', kind: 'device' })), theft);
  await assert.rejects(on(x.one, () => U.approvePairing(x.a, x.id, seen)), theft);
});

test('unlock and forgetDevice sweep old secrets, and a sweep that fails fails neither', async () => {
  const x = await shown();
  await later(16 * MINUTE, async () => {
    const c = await tab(x.ns);
    await on(x.one, () => unlock(c, { collections: COLLECTIONS, ui: passwordOnly() }));
    assert.equal(secretsOf(x.one), 0);
    await on(x.one, () => keepSecret('stale', bytes(32), 1, 'device'));
    await on(x.one, () => U.forgetDevice(c));
    assert.equal(secretsOf(x.one), 0);
    const open = x.one.idb.indexedDB.open, d = await tab(x.ns);
    x.one.idb.indexedDB.open = name => { if (name === 'ds-pair') throw new Error('blocked'); return open(name); };
    await on(x.one, () => unlock(d, { collections: COLLECTIONS, ui: typed(x.kit) }));
    await on(x.one, () => U.forgetDevice(d));
  });
});

test('a rekey deletes the pairing documents of the old keys, and not those of a pairing that starts after it', async () => {
  const x = await approved(), y = await again(x), three = phone();
  await on(three, async () => U.joinPairing(await tab(x.ns), y.link, {}));
  const old = Object.keys(await keyring(x.ns)).filter(isPairing);
  assert.equal(old.length, 3);
  let next;
  // The new pairing starts when the new keys are in force and the first of the old documents goes.
  await on(x.one, () => intercepting(async (url, opts) => { if (!next && opts.method === 'DELETE') { next = 'on its way'; next = await aside(async () => { const z = await again(x); await ask(z); return z; }); } }, async () => {
    await rekey(x.a, { password: PASSWORD, newPassword: NEW, confirmKit: async () => true });
    await __test.finishing;
  }));
  assert.deepEqual(Object.keys(await keyring(x.ns)).filter(isPairing), [`pair/${x.account}/${next.id}`]);
  await approve(next);
  await finish(next, { password: NEW });
  assert.equal(await dinnerOf(next.two, next.b), 'marker-soup');
});

test('the refusal of an old invite names both causes', async () => {
  const x = await shown();
  await putAt(x.ns, `wrap/${x.account}/_sk.k1`, { clear: { epk: 'AAAA' }, meta: { ver: 1, parents: [] }, sealed: { v: 1, alg: 'A256GCM', kid: 'ecdh', iv: 'AAAA', ct: 'AAAA' } });
  await assert.rejects(on(phone(), () => U.requestDevice(x.b, { account: x.account, fingerprint: 'DSJ-0000-0000-0000-0000-0000-0000' })), e => code('use_pairing')(e) && /replaced/.test(e.hint) && /key of its own/.test(e.hint) && /phone that is in/.test(e.hint));
});

test('a device that was removed can pair again', async () => {
  const x = await approved();
  await finish(x);
  await remove(x);
  const y = await again(x);
  await ask(y);
  await approve(y);
  await finish(y);
  await settled(y);
  assert.equal((await recordOf(y)).length, 1);
});

test('the turns are Web Locks, one name for each keys space', async () => {
  const locks = webLocks(), { request } = locks, names = [], x = await shown();
  locks.request = (name, run) => { names.push(name); return request(name, run); };
  await withLocks(locks, async () => { await ask(x); await approve(x); await finish(x); });
  assert.deepEqual(names, Array(2).fill(`ds-pairing:${x.b.base}:${x.ns}`));
});

test('a record from before a rekey is no approval', async () => {
  const x = await approved();
  await finish(x);
  const { kit } = await on(x.one, async () => { const made = await rekey(x.a, { password: PASSWORD, newPassword: NEW, confirmKit: async () => true }); await __test.finishing; return made; });
  assert.deepEqual((await recordOf(x)).map(d => d.joined), [false]);
  const y = await again(x);
  await ask(y);
  // An answer from the main key, with no approval in the ring.
  const made = await makeAnswer(y, { data: { sk: kit.secretKey } });
  await intercepting((url, opts) => isAnswer(url, opts, 'GET') ? reply(200, { key: made.key, version: 1, body: made.body }) : undefined, () => assert.rejects(finish(y, { password: NEW }), wasRemoved));
  assert.equal(held(y.b), null);
  assert.deepEqual([(await recordOf(y)).map(d => d.joined), await sealOf(y)], [[false], false]);
});

// --- Fix round 2: what the first fix broke ---
const notFound = () => reply(404, { error: 'not_found' }), busy = () => reply(503, { error: 'busy' }), sealKeyOf = (x, p) => `seal/${x.account}/${devkeyOf(p).id}`;
// Runs `hook(n)` at the n-th request after the ring change of a removal, and puts the seal back when the ring changes, as a finish that ran in between does.
const removing = async (x, p, hook = () => {}) => {
  const key = sealKeyOf(x, p), seal = await docAt(x.ns, key);
  let after = 0;
  return on(x.one, () => intercepting(async (url, opts) => {
    if (!after && isRing(url, opts, 'PUT')) { after = 1; await putAt(x.ns, key, { ...seal.body, meta: { ...seal.body.meta, ver: seal.version + 2 } }, seal.version + 1); return undefined; }
    return after ? hook(after++, url, opts) : undefined;
  }, () => U.removeDevice(x.a, devkeyOf(p)?.id)));
};

for (const own of [false, true]) test(`a removal whose second seal delete fails can run again: ${own ? 'this device' : 'another device'}`, async () => {
  const x = await approved();
  await finish(x);
  const p = own ? x.one : x.two, { id } = devkeyOf(p), key = sealKeyOf(x, p);
  await on(x.one, () => U.keepOnDevice(x.a));
  await assert.rejects(removing(x, p, (n, url, opts) => isSeal(url, opts, 'DELETE') ? busy() : undefined), e => e.status === 503);
  const listed = async () => (await on(x.one, () => U.devices(x.a))).some(d => d.id === id);
  assert.equal(await listed(), false);
  assert.equal(x.one.idb.rows.size, own ? 0 : 2, 'the device key and the kept copy of this device go in any case, and only for itself');
  assert.ok(key in await keyring(x.ns));
  const retry = () => on(x.one, () => U.removeDevice(x.a, id));
  assert.deepEqual(await retry(), { grants: [] });
  assert.ok(!(key in await keyring(x.ns)));
  await assert.rejects(retry(), code('no_request'));
});

test('a device that pairs again before the second seal delete keeps its seal', async () => {
  let n = 1;
  for (let ran = true; ran; n++) {
    const x = await approved();
    await finish(x);
    ran = false;
    await removing(x, x.two, async i => { if (i === n) { ran = true; await aside(async () => { const y = await again(x); await ask(y); await approve(y); await finish(y); }); } });
    if (!ran) break;
    assert.equal((await recordOf(x)).length, 1, `${n}`);
    assert.equal(await sealOf(x), true, `${n}`);
    const c = await tab(x.ns);
    await on(x.two, () => unlock(c, { collections: COLLECTIONS, ui: passwordOnly() }));
  }
  assert.ok(n > 3, `the seal, the ring and the delete: ${n - 1} requests`);
});

test('a phone that is forgotten in the middle of a finish leaves no seal that no list shows, and gets no device key back', async () => {
  for (const next of [null, 'N'.repeat(22)]) {
    let refused_ = 0, n = 1;
    for (let ran = true; ran; n++) {
      const x = await approved(), rows = x.two.idb.rows, open = x.two.idb.indexedDB.open, name = [...rows].find(([, v]) => v.kind === 'devkey')[0];
      let i = 0, other, result;
      ran = false;
      // What forgetDevice deletes, at the n-th request or opening of IndexedDB. Then also a device key that another call made since.
      const step = () => { if (ran || ++i !== n) return; ran = true; if (next) other = { ...rows.get(name), id: next }; rows.clear(); x.two.idb.db('ds-pair').clear(); if (next) rows.set(name, other); };
      x.two.idb.indexedDB.open = what => { step(); return open(what); };
      try { result = await intercepting(() => { step(); }, () => finish(x)); } catch (e) { assert.ok(['no_request', 'pair_expired'].includes(e.code), `${n}: ${e.stack}`); refused_++; assert.equal(held(x.b), null); }
      x.two.idb.indexedDB.open = open;
      if (!ran) break;
      assert.equal(rows.get(name), other, `${n}: the device key`);
      const listed = (await on(x.one, () => U.devices(x.a))).map(d => d.id);
      for (const key of Object.keys(await keyring(x.ns)).filter(k => k.startsWith('seal/'))) assert.ok(listed.includes(key.split('/')[2]), `${n}: ${key}`);
      assert.ok(result || refused_);
    }
    assert.ok(refused_ > 3 && n > refused_ + 1, `${refused_} of ${n - 1} refused`);
  }
});

test('a phone that is forgotten while it writes its seal stays locked', async () => {
  const x = await approved();
  let ran = 0;
  await intercepting(async (url, opts) => { if (isSeal(url, opts, 'PUT')) { ran++; await aside(() => on(x.two, () => U.forgetDevice(x.b))); } }, () => assert.rejects(finish(x), code('no_request')));
  assert.equal(ran, 1);
  assert.equal(held(x.b), null);
  assert.equal(x.two.idb.rows.size, 0, 'and the device key does not come back');
});

// A finish that stopped after it wrote its seal: the state says `done`, and `s` is there or not.
async function stopped() {
  const x = await asked(), { rows } = x.two.idb, set = rows.set, old = await docAt(x.ns, `ring/${x.account}/${held(x.a).v2.gen}`);   // from before the approval
  let done;
  await approve(x);
  rows.set = (k, v) => { if (v.done) done = [k, v]; return set.call(rows, k, v); };
  await finish(x);
  delete rows.set;
  rows.set(...done);
  x.two.web = shelf();   // so that no floor of the first run answers for the pairing
  return { ...x, b: await tab(x.ns), old };
}

test('after a stop, a seal that does not open is the fault of the store, and nothing is deleted', async () => {
  const x = await stopped(), seal = await docAt(x.ns, sealKeyOf(x, x.two)), before = await keyring(x.ns);
  const bad = { ...seal, body: { ...seal.body, sealed: { ...seal.body.sealed, ct: b64(bytes(40)) } } };
  await intercepting((url, opts) => isSeal(url, opts, 'GET') ? reply(200, bad) : undefined, () => assert.rejects(finish(x), code('seal_failed')));
  assert.equal(held(x.b), null);
  assert.deepEqual(await keyring(x.ns), before);
  assert.equal(stateOf(x.two).length, 1);
  await finish(x);
  await settled(x);
});

test('after a stop, a seal that the store hides is not deleted, and the password still opens the account', async () => {
  const x = await stopped();
  await intercepting((url, opts) => isSeal(url, opts, 'GET') ? notFound() : undefined, () => assert.rejects(finish(x), e => code('pair_expired')(e) && /unlock/.test(e.hint) && /password/.test(e.hint)));
  assert.equal(held(x.b), null);
  assert.equal(await sealOf(x), true);
  await settled(x);
});

test('a ring from before the approval is rollback, and deletes nothing', async () => {
  const x = await asked(), at = `ring/${x.account}/${held(x.a).v2.gen}`, old = await docAt(x.ns, at);
  assert.equal(readLink(x.link).floors.ring, old.version, 'the link alone does not tell');
  await approve(x);
  const before = await keyring(x.ns);
  await intercepting((url, opts) => isRing(url, opts, 'GET') ? reply(200, old) : undefined, () => assert.rejects(finish(x), code('rollback')));
  assert.equal(held(x.b), null);
  assert.deepEqual(await keyring(x.ns), before);
  assert.deepEqual([secretsOf(x.two), stateOf(x.two).length], [1, 1]);
  await finish(x);
  await settled(x);
  // A second run has no answer, so the state keeps the number.
  const y = await stopped();
  await intercepting((url, opts) => isRing(url, opts, 'GET') ? reply(200, y.old) : undefined, () => assert.rejects(finish(y), e => /names/.test(e.message) && code('rollback')(e)));
  await finish(y);
});

test('an approval that finds its own answer is done, also when the ring moved since', async () => {
  const x = await asked(), [seen] = await pending(x), go = () => on(x.one, () => U.approvePairing(x.a, x.id, seen));
  await intercepting(async (url, opts) => { if (isAnswer(url, opts, 'PUT')) { await realFetch(url, opts); throw new TypeError('fetch failed'); } }, () => assert.rejects(go()));
  await on(x.one, () => U.rotate(x.a, 'weeks'));
  assert.deepEqual(await go(), { code: x.code });
  await finish(x);
  await settled(x);
});

// --- Fix round 3: the ring change of a removal lands, and its reply is lost ---
for (const [who, own, seal] of [['this device', true, false], ['this device, with a seal back on the store', true, true], ['another device', false, false]]) test(`a removal whose reply is lost can run again: ${who}`, async () => {
  const x = await approved();
  await finish(x);
  const p = own ? x.one : x.two, { id } = devkeyOf(p), key = sealKeyOf(x, p), old = await docAt(x.ns, key), remove_ = () => on(x.one, () => U.removeDevice(x.a, id));
  await on(x.one, () => U.keepOnDevice(x.a));
  await intercepting(async (url, opts) => { if (isRing(url, opts, 'PUT')) { assert.ok((await realFetch(url, opts)).ok); throw new TypeError('fetch failed'); } }, () => assert.rejects(remove_()));
  assert.ok(!(await on(x.one, () => U.devices(x.a))).some(d => d.id === id), 'the ring change landed');
  if (seal) await putAt(x.ns, key, { ...old.body, meta: { ...old.body.meta, ver: old.version + 2 } }, old.version + 1);
  if (!own) {
    await assert.rejects(remove_(), code('no_request'));
    assert.equal(x.one.idb.rows.size, 2, 'this device keeps its own key and copy');
    return;
  }
  // A store that fails at the seal does not keep the phone in either.
  if (seal) await intercepting((url, opts) => isSeal(url, opts, 'GET') ? busy() : undefined, () => assert.rejects(remove_(), e => e.status === 503));
  else assert.deepEqual(await remove_(), { grants: [] });
  assert.equal(x.one.idb.rows.size, 0, 'the device key and the kept copy are gone');
  if (seal) assert.deepEqual(await remove_(), { grants: [] });
  assert.ok(!(key in await keyring(x.ns)));
  const c = await tab(x.ns), reasons = [];
  await on(x.one, () => unlock(c, { collections: COLLECTIONS, ui: { askSecret: async ({ reason }) => { reasons.push(reason); return typed(x.kit).askSecret(); } } }));
  assert.equal(reasons.length, 1);
  assert.notEqual(reasons[0], 'approved', 'the next unlock asks for the Secret Key too');
});

// --- Left from the last review: the device key of a phone ---
test('an account does not remove the device key that another account of the phone uses', async () => {
  const x = await shown(), b = await tab(x.ns), rows = x.one.idb.rows, { id } = devkeyOf(x.one);
  const other = await on(x.one, () => setUp2(b)), before = [...rows], remove_ = () => on(x.one, () => U.removeDevice(b, id));
  assert.ok(!(await on(x.one, () => U.devices(b))).some(d => d.id === id), 'the ring of the other account does not list the phone');
  await assert.rejects(remove_(), code('no_request'));
  assert.deepEqual([...rows], before);
  // A seal of that id under the other account: it goes, and the device key stays.
  const key = `seal/${other.account}/${id}`;
  await putAt(x.ns, key, { clear: {}, meta: { ver: 1, parents: [] }, sealed: { v: 1, alg: 'A256GCM', kid: 'dev', iv: 'AAAA', ct: 'AAAA' } });
  assert.deepEqual(await remove_(), { grants: [] });
  assert.ok(!(key in await keyring(x.ns)));
  assert.deepEqual([...rows], before);
  await on(x.one, async () => unlock(await tab(x.ns), { account: x.account, collections: COLLECTIONS, ui: passwordOnly() }));
});

test('a phone that is forgotten while an unlock makes its AES key stays forgotten', async () => {
  const x = await asked(), rows = x.two.idb.rows, make = crypto.subtle.generateKey;   // joinPairing made a device key with no AES key yet
  let cuts = 0;
  crypto.subtle.generateKey = async function (how, ...rest) {
    const made = await make.call(crypto.subtle, how, ...rest);
    if (how.name === 'AES-GCM') { cuts++; await U.forgetDevice(x.b); }
    return made;
  };
  try { await on(x.two, () => unlock(x.b, { collections: COLLECTIONS, ui: typed(x.kit) })); } finally { delete crypto.subtle.generateKey; }
  assert.equal(cuts, 1);
  assert.equal(devkeyOf(x.two), undefined, 'the device key came back');
  assert.equal(rows.size, 0);
  assert.equal((await on(x.one, () => U.devices(x.a))).length, 1, 'and the ring does not list it');
});
