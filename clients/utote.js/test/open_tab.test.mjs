// A tab that is open on another device while the keys of its account, or of its household, are replaced (spec 2026-12-21-rekey-and-pairing §6a). The
// person did the right thing after a theft, so no call may tell her that the store attacks her. And a store that does attack her must not be
// taken for a rekey. Against a real daemon.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store, openBody, sealBody } from '../adapter.js';
import * as U from '../unlock.js';
import { memoryIdb, withIdb } from './memory_idb.mjs';
U.__test.format = 1;   // `make` names the form in each test

globalThis.crypto ??= webcrypto;
const { setUp, unlock, held, __test } = U, BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN, realFetch = globalThis.fetch;
const COLLECTIONS = { weeks: { clear: ['monday'] } }, PASSWORD = 'correct horse battery staple', NEW = 'a new password', APP = 'https://app.example/', MINUTE = 60 * 1000;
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
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] }), idb = globalThis.indexedDB;   // the adapter would keep its own key there
  delete globalThis.indexedDB;
  try { return await Store.connect(g.connection_string); } finally { if (idb) globalThis.indexedDB = idb; }
}
const setUp2 = async (store, opts) => { __test.format = 2; try { return await setUp(store, opts); } finally { __test.format = 1; } };
const FORMATS = [['v1', setUp], ['v2', setUp2]];
const ui = (kit, password = PASSWORD) => ({ askSecret: async () => ({ account: kit.account, password, secretKey: kit.secretKey }) });
const never = { askSecret: async () => { throw new Error('ui was called'); } };
const code = c => e => { assert.equal(e.code, c, e.stack); assert.ok(Number.isInteger(e.status)); assert.equal(typeof e.hint, 'string'); return true; };
const replaced = e => { code('keys_replaced')(e); assert.match(e.hint, /^Unlock again with the newest emergency kit/); return true; };
const shelf = () => { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k), key: i => [...m.keys()][i] ?? null, get length() { return m.size; } }; };
const phone = () => ({ idb: memoryIdb(), web: shelf() });
const on = (p, fn) => withIdb(p.idb, async () => { const was = globalThis.localStorage; globalThis.localStorage = p.web; try { return await fn(); } finally { if (was) globalThis.localStorage = was; else delete globalThis.localStorage; } });
const intercepting = async (answer, fn) => { const was = globalThis.fetch; globalThis.fetch = async (url, init = {}) => (await answer(String(url), init)) ?? was(url, init); try { return await fn(); } finally { globalThis.fetch = was; } };
const later = async (ms, fn) => { const saved = __test.now; __test.now = () => Date.now() + ms; try { return await fn(); } finally { __test.now = saved; } };
const reply = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } }), notFound = () => reply(404, { error: 'not_found', message: 'no' });
const offline = () => { throw new TypeError('fetch failed'); };
const isGet = init => !init.method || init.method === 'GET', isPerson = url => /\/docs\/keyring\/person\/[^/]+\/self$/.test(url), isRing = url => url.includes('/docs/keyring/ring/');
const checks = async fn => { let n = 0; await intercepting((url, init) => { if (isGet(init) && isPerson(url)) n++; }, fn); return n; };
const write = (s, id, text = id) => s.docs('weeks').set(`weeks/${id}`, { monday: id, dinner: text });
const isLocked = s => { assert.equal(held(s), null); assert.equal(s.seals.size, 0); };
const isOpen = s => { assert.ok(held(s)); assert.equal(s.seals.size, 1); };
const replace = async (s, stop = null) => {
  let kit;
  __test.stop = stop;
  try { await U.rekey(s, { password: PASSWORD, newPassword: NEW, confirmKit: async k => { kit = k; return true; } }); await __test.finishing; } catch (e) { if (!stop || !e.message.includes(`stopped after ${stop}`)) throw e; } finally { __test.stop = null; }
  return kit;
};
// The account on one device, `a`, and a tab `b` of it on another one, with the document m1.
async function both(make) {
  const ns = await fresh(), one = phone(), two = phone(), a = await tab(ns), { account, kit } = await on(one, () => make(a, { collections: COLLECTIONS, password: PASSWORD }));
  const open = async () => { const s = await tab(ns); await on(two, async () => { await unlock(s, { collections: COLLECTIONS, ui: ui(kit) }); await __test.finishing; }); return s; };
  const b = await open();
  await on(one, () => write(a, 'm1'));
  return { ns, one, two, a, b, account, kit, open };
}

// Each public call that an unlocked tab can make. `x.kit` is the kit that the person of the old tab still has.
const ID = 'A'.repeat(22);
const CALLS = {
  showKit: b => U.showKit(b), members: b => U.members(b), devices: b => U.devices(b), removeDevice: b => U.removeDevice(b, ID), rotate: b => U.rotate(b, 'weeks'), addCollections: b => U.addCollections(b, { collections: { meals: {} } }),
  changePassword: (b, x) => U.changePassword(b, { oldPassword: PASSWORD, password: 'another password', secretKey: x.kit.secretKey }), keepOnDevice: b => U.keepOnDevice(b), addPasskey: b => U.addPasskey(b, { rp: 'localhost' }), makeRecoveryPack: b => U.makeRecoveryPack(b),
  rekey: b => U.rekey(b, { password: PASSWORD, newPassword: NEW, confirmKit: async () => { throw new Error('a kit was shown'); } }), share: b => U.share(b, 'somebody', { collections: ['weeks'] }),
};
const ONLY = {
  v1: { joinCode: b => U.joinCode(b), pendingDevices: b => U.pendingDevices(b), approveDevice: b => U.approveDevice(b, ID, { code: 'DSD-0000-0000', version: 1 }), grant: b => U.grant(b, `DSJ-${'0000-'.repeat(5)}0000`, { collections: ['weeks'] }), acceptGrants: b => U.acceptGrants(b, { from: `DSJ-${'0000-'.repeat(5)}0000` }) },
  v2: { rekeyStatus: b => U.rekeyStatus(b), startPairing: b => U.startPairing(b, { appUrl: APP, kind: 'device' }), pendingPairings: b => U.pendingPairings(b), restartHousehold: b => U.restartHousehold(b) },
};
for (const [format, make] of FORMATS) {
  // The clean-up deletes the old ring or the old wraps. Before it, they are all still there, and an old tab must not work on them.
  for (const [when, stop] of [['whole', null], ['stopped before its clean-up', 'commit']]) test(`${format}: after a rekey on another device that is ${when}, each call of an open tab is keys_replaced, and the Store is locked`, async () => {
    const x = await both(make), calls = { ...CALLS, ...ONLY[format] }, tabs = {};
    for (const name of [...Object.keys(calls), 'moveKeys']) tabs[name] = await x.open();
    await on(x.one, () => replace(x.a, stop));
    const keys = { store: await tab(await init('keys', { keyring: KEYRING })), slot: 'kitchen' };
    calls.moveKeys = b => U.moveKeys(b, { keys, ui: never });
    const saved = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    Object.defineProperty(globalThis, 'navigator', { configurable: true, value: { credentials: { create: async () => { throw new Error('a passkey was made'); } } } });
    const wrong = [];
    try {
      for (const [name, call] of Object.entries(calls)) await on(x.two, async () => {
        for (const time of ['first', 'second']) try { await call(tabs[name], x); wrong.push(`${name}, ${time}: no error`); } catch (e) { try { replaced(e); isLocked(tabs[name]); } catch { wrong.push(`${name}, ${time}: ${e.code ?? e.message}${held(tabs[name]) ? ', not locked' : ''}`); } }
      });
    } finally { saved ? Object.defineProperty(globalThis, 'navigator', saved) : delete globalThis.navigator; }
    assert.deepEqual(wrong, []);
  });

  test(`${format}: after a rekey on another device, each read of an open tab is keys_replaced, and the Store is locked`, async () => {
    const x = await both(make), tabs = {};
    for (const name of ['get', 'list', 'update', 'listen', 'listenAll']) tabs[name] = await x.open();
    await on(x.two, () => tabs.get.docs('weeks').get('weeks/m1'));   // a copy on the device
    const heard = [], keys = [], ends = [tabs.listen.docs('weeks').subscribe('weeks/m1', (s, e) => heard.push(e ?? s.data().dinner), { intervalMs: 20 }), tabs.listenAll.docs('weeks').subscribe({ prefix: 'weeks/' }, (s, e) => keys.push(e ?? s.map(i => i.key).join()), { intervalMs: 20 })];
    const until = async what => { for (let i = 0; i < 300 && !what(); i++) await new Promise(done => setTimeout(done, 20)); assert.ok(what(), 'it never came'); };
    await until(() => heard.length === 1);
    let kit;
    await on(x.one, async () => { kit = await replace(x.a); for (const id of ['m2', 'm3', 'm4']) await write(x.a, id); });
    try {
      await on(x.two, async () => {
        for (let i = 0; i < 2; i++) {   // the second time the Store is locked already
          const read = async s => (await s).data();
          await assert.rejects(read(tabs.get.docs('weeks').get('weeks/m2')), replaced);
          await assert.rejects(read(Promise.resolve(tabs.get.docs('weeks').cached('weeks/m1'))), replaced);
          await assert.rejects(tabs.list.docs('weeks').list({ bodies: true }).then(items => items[0].data()), replaced);
          await assert.rejects(tabs.update.docs('weeks').update('weeks/m1', { dinner: 'x' }), replaced);
        }
        // A page that listens hears it once, also when the document changes again.
        await until(() => heard.length > 1);
      });
      await on(x.one, () => write(x.a, 'm1', 'changed'));
      await until(() => keys.filter(k => String(k).includes('weeks/m1')).length > 1);
      await new Promise(done => setTimeout(done, 200));
      assert.equal(heard[0], 'm1');
      assert.equal(heard.length, 2, `the page heard ${heard.length - 1} times`);
      replaced(heard[1]);
      assert.ok(keys.every(k => typeof k === 'string'), 'a listener of names opens nothing, and goes on');
      // The same Store, unlocked again: the listener gives what it could not open.
      await on(x.two, async () => { await unlock(tabs.listen, { collections: COLLECTIONS, ui: ui(kit, NEW) }); await __test.finishing; });
      await until(() => heard.length > 2);
      assert.equal(heard[2], 'changed');
    } finally { for (const end of ends) end(); }
    for (const name of ['get', 'list', 'update']) isLocked(tabs[name]);
  });

  test(`${format}: one check for a list of documents that this tab cannot open`, async () => {
    const x = await both(make);
    await on(x.one, async () => { await replace(x.a); for (const id of ['m2', 'm3', 'm4']) await write(x.a, id); });
    assert.equal(await checks(() => on(x.two, () => assert.rejects(x.b.docs('weeks').list({ bodies: true }), replaced))), 1);
    const s = await both(make);
    await on(s.one, async () => { await replace(s.a); await write(s.a, 'm2'); });
    assert.equal(await checks(() => on(s.two, () => Promise.all(['m1', 'm2', 'm1', 'm2'].map(id => assert.rejects(s.b.docs('weeks').get(`weeks/${id}`), replaced))))), 1);
  });

  test(`${format}: with no answer to the check, a read and a call are as before, and the tab stays open`, async () => {
    const x = await both(make);
    await on(x.one, () => replace(x.a));
    const down = fn => intercepting((url, init) => { if (isGet(init) && isPerson(url)) return reply(503, { error: 'busy', message: 'later' }); }, () => on(x.two, fn));
    await down(() => assert.rejects(x.b.docs('weeks').get('weeks/m1'), code('seal_failed')));
    if (format === 'v2') await down(() => assert.rejects(U.devices(x.b), code('rollback')));
    else assert.deepEqual(await down(() => U.devices(x.b)), []);
    isOpen(x.b);
    await on(x.two, () => assert.rejects(x.b.docs('weeks').get('weeks/m1'), replaced));   // a check with no answer does not hold up the next one
  });

  test(`${format}: a document that the store changed is seal_failed, and the tab stays open`, async () => {
    const x = await both(make), at = `/ns/${x.ns}/docs/weeks/weeks/m1`, good = await api('GET', at);
    for (const sealed of [{ ...good.body.sealed, kid: 'junk' }, { ...good.body.sealed, ct: good.body.sealed.ct.replace(/^..../, 'AAAA') }]) await intercepting((url, init) => { if (isGet(init) && url.endsWith(at)) return reply(200, { ...good, body: { ...good.body, sealed } }); },
      () => on(x.two, () => assert.rejects(x.b.docs('weeks').get('weeks/m1'), code('seal_failed'))));
    isOpen(x.b);
    assert.equal((await on(x.two, () => x.b.docs('weeks').get('weeks/m1'))).data().dinner, 'm1');
  });

  test(`${format}: a store that serves junk key names gets few checks, and one name is asked for once in 5 minutes`, async () => {
    const x = await both(make), at = `/ns/${x.ns}/docs/weeks/weeks/m1`, good = await api('GET', at);
    let name = () => 'junk';
    const reads = n => checks(() => intercepting((url, init) => { if (isGet(init) && url.endsWith(at)) return reply(200, { ...good, body: { ...good.body, sealed: { ...good.body.sealed, kid: name() } } }); },
      () => on(x.two, async () => { for (let i = 0; i < n; i++) await assert.rejects(x.b.docs('weeks').get('weeks/m1'), code('seal_failed')); })));
    assert.equal(await reads(10), 1);
    name = unique;
    const more = await reads(20);
    assert.ok(more >= 1 && more <= 5, `${more} checks`);
    assert.equal(await reads(5), 0);
    // A document with such a name does not hide a rekey for ever.
    await on(x.one, () => replace(x.a));
    await later(6 * MINUTE, () => on(x.two, () => assert.rejects(x.b.docs('weeks').get('weeks/m1'), replaced)));
  });

  test(`${format}: changePassword with the present keys: a wrong old password is wrong_secret, and a typo is found before any request`, async () => {
    const x = await both(make);
    await on(x.two, async () => {
      await assert.rejects(U.changePassword(x.b, { oldPassword: 'wrong', password: NEW, secretKey: x.kit.secretKey }), code('wrong_secret'));
      await intercepting(() => assert.fail('a request'), () => assert.rejects(U.changePassword(x.b, { oldPassword: PASSWORD, password: NEW, secretKey: 'DS1-short' }), code('bad_secret_key')));
      await U.changePassword(x.b, { oldPassword: PASSWORD, password: NEW, secretKey: x.kit.secretKey });
    });
    isOpen(x.b);
  });
}

test('one check for a page of a list where each document has another junk key name', async () => {
  const x = await both(setUp2), good = await api('GET', `/ns/${x.ns}/docs/weeks/weeks/m1`), items = ['a', 'b', 'c', 'd'].map(id => ({ key: `weeks/${id}`, version: 1, body: { ...good.body, sealed: { ...good.body.sealed, kid: `junk-${id}` } } }));
  const n = await checks(() => intercepting(url => (url.includes('/docs/weeks?') ? reply(200, { items, cursor: 9, has_more: false }) : undefined), () => on(x.two, async () => { for (const i of await x.b.docs('weeks').list({ bodies: true })) assert.throws(i.data, code('seal_failed')); })));
  assert.equal(n, 1);
  isOpen(x.b);
});

test('a rekey that ends between the check of a call and its read of the ring is keys_replaced, and not a hidden ring', async () => {
  const x = await both(setUp2);
  let once = false;
  await intercepting(async (url, init) => {
    if (once || !isGet(init) || !isPerson(url)) return undefined;
    once = true;
    const before = await realFetch(url, init);
    await on(x.one, () => replace(x.a));   // whole: the old ring is deleted
    return before;
  }, () => on(x.two, () => assert.rejects(U.devices(x.b), replaced)));
  assert.ok(once);
  isLocked(x.b);
});

// --- A store that attacks. ---
const isMissing = (url, init, { person }) => isGet(init) && (isRing(url) || (person && isPerson(url)));
for (const person of [false, true]) test(`a store that hides the ring${person ? ' and the person copy' : ''} is a rollback, and never keys_replaced`, async () => {
  const x = await both(setUp2), hide = fn => intercepting((url, init) => (isMissing(url, init, { person }) ? notFound() : undefined), () => on(x.two, fn));
  for (const name of ['devices', 'rekeyStatus', 'members', 'removeDevice']) {
    await hide(() => assert.rejects(({ ...CALLS, ...ONLY.v2 })[name](x.b), e => code('rollback')(e) && /hiding the keys/.test(e.hint)));
    isOpen(x.b);
  }
  // It also gives a document a key name that nobody has: the read is refused as before.
  const at = `/ns/${x.ns}/docs/weeks/weeks/m1`, good = await api('GET', at);
  await intercepting((url, init) => { if (isGet(init) && url.endsWith(at)) return reply(200, { ...good, body: { ...good.body, sealed: { ...good.body.sealed, kid: 'junk' } } }); }, () => hide(() => assert.rejects(x.b.docs('weeks').get('weeks/m1'), code('seal_failed'))));
  isOpen(x.b);
});

// What a thief with a grant and the old secrets does: the old person copy again, as the next version.
async function writeBack({ ns, account, kit }, old) {
  const at = `/ns/${ns}/docs/keyring/person/${account}/self`, key = `person/${account}/self`, seal = { key: await U.deriveUnlockKey(account, PASSWORD, kit.secretKey), kid: 'pw', vault: account, clear: ['pub'], writer: account };
  const { version } = await api('GET', at);
  await api('PUT', at, await sealBody(seal, 'keyring', key, version + 1, [], await openBody(seal, 'keyring', key, old.version, old.body)), { 'If-Version': String(version) });
}
for (const [format, make] of FORMATS) test(`${format}: when somebody wrote the old person copy back, the calls of a tab with the newer keys are rollback, and it stays open`, async () => {
  const x = await both(make), old = await api('GET', `/ns/${x.ns}/docs/keyring/person/${x.account}/self`), kit = await on(x.one, () => replace(x.a));
  await writeBack(x, old);
  const back = e => code('rollback')(e) && assert.match(e.hint, /Somebody who holds the old keys/) === undefined;
  await on(x.one, async () => {
    for (const name of ['rekey', 'makeRecoveryPack', 'devices', 'keepOnDevice', 'startPairing', 'share']) await assert.rejects(({ ...CALLS, ...ONLY.v2 })[name](x.a, { kit }), back, name);
    await assert.rejects(U.changePassword(x.a, { oldPassword: NEW, password: 'x y z', secretKey: kit.secretKey }), back);
  });
  isOpen(x.a);
});

// --- A household: another member rotates. ---
async function household() {
  const ns = await fresh(), one = phone(), two = phone(), a = await tab(ns), c = await tab(ns);
  await on(one, () => setUp2(a, { collections: COLLECTIONS, password: PASSWORD }));
  const { account, kit } = await on(two, () => setUp2(c, { collections: {}, password: PASSWORD }));
  const { link, id } = await on(one, () => U.startPairing(a, { appUrl: APP, kind: 'member' }));
  await on(two, () => U.joinPairing(c, link));
  const r = (await on(one, () => U.pendingPairings(a))).find(q => q.id === id);
  await on(one, () => U.approvePairing(a, id, { code: r.code, version: r.version, collections: ['weeks'] }));
  await on(two, async () => { await U.finishPairing(c, { collections: COLLECTIONS }); await __test.finishing; });
  const again = async () => { const s = await tab(ns); await on(two, async () => { await unlock(s, { collections: COLLECTIONS, ui: ui(kit) }); await __test.finishing; }); return s; };
  return { ns, one, two, a, c, account, kit, again };
}
test('after a rotate of another member, an open tab reads a new document, on every path, and writes nothing', async () => {
  const x = await household(), tabs = { get: x.c, list: await x.again(), listen: await x.again(), update: await x.again() }, heard = [];
  await on(x.one, () => write(x.a, 'm1'));
  const end = tabs.listen.docs('weeks').subscribe('weeks/m1', (s, e) => heard.push(e ?? s.data().dinner), { intervalMs: 20 });
  try {
    for (let i = 0; i < 200 && !heard.length; i++) await new Promise(done => setTimeout(done, 20));
    await on(x.one, async () => { await U.rotate(x.a, 'weeks'); await write(x.a, 'm1', 'new'); await write(x.a, 'm2'); await write(x.a, 'm3'); });
    const puts = [];
    await intercepting((url, init) => { if (!isGet(init)) puts.push(url); }, () => on(x.two, async () => {
      assert.equal((await tabs.get.docs('weeks').get('weeks/m2')).data().dinner, 'm2');
      assert.equal(await checks(async () => assert.deepEqual((await tabs.list.docs('weeks').list({ bodies: true })).map(i => i.data().dinner).sort(), ['m2', 'm3', 'new'])), 1);
      for (let i = 0; i < 200 && heard.length < 2; i++) await new Promise(done => setTimeout(done, 20));
    }));
    assert.deepEqual(heard, ['m1', 'new']);
    assert.deepEqual(puts, []);
    await on(x.two, () => tabs.update.docs('weeks').update('weeks/m2', { dinner: 'hers' }));
    assert.equal((await on(x.one, () => x.a.docs('weeks').get('weeks/m2'))).data().dinner, 'hers');
    const kid = (await api('GET', `/ns/${x.ns}/docs/weeks/weeks/m2`)).body.sealed.kid;
    assert.equal(kid, x.a.seals.get('weeks').kid);
    // And another one at once: a check that helped does not hold up the next.
    await on(x.one, async () => { await U.rotate(x.a, 'weeks'); await write(x.a, 'm4'); });
    assert.equal((await on(x.two, () => tabs.get.docs('weeks').get('weeks/m4'))).data().dinner, 'm4');
  } finally { end(); }
});

test('a tab gets an older key that its own ring has since, also when the newest key is the same', async () => {
  const x = await both(setUp2), me = held(x.a), raw = crypto.getRandomValues(new Uint8Array(32)), at = `/ns/${x.ns}/docs/weeks/weeks/late`;
  const { changeRing } = await import('../ring.js');
  await changeRing(me.ring.ks, me.account, me.v2, data => { data.keys.weeks.all['k-late'] = Buffer.from(raw).toString('base64'); return data; });
  const seal = { key: await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']), kid: 'k-late', vault: x.b.seals.get('weeks').vault, clear: ['monday'], writer: 'w' };
  await api('PUT', at, await sealBody(seal, 'weeks', 'weeks/late', 1, [], { monday: 'm', dinner: 'late' }), { 'If-Version': '0' });
  assert.equal((await on(x.two, () => x.b.docs('weeks').get('weeks/late'))).data().dinner, 'late');
});

test('a Store with keys that the page gave it, and no account, reads as before: seal_failed, and no check', async () => {
  const s = await tab(await fresh()), key = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  s.useKeys({ weeks: { key: await key(), kid: 'one' } }, { vault: 'v' });
  await write(s, 'm1');
  s.useKeys({ weeks: { key: await key(), kid: 'two' } }, { vault: 'v' });
  let sent = 0;
  await intercepting(() => { sent++; }, () => assert.rejects(s.docs('weeks').get('weeks/m1'), code('seal_failed')));
  assert.equal(sent, 1);
});

// --- A locked Store and plain text (X8). The store brings a running tab there with a person copy of its own, and then serves a document of its own as plain text. ---
test('a locked Store shows no plain text from a sealed collection: get, list, cached and subscribe, and its cached copy stays', async () => {
  const ns = await init(`app-${unique()}`, { weeks: { key: 'weeks/{id}', clear: ['monday'] }, notes: { key: 'notes/{id}', sealed: false }, other: { key: 'other/{id}', sealed: false }, keyring: KEYRING }), p = phone(), s = await tab(ns);
  const at = `/ns/${ns}/docs`, FORGED = { monday: 'm1', dinner: 'FORGED' }, docs = s.docs('weeks'), heard = [], fresh = [], notes = [];
  const { kit } = await on(p, () => setUp2(s, { collections: COLLECTIONS, plain: ['notes'], password: PASSWORD }));
  await on(p, async () => { await write(s, 'm1', 'true'); await s.docs('notes').set('notes/n1', { text: 'plain' }); await docs.get('weeks/m1'); });
  await api('PUT', `${at}/other/other/o1`, { text: 'not named' }, { 'If-Version': '0' });
  const cacheKey = `ds:${ns}:weeks/weeks/m1`, good = p.web.getItem(cacheKey), person = await api('GET', `${at}/keyring/person/${kit.account}/self`), attack = { on: false, version: 5 };
  assert.ok(good && !good.includes('true'));
  const forged = id => ({ key: `weeks/${id}`, version: attack.version, body: FORGED });
  const store = (url, init) => {
    if (!attack.on || !isGet(init)) return undefined;
    if (isPerson(url)) return reply(200, { ...person, body: { ...person.body, clear: { pub: 'another' } } });
    if (/\/docs\/weeks\/weeks\/(m1|new)$/.test(url)) return reply(200, forged(url.split('/').at(-1)));
    if (url.includes('/docs/weeks?')) return reply(200, { items: [forged('m1'), forged('new')], cursor: attack.version, has_more: false });
    return undefined;
  };
  const until = async what => { for (let i = 0; i < 200 && !what(); i++) await new Promise(done => setTimeout(done, 20)); assert.ok(what(), 'it never came'); };
  const locked = got => { assert.equal(got.exists ?? true, true); assert.ok(got.error, 'the page sees it as a document'); replaced(got.error); assert.throws(() => got.data(), replaced); };
  const ends = [];
  await on(p, () => intercepting(store, async () => {
    try {
      ends.push(docs.subscribe('weeks/m1', (v, e) => heard.push(e ?? v.error ?? v.data().dinner), { intervalMs: 20 }));
      await until(() => heard.length === 1);
      attack.on = true;
      await assert.rejects(U.devices(s), replaced);
      isLocked(s);
      for (const id of ['m1', 'new']) locked(await docs.get(`weeks/${id}`));
      const items = await docs.list({ bodies: true });
      assert.deepEqual(items.map(i => i.key), ['weeks/m1', 'weeks/new']);
      items.forEach(locked);
      assert.equal(p.web.getItem(cacheKey), good, 'the good copy is still there');
      assert.equal(p.web.getItem(cacheKey.replace(/m1$/, 'new')), null);
      p.web.setItem(cacheKey.replace(/m1$/, 'new'), JSON.stringify({ version: 5, body: FORGED }));
      for (const id of ['m1', 'new']) locked(docs.cached(`weeks/${id}`));
      ends.push(docs.subscribe('weeks/new', (v, e) => fresh.push(e ?? v.error ?? v.data().dinner), { intervalMs: 20 }), s.docs('notes').subscribe('notes/n1', (v, e) => notes.push(e ?? v.error ?? v.data().text), { intervalMs: 20 }));
      attack.version = 6;
      await until(() => fresh.length && notes.length && heard.length > 1);
      await new Promise(done => setTimeout(done, 150));
      assert.equal(heard[0], 'true'); assert.equal(heard.length, 2); replaced(heard[1]);
      assert.equal(fresh.length, 1); replaced(fresh[0]);
      // Plain collections go on. One that the page did not name in `plain` does not: this Store cannot tell it from a sealed one.
      assert.deepEqual(notes, ['plain']);
      assert.equal((await s.docs('notes').get('notes/n1')).data().text, 'plain');
      assert.deepEqual((await s.docs('notes').list({ bodies: true })).map(i => i.data().text), ['plain']);
      locked(await s.docs('other').get('other/o1'));
      // The store stops, and the person unlocks.
      attack.on = false;
      await unlock(s, { collections: COLLECTIONS, plain: ['notes'], ui: ui(kit) });
      assert.equal((await docs.cached('weeks/m1')).data().dinner, 'true');
      assert.equal((await docs.get('weeks/m1')).data().dinner, 'true');
      assert.deepEqual((await docs.list({ bodies: true })).map(i => i.data().dinner), ['true']);
      assert.equal((await s.docs('other').get('other/o1')).data().text, 'not named');
      await until(() => heard.length > 2);
      assert.equal(heard[2], 'true');
    } finally { for (const end of ends) end(); }
  }));
});

test('a read that left while the Store was locked gives no plain text either, when the Store is unlocked before the reply', async () => {
  const x = await both(setUp2), kit = await on(x.one, () => replace(x.a)), at = `/docs/weeks/weeks/m1`;
  await on(x.two, async () => {
    await assert.rejects(U.devices(x.b), replaced);
    let opened = false;
    await intercepting(async (url, init) => {
      if (opened || !isGet(init) || !url.endsWith(at)) return undefined;
      opened = true;
      await unlock(x.b, { collections: COLLECTIONS, ui: ui(kit, NEW) });
      return reply(200, { key: 'weeks/m1', version: 9, body: { monday: 'm1', dinner: 'FORGED' } });
    }, async () => assert.throws((await x.b.docs('weeks').get('weeks/m1')).data, replaced));
    assert.ok(opened);
    assert.equal((await x.b.docs('weeks').get('weeks/m1')).data().dinner, 'm1');
  });
});

test('a Store that was never unlocked, and one with useKeys and no lock, decide by the shape of the body as before', async () => {
  const x = await both(setUp2), at = `/ns/${x.ns}/docs/weeks/weeks/m1`, never = await tab(x.ns), keyed = await tab(x.ns);
  keyed.useKeys({ meals: { key: await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']), kid: 'one' } }, { vault: 'v' });
  for (const s of [never, keyed]) {
    assert.throws((await s.docs('weeks').get('weeks/m1')).data, code('no_keys'));
    await intercepting((url, init) => (isGet(init) && url.endsWith(at) ? reply(200, { key: 'weeks/m1', version: 5, body: { dinner: 'by shape' } }) : undefined), async () => assert.equal((await s.docs('weeks').get('weeks/m1')).data().dinner, 'by shape'));
  }
});
