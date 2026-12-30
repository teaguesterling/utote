// The marked examples of docs/guides/keys-and-pairing.md run as the page has them: each is taken from the page as text. Against a real daemon.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Store } from '../adapter.js';
import * as U from '../unlock.js';
import { memoryIdb, withIdb } from './memory_idb.mjs';

globalThis.crypto ??= webcrypto;
const { __test } = U, BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN, guide = readFileSync(new URL('../../../docs/guides/keys-and-pairing.md', import.meta.url), 'utf8');
const WEEKS = { weeks: { clear: ['monday'] } }, HIS = 'correct horse battery staple', NEW = 'a brand new password 2026', HERS = 'her own long password', appUrl = 'https://app.example/';
const AsyncFunction = (async () => {}).constructor, ran = new Set();
async function example(name, scope) {
  const code = new RegExp(`<!-- ${name} example -->\\s*\`\`\`js\\n([\\s\\S]*?)\`\`\``).exec(guide)?.[1];
  assert.ok(code, `docs/guides/keys-and-pairing.md has no marked ${name} example`);
  ran.add(name);
  return new AsyncFunction(...Object.keys(scope), code)(...Object.values(scope));
}
const unique = () => Math.random().toString(36).slice(2, 12), code = c => e => { assert.equal(e.code, c, e.stack); return true; };
async function api(path, body) {
  const r = await fetch(BASE + path, { method: 'POST', headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  assert.ok(r.ok, `${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
async function fresh() {
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  await api(`/ns/${ns}/init`, { app, schema: 1, needs: { docs: { weeks: { key: 'weeks/{id}', clear: ['monday'] }, keyring: { key: '{kind}/{who}/{what}', clear: ['pub', 'epk'] } } } });
  return ns;
}
const shelf = () => { const m = new Map(); return { getItem: k => m.get(k) ?? null, setItem: (k, v) => m.set(k, String(v)), removeItem: k => m.delete(k), key: i => [...m.keys()][i] ?? null, get length() { return m.size; } }; };
const phone = () => ({ idb: memoryIdb(), web: shelf() }), phoneOf = new Map();   // Store → the phone that it is on
async function tab(ns, on) {
  const g = await api('/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] }), store = await Store.connect(g.connection_string);
  phoneOf.set(store, on);
  return store;
}
// Each call runs on the phone of the Store that it gets, so an example that goes from phone to phone runs as it stands.
const calls = Object.fromEntries(Object.entries(U).filter(([, f]) => typeof f === 'function').map(([name, f]) => [name, (first, ...rest) => {
  const p = phoneOf.get(first);
  return p ? withIdb(p.idb, async () => {
    globalThis.localStorage = p.web;
    try { const r = await f(first, ...rest); await __test.finishing; return r; } finally { delete globalThis.localStorage; }
  }) : f(first, ...rest);
}]));
const { setUp, unlock, devices, rekeyStatus, startPairing, joinPairing, pendingPairings, approvePairing, finishPairing } = calls;
const write = (s, id, dinner) => s.docs('weeks').set(`weeks/${id}`, { monday: id, dinner }), dinner = async (s, id) => (await s.docs('weeks').get(`weeks/${id}`)).data().dinner;
const rekeyed = (store, password, newPassword) => {
  const kits = [];
  return example('rekey', { ...calls, store, password, newPassword, ui: { keepBothKits: kit => { kits.push(kit); return true; }, chooseShared: () => assert.fail('there is nothing to ask'), keepBothKitsAndUnlockAgain: () => assert.fail('the new kit is in force') } }).then(() => { assert.equal(kits.length, 1); return kits[0]; });
};

test('a new device: it gets in when the codes agree, and not when the person says that they differ', async () => {
  const ns = await fresh(), store = await tab(ns, phone()), newStore = await tab(ns, phone());
  await setUp(store, { collections: WEEKS, password: HIS });
  await write(store, 'm1', 'soup');
  const asked = [], told = [], pair = same => example('device pairing', { ...calls, store, newStore, appUrl, invite: '', password: HIS, collections: WEEKS, ui: { sameCode: async (label, text) => { asked.push([label, text]); return same; }, codesDiffer: async () => { told.push(1); } } });
  await assert.rejects(pair(false), code('no_grant'));
  assert.deepEqual([told.length, (await devices(store)).length, newStore.seals.size], [1, 1, 0]);
  await pair(true);
  assert.equal(await dinner(newStore, 'm1'), 'soup');
  assert.equal((await devices(store)).length, 2);
  assert.equal(told.length, 1);
  for (const [label, text] of asked) { assert.equal(label, 'Pixel 8'); assert.match(text, /^DSD(-[0-9A-HJKMNP-TV-Z]{4}){3}$/); }
});

test('rekey: the person keeps one new kit, and it is the one in force', async () => {
  const ns = await fresh(), one = phone(), store = await tab(ns, one), { account, kit } = await setUp(store, { collections: WEEKS, password: HIS });
  await write(store, 'm1', 'soup');
  const now = await rekeyed(store, HIS, NEW);
  assert.notEqual(now.secretKey, kit.secretKey);
  const typed = (secretKey, password) => ({ collections: WEEKS, ui: { askSecret: async () => ({ account, password, secretKey }) } });
  await assert.rejects(unlock(await tab(ns, phone()), typed(kit.secretKey, HIS)), code('wrong_secret'));
  const again = await tab(ns, phone());
  await unlock(again, typed(now.secretKey, NEW));
  assert.equal(await dinner(again, 'm1'), 'soup');
});

test('a member: she comes in, pairs again after a rekey, and once more after a restart', async () => {
  const ns = await fresh(), store = await tab(ns, phone()), hers = phone(), herStore = await tab(ns, hers);
  await setUp(store, { collections: WEEKS, password: HIS });
  await write(store, 'm1', 'soup');
  let first;
  await example('member pairing', { ...calls, store, herStore, appUrl, herPassword: HERS, ui: { letIn: async r => { first = r; return true; } } });
  assert.deepEqual([first.listed, first.newKey, first.everywhere, first.label], [null, false, false, 'Her phone']);
  assert.equal(await dinner(herStore, 'm1'), 'soup');

  await rekeyed(store, HIS, NEW);
  assert.deepEqual((({ waitingFor, oldKeys }) => ({ waitingFor, oldKeys }))(await rekeyStatus(store)), { waitingFor: [first.account], oldKeys: ['weeks'] });
  const { link, id } = await startPairing(store, { appUrl, kind: 'member' });
  await joinPairing(herStore, link, { label: 'Her phone' });
  const request = (await pendingPairings(store)).find(r => r.id === id);
  await assert.rejects(approvePairing(store, id, { code: request.code, version: request.version, collections: ['weeks'] }), code('member_listed'));
  await example('member again', { ...calls, store, request, keep: request.listed.map(l => l.name) });
  assert.deepEqual((await finishPairing(herStore, { collections: WEEKS })).missing, []);
  assert.deepEqual((({ waitingFor, oldKeys }) => ({ waitingFor, oldKeys }))(await rekeyStatus(store)), { waitingFor: [], oldKeys: [] });

  let told;
  await example('restart', { ...calls, store, ui: { askRestart: async () => true, pairAgain: async before => { told = before; } } });
  assert.deepEqual(told, [first.account]);
  await write(store, 'm2', 'new');
  assert.equal(await dinner(herStore, 'm1'), 'soup');
  await assert.rejects(dinner(herStore, 'm2'), code('seal_failed'));
});

test('an opened link on a locked page: a new member makes an account, and one who has an account unlocks it', async () => {
  const ns = await fresh(), store = await tab(ns, phone()), hers = phone();
  await setUp(store, { collections: WEEKS, password: HIS });
  await write(store, 'm1', 'soup');
  let kit = null, shown = null;
  // One opened link, on a page that has just loaded. Returns the Store of that page and the request that the other phone sees.
  const opened = async () => {
    const page = await tab(ns, hers), { link, id } = await startPairing(store, { appUrl, kind: 'member' }), had = kit !== null;
    await assert.rejects(joinPairing(page, link), code('locked'));
    await example('opened link', { ...calls, store: page, text: `#${link.split('#')[1]}`, unlocked: false, ui: {
      hasAccount: async () => had, choosePassword: async () => HERS, showKit: async k => { assert.equal(kit, null, 'one account only'); kit = k; }, showCode: text => { shown = text; },
      askSecret: async () => ({ account: kit.account, password: HERS, secretKey: kit.secretKey }),
    } });
    const request = (await pendingPairings(store)).find(r => r.id === id);
    assert.deepEqual([request.account, request.code], [kit.account, shown]);
    return { page, request };
  };
  const one = await opened();
  assert.equal(one.request.listed, null);
  // She opens a second link before the first is approved, in a new tab.
  const two = await opened();
  assert.equal(two.request.account, one.request.account);
  await approvePairing(store, two.request.id, { code: two.request.code, version: two.request.version, collections: ['weeks'] });
  // A reload after joinPairing: she unlocks, and the page finishes.
  const later = await tab(ns, hers);
  await unlock(later, { collections: {}, ui: { askSecret: async () => ({ account: kit.account, password: HERS, secretKey: kit.secretKey }) } });
  await finishPairing(later, { collections: WEEKS });
  assert.equal(await dinner(later, 'm1'), 'soup');
  await assert.rejects(finishPairing(later, { collections: WEEKS }), code('no_request'));
});

test('the tests above run every marked example of the page', () => {
  assert.deepEqual([...guide.matchAll(/<!-- (.*?) example -->/g)].map(m => m[1]).sort(), [...ran].sort());
});
