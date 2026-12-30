// A locked device reads a sealed collection (roadmap item 2.2: the planner app's needs document, section 2).
// The server cannot tell that a device is locked, so it answers 200 with the envelope ({clear, meta, sealed}).
// the owner's ruling (2026-11-16, given in both the datastore and the the planner app sessions): the doc exists, so
// exists is true, and data() throws no_keys. A page can ask whether a doc exists while locked, which was 2.2's goal,
// and can never show the envelope as if it were the document. A list with bodies marks each sealed item the same way.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);

async function api(method, path, body) {
  const r = await fetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
const MANIFEST = app => ({ app, schema: 1, needs: { docs: { notes: { key: 'notes/{id}' }, plain: { key: 'plain/{id}', sealed: false } } } });
const grant = (ns, rights) => api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights });

// One sealed note and one plain doc, written by a device with the key. Also a second device that has no keys.
async function sealedNoteAndLockedReader() {
  const ns = `conf/app-${unique()}/i-${unique()}`;
  await api('POST', `/ns/${ns}/init`, MANIFEST(ns.split('/')[1]));
  const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  const writer = await Store.connect((await grant(ns, ['write'])).connection_string);
  writer.useKeys({ notes: { key, kid: 'k1' } }, { vault: `v-${ns}`, plain: ['plain'] });
  await writer.docs('notes').set('notes/1', { secret: 'marker-text' });
  await writer.docs('plain').set('plain/1', { n: 1 });
  const locked = await Store.connect((await grant(ns, ['read'])).connection_string);
  return { ns, locked, writer };
}
const withStorage = async run => {
  const items = new Map();
  globalThis.localStorage = { getItem: k => items.get(k) ?? null, setItem: (k, v) => items.set(k, String(v)), removeItem: k => items.delete(k) };
  try { return await run(items); } finally { delete globalThis.localStorage; }
};
const noKeys = e => e.code === 'no_keys' && /notes/.test(e.message);
const isEnvelope = body => !!body && typeof body === 'object' && 'sealed' in body && 'meta' in body;

// The control: a device with the key reads the document itself.
test('a device with the key gets the document, not the envelope', async () => {
  const { writer } = await sealedNoteAndLockedReader();
  const body = (await writer.docs('notes').get('notes/1')).data();
  assert.ok(!isEnvelope(body));
  assert.deepEqual(body, { secret: 'marker-text' });
});

test('a locked get of a sealed doc says it exists, with its version, and data() throws no_keys', async () => {
  const { locked } = await sealedNoteAndLockedReader();
  const snap = await locked.docs('notes').get('notes/1');
  assert.equal(snap.exists, true);
  assert.equal(snap.version, 1);
  assert.throws(() => snap.data(), noKeys);
});

test('a locked get of a missing sealed doc still says it does not exist', async () => {
  const { locked } = await sealedNoteAndLockedReader();
  const snap = await locked.docs('notes').get('notes/none');
  assert.equal(snap.exists, false);
});

test('a locked cached read of a sealed doc says it exists, and data() throws no_keys', () => withStorage(async () => {
  const { locked } = await sealedNoteAndLockedReader();
  await locked.docs('notes').get('notes/1');   // fills the cache
  const snap = await locked.docs('notes').cached('notes/1');
  assert.ok(snap, 'the get kept a copy');
  assert.equal(snap.exists, true);
  assert.equal(snap.version, 1);
  assert.throws(() => snap.data(), noKeys);
}));

test('a locked list with bodies keeps each sealed item, marks it, and its data() throws no_keys', async () => {
  const { locked } = await sealedNoteAndLockedReader();
  const items = await locked.docs('notes').list({ bodies: true });
  assert.equal(items.length, 1);
  assert.equal(items[0].key, 'notes/1');
  assert.equal(items[0].version, 1);
  assert.ok(items[0].error && noKeys(items[0].error), 'the item carries its error, as a seal_failed item does');
  assert.throws(() => items[0].data(), noKeys);
});

// A plain collection must still read on a device with no keys: the manifest says sealed: false.
test('a device with no keys still reads a plain collection by get, list and cached', () => withStorage(async () => {
  const { locked } = await sealedNoteAndLockedReader();
  assert.deepEqual((await locked.docs('plain').get('plain/1')).data(), { n: 1 });
  assert.deepEqual((await locked.docs('plain').list({ bodies: true })).map(i => i.data()), [{ n: 1 }]);
  assert.deepEqual((await locked.docs('plain').cached('plain/1')).data(), { n: 1 });
}));

// The rule decides by the body's shape: with no seal, a body whose keys are exactly clear, meta and sealed, with
// sealed.v an integer, is an envelope (CONTRACT.md: a sealed collection holds only that shape). An app's own plain doc
// in that shape therefore reads as locked. That false positive is accepted (datastore, 2026-11-16): it fails closed.
test('a plain doc that an app wrote in the envelope shape reads as locked, by choice', async () => {
  const { locked, writer } = await sealedNoteAndLockedReader();
  await writer.docs('plain').set('plain/lookalike', { clear: {}, meta: { ver: 1, parents: [] }, sealed: { v: 1 } });
  const snap = await locked.docs('plain').get('plain/lookalike');
  assert.equal(snap.exists, true);
  assert.throws(() => snap.data(), e => e.code === 'no_keys');
});

test('a plain doc that is close to the envelope shape, but not exactly it, reads as itself', async () => {
  const { locked, writer } = await sealedNoteAndLockedReader();
  const near = [
    { clear: {}, meta: {}, sealed: { v: 1 }, extra: 1 },   // a fourth key
    { clear: {}, meta: {}, sealed: { v: '1' } },            // v not an integer
    { clear: {}, meta: {}, sealed: 'x' },                   // sealed not an object
    { meta: {}, sealed: { v: 1 } },                         // clear missing
  ];
  for (const [i, body] of near.entries()) {
    await writer.docs('plain').set(`plain/near-${i}`, body);
    assert.deepEqual((await locked.docs('plain').get(`plain/near-${i}`)).data(), body, `near-${i}`);
  }
});
