// store.pin(bundled): the page's own copy of the manifest, not the relay's, says what is sealed.
// A relay that serves a different manifest is told apart here, by changing its reply on the way back.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);
const realFetch = globalThis.fetch;
async function api(method, path, body) {
  const r = await realFetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
const BUNDLE = { app: 'pinapp', schema: 2, needs: { docs: {
  notes: { key: 'notes/{id}' },
  plain: { key: 'plain/{id}', sealed: false },
} } };
const newKey = () => crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
async function fresh(manifest = BUNDLE) {
  const ns = `conf/app-${unique()}/i-${unique()}`;
  await api('POST', `/ns/${ns}/init`, { ...manifest, app: ns.split('/')[1] });
  const g = await api('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write'] });
  return { ns, store: await Store.connect(g.connection_string) };
}
const keys = async () => ({ notes: { key: await newKey(), kid: 'k1' } });
const options = ns => ({ vault: `v-${ns}`, plain: ['plain'] });
function withStorage(run, items = new Map()) {
  globalThis.localStorage = { getItem: k => items.get(k) ?? null, setItem: (k, v) => items.set(k, String(v)), removeItem: k => items.delete(k) };
  return Promise.resolve(run(items)).finally(() => { delete globalThis.localStorage; });
}
// Changes the served manifest. Every request is recorded, so a test can say what was sent.
async function serving(change, run) {
  const seen = [];
  globalThis.fetch = async (url, init = {}) => {
    seen.push(`${init.method ?? 'GET'} ${new URL(String(url)).pathname}`);
    const r = await realFetch(url, init);
    if (!String(url).endsWith('/manifest') || !r.ok) return r;
    return new Response(JSON.stringify(change(await r.json())), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
  try { return await run(seen); } finally { globalThis.fetch = realFetch; }
}
const rejects = (promise, code, text) => assert.rejects(promise, e => { assert.equal(e.code, code); if (text) assert.match(e.message, text); return true; });

test('pin refuses a served plain flip', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), options(ns));
  const flip = m => ({ ...m, needs: { docs: { ...m.needs.docs, notes: { key: 'notes/{id}', sealed: false } } } });
  await serving(flip, async seen => {
    await rejects(store.pin(BUNDLE), 'manifest_mismatch', /notes/);
    const before = seen.length;
    await assert.rejects(store.docs('notes').get('a'), e => e.code === 'manifest_mismatch');   // the store sends nothing more for it
    assert.equal(seen.length, before);
  });
});

test('pin refuses a served manifest that calls a plain collection sealed', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), options(ns));
  const flip = m => ({ ...m, needs: { docs: { ...m.needs.docs, plain: { key: 'plain/{id}' } } } });
  await serving(flip, () => rejects(store.pin(BUNDLE), 'manifest_mismatch', /plain/));
});

test('pin refuses a lower schema than seen', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), options(ns));
  await withStorage(async items => {
    items.set(`ds-schema:${ns}`, '3');
    await rejects(store.pin(BUNDLE), 'schema_rollback');
    assert.equal(items.get(`ds-schema:${ns}`), '3');
  });
});

test('pin keeps the floor in memory when Web Storage stops answering', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), options(ns));
  await withStorage(async items => {
    await serving(m => ({ ...m, schema: 4 }), () => store.pin(BUNDLE));
    assert.equal(items.get(`ds-schema:${ns}`), '4');
    globalThis.localStorage = { getItem() { throw new Error('blocked'); }, setItem() { throw new Error('blocked'); }, removeItem() {} };
    await serving(m => ({ ...m, schema: 2 }), () => rejects(store.pin(BUNDLE), 'schema_rollback'));
  });
});

test('pin accepts a newer served schema', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), options(ns));
  await withStorage(async items => {
    // a newer page migrated: a higher schema, and a collection this page does not know
    const newer = m => ({ ...m, schema: 5, needs: { docs: { ...m.needs.docs, extra: { key: 'extra/{id}' } } } });
    await serving(newer, () => store.pin(BUNDLE));
    assert.equal(items.get(`ds-schema:${ns}`), '5');
  });
});

test('after pin, sealing comes from the bundle and the server is not asked', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), { vault: `v-${ns}` });   // no plain names: only pin can make 'plain' writable
  await serving(m => m, async seen => {
    await store.pin(BUNDLE);
    const before = seen.length;
    await store.docs('plain').set('plain/a', { x: 1 });
    await store.docs('notes').set('notes/a', { x: 1 });
    assert.deepEqual(seen.slice(before).filter(s => s.endsWith('/manifest')), []);
    const raw = await api('GET', `/ns/${ns}/docs/notes/notes/a`);
    assert.equal(raw.body.x, undefined);   // sealed on the way out
  });
});

test('a collection outside the bundle is no_keys', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), { vault: `v-${ns}`, plain: ['plain', 'other'] });   // the page lists 'other'. Only pin drops it
  await store.pin(BUNDLE);
  await rejects(store.docs('other').set('a', { x: 1 }), 'no_keys');
});

test('pin without useKeys takes plain from the bundle and a sealed collection has no key', async () => {
  const { store } = await fresh();
  await serving(m => m, async seen => {
    await store.pin(BUNDLE);
    const before = seen.length;
    await store.docs('plain').set('plain/a', { x: 1 });
    await rejects(store.docs('notes').set('notes/a', { x: 1 }), 'no_keys');
    assert.deepEqual(seen.slice(before).filter(s => s.endsWith('/manifest')), []);
  });
});

test('useKeys and pin disagreeing about plain throws at pin', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), { vault: `v-${ns}`, plain: ['plain', 'notes'] });   // the page says notes is plain, the bundle says sealed
  await rejects(store.pin(BUNDLE), 'manifest_mismatch', /notes/);
});

test('useKeys after pin: a plain name for a bundle-sealed collection throws, and a key for a bundle-plain one throws', async () => {
  const { ns, store } = await fresh();
  await store.pin(BUNDLE);
  const keySet = await keys();
  assert.throws(() => store.useKeys(keySet, { vault: `v-${ns}`, plain: ['notes'] }), e => e.code === 'manifest_mismatch' && /notes/.test(e.message));
  assert.throws(() => store.useKeys({ plain: keySet.notes }, { vault: `v-${ns}` }), e => e.code === 'manifest_mismatch' && /plain/.test(e.message));
  await rejects(store.docs('notes').set('notes/a', { x: 1 }), 'no_keys');   // nothing was half-applied
});

test('useKeys after pin: a plain name outside the bundle stays refused', async () => {
  const { ns, store } = await fresh();
  await store.pin(BUNDLE);
  store.useKeys(await keys(), { vault: `v-${ns}`, plain: ['plain', 'other'] });
  await store.docs('plain').set('plain/a', { x: 1 });
  await rejects(store.docs('other').set('other/a', { x: 1 }), 'no_keys');
});

test('a served manifest with no schema is invalid_manifest, not a pass', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), options(ns));
  await withStorage(async items => {
    items.set(`ds-schema:${ns}`, '3');
    await serving(({ schema, ...rest }) => rest, () => rejects(store.pin(BUNDLE), 'invalid_manifest'));
    await serving(m => ({ ...m, schema: 'two' }), () => rejects(store.pin(BUNDLE), 'invalid_manifest'));
  });
});

test('a served manifest with no needs.docs is invalid_manifest', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), options(ns));
  await serving(m => ({ ...m, needs: {} }), () => rejects(store.pin(BUNDLE), 'invalid_manifest'));
});

// A manifest read that fails, as an offline page or a hostile store would make it.
async function manifestFails(run, seen = []) {
  globalThis.fetch = async (url, init = {}) => {
    seen.push(`${init.method ?? 'GET'} ${new URL(String(url)).pathname}`);
    if (String(url).endsWith('/manifest')) throw new TypeError('offline');
    return realFetch(url, init);
  };
  try { return await run(seen); } finally { globalThis.fetch = realFetch; }
}
const flipNotes = m => ({ ...m, needs: { docs: { ...m.needs.docs, notes: { key: 'notes/{id}', sealed: false } } } });

test('a failed manifest read leaves pin unchecked, and the next request that gets an answer checks once, before the write', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), options(ns));
  const result = await manifestFails(() => store.pin(BUNDLE));
  assert.equal(result.checked, false);
  await serving(flipNotes, async seen => {
    await rejects(store.docs('plain').set('plain/a', { x: 1 }), 'manifest_mismatch', /notes/);   // the check ran before the write, on another collection
    assert.deepEqual(seen.filter(s => s.startsWith('PUT') || s.startsWith('POST')), []);
  });
});

test('an unchecked pin checks once, and then no more', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), options(ns));
  await manifestFails(() => store.pin(BUNDLE));
  await serving(m => m, async seen => {
    await store.docs('plain').set('plain/a', { x: 1 });
    await store.docs('plain').set('plain/b', { x: 1 });
    assert.equal(seen.filter(s => s.endsWith('/manifest')).length, 1);
  });
});

test('a block stays when a second pin cannot read the manifest', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), options(ns));
  await serving(flipNotes, () => rejects(store.pin(BUNDLE), 'manifest_mismatch'));
  await manifestFails(async () => {
    assert.equal((await store.pin(BUNDLE)).checked, false);
    await rejects(store.docs('notes').get('notes/a'), 'manifest_mismatch');   // the check cannot run, so the block stands
  });
  await serving(m => m, async () => {   // a passing check lifts it
    assert.equal((await store.pin(BUNDLE)).checked, true);
    await store.docs('notes').set('notes/a', { x: 1 });
  });
});

test('a floor read from storage stays in memory when a mismatch throws', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), options(ns));
  await withStorage(async items => {
    items.set(`ds-schema:${ns}`, '3');
    await serving(m => flipNotes({ ...m, schema: 3 }), () => rejects(store.pin(BUNDLE), 'manifest_mismatch'));
    globalThis.localStorage = { getItem() { throw new Error('blocked'); }, setItem() { throw new Error('blocked'); }, removeItem() {} };
    await serving(m => ({ ...m, schema: 2 }), () => rejects(store.pin(BUNDLE), 'schema_rollback'));
  });
});

test('invalid_manifest stands: a failed read after it does not let a write out, and a passing check lifts it', async () => {
  const { ns, store } = await fresh();
  store.useKeys(await keys(), options(ns));
  await serving(m => ({ ...m, needs: {} }), () => rejects(store.pin(BUNDLE), 'invalid_manifest'));
  await manifestFails(async seen => {
    await rejects(store.docs('plain').set('plain/a', { x: 1 }), 'invalid_manifest');
    assert.deepEqual(seen.filter(s => s.startsWith('PUT') || s.startsWith('POST')), []);
    assert.equal((await store.pin(BUNDLE)).checked, false);   // pin cannot read it either
    await rejects(store.docs('plain').set('plain/a', { x: 1 }), 'invalid_manifest');
  });
  await serving(m => m, async () => {
    await store.docs('plain').set('plain/a', { x: 1 });   // the next request re-checks, and a passing check lifts the block
  });
});
