// Server SQL from the client (spec §5): query, parquet and tableParquet. Roadmap B8 moves them from core to addons/sql-server.js.
// Why: SQL is optional in the spec, a relay never offers it, and it cannot read a sealed collection, so it is an add-on, never core.
// The add-on passes every request and every refusal through unchanged. It has no fallback when a server does not offer sql.
// These tests ran first against the core getter (store.sql) before B8, to pin today's behavior, and then against the add-on.
import assert from 'node:assert/strict';
import { test, beforeEach, afterEach } from 'node:test';
import { webcrypto } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Store, ERRORS } from '../adapter.js';
import * as sqlServer from '../addons/sql-server.js';

globalThis.crypto ??= webcrypto;
const sql = store => ({ query: (s, p) => sqlServer.query(store, s, p), parquet: (s, p) => sqlServer.parquet(store, s, p),
  tableParquet: name => sqlServer.tableParquet(store, name) });
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);
const isParquet = bytes => bytes instanceof ArrayBuffer && new TextDecoder().decode(new Uint8Array(bytes, 0, 4)) === 'PAR1';
const refused = (status, code) => e => { assert.ok(ERRORS.includes(e.code), `${e.code} is in ERRORS`); return e.status === status && e.code === code; };

const root = (method, path, body) => fetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then(r => r.json());
// One namespace: a sealed collection, a plain one, and (with sql) the table t from the manifest's sql.init.
async function namespace({ sql: withSql = true } = {}) {
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  const needs = { docs: { checks: { key: 'checks/{id}', sealed: true }, weeks: { key: 'weeks/{id}', sealed: false } } };
  const files = {};
  if (withSql) {
    needs.sql = { dialect: 'duckdb', init: ['sql/01.sql'], tables: ['t'], seed: ['sql/seed.sql'] };
    files['sql/01.sql'] = 'CREATE TABLE t (id INTEGER, label VARCHAR)';
    files['sql/seed.sql'] = "INSERT INTO t VALUES (1, 'seeded')";
  }
  const init = await root('POST', `/ns/${ns}/init`, { app, schema: 1, needs, files });
  assert.ok(!init.error, JSON.stringify(init));
  return ns;
}
async function connect(ns, rights) {
  const g = await root('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights });
  return Store.connect(g.connection_string);
}

let items;
beforeEach(() => {
  items = new Map();
  globalThis.localStorage = { getItem: k => items.get(k) ?? null, setItem: (k, v) => items.set(k, v), removeItem: k => items.delete(k) };
});
afterEach(() => { delete globalThis.localStorage; });

test('query: a SELECT with params returns columns, rows, row_count and truncated', async () => {
  const store = await connect(await namespace(), ['read']);
  const r = await sql(store).query('SELECT id, label FROM t WHERE id = ?', [1]);
  assert.deepEqual(r.columns.map(c => c.name), ['id', 'label']);
  assert.deepEqual(r.rows, [[1, 'seeded']]);
  assert.equal(r.row_count, 1);
  assert.equal(r.truncated, false);
});

test('query: a write grant can INSERT; a read grant is refused by the store, not by the client', async () => {
  const ns = await namespace();
  const writer = await connect(ns, ['read', 'write']), reader = await connect(ns, ['read']);
  await sql(writer).query('INSERT INTO t VALUES (?, ?)', [2, 'two']);
  assert.deepEqual((await sql(reader).query('SELECT count(*) AS n FROM t', [])).rows, [[2]]);
  await assert.rejects(sql(reader).query('INSERT INTO t VALUES (3, ?)', ['three']), refused(403, 'forbidden'));
});

test('parquet: a SELECT returns parquet bytes; anything else is refused with invalid_sql', async () => {
  const store = await connect(await namespace(), ['read', 'write']);
  assert.ok(isParquet(await sql(store).parquet('SELECT * FROM t WHERE id = ?', [1])));
  await assert.rejects(sql(store).parquet('INSERT INTO t VALUES (9, ?)', ['x']), refused(422, 'invalid_sql'));
});

test('tableParquet: a table comes back as parquet; an unknown one is 404 not_found', async () => {
  const store = await connect(await namespace(), ['read']);
  assert.ok(isParquet(await sql(store).tableParquet('t')));
  await assert.rejects(sql(store).tableParquet('nope'), refused(404, 'not_found'));
});

test('a store without sql: every call fails with 404 capability_not_declared after one request, and never falls back', async () => {
  const store = await connect(await namespace({ sql: false }), ['read', 'write']);
  const real = globalThis.fetch, seen = [];
  globalThis.fetch = (url, init) => { seen.push(String(url)); return real(url, init); };
  try {
    for (const call of [() => sql(store).query('SELECT 1', []), () => sql(store).parquet('SELECT 1', []), () => sql(store).tableParquet('t')]) {
      seen.length = 0;
      await assert.rejects(call(), refused(404, 'capability_not_declared'));
      assert.equal(seen.length, 1, seen.join(' '));
      assert.match(seen[0], /\/sql(\/|$)/);
    }
  } finally { globalThis.fetch = real; }
});

test('server SQL never reads a collection: sealed and plain names are not tables', async () => {
  const ns = await namespace();
  const store = await connect(ns, ['read', 'write']);
  await store.docs('weeks').set('weeks/w1', { title: 'plain body' });
  for (const name of ['checks', 'weeks']) {
    await assert.rejects(sql(store).query(`SELECT * FROM ${name}`, []), refused(422, 'invalid_sql'), name);
    await assert.rejects(sql(store).tableParquet(name), refused(404, 'not_found'), name);
  }
});

test('core has no sql: the add-on is loaded by the page, and adapter.js never imports it', () => {
  assert.equal('sql' in Store.prototype, false);
  assert.doesNotMatch(readFileSync(new URL('../adapter.js', import.meta.url), 'utf8'), /addons\//);
});
