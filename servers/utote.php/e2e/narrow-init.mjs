// End-to-end check of the narrow manifest change (datastore CONTRACT §11): init with a higher schema may add docs
// collections or seal one, and nothing else. Node and fetch only, no adapter.
// Usage: ./run-local.sh up (with TEST_ALLOW_PLAIN_AT_INIT=1, so plain collections take writes), then: node e2e/narrow-init.mjs
// Env: RELAY (default http://127.0.0.1:18900), ROOT (default root-for-tests).
import { randomBytes } from 'node:crypto';

const RELAY = process.env.RELAY || 'http://127.0.0.1:18900';
const ROOT = process.env.ROOT || 'root-for-tests';
const run = randomBytes(4).toString('hex');

let failures = 0;
const check = (ok, what) => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); if (!ok) failures++; };

async function call(method, path, body, headers = {}) {
  const res = await fetch(RELAY + path, {
    method,
    headers: { Authorization: `Bearer ${ROOT}`, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: res.status, body: json, code: json?.error, message: json?.message, hint: json?.hint, text };
}
const init = (ns, m) => call('POST', `/ns/${ns}/init`, m);
const expect = (r, status, code, what) => {
  const got = `${r.status}${r.code ? ' ' + r.code : ''}`;
  check(r.status === status && (code === undefined || r.code === code), `${what}: ${got}${r.status !== status || (code !== undefined && r.code !== code) ? ` (wanted ${status} ${code ?? ''}) ${r.text.slice(0, 200)}` : ''}`);
};
const expectSchema = (r, schema, what) => {
  check(r.status === 200 && r.body?.schema === schema, `${what}: ${r.status} ${r.text.slice(0, 120)}`);
};

const WEEKS = { key: 'weeks/{monday}', sealed: false };
const CHECKS = { key: 'checks/{monday}', sealed: false };
const manifest = (schema, docs, extra = {}) => ({ app: 'wk', schema, needs: { docs }, ...extra });

const ns = `local/wk/n${run}`;
const week = 'weeks/2026-11-02';
const plan = { days: [{ dt: '2026-11-02', dinner: 'chili', note: '' }], items: {}, ratio: 1.0 };

// 1. schema 2, then the same again
expectSchema(await init(ns, manifest(2, { weeks: WEEKS, checks: CHECKS })), 2, '1: init schema 2');
expectSchema(await init(ns, manifest(2, { weeks: WEEKS, checks: CHECKS })), 2, '1: same schema again is a no-op');

// 6 (first half): a document written at schema 2
expect(await call('PUT', `/ns/${ns}/docs/weeks/${week}`, plan), 200, undefined, '6: write a weeks doc at schema 2');
const readWeek = async () => (await call('GET', `/ns/${ns}/docs/weeks/${week}`)).body?.body;
check(JSON.stringify(await readWeek()) === JSON.stringify(plan), '6: it reads back at schema 2');

// 2. schema 3 adds variations
const VARIATIONS = { key: 'variations/{id}', sealed: false };
const m3 = manifest(3, { weeks: WEEKS, checks: CHECKS, variations: VARIATIONS });
expectSchema(await init(ns, m3), 3, '2: init schema 3 adds variations');
const got = await call('GET', `/ns/${ns}/manifest`);
check(got.body?.schema === 3 && got.body?.needs?.docs?.variations?.key === 'variations/{id}', `2: the stored manifest shows variations at schema 3: ${JSON.stringify(got.body?.needs?.docs?.variations)}`);
expectSchema(await init(ns, m3), 3, '2: schema 3 again is a no-op');
expect(await call('PUT', `/ns/${ns}/docs/variations/variations/v1`, { name: 'x' }), 200, undefined, '2: the new collection takes a write');

// 3. a lower schema
expect(await init(ns, manifest(2, { weeks: WEEKS, checks: CHECKS })), 409, 'schema_mismatch', '3: schema 2 after 3');

// 6 (second half)
check(JSON.stringify(await readWeek()) === JSON.stringify(plan), '6: the weeks doc reads back unchanged at schema 3');

// 4. changes that are not narrow
expect(await init(ns, manifest(4, { weeks: WEEKS, variations: VARIATIONS })), 422, 'invalid_manifest', '4: schema 4 drops checks');
expect(await init(ns, manifest(4, { weeks: { key: 'weeks/{id}', sealed: false }, checks: CHECKS, variations: VARIATIONS })), 422, 'invalid_manifest', '4: schema 4 changes weeks.key');
expect(await init(ns, { ...m3, schema: 4, app: 'other' }), 422, 'invalid_manifest', '4: schema 4 changes app');
expect(await init(ns, { ...m3, schema: 4, title: 'Planner' }), 422, 'invalid_manifest', '4: schema 4 adds a top-level field');
expect(await init(ns, { ...m3, schema: 4, needs: { ...m3.needs, kv: {} } }), 422, 'invalid_manifest', '4: schema 4 adds needs.kv');
check((await call('GET', `/ns/${ns}/manifest`)).body?.schema === 3, '4: the refused inits left the stored schema at 3');

// 4 (sealed to plain), in a separate namespace
const nsB = `local/wk/b${run}`;
const SEALED = { key: 'secrets/{id}', sealed: true };
expectSchema(await init(nsB, manifest(2, { secrets: SEALED })), 2, '4: init a sealed collection at schema 2');
expect(await init(nsB, manifest(3, { secrets: { ...SEALED, sealed: false } })), 422, 'invalid_manifest', '4: schema 3 turns secrets from sealed to plain');
expect(await init(nsB, manifest(3, { secrets: SEALED, extra: { key: 'extra/{id}' } })), 200, undefined, '4: adding a sealed collection is allowed');

// 5. seal over a live plain document
const doc = `/ns/${ns}/docs/checks/checks/2026-11-02`;
expect(await call('PUT', doc, { items: { onions: true } }), 200, undefined, '5: write one plain checks doc');
const SEAL = { ...CHECKS, sealed: true };
const m4 = manifest(4, { weeks: WEEKS, checks: SEAL, variations: VARIATIONS });
const refused = await init(ns, m4);
expect(refused, 422, 'plain_documents_present', '5: seal checks over a live plain doc');
check(/checks/.test(refused.message ?? '') && /1/.test(refused.message ?? ''), `5: the message names the collection and the count: ${refused.message}`);
check(/delete/i.test(refused.hint ?? ''), `5: the hint says to delete the documents first: ${refused.hint}`);
expect(await call('DELETE', doc), 200, undefined, '5: delete the doc');
expectSchema(await init(ns, m4), 4, '5: retry seals checks at schema 4');
const sealedManifest = await call('GET', `/ns/${ns}/manifest`);
check(sealedManifest.body?.schema === 4 && sealedManifest.body?.needs?.docs?.checks?.sealed === true, `5: the record holds checks as sealed: ${JSON.stringify(sealedManifest.body?.needs?.docs?.checks)}`);
expect(await call('PUT', doc, { items: {} }, { 'If-Version': '0' }), 422, 'not_sealed', '5: a plain PUT to the sealed collection is refused');
expect(await call('PUT', doc, { items: {} }), 428, 'version_required', '5: a PUT to the sealed collection with no If-Version is refused');
expect(await call('PATCH', doc, { items: {} }), 422, 'sealed_collection', '5: a PATCH to the sealed collection is refused');
expect(await init(ns, manifest(5, { weeks: WEEKS, checks: CHECKS, variations: VARIATIONS })), 422, 'invalid_manifest', '5: schema 5 unseals checks');

// 6 (third part)
check(JSON.stringify(await readWeek()) === JSON.stringify(plan), '6: the weeks doc reads back unchanged at schema 4');

// 5 (clear and json_schema): a seal may add clear and must drop json_schema
const nsC = `local/wk/c${run}`;
const JS = { key: 'notes/{id}', sealed: false, json_schema: { type: 'object' } };
expectSchema(await init(nsC, manifest(2, { notes: JS })), 2, '5: init a plain collection with a json_schema');
expect(await init(nsC, manifest(3, { notes: { ...JS, sealed: true } })), 422, undefined, '5: sealing and keeping json_schema is refused');
expectSchema(await init(nsC, manifest(3, { notes: { key: 'notes/{id}', sealed: true, clear: ['title'] } })), 3, '5: sealing with json_schema dropped and clear added');

// 7. two concurrent schema-3 inits on a fresh schema-2 namespace
const nsD = `local/wk/d${run}`;
expectSchema(await init(nsD, manifest(2, { weeks: WEEKS, checks: CHECKS })), 2, '7: init schema 2');
const racers = await Promise.all([1, 2, 3, 4].map(() => init(nsD, manifest(3, { weeks: WEEKS, checks: CHECKS, variations: VARIATIONS }))));
check(racers.every(r => r.status === 200 && r.body?.schema === 3), `7: four concurrent schema-3 inits all give 200 schema 3: ${racers.map(r => r.status).join(',')}`);

console.log(failures ? `\n${failures} FAILED` : '\nall ok');
process.exit(failures ? 1 : 0);
