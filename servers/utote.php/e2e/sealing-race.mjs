// A write that meets a sealing init at the namespace row lock (datastore CONTRACT §11). The write reads the manifest while the
// collection is plain, and it gets the lock after the init has sealed it. It must get the same answer as a write that comes after
// the init, and no plain body may land in the sealed collection.
// The order is forced, not timed: a second database session holds the row lock, and each request is seen waiting for that lock
// before the next step. InnoDB gives a row lock in the order of the queue.
// Usage: ./run-local.sh up (with TEST_ALLOW_PLAIN_AT_INIT=1, so plain collections take writes), then: node e2e/sealing-race.mjs
// Env: RELAY (default http://127.0.0.1:18900), ROOT (default root-for-tests), POD (default relay-spike).
import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { createInterface } from 'node:readline';

const RELAY = process.env.RELAY || 'http://127.0.0.1:18900';
const ROOT = process.env.ROOT || 'root-for-tests';
const POD = process.env.POD || 'relay-spike';
const run = randomBytes(4).toString('hex');

let failures = 0;
const check = (ok, what) => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); if (!ok) failures++; };

async function call(method, path, body, headers = {}, token = ROOT) {
  const res = await fetch(RELAY + path, {
    method,
    headers: { Authorization: `Bearer ${token}`, ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  return { status: res.status, body: await res.json() };
}
const show = r => `${r.status} ${r.body?.error ?? 'ok'}`;
async function must(promise, what) {
  const r = await promise;
  if (r.status !== 200) throw new Error(`setup, ${what}: ${r.status} ${JSON.stringify(r.body)}`);
  return r.body;
}

// One long database session. Each statement ends with a marker row, so ask() returns when the server has answered it.
const db = spawn('podman', ['exec', '-i', `${POD}-db`, 'mariadb', '-urelay', '-prelay-local', 'relay', '-N', '--unbuffered'], { stdio: ['pipe', 'pipe', 'inherit'] });
const lines = createInterface({ input: db.stdout })[Symbol.asyncIterator]();
let asked = 0;
async function ask(sql) {
  const marker = `done-${++asked}`, out = [];
  db.stdin.write(`${sql};\nSELECT '${marker}';\n`);
  for (;;) {
    const { value, done } = await lines.next();
    if (done) throw new Error(`the database session ended at: ${sql}`);
    if (value === marker) return out;
    out.push(value);
  }
}
/** Waits until n requests are inside a locking read of a namespaces row. The held lock means that none of them can pass it. */
async function waiting(n) {
  for (let i = 0; i < 200; i++) {
    const [count] = await ask("SELECT COUNT(*) FROM information_schema.processlist WHERE id <> CONNECTION_ID() AND info LIKE 'SELECT%FROM namespaces WHERE ns = %FOR UPDATE'");
    if (Number(count) === n) return;
    await new Promise(r => setTimeout(r, 50));
  }
  throw new Error(`${n} requests did not reach the row lock`);
}
/** Sends first, then second, so that they queue for the lock of ns in that order, and then releases the lock. */
async function inOrder(ns, first, second) {
  await ask('START TRANSACTION');
  await ask(`SELECT ns FROM namespaces WHERE ns = '${ns}' FOR UPDATE`);
  const a = first(); await waiting(1);
  const b = second(); await waiting(2);
  await ask('COMMIT');
  return Promise.all([a, b]);
}

const manifest = (schema, sealed) => ({ app: 'race', schema, needs: { docs: { notes: { key: 'notes/{id}', sealed } } } });
const init = (ns, schema, sealed) => call('POST', `/ns/${ns}/init`, manifest(schema, sealed));
const envelope = ver => ({ clear: {}, meta: { ver, parents: [] }, sealed: { v: 1, alg: 'A256GCM', kid: 'k1', iv: 'aXY', ct: 'Y3Q' } });
const PLAIN = { text: 'readable' };
const doc = ns => `/ns/${ns}/docs/notes/notes/a`;
const liveBodies = async ns => (await must(call('GET', `/ns/${ns}/docs/notes?bodies=1`), 'list')).items.map(i => i.body);

/** write(ns, token) runs once against the race and once more after the init. tombstone: the document was written and deleted before. */
async function raced(name, status, error, write, { tombstone = false, insert = false } = {}) {
  const ns = `local/race/r${run}${raced.count = (raced.count ?? 0) + 1}`;
  await must(init(ns, 1, false), 'init');
  if (tombstone) { await must(call('PUT', doc(ns), PLAIN), 'write'); await must(call('DELETE', doc(ns)), 'delete'); }
  const token = insert ? (await must(call('POST', '/grants', { ns, principal: { kind: 'agent', name: 'inserter' }, rights: ['insert'], collections: { notes: ['insert'] } }), 'grant')).token : ROOT;
  const [sealing, got] = await inOrder(ns, () => init(ns, 2, true), () => write(ns, token));
  check(sealing.status === 200 && sealing.body.schema === 2, `${name}: the init seals the collection: ${show(sealing)}`);
  check(got.status === status && got.body.error === error, `${name}: the raced write gives ${show(got)} (wanted ${status} ${error ?? 'ok'})`);
  const bodies = await liveBodies(ns);
  check(bodies.every(b => b.sealed), `${name}: no plain body is in the sealed collection: ${JSON.stringify(bodies)}`);
  if (status !== 200) {
    const late = await write(ns, token);
    check(JSON.stringify(late) === JSON.stringify(got), `${name}: a write after the init gives the same reply: ${show(late)}`);
  }
}

try {
  const zero = { 'If-Version': '0' };
  await raced('PUT, no If-Version', 428, 'version_required', (ns, t) => call('PUT', doc(ns), PLAIN, {}, t));
  await raced('PUT, If-Version 0', 422, 'not_sealed', (ns, t) => call('PUT', doc(ns), PLAIN, zero, t));
  await raced('insert, If-Version 0', 422, 'not_sealed', (ns, t) => call('PUT', doc(ns), PLAIN, zero, t), { insert: true });
  await raced('PATCH', 422, 'sealed_collection', (ns, t) => call('PATCH', doc(ns), PLAIN, {}, t));
  // On a plain collection a tombstone counts as not existing, and on a sealed one it does not (CONTRACT §2).
  await raced('sealed PUT over a tombstone, If-Version 0', 409, 'conflict', (ns, t) => call('PUT', doc(ns), envelope(1), zero, t), { tombstone: true });
  await raced('DELETE of a tombstone, If-Version 0', 409, 'conflict', (ns, t) => call('DELETE', doc(ns), undefined, zero, t), { tombstone: true });
  await raced('sealed PUT, If-Version 0', 200, undefined, (ns, t) => call('PUT', doc(ns), envelope(1), zero, t));

  // The other order: the write gets the lock first, so the init must count its document.
  const ns = `local/race/w${run}`;
  await must(init(ns, 1, false), 'init');
  const [put, refused] = await inOrder(ns, () => call('PUT', doc(ns), PLAIN), () => init(ns, 2, true));
  check(put.status === 200, `write first: the plain PUT lands: ${show(put)}`);
  check(refused.status === 422 && refused.body.error === 'plain_documents_present', `write first: the init is refused: ${show(refused)}`);
} finally {
  db.stdin.end();
}

console.log(failures ? `\n${failures} FAILED` : '\nall ok');
process.exit(failures ? 1 : 0);
