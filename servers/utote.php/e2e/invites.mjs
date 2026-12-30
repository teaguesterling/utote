// End-to-end check of POST /invites on a relay (datastore CONTRACT §6, §7, §11). A relay has no /connect page, so the reply's url must be
// the link form <app URL>#code=<code>&invite=1&host=<host>, and its code an out-of-band code: single use, at most 24 hours, for the
// return origin only. Node and fetch only, no adapter.
// Usage: ./run-local.sh up, then: node e2e/invites.mjs
// Env: RELAY (default http://127.0.0.1:18900), ROOT (default root-for-tests).
import { randomBytes, webcrypto } from 'node:crypto';
const subtle = webcrypto.subtle;

const RELAY = process.env.RELAY || 'http://127.0.0.1:18900';
const ROOT = process.env.ROOT || 'root-for-tests';
const HOST = new URL(RELAY).host;
const run = randomBytes(4).toString('hex');

let failures = 0;
const check = (ok, what) => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); if (!ok) failures++; };

async function call(method, path, body, headers = {}, token = ROOT) {
  const res = await fetch(RELAY + path, {
    method,
    headers: { ...(token ? { Authorization: `Bearer ${token}` } : {}), ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}), ...headers },
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let json = null; try { json = JSON.parse(text); } catch {}
  return { status: res.status, body: json, code: json?.error, text };
}
const expect = (r, status, code, what) =>
  check(r.status === status && (code === undefined || r.code === code), `${what}: ${r.status}${r.code ? ' ' + r.code : ''}${r.status !== status ? ` (wanted ${status}) ${r.text.slice(0, 160)}` : ''}`);

const ns = `conf/invites-${run}/home`;
expect(await call('POST', `/ns/${ns}/init`, { app: `invites-${run}`, schema: 1, needs: { docs: { notes: { key: 'notes/{id}', sealed: false } } } }), 200, undefined, 'init');

const APP = 'https://app.example/notes/index.html';
const invite = body => call('POST', '/invites', { ns, rights: ['read'], ...body });

// The link form, not a dead /connect?invite= link.
const r = await invite({ return: `${APP}?x=1#old=fragment` });
expect(r, 200, undefined, 'an admin mints an invite with return');
const code = r.body?.code;
check(typeof code === 'string' && code.length >= 32, `the code is a long random string: ${JSON.stringify(code)}`);
check(r.body?.url === `${APP}?x=1#code=${code}&invite=1&host=${HOST}`, `url is the link form on the app's page: ${r.body?.url}`);
check(!String(r.body?.url).includes('/connect?invite='), 'url is not a /connect?invite= link');

// A relay's invite needs return, lasts at most 24 hours, and is single use.
expect(await invite({}), 422, 'invalid', 'no return');
expect(await invite({ return: 'http://app.example/' }), 422, 'invalid', 'a return that is not https or localhost');
const soon = new Date(Date.now() + 23 * 3600e3).toISOString().replace(/\.\d+Z$/, 'Z');
const late = new Date(Date.now() + 25 * 3600e3).toISOString().replace(/\.\d+Z$/, 'Z');
expect(await invite({ return: APP, expires: soon }), 200, undefined, 'expires within 24 hours');
expect(await invite({ return: APP, expires: late }), 422, 'invalid', 'expires over 24 hours');
expect(await invite({ return: APP, max_uses: 2 }), 422, 'invalid', 'max_uses other than 1');
expect(await invite({ return: APP, max_uses: 1 }), 200, undefined, 'max_uses 1');
// An invite carries no collections (CONTRACT §6): a scoped invite must be refused, never widened to the whole instance.
expect(await invite({ return: APP, collections: { notes: ['read'] } }), 422, 'not_offered', 'an invite with collections');

// Only admin on the ns may mint here: a write grant may not.
const writer = await call('POST', '/grants', { ns, principal: { kind: 'device', name: 'w' }, rights: ['write'] });
expect(await call('POST', '/invites', { ns, rights: ['read'], return: APP }, {}, writer.body?.token), 403, 'forbidden', 'a write grant mints no invite');

// A DPoP proof (RFC 9449) for one request, from a fresh P-256 key.
const b64u = b => Buffer.from(b).toString('base64url');
const keys = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
const { kty, crv, x, y } = await subtle.exportKey('jwk', keys.publicKey);
async function proof(method, path) {
  const head = b64u(JSON.stringify({ typ: 'dpop+jwt', alg: 'ES256', jwk: { kty, crv, x, y } }));
  const body = b64u(JSON.stringify({ htm: method, htu: RELAY + path, iat: Math.floor(Date.now() / 1000), jti: randomBytes(12).toString('hex') }));
  const sig = await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, keys.privateKey, new TextEncoder().encode(`${head}.${body}`));
  return `${head}.${body}.${b64u(sig)}`;
}

// The code redeems once, from the return origin only, with a proof (CONTRACT §7: an out-of-band code needs one), and the grant carries
// the invite's ns and rights and is bound to the proof's key.
const redeem = async (origin, { withProof = true, c = code } = {}) =>
  call('POST', '/connect/redeem', { code: c }, { Origin: origin, ...(withProof ? { DPoP: await proof('POST', '/connect/redeem') } : {}) }, null);
expect(await redeem('https://other.example'), 403, 'origin_refused', 'redeem from another origin');
expect(await redeem('https://app.example', { withProof: false }), 401, 'dpop_required', 'redeem with no proof');
const got = await redeem('https://app.example');
expect(got, 200, undefined, 'redeem from the return origin');
check(got.body?.ns === ns && JSON.stringify(got.body?.rights) === '["read"]', `the grant is for ${ns} with ["read"]: ${got.text.slice(0, 160)}`);
expect(await redeem('https://app.example'), 410, 'code_used', 'a second redeem');
const me = await call('GET', '/whoami', undefined, {}, got.body?.token);
check(me.status === 401 && me.code === 'dpop_required', `the grant is key-bound: a bare bearer call is refused: ${me.status} ${me.code}`);

console.log(failures ? `${failures} FAILED` : 'all ok');
process.exit(failures ? 1 : 0);
