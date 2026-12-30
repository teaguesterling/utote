// The adapter on the OAuth routes (CONTRACT §12, "The adapter"): a code is redeemed through POST /oauth/token with PKCE,
// the refresh token is kept in the ds-keys record beside the key and never in Web Storage, and a grant in its last 10% of life
// is refreshed. Against a real daemon, with the browser's storage stood in: Web Storage as maps, IndexedDB as one object store.
// e2e/test_oauth_browser.py runs the same flow in real browsers.
import assert from 'node:assert/strict';
import { test, beforeEach, afterEach } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN, HOST = new URL(BASE).host;
const APP = 'https://app.example', ADMIN = { 'Tailscale-User-Login': 'owner@example.com' };   // run_adapter.sh names this admin of conf/
const DAY = 86400e3, REFRESH = /^dr_[A-Za-z0-9_-]{43}$/;
const realFetch = globalThis.fetch;
const unique = () => Math.random().toString(36).slice(2, 12);
const b64url = bytes => Buffer.from(bytes).toString('base64url');
const sha256 = async text => b64url(new Uint8Array(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))));
const claims = proof => JSON.parse(Buffer.from(proof.split('.')[1], 'base64url').toString());

// One database with one object store. Values are cloned, as IndexedDB clones them. Each request answers in a later task, and a
// transaction completes when its last request has answered, so a request made in an onsuccess joins the same transaction.
function fakeIndexedDB() {
  const rows = new Map(), opened = [];
  const db = {
    createObjectStore() {}, close() {},
    transaction(_, mode) {
      let waiting = 0, finished = false;
      const tx = {};
      const op = (write, run) => {
        if (write && mode !== 'readwrite') throw new Error('ReadOnlyError');
        waiting++;
        const request = {};
        setTimeout(() => {
          request.result = run();
          waiting--;
          request.onsuccess?.();
          setTimeout(() => { if (!waiting && !finished) { finished = true; tx.oncomplete?.(); } });
        });
        return request;
      };
      const os = {
        get: k => op(false, () => structuredClone(rows.get(k))),
        put: (v, k) => op(true, () => { rows.set(k, structuredClone(v)); return k; }),
        delete: k => op(true, () => { rows.delete(k); }),
      };
      tx.objectStore = () => os;
      return tx;
    },
  };
  return { rows, opened, open: name => { opened.push(name); const o = {}; setTimeout(() => { o.result = db; o.onsuccess(); }); return o; } };
}

let page;   // this test's browser: { session, local, rows, sent }
const shelf = map => ({ getItem: k => map.get(k) ?? null, setItem: (k, v) => map.set(k, String(v)), removeItem: k => map.delete(k), get length() { return map.size; }, key: i => [...map.keys()][i] ?? null });
beforeEach(() => {
  const session = new Map(), local = new Map(), idb = fakeIndexedDB(), sent = [];
  globalThis.sessionStorage = shelf(session);
  globalThis.localStorage = shelf(local);
  globalThis.indexedDB = idb;
  globalThis.location = { href: `${APP}/page`, pathname: '/page', search: '', hash: '', origin: APP };
  globalThis.history = { replaceState: (_, __, url) => { const u = new URL(url, APP); location.search = u.search; location.hash = ''; location.href = u.href; } };
  // A browser sends the page's Origin. Node's fetch sends none, so add it, as the store checks it against the code's origin.
  globalThis.fetch = (url, opts = {}) => { sent.push({ url: String(url), method: opts.method ?? 'GET', headers: { ...opts.headers }, body: opts.body === undefined ? undefined : String(opts.body) }); return realFetch(url, { ...opts, headers: { ...opts.headers, Origin: APP } }); };
  page = { session, local, rows: idb.rows, opened: idb.opened, sent };
});
afterEach(() => {
  globalThis.fetch = realFetch;
  for (const name of ['sessionStorage', 'localStorage', 'indexedDB', 'history', 'location']) delete globalThis[name];
});

async function api(method, path, body, headers = { Authorization: `Bearer ${ROOT}` }) {
  const r = await realFetch(BASE + path, { method, headers: { ...headers, 'Content-Type': 'application/json' }, body: body && JSON.stringify(body) });
  assert.ok(r.ok, `${method} ${path} -> ${r.status} ${await r.clone().text()}`);
  return r.json();
}
async function fresh() {
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  await api('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { kv: {} } });
  return { app, ns };
}
// The person approves at the store's connect page, which posts what GET /connect was given, and the store sends the tab back.
async function approve(start, ns, rights = ['write']) {
  const q = new URL(start).searchParams;
  const form = { app: q.get('app'), ns, rights, return: q.get('return') };
  for (const name of ['dpop_jkt', 'code_challenge', 'code_challenge_method']) if (q.has(name)) form[name] = q.get(name);
  const { redirect } = await api('POST', '/connect/approve', form, ADMIN);
  const back = new URL(redirect);
  location.href = back.href; location.search = back.search; location.hash = back.hash;
  return back.hash.slice('#code='.length);
}
// Page load, the person's choice, the store's page, and the page load after the redirect.
async function connectFlow(ns, { rights } = {}) {
  assert.equal(await Store.fromLocation(HOST), null, 'nothing is connected yet');
  const start = Store.connectUrl(HOST, ns.split('/')[1]);
  const during = page.session.get('ds_state_verifier') ?? null;
  await approve(start, ns, rights);
  const store = await Store.fromLocation(HOST);
  return { start: new URL(start).searchParams, during, store };
}
const tokenRequests = () => page.sent.filter(s => s.url === `${BASE}/oauth/token`);
const record = async store => page.rows.get(await sha256(store.token));
const json = (status, body) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });
// Answers /oauth/token with answer(), records the request, and passes every other request on.
function tokenRoute(answer) {
  const wrapped = globalThis.fetch;
  globalThis.fetch = (url, opts) => String(url) === `${BASE}/oauth/token` ? (page.sent.push({ url: String(url), headers: { ...opts?.headers } }), answer()) : wrapped(url, opts);
  return () => { globalThis.fetch = wrapped; };
}
// As if 89 of 90 days had passed: the next request finds the grant due.
async function makeDue(store) {
  const name = await sha256(store.token);
  page.rows.set(name, { ...page.rows.get(name), issued: Date.now() - 89 * DAY, expires: Date.now() + DAY });
  return name;
}
const webStorage = () => [...page.local.values(), ...page.session.values()].join('\n');

// First in this file, because the module's PKCE values do not exist until the first fromLocation of the process.
test('a connectUrl before page load sends no challenge, and the redeem then sends no verifier', async () => {
  const { ns } = await fresh();
  page.session.set('ds_state_verifier', 'v'.repeat(43));   // left by an earlier flow in this tab
  const start = new URL(Store.connectUrl(HOST, ns.split('/')[1]));
  assert.equal(start.searchParams.has('code_challenge'), false);
  assert.equal(page.session.has('ds_state_verifier'), false, 'a verifier from another flow must not reach this redeem');
  await approve(start.href, ns);
  const store = await Store.fromLocation(HOST);   // a verifier on a code with no challenge is 400 invalid_grant
  assert.equal(store.ns, ns);
  const [redeem] = tokenRequests();
  assert.equal(new URLSearchParams(redeem.body).has('code_verifier'), false);
});

test('a connect redeems through /oauth/token with PKCE, and the verifier lives in sessionStorage only during the flow', async () => {
  const { ns } = await fresh();
  const { start, during, store } = await connectFlow(ns);
  assert.equal(start.get('code_challenge_method'), 'S256');
  assert.match(start.get('code_challenge'), /^[A-Za-z0-9_-]{43}$/);
  assert.ok(during, 'connectUrl keeps the verifier beside ds_state');
  assert.equal(await sha256(during), start.get('code_challenge'), 'the challenge is the S256 of the verifier');
  assert.equal(page.session.has('ds_state_verifier'), false, 'the verifier is removed after the redeem');
  assert.equal(page.sent.some(s => s.url.endsWith('/connect/redeem')), false);
  const [redeem] = tokenRequests();
  assert.equal(redeem.method, 'POST');
  assert.match(redeem.headers['Content-Type'], /^application\/x-www-form-urlencoded/);
  const form = new URLSearchParams(redeem.body);
  assert.equal(form.get('grant_type'), 'authorization_code');
  assert.equal(form.get('code_verifier'), during);
  assert.equal('Authorization' in redeem.headers, false, 'a redeem sends no token');
  const proof = claims(redeem.headers.DPoP);
  assert.equal(proof.htu, `${BASE}/oauth/token`);
  assert.equal('ath' in proof, false);
  assert.equal(store.ns, ns);
  assert.equal((await store.req('GET', '/whoami')).bound, true);
  assert.equal(page.local.get('ds'), `ds://${store.token}@${HOST}/${ns}`);
});

test('the refresh token is kept in the ds-keys record beside the key, and never in Web Storage', async () => {
  const { ns } = await fresh();
  const { store } = await connectFlow(ns);
  const kept = await record(store);
  assert.match(kept.refresh, REFRESH);
  assert.ok(kept.keyPair?.privateKey, 'beside the key');
  assert.ok(Math.abs(kept.expires - kept.issued - 90 * DAY) < 60e3, 'the life of the token reply: 90 days for a write grant');
  assert.equal(webStorage().includes('dr_'), false);
  await store.refreshIfDue(kept.issued + 0.95 * (kept.expires - kept.issued));
  assert.equal(webStorage().includes('dr_'), false, 'nor after a refresh');
});

test('Store.redeem returns the connection string, and the code_verifier goes in the form', async () => {
  const { ns, app } = await fresh();
  const verifier = b64url(crypto.getRandomValues(new Uint8Array(32)));
  const back = `${APP}/page`;
  const { redirect } = await api('POST', '/connect/approve', { app, ns, rights: ['read'], return: back, code_challenge: await sha256(verifier), code_challenge_method: 'S256' }, ADMIN);
  const code = new URL(redirect).hash.slice('#code='.length);
  const cs = await Store.redeem(HOST, code, undefined, verifier);
  assert.match(cs, new RegExp(`^ds://ds_[A-Za-z0-9_-]{43}@${HOST}/${ns}$`));
});

test('refreshIfDue does nothing at 50% of the life, and refreshes at 95%', async () => {
  const { ns } = await fresh();
  const { store } = await connectFlow(ns);
  const before = await record(store), life = before.expires - before.issued, saved = page.local.get('ds');
  const asked = tokenRequests().length;
  assert.equal(await store.refreshIfDue(before.issued + 0.5 * life), false);
  assert.equal(tokenRequests().length, asked, 'no request at half the life');
  assert.equal(await store.refreshIfDue(before.issued + 0.95 * life), true);
  const [refresh] = tokenRequests().slice(asked);
  const form = new URLSearchParams(refresh.body);
  assert.equal(form.get('grant_type'), 'refresh_token');
  assert.equal(form.get('refresh_token'), before.refresh);
  assert.equal('Authorization' in refresh.headers, false, 'a refresh carries the proof only, never Bearer beside DPoP');
  const proof = claims(refresh.headers.DPoP);
  assert.equal(proof.htu, `${BASE}/oauth/token`);
  assert.equal('ath' in proof, false);
  const after = await record(store);
  assert.match(after.refresh, REFRESH);
  assert.notEqual(after.refresh, before.refresh, 'a new refresh token replaces the old one');
  // expires is issued + expires_in * 1000, and the store gives expires_in in whole seconds from a timestamp that it cuts to the second. Two grants
  // issued a little apart can differ by one second the wrong way (measured under load: issued +242 ms, expires -758 ms). So a new life
  // is judged to the second.
  assert.ok(after.expires >= before.expires - 1000, 'a new life');
  assert.ok(after.keyPair?.privateKey, 'the key stays');
  assert.equal(page.local.get('ds'), saved, 'the same access token, so the same string');
  assert.equal((await store.req('GET', '/whoami')).bound, true);
});

test('a request in the last tenth of the life refreshes first, also for a store opened from the saved string', async () => {
  const { ns } = await fresh();
  const { store } = await connectFlow(ns);
  const name = await sha256(store.token), old = page.rows.get(name);
  page.rows.set(name, { ...old, issued: Date.now() - 89 * DAY, expires: Date.now() + DAY });   // as if 89 days had passed
  const again = await Store.connect(page.local.get('ds'));
  assert.equal(again.can('write'), true);
  const now = page.rows.get(name);
  assert.notEqual(now.refresh, old.refresh, 'the probe in connect refreshed first');
  assert.ok(now.expires > Date.now() + 80 * DAY);
  const asked = tokenRequests().length;
  await again.req('GET', '/whoami');
  assert.equal(tokenRequests().length, asked, 'not due any more, so no request');
});

test('two tabs that refresh at once both keep working, and the grant is not revoked', async () => {
  const { ns } = await fresh();
  const { store: a } = await connectFlow(ns);
  const b = await Store.connect(page.local.get('ds'));   // a second tab: the same string and the same record
  const name = await sha256(a.token), first = page.rows.get(name), due = first.issued + 0.95 * (first.expires - first.issued);
  const both = await Promise.all([a.refreshIfDue(due), b.refreshIfDue(due)]);
  assert.ok(both.includes(true), String(both));
  // Make the race certain: tab B read the record before tab A wrote it, so it sends the token that A's refresh replaced.
  const current = page.rows.get(name).refresh;
  assert.notEqual(current, first.refresh);
  page.rows.set(name, first);
  assert.equal(await b.refreshIfDue(due), true);
  assert.equal(page.rows.get(name).refresh, current, 'the store answers a replaced token from the same key with the current pair');
  assert.equal(await a.refreshIfDue(due), true, 'the current token still refreshes');
  assert.equal((await a.req('GET', '/whoami')).bound, true);
  assert.equal((await b.req('GET', '/whoami')).bound, true);
});

test('a refused refresh leaves the connection as it was, says to connect again, and repeats no token', async () => {
  const { ns } = await fresh();
  const { store } = await connectFlow(ns);
  const name = await sha256(store.token), unknown = 'dr_' + 'A'.repeat(43);
  page.rows.set(name, { ...page.rows.get(name), refresh: unknown });
  const kept = page.rows.get(name), saved = page.local.get('ds'), due = kept.issued + 0.95 * (kept.expires - kept.issued);
  await assert.rejects(store.refreshIfDue(due), e => {
    assert.equal(e.status, 400); assert.equal(e.code, 'invalid_grant');
    assert.match(e.hint, /connect this device again/i);
    for (const text of [e.message, e.hint]) for (const secret of [unknown, store.token]) assert.equal(text.includes(secret), false);
    return true;
  });
  assert.deepEqual(page.rows.get(name), kept, 'the record stays');
  assert.equal(page.local.get('ds'), saved, 'the string stays');
  assert.equal((await store.req('GET', '/whoami')).bound, true, 'the grant is still valid, so requests still work');
  // Before a request, a refused refresh does not fail the request. It is kept on the store, and not tried on every request.
  page.rows.set(name, { ...kept, issued: Date.now() - 89 * DAY, expires: Date.now() + DAY });
  const later = await Store.connect(saved);
  assert.equal(later.refreshError?.code, 'invalid_grant');
  const asked = tokenRequests().length;
  await later.req('GET', '/whoami');
  assert.equal(tokenRequests().length, asked);
});

test('an older store with no /oauth/token still connects through /connect/redeem', async () => {
  // A browser cannot read an older store's 404, because the store sends no CORS headers for a route it does not have. fetch rejects instead.
  for (const answer of [() => new Response(JSON.stringify({ error: 'not_found', message: 'no route' }), { status: 404, headers: { 'Content-Type': 'application/json' } }),
    () => Promise.reject(new TypeError('Failed to fetch'))]) {
    const wrapped = globalThis.fetch;
    // An older store has neither route: discovery answers the same way as the token endpoint.
    globalThis.fetch = (url, opts) => /\/oauth\/token$|\/\.well-known\/oauth-authorization-server$/.test(String(url)) ? (page.sent.push({ url: String(url) }), answer()) : wrapped(url, opts);
    const { ns } = await fresh();
    page.local.clear(); page.session.clear(); page.rows.clear();
    const { during, store } = await connectFlow(ns);
    globalThis.fetch = wrapped;
    assert.equal(store.ns, ns);
    assert.equal((await store.req('GET', '/whoami')).bound, true);
    const redeem = page.sent.findLast(s => s.url === `${BASE}/connect/redeem`);
    assert.deepEqual(JSON.parse(redeem.body), { code: JSON.parse(redeem.body).code, code_verifier: during }, 'the alias takes the verifier too');
    assert.equal(claims(redeem.headers.DPoP).htu, `${BASE}/connect/redeem`, 'a proof made for the alias');
    assert.equal((await record(store)).refresh, undefined, 'the alias gives no refresh token');
    assert.equal(await store.refreshIfDue(Date.now() + 365 * DAY), false);
  }
});

test('a refusal from /oauth/token is not retried on /connect/redeem', async () => {
  await assert.rejects(Store.redeem(HOST, 'not-a-code'), e => e.status === 400 && e.code === 'invalid_grant');
  assert.equal(page.sent.some(s => s.url.endsWith('/connect/redeem')), false);
});

test('an invite code carries no challenge, so its redeem sends no verifier, and its bound grant gets a refresh token', async () => {
  const { ns } = await fresh();
  assert.equal(await Store.fromLocation(HOST), null);
  Store.connectUrl(HOST, 'unrelated');   // a verifier waits in this tab for another flow
  const { code } = await api('POST', '/invites', { ns, rights: ['read'], max_uses: 1, return: `${APP}/page` });
  const { redirect } = await api('POST', `/invites/${code}/redeem`, { principal: { kind: 'human', name: 'guest' } }, {});
  location.hash = new URL(redirect).hash; location.search = '';
  const store = await Store.fromLocation(HOST, { confirmInvite: async () => true });
  assert.equal(store.ns, ns);
  const [redeem] = tokenRequests();
  assert.equal(new URLSearchParams(redeem.body).has('code_verifier'), false);
  assert.match((await record(store)).refresh, REFRESH);
});

test('a store with a transport never refreshes and opens no ds-keys', async () => {
  const store = new Store({ token: 'ds_x', host: HOST, ns: 'conf/a/b', transport: async () => new Response('{}'), key: { privateKey: {}, publicKey: {} } });
  assert.equal(await store.refreshIfDue(Date.now() + 365 * DAY), false);
  assert.deepEqual(page.opened, []);
});

test('a modern store that loses one token reply is not sent to /connect/redeem', async () => {
  // Without the reply, the adapter cannot tell an older store from a modern one that failed once. Discovery tells them apart:
  // a modern store answers it to any origin. The alias would make a grant with no refresh token, which ends silently in 90 days.
  const { ns } = await fresh();
  const restore = tokenRoute(() => Promise.reject(new TypeError('Failed to fetch')));
  try { await assert.rejects(connectFlow(ns), e => e instanceof TypeError); } finally { restore(); }
  assert.ok(page.sent.some(s => s.url === `${BASE}/.well-known/oauth-authorization-server`), 'discovery is asked');
  assert.equal(page.sent.some(s => s.url.endsWith('/connect/redeem')), false);
});

test('a failed redeem removes the verifier, and each connectUrl gets its own challenge', async () => {
  const { ns } = await fresh();
  assert.equal(await Store.fromLocation(HOST), null);
  const challenge = u => new URL(u).searchParams.get('code_challenge');
  const first = Store.connectUrl(HOST, 'other-flow');
  await new Promise(done => setTimeout(done, 50));
  const second = Store.connectUrl(HOST, ns.split('/')[1]);
  assert.ok(challenge(second), 'a new challenge is ready');
  assert.notEqual(challenge(second), challenge(first), 'a verifier serves one authorization request (RFC 7636 §4.1)');
  await approve(second, ns);
  const restore = tokenRoute(() => json(400, { error: 'invalid_grant', message: 'refused' }));
  try { await assert.rejects(Store.fromLocation(HOST), e => e.code === 'invalid_grant'); } finally { restore(); }
  assert.equal(page.session.has('ds_state_verifier'), false);
  assert.equal(page.sent.some(s => s.url.endsWith('/connect/redeem')), false, 'a readable refusal is not retried on the alias');
});

test('a refresh reply with another token, or with no refresh token, is refused and changes nothing', async () => {
  const { ns } = await fresh();
  const { store } = await connectFlow(ns);
  const name = await sha256(store.token), kept = page.rows.get(name), saved = page.local.get('ds');
  const due = kept.issued + 0.95 * (kept.expires - kept.issued);
  for (const reply of [{ access_token: 'ds_' + 'B'.repeat(43), token_type: 'DPoP', expires_in: 7776000, refresh_token: 'dr_' + 'C'.repeat(43) },
    { access_token: store.token, token_type: 'DPoP', expires_in: 7776000 }]) {
    const restore = tokenRoute(() => json(200, reply));
    try { await assert.rejects(store.refreshIfDue(due), e => e.status === 502 && e.code === 'refresh_failed'); } finally { restore(); }
    assert.deepEqual(page.rows.get(name), kept, 'the record stays');
    assert.equal(page.local.get('ds'), saved, 'the string stays');
  }
});

test('a refresh refusal that the page cannot read is reported as refresh_unreadable, and not tried before every request', async () => {
  // A store sends no CORS headers on an unknown refresh token (CONTRACT §0), so a browser's fetch rejects as if offline.
  // The request after it reaches the store, so the store was reachable and its answer was unreadable.
  const { ns } = await fresh();
  const { store } = await connectFlow(ns);
  await makeDue(store);
  const restore = tokenRoute(() => Promise.reject(new TypeError('Failed to fetch')));
  try {
    const later = await Store.connect(page.local.get('ds'));
    assert.equal(later.refreshError?.code, 'refresh_unreadable');
    assert.match(later.refreshError.hint, /connect this device again/i);
    const asked = tokenRequests().length;
    assert.equal((await later.req('GET', '/whoami')).bound, true);
    assert.equal(tokenRequests().length, asked, 'no refresh before every request');
  } finally { restore(); }
});

test('a refresh that hangs does not hold the requests behind it', { timeout: 20000 }, async () => {
  const { ns } = await fresh();
  const { store } = await connectFlow(ns);
  await makeDue(store);
  const restore = tokenRoute(() => new Promise(() => {}));
  try {
    let started = Date.now();
    const later = await Store.connect(page.local.get('ds'));
    assert.ok(Date.now() - started < 15000, `the probe waited ${Date.now() - started} ms`);
    // A request that waits for a refresh sets a timer of REFRESH_WAIT_MS (3 s). Whether one was set does not depend on how slow the machine is, as
    // the time the request took does.
    const waits = [], realSet = globalThis.setTimeout;
    globalThis.setTimeout = (fn, ms, ...rest) => { if (ms >= 2500) waits.push(ms); return realSet(fn, ms, ...rest); };
    try { await later.req('GET', '/whoami'); } finally { globalThis.setTimeout = realSet; }
    assert.deepEqual(waits, [], 'a refresh still in flight does not hold the next request');
  } finally { restore(); }
});

test('a store opened with its key passed in still refreshes', async () => {
  const { ns } = await fresh();
  const { store } = await connectFlow(ns);
  const name = await makeDue(store), old = page.rows.get(name);
  await Store.connect(page.local.get('ds'), { key: old.keyPair });
  assert.notEqual(page.rows.get(name).refresh, old.refresh);
});

test("an older store's reply that is not JSON is refused with its status", async () => {
  const wrapped = globalThis.fetch;
  try {
    globalThis.fetch = async url => String(url).endsWith('/connect/redeem') ? new Response('<html>Bad Gateway</html>', { status: 502 }) : json(404, { error: 'not_found', message: 'no route' });
    await assert.rejects(Store.redeem(HOST, 'some-code'), e => e.status === 502);
  } finally { globalThis.fetch = wrapped; }
});

// Only a fetch rejection or a readable 404 means an older store. Any other readable reply is an answer from a store that could be modern.
for (const [name, reply] of [['503', () => json(503, { error: 'unavailable', message: 'try later' })],
  ['200 with an HTML body', () => new Response('<html>Welcome</html>', { status: 200, headers: { 'Content-Type': 'text/html' } })]]) {
  test(`a discovery reply of ${name} gives the original error and never takes the alias`, async () => {
    const wrapped = globalThis.fetch, asked = [];
    try {
      globalThis.fetch = (url, opts) => {
        const u = String(url);
        asked.push(u);
        if (u.endsWith('/.well-known/oauth-authorization-server')) return Promise.resolve(reply());
        if (u.endsWith('/oauth/token')) return Promise.resolve(json(404, { error: 'not_found', message: 'no route' }));
        if (u.endsWith('/connect/redeem')) return Promise.resolve(json(200, { connection_string: `ds://t@${HOST}/a/b/c` }));
        return wrapped(url, opts);
      };
      await assert.rejects(Store.redeem(HOST, 'some-code'), e => e.status === 404 && e.code === 'not_found');
      assert.equal(asked.some(u => u.endsWith('/connect/redeem')), false, 'the alias was asked');
    } finally { globalThis.fetch = wrapped; }
  });
}

test('a discovery request that hangs gives the original error and never takes the alias', { timeout: 20000 }, async () => {
  // Silence is not permission: a modern store that answers slowly would otherwise get a grant with no refresh token.
  const wrapped = globalThis.fetch, asked = [];
  try {
    globalThis.fetch = (url, opts) => {
      const u = String(url);
      asked.push(u);
      if (u.endsWith('/.well-known/oauth-authorization-server')) return new Promise(() => {});
      if (u.endsWith('/oauth/token')) return Promise.resolve(json(404, { error: 'not_found', message: 'no route' }));
      if (u.endsWith('/connect/redeem')) return Promise.resolve(json(200, { connection_string: `ds://t@${HOST}/a/b/c` }));
      return wrapped(url, opts);
    };
    const started = Date.now();
    await assert.rejects(Store.redeem(HOST, 'some-code'), e => e.status === 404 && e.code === 'not_found');
    assert.ok(Date.now() - started < 8000, `the redeem waited ${Date.now() - started} ms`);
    assert.equal(asked.some(u => u.endsWith('/connect/redeem')), false, 'the alias was asked');
  } finally { globalThis.fetch = wrapped; }
});
