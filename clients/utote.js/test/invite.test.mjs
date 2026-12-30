// store.invite({ rights, maxUses, returnTo, expires }): a typed POST /invites. Roadmap B6, the planner app's ask 2.3.
// Why: the page built the body by hand (ns, rights, max_uses, return) and then guessed the reply's field: r.url || r.link ||
// r.invite_url. CONTRACT:253 says the reply is {code, url}, and both servers send exactly that. invite() sends the body and returns
// the reply unchanged, so a server bug stays visible (utote.php's relay url, roadmap). It checks only types. Which rights,
// uses, origins and lives are allowed is the server's rule (§6 invite), so the client does not copy it and cannot lag the spec.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';

globalThis.crypto ??= webcrypto;
const BASE = process.env.DS_BASE_URL, ROOT = process.env.DS_ROOT_TOKEN;
const unique = () => Math.random().toString(36).slice(2, 12);

function stubbed(reply = { code: 'c0de', url: 'https://stub.example/connect?invite=c0de' }) {
  const sent = [];
  const transport = async (url, init) => { sent.push({ url, method: init.method, body: init.body && JSON.parse(init.body) }); return new Response(JSON.stringify(reply), { status: 200, headers: { 'Content-Type': 'application/json' } }); };
  return { store: new Store({ token: 't', host: 'stub.example', ns: 'a/b/c', transport }), sent };
}

test('invite sends POST /invites with this store\'s namespace and every option given', async () => {
  const { store, sent } = stubbed();
  await store.invite({ rights: ['write'], maxUses: 1, returnTo: 'https://app.example/', expires: '2026-11-12T00:00:00Z' });
  assert.equal(sent.length, 1);
  assert.equal(sent[0].method, 'POST');
  assert.match(sent[0].url, /\/invites$/);
  assert.deepEqual(sent[0].body, { ns: 'a/b/c', rights: ['write'], max_uses: 1, return: 'https://app.example/', expires: '2026-11-12T00:00:00Z' });
});

test('max_uses defaults to 1, and an option not given is not sent', async () => {
  const { store, sent } = stubbed();
  await store.invite({ rights: ['read'] });
  assert.deepEqual(sent[0].body, { ns: 'a/b/c', rights: ['read'], max_uses: 1 });
  assert.deepEqual(Object.keys(sent[0].body).sort(), ['max_uses', 'ns', 'rights']);
});

test('a maxUses above 1 is sent as given: how many uses are allowed is the server\'s rule', async () => {
  const { store, sent } = stubbed();
  await store.invite({ rights: ['write'], maxUses: 3 });
  assert.equal(sent[0].body.max_uses, 3);
});

test('the reply comes back unchanged, extra fields included', async () => {
  const reply = { code: 'c0de', url: 'https://stub.example/connect?invite=c0de', provider_note: 'kept' };
  const { store } = stubbed(reply);
  assert.deepEqual(await store.invite({ rights: ['write'] }), reply);
});

test('options of the wrong type are refused with invalid_options, and nothing is sent', async () => {
  const { store, sent } = stubbed();
  const bad = [undefined, 'write', ['write'], { rights: 'write' }, { rights: [] }, { rights: [1] }, { rights: ['write'], maxUses: 0 },
    { rights: ['write'], maxUses: 1.5 }, { rights: ['write'], maxUses: '1' }, { rights: ['write'], returnTo: 42 },
    { rights: ['write'], expires: new Date() }, { rights: ['write'], ns: 'other/ns/x' }, { rights: ['write'], max_uses: 1 }];
  for (const options of bad) {
    await assert.rejects(store.invite(options), e => e.status === 422 && e.code === 'invalid_options', JSON.stringify(options) ?? String(options));
  }
  assert.equal(sent.length, 0);
});

test('against a store: a grant with invite gets {code, url}, and url opens the invite page', async () => {
  const app = `app-${unique()}`, ns = `conf/${app}/i-${unique()}`;
  const root = (method, path, body) => fetch(BASE + path, { method, headers: { Authorization: `Bearer ${ROOT}`, 'Content-Type': 'application/json' }, body: JSON.stringify(body) }).then(r => r.json());
  await root('POST', `/ns/${ns}/init`, { app, schema: 1, needs: { docs: { checks: { key: 'checks/{monday}', sealed: false } } } });
  const g = await root('POST', '/grants', { ns, principal: { kind: 'device', name: `tab-${unique()}` }, rights: ['write', 'invite'] });
  const store = await Store.connect(g.connection_string);
  const r = await store.invite({ rights: ['write'] });
  assert.equal(typeof r.code, 'string');
  assert.ok(r.url.includes(`/connect?invite=${r.code}`), r.url);
});
