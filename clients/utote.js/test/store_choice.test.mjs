// Where the data lives is the person's choice. An app names a default store, and a person can pick another.
// These fetches are recorded, because the promise is about which store hears a request, and when.
import assert from 'node:assert/strict';
import { test, beforeEach, afterEach } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';

globalThis.crypto ??= webcrypto;
const DEFAULT = 'default.example', OTHER = 'other.example:8443';
const realFetch = globalThis.fetch;
let asked;

beforeEach(() => {
  const session = new Map(), local = new Map();
  const shelf = map => ({ getItem: k => map.get(k) ?? null, setItem: (k, v) => map.set(k, String(v)), removeItem: k => map.delete(k) });
  globalThis.sessionStorage = shelf(session);
  globalThis.localStorage = shelf(local);
  globalThis.history = { replaceState: () => { location.hash = ''; location.search = ''; } };
  globalThis.location = { href: 'https://app.example/page', pathname: '/page', search: '', hash: '', origin: 'https://app.example' };
  asked = [];
  globalThis.fetch = async url => {
    const u = new URL(String(url));
    asked.push(u.host + u.pathname);
    const body = u.pathname === '/oauth/token'
      ? { access_token: 'ds_token', token_type: 'Bearer', connection_string: `ds://ds_token@${u.host}/home/app/main` }
      : { grants: [{ ns: 'home/app/main', rights: ['read', 'write'] }] };
    return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
  };
});
afterEach(() => {
  globalThis.fetch = realFetch;
  for (const name of ['sessionStorage', 'localStorage', 'history', 'location']) delete globalThis[name];
});

function returnFrom(start, code = 'real') {
  const back = new URL(new URL(start).searchParams.get('return'));
  location.search = back.search;
  location.hash = `#code=${code}`;
}

test('a code goes to the store the person chose, not the app default', async () => {
  // The redirect carries only the code. Sent to the default, it fails, or it hands one store's code to another.
  returnFrom(Store.connectUrl(OTHER, 'my-app'));
  const store = await Store.fromLocation(DEFAULT);
  assert.deepEqual(asked, [`${OTHER}/oauth/token`, `${OTHER}/whoami`], 'only the chosen store hears anything');
  assert.equal(store.ns, 'home/app/main');
  assert.equal(Store.where(), OTHER);
  assert.equal(sessionStorage.getItem('ds_state_host'), null, 'the choice lasts only across the redirect');
});

test('the saved connection string is the one record of where the data lives', async () => {
  returnFrom(Store.connectUrl(OTHER, 'my-app'));
  await Store.fromLocation(DEFAULT);
  asked.length = 0;
  await Store.fromLocation(DEFAULT);
  assert.deepEqual(asked, [`${OTHER}/whoami`], 'a later visit stays on the chosen store, whatever the default says');
});

test('with no saved store, nothing connects and no store hears a request', async () => {
  // A cleared browser looks like a first visit. Falling back here would write to the wrong store with an empty list on screen.
  assert.equal(await Store.fromLocation(DEFAULT), null);
  assert.deepEqual(asked, []);
  assert.equal(Store.where(), null);
});

test('a code with the wrong state reaches neither store, and the chosen host stays unused', async () => {
  Store.connectUrl(OTHER, 'my-app');
  location.search = '?ds_state=wrong'; location.hash = '#code=attacker';
  assert.equal(await Store.fromLocation(DEFAULT), null);
  assert.deepEqual(asked, []);
  assert.equal(localStorage.getItem('ds'), null);
});

test('a tab that began before this release still goes to the store it passes in', async () => {
  // A tab that began before this release has a state and no remembered host, and it still goes to the app's own store.
  returnFrom(Store.connectUrl(DEFAULT, 'my-app'));
  sessionStorage.removeItem('ds_state_host');
  await Store.fromLocation(DEFAULT);
  assert.equal(asked[0], `${DEFAULT}/oauth/token`);
});

test('validHost takes a host and an optional port, and nothing a URL could hide in', () => {
  for (const good of ['store.example.com', 'localhost:8787', '127.0.0.1:1', 'a-b.example']) assert.equal(Store.validHost(good), true, good);
  for (const bad of ['', ' ', 'a/b', 'a@b', 'https://a', 'a b', 'a:b', 'a?b', 'a#b', 'a\\b', '.', '..', '-a', 'a:', 'a:99999', null, undefined, 7]) {
    assert.equal(Store.validHost(bad), false, String(bad));
  }
});

test('connectUrl refuses a bad host before it stores anything', () => {
  // A person types this field. A slash would send them to a path the store did not offer.
  assert.throws(() => Store.connectUrl('evil.example/connect?x=', 'my-app'), e => e.code === 'invalid_host');
  assert.equal(sessionStorage.getItem('ds_state'), null);
  assert.equal(sessionStorage.getItem('ds_state_host'), null);
});

test('forget removes the string from this device, and where then has no answer', async () => {
  returnFrom(Store.connectUrl(OTHER, 'my-app'));
  await Store.fromLocation(DEFAULT);
  Store.forget();
  assert.equal(Store.where(), null);
  assert.equal(localStorage.getItem('ds'), null);
  assert.equal(await Store.fromLocation(DEFAULT), null);
});

test('where answers null for a string it cannot read, with no throw', () => {
  localStorage.setItem('ds', 'not a connection string');
  assert.equal(Store.where(), null);
  localStorage.setItem('ds', 'ds://t@a b/home/app/main');
  assert.equal(Store.where(), null, 'a string that parses, with a host that does not');
});

test('where and forget take the same key as fromLocation', async () => {
  localStorage.setItem('ds-b', `ds://t@${OTHER}/home/app/main`);
  assert.equal(Store.where({ key: 'ds-b' }), OTHER);
  assert.equal(Store.where(), null);
  Store.forget({ key: 'ds-b' });
  assert.equal(Store.where({ key: 'ds-b' }), null);
});

test('a code started for one key is left alone by a call for another', async () => {
  // Two stores on one page each start a flow. A code for the second must not land on the first, and must not be thrown away by it.
  returnFrom(Store.connectUrl(OTHER, 'my-app', { saveAs: 'second' }));
  localStorage.setItem('ds', `ds://first@${DEFAULT}/home/app/main`);
  await Store.fromLocation(DEFAULT);               // the first call on the page, for key 'ds'
  assert.equal(localStorage.getItem('ds'), `ds://first@${DEFAULT}/home/app/main`);
  assert.ok(location.hash.includes('code='), 'still there for the right call');
  await Store.fromLocation(DEFAULT, { key: 'second' });
  assert.match(localStorage.getItem('second'), /other\.example/);
  assert.equal(location.hash, '');
});

test('an invite tells the person which connection it would replace', async () => {
  // Accepting an invite overwrites the saved string. The person has to see what goes away, not only what arrives.
  localStorage.setItem('ds', `ds://first@${DEFAULT}/home/app/main`);
  location.hash = `#code=c&invite=1&host=${OTHER}`;
  const seen = [];
  await Store.fromLocation(DEFAULT, { confirmInvite: (...args) => { seen.push(args); return true; } });
  assert.deepEqual(seen, [[OTHER, { replaces: DEFAULT }]]);
});

test('an invite that is declined leaves the connection as it was', async () => {
  // Pin: declining must send nothing and change nothing.
  localStorage.setItem('ds', `ds://first@${DEFAULT}/home/app/main`);
  location.hash = `#code=c&invite=1&host=${OTHER}`;
  await Store.fromLocation(DEFAULT, { confirmInvite: () => false });
  assert.equal(localStorage.getItem('ds'), `ds://first@${DEFAULT}/home/app/main`);
  assert.ok(!asked.some(a => a.endsWith('/connect/redeem') || a.endsWith('/oauth/token')), 'no redeem request');
});

test('a redeem that fails leaves the connection as it was', async () => {
  // Pin: the old string is replaced only after the new one arrives.
  localStorage.setItem('ds', `ds://first@${DEFAULT}/home/app/main`);
  location.hash = `#code=c&invite=1&host=${OTHER}`;
  globalThis.fetch = async () => new Response(JSON.stringify({ error: 'gone', message: 'used' }), { status: 410, headers: { 'Content-Type': 'application/json' } });
  await assert.rejects(Store.fromLocation(DEFAULT, { confirmInvite: () => true }));
  assert.equal(localStorage.getItem('ds'), `ds://first@${DEFAULT}/home/app/main`);
});

test('a tab that began before this release, with no remembered key, connects under the key of the call', async () => {
  // Such a tab has a state and no _for. Treating the missing key as "someone else's" would strand the person with a code that never redeems.
  returnFrom(Store.connectUrl(OTHER, 'my-app'));
  sessionStorage.removeItem('ds_state_for');
  await Store.fromLocation(DEFAULT);
  assert.equal(asked[0], `${OTHER}/oauth/token`);
  assert.match(localStorage.getItem('ds'), /other\.example/);
});
