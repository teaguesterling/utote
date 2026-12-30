// An invite link's host picks where the proof goes (CISO F35 H1). Only a store address, whole, reaches the confirm or a request.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto } from 'node:crypto';
import { Store } from '../adapter.js';

globalThis.crypto ??= webcrypto;

async function open(host) {
  const asked = [], requests = [], bag = new Map();
  globalThis.sessionStorage = { getItem: k => bag.get(k) ?? null, setItem: (k, v) => bag.set(k, v), removeItem: k => bag.delete(k) };
  globalThis.location = new URL(`https://app.example/#code=c0de&invite=1&host=${encodeURIComponent(host)}`);
  globalThis.history = { replaceState() {} };
  globalThis.fetch = async url => { requests.push(String(url)); throw new Error('no network in this test'); };
  await Store.fromLocation('home.example', { confirmInvite: h => { asked.push(h); return true; } }).catch(() => {});
  return { asked, requests };
}

for (const host of ['evil.test#.good.test', 'good.test\\evil.test', 'good.test/evil', 'good.test?x', 'good.test@evil.test', 'good .test', ' good.test',
  'good.test\n', 'gооd.test', 'good.test:0', 'good.test:65536', 'good.test:', '-good.test', 'good.test.', 'https://good.test']) {
  test(`the host ${JSON.stringify(host)} gets no confirm and no request`, async () => {
    assert.deepEqual(await open(host), { asked: [], requests: [] });
  });
}

for (const host of ['good.test', 'good.test:8787', 'localhost:65535']) {
  test(`the host ${host} is asked about, then redeemed there`, async () => {
    const { asked, requests } = await open(host);
    assert.deepEqual(asked, [host]);
    assert.equal(requests.length >= 1 && new URL(requests[0]).host, host);
  });
}
