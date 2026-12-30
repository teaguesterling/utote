// End-to-end check for the spike relay: two simulated devices join by invite link, one writes, the other reads and sees the change.
// Usage: RELAY_CLI='podman exec relay-spike-php php relay.php' node two-devices.mjs <invite-link-A> <invite-link-B>
// (links from `php relay.php invite ...`, both for the same namespace, which starts with allow_plain off)
// Node has no location or IndexedDB, so this does what Store.fromLocation does after confirmInvite: redeem with a key, then connect.
import { webcrypto } from 'node:crypto';
import { execSync } from 'node:child_process';
if (!globalThis.crypto) globalThis.crypto = webcrypto;   // Node 18
const adapterUrl = new URL(process.env.ADAPTER || '../../../clients/utote.js/adapter.js', import.meta.url).href;
const { Store, makeKeyPair } = await import(adapterUrl);
const { firestoreLikeShim } = await import(new URL('firestore-shim.js', adapterUrl).href);   // beside the adapter, since utote.js 0.4.0

const [linkA, linkB] = process.argv.slice(2);
if (!linkA || !linkB) { console.error('usage: node two-devices.mjs <invite-link-A> <invite-link-B>'); process.exit(2); }

// A browser sends the page's Origin on every cross-origin request. Node's fetch does not, so add it, as the app's page would.
const appOrigin = new URL(linkA).origin;
const realFetch = globalThis.fetch;
globalThis.fetch = (url, init = {}) => realFetch(url, { ...init, headers: { ...init.headers, Origin: appOrigin } });

let failures = 0;
const check = (ok, what) => { console.log(`${ok ? 'ok  ' : 'FAIL'} ${what}`); if (!ok) failures++; };

async function join(link, label) {
  const f = new URLSearchParams(new URL(link).hash.slice(1));
  check(f.get('invite') === '1' && !!f.get('code') && !!f.get('host'), `${label}: the link carries code, invite=1 and host`);
  const key = await makeKeyPair();
  const cs = await Store.redeem(f.get('host'), f.get('code'), key);
  const store = await Store.connect(cs, { key });
  const me = await store.req('GET', '/whoami');
  check(me.bound === true, `${label}: the grant is bound to this device's key`);
  check(store.can('write'), `${label}: the grant can write ${store.ns}`);
  return { store, key, cs, db: firestoreLikeShim(store) };
}

const A = await join(linkA, 'device A');
const B = await join(linkB, 'device B');
check(A.store.ns === B.store.ns, `both devices are on ${A.store.ns}`);

// The shape the planner app writes. items:{} must come back as an object, not a list.
const week = 'weeks/2026-11-02';
const plan = { days: [{ dt: '2026-11-02', dinner: 'chili', note: '' }], items: {}, ratio: 1.0 };

// The account starts with allow_plain off. WK's collections are plain, so the host must refuse to hold them.
const meBefore = await A.store.req('GET', '/whoami');
check(meBefore.allow_plain === false, `whoami reports allow_plain ${meBefore.allow_plain} before the owner turns it on`);
const refusedWrite = await A.db.doc(week).set(plan).then(() => null, e => e);
check(refusedWrite?.status === 422 && refusedWrite?.code === 'plain_not_allowed', `with allow_plain off, the week write is refused: ${refusedWrite?.status} ${refusedWrite?.code}`);
console.log(`     hint: ${refusedWrite?.hint}`);
const nothing = await B.db.doc(week).get();
check(!nothing.exists, 'the refused write stored nothing');

// The account owner turns plain collections on, with the admin CLI on the host.
if (!process.env.RELAY_CLI) { console.error('set RELAY_CLI to the admin CLI command'); process.exit(2); }
console.log('     ' + execSync(`${process.env.RELAY_CLI} allow-plain ${A.store.ns} on`).toString().trim());
const meAfter = await A.store.req('GET', '/whoami');
check(meAfter.allow_plain === true, `whoami reports allow_plain ${meAfter.allow_plain} after allow-plain on`);
const v1 = await A.db.doc(week).set(plan);
check(v1 >= 1, `A wrote ${week} at version ${v1}`);
const seen = await B.db.doc(week).get();
check(seen.exists && JSON.stringify(seen.data()) === JSON.stringify(plan), `B read the same document: ${JSON.stringify(seen.data())}`);

// onSnapshot on B, then a merge patch from A (what checks/{monday} does). B's poll loop must see it.
const checks = 'checks/2026-11-02';
await A.db.doc(checks).set({ items: {} });
const got = new Promise((done, fail) => {
  const stop = B.store.docs('checks').subscribe(checks, (snap, err) => {
    if (err) { stop(); fail(err); return; }
    if (snap?.data()?.items?.onions === true) { stop(); done(snap); }
  }, { intervalMs: 200 });
  setTimeout(() => { stop(); fail(new Error('B saw no change in 10 s')); }, 10000);
});
await new Promise(r => setTimeout(r, 500));   // B's first tick reads the cursor before A writes
await A.db.doc(checks).update({ items: { onions: true } });
const snap = await got.catch(e => e);
check(!(snap instanceof Error), `B's onSnapshot saw A's update: ${snap instanceof Error ? snap.message : JSON.stringify(snap.data())}`);

// A stale write from B conflicts and carries A's version, which the planner app's saveFailed shows.
await A.db.doc(week).set({ ...plan, ratio: 2.0 });
const conflict = await B.db.doc(week).set({ ...plan, ratio: 3.0 }).then(() => null, e => e);
check(conflict?.code === 'conflict' && conflict.current?.body?.ratio === 2.0, `B's stale write got 409 conflict with A's body (ratio ${conflict?.current?.body?.ratio})`);

// A copied token opens nothing without its key.
const { token, host, ns } = Store.parse(A.cs);
const bearer = await new Store({ token, host, ns }).req('GET', '/whoami').then(() => null, e => e);
check(bearer?.code === 'dpop_required', `A's token with Bearer: ${bearer?.status} ${bearer?.code}`);
const wrongKey = await new Store({ token, host, ns, key: B.key }).req('GET', '/whoami').then(() => null, e => e);
check(wrongKey?.code === 'dpop_invalid', `A's token signed with B's key: ${wrongKey?.status} ${wrongKey?.code}`);

// The same invite link a second time is spent.
const again = await Store.redeem(new URLSearchParams(new URL(linkA).hash.slice(1)).get('host'), new URLSearchParams(new URL(linkA).hash.slice(1)).get('code'), await makeKeyPair()).then(() => null, e => e);
check(again?.code === 'code_used', `invite link A used again: ${again?.status} ${again?.code}`);

console.log(failures ? `${failures} check(s) failed` : 'all checks passed');
process.exit(failures ? 1 : 0);
