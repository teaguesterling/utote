# Writing an app for the store

This guide is for an agent or a person who writes an app. It holds what you need. You do not need the daemon's source.

An app is static files: HTML, JavaScript and a manifest. It keeps its data in a store that the user controls. You host no server and hold no credentials.

**Use this order.**

1. Write the manifest.
2. Copy the adapter, `adapter.js`, beside your page. It is one file with no dependencies. It is at `clients/utote.js/adapter.js` in this repo, and it may have been given to you with this guide.
3. Connect, then draw from the store.
4. Handle conflicts and read-only access.
5. Test against a real daemon.

## 1. The manifest

Serve this file beside the app, such as `datastore.json`.

```json
{
  "app": "book-club",
  "schema": 1,
  "title": "Book Club",
  "needs": {
    "kv": {},
    "docs": {
      "books": { "key": "books/{id}", "sealed": false },
      "meetings": { "key": "meetings/{monday}", "sealed": false, "json_schema": "schemas/meeting.json" }
    },
    "blobs": {
      "covers": { "prefix": "covers/", "max_mb": 5, "types": ["image/*"] }
    },
    "sql": {
      "dialect": "duckdb",
      "init": ["sql/01.sql"],
      "tables": ["ratings"]
    }
  },
  "migrations": [],
  "files": {
    "schemas/meeting.json": "{\"type\":\"object\",\"required\":[\"book\"]}",
    "sql/01.sql": "CREATE TABLE ratings (book VARCHAR, stars INTEGER);"
  }
}
```

Declare only what you use. Each entry in `needs` is optional.

**Rules that cause most refusals**

- `app` must equal the middle part of the instance name: `home/book-club/household` needs `"app": "book-club"`. A segment holds lowercase letters, digits, `.`, `_` and `-`.
- **A document's key includes the whole pattern.** With `"key": "books/{id}"`, the key is `books/dune`, and `dune` alone is refused. Over HTTP, the collection then appears twice: `/docs/books/books/dune`.
- `{monday}` matches `2026-11-02`. `{id}` matches 1 to 64 of `A-Za-z0-9_-`. Any other name matches one segment with no `/`. A pattern can have several parts, such as `messages/{ref}/{seq}`.
- `files` holds the **text** of every path the manifest names. The store fetches nothing. A path that is missing from `files` returns `422 invalid_manifest`.
- `sql.init` files are plain DuckDB SQL, and they may depend only on earlier files. `sql.tables` lists tables that must exist afterwards. `sql.seed` is optional and runs once.
- A `json_schema` may not use `pattern`, `patternProperties`, `$id` or a reference outside its own text. Use `enum`, `type`, `required` and similar keywords.
- Names beginning with `_` are reserved for collections.
- `ttl_days` on a collection is declared but no test proves it. Do not rely on it.
- A `blobs` key must start with a declared prefix. `max_mb` and `types` are enforced.

**Choose a store**

| Use | When | Note |
|---|---|---|
| `docs` | Shared records that people edit | Versions stop one person erasing another's edit. Up to 1 MiB each. |
| `kv` | Settings and small state | **Values must be strings.** Call `JSON.stringify` on anything else. Last write wins. Up to 1 MiB each. |
| `blobs` | Photos and files | Send the correct `Content-Type` |
| `sql` | Rows you query and sum | Rights differ, as below |

The stores are separate. A change across two stores is not one transaction, except in a plan (see below).

## 2. Connect

```html
<!doctype html><meta charset="utf-8"><title>Book Club</title>
<link rel="datastore-manifest" href="datastore.json">
<section id="unreachable" hidden>
  <button id="retry">Try again</button> <button id="leave">Leave this store on this device</button>
</section>
<section id="choice" hidden>
  <button id="use-default"></button>
  <form id="other"><input id="other-host" aria-label="Another store's address" placeholder="store.example.com"><button>Use this store</button></form>
</section>
<p id="status" role="status"></p>
<script type="module">
  import { Store } from './adapter.js';
  const DEFAULT_STORE = 'store.example.com';   // your choice of default. Never read this from the link
  const $ = id => document.getElementById(id);
  const go = host => location.assign(Store.connectUrl(host, 'book-club', { manifest: new URL('datastore.json', location.href).href }));

  function ask() {
    $('choice').hidden = false;
    $('use-default').textContent = `Keep my data at ${DEFAULT_STORE}`;
    $('use-default').onclick = () => go(DEFAULT_STORE);
    $('other').onsubmit = e => {
      e.preventDefault();
      try { go($('other-host').value.trim()); } catch (error) { $('status').textContent = error.message; }
    };
  }

  let store = null;
  try {
    store = await Store.fromLocation(DEFAULT_STORE, { confirmInvite: (host, { replaces }) => confirm(`Connect to the store at ${host}?${replaces ? ` This replaces your connection to ${replaces}.` : ''}`) });
  } catch (error) {
    $('status').textContent = `Could not reach your store at ${Store.where() ?? 'its address'}: ${error.message}`;
    if (Store.where() !== null) {   // a store being down is no reason to offer another one
      $('unreachable').hidden = false;   // holds a "Try again" button and a "Leave this store" button
      $('retry').onclick = () => location.reload();
      $('leave').onclick = async () => { await Store.forget(); $('unreachable').hidden = true; $('status').textContent = 'Your data is still in that store.'; ask(); };
    }
  }
  if (!store && $('unreachable').hidden) ask();
  else if (store) {
    window.store = store;
    $('status').textContent = `Your data is at ${Store.where()}.` + (store.can('write') ? '' : ' Read only.');
    // Attach your handlers here, and only then show your controls.
  }
</script>
```

What happens:

1. `Store.fromLocation` returns `null` on the first visit. It connects to nothing, and no store hears a request.
2. The person taps your default store, or types another. Either one sends them to that store's connect page. They fill in the **Namespace** field and approve. It takes the whole `provider/app/instance`, such as `home/book-club/household`, and it starts with a guess. The provider comes from the person's store, so your app does not choose it. A checkbox, **Allow writes**, is on by default. If the person clears it, your app gets `read` only.
3. The store runs `init` from your manifest if the instance is new, then redirects back with a one-use code in the URL fragment.
4. `Store.fromLocation` redeems the code, keeps the token in `localStorage` for your origin, and removes the code from the URL. It leaves the URL alone when the code is for another connection (see "A page with two connections").

**The token is bound to a key on this device.** `fromLocation` makes a key pair that the browser cannot export, and keeps it in the IndexedDB database `ds-keys`. The store binds the new token to that key. Every request then carries a proof signed by the key, so a copied token is useless on another device. Your code does nothing for this. If the browser cannot keep a key (blocked site data), the token is a bearer token as before. A store that runs inside the page has no token, so none of this applies there (see section 7).

Upgrade the store before you ship this adapter. An older store refuses the redeem, and the page reports a network failure.

**Rules**

- **Serve the manifest with `Access-Control-Allow-Origin: *`.** The store's connect page fetches it from another origin. Without this header, the connect button on that page does nothing visible. A plain `python3 -m http.server` does not send it, so use `serve.py` in section 7. The manifest must hold no secrets.
- **Keep the app's controls hidden until `Store.fromLocation` has returned a store and your handlers are attached.** After the redirect, the page shows while the code is still being redeemed, and that can take a moment on a slow connection. A control that is live too early drops the click with no message, or fails with a raw error such as "Cannot read properties of null". Put them in `<section id="app" hidden>`, and set `hidden = false` as the last step of the connected branch.
- `manifest` must be an absolute URL on the same origin as the app, so use `new URL('datastore.json', location.href).href` as above. A relative path returns `422`.
- Your page's address must be `https://`, or `http://localhost` with any port. Anything else returns `422`.
- **The person chooses where their data lives. You choose the default.** Never connect to your default store without a tap. A cleared browser looks exactly like a first visit, and a person who moved to their own store would otherwise see an empty list and start writing to the wrong place. `Store.where()` names the store in use, so show it. `Store.forget()` removes the saved connection from this device, and it does not delete their data or revoke the token. It is async: the saved string is gone before its first `await`, and then it deletes the device's key from IndexedDB. `await` it before the page navigates or reloads.
- **A store being down keeps the person on that store.** Show "Try again" and "Leave this store" as two buttons, and offer the choice only after the second tap. The same applies when the token is no longer valid.
- **Never read a store's address from the link.** A stranger's link could then point your app at the stranger's store, and the person's data would go there. `connectUrl` throws `invalid_host` for an address that is not a name and an optional port.
- `confirmInvite` is needed for invite links. Without it, an invite link does not connect, because a stranger may have sent it. Show the person the store's host. The second argument is `{ replaces }`, the host of the connection that the invite would overwrite, or `null`. Show it too. Return `true` if they agree.
- **A device name is not private.** The name sent when an invite is redeemed becomes the grant's name and `updated_by` on every document that device writes (spec CONTRACT §2 and §6). The store's host and every reader of the namespace see it in plain text. Ask for a device name ("Phone"), not a person's name, and say on the field who sees it.
- The connect page grants `read`, or `read` and `write`. It never grants `admin`, so a page cannot run `init` or `migrate` after connecting.
- Never put a token or a `ds://` string in your source, in a URL or in a log.

**A page with two connections**

- `fromLocation(host, { key })`: `key` names the `localStorage` slot that holds this connection. The default is `'ds'`. `Store.where({ key })` and `Store.forget({ key })` take the same `key`.
- `connectUrl(host, app, { saveAs })`: `saveAs` names the `key` that the new connection is for. The default is `'ds'`.
- Call `fromLocation` once for each `key`. Each call keeps only a code whose `saveAs` equals its `key`.
- `fromLocation(host, { key })` with no matching `saveAs` leaves the code unclaimed. It connects nothing, and it leaves the URL as it was. It returns the connection already saved under `key`, or `null`.
- One page holds one flow at a time. A second `connectUrl` before the redirect replaces the first, so finish one connection before you start the next.

## 3. Use the data

```js
// docs
const week = await store.docs('weeks').get('weeks/2026-11-02');   // {exists, version, data()}
if (week.exists) draw(week.data());
await store.docs('weeks').set('weeks/2026-11-02', { title: 'Soup' });     // replace; returns the new version
await store.docs('weeks').update('weeks/2026-11-02', { done: { soup: true } });  // merge
// set, update and remove also take { ifVersion: n } as a last argument
await store.docs('weeks').remove('weeks/2026-11-02');
const rows = await store.docs('weeks').list({ prefix: 'weeks/', bodies: true });  // [{key, version, data(), error?}]
const stop = store.docs('weeks').subscribe('weeks/2026-11-02', (snapshot, error) => { /* … */ });

// kv: strings only. get, list and a missing item have the same shape as on docs.
await store.kv.set('theme', 'dark');
const theme = await store.kv.get('theme');   // {exists, data()}: test theme.exists, not theme. A missing key gives exists: false (the browser console still shows that 404).
const ui = await store.kv.list({ prefix: 'ui.' });   // [{key, data()}], sorted by key

// blobs
await store.blobs.put('covers/dune.png', fileFromAnInput);
const picture = await store.blobs.get('covers/dune.png');   // {exists, sha256, content_type, data() → a Blob}
const covers = await store.blobs.list({ prefix: 'covers/' });   // [{key, bytes, sha256, content_type, updated_at}]

// sql: an add-on, not core. One statement per call, with ? parameters. A relay has no sql: 404 capability_not_declared.
// import { query } from './addons/sql-server.js';   at the top of the module
const { columns, rows: table, truncated } = await query(store, 'SELECT * FROM ratings WHERE stars >= ?', [4]);
await query(store, 'INSERT INTO ratings VALUES (?, ?)', ['dune', 5]);
```

**`update` is a JSON Merge Patch.** Objects merge at every depth, and `null` removes a field. **Arrays are replaced whole**, so do not use `update` to append. Keep one document per item, such as `messages/{ref}/{seq}`, or read the array, change it and `set` it. `update` creates the document if it is missing.

**`list` options:** `prefix`, `bodies: true`, and `where: {field: value}`. `where` compares top-level fields exactly and has no index or paging, so if the store cuts the answer short, `list` throws `too_many_matches`: narrow the filter, or list without bodies and get each one. Without `bodies: true`, items have no `data`. Items come in write order, oldest write first, so an edit moves an item to the end. Sort them yourself for display.

**`subscribe`** polls every 5 seconds, or at `{intervalMs}`, and pauses when the page is hidden. With a key, the callback gets a snapshot, and it also fires first for a missing document (`exists: false`). With `{prefix}`, it gets an array of changed items with no bodies, and deleted items hold `deleted: true`. Your own writes cause no callback. Do not write your own `setInterval` over slow reads: requests stack up until the store answers `429`.

**SQL rights.** `read` runs queries only. `write` adds `INSERT`, `UPDATE`, `DELETE` and `TRUNCATE`. Only `admin` runs DDL, so **an app connected through the connect page cannot `CREATE TABLE`. Put tables in `sql.init`.** One statement per call. Rows stop at 10,000 with `truncated: true`. A query stops at 10 seconds. Reading files or URLs, `COPY`, `ATTACH`, `SET`, `INSTALL` and `LOAD` are always refused.

## 3a. Sealed collections

A collection in your manifest is sealed unless it says `"sealed": false`. The store then holds only an encrypted envelope, and only your page can read the document.

**Not ready for real data.** Use test data only. These are the reasons:

- No outside person has reviewed the key derivation or the design.
- Recovery needs a recovery pack made before the loss, and a new invite (0.14.0). Without a pack, a person who loses the password or the Secret Key, and has no device still unlocked, loses the data.
- The iPhone test has not passed. It is a release gate.
- A store can roll back what it serves to a device that has no record of newer versions. It can withhold the newest key, so the device keeps writing under an older key that is still secret. It can also serve the store copy from before a password change, so the old password and the Secret Key still open it. A device that has seen or written a newer version refuses the older one with `rollback`. A new device, or one with cleared site data, has no such record. A device that pairs by a link gets the present versions with the link (0.15.0).

**What changes when an app takes 0.15.0.** `setUp` now makes accounts of a new form. They can replace all their keys (`rekey`), and phones pair by a link or a QR code.

- Copy `ring.js`, `pairing.js` and `household.js` beside `unlock.js`.
- An account that is there already keeps the older form, and goes on working, until it runs `rekey`. **Keep your present "Add a device" page for it.** `rekeyStatus(store)` is `422 bad_input` on such an account, so a page can tell.
- **An owner with an account of the older form runs `rekey` before a new person can join.**
- Put 0.15.0 on every app that a household uses before its first `rekey`.

[Replace keys, pair phones and share](keys-and-pairing.md) has the steps, the calls, and what is not protected. In this section, the bullets "Add a device" and "Share with a person" are for accounts of the older form.

**With no server.** Sealing, `setUp`, `unlock` and `addPasskey` work the same on a store inside the page (`clients/utote.js/local-provider.js`). The data stays in the page's IndexedDB, and the password and Secret Key open it after a reload. Nothing needs a token or a key there.

Declare the collection with `"weeks": { "key": "weeks/{monday}" }`. Your page still sees one flat document. Add a `clear` list only if something with no key must filter on a field, such as `"threads": { "key": "{ref}", "clear": ["status"] }`. A clear field stays readable by the store for ever, it is not encrypted on the store's disk or in its backups, and its value must be text. A placeholder in the key is readable in the same way, so `monday` needs no `clear` entry, and a private word must not go in a key. Then:

<!-- sealed example -->
```js
// Once, when this set of documents is made. Keep both together in IndexedDB. Never send them to the store.
const key = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
const vault = crypto.randomUUID();

// On each page load.
store.useKeys({ weeks: { key, kid: 'k1' } }, { vault });
const docs = store.docs('weeks');

// The function can run more than once. What it returns replaces the document, so start from the one it receives.
await docs.update(KEY, week => ({ ...week, ticks: { ...week?.ticks, milk: true } }));

// Only one person may claim. Return undefined to write nothing, or the loser overwrites the winner with no error.
await docs.update(KEY, week => (week?.cook ? undefined : { ...week, cook: 'me' }));
const current = (await docs.get(KEY)).data();
```

**Unlock with a password and a Secret Key.** A person can hold the keys without handing them over by hand. The app declares one more sealed collection in its manifest, and `clients/utote.js/unlock.js` does the rest:

```json
"keyring": { "key": "{kind}/{who}/{what}", "clear": ["pub", "epk"] }
```

The keyring holds, for each person, one copy of their private key sealed with a key that needs both the password and a Secret Key (`DS1-` and 32 letters and digits), and one wrap for each collection key. The store sees neither the password nor the Secret Key, and cannot open either document.

- **`setUp(store, { collections, plain, password, ui, accept })`** is the first run. `collections` is `{ weeks: { clear: ['monday'] } }`. It makes one key for each collection. It writes the person's own copy last, with `If-Version: 0`, so a run that stops half way leaves no account. It also lists this device (0.15.0), so the next unlock here asks for the password alone. `accept: []` stops that. It calls `store.useKeys` and returns `{ account, kit }`. **Show the kit now.** The store keeps the Secret Key only sealed. An unlocked device can show the kit again with `showKit(store)`. With no device that can still unlock, the person needs their own copy, or a recovery pack.
- **`unlock(store, { collections, plain, ui, account })`** is for a device that holds nothing. It calls `ui.askSecret({ reason })`, which must return `{ account, password, secretKey }`, then calls `store.useKeys` with every key that it finds. The Secret Key may be typed with spaces, lower case, `O` for `0` and `I` or `L` for `1`.
- **A passkey for this device.** After an unlock, `addPasskey(store, { name })` makes a passkey and keeps the person's private key on this device, wrapped under the passkey's PRF answer, in IndexedDB. The next `unlock` asks the passkey first and calls `ui.askSecret` only when it cannot (`reason` is `'new_device'` when this device has no copy, `'passkey_failed'` when the passkey is gone or does not answer, `'choose_account'` when this device holds several copies and `account` was not given; nothing is deleted then, `'approved'` when this device was approved by another (password only), and `'approval_failed'` when that approval did not open the store copy). To pick one of several copies, pass `account`. `forgetDevice(store)` deletes the copy. The result of `unlock` has `method: 'device'`, `'passkey'`, `'approved'` or `'password'`.
  - **A passkey unlocks only this device.** A passkey that syncs to a new device does not carry the device copy, so the new device needs the password and the Secret Key once.
  - **With no PRF** (older authenticators, some browsers), `addPasskey` throws `no_prf` and stores nothing. Each open then asks for the password and the Secret Key.
  - The device copy never goes to the store, `localStorage` or `sessionStorage`. Anyone who can run script on your page can still use an unlocked Store, as with any key held in memory.
- **Keep the key on this device (0.12.0).** After `setUp`, `unlock` or accepting an invite, `keepOnDevice(store)` keeps the person's private key on this device, in IndexedDB, wrapped under a key that the browser makes non-extractable and keeps beside it. Every later `unlock` on this device opens with no call to `ui`, and its result has `method: 'device'`. Choose one of three for your app:
  - **No prompt on a known device:** call `keepOnDevice`. The cost: on that device, the data is protected only by the OS account and the browser profile. Anyone who can use that browser profile can open the app. A copy of the profile's files, such as a backup, probably opens it on another machine too (inferred for Chrome and Firefox, not measured). The store still sees only ciphertext.
  - **Biometrics on each open:** call `addPasskey` instead, and pass `accept: ['passkey']` to `unlock`.
  - **The password and the Secret Key on each open:** call neither, and pass `accept: []` to `unlock`. Then `unlock` does not open a seal from an approval (device join, 0.13.0), and the device does not list itself.
  - **`accept` is what keeps your choice.** Every app on one origin, and any script on it, shares the device copy. Without `accept`, `unlock` uses a kept copy that another app or a script wrote, with no prompt. A copy of a kind you do not accept is ignored, not deleted. `'approved'` (0.13.0) lets `unlock` open the seal of an approval, and lets the device list itself. The default is `['device', 'passkey', 'approved']`.
  - `unlock` checks the device copy's key against the key the account published on the store. A copy with another key falls back to the password.
  - The device copy is one per account, per keys space and per origin. `keepOnDevice` and `addPasskey` replace each other's copy. `forgetDevice(store)` deletes it. `forgetDevice(store, { all: true })` deletes every account's copy for this store, so a page that keeps one account per device calls it before `keepOnDevice`.
  - If the copy does not open, nothing is deleted, and `unlock` asks `ui.askSecret` with `reason` `'passkey_failed'`.
  - **To stop a lost device, revoke its grant on the store** (`DELETE /grants/{id}`). A password change and a rotation do not stop a device that keeps its key. After the revoke, run [`rekey`](keys-and-pairing.md#2-replace-all-keys-rekey) (0.15.0): it replaces the private key too. `forgetDevice` works only on the device itself.
  - The first load still needs the store to answer: `unlock` reads the manifest and the wraps from the store before it opens the keyring.
  - With no IndexedDB (some private windows), `keepOnDevice` throws `no_device_store` (422). Keep asking for the password and the Secret Key.
- **Make a recovery pack (0.14.0).** A person who loses the password or the Secret Key, and has no device that is still unlocked, needs another way in. The pack is that way. Offer it at setup, beside the kit. It is a recommendation: utote does not force it.
  - **`makeRecoveryPack(store)`** on an unlocked Store returns `{ account, host, fingerprint, code, made }`. `code` is `DSR-` and 26 characters. **It is returned once.** Show it once, and offer to print it. The store keeps only a copy sealed under the code, and the store cannot open it without the code.
  - **Keep it like the kit:** in a password manager, or printed and put away. A second pack replaces the first, and the old code stops working. If two devices make a pack at once, one gets `409 conflict`.
  - **Recovery needs two things:** the code, and an invite from the store's owner for store access. The code does not give access to the store.
  - **`recover(store, { account, code, password, collections, plain, keys })`** takes the new password. It makes a new Secret Key and writes a new store copy under the new password. It returns `{ account, kit }` and holds the keys, as `unlock` does. The old password and the old Secret Key then stop working. Devices with a kept copy or a passkey keep working. A device that asked for the password only now asks for both new secrets once (`approval_failed`). On a new account it then asks for the password only again. On an account of the older form, approve it again for that (`approveDevice` with `replace: true`). The pack still works after `recover`.
  - **Show the new kit,** as after `setUp`, and offer a new pack. The old pack is still valid, but its code may be the one that was lost or seen.
  - **`showKit(store)`** (a function you call, not the `ui.showKit(kit)` callback) on an unlocked device returns the kit again. It throws `404 no_secret_key` when the store has no Secret Key copy. A password unlock writes that copy.
  - **In a group (section 3c) there is one pack for each account in each keys space.** A pack made from any app of the group recovers all of them. Pass `keys` to `recover`, as to `unlock`. After `moveKeys`, make a new pack. A pack made before the move is in the app space and does not recover the group.
  - **A pack does not lock out a thief.** A person who holds the code and gets store access can open the data. After a loss, revoke the grants of lost devices, run [`rekey`](keys-and-pairing.md#2-replace-all-keys-rekey) (0.15.0), and make a new pack. After `rekey` the old pack opens nothing: `recover` gives `no_recovery`. **`rotate` does not help here:** the code opens the main key, and `rotate` does not replace that.
  - **A printed page** needs these lines:

```text
Recovery pack
Account:                  <account id>
Store:                    <host>
Fingerprint (DSJ-):       <fingerprint>
Recovery code (DSR-):     <code>
Made:                     <date>
```

- **Add a device (0.13.0), for an account of the older form.** On a new account these calls are `422 use_pairing`: [pair the phone](keys-and-pairing.md#3-pair-a-new-phone-of-the-same-person). A new device joins with no Secret Key typed on it. The person compares a short code on two screens. The new device never gets the Secret Key unsealed from the store. Use an invite (a grant) for the store access, as for any new device.
  - **The invite carries the account's fingerprint.** On the inviting device, unlocked, `joinCode(store)` returns it (`DSJ-` and 24 characters). Put it in the invite beside the account id, and carry both device to device (a link or a QR code), never through the store. It is the new device's only trusted copy of the account key.
  - **The new device's page.** Call `requestDevice(store, { account, fingerprint, label, grants })`. Without `fingerprint`, or with a malformed one, it throws `422 bad_input`. If the account key that the store serves has another fingerprint, it throws `502 pub_mismatch` and writes nothing: do not join, and check the store. It makes a device key (non-extractable, in IndexedDB), writes a request to the keyring, and returns `{ id, code }`. `grants` lists the invite's grant ids. Show `code` large: it is `DSD-` and 8 characters. Then call `unlock` every 5 seconds while the page is visible. While no approval is there, `unlock` asks `ui.askSecret` with `reason` `'new_device'`. For the loop, make that `ui` call throw a cancel, so no form shows. Show the form only when the person chooses to type both secrets.
  - **After the approval,** `unlock` asks `ui.askSecret({ reason: 'approved' })`. Ask for the password only. The Secret Key comes from the seal. The result has `method: 'approved'`. The next unlock on that device asks for the password only, until you call `keepOnDevice` or `addPasskey`.
  - **A failed approval.** If the password and the sealed Secret Key do not open the store copy, `unlock` asks again with `reason` `'approval_failed'`. Ask for the password and the Secret Key. Nothing is deleted. If the Secret Key from the kit works, the approving device seals again (`replace: true`, below).
  - **The approving page (unlocked).** Call `pendingDevices(store)`. Each entry has `id`, `label`, `code`, `version`, `at`, `grants` and `conflict`. A request is listed for 15 minutes. Show each `code` with its `label`. The person compares the code with the new device's screen, and taps approve only for the code that matches.
  - **Call `approveDevice(store, id, { code, version })`** with the `code` and the `version` of the entry that the person compared. Both are required: without them, `422 bad_input`. If the request changed after the list was shown, you get `409 conflict` and nothing is sealed. List again and ask the person to compare again.
  - **A `conflict` entry cannot be approved.** Two requests named the same grant id, or a request named the grant id of an approved device. `approveDevice` gives `409 conflict`. Make a new invite.
  - **Grant ids in a request are what the device declared.** The approving device does not check them. A device can name no grant id, or the grant id of another device. Single use of an invite rests on the store's single-use invite codes, not on this check.
  - **`no_secret_key` (404).** The store has no copy of the Secret Key for this account yet. Ask the person once for the Secret Key from the kit, and call `approveDevice` again with `{ code, version, secretKey }`. The approving device then keeps a sealed copy on the store, so it never asks again. A password unlock writes that copy too.
  - **To seal again,** after a wrong Secret Key, take the entry from `devices(store)` (it has `code` and `version`) and call `approveDevice(store, id, { code, version, secretKey, replace: true })`.
  - **`devices(store)`** lists every device of the account: `{ id, label, at, approved, current, code, version }`. **`removeDevice(store, id)`** deletes the seal and the request, and returns `{ grants }`: the grant ids that the device declared. **Your page must revoke the device's store access from the store's own grant list for that device** (`DELETE /grants/{id}`, with an admin token), not only from `grants`. A device that declared false grant ids keeps its store access until you do.
  - **The limit of removal.** A removed device that kept the main key can still open the data it already holds (spec section 8). Removal does not make a new main key: `rekey` does. If you remove the current device, `unlock` lists the device again at its next password unlock.
  - **`forgetDevice`** (any form) also deletes this device's device key for the keys space. Its seal then does not open, so the device must join again. Its old entry stays in `devices()` until another device removes it.
  - **The code is for comparing, not for typing.** It is never a secret and never an input. A person who sees both screens match is what makes the approval safe, so do not hide it, and do not let the approving page fill it in.
  - **1Password.** The person may keep the Secret Key and a passkey in 1Password (their choice, spec section 7). Whoever controls that account can then open a new device. The passkey copy on the store is not built yet: it waits for a PRF measurement.
  - **`ui.deviceLabel()`** (optional) gives the name that a device shows for itself, such as "Pixel 8, Chrome".
  - **A device lists itself** after an unlock with the password or with a kept copy (`method: 'password'` or `'device'`). It writes its own request and seals the Secret Key to it, so its next unlock asks for the password only. This needs IndexedDB, a Secret Key copy on the store, and `'approved'` in `accept`. A device that has written a request already does not list itself again.
- **Share with a person, both with accounts of the older form.** A new account pairs by a link: [let another person in](keys-and-pairing.md#4-let-another-person-in). `setUp` of 0.15.0 makes only new accounts, so this path is for members who have their accounts already. A second person joins the household from their own phone, with their own password and Secret Key. Your keys never go on that phone. The new member runs `setUp(store, { collections: {}, password })` (an empty account: after the join it uses the household's vault, so sealed data of its own would no longer open), then `joinCode(store)`, and the page shows the code (`DSJ-` and 24 characters) as a QR code and as text. The granter's phone, unlocked, runs `grant(store, code, { collections: ['weeks'] })`, which returns `{ fingerprint }` in the same form; show it to the new member's phone. That phone runs `acceptGrants(store, { from: fingerprint })`, then `unlock` as normal. Until the grant exists, `acceptGrants` throws `no_grant` and `unlock` throws `no_wrap`: show "waiting for the other phone". `share(store, account, { collections })` gives a member more collections later, and `members(store)` lists `{ account, fingerprint, collections }`. **Compare the codes phone to phone, never through the store:** that is what stops a store from swapping in a key of its own (`pub_mismatch`). Membership is add-only. [Take a person out](keys-and-pairing.md#take-a-person-out-of-the-household) has the steps (0.15.0): revoke her grants first, then `rekey`, then a new household.
- **`rotate(store, collection)`** makes a new key for one collection, writes its wrap, and returns the new `kid` (a random text on a new account). Older keys stay for reading. An app that uses `unlock` rotates with `rotate()`, not with `useKeys` by hand.
- **`changePassword(store, { oldPassword, password, secretKey })`** proves the old password and the Secret Key by opening the store copy, then seals it again under the new password. The Secret Key stays. If another device changed the password first, it throws `conflict` and changes nothing.
- **Errors** carry a `code`, a `status` and a `hint`, as in section 4. `no_keyring` (the manifest does not declare `keyring`, thrown before `ui` is called), `no_account` (the store has no copy for that account id), `wrong_secret` (the copy did not open: the password, the Secret Key or the store's copy is wrong), `account_exists` (`setUp` found a keyring that is already there), `no_prf` (`addPasskey`: the authenticator gives no PRF answer; 422), `no_device_store` (`keepOnDevice`: the page has no IndexedDB; 422), `no_request` (404: `approveDevice` or `removeDevice` found no such device, or the request is more than 15 minutes old), `no_secret_key` (404: `approveDevice` or `showKit` found no Secret Key copy on the store; for `approveDevice`, pass `secretKey` once), `wrong_code` (401: `recover`: the recovery code did not open the pack; a newer pack replaces an older one), `no_recovery` (404: `recover`: the account has no recovery pack on this store), `no_wrap` (the keyring has no key for a collection that you named; `e.collection` names it), `bad_secret_key` and `bad_input` (the typed Secret Key is malformed, or the account id or password is empty; in a group (section 3c) also a bad `keys` option or slot, `everywhere` outside a group, `moveKeys` in a household, `moveKeys` into the app space itself, and an `addCollections` `start` that is not a boolean, a bad `unlock` `accept`, and a missing or malformed `requestDevice` `fingerprint`; both are 422), `slot_taken` (409: in a group, the slot belongs to another app space), `locked` (`rotate`, `changePassword`, `addPasskey`, `keepOnDevice`, `makeRecoveryPack` or `showKit` before an unlock), `needs_password` (422: `makeRecoveryPack` on a household member who unlocked from a device or passkey copy, which may hold the household's vault in place of the member's own; unlock with the password and the Secret Key, then make the pack), `conflict` (another device rotated, or changed the password, first), `no_keys` (`rotate` for a collection with no key on this device), `pub_mismatch` (`grant` or `acceptGrants`: no account, or more than one, has a key with that code, or a grant or the roster names another key; 502 from `requestDevice`: the store serves an account key with another fingerprint than the invite's), `no_grant` (`acceptGrants` before the other phone has granted; in a group also `addCollections` for a member promised every app, before the granter has opened it, unless she passes `start: true`) and `seal_failed` (a wrap or the store copy did not open, or has no valid tag from the person's key, so the store may have made it; do not trust the store). New in 0.15.0: `use_pairing`, `pair_expired`, `pair_needed`, `keys_replaced`, `kit_unknown` and `member_listed`, in the table of section 4.
- **Ask for the new password carefully.** A typo in the new password at `setUp` or `changePassword` locks the person out. Only a recovery pack can recover it: `recover` takes a new password. Your `ui` needs these parts, and the example below calls them together:
  - `ui.askSecret({ reason })` shows the form and returns `{ account, password, secretKey }`.
  - `ui.confirmNewAccount(e)` asks whether to make a new account, because a mistyped account id looks the same as a new store.
  - `ui.choosePassword()` asks for the new password **twice** and returns it only when the two match. Use it for `setUp`, for the new password in `changePassword`, and for the new password in `recover`.
  - `ui.showKit(kit)` (your callback, not the `showKit(store)` function) shows the kit once, then asks the person to confirm that they saved it. It resolves only after that confirmation.
- **The sign-in form** must be a real form, so a password manager can fill it: `autocomplete="username"` for the account id, `autocomplete="current-password"` for the password, and a third field for the Secret Key.

```html
<form id="signin">
  <input name="account" autocomplete="username" placeholder="Account id" required>
  <input name="password" type="password" autocomplete="current-password" placeholder="Password" required>
  <input name="secretKey" autocomplete="off" autocapitalize="characters" spellcheck="false" placeholder="DS1-XXXX-XXXX-..." required>
  <button>Unlock</button>
</form>
```

<!-- unlock example -->
```js
// import { setUp, unlock } from './unlock.js';
// `ui.askSecret` shows the form above and resolves with { account, password, secretKey }.
const collections = { weeks: { clear: ['monday'] } };
let kit = null;
try {
  await unlock(store, { collections, ui });
} catch (e) {
  if (e.code !== 'no_account') throw e;               // wrong_secret and the others go to the person as they are
  // A mistyped account id looks the same as a new store, so the person confirms before anything is made.
  if (!await ui.confirmNewAccount(e)) throw e;
  // Nothing is on this store yet. choosePassword asks twice and returns the password only if both entries match.
  ({ kit } = await setUp(store, { collections, password: await ui.choosePassword() }));
  await ui.showKit(kit);                              // shows the kit once; resolves after the person confirms they saved it
}
const docs = store.docs('weeks');
```

- **The do-it-yourself path:** this text is for an app that handles keys itself with `useKeys` and does not use `unlock`. A second device then needs the key and the vault id, and the store never carries them, so you hand them over yourself. Anyone who sees the code can read everything, so use it only with test data:

<!-- key handover example -->
```js
// Device A, once. The key is extractable here only so that it can be handed over.
const made = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
const vault = crypto.randomUUID();
const code = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey('raw', made))));
deviceA.useKeys({ notes: { key: made, kid: 'k1' } }, { vault });
await deviceA.docs('notes').set('notes/1', { text: 'from A' });

// Device B, after a person carries `code` and `vault` across. Import it as not extractable, and keep it in IndexedDB.
const key = await crypto.subtle.importKey('raw', Uint8Array.from(atob(code), c => c.charCodeAt(0)), 'AES-GCM', false, ['encrypt', 'decrypt']);
deviceB.useKeys({ notes: { key, kid: 'k1' } }, { vault });
```

- **After `useKeys`, every collection must be named.** A write to one that is neither in `useKeys` nor in its `plain` option throws `no_keys`, and nothing is sent: `store.useKeys({ weeks: { key, kid: 'k1' } }, { vault, plain: ['notes'] })`. A collection in `plain` also needs `"sealed": false` in the manifest.
- **With no `useKeys`, the adapter sends a write only if the manifest names the collection with `"sealed": false`.**
  - Any other manifest throws `no_keys`, and the adapter forgets what it knew about that collection. A collection that the manifest does not name is not plain.
  - An error reply from the manifest stops the write: a `403` throws `no_keys`, and any other status throws its own error, including `not_initialized`.
  - Only if the manifest gets no reply at all can an earlier answer on this device permit the write.
  - A `collections` or `insert` grant cannot read the manifest, so its write throws `no_keys`, even on a plain collection. Name the collection in `useKeys`, in the `plain` option if it is plain.
- **`where` is checked before it leaves the device.** On a sealed collection, a field that is not in your `clear` list, or a value that is not text, throws `sealed_collection`. On a collection with no key, a `list` with `where` passes the same checks as a write, and can throw `no_keys`.
- **Sealing covers documents only.** `kv`, `blobs` and `sql` are plain, so do not keep private data there.
- **`clear` comes from your page, not from the manifest.** List the same fields in both. A page that does not list a field can still read it, but when it writes, that document leaves `where`, with no signal.
- **The vault id belongs to the data, not to the store.** Keep it when the data moves. Each new set of documents gets a new one.
- **Use `update`, not `set`,** for a document that two people can change. A `set` with no version seen only tries to create, and it throws `conflict` if the document exists.
- **`cached(key)` returns a Promise** on a sealed collection.
- **`seal_failed` and `rollback`** mean that the store's reply cannot be trusted. Do not draw it. Show the message. In a `list` with `bodies`, only that item is refused: check `item.error` before `item.data()`, which throws.
- **A locked device can ask whether a sealed doc exists.** With no key for the collection, `get` and `cached` give `exists: true` and the version, and `data()` throws `no_keys` (utote.js 0.8.0). In a `list` with `bodies`, each such item carries `error` and its `data()` throws. A missing doc still gives `exists: false`. So check `exists`, then `error` or a throw, before you draw. The adapter knows a sealed body by its shape: exactly `clear`, `meta` and `sealed`.
- **A read with no key is not refused.** A `get` on a sealed collection with no key returns the envelope as if it were the document. Check that your page called `useKeys` first.
- **To rotate a key,** pass the new one and keep the old one for reading: `{ key: newKey, kid: 'k2', older: { k1: oldKey } }`. Do not discard an old key while any document still names it.
- **Sealed collections have no** `json_schema`, server merge or `where` on other fields. Check the shape in your page.

## 3b. Offline writes

A person stands in a shop with a phone and no signal. They tick off the milk. The tick must not be lost, and it must reach their own store later.

```js
// On page load. If the store cannot be reached, this returns the same store, with the rights of its last answer.
const store = await Store.fromLocation(DEFAULT_STORE, { offline: true });
if (store?.offline) showOfflineBanner();
// Name your keys before any flush (see section 3a). `key` and `vault` are the ones you keep for this app.
store.useKeys({ lists: { key, kid: 'k1' } }, { vault });

// One write. The result is the version, or { queued: true, id } if the store cannot be reached.
const result = await store.docs('lists').update(KEY, { milk: true }, { offline: 'queue' });
if (result.queued) showNotSentYet(store.outbox.pending().length);

// When your page chooses, for example when the person taps Send, or at the next page load.
const { sent, failed, remaining } = await store.outbox.flush();
for (const entry of store.outbox.failed()) showRefused(entry.key, entry.error.message);   // then store.outbox.retry(entry.id) or store.outbox.discard(entry.id)
```

**Rights not known yet.** `store.offline` true means the store could not be reached when it was opened, so `store.rights` and
`store.can()` report the last answer this device saw, not a confirmed one. They do not update on this object when the store answers
again: reopen it to confirm. So `can()` offline is a guess for the page's controls, never a permission. The store still decides every
request, and a write the page queues offline on a stale `can()` can still be refused on flush with `forbidden`. An unknown answer is not
a yes. A page should not lock or unlock its controls on `can()` alone while `store.offline` is true.

**The rules:**

- **Queueing is your choice, for each call.** With no `offline` option, a write that cannot reach the store rejects.
- **Only a store that cannot be reached queues the write.** A reply from the store rejects at once, with its status.
- **A proxy in front of a store that is down looks different to different pages.** `examples/proxy/Caddyfile` sets no CORS header. A page on another origin cannot read a `502` with no such header, so the store looks unreachable and the write queues (measured in three browsers, with a stand-in for the proxy). A page on the proxy's own origin, or a script in Node, reads the status, so the write rejects (Node measured, the same-origin page inferred).
- **A queued write is a merge patch.** A function or an `ifVersion` throws `invalid_body` before any request, because neither means anything later.
- **A full device throws `outbox_full`.** The write is not saved, so tell the person. Keep the text on the page.
- **A write behind a queued write on the same document joins the queue.** The result is `{ queued: true, id }` even if the store can be reached. Without this, the older patch would land on top of the newer one.
- **Use `update` with the option for every write to a document that can have a queued write.** A `set`, or an `update` with no option, goes to the store first. The older queued patch then lands on top of it at the next flush.
- **An entry goes only to the store and namespace that it was written for.** After a person connects to another store, the entry stays on the device and does not appear in `pending`. It goes if they connect to its store again.
- **Call `useKeys` before `flush`.** On a `collections` or `insert` grant, the adapter cannot read the manifest. A `flush` before `useKeys` then moves every plain entry to `failed()` with `no_keys`, and each needs `retry`. List a plain collection in the `plain` option.
- **`flush` keeps the order.** It stops at a store that cannot be reached, and at a `429` or a `5xx`, because those can pass with time. The entry stays pending, the rest wait behind it, and all count in `remaining`. Any other failure moves that entry to `failed()`, and `flush` continues with the next entry.
- **`flush` can reject (0.15.0).** After a `rekey` on another device it rejects with `keys_replaced`. If the store gives back old keys, the code is `rollback`. If the household's records do not open, it is `seal_failed`. Every entry stays pending. After `keys_replaced`, unlock with the new kit, then flush again.
- **A failed entry stays until you act.** `store.outbox.retry(id)` moves it back to pending, for example after a conflict or with a new token. It keeps its first place in the order, so it goes before later writes. If a later write on that document has already reached the store, the retried patch lands on top of it. `store.outbox.discard(id)` removes it. `failed()` does not show its body, and a sealed entry stays encrypted there.
- **A write that draws `410 moved` goes to `failed()`.** The person is moving their store, and waiting does not end it. `flush` moves every pending entry for that store to `failed()` with `code: 'moved'`, and continues. A direct write rejects with the same code. Show a message, and send the person to your store settings. The reply holds no address for the new store, so the person picks it there. The entries stay tied to the old store. If the person abandons the move, `retry` sends them there.
- **`flush` stops at a `5xx`, and a person's tap can call `fail(id)`.** An entry that always draws a `5xx` blocks every entry behind it. The adapter cannot tell a store that will recover from one that will not. Offer a button. `await store.outbox.fail(id)` moves that pending entry to `failed()` with the code `gave_up`, and the next `flush` sends the entries behind it. The entry keeps its body and its place, and a sealed entry stays encrypted. `retry` and `discard` work on it. `fail` returns `false` for an id that is not pending. The adapter never calls it alone. `fail` takes the same lock as `flush`, but only where the browser has `navigator.locks`. It waits until a running `flush` ends. A `flush` that hangs on a request that never answers holds the lock, so do not freeze your controls while `fail` waits. Later patches on the same document go without the patch that you gave up on. If you then `retry` it, it lands on top of them, as the rule above says.
- **A replay can apply a patch twice.** If a reply is lost, the store has the write and the device does not know. The next `flush` sends it again. The body is the same, and the version goes up by one more.
- **The adapter adds no timer and no `online` listener.** Your page calls `flush`.
- **`store.offline`** says what happened when the page connected. It does not change later, so read it only for the first screen.

**On a sealed collection,** the entry is encrypted with the collection's current key, so no plain text reaches `localStorage`. The document's key and collection name stay readable on the device, as they are in the URL of every request. If this device lacks the key that sealed an entry, the entry stays queued and counts in `remaining`, and later entries for that document wait behind it. Keep old keys in `older`.

**On a collection with `"sealed": false`,** the patch sits in plain form in `localStorage`. So the adapter must first know that the collection is plain. Either your page lists the collection in the `plain` option of `useKeys`, or the store's manifest said so during an earlier write on this device. Otherwise the write throws `no_keys`, and nothing is queued. Keep the text on the page.

**Limits:**

- The adapter does not make the page itself load offline. That needs a service worker, and the guide does not cover it.
- A queued write does not appear in reads. A `get` returns the last copy on the device, with `fromCache: true`, and with no copy it fails. `list` and `subscribe` fail with no signal.
- Safari may clear site storage after 7 days without a visit. That would lose queued writes. This is not measured.
- `Store.forget` removes the connection, and queued entries stay on the device.
- A store can be upgraded from a release that kept no sealing memory. A name that `migrate` dropped before that upgrade is not remembered. So a device's cached plain answer for that name can be stale, and a later manifest can declare the name sealed.

## 3c. A group of apps (shared keys)

Each app normally keeps its own keyring. A person who uses two apps then has two accounts, two Secret Keys and two passwords, and
shares each app separately. A **group** gives several apps one account and one household (utote.js 0.11.0).

**The trust cost. Read this before you join a group.** In the spec's words: "After an unlock, a page holds the person's private
key. That key opens **every** wrap in the group. So a page of one app in a group can learn the collection keys of every other app in
the group. It still cannot read their documents without a grant on their app space, because grants stay per namespace. But a
compromised page of any app in the group gives up the keys of all of them. **A group is for apps that you trust equally.**" This is
why joining is the app's setup choice. An app that does not pass `keys` keeps its own keyring, exactly as before.

**Words.** A **keys space** is a namespace that holds only a keyring, such as `home/keys/household`. Each app keeps its documents in its
own **app space**. A **slot** is a short name for one app in the group, such as `kitchen`: 1 to 32 lowercase letters and digits, with
no `_`. In the keyring a collection is named `<slot>_<name>`, such as `kitchen_weeks`. Your app Store still uses the bare name `weeks`.

The keys space's manifest declares only the keyring:

```json
{"app": "keys", "schema": 1, "needs": {"docs": {"keyring": {"key": "{kind}/{who}/{what}", "clear": ["pub", "epk"]}}}}
```

**The `keys` option.** Open a second Store on the keys space, with `write`, and pass `keys: { store: keysStore, slot: 'kitchen' }`
to `setUp` and `unlock`. A bad slot, or a `keys` option with no Store, is `422 bad_input` before any request. `keys: null` means no
group. Every other call (`grant`, `acceptGrants`, `share`, `members`, `rotate`, `changePassword`, `addPasskey`, `addCollections`) takes
the app Store only: the unlocked Store remembers the keys Store and the slot.

- **The first app of a new group:** `setUp(store, { collections, password, keys })`. It makes the account in the keys space, and
  the kit names the keys space.
- **Another app joins:** `unlock(store, { collections: {}, ui, keys })` with the same password and Secret Key, then
  `addCollections(store, { collections })`. It makes a key for each collection that has none (`k1` on an account of the older form), and returns `{ added }`, the names
  it made a key for. A collection that the Store already holds is skipped. One whose key is in the keyring already (another tab made
  it, or a household member granted it) is opened and used.
- **A slot is bound to one app space.** A `setUp` with collections, or the first `addCollections`, writes a slot record, tagged by the
  person's key, with the app space's namespace and the slot's own vault. A call for that slot from another app space is `409 slot_taken`. Two
  instances of one app need two slots, such as `kitchen` and `kitchen2`. A household member gets her slot record from the
  household's grant.
- **An unlock opens only its own slot's keys.** A missing key is `no_wrap`, and `e.collection` gives the bare name.
- **`rotate`** makes a new key for a collection of its own slot only. **`changePassword`** runs once for the whole group.
- **A device copy is per origin and per keys space.** A passkey's `rpId` and the IndexedDB copy belong to one web origin. So each
  app's origin adds its own passkey, or calls `keepOnDevice` once. In one origin, one copy opens every slot of the group. On a locked app Store, `forgetDevice(store, { keys })` names the keys space, as `unlock` does.

**Two invite links per device.** An invite carries one code for one namespace. So a device needs one link for the keys space and
one for the app space, and the page keeps two connections under two keys, such as `ds` and `ds-keys`. A device that already holds
the keys-space grant (from another app on the same origin) needs only the app link. Grants are per origin, so two apps on two
origins each need their own keys-space grant.

**A new account in a group (0.15.0).** The parts "Share once" and "The roster field" below are for accounts of the older form. On a new account, `approvePairing` takes `everywhere: true`, and there is no `acceptGrants`: the member gets each app at an unlock. See [let another person in](keys-and-pairing.md#4-let-another-person-in). `start: true` works on both.

**Share once.** The phone-to-phone code check runs once for the group:

1. The granter's phone, in app A, runs `grant(store, code, { collections, everywhere: true })`. It adds the member to the group's
   roster with `everywhere: true` on her entry, grants app A's `collections`, and writes a share record for the member. For a
   member who is on the roster already, it sets the field on her entry and writes the roster again.
2. Later, the granter unlocks app B, on any of the granter's devices. `unlock` reads the share records, and grants app B's own
   collections to each member named there. It does not widen the grant in app A, where the record was written.
3. The member runs `acceptGrants` and `unlock` in app B. Until the granter has unlocked app B once, the member gets `no_wrap`:
   show "waiting for the other phone".

**In a household, on `no_wrap`, show "waiting for the other phone" first.** Run the join path (`unlock` with `collections: {}`,
then `addCollections`) only when `addCollections` allows it. For a member whose roster entry has `everywhere: true`, `addCollections`
in a slot where she has no slot record and no grant of one is `404 no_grant`, before any write: a record of her own would fork the
slot, and she could not take the household's grant later. Show "waiting for the other phone" for it too. The granter's own entry has
no mark, so the granter still starts new apps. A member granted without `everywhere` starts a new app as before.

**The way out: `addCollections(store, { collections, start: true })`.** It skips only this wait and makes the slot record as
before. Every other check still runs (`slot_taken`, the floors, a read error). `start` is true or false; any other value is
`422 bad_input` before any request. Offer it only on an explicit choice by the person, such as a button "I'm starting this app for
everyone", never by default and never as an automatic retry. Two cases need it:
- Both people are marked (each granted the other with `everywhere`). Then nobody can start a new app without `start: true`.
- A promised member wants an app that the granter never opens.

A forced start is a fork when another member starts or opens the same slot at the same time, or when the granter already started
it: each person then has her own slot vault, and her later `acceptGrants` there is `409 conflict`. Ask the household first.

**The roster field.** A roster entry is `{ account, pub, fingerprint, collections }`, and in a group it can also have
`everywhere: true`. The field is left out when `everywhere` is false, and a missing field means false (a roster from 0.10 has none).
The roster is sealed with the roster key and checked against this device's floors, so a store cannot forge or hide the field from a
device that has seen it. A roster read error, `rollback` or `seal_failed` is passed on: it never counts as "no mark".

`everywhere: false` (the default) shares app A's collections only. `everywhere` outside a group is `422 bad_input`. In a group,
`acceptGrants` takes only the roster's grants and its own slot's grants, and `members` lists the bare names of its own slot. **A share
record cannot be withdrawn.** It is add-only, like the roster. A member joins with an empty account, as in section 3a, with
`setUp(store, { collections: {}, password, keys })`.

**Move an existing keyring into a group.** `moveKeys(store, { keys, ui })` moves an account's own app-space keyring into a keys
space, so that the app joins a group and every document still opens. Unlock the Store without `keys` first. It asks
`ui.askSecret({ reason: 'move' })` for the password and the Secret Key, and returns `{ moved }`, the collection names.

- It moves every kid of every collection that the account has in the app-space keyring, not only the collections named at unlock.
  The collection keys and the vault do not change.
- It writes the slot record, then the wraps, then the person copy last. A run that stops early leaves no account in the keys
  space, and the next run finishes the move.
- Nothing in the app space is written or deleted by the move. The old keyring keeps working until the person removes it, or until a later `rekey` of a new account deletes it (0.15.0).
- An account in a household is `422 bad_input`: move before the first `grant`. A Store unlocked with `keys` is `locked`.
- A `keys.store` on the app space itself (the same base and namespace) is `422 bad_input`, before `ui` is asked.
- After the move, unlock with the `keys` option. Add the passkey again: a passkey copy is per keys space.

**Limits.**

- A store can hide the slot record from a tab that holds no keys of that slot yet, such as on the join path. That tab then writes a
  second slot record with a new vault, and nothing on the device can detect it. `setUp` has the same limit. A tab that holds keys of
  the slot refuses a missing record, or another vault, with `seal_failed`.
- Two members who were never promised a slot (no `everywhere` mark) can both start the same app at the same time. Each then makes
  her own slot record, and the slot forks. Let one person start an app of the group, and grant it to the others.
- The mark protects a device that can read the household. A store that hides the roster keys from a new device with no floors of
  the household can still make that device start a slot on its own, as in the first limit.
- The passkey round trip in a group has no automated test yet.

## 4. Conflicts and refusals

Every refusal is an `Error` with `status`, `code`, `message` and `hint`. **Show `message` to the person, and read `hint` to fix your code.** A network failure has no `status` or `code`: it is the browser's own error, so treat a missing `status` as "could not reach the store".

**A conflict is normal.** It means that someone else wrote first. `set` throws it and never retries, because a resend would erase the other person's edit.

```js
async function saveTitle(title) {
  const docs = store.docs('weeks');
  const week = await docs.get(KEY);                 // read first: this records the version
  const body = { ...(week.exists ? week.data() : {}), title };
  try {
    await docs.set(KEY, body);
  } catch (e) {
    if (e.code !== 'conflict') throw e;
    // e.current holds what is there now: {version, body, updated_by}, or null, or {deleted: true}.
    // Do your change again on top of it, or ask the person. Never resend the old body.
    // The same set with no version would throw again, so name the version you built on.
    await docs.set(KEY, { ...e.current.body, title }, { ifVersion: e.current.version });
  }
}
```

- The adapter remembers the last version it saw for each key and sends it. On a collection with `"sealed": false`, **a `set` on a key you have not read in this page load is unconditional**, so it can erase another person's edit. Call `get` first, or pass `{ifVersion: 0}` to create only. On a sealed collection, the same `set` only tries to create, and it throws `conflict` if the document exists.
- `update` retries once for you, because a merge patch is safe to apply again. It can still throw `conflict`.
- A failed network read returns the cached copy with `fromCache: true`. `docs(col).cached(key)` returns it at once, so a page can draw first and refresh after.

**A claim, where only one person may win.** Read, check, and write with the version you read. This works on plain and sealed collections. Do not use `update` with a function here: it retries, so unless the function checks first, the loser overwrites the winner with no error.

<!-- claim example -->
```js
const current = await docs.get(key);
if (current.data().status !== 'open') return false;
try {
  await docs.set(key, { ...current.data(), status: 'claimed', by: me }, { ifVersion: current.version });
  return true;
} catch (e) {
  if (e.code === 'conflict') return false;   // someone else claimed it first
  throw e;
}
```

**Read-only people.** Use `store.can('write')` to disable controls. The store refuses the write in any case, with `403`.

| `code` (status) | Cause | Fix |
|---|---|---|
| `invalid_key` (422) | The key does not match the pattern, or a segment is `.`, `..` or empty | Use the whole pattern, such as `books/dune` |
| `unknown_collection` (404) | The collection is not in the applied manifest | Add it through a plan, or fix the spelling |
| `capability_not_declared` (404) | `kv`, `blobs` or `sql` is not in `needs` | Declare it. For an existing instance, use a plan. |
| `not_initialized` (404) | No one ran `init` on this instance | Connect with `manifest`, or have an admin run `init` |
| `invalid_manifest` (422) | The manifest is wrong. `message` says how. | Fix it. Nothing was created. |
| `invalid` (422), on the connect page: "the manifest must be an absolute URL" | `manifest` is a relative path, or is on another origin | Pass an absolute URL on your own origin |
| `schema_mismatch` (409) | `init` with another `schema` on an existing instance | Migrate through a plan |
| `schema_violation` (422) | The body fails `json_schema`. `message` names the field. | Fix the body |
| `invalid` (422) | Usually a body that is not a JSON object, or a `kv` value that is not a string | `JSON.stringify` the `kv` value |
| `conflict` (409) | Someone wrote first | See above |
| `not_found` (404) | No such key. `get` on a document, a kv key or a blob returns `{exists: false}` instead. No other 404 does: `get` throws `capability_not_declared`, `unknown_collection` and `not_initialized` (utote.js 0.9.0). | Check the key, or list |
| `version_required` (428) | A write to a sealed collection, or by an `insert` grant, with no version. You sent this without the adapter's sealing. | Call `useKeys`, or send `If-Version` |
| `not_sealed` (422) | The body is not a valid envelope for a sealed collection. Following a hint to send a version does not help. | Call `useKeys`. To keep it readable, set `"sealed": false`. |
| `sealed_collection` (422) | `PATCH` on a sealed collection, or `where` on a field that is not in `clear`, or with a value that is not text. The adapter throws it before it sends a `where`. | Filter in your page, or declare the field in `clear` |
| `wrong_code` (401) | `recover`: the recovery code did not open the recovery copy | Ask for the code from the newest pack. A later pack replaces an older one. |
| `no_recovery` (404) | `recover`: the account has no recovery pack on this store | Use the password and the Secret Key. After `rekey`, an older pack is dead. After `moveKeys`, an older pack is in the app space: make a new pack after a move. Without a pack, and with no device still unlocked, the data cannot be opened. |
| `use_pairing` (422) | An older join call on a new account | Use `startPairing` and `joinPairing` ([how to](keys-and-pairing.md)) |
| `pair_expired` (410) | The pairing link is over 15 minutes old, another phone used it, or the phone was removed | Make a new link |
| `pair_needed` (409) | A member has replaced the household's keys, and somebody has not paired again | Pair the phones again. Reading and writing go on. |
| `member_listed` (409) | The person who asks is listed in the household already, and `again` is missing or out of date | List the requests again, ask the person, and pass `again` |
| `keys_replaced` (409) | Another device ran `rekey`. The Store can be locked. | Unlock with the newest kit |
| `kit_unknown` (503) | `rekey`: the store did not say which kit counts. `e.kit` is the new one. | Keep both kits until the next unlock. Do not log the error with its kit. |
| `no_keys` (422) | This write would send plain text, so nothing was sent. On a read: the doc is sealed and this device holds no key, so `data()` cannot open it | Name the collection in `useKeys`, or in its `plain` option. For a read, unlock first |
| `no_vault` (422) | `useKeys` was called with no `vault` | Make a random id once, with the key, and keep it with the key |
| `invalid_clear` (422) | A field in `clear` is not text | Write it as text, or leave it out of `clear` |
| `invalid_body` (422) | A sealed document that is not an object, or a function passed to `update` on a plain collection | Pass an object, or a merge patch |
| `seal_failed` (502) | The reply did not open with this key, kid, vault and path. Also a wrong `vault`, or a key missing from `older`. | Do not draw it. Check the key and vault id, then the store. |
| `rollback` (502) | The store returned a version below one this device has seen | Do not draw it. Tell the person. A restore from backup also causes this, and there is no way yet to accept one. |
| `too_many_matches` (413) | `where` matched more than one reply holds | Narrow the filter, or filter in your page |
| `forbidden` (403) | The grant lacks the right. `message` names it. | If the right is `write`, the person connected read-only. If it is `admin`, your code is doing something a page must not do: move DDL to `sql.init` |
| `origin_refused` (403) | The token is bound to another site | Connect again from this site |
| `key_conflict` (409) | A blob key collides as file and folder, such as `a` and `a/b` | Pick another key |
| `too_large` (413) | Over a limit. `hint` states it. | Split the value, or move it to `blobs` |
| `tenant_limit` (413) | The store is full for this instance. `hint` states the limit. | Do not retry. Tell the person that the store is full. Deleting data makes room. |
| `type_refused` (415) | The blob type is not in `types` | Fix `types` or the file |
| `unauthenticated` (401) | The grant was revoked or expired | Show "access ended", and offer to connect again |
| `moved` (410) | The person is moving this store, and it no longer takes writes. The body names no new place. | Do not retry. Send the person to your store settings, and keep their text on the page |
| `busy` (429) | Too many requests on one instance. `Retry-After` says when. | Slow down |
| `engine_unavailable` (503) | The SQL engine did not answer | Try again shortly |
| `invalid_sql` (422) | The SQL is wrong, or holds more than one statement | Read `message` |
| `timeout` (422) | The query ran over 10 seconds | Narrow it |

## 5. Change the shape of your data

An app reads the data's `schema` when it starts, and must behave for each case. Keep a constant in your code.

```js
const CODE_SCHEMA = 2;
const { schema } = await store.inspect();
if (schema > CODE_SCHEMA) showBanner('This page is older than your data. Reload to update.');
if (schema < CODE_SCHEMA) showBanner('This data needs an upgrade. Ask the owner to approve the plan.');
```

Read only the shape your code knows, and make no writes in the other shape. All tokens keep working after a migration, so nobody reconnects.

**You cannot migrate from the page.** The page has no `admin`. A migration goes through a plan:

1. The owner gives an agent a `maintain` grant on that one instance.
2. The agent proposes exact steps and a new manifest. See [mcp.md](mcp.md).
3. The owner approves them at `/connect/plans`.
4. The agent or the owner runs the plan.

A plan's steps change the existing instance, and the new manifest describes the next new one. Update both. A run does not execute `sql.init` or `migrations`. A plan can change any store. `migrate` also exists, for an `admin` token, and it runs SQL files only.

## 6. Keep the page simple

- Draw before you fetch, from `cached`, if your users are on phones.
- Escape anything from the store. Use `textContent`, not `innerHTML`, because other writers put that text there.
- Do not store a `ds://` string anywhere other than where `fromLocation` puts it.

## 7. Test it

For a first try with no server, `examples/demo.html` is an app on the same adapter, with `clients/utote.js/local-provider.js` as its store in the browser. That provider covers `docs` and `kv` only.

A store inside the page has no token, so there is nothing to bind to a key. A `Store` with a `transport` makes no key and opens no `ds-keys` database. If the page also calls `Store.fromLocation`, that call makes a pending key in `ds-keys` for a later connect. A `Store` with a `transport` sends no `DPoP` header, and no store call leaves the page. Sealing is what protects the data there. The same app code runs with or without a server. Only the `transport` option changes: `new Store({ token: 'local', host: 'local.invalid', ns, transport: provider.fetch })`. Any key that you pass with a `transport` is dropped.

Start a daemon on your machine:

    DS_ROOT_TOKEN=test DS_ROOT_NS=home DS_DATA_DIR=$(mktemp -d) DS_HUMAN_ADMINS='you@example.com=home' .venv/bin/python -m utotepy

Serve your files from `http://localhost:<port>`, with the header on the manifest. Run this script from the app's folder, because it serves the current folder:

```python
# serve.py: python3 serve.py 9000
import http.server, sys
class Handler(http.server.SimpleHTTPRequestHandler):
    def end_headers(self):
        if self.path.split('?')[0].endswith('.json'):
            self.send_header('Access-Control-Allow-Origin', '*')
        super().end_headers()
http.server.ThreadingHTTPServer(('127.0.0.1', int(sys.argv[1])), Handler).serve_forever()
```

Set `DEFAULT_STORE` to `localhost:8787`, and open `http://localhost:9000/index.html`. In production, a proxy signs the person in. If you have such a proxy, skip the route below and use its host. On your machine with no proxy, the connect page needs the header `Tailscale-User-Login: you@example.com`. With Playwright, set it on the browser context:

```python
context = browser.new_context()
# Add the sign-in to the store's pages only. extra_http_headers adds it to every request and breaks the manifest fetch.
context.route("http://localhost:8787/connect**", lambda route: route.continue_(
    headers={**route.request.headers, "tailscale-user-login": "you@example.com"}))
page = context.new_page()
page.goto("http://localhost:9000/index.html")
page.click("#use-default")
page.fill("#ns", "home/book-club/test1")   # the connect page's namespace field
page.get_by_role("button").click()         # its one button
page.wait_for_url("http://localhost:9000/**")   # back on your page. Wait for this before you evaluate anything.
page.wait_for_function("window.store !== undefined")  # the page redeems its code after the redirect, so wait for your own signal
```

**Check the result over HTTP, not only in the page:**

    curl -s localhost:8787/ns/home/book-club/test1/inspect -H 'Authorization: Bearer test'

To try without a browser, or to write a device script, mint a grant and use HTTP. `CONTRACT.md` has every route.

    curl -s localhost:8787/grants -H 'Authorization: Bearer test' \
      -d '{"ns":"home/book-club/test1","principal":{"kind":"device","name":"sensor"},"rights":["write"]}'
    curl -s localhost:8787/ns/home/book-club/test1/sql -H 'Authorization: Bearer ds_the_token' \
      -d '{"statement":"INSERT INTO ratings VALUES (?, ?)","params":["dune",5]}'

## 8. Write a device script

A device has no browser. It uses HTTP and a `ds://` connection string from its environment. In Node, the adapter does this for you:

<!-- node example -->
```js
import { webcrypto } from 'node:crypto';
import { Store } from './adapter.js';

globalThis.crypto ??= webcrypto;   // Node 18 has no global crypto, and sealing needs it

const store = await Store.connect(process.env.DS_CONNECTION);
const version = await store.docs('plain').set(`plain/${Date.now()}`, { from: 'node' });
console.log('saved version', version);
```

If a string names `localhost` and Node reports `ECONNREFUSED ::1`, write `127.0.0.1` in the string, because the daemon listens on IPv4. Without the adapter:


- `ds://<token>@<host>/<provider>/<app>/<instance>` means: send `Authorization: Bearer <token>` to `https://<host>` (`http://` for `localhost`), under `/ns/<provider>/<app>/<instance>`.
- If the grant is bound to a key, this plain HTTP route needs a DPoP proof as well. Send `Authorization: DPoP <token>` and a `DPoP` header (see "Bind a device to a key"). A bound token with `Bearer` and no proof gets `401 dpop_required`.
- A body must be JSON, a document write takes `If-Version` as a header, and a blob `PUT` needs a `Content-Type`.
- `write` does not allow DDL. The table must exist already, through `sql.init`.
- `429 busy` carries `Retry-After`, in seconds. `503` means a remote engine is down. Retry both.
- A `503` on an `INSERT` does not prove that the row was not written, so a retry can add a duplicate. If that matters, write a key that lets you find duplicates.
- Do not retry `401`, `403`, `409` or `422` unchanged. The same request gets the same answer. Exit with the store's `message`. `401` means that the grant was revoked or has expired, and a person must issue a new one. `401 dpop_required` means that the token works only with its key, so connect the device again. `401 dpop_invalid` with a message that names `iat` means that the device clock is off.

### Bind a device to a key

A bearer grant still works without a key. To make a stolen string useless, bind the grant to a key. The key file never leaves the device.

1. On the device, make the key file: `node clients/utote.js/device-key.js new ./device.jwk`. The command prints the thumbprint. It refuses to overwrite a file.
2. As admin, send `POST /grants` with the usual fields and `"jkt": "<thumbprint>"`. The store then refuses this token with `401 dpop_required` unless a proof from the key comes with it.
3. Set `DS_CONNECTION` to the new string and `DS_KEY_FILE` to the file path. Then connect with the key:

```js
import { Store } from './adapter.js';
import { loadDeviceKey } from './device-key.js';

const key = await loadDeviceKey(process.env.DS_KEY_FILE);
const store = await Store.connect(process.env.DS_CONNECTION, { key });
```

The key file is the secret. Keep it at mode `0600`, out of git, and out of logs. Anyone who has the file and the string can act as the device.

Wait for time sync before the first request. The store refuses a proof when the device clock is more than 300 seconds wrong, with `401 dpop_invalid`.
