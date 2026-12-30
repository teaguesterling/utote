# utote.js changelog

The client's version is `VERSION` in `adapter.js`. The utote spec version it conforms to is in `README.md`. Before 1.0.0 there is no
deprecation step: a change of shape gets a line here with the old shape and the new one, and in-repo callers change in the same branch.

## 0.15.1 (2026-12-24)

- Changed: `Store.redeem` and `Store.fromLocation` refuse a reply that names another store than the one that was asked: `host_changed` (502).
  Nothing is kept, and nothing goes to the other address. Before, the page saved that address and sent its next request there. A store whose
  `DS_PUBLIC_HOST` or `public_host` is not the address that the person used must be connected to by its public address.
- Changed: the requests that send a code or a refresh token do not follow a redirect. fetch rejects, so an app sees a store that did not
  answer. Connect to the address that the store redirects to.
- The guide's pairing example gives the invite an `expires`.

## 0.15.0 (2026-12-23)

A new form of account in the unlock layer, so the minor version moves (before 1.0.0): a person can replace every key, and phones pair by a
link or a QR code (spec `2026-12-21-rekey-and-pairing-design.md`; guide `docs/guides/keys-and-pairing.md`).
- **Copy three more files.** `unlock.js` now imports `ring.js`, `pairing.js` and `household.js`.
- **New accounts have the new form.** `setUp` makes it. An older account stays as it is until it runs `rekey`. An older client cannot open an
  account of the new form (`seal_failed`). Put 0.15.0 on every app of a household before its first `rekey`: an older page can take off the
  mark that tells the others to pair again.
- **An owner with an older account runs `rekey` before a new person can join.**
- New: `rekey(store, { password, newPassword, confirmKit, confirmShared })` returns `{ account, kit, inForce, reason? }`, and
  `rekeyStatus(store)` returns `{ left, kept, cleaning, moving, pack, waitingFor, oldKeys }`.
- New: `startPairing`, `pendingPairings` and `approvePairing` on the phone that is in, `readLink`, `joinPairing` and `finishPairing` on the new
  phone. They let in a device of the account, or another person (`kind: 'device'` or `'member'`).
- New: `restartHousehold(store)` returns `{ collections, before }`. It begins the household again with this account alone.
- New codes: `use_pairing` (422), `pair_expired` (410), `pair_needed`, `keys_replaced` and `member_listed` (409), and `kit_unknown` (503).
  `ERRORS` also lists `method_not_allowed`.
- Changed, on an account of the new form: `joinCode`, `grant`, `acceptGrants`, `requestDevice`, `pendingDevices` and `approveDevice` throw
  `use_pairing`.
- Changed: `setUp` also takes `ui` and `accept`, and lists this device at once. Before, the first unlock did that. So the next unlock asks for the
  password alone (`reason: 'approved'`). `accept: []` lists nothing.
- Changed, on an account of the new form: `devices()` was `{ id, label, at, approved, current, code, version }` and is `{ id, label, at,
  approved, current, joined? }`. `removeDevice()` returns `{ grants: [] }`. `members()` also has `paired`. `rotate()` returns a random `kid`, not
  `k2`.
- Changed: `unlock` can also return `notice: 'pair_needed'`, `ownKeys` and `moveError`, and `addCollections` can return `ownKeys`.
- Changed: a sealed write first checks that the keys are still in force, at most every 5 minutes. If another device ran `rekey`, the write is
  `keys_replaced` and the Store is locked. `store.outbox.flush()` can reject with `keys_replaced`, `rollback` or
  `seal_failed`, and every entry stays pending. A read of a document under a key that the Store does not hold checks at once, and so does each
  call of the unlock layer. A listener on one document hears `keys_replaced` once. A Store that is locked in this way shows no plain body of a
  collection that is not in `plain`.
- New storage: the IndexedDB database `ds-pair` holds the secret of a pairing that is under way.

## 0.14.0 (2026-11-24)

A new set of functions in the unlock layer, so the minor version moves (before 1.0.0): a recovery pack for a person who lost the
password or the Secret Key and has no device still unlocked (spec `2026-11-24-recovery-pack-design.md`).
- New: `makeRecoveryPack(store)` on an unlocked Store returns `{ account, host, fingerprint, code, made }` once. `code` is `DSR-` and 26
  characters. The store keeps a copy sealed under the code (`person/<account>/recovery`). A second pack replaces the first. Two devices at
  once: one gets `409 conflict`. In a group there is one pack for each account in each keys space. After `moveKeys`, make a new pack. A pack made before the move is in
  the app space and does not recover the group.
- New: `recover(store, { account, code, password, collections, plain, keys })` opens the pack, makes a new Secret Key, writes it and a new
  store copy (store copy last), holds the keys, and returns `{ account, kit }`. The old password and Secret Key stop working. Devices with a
  kept copy or a passkey keep working. A device approved through device join asks for both new secrets once (`approval_failed`). Approve it
  again (`approveDevice` with `replace: true`) to go back to the password only. The pack still works after `recover`.
- New: `showKit(store)` on an unlocked Store returns the kit again, or `404 no_secret_key`.
- New codes: `wrong_code` (401), `no_recovery` (404) and `needs_password` (422). `makeRecoveryPack` throws `needs_password` for a household
  member who unlocked from a device or passkey copy. Such a copy may hold the household's vault in place of the member's own. Unlock
  with the password, then make the pack.
- New exports: `makeRecoveryCode` and `normalizeRecoveryCode`.
- Changed: a password `unlock` also rewrites the Secret Key copy (`wrap/<account>/_sk.k1`) when it holds another Secret Key than the one
  that opened the store copy. Before, it wrote the copy only when it was missing. This heals a copy that a `recover` left stale when it
  stopped early.
- `setUp` and its kit are unchanged.

## 0.13.0 (2026-11-20)

A new set of functions in the unlock layer, so the minor version moves (before 1.0.0): add a device by comparing a short code (spec
`2026-11-20-device-join-design.md`, with its "As built" note).
- New: `requestDevice(store, { account, fingerprint, label, grants })` on the new device makes a device key and a request, and returns
  `{ id, code }` (`DSD-` and 8 characters). `fingerprint` is required: the account's `DSJ-` fingerprint (`joinCode` on the inviting device),
  carried in the invite beside the account id. A served account key with another fingerprint is `502 pub_mismatch`, before any write. `pendingDevices(store)` on a device that is in lists the requests (`code`, `version`, `conflict`).
  `approveDevice(store, id, { code, version, secretKey, replace })` seals the Secret Key to that request. `code` and `version` are required:
  they bind the seal to the request the person compared.
- New: `devices(store)` and `removeDevice(store, id)`, which returns `{ grants }`: the grant ids the device declared. The page revokes the
  device's store access from the store's own grant list for that device.
- New: `unlock` opens a device's seal and asks `ui.askSecret` with `reason: 'approved'` for the password only (`method: 'approved'`). A seal
  that opens, but whose Secret Key and the password do not open the store copy, gives `reason: 'approval_failed'` (password and Secret Key). A seal
  that does not open gives `'new_device'`. After a password or kept-copy unlock (`method: 'password'` or `'device'`), a device that has not
  written a request lists itself and seals the Secret Key to itself. This needs IndexedDB, a Secret Key copy on the store, and `'approved'`
  in `accept`.
- Changed: `accept` has a third kind, `'approved'`. The default is now `['device', 'passkey', 'approved']` (was `['device', 'passkey']`).
  Without `'approved'`, `unlock` does not open a seal and the device does not list itself, so `accept: []` still asks for both secrets each time.
- Changed: `forgetDevice` (any form) also deletes this device's device key for the keys space. The device must join again.
- New: a password unlock writes a copy of the Secret Key to the store (`wrap/<account>/_sk.k1`, sealed to the account's own key). A
  read-only token skips it.
- New codes: `no_request` (404), `no_secret_key` (404).
- A second request on a grant id that a live or approved request names is a `conflict` and cannot be approved. The grant ids are what the
  device declared, so this is advisory: single use of an invite rests on the store's single-use invite codes.

## 0.12.2 (2026-11-20)

- Fixed: a rollback found while checking a device copy (the store copy is older than this device has seen) throws `rollback`.
  In 0.12.0 and 0.12.1 it became `passkey_failed` and a password prompt, so a page that opens quietly never showed it (found by
  the planner app).

## 0.12.1 (2026-11-20)

- New: `forgetDevice(store, { all: true })` deletes every device copy for the store's keys space, on an unlocked Store too. An app
  that keeps one account per device calls it before `keepOnDevice` (asked by the planner app). An `all` that is not a boolean is
  `422 bad_input`, before anything is deleted.

## 0.12.0 (2026-11-20)

A new function in the unlock layer, so the minor version moves (before 1.0.0): keep the key on the device (spec
`2026-11-20-device-key-design.md`).
- New: `keepOnDevice(store)`, after an unlock. It keeps the private key in IndexedDB, wrapped under an AES-GCM key that is made
  non-extractable and kept in the same entry. Every later `unlock` on that device opens with no `ui` call and returns `method: 'device'`.
- New code: `no_device_store` (422), a page with no IndexedDB.
- New: `unlock(..., { accept })` names the device copies `unlock` may use: `['device', 'passkey']` (the default), `['passkey']`
  or `[]`. Another value is `422 bad_input` before any request. A copy of another kind is ignored, not deleted.
- Changed: `unlock` checks a device copy's key against the clear `pub` of the account's store copy, and checks the store copy's
  floor. A copy with another key (one that script on the origin planted) falls back to the password with `passkey_failed`.
- The device copy is one per account, per keys space and per origin. `keepOnDevice` and `addPasskey` replace each other's copy.
  `forgetDevice` deletes it. A passkey copy from 0.11.0 has no `kind` field and opens as before.
- The trust cost: with `keepOnDevice`, the data on that device is protected only by the OS account and the browser profile.
- Not changed: the first load still needs the store to answer (the manifest and the wraps are read from it).

## 0.11.0 (2026-11-18)

New functions and a new option in the unlock layer, so the minor version moves (before 1.0.0): shared keys for a group of apps. One
account, one password and one household open several apps, whose keyrings live in one keys space (spec `2026-11-18-shared-keys-design.md`).
- New: the `keys: { store, slot }` option on `setUp` and `unlock`. The keyring documents go to the keys Store, under qualified names
  (`<slot>_<collection>`), and the app Store gets its keys under the bare names. The unlocked Store remembers the keys Store and the slot.
- New: `addCollections(store, { collections })` → `{ added }`, k1 keys for collections that have none (also the `addCollection` backlog
  item). `moveKeys(store, { keys, ui })` → `{ moved }`, which moves an account's own app-space keyring into a keys space (`ui.askSecret`
  reason `'move'`). `grant` takes `everywhere: true` in a group (share once). `forgetDevice(store, { keys })` takes an optional second argument.
- New code: `slot_taken` (409), a slot that belongs to another app space. `bad_input` (422) also covers a bad slot or `keys` option,
  `everywhere` outside a group, `moveKeys` in a household, and `moveKeys` with a `keys.store` on the app space itself (the same
  base and namespace).
- New: `grant(..., { everywhere: true })` sets an optional `everywhere: true` on the member's roster entry (also on an existing entry).
  In a household, `addCollections` refuses with `404 no_grant` when it would make a new slot record for an account whose own entry
  has the mark: a promised member waits for the granter's grant instead of forking the slot. A roster with no field (0.10) means false.
- New: `addCollections(store, { collections, start: true })` skips that wait, on the person's explicit choice to start the app for
  the household. Every other check stays. This is the way out when both people are marked. A `start` that is not a boolean is
  `422 bad_input` before any request.
- With no `keys` option every call behaves as before. Old accounts and old wraps are unchanged.
- The trust cost: a page of one app in a group holds the private key that opens every app's wraps. A group is for apps that you trust equally.
- `test/group.test.mjs` pins it (65 tests), and `share.test.mjs` runs a second time with the household in a keys space
  (`UTOTE_TEST_GROUP=1`: 30 pass, 4 skipped, each with its reason in the file). 25 mutants of the new refusals are each caught by a
  failing test. The first run left nine survivors (slot_taken, slot-vault and share-record checks), and each now has a test.

## 0.10.1 (2026-11-18)

- New: a `no_wrap` error carries `collection`, the name of the collection with no key. An app can show which collection is
  waiting for a grant without matching the message text. The message, status and hint are unchanged.

## 0.10.0 (2026-11-17)

New functions in the unlock layer, so the minor version moves (before 1.0.0): share with a person. A second account joins one
household from its own device, with its own password and Secret Key (spec `2026-11-09-share-with-a-person-design.md`, revision 3).
- New: `joinCode(store)`, `grant(store, joinCode, { collections })`, `acceptGrants(store, { from })`, `share(store, account, { collections })`
  and `members(store)`. `collections` here is a list of names. Two new codes: `pub_mismatch` (422) and `no_grant` (404).
- Changed: `unlock` reads the household roster and takes grants from its members. `rotate` in a household takes a household-wide lock
  on the new kid first (a second rotation at once gets `conflict`), then grants the key to every member who holds the collection.
- Old wraps and solo accounts are unchanged. `unlock` makes one more list request, for the roster keys.
- A first `grant` that stops between the roster key and the roster recovers: the next `unlock` and `grant` finish it, but only for the
  creator's own r1, with no household vault in a wrap, no grant to the account, and no roster seen on this device. Any other roster key
  with no roster, or no roster key listed for an account in a household, is `rollback` (owner, 2026-11-17).
- `test/share.test.mjs` pins it: 34 tests, the spec's hostile-store cases first. 22 mutants of the refusals are each caught.
  `e2e/test_share_browser.py` runs the join in two browser profiles in Chromium, Firefox and WebKit.

## 0.9.1 (2026-11-16)

A fix in the unlock layer, with no change of shape. It applies 0.9.0's rule to `unlock.js`: only `404 not_found` means "no account".
- Old: `setUp` took any `404` on the store copy as "no account here", and set one up. `unlock` called any `404` `no_account`. A `404`
  that is not an answer, such as a proxy's page, could start a second account, or tell a person that theirs does not exist.
- New: both throw any other `404` as it came. `missingItem(e)` is exported from `adapter.js`, so the two layers share one rule.
- `test/unlock.test.mjs` pins it: with a bare `404` on the store copy, `setUp` writes no wrap and no copy, and `unlock` does not say
  `no_account`. A missing account still says `no_account`.

## 0.9.0 (2026-11-16)

A shape change, so the minor version moves (before 1.0.0). A missing item means `not_found` only (roadmap, B10).
- Old: `docs().get`, `kv.get` and `blobs.get` answered `exists: false` for any `404`. On a relay, which has no kv, `kv.get` said
  "no such key" where the truth was "this store has no kv".
- New: only a `404` with code `not_found` gives `exists: false`. Every other `404` throws with its own code: `capability_not_declared`,
  `unknown_collection`, `not_initialized`, `plan_not_found`, and a `404` with no code, such as a proxy's page.
- A page that read an undeclared kv or blobs store as empty now gets a throw. Declare the need, or do not call it on a relay.
- CONTRACT.md says the same (`404 not_found → exists:false`), and §11 now says a relay answers a route it does not offer with
  `404 capability_not_declared`, never `not_found`. utote.php already did. `spec/conformance/test_undeclared_capability.py` pins it on
  both servers, and `test/missing_means_not_found.test.mjs` pins the client.

## 0.8.0 (2026-11-16)

A shape change, so the minor version moves (before 1.0.0). A locked read of a sealed doc no longer hands out the envelope (roadmap 2.2, B9).
- Old: with no key for a collection, `get`, `cached` and `list({ bodies: true })` gave the stored envelope `{clear, meta, sealed}` as
  `data()`, so a page could show ciphertext as if it were the document.
- New: such a read gives `exists: true` and the server's `version`, and `data()` throws `no_keys`. The snapshot, or the list item, also
  carries that error as `error`, as a `seal_failed` item already does. A missing doc still gives `exists: false`. The owner's ruling, 2026-11-16.
- The adapter decides by the body's shape: top-level keys exactly `clear`, `meta` and `sealed`, with `sealed` an object and `sealed.v` an
  integer (the shape CONTRACT.md has a server enforce on a sealed collection). It asks the server nothing more, and `cached` stays
  synchronous. A plain doc that an app wrote in exactly that shape reads as locked too: accepted, because it fails closed.
- A page that lists a sealed collection must handle `i.error` on a locked device, not only after a key mismatch.
- `test/locked_read.test.mjs` pins it.

## 0.7.0 (2026-11-11)

A shape break, so the minor version moves (before 1.0.0). Server SQL is an add-on, never core (roadmap B8).
- Old `store.sql.query(statement, params)`, new `import { query } from './addons/sql-server.js'; query(store, statement, params)`.
- Old `store.sql.parquet(statement, params)`, new `parquet(store, statement, params)`, from the same file.
- Old `store.sql.tableParquet(name)`, new `tableParquet(store, name)`, from the same file.
- The requests and the replies are unchanged, and so is every refusal. `adapter.js` does not import the add-on. A page copies it.
- README documents `req`, `raw` and `nsPath`, with their 0.2.0 shape, as the calls an add-on may use besides the documented API.
- `test/sql_server.test.mjs` pins the behavior. It ran against `store.sql` before the move.

## Docs (2026-11-11, no version change)

- README: what `store.offline` means for `store.rights` and `can()`: the last answer this device saw, not refreshed on the object, and
  never a permission (B7). `test/rights_unknown.test.mjs` pins it.

## 0.6.0 (2026-11-11)

An addition; no shape changed.
- `store.invite({ rights, maxUses = 1, returnTo, expires })`: `POST /invites` with `{ns, rights, max_uses, return?, expires?}`, for this
  store's namespace. It returns the reply unchanged: `{code, url}`. Read `url`; no server sends `link` or `invite_url`.
- It refuses with `422 invalid_options`, before any request: an argument that is not a plain object, an unknown key, `rights` that is not
  a non-empty array of strings, `maxUses` that is not a positive integer, and `returnTo` or `expires` that is not a string. Which values
  the store accepts is its own rule (CONTRACT §6 `invite`), so the client does not copy it.

## 0.5.0 (2026-11-11)

An addition; no shape changed.
- `Store.open(ns, { key = 'ds', offline = false })`: this device's saved connection, only if it is for exactly `ns`. It returns `null`,
  with no request, when nothing is saved, when the saved string is for another namespace (a prefix or a longer one included), or when it
  does not parse or names a host that is not a host name. Otherwise it is `Store.reopen(cs, offline)`.
- `open` reads only the saved string. It never reads the URL or its fragment, and never redeems a code. A first connection is still
  `Store.fromLocation`.
- A namespace that is not a non-empty string is refused: `422 invalid_namespace`.

## 0.4.0 (2026-11-11)

A shape break, so the minor version moves (before 1.0.0).
- The Firestore-like shim moved out of core. Old: `import { firestoreLikeShim } from './adapter.js'`. New:
  `import { firestoreLikeShim } from './firestore-shim.js'`. `adapter.js` no longer exports it, and there is no re-export.
- `firestore-shim.js` is a separate file to copy beside `adapter.js`. A page that caches its files must add it to its install list
  and to the hash that names its cache, or an installed page keeps a shim that never updates.
- New on the shim: `cached(key)`, which is `store.docs(<collection>).cached(key)`: a snapshot with `fromCache: true`, or `null`; a
  Promise on a sealed collection. A page no longer needs to patch it on.
- Unchanged: `doc(key).get`, `.set(body, options)`, `.update`, `.onSnapshot` (the 5 s poll that pauses while the page is hidden, in
  `docs.subscribe`), `list(prefix)` → keys, and `can`.

## 0.3.1 (2026-11-11)

Widens what is accepted; no shape changed.
- `kv.list` and `blobs.list` accept `{ prefix }` made with `Object.create(null)`, as `req` and `raw` already accept their options.
  Both checks now share one rule: a literal object or one with no prototype.

## 0.3.0 (2026-11-11)

A shape break, so the minor version moves (before 1.0.0). One shape for get, a missing item and list, on `docs`, `kv` and `blobs`.
- **No guard can see this one, so check old callers by hand:** old `kv.get(key)` returned the value, or `null` when missing. New
  `kv.get(key)` returns `{exists, data()}`. Old code such as `const v = await kv.get(k); if (v) …` is now always true. Use
  `(await kv.get(k)).exists`, and `.data()` for the value.
- `kv.get`: old → the value, or `null` on `404`. New → `{exists: true, data() → value}`, or `{exists: false, data() → null}`.
- `kv.all()` is removed. Old `all()` → `{key: value}`. New `list({ prefix })` → `[{key, data()}]`, sorted by key, because the server's
  order is not specified. `GET /kv` has no prefix, so `list` filters on the client, and the server's 5 MiB cap still applies.
- `blobs.get`: old → a `Blob`, and a missing blob threw `not_found`. New → `{exists: true, sha256, content_type, data() → Blob}`, or
  `{exists: false, sha256: null, content_type: null, data() → null}`. `sha256` comes from the `ETag`. The field names are the server's,
  the same as on a `blobs.list` item.
- `blobs.list`: old `list(prefix)`, a string. New `list({ prefix })`. The items are the server's fields, unchanged:
  `{key, bytes, sha256, content_type, updated_at}`.
- `kv.list` and `blobs.list` refuse an argument that is not `undefined` or a plain object with only a string `prefix`:
  `422 invalid_options`, before any request. So an old `blobs.list('pics/')` fails loudly and does not list everything.
- Unchanged: `docs.get` and `docs.list`, which already had this shape, and `set`, `put` and `remove` on all three. A missing item is
  still any `404`, as on `docs.get` before.

## 0.2.0 (2026-11-11)

A shape break, so the minor version moves (before 1.0.0).
- `req`: old `req(method, url, body, headers)`, new `req(method, url, { body, headers })`, the same options as `raw`. A two-argument
  call, `req(method, url)`, is unchanged.
- `req` and `raw` refuse a third argument that is not `undefined` or a plain object with only `body` and `headers` keys:
  `422 invalid_options`, before any request. A positional body, a string, a number, `null`, an array, a `Map`, a `Blob` or a class
  instance is refused.
- What the guard cannot see, so check old callers by hand:
  - an old positional body whose only keys are `body` or `headers` is read as options;
  - an old `req(method, url, {})`, which meant "send `{}`", now sends no body. `{}` is valid options and is not refused.
- `path` is exported beside `segment`: it encodes each segment of a key and refuses `.`, `..` and empty segments.
- `invalid_options` is in `ERRORS`.

## 0.1.0 (2026-11-11)

The first numbered version. Additions only; no shape changed.
- `VERSION`, exported from `adapter.js`.
- `ERRORS` (`adapter.js`): a frozen, sorted array of every code a page can see from the client: its own, the contract's, and every code an
  in-repo server raises. When a refusal has no `error` field, `e.code` is the HTTP status, a number; give words by `e.status` for any code that is not a string.
- `UNLOCK_ERRORS` (`unlock.js`): the same for the codes the unlock layer raises itself.
