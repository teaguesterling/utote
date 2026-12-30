# utote.js

The reference utote client, and the flagship part of utote. This is utote.js **0.15.1** (`VERSION` in `adapter.js`; changes in `CHANGELOG.md`). It conforms to utote spec **0.1.0** (`spec/VERSION`).

`ERRORS` (`adapter.js`) and `UNLOCK_ERRORS` (`unlock.js`) list every code a page can see. When a refusal has no `error` field, `e.code` is the HTTP status, a number: give words by `e.status` for any code that is not a string.

| File | What it does |
|---|---|
| `adapter.js` | `Store`: connect, docs, kv, blobs, subscriptions, the offline outbox, sealed collections, DPoP-bound tokens, the manifest pin. One file, no dependencies. |
| `firestore-shim.js` | An add-on: `firestoreLikeShim(store)`, the Firestore-like shape a page written for `claude.use('db')` calls. `doc(key).get`, `.set`, `.update`, `.onSnapshot`, `list(prefix)` → keys, `cached(key)` and `can(right)`, all over `store.docs`. The key's first segment names the collection. |
| `addons/sql-server.js` | An add-on: server SQL (CONTRACT §5). `query(store, statement, params)`, `parquet(store, statement, params)` → bytes, `tableParquet(store, name)` → bytes. |
| `unlock.js` | The unlock layer: an account, a password and a Secret Key, the keyring, passkeys, a key kept on the device, key rotation, a household, and a group of apps with one keys space (shared keys). Also `rekey`, which replaces every key, and pairing by a link (0.15.0). It imports the next three files. |
| `ring.js` | One sealed document with all keys of an account. For `unlock.js`; a page does not call it. |
| `pairing.js` | The pairing link, the code that people compare, and the secret of a pairing on the device. For `unlock.js`; a page does not call it. |
| `household.js` | The list of members and the grants between them. For `unlock.js`; a page does not call it. |
| `device-key.js` | A Node CLI that makes and loads a device key file, for scripts and devices with no browser. Not page code. |
| `local-provider.js` | A store inside the page, with no server, for tests and offline demos. |
| `package.json` | The npm package `utote`: ES modules, with `exports` for the add-ons. |
| `test/` | The node tests. They run against a fresh utotepy: `bash clients/utote.js/test/run_adapter.sh`. |

## Use it in an app

Install from npm: `npm install utote`, then `import { Store } from 'utote'`. The add-ons are `utote/firestore-shim`, `utote/addons/sql-server` and `utote/unlock`.

Or copy the files:

Copy `adapter.js` beside the page, and also `firestore-shim.js` if it uses the shim, and `addons/sql-server.js` if it uses server SQL.
An app that has sealed collections copies four more: `unlock.js`, `ring.js`, `pairing.js` and `household.js`.
Import them as modules. A page that caches its files (a service worker) must list and hash each one it copies.
A page that keeps one store per namespace opens it with `await Store.open(ns, { key = 'ds', offline = false })`. It returns the store
saved on this device under `key` only if that string is for exactly `ns`, and otherwise `null`, with no request. It reads only the saved
string: never the URL or its fragment, and it redeems nothing. A first connection still goes through `Store.fromLocation`.

**Rights not known yet.** `store.offline` true means the store could not be reached when it was opened, so `store.rights` and
`store.can()` report the last answer this device saw, not a confirmed one. They do not update on this object when the store answers
again: reopen it to confirm. So `can()` offline is a guess for the page's controls, never a permission. The store still decides every
request, and a write the page queues offline on a stale `can()` can still be refused on flush with `forbidden`. An unknown answer is not
a yes. A page should not lock or unlock its controls on `can()` alone while `store.offline` is true.

`await store.invite({ rights, maxUses = 1, returnTo, expires })` asks the store for an invite for this store's namespace. It returns the
store's reply unchanged, `{code, url}`. Give `url` to the other device. On a relay, `url` is the app link with `#code=…&invite=1&host=…`
(CONTRACT §11). Only the types are checked; the store decides which rights, uses, return origins and lives it allows.

**Server SQL is an add-on.** `import { query, parquet, tableParquet } from './addons/sql-server.js'`, then `await query(store,
statement, params)` → `{columns, rows, row_count, truncated}`. Core has no `store.sql`. SQL is optional in the spec, and a relay never
offers it: there every call fails with `404 capability_not_declared`, and the add-on never falls back. Server SQL runs on the tables of
the manifest's `sql.init` and never reads a collection, sealed or plain. A collection's name is not a table: `422 invalid_sql`. SQL over
sealed data needs the page to decrypt first (`addons/sql-local.js`, later). Every refusal comes from the store, unchanged.

**The add-on surface.** An add-on takes `store` first and uses only these calls, as well as the documented ones above:
- `store.raw(method, url, options)` → the `Response`. `options` is `undefined` or a plain object with only `body` and `headers` (0.2.0);
  anything else is `422 invalid_options` before a request. A refusal is thrown as an error with `status`, `code`, `message` and `hint`.
- `store.req(method, url, options)` → `raw`, then the JSON body.
- `store.nsPath(rest)` → `/ns/{ns}` + `rest`. It does not encode `rest`: encode each segment yourself (`segment`, `path`).

`docs/guides/app-authors.md` walks through an app from the first connect to sealed data. `docs/guides/keys-and-pairing.md` has `rekey`, pairing
and households, and what changes when an app takes 0.15.0.

An app that copies the files should check their sha256 against a release. Until utote.js has releases, compare with the commit you
copied from.

## The contract with apps

The names an app calls, the error codes it branches on, and the storage keys (`ds` in `localStorage`, `ds-keys` in IndexedDB) do not
change without a line in the changelog. Before 1.0.0, a breaking change is allowed, and it gets that line.
