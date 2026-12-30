# utote.js roadmap

## the planner app's asks (its needs document, section 2, 2026-11-10)

| # | Ask | Status |
|---|---|---|
| 2.1 | Open the connection for a named namespace, without parsing `ds` | Accepted: branch B5 |
| 2.2 | Ask whether a sealed doc exists while the device is locked | Done on branch b9-sealed-locked-read (0.8.0): `exists: true`, `data()` throws `no_keys` (owner, 2026-11-16) |
| 2.3 | A typed `invite({ rights, maxUses, returnTo })` that returns `{ url }` | Accepted: branch B6. The reply field is documented, not changed |
| 2.4 | A documented meaning for "rights not known yet" | Accepted: branch B7 |
| 2.5 | `cached` on the Firestore-like shim | Accepted: branch B4 (the shim as a view over `docs`) |
| 2.6 | `pin(bundled)` with the page's own manifest | Done: `store.pin` (relay-profile-oauth, merged 2026-11-10) |
| 2.7 | The unlock layer and the share calls in a stable place | Done for unlock: `clients/utote.js/unlock.js`. The share calls follow the share-with-a-person plan |
| 2.8 | A `VERSION` export, and a sha256 per release | Accepted: branch B1 |
| 2.9 | The error codes as one exported list | Accepted: branch B1 |

## The order of the utote.js branches

The the planner app session makes these changes, one branch each. Claude reviews each against the tests and the mutants.

1. **B1** `VERSION` and the exported error-code list.
2. **B2** Export `path`, and one argument shape for `req` and `raw`.
3. **B3** One shape for `docs`, `kv` and `blobs`: get, a missing item, list.
4. **B4** The Firestore-like shim as a view over `docs`, with `cached`.
5. **B5** Open a connection by namespace.
6. **B6** A typed `invite()`.
7. **B7** A documented "rights not known yet".
8. **B8** `addons/sql-server.js` (below).

No deprecation step before 1.0.0. In-repo callers change in the same branch. Each break gets a changelog line with the old and the new
shape.

## Core and add-ons

Core is `docs`, `kv` and `blobs`, and every safety rule. An add-on is a module of functions that take `store` first and use only
documented core calls, as `unlock.js` does. Examples: an ORM, a relational API like DuckDB's, HTTP requests with caching.

**SQL is an add-on, never core.** Server SQL is optional in the spec, a relay never offers it, and it cannot read a sealed collection.
- `addons/sql-server.js` (B8, done in 0.7.0): what were `store.sql.query`, `parquet` and `tableParquet`, unchanged in behavior.
- `addons/sql-local.js` (later, its own design): DuckDB-Wasm in the page over documents the page opened and decrypted. It returns the same
  reply shape as the server's `/sql`.

## Later

- Share with a person: `joinCode`, `grant`, `acceptGrants`, `share`, `members`, in `unlock.js`.
- **`setUp` refuses a second household by accident.** Two `setUp`s in one namespace mint independent keys (both kid `k1`), and each
  account's docs fail as `seal_failed` for the other (measured on the planner app's /check, 2026-11-11). In the share plan: `setUp`
  with collections returns `409` when the keyring already holds another `person/` record, with a hint to use a join code.
- **Add a key for a new collection to an existing account** (`addCollection`). Today `setUp` and `unlock` take the collections at
  set-up only, and `rotate` needs an existing key, so a new sealed collection (the planner app's `variations`, schema 5) gives
  `no_wrap`. It belongs in the share plan, because the key must also be granted to every household member.
- **Refresh rights when the store answers again.** Today a store opened offline keeps the rights of its last answer, with
  `offline` true, for the life of the object (B7 documents it; `test/rights_unknown.test.mjs` test 3 pins it). Refreshing through
  `/whoami` on the first request that succeeds would suit a page that stays open. Two risks to design for: a request sent during the
  refresh, and rights that shrink, so a control the page showed must close. Its own branch.
- **A missing item means `not_found` only.** Done in 0.9.0 (B10, branch b10-missing-means-not-found). Today `get` on `docs`, `kv` and `blobs` answers `exists:false` for any `404`. On a relay,
  `kv` is undeclared, so `kv.get` says "no such key" where the truth is "this store has no kv". Map only `not_found` to
  `exists:false`, and let `capability_not_declared` and `unknown_collection` throw. Its own branch, after B3 (datastore, 2026-11-11).
- the planner app's clean break: the app keeps its own code apart from utote.js. Not soon.
