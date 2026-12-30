# MANIFEST — the simplified DDL, file conventions, and auto-detection

The example below holds `//` comments for explanation, and a real manifest cannot. The manifest is one JSON file, `datastore.json`, shipped with the app. It is the only thing the store needs from the app. It does three jobs: initialize a namespace, describe a namespace to anything that asks, and carry migrations.

## 1. Shape

```json
{
  "app": "week-planner",            // required; second level of the namespace path
  "schema": 2,                           // required; integer; bump when a collection or table changes shape
  "title": "the planner app",          // shown on the connect page
  "needs": {
    "kv": {},                            // present = app uses kv
    "docs": {
      "weeks":   { "key": "weeks/{monday}", "sealed": false,  "json_schema": "schemas/week.json" },
      "checks":  { "key": "checks/{monday}", "sealed": false },
      "pending": { "key": "pending/{id}", "sealed": false, "ttl_days": 30 }
    },
    "blobs": {
      "photos":  { "prefix": "photos/", "max_mb": 20, "types": ["image/*"] }
    },
    "sql": {
      "dialect": "duckdb",
      "init":   ["sql/01_schema.sql", "sql/07_principles.sql"],   // run in order on init, inside one transaction
      "tables": ["week_history", "pantry_items", "receipts", "receipt_lines"],   // what inspect should see after init
      "seed":   ["sql/seed.sql"]                                  // optional, run once
    }
  },
  "migrations": [
    { "from": 1, "to": 2, "sql": ["migrate/002.sql"] }              // SQL only in v1
  ],
  "files": { "sql/01_schema.sql": "CREATE TABLE ...", "migrate/002.sql": "..." },  // request only; see below
  "rights_hint": { "share_default": ["read", "write"] }           // what the connect page preselects for invites
}
```

Field rules:
- `app` must equal the `app` segment of the namespace. `schema` is an integer ≥ 0. Fields the store does not know, such as `notes`, are kept and returned.
- `key` patterns use `{name}` placeholders, one or more, such as `{ref}/{seq}`. The daemon validates keys against the pattern (`{monday}` = `\d{4}-\d{2}-\d{2}`, `{id}` = `[A-Za-z0-9_-]{1,64}`, anything else = `[^/]+`).
- `json_schema` is optional. When present the daemon validates `PUT`/`PATCH` bodies and returns `422` with the path of the failing field. Keep schemas permissive (`additionalProperties: true`) so an app can add fields without a migration. A schema runs on the provider, so it may not hold a reference outside its own document, `$id`, `pattern` or `patternProperties`. Those return `422`.
- Each `migrations` step needs integer `from` and `to`, with `to` above `from`.
- An export holds a `.format` file. An archive with none is from before sealing, so a collection with no flag in it imports as plain. Format `2` added the sealed default. Format `3` adds `sealing.json`.
- `sealing.json` is the namespace's record of sealing: `{"<collection>": true | false, …}`, with `true` for sealed. It names every collection the namespace has held, also one that the manifest has since dropped. On `import`, a name keeps that sealing for the life of the new namespace. An archive with no `sealing.json` is older, and its sealing comes from its manifest only. `import` refuses a record that disagrees with the archive's manifest, or with the target namespace's own record, with `422 invalid_archive`.
- `ttl_days` is accepted and **does nothing yet**: the daemon has no code that reads it. It is meant to let the daemon garbage-collect a collection (chat proposals, caches).
- **A collection is sealed by default.** The server then stores `clear`, `meta` and an encrypted `sealed` part, and `json_schema` is refused. These examples set `"sealed": false`, because `clients/utote.js/adapter.js` can seal, but passwords, key storage and recovery are not built. `"clear": ["field"]` on a sealed collection names fields that stay readable, for ever. They are not encrypted on the provider's disk. See `CONTRACT.md`, "Sealed collections".
- `sql.init` files are plain DuckDB SQL. This is the "simplified DDL" for SQL: the daemon does not interpret them; it runs them. The simplification is in `docs` and `blobs`, which need no DDL at all.
- `files` maps every path named in the manifest to its text, on `init` and `migrate` requests. The daemon fetches nothing. A named path missing from `files` returns `422`. `files` is not stored as part of the applied manifest.
- A migration step runs its `sql` files. The daemon records `schema` only when every step succeeds. **The daemon runs no app JS in v1 (The owner's ruling, 2026-11-02).** `docs` reshapes wait until a real migration needs one. App SQL runs sandboxed, with external access off.
- An `init` file may depend only on what earlier files create. The store holds no app data bundle, so a view over a table outside the store fails `init`.
- A need may carry `"optional": true`, such as `"sql": {"optional": true, "dialect": "duckdb", …}`. A provider that lacks an optional need applies the rest of the manifest, and `init` names the need in `skipped`. `CONTRACT.md` §1 holds the rule. The flag sits on the need, so a `docs` collection or a blob store may not be named `optional`, otherwise `422`. When `sql` is skipped, the `sql` of every migration step is dropped too.

## 1a. Views

A manifest may hold `views`, for clients that run SQL, such as the DuckDB extension. `views` is keyed by schema name, and each schema is a map of view name to one DuckDB `SELECT`.

```json
"views": {
  "app":       { "dinners": "SELECT key AS week, d->>'dt' AS day, d->>'dinner' AS dinner FROM docs.weeks, unnest(CAST(body->'days' AS JSON[])) AS t(d)" },
  "analytics": { "dinner_counts": "SELECT dinner, count(*) AS times FROM app.dinners GROUP BY dinner ORDER BY times DESC" }
}
```

- `views` is an object of objects, and each view is one string. Any other shape returns `422`.
- A `views` schema may not be named `docs`, because `docs` holds the raw collections. Such a name returns `422`.
- A provider stores `views` and returns it in `GET /ns/{ns}/manifest`, and never runs it. The SQL sits inline, because that route returns no `files`.
- The convention: `docs` is the schema of raw collections. A view refers to `docs.<collection>` or to a view in another schema.
- `app` holds views the app means for people. `analytics` holds heavier summaries. Other schema names are allowed.
- A view changes with the manifest's `schema`, like everything else in it.
- The example runs on DuckDB 2.0.0 (measured 2026-11-08, on two sample week documents).

## 2. Auto-detection

Three directions, one declaration.

1. **App → store.** At boot the adapter calls `GET /ns/{ns}/manifest`. Cases:
   - `404`: namespace is empty → the adapter offers `init` (needs `admin`), or runs it if the connect page did not.
   - `schema` equal → proceed.
   - `schema` lower → offer "Upgrade data to v{n}" (needs `admin`); until then read-only.
   - `schema` higher → read-only with "This data was upgraded by a newer version of the app."
   - a different `app` → the app is reading another app's data. It proceeds under its grant and does not call `init`.
2. **Store → anything.** `GET /ns/{ns}/inspect` returns what exists regardless of manifest: collections and counts, blob prefixes and sizes, SQL table names. `GET /ns/{ns}/sql/tables` gives the columns. An agent uses this to orient. The admin UI uses it to show a namespace.
3. **Page → extension.** The page declares its manifest:
   ```html
   <link rel="datastore-manifest" href="datastore.json">
   <!-- or inline -->
   <script type="application/datastore+json">{ "app": "…", "schema": 1, "needs": { … } }</script>
   ```
   The extension reads it and offers **Connect** (opens the connect flow with `manifest=` prefilled). A page with no declaration gets only the `localStorage` lift: the extension exports current keys into `kv` and, if the user opts in for that origin, shims `localStorage` to sync. The lift writes a minimal manifest `{app:<origin host>, schema:0, needs:{kv:{}}}`, with `:` in the host replaced by `-`.

## 3. File and REST conventions (the flat-file layout)

A namespace is a directory. An export holds its contents, with paths relative to it. This layout is the export format, the backup format, the restore format, and the layout a plain file-server engine uses. Anything an engine stores must round-trip through it.

```
<provider>/<app>/<instance>/
  .format                        # archive format: "3" (see §1). No file means an archive from before sealing
  .manifest.json                 # applied manifest + {"schema": 2, "app": "…", "initialized_at": …}
  .schemas.json                  # {"<collection>": <its JSON Schema>} for each collection that has one
  sealing.json                   # {"<collection>": true|false}: the sealing of every name the namespace has held (format 3)
  docs/<collection>/<key>.json   # {"version": n, "body": {...}, "updated_at": …, "updated_by": …}; a tombstone has "deleted": true and no body
                                 # keys containing '/' map to subdirectories: weeks/2026-11-02 → docs/weeks/weeks/2026-11-02.json
  kv.json                        # {"key": "value", …}
  blobs/<key>                    # bytes; a sidecar blobs/<key>.meta.json holds content_type and sha256
  sql.duckdb                     # the instance database (absent when sql is not in needs)
  .cursor                        # last write sequence (engines that need it)
```

REST follows from it: every path in `CONTRACT.md` is a file in this tree, and `GET /ns/{ns}/export` is `tar` of the directory. A "REST provider" is therefore any static file host plus a thin write path; a "file provider" is the directory itself (local, Syncthing, a mounted share). Both are engines behind the one contract. An in-browser app or an extension session can also be a provider, and providers will sync with each other later.

## 4. The simplest possible provider

A daemon that implements `docs`, `kv` and `blobs` as this directory tree, with `version` read from the JSON and `If-Version` compared before write, is a conformant provider with no database at all. Build this one first in S2 if DuckDB gets in the way; switch `docs` to the DuckDB table when cursors need to be fast.
