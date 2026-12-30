# CONTRACT — the store API (v0.4 draft, corrections expected)

The conformance suite in `tests/` is the executable form of this document. Changes from the handoff draft are listed in §10.

## 0. Conventions

**Base.** All paths are under a base URL. All requests carry `Authorization: Bearer <token>`, or `Authorization: DPoP <token>` with a proof for a key-bound grant (see **Key-bound tokens**), except `POST /invites/{code}/redeem`, `GET /connect` and the OAuth routes of §12. All bodies are JSON unless stated. `POST /oauth/token` and `POST /oauth/device` take `application/x-www-form-urlencoded`, as OAuth requires (§12).

**Success.** Every success is `200` with a JSON object, except blob `GET` (bytes), `304` (empty), `export` and plan snapshots (tar), and parquet results. Clients ignore response fields they do not know, so a provider may add fields. Timestamps, including the `expires` input, are RFC 3339 in UTC.

**Errors.** Every refusal is `{ "error": "<code>", "message": "<reason>", "hint": "<what to change>" }`. The conflict refusal adds `current`. A hint names the fix that works, not only the rule that was broken. `spec/conformance/test_refusal_hints.py` holds the cases that once pointed elsewhere.

| status | meaning |
|---|---|
| `400` | an OAuth error code (§12), on `POST /oauth/token` and `POST /oauth/device`. Also `invalid_scope` on `POST /grants` |
| `401` | no token, unknown token, revoked token or expired token. `dpop_required` or `dpop_invalid` for a key-bound token (see **Key-bound tokens**) |
| `403` | the grant does not cover this. `message` names the namespace and the rights needed |
| `404` | `not_found`, `plan_not_found`, `not_initialized`, `unknown_collection` or `capability_not_declared` |
| `428` | `version_required`: a sealed write, or an insert, needs `If-Version` |
| `409` | `conflict`, `not_approved`, `plan_hash_mismatch`, `schema_mismatch`, `not_empty` or `key_conflict` |
| `410` | `invite_used`, `code_used`, `plan_used` or `moved`: the namespace is frozen for a move, and it carries no location (§1a) |
| `429` | `busy`: too many requests running or waiting on one instance. Carries `Retry-After`. |
| `503` | `engine_unavailable`: a remote engine did not answer. Try again shortly. |
| `413` | `too_large` or `tenant_limit`: over a limit. `hint` states the limit. With `tenant_limit`, `hint` also states the usage |
| `429` | `too_many_attempts`: a relay's connect password check is locked (§11). `Retry-After` says for how long |
| `415` | blob type not allowed by the manifest |
| `422` | invalid input, including a bad key, a bad `If-Version` or a bad manifest |

**Tenant limit.** A provider may set one size limit for every namespace it holds. On a relay, the limit is per account (§11). A provider with no limit never returns `tenant_limit`. The limit is soft. These writes return `413 tenant_limit` when they would pass the limit. The test is usage plus the incoming body. The writes are a `PUT` or `PATCH` of a document, a `PUT` of a `kv` value or blob, and an `import`. A `sql` write and a plan `run` do not know their size first. They return it when usage is already at the limit. A read, an `export` and a read-only `sql` query always work. The tenant limit never judges a delete, so a person can make room. This includes a `sql` `DELETE` or `DROP`. Such a statement works, but it need not free room, because a SQL file may not shrink. Then the operator raises the limit, or the owner copies the data out. `init`, `migrate` and a plan `rollback` are not judged. Usage is the stored bytes of live documents and `kv` values, blob files and the `sql` file. A sealed body counts as stored. `hint` states the limit and the usage in MiB. A client does not retry a `tenant_limit` refusal, because waiting does not make room.

**Namespaces.** `{ns}` is `provider/app/instance`, three literal path segments with `/` kept: `/ns/home/week-planner/household/inspect`. Each segment matches `[a-z0-9][a-z0-9._-]{0,63}`, otherwise `422`. Provider names should not be machine names, because data moves between machines. A grant covers its own node and every node below it. Coverage compares whole segments: a grant on `home` does not cover `homestead/a/b`.

**Keys.** A key in a path is the rest of the path. Clients write `/` literally and percent-encode every other reserved byte. A server treats `%2F` the same as `/`. Empty keys are invalid. Every key is rejected with `422` if any `/`-separated segment is `.`, `..` or empty, if it holds a control character, if it exceeds 1024 bytes, or if a segment exceeds 200 bytes.

**Rights.** `write` implies `read`, and `admin` implies `read`, `write` and `maintain`. `maintain` implies `read` only. `invite` and `schema` imply no other right (§6). `manage` implies no other right. Only a relay has it (§11). Responses list the expanded set.

**Origins.** The reasons are in `docs/guides/security-model.md`. CORS decides who can read a reply, and it does not stop a request being sent, so the server checks before it acts.
- A grant's `origins` is a list of origins, `"first-use"` or `[]`. The default is `"first-use"` for `human` grants and `[]` for `agent` and `device` grants.
- A request with an `Origin` header must match the grant, otherwise `403 origin_refused` and no effect. `Origin: null` is always refused. `[]` refuses every `Origin`. `"first-use"` binds to the first `Origin` it sees.
- A request with no `Origin` header is allowed for any grant, because same-origin `GET` requests omit it.
- CORS headers appear on every reply to a matching request, including refusals, so a page can read the reason. They reflect a known origin only, with `Vary: Origin`. They never use `*` and never allow credentials. They allow `Authorization`, `Content-Type`, `If-Version` and `DPoP`, and they expose `ETag`.
- A preflight has no token. For `/ns/{ns}/…`, an origin is known if a grant covering `{ns}` lists it, or if a live unbound `"first-use"` grant covers `{ns}`. For `/whoami` and `/ns`, the same test covers all grants. A revoked or expired grant keeps its origins known, because otherwise its page sees a network error in place of `401` and cannot tell revocation from being offline. This admits a reply and no data: the token check still refuses.
- `/grants`, `/invites/{code}/redeem`, `/connect`, and plan approval send no CORS headers. A relay with an admin origin makes one exception for `/grants` (§11 **The admin origin**).
- `POST /invites` answers CORS and its preflight for an origin that a grant lists by name, when that grant holds `invite` or `admin`, or on a relay `manage`. A `"first-use"` grant does not make an origin known here. The caller's own grant must hold one of these, otherwise its reply has no CORS headers. A refused token is the exception: its `401` has CORS headers when a grant with one of these lists the origin. That `401` holds no data.
- `POST /oauth/token` answers CORS and its preflight as `POST /connect/redeem` does (§7). For `authorization_code`, `Origin` must equal the code's origin. For `refresh_token`, `Origin` must be one of the grant's `origins`.
- A grant with no `origins` gets no CORS headers on a refresh, and an unknown refresh token gets none. `POST /oauth/device` sends no CORS headers.
- A preflight has no body, so it cannot see `grant_type`. The preflight for `POST /oauth/token` answers any origin, and the reply to the `POST` applies the rules above.
- `GET /.well-known/oauth-authorization-server` answers `Access-Control-Allow-Origin: *`. It is public metadata, and it allows no credentials.

**Key-bound tokens.** A grant with a `jkt` is bound to one key pair, as RFC 9449 (DPoP) says. A copied token then opens nothing without the private key.
- A request with a bound token carries `Authorization: DPoP <token>` and exactly one `DPoP: <proof>` header.
- The proof is a compact JWS. Its header holds `typ` `dpop+jwt`, `alg` `ES256`, and `jwk`, an EC P-256 public key with only `kty`, `crv`, `x` and `y`.
- Its payload holds `jti` (16 or more random bytes), `htm` (the method), `htu` (the URL with no query or fragment), `iat` (seconds) and `ath`.
- `ath` is the base64url SHA-256 of the token. A proof on `POST /connect/redeem` or `POST /oauth/token` has no `ath`, because the request sends no token.
- `jkt` is the RFC 7638 thumbprint of the key: base64url, with no padding, of the SHA-256 of `{"crv":…,"kty":…,"x":…,"y":…}`. It is always 43 characters.
- The `htu` host name, with no port, is one of the provider's hosts or its public host. Its scheme is `http` only for `localhost` and `127.0.0.1`, otherwise `https`. Its path, percent-decoded, is the request path. The provider never uses the `Host` header for this check.
- `iat` is within 300 seconds of the provider's clock. A `jti` seen in the last 600 seconds is refused.
- A bound grant with `Authorization: Bearer` returns `401 dpop_required`, with the hint "This token works only with the key it was issued to. Connect this device again."
- A proof that fails a check returns `401 dpop_invalid`, and `message` names the check. A missing or second `DPoP` header, and a proof on a grant with no `jkt`, also return `401 dpop_invalid`.
- A proof that fails the `iat` check has the hint "This device's clock is more than 5 minutes off. Correct the clock, then try again."
- Both refusals carry `WWW-Authenticate: DPoP error="invalid_dpop_proof", algs="ES256"`. No message repeats a token or a proof.
- The grant checks (unknown, revoked, expired) come first. The root token from the provider's configuration is never bound.

**Host.** A provider answers only for its configured hosts. Any other `Host` returns `403 bad_host`, which stops DNS rebinding.

**Human sign-in.** `/connect` and plan approval need a human, which is separate from any token. On a tailnet, this is the `Tailscale-User-Login` header from `tailscale serve`. Elsewhere, a login proxy sends the name in a header of its own, with a secret that the provider checks. Either way, the daemon must listen only on localhost, because anyone reaching it directly could otherwise forge the header. How a provider signs people in is its own choice, and is not part of this contract. Network position alone is never sign-in. These routes refuse `Sec-Fetch-Site` values other than `same-origin` or `none`, and any `Origin` other than the provider's own, with `403`.

## 1. Namespace

| method | path | rights | effect |
|---|---|---|---|
| `POST` | `/ns/{ns}/init` | admin, or `schema` (§6) | Body: manifest (`MANIFEST.md`). Creates collections, blob prefixes and SQL tables. See the rules below. |
| `GET` | `/ns/{ns}/manifest` | read | The applied manifest without `files`, plus `initialized_at`. `404 not_initialized` before `init`. |
| `GET` | `/ns/{ns}/inspect` | read | `{app, schema, kv:{count}, collections:{name:{count}}, blobs:{<manifest blob name>:{count, bytes}}, sql:{tables:[<table name>]}, usage:{bytes, limit_bytes}, moved}`. `usage.bytes` is the tenant-limit usage above, and `limit_bytes` is null when the provider sets no limit. `moved` is true while the namespace is frozen (§1a). Before `init`: `app` and `schema` are null, `moved` is false, and the rest is empty. |
| `GET` | `/ns/{ns}/export` | read | `application/x-tar` of the flat-file layout (`MANIFEST.md` §3). Paths are relative to the namespace directory, optionally with a leading `./`. |
| `POST` | `/ns/{ns}/import` | admin | Raw tar from `export`. Target must be uninitialized, otherwise `409 not_empty`. Preserves versions, tombstones and `updated_*`. Runs no `init` or `seed` file. An archive is untrusted: anything but plain files, a path outside the namespace, a malformed document, a blob with no valid sidecar, or another app's manifest returns `422` and writes nothing. A tombstone may name a collection or key pattern the manifest no longer declares, because a plan can change those. A live document may not. |
| `POST` | `/ns/{ns}/migrate` | admin, or `schema` (§6) | Body: the new manifest with `files`. Runs `migrations` steps from the applied `schema` to the new `schema`. Returns `{schema}`. All or nothing: a failed step returns `422` and keeps the old schema. |
| `POST` | `/ns/{ns}/moved` | admin | Freezes the namespace (§1a). Returns `{ns, moved:true}`. |
| `DELETE` | `/ns/{ns}/moved` | admin | Clears the state, if a move is abandoned. Returns `{ns, moved:false}`. |
| `GET` | `/ns` | any | `{items:[{ns, rights, app, schema}]}`: initialized namespaces this token covers |

`init` rules:
- The app name in the manifest must equal the `app` segment of `{ns}`, otherwise `422`.
- `init` with the same `app` and `schema` as the applied manifest returns `200` and changes nothing.
- A different `schema` returns `409 schema_mismatch`, with `migrate` in `hint`. A relay accepts one narrow change through `init` (§11).
- `init` is all or nothing. If a file is missing or any SQL fails, it returns `422` naming the file, and the namespace stays uninitialized.
- A manifest that needs a capability the provider lacks returns `422 unsupported_capability` naming the capability.
- A need may carry `"optional": true` (`MANIFEST.md`). A provider that lacks an optional need applies the rest of the manifest. `init` then returns `200` with `skipped`, the needs it did not apply, such as `["sql"]`. `init` always returns `skipped`, as `[]` when nothing is skipped. A need that is not optional still gets `422`. A `docs` collection or a blob store may not be named `optional` (`422`), because the name is the flag. When `sql` is skipped, the `sql` of every migration step is dropped too. A call to a skipped capability returns `404 capability_not_declared`, as for any capability the manifest does not declare.
- `seed` files run once, after `init` files.

**Dry run.** `?dry_run=1` on `init` or `migrate` makes the same checks as the real call, and changes nothing in the namespace.
- A provider that has the dry run lists `dry_run_supported: true` in its discovery metadata (§12).
- A client sends `dry_run` only to a provider whose discovery lists it. A provider without the dry run ignores the parameter, and applies the change.
- A client treats a reply with no `schema_from` as an error, because the change may already be applied.
- It is for a caller with `admin` or `schema`. It returns `200 {schema_from, schema_to, changes:[…], steps:[…], skipped:[…]}`.
- `skipped` holds the optional needs that the real call would leave out, as `init` returns them.
- A dry run does not bind a `"first-use"` grant to its origin (§0), and it leaves no file or directory.
- A refusal is the refusal that the real call gives, with the same status and `error`.
- `schema_from` is the applied schema, or `null` before the first `init`. `schema_to` is the manifest's schema.
- `changes` holds one plain line for each difference, for a person, as a plan's `changes` does (§6a).
- `steps` holds the same differences in structured form, for a page. A page compares `steps` with what it expects before it applies the change.
- A step is `{"op":"add_collection","name":…,"sealed":…}`, `{"op":"seal_collection","name":…}`, `{"op":"change","path":…}` or `{"op":"sql","file":…}`.
- `change` names any other difference by its path in the manifest, such as `needs.kv` or `views`. `sql` names a SQL file that the change runs.
- A first `init` lists a `sql` step for each `init` and `seed` file. `init` with the applied schema returns empty `changes` and `steps`.
- Only `dry_run=1` is a dry run. `dry_run=0` is the real call. Any other value returns `422`, so a client never applies a change that it meant to preview.

Any `docs`, `kv`, `blobs` or `sql` call before `init` returns `404 not_initialized`. After `init`, a call to `kv`, `blobs` or `sql` that the manifest does not declare returns `404 capability_not_declared`. A `docs` call to an undeclared collection returns `404 unknown_collection`.

## 1a. Moved

An owner who moves a namespace to another store freezes the old one first. This section is the old store's half of that move. Copying the data, and telling other members where it went, are outside this contract.

- `POST /ns/{ns}/moved` sets the state, and `DELETE /ns/{ns}/moved` clears it. Both need `admin`, and both work in either state. Setting a set state, or clearing a clear one, returns `200` and changes nothing. Both calls on a namespace that is not initialized return `404 not_initialized`.
- While the state is set, every write returns `410 moved`. The body holds `error`, `message` and `hint`, and no other key. `hint` tells the person to open the app's store settings.
- A `410 moved` carries no location, because a location from the store being left would send a token to whoever it names.
- These writes are refused: `init`, `import` and `migrate`. On `import`, `410 moved` comes before `409 not_empty`. A `PUT`, `PATCH` or `DELETE` of a document, a `kv` value or a blob. Every `sql` statement that is not a `SELECT` is refused, and that includes a `DELETE` and a `DROP`. Plan create, `approve`, `check`, `run` and `rollback`.
- Access routes are refused too, because a person who connects to a frozen namespace could write nowhere. They are `POST /grants`, `POST /invites` and `POST /invites/{code}/redeem`. They also include `POST /connect/approve` and `POST /connect/redeem`.
- A redeem is refused before it spends the invite or the code. A grant or invite is refused only when its target is itself a moved namespace. A grant for a node above a frozen namespace is issued, and what its token writes to that namespace returns `410 moved`.
- A write that is waiting for its body when the freeze lands is refused too. The provider checks again after the body arrives, and the check and the write run with no wait between them. An export that follows the freeze never lacks a write that the provider acknowledged.
- These stay open: every `GET`, including `export`, `inspect`, `audit`, plans and plan snapshots. A `sql` `SELECT` stays open, and the provider runs it on a connection that cannot write. `DELETE /grants/{id}`, so a person can still remove access. `GET /connect` still loads its page, and the page shows the `410` when its button is pressed. The two `moved` routes stay open.
- The check runs after the token and its rights, so a token without the right still gets `403`. It runs before the tenant limit, so a frozen namespace at its limit returns `410 moved`.
- An `export` does not carry the state, and `import` does not set it. The copy is not frozen.
- Both `POST` and `DELETE` go in the audit record, as `ns.moved` and `ns.unmoved`. A call that changes nothing adds no record, and neither does a refused write.
- A client does not retry a `moved` refusal, because waiting does not clear the state. The adapter moves a queued entry to `failed()`, and a direct write rejects with `code: 'moved'`.

## 2. `docs`

A document belongs to a collection. Its key must match the collection's `key` pattern, otherwise `422`. A body is a JSON object, at most 1 MiB when encoded as UTF-8, otherwise `413`. A value that could not be returned (`NaN`, overflow, a lone surrogate, extreme nesting or integer size) returns `422`. A request declaring over 8 MiB returns `413` without the provider reading its body. The same holds for a `kv` value. A body that fails the collection's `json_schema` returns `422`, and `message` names the failing field. Collection names beginning with `_` are reserved.

**Version.** Every document has an integer `version`. A document's first version is 1. Each write adds 1. A delete adds 1 and leaves a tombstone, so a recreated document continues the count. A version is never reused.

**`If-Version`.** Optional on `PUT`, `PATCH` and `DELETE`.
- `If-Version: 0` means the document must not exist. On a plain collection, a tombstone counts as not existing. On a sealed collection it does not: the body binds the version it creates, so the client names the tombstone's version (see the sealed table below).
- `If-Version: <n>` with `n ≥ 1` means the document must exist at version `n`.
- A mismatch returns `409 conflict` with `current`: `{key, version, body, updated_at, updated_by}`, or `{key, version, deleted:true}` for a tombstone, or `null` if the key was never written.
- Without the header, the write is unconditional.
- If concurrent requests send the same `If-Version`, exactly one succeeds.

| method | path | rights | effect |
|---|---|---|---|
| `GET` | `/ns/{ns}/docs/{collection}/{key}` | read | `{key, version, body, updated_at, updated_by}`, or `404 not_found`. A tombstone returns `404`. |
| `PUT` | `/ns/{ns}/docs/{collection}/{key}` | write | Replaces the document. Returns `{key, version, updated_at}`. |
| `PATCH` | `/ns/{ns}/docs/{collection}/{key}` | write | JSON Merge Patch (RFC 7386). Objects merge recursively, `null` removes a key and arrays are replaced whole. Creates the document if missing. Returns as `PUT`. |
| `DELETE` | `/ns/{ns}/docs/{collection}/{key}` | write | Returns `{key, version, deleted:true}`, or `404` if not present. |
| `GET` | `/ns/{ns}/docs/{collection}` | read | The list, below. |

**List.** Query parameters: `prefix`, `since`, `limit` (1–1000, default 1000, otherwise `422`), `bodies=1`, `where`.
Returns `{items:[{key, version, updated_at, body?}], cursor, has_more}`.
- Items are in write-sequence order, oldest first, one item for each key's latest state.
- Without `since`, the list holds live documents only. With `since=<cursor>`, it holds changes after that cursor, including tombstones as `{key, version, deleted:true}`. `since=0` is every key ever written.
- `cursor` is an opaque, non-empty token. Pass it as `since` to continue. A client skips tombstones when it wants only live documents. It stops paging when `has_more` is false.
- `bodies=1` also stops at 8 MiB of bodies with `has_more:true`. It always returns at least one item if any remain.
- `where` is a JSON object. A document matches when every named top-level field equals the given string, number or boolean. A nested value or invalid JSON returns `422`. There is no index and no paging: `has_more:true` tells the client to narrow its filter.
- **`where` with `since` returns `422`.** A filtered change feed never reports a document leaving the filter.
- A cursor is valid across collections in one namespace. A reader that has received a cursor never later receives a change at or before it.

### Sealed collections

A collection is sealed unless the manifest says `"sealed": false`. The server holds no key. It checks the shape and the version. The client does everything else.

A sealed body has exactly three fields:

    {"clear": {"status": "open"},
     "meta": {"ver": 4, "parents": ["..."]},
     "sealed": {"v": 1, "alg": "A256GCM", "kid": "k1", "iv": "...", "ct": "..."}}

| Field | Type | Who reads it | Holds |
|---|---|---|---|
| `clear` | Object, in storage `MAP(VARCHAR, JSON)` | Anyone with `read`, and the provider | Only fields that the collection names in `clear`, with text values. Field names are ASCII. A scalar, a list or a value that is not text is refused. |
| `meta` | Format 1: exactly `ver` (integer) and `parents` (list of text) | The same | Only what a provider with no key needs. |
| `sealed` | Format 1: `v` (integer), `alg`, `kid`, `iv`, `ct` (text) | Only a client with the key | `ct` encrypts `{"data": {...}, "writer": "...", "written_at": "..."}`. The server sees no schema for this. |

**`clear` is not encrypted.** The client binds it, so a change is detected, but the provider stores it as plain text, and it appears on disk and in backups. A layer that encrypts the whole store under an account's key may come later. It would not change this format.

**A key placeholder is readable too.** With `{topic}/{id}`, the topic is plain text on the provider, whatever `clear` holds. Keep private words out of keys. The connect page lists them.

**A later format.** The server stores any positive integer `v`. For every `v` it requires exactly the three top-level fields, declared `clear` fields with text values, and the right `meta.ver`. Only format 1 fixes the rest of `meta` and `sealed`. A client refuses a format that it cannot read.

| Request on a sealed collection | Result |
|---|---|
| `PUT` without `If-Version` | `428 version_required` |
| `PUT` with no valid `clear`, `meta` or `sealed`, with any other top-level field, with a `clear` field that the collection does not name, or with any other `meta` field | `422 not_sealed` |
| `PUT` where `meta.ver` is not the version the write creates | `422 not_sealed` |
| `PUT` with `If-Version: 0` when a tombstone exists | `409 conflict`, with the tombstone in `current` |
| `PUT` with `If-Version: n`, where `n` is a tombstone's version | Creates version `n + 1` |
| `PATCH` | `422 sealed_collection` |
| `where` on a field not in `clear`, or with a value that is not text | `422 sealed_collection` |

A namespace remembers the sealing of every collection name it has held, for as long as it exists. A name cannot return with the other sealing, in `migrate` or in a plan, even after the manifest dropped it, so a client that saw a name as plain can rely on that answer. The one exception is a relay's change from plain to sealed through `init`, on a collection with no live document (§11). `export` carries the record as `sealing.json`, and `import` refuses an archive whose record and manifest disagree (`422 invalid_archive`). An older archive has no record, and its manifest is all there is. A store upgraded from a release that kept no record learns each name from its current manifests, then from the manifest of each plan that ran, where that manifest flags the sealing. Where those plans disagree on a name, plain wins, because a device may still hold the plain answer. A name that `migrate` dropped before the upgrade is not remembered. `import` refuses a live document in a sealed collection with no valid envelope for its version. A plan may hold `delete` steps on a sealed collection, and may not hold `put` or `patch` steps. A step on a collection that the manifest does not declare is never treated as plain: the run refuses it with `404 unknown_collection`. The provider checks each step's sealing again when the plan runs. **Rollback does not restore a sealed document,** because the body binds its version and versions only go forward, so old ciphertext at a new version never opens. The reply names each one that differs from the snapshot in `sealed_not_restored`, and a client with the key restores it. A sealed collection that the plan added is removed.

The server does not protect these: keys, sizes, timing, `updated_by`, `clear` and `meta` stay readable. A tombstone has no envelope, so a server can claim a delete. A client can notice a version that goes backward, and it cannot prove that it holds the newest.

## 3. `kv`

The `localStorage` shape, for lifted apps and trivial state. Keys are not listed in `docs`. A value that is not a string returns `422`. A value over 1 MiB returns `413`. There are no versions: the last write wins.

| method | path | rights | effect |
|---|---|---|---|
| `GET` | `/ns/{ns}/kv/{key}` | read | `{value}`, or `404 not_found` |
| `PUT` | `/ns/{ns}/kv/{key}` | write | Body `{value}` |
| `DELETE` | `/ns/{ns}/kv/{key}` | write | `404` if not present |
| `GET` | `/ns/{ns}/kv` | read | `{items:{key:value}}` (cap 5 MiB, otherwise `413`) |

## 4. `blobs`

A key must start with a declared prefix, otherwise `422`. A key with a segment ending in `.meta.json` returns `422`. A key that collides with an existing key as file and directory (`a` and `a/b`) returns `409 key_conflict`.

| method | path | rights | effect |
|---|---|---|---|
| `PUT` | `/ns/{ns}/blobs/{key}` | write | Raw body. A missing `Content-Type` returns `422`. Returns `{key, bytes, sha256}`. |
| `GET` | `/ns/{ns}/blobs/{key}` | read | The bytes, with `Content-Type` and `ETag: "<sha256>"`. `If-None-Match` with that value returns `304`. |
| `DELETE` | `/ns/{ns}/blobs/{key}` | write | `404` if not present |
| `GET` | `/ns/{ns}/blobs?prefix=` | read | `{items:[{key, bytes, sha256, content_type, updated_at}]}` |

Every blob reply carries `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox` and `Cross-Origin-Resource-Policy: cross-origin`, so a hostile upload cannot run script on the provider's origin.

Limits come from the manifest. Over `max_mb` returns `413` with the limit in `hint`. A type outside `types` returns `415`.

## 5. `sql` (optional capability)

A provider declares `sql` in `/whoami`. Without it, these routes return `404 capability_not_declared`.

| method | path | rights | effect |
|---|---|---|---|
| `POST` | `/ns/{ns}/sql` | read, write or admin | Body `{statement, params:[…], format?}`. Returns `{columns:[{name,type}], rows:[[…]], row_count, truncated}`. With `format:"parquet"`, see below. |
| `GET` | `/ns/{ns}/sql/tables` | read | `{tables:[{name, columns:[{name,type}]}]}` |
| `GET` | `/ns/{ns}/sql/tables/{name}.parquet` | read | The whole table as parquet, or `404 not_found` |

Rules:
- A grant without `write` runs on a read-only connection, as a second barrier, because a query can have effects (`nextval`). `read` and `maintain` may run queries only. `write` adds DML (`INSERT`, `UPDATE`, `DELETE`, `TRUNCATE`). `admin` adds DDL and `EXPLAIN`. Anything else returns `403` naming the right needed. A provider should allowlist statement types: `EXPLAIN ANALYZE` executes its statement.
- **Parquet.** `format:"parquet"` is valid only for a single `SELECT`, otherwise `422`. Any other value of `format` returns `422`. The reply is `application/vnd.apache.parquet`, with no row cap and a 64 MiB cap (`413`). The provider writes the file itself. It never joins client text into a `COPY` statement, and its scratch directory is empty between requests.
- **Extensions.** `INSTALL` and `LOAD` return `403` for every right. Browser clients get extensions through DuckDB-Wasm, which runs in the client's sandbox: the adapter fetches parquet with its token and passes the bytes to Wasm, because Wasm cannot send an auth header.
- One statement per call. More than one returns `422`.
- Timeout 10 s, returning `422` with the limit in `hint`. Cap 10,000 rows, with `truncated:true`.
- External access is always off, for every right: reading a file or a URL, `COPY`, `EXPORT`, `ATTACH` and `SET` return `403`.
- The instance's SQL data is isolated from every other instance.
- A flood on one instance must not stall another. The reference daemon queues requests per instance, 16 at most, and answers `429` beyond that.
- The provider serializes writes per instance. A proxy engine (MotherDuck) implements the same route and holds its engine token itself. Engine credentials never reach a client.

**A second engine.** Setting `DS_SQL_ENGINE=quack` routes `sql` to a remote DuckDB server over the Quack protocol, through `servers/utotepy/utotepy/sql_remote.py`. It stands in for MotherDuck, which does not yet load on DuckDB 2.0.0. The contract suite runs unchanged against it. What differs, and has no test that can show it:
- One server process per instance, because a Quack session can reach every database on its server.
- A timeout restarts that instance's server, because interrupting the client does not stop a remote query.
- A plan's SQL is one remote transaction. A crash between the store's commit and this commit loses the SQL half, because a transaction cannot be journaled the way a file move can.
- The memory limit on the server is one value for queries and plans, 4 GB.
- `quack_*` functions are refused by a text filter on the server, which is weaker than a parser.

## 6. Grants and tokens

| method | path | rights | effect |
|---|---|---|---|
| `GET` | `/grants?ns=` | admin on ns | `{items:[{id, principal, ns, rights, created, expires, last_used, scope?}]}` on the namespace and below. `scope` is there when a grant has several entries under the node (§12 **Scopes**). Never includes a token. |
| `POST` | `/grants` | admin on ns | Body `{ns, principal:{kind:"human"\|"device"\|"agent", name}, rights:[…], expires?, origins?, jkt?}`. `jkt` binds the grant to a key (§0 **Key-bound tokens**). It is 43 characters of base64url, otherwise `422`. `scope` may replace `ns` and `rights`, so one grant covers several namespaces (§12 **Scopes**). A body with `scope` and also `ns`, `rights` or `collections` returns `422`. Returns `{id, token, connection_string, expires, origins}`. The token is shown once and starts with `ds_`. The `connection_string` uses the provider's public host. |
| `DELETE` | `/grants/{id}` | admin on the ns of one of the grant's entries (§12 **Scopes**) | Revokes. The next request with that token returns `401`. |
| `POST` | `/invites` | admin on ns, or `invite` on exactly ns (**`invite`**, below) | Body `{ns, rights, expires?, max_uses:1, return?}`. Returns `{code, url}`. `url` opens the invite page. On a relay, `url` is the link form of an out-of-band code (§7, §11). |
| `POST` | `/invites/{code}/redeem` | none | Body `{principal?}`. Without `return` on the invite, returns `{id, token, connection_string}`. With `return`, returns `{redirect}` carrying `#code=…&invite=1&host=…`. A spent or expired code returns `410 invite_used`. Refuses cross-site requests. |
| `GET` | `/whoami` | any | `{principal:{kind, name}, profile, capabilities:[…], bound, grants:[{ns, rights}]}`. `bound` is `true` when the caller's grant has a `jkt`. `profile` is `full` or `relay`, and a missing value means `full`. A full provider's `capabilities` always holds `kv`, `docs` and `blobs`, and holds `sql` if it has it. A relay's `capabilities` lists what it has, and never `sql` (§11). A relay also returns `allow_plain` and `account` (§11). A full provider leaves both out. A client treats a missing `allow_plain` as `true`, and a missing `account` as `null`. |

Without `expires`, a grant lasts 90 days, a grant whose highest right is `maintain` lasts 7 days, and an `admin` grant does not expire. A `maintain` grant may not name a life over 7 days, otherwise `422`. A refresh sets a bound grant's life again from the time of the refresh (§12 **Refresh tokens**).

**`insert`** creates a document where none is live, and never replaces one. It needs `If-Version`, holds no read, and its conflict reply has no body. `rights` may hold `insert` with `read`.

**`invite`** lets a grant call `POST /invites` without `admin`. A connected device can then invite another device. The limits are these:
- The invite's `ns` is the `ns` of the entry that holds `invite`, exactly. An ancestor, a child and a sibling return `403`.
- The invite's `rights` are a subset of that entry's own expanded rights, without `invite`, `maintain`, `admin` and `schema`. Other rights return `403`.
- The invite is single use. A `max_uses` other than `1` returns `403`.
- The invite lasts 24 hours at most. Without `expires`, it lasts 24 hours. A later `expires` returns `403`.
- The invite's `return`, when it is sent, is on an origin that the minting grant lists by name. Other origins return `403`. Without `return`, the invite is a link to paste.
- Each `403` names the limit that the request broke. The shape checks of the row above come before the rights, use, life and `return` limits, and return `422`.
- `invite` gives no other access. A grant that holds it cannot make, list or revoke grants, and cannot change settings.
- A grant that holds `admin` on `ns` follows the row above, without these limits. An `agent` grant may hold `invite`.
- A grant made from an invite of the invite right never outlives the grant that minted the invite. When that grant is revoked or expires, its child gets `401`, and a refresh of the child returns `400 invalid_grant`. Its open invites and codes return as used. An admin's invite makes an independent grant.

**`schema`** lets a grant change the manifest of one namespace without `admin`, by the narrow change of §11 only. A device can then add a collection that a new page build needs. The limits are these:
- The change is on the `ns` of the entry that holds `schema`, exactly. Another namespace returns `403`.
- The change only adds docs collections. A new collection may be sealed or plain.
- A plain add is an accepted risk. A holder can make a new name plain, and on a full provider the sealing record then keeps it plain for good (§2).
- On a relay, the change is `init` with a higher schema (§11). On a full provider, it is `migrate`, and its migration steps hold no `sql`.
- On a full provider, the manifest carries a `migrations` step with no `sql` for each schema that the change moves through, otherwise `422`. A relay ignores `migrations`.
- Any other difference returns `403`, and `message` names it. Examples are a dropped or renamed collection, a new key pattern or `json_schema`, `kv`, `blobs`, `sql`, `views` and other top-level fields.
- `schema` may not seal a collection, because a person confirms each seal. A seal returns `403`. Sealing stays with `admin` or the admin tool.
- `schema` may not make the first `init` of a namespace. That returns `403`. With the applied schema, `init` returns `200` and changes nothing, as §1 says.
- The shape checks of §1 come first and return `422`. The `403` limits come before the checks that an admin also meets. A migration step with `sql` is the exception: its `403` comes after the checks of the migration chain.
- `schema` gives no other access. It implies no other right.
- Each change by the `schema` right writes an audit record (§6b), with op `ns.migrate` on a full daemon and `ns.init` on a relay (§6b). Its `key` is `{schema_from, schema_to, steps}` as JSON. A dry run writes none.

The rules for a grant that holds `schema`:
- The grant is key-bound (§0 **Key-bound tokens**). `POST /grants` with `schema` and no `jkt` returns `422`, or `400 invalid_scope` in a scope.
- Its entry covers one instance, otherwise `422`, or `400 invalid_scope` in a scope.
- Its entry also holds `read`, or `write`, which implies `read`. Otherwise `POST /grants` and an admin's invite return `422`, and a scope returns `400 invalid_scope`. Without `read`, the refusals would map a manifest that the grant cannot read.
- An `agent` grant may not hold `schema`, for the reason that it may not hold `admin`. `POST /grants` returns `422`.
- An admin issues it, with `POST /grants` or an invite, or the admin tool issues it. The invite right cannot hand it out (**`invite`**, above).
- An admin's invite that carries `schema` needs `return`, otherwise `422`, because the plain redeem makes a bearer grant. Its code needs a DPoP proof, otherwise `401 dpop_required`, and the refusal does not use the code.
- A device scope may not ask for `schema` (§12).

**`collections`** on `POST /grants` limits a grant to named collections in one instance: `{"weeks":["read"],"pending":["insert"]}`, using `read`, `insert` and `write`. `rights` must be exactly the rights it names, otherwise `422`. Such a grant reaches nothing outside those documents: no `kv`, `blobs`, `sql`, `inspect`, `audit`, `export` or plans. The one exception is `GET /manifest` of its own instance, because a client needs the keyring and `clear` fields to unlock. The manifest holds structure, not data. `GET /grants` and `/whoami` report it.

A grant with `principal.kind:"agent"` may not hold `admin`: `POST /grants` returns `422`. Text in a document can steer an agent, so an agent changes a schema through a plan that a human approves (§6a).

A grant's `ns` may be a whole namespace or an ancestor (`home`, `home/app`). An admin of a node cannot mint a grant on a parent or a sibling. `updated_by` holds the principal's `name`.

## 6a. Plans: how a maintenance token migrates an app

A `maintain` token can read and can propose. On its own it changes nothing. Its power to change data comes only from a plan: an exact list of steps, across every store, that a person approved. A `maintain` grant covers one instance, otherwise `POST /grants` and `POST /invites` return `422`. It lasts 7 days at most, and running a plan does not end it, so one token can carry out a migration in several plans and check each result.

| method | path | who | effect |
|---|---|---|---|
| `POST` | `/ns/{ns}/plans` | maintain | Body `{intent, base_schema, steps:[…], manifest?}`. Needs steps, a manifest, or both. Returns `{id, sha256, status:"proposed", classified:[…], changes:[…], expires}`. |
| `GET` | `/ns/{ns}/plans` | read, or a person | `{items:[…]}`, newest first. |
| `GET` | `/ns/{ns}/plans/{id}` | read, or a person | `steps`, `manifest`, `changes`, `sha256`, `status`, `proposed_by`, `approved_by` |
| `POST` | `/ns/{ns}/plans/{id}/check` | the proposer, admin, or a person | A dry run. It needs no approval, spends none and changes nothing. Returns `{ok:true, steps, changes}`, or the refusal a run would give. |
| `POST` | `/ns/{ns}/plans/{id}/approve` | a person | Body `{sha256}`. A token alone, including `admin`, returns `403 human_required`. A wrong hash returns `409 plan_hash_mismatch`. |
| `POST` | `/ns/{ns}/plans/{id}/run` | the proposer, admin, or a person | Runs once, after a snapshot. Returns `{status:"done", schema}`. |
| `POST` | `/ns/{ns}/plans/{id}/rollback` | admin, or a person | Body `{sha256}`. Puts every store back as the plan's snapshot has it, in place. Returns `{status:"rolled_back", schema, documents_restored, sealed_not_restored}`. |
| `GET` | `/ns/{ns}/plans/{id}/snapshot` | admin | The tar taken before the run |
| `GET` | `/connect/plans` | a person | HTML: every plan on namespaces this person administers, with the exact steps, the manifest changes, and buttons to check, approve, run and roll back. |

**Steps.** Each step is exactly one of these. Anything else returns `422 invalid_plan` when proposed.

```json
{"sql": "ALTER TABLE t ADD COLUMN c INTEGER"}
{"doc": "put",    "collection": "weeks", "key": "weeks/2026-11-02", "if_version": 3, "body": {}}
{"doc": "patch",  "collection": "weeks", "key": "weeks/2026-11-02", "if_version": 3, "patch": {}}
{"doc": "delete", "collection": "weeks", "key": "weeks/2026-11-02", "if_version": 3}
{"kv": "put", "key": "theme", "value": "dark"}
{"kv": "delete", "key": "theme"}
{"blob": "move", "from": "photos/a.png", "to": "pictures/a.png"}
{"blob": "delete", "key": "photos/a.png"}
```

- **All stores or none.** A failed step returns its refusal with the step number in `message`, changes nothing in any store, and sets `status:"failed"`. A corrected plan needs a new approval.
- **`if_version` is required on a document step.** The person approves one exact change to one exact state. An edit made after approval makes the step fail with `409 conflict` and `current`, and the edit stays.
- A document step follows the same rules as any write (§2), checked against the plan's manifest if it has one. A plan's writes appear in the change feed, and each is audited with `updated_by` set to the proposer.
- **SQL steps** may also hold `BEGIN`, `COMMIT`, `VACUUM`, `ANALYZE` and `CHECKPOINT`, because they run on a private copy. Everything §5 refuses for every right stays refused. A `BEGIN` with no `COMMIT` fails. A statement may run for 600 s with 4 GB of memory, because a person approved it. Other SQL calls on this instance wait or get `429` while it runs.
- **A manifest in a plan** must have a `schema` above `base_schema`, and carries its `files` as in `migrate`. `changes` lists every difference from the applied manifest in plain lines, for the person approving. A run fails with `422 invalid_plan` if, after the steps, the manifest would hide stored data or misdescribe it: a dropped collection that holds documents, a dropped blob prefix with blobs in it, dropped `kv` with keys in it, dropped `sql`, a stored document that fails a new `json_schema` or key pattern, or a named table that does not exist. Move or reshape that data in the same plan.
- Running an unapproved plan returns `409 not_approved`. Running a plan that is done, failed or rolled back returns `410 plan_used`.
- If the namespace's `schema` differs from `base_schema` at run time, the run returns `409 schema_mismatch` and changes nothing.
- **Rollback** applies to the latest finished plan on the namespace, otherwise `409 not_latest` or `409 not_done`. Content goes back and versions go forward, so no version is reused and open pages see the change in their feed. Sealed documents do not go back: `sealed_not_restored` names the ones that differ, and a client with the key restores them (`CONTRACT.md`). Tokens keep working. Writes made after the plan are lost from the live data and kept in a second snapshot on the provider. A second rollback returns `410 plan_used`.
- A person here is a signed-in human who administers the namespace (§0). These routes refuse cross-site requests as §0 says.
- `admin` keeps direct DDL. Plans are the route for an agent or a job that must not hold `admin`, and an admin may use them too.

## 6b. Audit

`GET /ns/{ns}/audit?since=&limit=` (admin) returns `{items:[{at, principal, grant_id, origin, op, key, status}], cursor, has_more}`. The log is append-only and records every write, grant change, grant binding, invite, connect step and plan step. For a document, `key` is `<collection>/<key>`. It never records bodies or tokens.

A change by the `schema` right (§6) writes a record. Its op is `ns.migrate` on a full daemon, where the change is a migration, and `ns.init` on a relay, where the change is the narrow init of an initialized namespace. Its `key` is the JSON text `{"schema_from": ..., "schema_to": ..., "steps": [...]}`, and `steps` is the list that the dry run shows. A dry run writes none.

## 7. Connect

- Connection string: `ds://<token>@<host>/<provider>/<app>/<instance>`. It exists for pasting and for agents. It never appears in a redirect.
- `GET /connect?invite=<code>` is the invite page. It names the rights and the destination, and only its button spends the invite, so a link preview does not. A spent code returns `410`.
- `GET /connect?app=<name>&manifest=<url>&return=<url>&dpop_jkt=<jkt>` is an HTML page. `dpop_jkt` is optional. The page sends it to `/connect/approve`. A signed-in user picks or creates an instance under a provider they administer, chooses rights, and is redirected to `return` with `#code=…`. The page runs `init` if the instance is new.
- `lift=1` on `GET /connect`, with no `manifest`, is for an app with no store code. The page says that the site's `localStorage` will be kept in the store, and `init` declares `kv` only. The browser extension uses this.
- `POST /connect/approve` (human) takes the form: `{app, ns, rights, return, manifest?, dpop_jkt?}`, runs `init` with `manifest` if present, and returns `{redirect}`. `dpop_jkt` is 43 characters of base64url, otherwise `422`. The code keeps it. `ns` must be covered by a provider the human administers.
- The human-only POSTs (`/connect/approve`, `/connect/device`, and `POST /ns/<ns>/plans/<id>/approve`) take only `Content-Type: application/json`. Any other type returns `415 unsupported_media_type` and changes nothing, because a cross-site form can send `text/plain` with no preflight.
- `POST /connect/redeem` (no token) takes `{code}` and returns `{token, connection_string, ns, rights}`. Its `Origin` must equal the origin of `return`, otherwise `403 origin_refused`. A used or expired code returns `410 code_used`. Codes from `/connect/approve` expire after 5 minutes. The grant's `origins` is that one origin, and this route answers CORS for it.
- A provider may also issue a code out of band, from an admin tool, for one `ns`, one set of rights and one origin. Such an out-of-band code lasts at most 24 hours, is single use, and is otherwise redeemed like any other code. The link is `<app URL>#code=<code>&invite=1&host=<host>`. An out-of-band code needs a DPoP proof when it is redeemed (§12 **PKCE**).
- `POST /connect/redeem` is a deprecated alias of the `authorization_code` grant of `POST /oauth/token` (§12). It keeps its rules and its replies. For a code with a PKCE challenge, its body also takes `code_verifier`, and the PKCE rules of §12 apply.
- `GET /connect` also takes `code_challenge` and `code_challenge_method=S256`, and the page sends them to `/connect/approve`. The code keeps them (§12 **PKCE**).
- `POST /connect/redeem` takes an optional `DPoP` header: a proof with `htm` `POST`, `htu` `<base>/connect/redeem` and no `ath`. A code with a `dpop_jkt` and no proof, or with a proof that passes every check but comes from another key, returns `401 dpop_required`. A proof that fails another check returns `401 dpop_invalid`. A proof that fails the `iat` check has the clock hint in **Key-bound tokens** (section 0). Any good proof binds the new grant to its key. A bad proof returns `401 dpop_invalid`. A refused proof does not use the code.
- `manifest` is optional and must share `return`'s origin, and `app` and `return` are required. Both pages carry a strict CSP, `frame-ancestors 'none'` and `Referrer-Policy: no-referrer`. Without sign-in, the route still answers `200` with a sign-in page, not a redirect.
- **`return` must be `https://`, or `http://localhost` with any port, otherwise `422`.** A URL with userinfo, a backslash, whitespace or a control character is refused, because a browser and a parser can disagree about its host. The page shows the destination origin and needs a click before it redirects, because the redirect hands over a code for a token.
- The adapter never sends the connection string anywhere but `host`.

## 8. The adapter (JavaScript, the client side of this contract)

```js
const store = await Store.connect(connectionString)   // parses ds://…; probes /whoami
store.ns                                              // 'home/week-planner/household'
store.rights                                          // ['read','write']
store.can('write')                                    // bool

store.docs(col).get(key)                 // → {exists, version, data()}   (404 not_found → exists:false)
store.docs(col).set(key, body, {ifVersion})     // → version; throws {code:'conflict', current}
store.docs(col).update(key, partial, {ifVersion})
store.useKeys({col: {key, kid, older, clear}}, {vault, writer, plain})   // sealed collections; see below
store.pin(bundled)                       // → {checked, schema}; the page's own manifest decides sealing; throws manifest_mismatch, schema_rollback
store.docs(col).update(key, fn)          // sealed only: fn(document or null) → next document, or undefined to write nothing
store.docs(col).remove(key, {ifVersion})
store.docs(col).list({prefix, bodies, where})   // → [{key, version, data?, error?}]; where throws too_many_matches if cut short
store.docs(col).subscribe(key|{prefix}, cb, {intervalMs:5000})  // polling with cursor; → unsubscribe()

store.kv.get(key)                        // → {exists, data()}   (404 not_found → exists:false)
store.kv.set(key, value) / remove(key)
store.kv.list({prefix})                  // → [{key, data()}], sorted by key

store.blobs.put(key, blob|file)          // → {key, bytes, sha256}
store.blobs.get(key)                     // → {exists, sha256, content_type, data() → Blob}   (404 not_found → exists:false)
store.blobs.list({prefix})               // → [{key, bytes, sha256, content_type, updated_at}]

query(store, statement, params)          // → {columns, rows, truncated}   (import { query } from './addons/sql-server.js')

store.manifest()  /  store.inspect()  /  store.export()

store.refreshIfDue(now)                  // → bool; refreshes a grant in its last 10% of life (§12); a refusal rejects
store.refreshError                       // null, or the last refresh that failed before a request: invalid_grant, moved, refresh_unreadable, …
```

The adapter must implement these behaviors, so the app does not have to:

- **Version per key.** It remembers the last version seen for each key, across handles, and sends it as `If-Version`. It uses `If-Version: 0` for a key it saw as missing.
- **Conflict on `set`.** It throws `{code:'conflict', current}`. It does not retry, because resending the body would erase the other writer's edit. A conflict does not change the remembered version, so the same call throws again. To write, read first, or pass `{ifVersion: e.current.version}` with a body that you built on `e.current.body`.
- **Conflict on `update`.** It retries once with the new version, because a merge patch is safe to re-apply. It then throws `conflict`. With an `ifVersion` it never retries: a named version means that version or nothing.
- **`no_keys`.** Before a write, the adapter refuses with `no_keys` and sends nothing if the document would go out unsealed by mistake. After `useKeys`, that is any collection not named there or in its `plain` option, and the adapter asks the server nothing. With no `useKeys`, it reads the manifest once per collection, which catches an honest mistake. A server cannot use this to get plain text, because it would first have to be told that the collection is plain by a client with no keys.
- **Pinned manifest.** A page passes the manifest that was built into it to `store.pin(bundled)`. After that, the adapter takes sealing from `bundled`, as it does after `useKeys`, and it does not ask the server. A collection that `bundled` does not name is refused with `no_keys` on write, unless `useKeys` gave it a key. Then it is written sealed. A relay cannot change what a page treats as sealed.
  - `pin` reads the served manifest once. If the server and `bundled` disagree about `sealed` for a collection, `pin` throws `manifest_mismatch` and names the collection. This holds in both directions. The adapter then sends no request for that collection.
  - The adapter keeps the highest `schema` it has seen in `localStorage` under `ds-schema:<ns>`. A lower served schema throws `schema_rollback`, and the adapter sends no request except the manifest read. A higher schema than `bundled` is accepted, because a newer page migrated. Collections that `bundled` does not name are ignored.
  - If Web Storage cannot be read, the adapter keeps the highest schema in memory. It never accepts a lower schema after it has seen a higher one.
  - If the manifest cannot be read, `pin` resolves with `{checked: false, reason}`. The bundle still decides sealing. The adapter checks again before its next request, until a check passes. A block clears only after a passing check.
  - A served manifest that can be read but has no numeric `schema`, or no `needs.docs`, makes `pin` throw `invalid_manifest`. The adapter then refuses every request except the manifest read, until a check passes. Call `pin` right after `connect`, before any write.
  - `useKeys` and `pin` must agree. A plain name for a collection that `bundled` calls sealed, or a key for one that it calls plain, throws `manifest_mismatch`. This applies in either call order.
- **`data()`** returns the body only, never `version`.
- **`subscribe`** polls with a cursor and pauses when `document.hidden`. It polls once on return to visible, with one poll loop per subscription. Its first callback fires even for a missing document (`exists:false`). A write from this adapter advances the last-seen version, so it causes no callback.
- **Reads.** `get` uses the network. If the network fails, it returns the last cached copy with `fromCache:true`. `store.docs(col).cached(key)` returns that copy without waiting, so a page can draw first and then refresh.
- **`can('write')`** drives the read-only UI state.
- **Connect.** `connectUrl` puts a random state in `return`. `fromLocation` redeems `#code=…` only if the state matches this tab, stores the token, and removes the fragment. A code with no state is dropped, so a stranger's link cannot connect the app to the stranger's store. An invite link has no state, so it connects only if the app passes `confirmInvite`, and that function agrees after showing the store's host to its user.
- **Minting an invite.** A page that mints with the invite right first calls `/whoami` from its origin. A `"first-use"` grant then lists that origin, and the preflight of `POST /invites` answers it (§0).

On a collection named in `useKeys`, the adapter seals and opens each document, and these rules replace the ones above:

- **The app names the clear fields that it writes, not the manifest.** A server that could widen the list could read those fields. A reader binds `clear` as stored, and returns all of it, so pages with different lists can open each other's documents. A page that does not list a field writes it inside `ct`, and that document then leaves `where`, with no signal. A value that is not text fails with `invalid_clear` before anything is sent.
- **Binding.** The additional authenticated data is the UTF-8 bytes of `{"clear":{...},"collection":...,"key":...,"kid":...,"meta":{...},"vault":...}`, with keys sorted at every depth and no spaces. Text is written raw, with only the escapes that JSON requires: in Python, `json.dumps(v, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`. An absent clear field is left out. All of `meta` is bound, so a field that a server adds there fails. The binding never holds the namespace path, so a document opens at any path and on any provider.
- **`vault`** is required, and `useKeys` throws `no_vault` without it. It is a random id, made once with the key and kept with the key. It never comes from the server, and it is not in the body. Two instances must not share one, because a body from one then opens at the other. That is correct only for two copies of one set of documents.
- **`writer`** is a random id for this device in this vault, kept in `localStorage` under `ds-writer:<vault>`. **`written_at`** comes from the device's clock, so it is for showing a person and never for ordering. Both are inside `ct`. A client with no `localStorage` passes `writer`, or it gets a new id on each start.
- **`meta.parents`** holds the id of the version that this write replaces. It is empty on a create and over a tombstone, because a tombstone has no envelope. It is also empty if this device never held the version it replaces (a `set` with an `ifVersion` that it did not read). A merge will name two versions. Nothing reads `parents` yet.
- **A version's id** is the lowercase hex SHA-256 of the canonical JSON of the whole body, by the same rule as the binding. It needs no key, and a relay can tell that two copies differ.
- **Key rotation.** `key` and `kid` seal every write. `older`, such as `{k1: <CryptoKey>}`, only opens: a reader picks the key by the `kid` that the document names. An `update` of an old document seals it again with `key`. Nothing seals old documents again by itself, so a device needs its old keys until each one is rewritten. A document with a `kid` that this client does not hold fails with `seal_failed`, and the message names the keys.
- **`list` with `bodies`.** A document that fails with `seal_failed` or `rollback` becomes one item with `error`, and its `data()` throws that error. The other items still arrive. Any other failure rejects the whole `list`.
- **Refusal.** A body with no `meta`, `parents` that is not a list of strings, or a sealed part with no `data`, `writer` or `written_at`, fails with `seal_failed`.
- **Vector,** made with Python's `cryptography` package and not with the adapter. Key bytes 0 to 31. Vault `v-vector`, writer `w-vector`, collection `weeks`, key `weeks/2026-11-09`, `clear` is `{"monday":"2026-11-09"}`.

  | | Version 1, `data` is `{"dinner":"soup"}` | Version 2, `data` is `{"dinner":"stew"}` |
  |---|---|---|
  | `iv` | `ZGVmZ2hpamtsbW5v` | `cHFyc3R1dnd4eXp7` |
  | `ct` | `Mzm6Bw2IdKQeGX2MswsEmDDgPCqpH5wH1/PRZNuB0jr9nSWybii7JoreDlqeNqW9OXe4xVc4KFyOlMKJjvWHsCiu6T7kfRY0ukLdcEW7A9xUSCUEl+u99u+rFLkngVmzGevo3XMF+xixV6zl` | `bKXeRseovg5kURS2uC7fst8V/60m6Djf0qxEaGSVYUwGYh+j6eIWHObMBRpR9oeb2tGQaYlubsM4oG6yjm+DdxX5dZ56k3J3O+6gRPixwogyNLn9ySfthyY5AA93y5ESwKEzlTH5nUco94Ha` |
  | `written_at` | `2026-11-03T12:00:00.000Z` | `2026-11-03T12:05:00.000Z` |
  | `meta.parents` | `[]` | `["fe355df8066b7d1e2febff39e15527cefa849274adaffd0d8753205fa8c68e63"]` |
  | id | `fe355df8066b7d1e2febff39e15527cefa849274adaffd0d8753205fa8c68e63` | `14e927db60f3534d2c9842183b41bd9f0a708dfdf93e3fdba30304f1afeb59a6` |

  The binding of version 1 is `{"clear":{"monday":"2026-11-09"},"collection":"weeks","key":"weeks/2026-11-09","kid":"k1","meta":{"parents":[],"ver":1},"vault":"v-vector"}`. `clients/utote.js/test/sealed.test.mjs` checks these values against this file.

  **Outside ASCII.** Collection `topics`, key `café/😀 1`, `clear` is `{"topic":"café 😀"}`, `data` is `{"note":"thé"}`, `written_at` is `2026-11-03T12:10:00.000Z`. The binding is `{"clear":{"topic":"café 😀"},"collection":"topics","key":"café/😀 1","kid":"k1","meta":{"parents":[],"ver":1},"vault":"v-vector"}`. `iv` is `fH1+f4CBgoOEhYaH`, `ct` is `J0qbvyp5SHy0uyY2JlqktXpf9dtQqtGHUbFxpjYscI9m9m7+hBmTdoZzJ8lEpQr+M526I9rVMksAsiastI6Yo2E1e3pLBtudkIX+wYwvu8mLvSS+Wu+8rU3LKZrlGUDQOB0a3GVjJrPkGTEdccE=`, and the id is `c97593729d32ac910ea6a57194c6396fcc6c828965add2c14e1702678c91206f`.
- **`set` with no version seen** tries to create. It never replaces a document that this device has not read. It retries once only if it saw the key as missing and finds a tombstone, because the store does not tell a reader the tombstone's version.
- **`update`** reads, opens, changes, seals and writes. On the first `conflict` it retries at once, with the opened `current`. After that it waits a random, growing time and reads again, because a reply is stale after a wait. It gives up after 8 attempts with `conflict`, which the app must handle. The function can run more than once, and what it returns replaces the document, so it must start from the document it receives. It returns `undefined` to write nothing, which is how a claim stops when someone else holds it. An object is a merge patch, applied in the client.
- **Refusals.** `seal_failed` means the reply did not open with this key and binding. `rollback` means a version below the highest that this device had seen when the request left. Both have status `502`, and a refused reply does not replace the cached copy.
- **Cache.** The device keeps sealed bytes only. `cached(key)` returns a Promise, because decrypting is async.

`clients/utote.js/adapter.js` implements this. `clients/utote.js/test/` tests it against a real daemon, separately from the HTTP suite.

## 8a. The MCP server (a client of this contract)

`servers/utotepy/utotepy/mcp_server.py` gives one agent the routes its grant allows. It speaks only this HTTP contract, so it works with any provider. Setup is in `docs/guides/mcp.md`.

- **Configuration.** One `ds://` string in the `DS_CONNECTION` environment variable. The transport is stdio, so it opens no port.
- **Start.** It stops with a reason if the grant is not an `agent` grant, holds `admin`, or does not cover the namespace. These checks are for operator mistakes. The provider enforces the rights.
- **Tools.** The namespace comes from the string, so no tool takes one. The list follows the rights, and the provider still checks each call. No tool reaches `/grants`, `/invites`, plan approval, `init`, `migrate`, `import`, `export` or blobs.
- **Writes.** `docs_put`, `docs_patch` and `docs_delete` require `if_version`, so an agent cannot overwrite a human's edit blind. This is stricter than §2, where the header is optional. `kv` has no versions, so the last write wins.
- **Sealed collections.** An agent holds no key. Before `docs_put`, `docs_patch`, or `docs_list` with `where`, the server reads `/manifest`. It sends the call only for a collection that the manifest declares `sealed: false`. Any other answer, including `403` and a network error, is refused with `sealed_collection` before the text leaves. A sealed body comes back as stored, with `sealed: true` and a note that `clear` is not the document.
- **Results.** Each result is JSON: `{notice, data}`, or `{notice, refused}` for a refusal. Store text stays inside a JSON string, with non-ASCII characters escaped.

## 8b. The browser extension (a client of this contract)

`clients/extension/` is a Chromium extension. It is a convenience: phones have no extensions, and the connect flow does not need it.

- **An app that declares a store** (`<link rel="datastore-manifest">` or an inline manifest) gets a badge and a connect button. The extension only starts the flow. The app's own adapter redeems the code and holds the token.
- **Any other site** can be lifted when a person asks. Its `localStorage` keys become `kv` keys, and a merge against the last agreed value keeps them in step. `kv` has no versions, so a key changed on both sides goes to the device that notices it, except at first connection, when the store wins.
- **No token reaches a page.** The service worker holds connections per origin and gives a content script only its own, using the origin the browser reports. The content script runs in the isolated world, and its requests carry the page's `Origin`, so the grant is bound to that site.
- A site that is not connected causes no request to the store.
- A key the store refuses, such as one holding `..`, is reported in the popup and does not stop the rest. The same check runs on keys from the store.
- **The adapter's own keys never sync, in either direction.** These are `ds`, and keys that start with `ds-` or `ds:`. `ds` holds a bearer token, and a store that wrote it could point the page at another store.

## 9. Conformance

A provider is conformant when `tests/` passes against it. Setup is in `tests/README.md`. Tests of `sql` skip only when `/whoami` does not list `sql`, and the suite reports that skip by name.

A provider whose `/whoami` says `profile: "relay"` is conformant when the relay-profile subset of `tests/` passes. Tests of a left-out capability skip only when `profile` is `relay`, and the suite reports each skip by name, as it does for `sql`. Each test that a relay may skip carries a marker.

The suite's collections are all plain, and a relay starts with `allow_plain` off. The suite turns the setting on through the settings route (§11). A test-only provider switch does not count toward a conformance claim.

Not covered by the HTTP suite, so not yet proven by any test: `ttl_days` collection, the 10 s SQL timeout, the connect page's HTML, statement-level isolation of a proxy engine, CORS through a reverse proxy, rate limits, and the Tailscale header itself. The suite proves human sign-in with whatever headers `DS_HUMAN_HEADERS` supplies.

## 10. Changes from the handoff draft

| change | reason |
|---|---|
| PATCH is JSON Merge Patch | The owner's ruling. Top-level merge erases checklist ticks in the planner app. |
| `set()` surfaces `conflict` | The owner's ruling. Resending erases the other writer's edit. |
| No migration JS in v1 | The owner's ruling. No app JS runs on a server. |
| `init` and `migrate` carry `files` inline | The owner's ruling. The draft had no way to deliver file contents. |
| `{ns}` is literal segments; keys have one encoding rule | The draft contradicted itself and `adapter.js`. |
| `409` uses the error format plus `current` | The draft stated two shapes. |
| Versions survive delete, and `If-Version: 0` means create only | A recreated document could pass a stale check. The task-request app needs create-if-free. |
| Reject `.` and `..` in keys | The task-request app had this path traversal bug. |
| 1 MiB document limit, 8 MiB list cap, paged lists with `has_more` | The task-request app threads reach 451,851 bytes, so 1,000 bodies could reach about 450 MB. |
| DDL needs `admin` | Sensor device and phone both need writes without `DROP TABLE`. |
| `format:"arrow"` replaced by `format:"parquet"` and table parquet | The owner's ruling. Clients run DuckDB-Wasm extensions in their own sandbox. |
| `maintain` right, plans, human approval | The owner's ruling. |
| Plans hold exact steps across every store. One token can run several plans. Dry run, in-place rollback, a review page | The owner's ruling, after real migrations failed: four of six example apps have no SQL, expand-backfill-contract died at step one, a person could not read a plan, and running a plan revoked the runner's own admin token. |
| An agent grant may not hold `admin` | `docs/guides/security-model.md` T6 claimed this control, and nothing enforced it until S5 measured the gap. |
| Origin-bound grants, no any-origin CORS | The owner's ruling. Any-origin CORS plus tailnet-only sign-in could hand a token to a hostile site. |
| Human sign-in by Tailscale identity, `Host` allowlist | The owner's ruling. Network position alone is not sign-in. |
| `where` filter on lists | The owner's ruling, crude at first. `where` with `since` is refused. |
| Code exchange, `ds_` tokens, default expiry, blob safety headers, audit log | `docs/guides/security-model.md`, threats T4, T7, T8. |
| `/whoami` lists `capabilities` | `sql` is optional, and nothing could detect it. |
| `POST /import` and `POST /invites/{code}/redeem` added | §9 and S3 both needed them, and neither had a route. |
| `migrate` takes the new manifest | The draft sent only `{to}`, so the daemon could not know the new schema. |
| `return` is validated | The redirect hands over a code for a token. |
| An archive may hold tombstones outside the manifest | A plan that renamed a collection or changed a key pattern made every later backup unrestorable, and every later rollback fail. The checks in `doctests/` work found it, and the suite had no test. |
| Red-team findings: strict `return`, `json_schema` with no remote reference or `pattern`, forward-only migrations, untrusted archives, key length limits, values that must round-trip | An independent review broke the first daemon with these. `spec/conformance/test_redteam.py` holds them. |
| `429 busy` and per-instance admission | A second review stalled SQL for every tenant, with one `read` token. |
| Blob `If-None-Match`, `key_conflict`, `.meta.json` rule | Repeat photo fetches, and collisions in the flat-file layout. |
| Provider name `home` in examples, not a machine name | A durable path should not name a machine. Final name is still open. |

## 11. Relay profile

A relay is a provider whose `/whoami` says `profile: "relay"`. It is a host that the account does not trust: it holds documents and versions, and passes them between devices. The rest of this contract applies to a relay, except where this section says otherwise. A provider with `profile: "full"`, or with no `profile`, is a full provider. The relay rules here do not apply to it. Where a full provider differs, the rule says what it does.

**What a relay leaves out.**
- A relay leaves out `sql`, the SQL steps of `migrate` and plans, and these sign-in pages: `/connect/plans`, `/connect/device` and the invite page. The connect page is optional (**The connect page**, below). Everything else it may offer, and it lists what it offers in `capabilities`.
- A relay does not filter. A docs list with `where` returns `422 not_offered`, and the client filters after it opens the bodies. On a sealed collection, a relay could filter only on `clear` fields, so an app gets nothing from `clear` for filtering there.
- A route it does not offer returns `404 capability_not_declared`, never `not_found` or a `5xx`.
- A relay never lists `sql`. A manifest that marks `sql` as optional can still be applied there (§1).

**Platform limits.**
- A relay may refuse a body over the size limit after it has read it. A shared PHP host cannot refuse earlier.
- A relay may refuse a JSON object key that starts with NUL (`422`). PHP cannot hold such a key.

**Accounts.**
- An account has an id, a set of namespaces it owns, its members (grants), `allow_plain`, and one size limit for everything it owns.
- On a relay, the tenant limit (§0) is per account, not per namespace.
- A namespace belongs to exactly one account. Its path stays `provider/app/instance`.
- A relay assigns the provider segment per account, so two accounts never share one. An example: `a-<account id>/week-planner/household`.
- `GET /whoami` returns `account`: the account's id for a grant inside one account, and `null` for the root token.
- Accounts are made outside this contract, for example by the relay's admin tool.
- A full provider has no accounts, and its `/whoami` leaves out `account`.

**The plain-data setting.**

| method | path | rights | effect |
|---|---|---|---|
| `PUT` | `/ns/{ns}/settings` | admin | Body `{allow_plain}`. Sets `allow_plain` for the account that owns `{ns}`, and returns `{allow_plain}`. Only a relay has this route. |

- Each account has `allow_plain`, `false` by default on a relay. It applies to every namespace the account owns.
- A full provider has no such setting and behaves as `allow_plain` `true`. It has no settings route, and its `/whoami` leaves out `allow_plain`. A client treats a missing `allow_plain` as `true`.
- With `allow_plain` false, a `PUT` or `PATCH` to a collection that is not sealed returns `422 plain_not_allowed`. The hint says the host could read the data, and how the owner turns plain collections on.
- A delete, a read and `init` are not judged. A delete removes plain data and adds none, and `init` must come before the owner can decide.
- `GET /whoami` returns `allow_plain` for a grant on one namespace, and `null` for a grant above one.

**Joining by invite.**
- A relay has no invite page, so an invited device joins by an out-of-band code (§7). The admin tool issues it, or a grant with `admin` or `invite` calls `POST /invites` (§6).
- On a relay, `POST /invites` returns `url` in the link form `<app URL>#code=<code>&invite=1&host=<host>`, not a `/connect?invite=` URL. Its code is an out-of-band code.
- A relay's `POST /invites` needs `return`, otherwise `422`. Its `expires` is at most 24 hours from now, otherwise `422`. For a grant that calls it with the invite right, the limits of §6 **`invite`** come first, so a later `expires` returns `403`.
- A full provider's `POST /invites` returns the invite page, as §6 says.
- The adapter redeems the link: `Store.fromLocation` reads the fragment, asks `confirmInvite`, and redeems the code with a proof (§8, §12).

**The connect page.**
- A relay may serve a connect page, so that an app can connect by address. It serves one when the admin tool has mapped at least one sign-in name to a namespace node.
- A relay that serves none returns `404 capability_not_declared` for `/connect`, `/connect/approve` and a `GET` of `/connect/redeem`.
- A relay that serves one answers a `GET` of `/connect/redeem` with `405`, with CORS for any origin. An app reads this reply to learn that the host has a connect page.
- The relay checks a name and password (HTTP Basic) itself, against a password file that its owner keeps. It never takes a name from another request header. With no password file set, nobody can sign in, and no password is asked for.
- The file holds one `name:hash` line for each person. Only a cost-5 bcrypt hash (`$2y$05$`) signs in. The relay treats any other entry as an unknown name, and an unknown name takes the same check as a known one.
- Each try counts before its password is checked, for the client address and for the name. A right password gives its try back. A client address has 5 wrong tries (an IPv6 client counts as its /64), and a name has 10. The last allowed try starts a 15 minute lock. A try on a locked address or name returns `429 too_many_attempts` with `Retry-After`, also with the right password. Anyone who knows a name can lock it for that time.
- The password check covers `/connect` and `/connect/approve` only. Every other route keeps its token rules.
- With no signed-in person, both routes (a `HEAD` of `/connect` too) return `401 unauthenticated` and no page, with `WWW-Authenticate: Basic` when sign-in is set up. This differs from §7, where a full provider answers `200` with a sign-in page.
- A signed-in name with no mapping returns `403 forbidden`. A mapping names a node: a provider segment (one account), an app or an instance. The person administers each namespace under their nodes, and no other.
- `GET /connect` takes `app`, `return`, `manifest`, `dpop_jkt`, `code_challenge` and `code_challenge_method`, as §7 says. The person arrives by a navigation from the app, so this route accepts a cross-site request. The refusals of cross-site requests in **Human sign-in** (§0) apply to `/connect/approve`.
- The page names the app, the destination origin and the rights. Only its button approves.
- `POST /connect/approve` follows §7, with these limits. `ns` has three segments, lies under a node of the person, and its second segment is `app`. `rights` come from `read`, `write` and `invite`, and hold `read` or `write`. Other rights return `422 not_offered`. A new `ns` needs `manifest`. A request that breaks one of these rules runs no `init` and makes no code.
- On a relay, approve runs `init` only when `ns` is new. For an `ns` that exists, the relay ignores `manifest`, and the grant works on the manifest as it is. A change goes through `init` (**A narrow manifest change**, below).
- Its code lasts 5 minutes. It is bound to the origin of `return`, and it keeps `code_challenge` and `dpop_jkt`.
- Every code on a relay needs a DPoP proof when it is redeemed, also a code from the connect page.
- A relay offers no `lift`.

**The manage right.**
- Only the admin tool makes a code or grant that holds `manage`. `POST /grants`, `POST /invites`, `POST /connect/approve` and a scope refuse it.
- Its grant is key-bound, holds no other right, lists one origin (the admin origin, or the relay's own origin when the relay has none), and expires within 90 days. Its code lasts at most 10 minutes. The admin tool may give it the empty node, which covers the whole relay.
- Under its node it may call: `GET /ns`; `GET /grants`; `DELETE /grants/{id}` for itself, or for a grant with neither `admin` nor `manage`; `POST /invites` with rights from `read`, `write` and `invite`; `init` of a new namespace; `PUT /ns/{ns}/settings` on a namespace that has had no document. It may also call `GET /whoami`. Other requests return `403`.
- Its invite makes an independent grant. The relay records the maker as `made_by`, on the code and on the grant. A grant with `admin` is recorded the same way, also for `POST /grants`. Revoking the maker leaves that grant, and voids the maker's unused codes: their redemption returns `410`. The admin tool can also revoke all that a grant made or invited, through the whole chain.
- A holder can invite itself, so an owner trusts it with all data that those rights reach.
- On a relay, `POST /invites` from `admin` or `manage` takes an optional `name` (1 to 128 characters) for the new grant.
- Such an invite may take `grant_days`, from 1 to 365, with rights from `read`, `write` and `invite` only (otherwise `422`). From `manage` the default is 365. From `admin` the default is the usual life of §6. The invite right takes no `grant_days` (`403`).
- The admin tool may also make a key that holds `admin`, with the same origin, code life and 90 day limit. The tool binds that code to one key thumbprint, and makes none without it.
- On a relay, a grant that has an expiry cannot give `admin`. Its `POST /grants` and `POST /invites` with `admin` return `403`.
- A relay makes the grant of `POST /grants` only while its maker is not revoked, and a revoke waits for a grant that is being made. A maker revoked meanwhile gets `401`.
- A `GET /grants` item also has `invited_by` and `made_by` when set. A `GET /ns` item also has `allow_plain`.

**The admin origin.**
- A relay may have one admin origin, set by its owner on the host: a page on another origin that holds admin keys. Several relays may name the same page, which then keeps one grant for each.
- The admin tool puts that origin on the codes and grants it makes. Its link is `<admin origin>/#code=<code>&invite=1&host=<host>`. A link for several relays repeats these three fields, one group for each relay, so the n-th `code` goes to the n-th `host`.
- `GET /grants` and `DELETE /grants/{id}` answer CORS and their preflight for the admin origin only, and only while a grant with `manage` or `admin` lists it. A revoked or expired grant counts. No other origin and no other `/grants` call gets CORS. Its preflight on `/grants` names only the asked method.
- Every HTML page of a relay has a `Content-Security-Policy` that allows no other script and no framing.

**The token endpoint on a relay.**
- A relay offers `POST /oauth/token` with the `authorization_code` grant only. Another grant type returns `400 unsupported_grant_type`.
- It issues no refresh token, and it serves no discovery metadata. A grant ends at its expiry, and the person connects again.
- `POST /connect/redeem` stays as the alias, with the same PKCE rules.

**A narrow manifest change.**
- A relay accepts `init` with a higher `schema` when the change only adds docs collections, or changes a collection's `sealed` from false to true. It refuses any other change with `422`. For a grant with the `schema` right, the limits of §6 come first, so a wider change returns `403`.
- A lower `schema` returns `409 schema_mismatch`, as §1 says.
- A relay refuses to change a collection to sealed while the collection holds a live plain document. It returns `422`, and the hint tells the owner to delete those documents first. The owner then seals the collection and writes them again sealed.
- This is the one exception to the sealing record of §2. After the change, the record holds that collection as sealed. No live plain document remains, so `export` and `import` stay consistent with §2.
- A full provider accepts no such change. A different `schema` in `init` returns `409 schema_mismatch` (§1), and a change goes through `migrate` or a plan.
- A grant with `admin` may make the narrow change. A grant with the `schema` right may make it too, except a seal (§6 **`schema`**). On a full provider, the `schema` right makes the same change through `migrate`.
- `?dry_run=1` on `init` shows the change first, and changes nothing (§1 **Dry run**).

## 12. OAuth 2.1 shapes

These routes use the shapes and names of OAuth 2.1, so standard clients, and later other identity providers, fit. A relay that serves a connect page signs a person in as §11 says. A full provider and a relay both offer these routes, except where this section or §11 says otherwise.

**What stays.** A token is the grant's token: `ds_` plus 43 characters, sent as `Authorization: DPoP <token>` with a proof, or as `Bearer` for an unbound grant. The connection string keeps its form, and the key-bound rules of §0 are unchanged. There are no short-lived access tokens.

| method | path | rights | effect |
|---|---|---|---|
| `GET` | `/.well-known/oauth-authorization-server` | none | The discovery metadata, below. |
| `POST` | `/oauth/token` | none, see each grant type | Form body with `grant_type`. Returns the token reply, below. |
| `POST` | `/oauth/device` | none | Form body with `scope`. Returns `{device_code, user_code, verification_uri, expires_in, interval}`. |

**Discovery.** `GET /.well-known/oauth-authorization-server` returns RFC 8414 metadata: `issuer`, `token_endpoint`, `device_authorization_endpoint`, `grant_types_supported`, `dpop_signing_alg_values_supported: ["ES256"]`, `code_challenge_methods_supported: ["S256"]` and `scopes_supported`. A provider that offers no device grant leaves out its endpoint.
- `issuer` is the provider's base URL.
- `scopes_supported` lists the seven rights: `read`, `insert`, `write`, `maintain`, `admin`, `invite` and `schema`.
- `dry_run_supported` is `true` on a provider that has the dry run of `init` and `migrate` (§1). A provider without it leaves the field out.
- CORS for these routes is in §0 **Origins**.

**The token endpoint.** The body of `POST /oauth/token` is `application/x-www-form-urlencoded`, as OAuth requires. A JSON body returns `400 invalid_request`. The reply is JSON:

```json
{"access_token":"ds_…","token_type":"DPoP","expires_in":7776000,"refresh_token":"dr_…",
 "scope":"example/week-planner/household:write","connection_string":"ds://ds_…@tote.example.org/example/week-planner/household"}
```

- `token_type` is `DPoP` for a bound grant and `Bearer` for an unbound one.
- `expires_in` is the grant's remaining life in seconds, and is absent for a grant that does not expire.
- `refresh_token` is present only when the grant gets one (**Refresh tokens**, below).
- `connection_string` is an extra field, which OAuth allows, so the adapter keeps its one string.

| `grant_type` | parameters | what it does |
|---|---|---|
| `authorization_code` | `code`, `code_verifier` (PKCE), optional `redirect_uri` | Spends a code from the connect flow (§7) or an out-of-band code. It replaces `POST /connect/redeem`, which stays as a deprecated alias with the same rules. |
| `refresh_token` | `refresh_token` | Extends the grant. It needs a DPoP proof from the grant's key. It returns the same access token with a new life, and a new refresh token. |
| `urn:ietf:params:oauth:grant-type:device_code` | `device_code` | The device grant (RFC 8628). It needs a DPoP proof, so a device grant is always key-bound. |

**Authorization codes.**
- The `authorization_code` grant follows the rules of `POST /connect/redeem` (§7) for `Origin`, CORS, the DPoP proof and the `moved` state (§1a).
- A used, expired or unknown code returns `400 invalid_grant` here. The alias keeps `410 code_used`.
- `redirect_uri` is optional. If it is sent, it must equal the code's `return`, otherwise `400 invalid_grant`.

**PKCE.**
- OAuth 2.1 requires PKCE for the authorization-code grant, and `code_challenge_method` is `S256` only.
- `GET /connect` takes `code_challenge` and `code_challenge_method=S256`, and the code keeps them (§7).
- The token request for a code with a challenge needs the matching `code_verifier`. A missing or wrong verifier returns `400 invalid_grant` and does not spend the code, so the person can try again from the right tab.
- A code with no challenge takes no verifier. A verifier sent for such a code returns `400 invalid_grant`, which stops a downgrade (RFC 9700).
- The same check applies to `POST /connect/redeem`, so the alias is not a way past PKCE (§7).
- An out-of-band code (§7) has no challenge, because the admin tool mints it. Its token request takes no verifier, and needs a DPoP proof, so its grant is bound.
- A relay's connect page keeps a challenge in its code in the same way (§11). A relay's out-of-band codes have none.

**Refresh tokens.**
- A refresh token is issued with a bound grant made through `/oauth/token`, when the grant's highest right is `read`, `insert` or `write`.
- A `maintain` grant never gets one, because its life stays capped (§6a). An `admin` grant needs none, because it does not expire.
- Its form is `dr_` plus 43 characters, and the store keeps only its hash. To return the same access token and the current refresh token, a store may also keep them encrypted under a key that only the holder of that token, or of an earlier one in its chain, can derive.
- It is bound to the grant's key, and an unbound (bearer) grant gets no refresh token.
- A refresh with no proof returns `401 dpop_required`, for a current or a replaced token.
- On the current refresh token, a proof from another key returns `401 dpop_invalid`, and `message` names the `key` check. A replaced token is below.
- An unknown or expired refresh token returns `400 invalid_grant`. A refresh token expires with its grant, and a revoked grant's refresh token is refused the same way.
- Each refresh returns the same access token, a new life, and a new refresh token that replaces the old one.
- The new life is the grant's original life, counted from the refresh: `expires` becomes now plus (original `expires` minus `created`). A grant made with a short life stays short.
- A replaced refresh token, sent again with a proof from the grant's key, returns the current access token and refresh token. Two tabs on one device can then refresh at the same time.
- A replaced refresh token, sent again with a proof from another key, revokes the grant and returns `400 invalid_grant`. Two holders are a sign of theft (OAuth 2.1 §4.3.1).
- A refresh on a moved namespace returns `410 moved` (§1a), after the proof check, and the grant keeps its life. The check covers every namespace that an entry of the grant covers, also a frozen instance below an ancestor entry.
- The browser keeps the refresh token in IndexedDB, in the `ds-keys` record beside the key, never in `localStorage`. A machine keeps it in the file beside its key file.

**The device grant** (RFC 8628).
- `POST /oauth/device` with `scope` starts a device request. It takes no token.
- `user_code` is 8 characters from `BCDFGHJKLMNPQRSTVWXZ`, shown as `XXXX-XXXX`, such as `BDFH-JKLM`. On input, case, spaces and hyphens do not count.
- A user code with a character outside that alphabet is refused with `invalid_request` when a person approves it.
- A device request lasts 600 seconds (`expires_in`), and `interval` is 5 seconds.
- A provider with sign-in pages approves the request on its signed-in connect page. On the daemon, `GET /connect?user_code=…` shows the request to a signed-in admin, and `POST /connect/device` approves it. A relay has no device approval page. There, the account owner approves it on the host with the admin tool.
- `verification_uri` points at the approval page, or at a page that tells the person to ask the owner.
- The machine polls `POST /oauth/token` with `device_code` and a proof, no faster than `interval`. A poll with no proof returns `401 dpop_required`.
- The poll errors are `authorization_pending`, `slow_down`, `access_denied` and `expired_token`, as RFC 8628 names them.
- A poll sooner than `interval` after the last poll, while the request waits, returns `slow_down`, and the interval grows by 5 seconds (RFC 8628 §3.5). An approved or denied request answers at any pace.
- The device request takes no proof. The first poll with a good proof binds the request to that proof's key. A later poll with a proof from another key returns `401 dpop_invalid`, and `message` names the `key` check.
- The grant checks come first: an unknown or spent `device_code` returns `400 invalid_grant`, and an expired one returns `400 expired_token`. A refused poll does not spend the request.
- The grant's `principal` is `{kind: "device", name: <the approver's login>}`, and its `origins` is `[]`. A poll reply carries no CORS headers. A refresh token follows the rules of **Refresh tokens**.
- On the daemon, `verification_uri` is `<base>/connect/device`, where a signed-in person types the code. `verification_uri_complete` carries the code.
- `POST /connect/device` (human) takes `{user_code, action}`, with `action` `approve` or `deny`. A used, expired, denied or unknown code returns `410 code_used`. A code whose scope the approver does not administer returns the same, so the reply names no namespace.
- A moved namespace (§1a) returns `410 moved` at approval, and at the poll after the proof check. The request stays usable.
- At approval and at the poll, the moved check covers every namespace that an entry covers. A frozen instance below an ancestor entry also returns `410 moved`, and the request stays undecided.
- A device scope holds no `admin`, no `maintain`, no `invite` and no `schema`, otherwise `400 invalid_scope`. An admin grant comes only from the connect page or the admin tool.
- Only the device flow refuses `invite` in a scope. An admin grants `invite` with `POST /grants` or on the connect page, to a grant of any kind.
- A provider may cap the device requests that wait. Past the cap, `POST /oauth/device` returns `429 busy` with `Retry-After`. The daemon's cap is 100.
- A machine keeps its connection string in a file beside its key file, with mode `0600`. Both files are secrets.

**Scopes.**
- A scope is a space-separated list of `<ns>:<right>` items. The rights are those of §0 and §6: `read`, `insert`, `write`, `maintain`, `admin`, `invite` and `schema`.
- `ns` may be an ancestor, as for any grant. An example: `example/week-planner/household:write a-7k2/notes/main:read`.
- One grant may cover several namespaces this way. It then holds a list of `(ns, rights)` entries, and `/whoami.grants` lists each entry.
- Each item follows the `POST /grants` rules of §6 and §6a. A `maintain` item covers one instance, an `agent` grant holds no `admin`, and the issuer must cover the item.
- A scope with one item that breaks a rule returns `400 invalid_scope`, and no grant is made, not even for the other items. An item sent twice is such an item. Two rights on one `ns` make one entry.
- The entries keep the order of the scope as sent. The first item is the first entry: `connection_string` and the token reply's `ns` name it, and `/whoami.grants` lists the entries in that order.
- Collection-scoped grants (`collections`, §6) stay a separate field, with one `ns`.
- A request is allowed when one entry covers its namespace with the right it needs. The rights of one entry never reach the namespace of another entry.
- Without `expires`, a grant with an entry that holds `maintain` and no `admin` lasts 7 days. Only a grant that holds `admin` in every entry does not expire.
- `GET /grants?ns=` shows a grant if an entry is on the node or below it. The item shows only those entries: `ns` and `rights` are the first one, and `scope` lists them all when there are several.
- `DELETE /grants/{id}` needs admin on the namespace of one entry. An owner can then revoke a token that reaches their data.
- There is no scope for a whole account. An ancestor `ns` already covers everything below it.

**Errors.** The token and device endpoints answer in OAuth's form, `{error, error_description}`, so standard clients work. They also carry the contract's `message` and `hint`, with `message` equal to `error_description`.
- The OAuth codes are `invalid_grant`, `invalid_request`, `invalid_scope`, `unsupported_grant_type` and the device errors above. They return `400`, as RFC 6749 §5.2 and RFC 8628 say.
- The contract's `dpop_required` and `dpop_invalid` return `401` (§0).
- Two refusals on `POST /oauth/token` keep the contract's shape: `403 origin_refused` and `410 moved`. They carry `error`, `message` and `hint`, and nothing else (§1a).
- No refusal repeats a token, a refresh token, a code or a verifier.

**The adapter** (§8).
- It redeems a code through `POST /oauth/token` and keeps the refresh token in `ds-keys`. It refreshes a grant in its last 10% of life.
- It sends a PKCE challenge on `connectUrl`. `connectUrl` stays synchronous, but an S256 challenge needs `crypto.subtle.digest`, which is asynchronous.
- So `fromLocation` makes the verifier and its challenge at page load, beside the pending key. It keeps the verifier in `sessionStorage` with `ds_state`.
- A verifier is a one-time value for one flow, not a key or a password. It grants nothing without the code, which is single use and bound to one origin.
- If `connectUrl` runs before page load finishes, it sends no challenge. The token request then sends no verifier, and the code's DPoP binding still protects it.
