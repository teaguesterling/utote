# What a server must speak for the planner app

**Status: draft, 2026-11-08.** The source is `CONTRACT.md` on the datastore repo's `main` branch, a v0.4 draft. Where this page and the contract differ, the contract wins.

This page lists the part of the contract that the planner app uses. A server that answers these routes as shown can sync the app. A server that passes the whole conformance suite can sync any app that follows the contract.

All examples use placeholders. A real token, code or proof never goes in a document, a log or a URL.

## The routes the app calls

The the planner app session listed these on 2026-11-08:

| Step in the app | Route |
|---|---|
| `Store.fromLocation`, on each page load | `GET /whoami` |
| `Store.fromLocation`, after an invite link | `POST /connect/redeem`, with a DPoP proof |
| Read a document | `GET /ns/{ns}/docs/{collection}/{key}` |
| Write a document (`set`) | `PUT /ns/{ns}/docs/{collection}/{key}` |
| Change part of a document (`update`) | `PATCH /ns/{ns}/docs/{collection}/{key}` |
| Watch for changes (`onSnapshot`) | `GET /ns/{ns}/docs/{collection}?prefix=…&since=…`, about every 5 seconds |
| Check how a collection is stored | `GET /ns/{ns}/manifest` |

The app uses three collections: `weeks`, `checks` and `household`. Today all three are plain. The app plans to seal `household`.

`onSnapshot` is the app's name. The contract's adapter calls the same poll `subscribe` (§8). That they are the same loop is inferred from the route and the 5-second interval.

**Planned, not built:** a "share invite" button that calls `POST /invites` with a new `invite` right. See [Invites from a device (planned)](#invites-from-a-device-planned).

## Every request

- Every path is under the server's base URL, such as `https://tote.example.org`.
- Bodies are JSON.
- A success is `200` with a JSON object.
- A refusal is `{"error": "<code>", "message": "<reason>", "hint": "<what to change>"}` (§0).
- `{ns}` is three path segments, `provider/app/instance`, with the `/` kept. Each segment matches `[a-z0-9][a-z0-9._-]{0,63}`.
- The server answers only for its configured host names. Any other `Host` gets `403 bad_host`. This stops DNS rebinding.

## Key-bound tokens (DPoP)

The app binds each device's grant to a key pair in the browser. The browser cannot export the private key. A copied token then works nowhere else (§0 **Key-bound tokens**, RFC 9449).

A request with a bound token carries two headers:

    Authorization: DPoP ds_EXAMPLE_TOKEN
    DPoP: eyJ0eXAiOiJkcG9wK2p3dCIs…EXAMPLE_PROOF

The proof is a compact JWS. The server checks each of these:

| Part | Rule |
|---|---|
| Header | `typ` is `dpop+jwt`, `alg` is `ES256`, and `jwk` is an EC P-256 public key with only `kty`, `crv`, `x` and `y` |
| `jti` | 16 or more random bytes. A `jti` seen in the last 600 seconds is refused. |
| `htm` | The request method |
| `htu` | The URL, with no query and no fragment. Its host is one of the server's hosts. Its scheme is `https`, except for `localhost` and `127.0.0.1`. The server never uses the `Host` header for this check. |
| `iat` | Within 300 seconds of the server's clock |
| `ath` | The base64url SHA-256 of the token. A proof on `POST /connect/redeem` has no `ath`. |
| Key | Its RFC 7638 thumbprint equals the grant's `jkt` (43 characters) |

The refusals:

| Case | Reply |
|---|---|
| A bound token sent as `Authorization: Bearer` | `401 dpop_required`. The hint is "This token works only with the key it was issued to. Connect this device again." |
| A proof that fails a check | `401 dpop_invalid`. `message` names the check. |
| A missing `DPoP` header, two `DPoP` headers, or a proof on an unbound grant | `401 dpop_invalid` |
| A proof whose `iat` is off | `401 dpop_invalid`, with the hint "This device's clock is more than 5 minutes off. Correct the clock, then try again." |

Both refusals carry `WWW-Authenticate: DPoP error="invalid_dpop_proof", algs="ES256"`. No message repeats a token or a proof. The server checks the grant (unknown, revoked, expired) before the proof.

A grant can also be unbound. It then uses `Authorization: Bearer ds_EXAMPLE_TOKEN` and no proof. The adapter falls back to this when the browser cannot keep a key (`docs/app-authors.md` §2).

## CORS by origin

The app runs on its own origin, such as `https://kitchen.example`. The server is on another origin. So every reply needs CORS headers, and the server must decide which origins it trusts (§0 **Origins**).

- Each grant holds `origins`. A grant from `POST /connect/redeem` holds exactly one: the origin that redeemed it.
- A request with an `Origin` header that does not match the grant gets `403 origin_refused`, and the server does nothing.
- `Origin: null` is always refused.
- A request with no `Origin` header is allowed, because a same-origin `GET` leaves it out.
- CORS headers reflect a known origin only, with `Vary: Origin`. They never use `*`. They never allow credentials.
- They allow the request headers `Authorization`, `Content-Type`, `If-Version` and `DPoP`. They expose `ETag`.
- A refusal to a matching request carries CORS headers too, so the page can read the reason.
- A preflight has no token. For `/ns/{ns}/…`, an origin is known if a grant on `{ns}` lists it. For `/whoami`, the same test runs over all grants.
- A revoked or expired grant keeps its origin known. Otherwise the page sees a network error, and it cannot tell "revoked" from "offline".
- `/grants`, `/invites` and `/connect` send no CORS headers. `POST /connect/redeem` is the exception: it answers CORS for the code's origin.

## `GET /whoami`

    GET /whoami
    Authorization: DPoP ds_EXAMPLE_TOKEN
    DPoP: …EXAMPLE_PROOF

    200
    {"principal": {"kind": "human", "name": "kitchen tablet"},
     "capabilities": ["kv", "docs", "blobs"],
     "bound": true,
     "grants": [{"ns": "home/week-planner/household", "rights": ["read", "write"]}]}

- `bound` is `true` when the grant has a `jkt`.
- On `main`, `capabilities` always holds `kv`, `docs` and `blobs`, and holds `sql` if the server has it (§6).
- The tote spike lists only `["docs"]`, and it adds `allow_plain` (`index.php`). That departs from `main`. **Coming** in §11: a `profile` field (`"full"` or `"relay"`), and a relay lists only what it has.

## Invite links and `POST /connect/redeem`

An invite link opens the app with a code in the URL fragment:

    https://kitchen.example/#code=EXAMPLE_CODE&invite=1&host=tote.example.org

- The fragment never reaches a server, because a browser does not send it.
- `Store.fromLocation` reads the fragment. It asks the person, through the app's `confirmInvite`, to accept the host. Then it redeems the code, and it removes the fragment (§8).
- The app never reads a server address from a link by any other path. A stranger's link could otherwise send the person's data to the stranger's server (`docs/app-authors.md` §2).

The redeem:

    POST /connect/redeem
    Origin: https://kitchen.example
    DPoP: …EXAMPLE_PROOF (htm POST, htu https://tote.example.org/connect/redeem, no ath)
    Content-Type: application/json

    {"code": "EXAMPLE_CODE"}

    200
    {"token": "ds_EXAMPLE_TOKEN",
     "connection_string": "ds://ds_EXAMPLE_TOKEN@tote.example.org/home/week-planner/household",
     "ns": "home/week-planner/household",
     "rights": ["read", "write"]}

The rules (§7):

- `Origin` must equal the origin that the code was issued for, otherwise `403 origin_refused`.
- A used or expired code returns `410 code_used`.
- A good proof binds the new grant to its key. A bad proof returns `401 dpop_invalid`, and it does not spend the code.
- A code that carries a `dpop_jkt`, redeemed with no proof or with another key's proof, returns `401 dpop_required`.
- Two redeems of one code in a race: exactly one wins. The tote spike does this with a conditional update (`index.php`).

Codes from the daemon's connect page expire after 5 minutes. A tote code from the admin CLI lasts `invite_hours`, 24 hours by default (`lib.php`). **Coming** in §11: an out-of-band code lasts at most 24 hours.

## Documents

### Read

    GET /ns/home/week-planner/household/docs/weeks/weeks/2026-11-09

    200
    {"key": "weeks/2026-11-09", "version": 3, "body": {…},
     "updated_at": "2026-11-08T18:00:00Z", "updated_by": "kitchen tablet"}

A missing document, or a deleted one, returns `404 not_found`. The collection name appears twice in the path, because the key `weeks/2026-11-09` holds it too.

### Write (`set`)

    PUT /ns/home/week-planner/household/docs/weeks/weeks/2026-11-09
    If-Version: 3

    {"days": […]}

    200
    {"key": "weeks/2026-11-09", "version": 4, "updated_at": "2026-11-08T18:05:00Z"}

### Change part of a document (`update`)

`PATCH` takes a JSON Merge Patch (RFC 7386). Objects merge recursively, `null` removes a key, and arrays are replaced whole. A `PATCH` creates the document if it is missing. It returns the same shape as `PUT`.

### Versions and `If-Version`

Every document has an integer `version`. The first is 1, and each write adds 1. A delete adds 1 and leaves a tombstone, so a version is never reused (§2).

- `If-Version: 0` means "the document must not exist".
- `If-Version: n` means "the document must be at version `n`".
- With no header, the write is unconditional.
- When concurrent requests send the same `If-Version`, exactly one succeeds.

A mismatch returns `409`:

    409
    {"error": "conflict", "message": "…", "hint": "…",
     "current": {"key": "weeks/2026-11-09", "version": 4, "body": {…},
                 "updated_at": "…", "updated_by": "phone"}}

The adapter does not retry a `set` after a conflict, because a resend would erase the other edit. It retries an `update` once, because a merge patch is safe to apply again (§8).

A server that cannot keep versions strictly in order, with exactly one winner, cannot run this app. See the Cloudflare section of [other-options.md](other-options.md).

### Sealed collections

A collection is sealed unless the manifest says `"sealed": false`. A sealed body has exactly three fields, `clear`, `meta` and `sealed`. The server holds no key. It checks only the shape and the version (§2 **Sealed collections**).

| Request on a sealed collection | Reply |
|---|---|
| `PUT` with no `If-Version` | `428 version_required` |
| `PUT` with a body of the wrong shape | `422 not_sealed` |
| `PATCH` | `422 sealed_collection` |

When `household` becomes sealed, the server must apply these rules to it.

## The change feed (`onSnapshot`)

    GET /ns/home/week-planner/household/docs/weeks?prefix=weeks/&since=EXAMPLE_CURSOR

    200
    {"items": [{"key": "weeks/2026-11-09", "version": 5, "updated_at": "…"},
               {"key": "weeks/2026-11-02", "version": 7, "deleted": true}],
     "cursor": "EXAMPLE_NEXT_CURSOR",
     "has_more": false}

- Items come in write order, oldest first, one per key at its latest state.
- With `since`, the list holds changes after that cursor, including tombstones. Without `since`, it holds live documents only.
- `cursor` is an opaque token. The client sends it back as `since`. It stops when `has_more` is false.
- A cursor works across all collections in one namespace. A reader never later receives a change at or before a cursor it already has.
- `limit` is 1 to 1000, and the default is 1000.

## `GET /ns/{ns}/manifest`

This returns the applied manifest without its `files`, plus `initialized_at`. Before `init`, it returns `404 not_initialized` (§1).

The adapter reads it once for each collection when the app has not called `useKeys`. It sends a write only if the manifest names that collection with `"sealed": false`. Otherwise it refuses with `no_keys` and sends nothing (§8).

## Invites from a device (planned)

**Planned, not built.** The plan is in the datastore repo, commit `e66d70f` on `relay-profile-oauth` ("Task 10, the invite right"):

- A grant with `invite` may call `POST /invites` for its own namespace only.
- The invite is single use and lasts at most 24 hours.
- Its rights must be a subset of the caller's own, with no `invite`, `maintain` or `admin`.
- It may not mint a grant, list grants, revoke, or change settings. A breach returns `403`.

**Open gap (inferred):** on `main`, and on `relay-profile-oauth`, `/invites` sends no CORS headers. A web page then cannot read the reply of `POST /invites`. The button needs a CORS rule for that route, and no draft has one yet.

On `main`, `POST /invites` needs `admin`, and it returns a URL to the server's `/connect?invite=` page. **Coming** in §11: a relay returns the link form `<app URL>#code=…&invite=1&host=…`, because a relay has no `/connect` page.

## Conformance

A server is conformant when the suite in the datastore repo's `tests/` passes against it (§9). `tests/README.md` has the setup.

`tests/run_conformance.sh` starts its own daemon on port 18787 and tests that. It does not test another server. To test your own server, run pytest with these variables (`docs/developers.md`, "Build another provider"):

    DS_BASE_URL=https://your.server DS_ROOT_TOKEN=ds_EXAMPLE_ROOT DS_PROVIDER=conf \
      .venv/bin/python -m pytest tests/

- `DS_ROOT_TOKEN` is a token with `admin` on `DS_PROVIDER`.
- `DS_HUMAN_HEADERS` is optional JSON. It holds the headers that prove a person to your server.
- Each test makes a new namespace under `DS_PROVIDER`. The suite never deletes data, so use a test server, not your household's server.
- Read the count of passed tests, not only the exit status. A run that skipped everything also exits 0.

**The tote spike is not conformant.** A local run (PHP 8.3, MariaDB 11) gave 261 passed, 197 failed and 164 skipped (the design document, 2026-11-08). Nearly all the failures are routes that the relay leaves out.

**Coming** (`relay-profile-oauth` branch, not in `main`):

- §11 Relay profile. A relay states `profile: "relay"`. It leaves out `sql`, the SQL steps of migrations, and the sign-in pages. It may offer everything else. It has accounts and an `allow_plain` setting on each account.
- §12 OAuth 2.1 shapes. `POST /oauth/token` replaces `POST /connect/redeem`, which stays as an alias. It adds refresh tokens, a device grant for machines with no browser, and scopes over several namespaces.
- A relay passes when the relay subset of the suite passes. Tests of a left-out capability skip by name.
