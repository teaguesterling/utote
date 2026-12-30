# Security model

**Status:** ruled by the owner on 2026-11-02: approved plans of exact steps (revised the same day, see §5), Tailscale identity with human approval, bind on first use, parquet bytes through the adapter with no server extensions. `CONTRACT.md` v0.3 holds the rules. Where the two differ, the contract wins.

**Rule of evidence:** "measured" means I ran it on DuckDB 1.5.6. "Docs" means I read the vendor's page. "Inferred" means neither. No control here has run against a daemon, because none exists.

## 1. Where the handoff and I were wrong

I said any-origin CORS was safe because the token is the credential. For the data API alone, that holds: a bearer token gives no ambient authority, so a hostile page cannot use a token it does not have. I did not consider the other routes.

The v1 design made "Tailscale-only, password optional" the default for sign-in. In that mode, the network position is the credential, and a browser on the tailnet carries that credential to every site it visits. A hostile page can send requests to the connect page and the admin UI. With any-origin CORS, it can also read the replies. So the combination could hand a token to any website a household member opens (inferred from the design, not tested).

The owner's concern was correct, and CORS alone will not fix it. CORS decides who can read a reply. It does not stop the browser sending a simple request, so the server must check before it acts.

## 2. Principals and threats

| # | Adversary | Harm without a control | Control | Remaining risk |
|---|---|---|---|---|
| T1 | Hostile site, visitor on the tailnet | Drives connect and admin routes | Human sign-in, `Host` allowlist, `Origin` and `Sec-Fetch-Site` checks | Low |
| T2 | DNS rebinding | Hostile name resolves to the daemon | `Host` allowlist | Low |
| T3 | Stolen token, used in another web page | Full use of the grant | Origin-bound grants | One origin shared by many apps, such as `user.github.io` |
| T4 | Stolen token, used from curl | Full use of the grant | Expiry, revocation, `last_used`, audit log | **Not stopped.** Device-bound keys (RFC 9449 DPoP) are v2 |
| T5 | Hostile or buggy app holding a token | Reads and destroys what the grant allows | One origin per app, no `admin` in browsers by default, snapshots | **Not stopped within the grant** |
| T6 | Agent under prompt injection, from text in a document | Uses its grant as instructed | `POST /grants` refuses `admin` for agents, a person approves exact plan steps on a review page, plan writes roll back in place, MCP marks store content as data and requires `if_version` on document writes | **Write damage within the grant remains.** The marking lowers the risk and does not remove it: the model still reads the text. `kv` and `sql` writes take no version |
| T7 | Hostile blob, such as HTML or SVG | Script runs on the daemon's origin | `Content-Disposition: attachment`, `nosniff`, `CSP: sandbox`, CORP | Low |
| T8 | Token in history or a referrer | Later reuse | Code exchange in the connect flow | Pasted strings still carry the token |
| T9 | Hostile SQL | Reads the disk, escapes, exhausts memory | Statement allowlist, locked config, limits | Engine bugs |
| T10 | Hostile import or manifest | Path escape, crafted database file | Tar path checks, same lockdown on open | Two reviews tried no working crash. A crafted `.duckdb` file that crashes the engine would stop the whole daemon, and only a namespace admin can import |
| T11 | Invite guessing | Unwanted grant | 128-bit codes, expiry, single use | Low. No rate limit: guessing 128 bits is not feasible, and behind a proxy a limit could only be global, which lets anyone lock out everyone. |
| T12 | Another tenant on one daemon | Reads across namespaces | Whole-segment coverage, per-instance SQL file | The shared `docs` table depends on correct `ns` filters. Tests must prove it |
| T14 | Stranger's invite link connects an app to the stranger's store | The victim saves data into it | State check on connect; an invite link connects only if the app confirms the host with its user | Depends on the app's confirm text |
| T15 | Flood from one token | Stalls every tenant's SQL | Per-instance admission in the event loop, a bounded queue, `429` | An admin holding over 32 busy instances can still fill the thread pool |
| T13 | Swapped or stale plan | Runs what nobody approved | Hash binding, base schema check | Low |

## 3. Browser rules

1. **The browser origin is the isolation boundary.** `localStorage` is per origin, so one app's script can read every token on that origin.
2. **One origin, one app.** Serving several untrusted apps beside the store on one origin would share their tokens. Same-origin hosting removes CORS only for a single app, as the the planner app handoff §3.2 proposes.
3. **Grants carry `origins`:** a list, `"first-use"` or `[]`. The connect page takes the origin from `return`, shows it, and binds it to the grant.
4. **The server checks before it acts.**
   - A request with an `Origin` header must match the grant's `origins`, otherwise `403` and no effect.
   - A request without one is allowed for any grant. Same-origin `GET` requests omit the header, and curl can forge it anyway, so refusing its absence adds nothing.
   - `[]`, the default for agent and device grants, refuses any request that carries `Origin`.
   - `"first-use"`, the default for human grants, binds to the first `Origin` it sees. If an attacker uses the string first, they own the binding and you get locked out, which you would notice.
   - `Origin: null` is always refused, which excludes `file://` pages and sandboxed frames.
5. **CORS replies reflect only known origins.** There is no `*`, and never `Access-Control-Allow-Credentials`. Replies carry `Vary: Origin`.
   - A preflight has no token, so it answers from the `origins` on grants for that namespace, and any live unbound `"first-use"` grant admits any origin at this step.
   - A revoked or expired grant keeps its origins known. A real browser showed why: otherwise the preflight fails, the page sees a network error, and the adapter serves its cache as if offline. The token check still refuses, so this admits a reply and no data.
   - The real request is then checked against its own grant.
6. **Connect and admin routes get no CORS at all,** and they check `Host`, `Origin` and `Sec-Fetch-Site: same-origin`.

**Limit, stated plainly:** an `Origin` check stops a stolen token from working in another web page. It does nothing against curl, which can send any header.

Chrome's Local Network Access prompt may add protection (Chrome's blog, 2025). I have not tested it against a tailnet address, it is Chrome only, and users can click through it. This model does not rely on it.

## 4. Tokens and sign-in

| Class | Can do | Cannot do | Default expiry |
|---|---|---|---|
| `read` | Read and export | Change anything | 90 days |
| `write` | `read`, plus documents and DML | DDL, grants | 90 days |
| `maintain` | `read` on one instance, plus propose, check and run its own approved plans | Write outside a plan, approve, roll back, mint, reach another instance | 7 days |
| `admin` | Everything on its node, including direct DDL | Approve a plan (see below) | none |

- Tokens hold 256 random bits with a `ds_` prefix, so secret scanners can find them. They are hashed at rest and never appear in a URL query.
- **Human sign-in is a separate thing from a token.** On the tailnet, it comes from the `Tailscale-User-Login` header that `tailscale serve` adds (docs). The docs require the daemon to listen only on localhost, because anyone reaching it directly could forge the header. Tagged devices send no identity. Away from a tailnet, a login proxy names the person and adds a secret, and the daemon will not start without that secret on a public name (the owner's choice for the pilot, 2026-11-04). This replaces the earlier note here that a hosted provider needs passkeys. It lists people by hand, so open sign-up would still need accounts in the store, and passkeys remain the likely way to do that.
- **Connect flow:** the redirect carries a single-use code in place of the token: `return#code=…`. The app redeems it with a `POST`, and the daemon checks `Origin`. The token never enters browser history.

## 5. Plans: how a maintenance token migrates an app

The pattern already appears in jetsam (plan, then confirm), in the task-request app (agent asks, human acts) and in the planner's `pending/`. `CONTRACT.md` §6a has the routes.

**The first design was wrong.** It held only SQL and revoked the token after one run. Real migrations failed against it. Four of six example apps have no SQL. Expand, backfill, contract stopped at step one. A person could not list or read a plan. Rollback had no in-place route. Running a plan revoked the runner's own token, including root.

- **Exact:** a plan lists exact SQL, document, kv, blob and manifest steps. An approval quotes their hash. Document steps must name the version they change, so an edit made after approval makes the plan fail, not lose that edit.
- **Reviewed:** `/connect/plans` shows a signed-in person the exact steps and every manifest change. The proposer's intent is labelled as unchecked. Without this page, a person could only approve a hash the agent supplied.
- **Human:** approval needs human sign-in, so a stolen `admin` token cannot approve a plan.
- **One run per plan, several plans per token:** the power is in the approved plan, so the token can live until expiry and check its own results. A stolen `maintain` token can read one instance and propose. It can change nothing without a person.
- **All or nothing:** every store changes together, or none does. A journal finishes the file and blob moves after a crash.
- **Honest manifests:** a run fails if the new manifest would hide stored data or misdescribe it.
- **Recoverable:** a snapshot comes before each run. A person or an admin rolls back in place, and tokens keep working.
- **Still refused in a plan:** `COPY`, `EXPORT`, `ATTACH`, `INSTALL`, `LOAD`, `SET`, `PRAGMA`, `CALL` other than `CHECKPOINT`.
- **Remaining risk:** a person can approve a harmful plan they did not read closely. A large plan is hard to read, and only the snapshot helps then. Snapshots hold all data and are never deleted.

## 5a. A remote SQL engine (measured on Quack, DuckDB 2.0.0)

Quack is marked experimental upstream. A default server is open: a client read `/etc/hostname` from the server, and attached a new database on it. These controls come from `servers/utotepy/utotepy/quack_standin.py` and `servers/utotepy/utotepy/sql_remote.py`:

| Risk | Control | Remaining |
|---|---|---|
| Client SQL reads the server's disk | External access off and configuration locked on the server, after it starts listening | Engine bugs |
| Client SQL runs on the daemon | Every statement goes through `CONNECT` or `quack_query`, so the daemon only runs its own SQL | The daemon's client cannot be locked, because the lock also stops its HTTP |
| Client SQL stops the server | Authorization hook refuses text naming `quack_` | A text filter can be evaded. The harm stops at one instance |
| One instance reads another | One server per instance | One process per instance, and the daemon restarts it on demand |
| Writes through a `read` grant | The statement allowlist, then a read-only transaction. `ATTACH READ_ONLY` was measured to stop nothing | |
| SQL injection through parameters | Bound parameters do not cross Quack. Values are rendered as literals inside `EXECUTE` arguments only | A rendering bug. `literal()` is small and tested with hostile strings |

A real remote service changes this table. MotherDuck holds its own sandbox, and its token scope decides the isolation, so §5a must be measured again for it.

## 6. SQL lockdown (measured)

These measurements ran on DuckDB 1.5.6. The daemon now runs 2.0.0, and `spec/conformance/test_sql.py` and `spec/conformance/test_redteam.py` repeat each refusal against it on every run. Each request opens a new connection and holds a per-instance lock, so read-only and read-write connections cannot overlap. A grant without `write` gets a read-only connection, on top of the statement allowlist. Client SQL can still read `duckdb_settings()`, which shows server paths such as the data directory. I accepted this: it reveals paths and no data.

Setup order matters, because the lock is permanent and `allowed_directories` fails in connect-time config:

```python
con = duckdb.connect(path, read_only=is_read)
for s in (f"SET allowed_directories=['{scratch}']", "SET enable_external_access=false",
          "SET autoinstall_known_extensions=false", "SET autoload_known_extensions=false",
          "SET memory_limit='256MB'", "SET threads=2", "SET lock_configuration=true"):
    con.execute(s)
```

Measured after that setup:

- **Refused:** later `SET` of any kind, `INSTALL`, `LOAD`, reads of `/etc/hostname`, `COPY` outside the allowed directory, and `..` traversal.
- **`read_only=True` still wrote a parquet file** into the allowed directory. Read-only protects the database, not the disk.
- **Client SQL can read anything in the allowed directory.** It must be an empty scratch directory, never the namespace directory.
- `extract_statements` classifies `COPY`, `EXPORT`, `CREATE`, `VACUUM`, `DROP` and others, so an allowlist can work. `TRUNCATE` is `DELETE`, and `CHECKPOINT` is `CALL`.

## 7. Parquet and extensions

- **Results as parquet.** `POST /sql` takes `format:"parquet"`, and `GET /ns/{ns}/sql/tables/{name}.parquet` serves a table. The client sends a `SELECT`. The daemon confirms one `SELECT` and writes the file with the relation API, so client text never joins a `COPY` statement. Read rights already allow `export`, so this adds no new exposure.
- **Wasm in the browser.** DuckDB's docs list HTTP authentication headers as unsupported in Wasm. So the adapter fetches the parquet with its token and hands the bytes to Wasm. That means no range reads, which suits household sizes under a cap. Signed URLs would allow range reads, but they put a credential in a URL.
- **Extensions.** In the browser, extensions run in the client's Wasm sandbox and do not touch the store, so all of them are the client's choice. On the server, an extension is native code, so `INSTALL` and `LOAD` stay refused. A provider may preload an allowlist before the lock and list it in `/whoami`, excluding any with network access.

## 8. Field filters (crude)

`GET /ns/{ns}/docs/{col}?where={"status":"pending"}&bodies=1`

- Equality on top-level scalar fields, AND only, no index.
- **`where` with `since` returns `422`.** A filtered change feed never reports a document leaving the filter, so a claimed the task-request app thread would stay on other executors' lists forever. Clients poll the filtered list.
- `where` has no paging in v1. `has_more:true` tells the client to narrow its filter.

## 9. Blob serving

Every blob reply carries `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox` and `Cross-Origin-Resource-Policy: cross-origin`. A blob stays usable through the adapter's `fetch`.

## 10. Audit log

An append-only log per namespace holds time, principal, grant id, origin, operation, key and result. `admin` can read it. It records no bodies. A plan run also records its hash and approver.

## 11. Not in this model

Encryption at rest, end-to-end encryption, device-bound keys, per-prefix rights, a hosted provider's account system. Physical access to the store's machine defeats everything here.
