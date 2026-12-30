# Running and changing the daemon

This guide is for a person who runs the store (an operator) or changes this code. `CONTRACT.md` defines the behaviour. Where this guide differs from it, the contract wins.

## Install and start

You need [`uv`](https://docs.astral.sh/uv/) and Python 3.12 or later, and network access for the install. `uv sync` creates `.venv` in the repo root, and every command here uses it.

    uv sync --extra mcp
    DS_ROOT_TOKEN=change-me DS_ROOT_NS=home DS_DATA_DIR=./data \
      DS_HUMAN_ADMINS='you@example.com=home' .venv/bin/python -m utotepy

The daemon runs in the foreground, prints nothing, and listens on `127.0.0.1:8787`. It always binds to localhost. It can take several seconds before it answers, and a check before that gets "connection refused". Stop it with Ctrl-C, or `kill` if it runs in the background. In a second terminal, check it:

    curl -s localhost:8787/whoami -H 'Authorization: Bearer change-me'

`{"principal":{"kind":"device","name":"root"},...}` means it works. `{"error":"unauthenticated",...}` means the token is wrong, or `DS_ROOT_TOKEN` was not set. The daemon does not warn about a variable it does not know, so a misspelled name has no effect and gives no message.

## Configuration

Set these as environment variables.

| Variable | Default | Meaning |
|---|---|---|
| `DS_PORT` | `8787` | The port on `127.0.0.1` |
| `DS_DATA_DIR` | `./data` | Where the data goes. It is created at start. |
| `DS_ROOT_TOKEN` | none | A token with `admin`. **Without it, no token exists, and nothing can create the first grant.** |
| `DS_ROOT_NS` | empty, which means everything | The node the root token covers, such as `home` |
| `DS_HOSTS` | `localhost,127.0.0.1` | The host names the daemon answers for, without ports. Any other `Host` returns `403 bad_host`. Setting this replaces the default, so include `localhost` if local clients use it. |
| `DS_PUBLIC_HOST` | the request's `Host` | The host, with a port if it has one, written into connection strings and invite links |
| `DS_HUMAN_HEADER` | `Tailscale-User-Login` | The header that names a person. Only your proxy may set it. |
| `DS_HUMAN_SECRET` | none | A long random value that a login proxy sends as `X-DS-Proxy-Secret`. The daemon then ignores the name without it. **The daemon will not start without this** if `DS_HUMAN_ADMINS` is set and the header is not the default, or if `DS_HOSTS` or `DS_PUBLIC_HOST` names anything other than localhost, `127.0.0.1` or a `.ts.net` name. |
| `DS_HUMAN_ADMINS` | empty | Comma-separated `login=node` pairs, such as `you@example.com=home,sam@example.com=home/supper-club/household`. These people can use the connect page and approve plans. An entry with no `=`, such as `you@example.com:home`, is ignored with no message. |
| `DS_SQL_ENGINE` | `duckdb` | `quack` routes SQL to a remote DuckDB server. See below. |
| `DS_MAX_BODY` | 1 GiB | The largest request body, in bytes |
| `DS_TENANT_MAX_MB` | unset, which means no limit | The most one namespace may hold, in MiB. A number of 0 or more. Unset, empty or `0` turns the limit off. Any other value stops the daemon at start. See below. |

Restart the daemon to apply a change. To rotate the root token, change `DS_ROOT_TOKEN` and restart. The old value then returns `401`.

### Limit what one namespace holds

Set `DS_TENANT_MAX_MB` to cap each namespace on this daemon at the same size. The daemon counts the stored bytes of live documents, `kv` values, blob files and the SQL file. A sealed document counts as stored, which is ciphertext.

The limit is soft. A document, `kv` or blob write, or an `import`, returns `413 tenant_limit` when it would pass the limit. A SQL write or a plan run returns it when the namespace is already at the limit. A read, an `export` and a `SELECT` still work. `EXPLAIN` counts as a SQL write, so it is refused at the limit. `init`, `migrate` and a plan `rollback` are not judged.

A delete always works, so a person can make room. This includes a SQL `DELETE` and `DROP`. A write that replaces data counts its whole body, so a smaller replacement can be refused at the limit. Delete first, then write.

A SQL delete may not free room. We measured this on DuckDB 2.0.0. A table of 2,000,000 rows made a file of 69,218,304 bytes. After `DROP TABLE` and `CHECKPOINT`, the file stayed 69,218,304 bytes. After `DELETE FROM` and `CHECKPOINT`, it stayed 69,218,304 bytes. After a `DELETE` of half the rows and `CHECKPOINT`, it grew to 103,034,880 bytes. So a SQL file that is over the limit stays over it. Raise the limit, or copy the data out.

`GET /ns/{ns}/inspect` shows `usage.bytes` and `usage.limit_bytes`. With no limit set, `limit_bytes` is null and writes do no counting. With a limit set, each write counts usage. The count walks the blob files, so its cost grows with the number of blobs. If you lower the limit under a full namespace, the namespace can still be read and trimmed.

## Serve it to people

The daemon listens only on localhost, because anyone who reaches it directly could forge the sign-in header. A proxy adds TLS and identity.

    tailscale serve --bg --https=443 http://127.0.0.1:8787

Then set `DS_HOSTS` and `DS_PUBLIC_HOST` to the machine's tailnet name, and list your people in `DS_HUMAN_ADMINS` by their tailnet login.

**No test has run this step.** The tests send the header themselves. Before you rely on it, confirm from a phone that `/connect/plans` shows your plans, and confirm that a request from outside the tailnet does not arrive.

### With a login proxy, and no Tailscale

Use this when your people are not on a tailnet. A login service, such as oauth2-proxy or Cloudflare Access, decides who a person is. [`examples/proxy/Caddyfile`](../../examples/proxy/Caddyfile) passes the name to the daemon.

1. Pick a long random value, such as the output of `openssl rand -hex 32`. Set it as `DS_HUMAN_SECRET` for both the daemon and Caddy.
2. Set `DS_HUMAN_HEADER` for both, to the header your login service answers with, such as `X-Forwarded-Email`.
3. Set `DS_HOSTS` and `DS_PUBLIC_HOST` to the store's public name. List your people in `DS_HUMAN_ADMINS` by the name the login service gives.
4. For Caddy, also set `STORE_SITE`, `DS_UPSTREAM` and `LOGIN_SERVICE`. The file's header explains each one.

If you use another proxy, keep the same rules. `servers/utotepy/daemontests/test_proxy.py` measures each of them against Caddy, with a stand-in login service:

| Rule | If it is wrong |
|---|---|
| Remove `X-DS-Proxy-Secret` and the name header from every request | A client can name any person |
| Add the secret only after the login service agrees, and only on these routes: `/connect` with no `invite` value, `/connect/plans`, `/connect/approve`, and `/ns/*/*/*/plans` and below with no `Authorization` header | A client can name any person |
| Do not ask for a login on `/connect?invite=`, `/invites/*/redeem`, `/connect/redeem`, any request with a token, or a preflight | An invited person, an app or an agent cannot get in |

**Limits.** A person who approves things must still be listed by hand in `DS_HUMAN_ADMINS`, so this suits a small pilot and not open sign-up. No test has run a real login service, or this file on a public address with TLS. A person with an invite signs in nowhere, because the invite admits them.

To try sign-in with no proxy, send the header yourself, on localhost only:

    curl -s localhost:8787/connect/plans -H 'Tailscale-User-Login: you@example.com'

## First grants

Keep the root token on the server. Give each person their own admin grant, and create narrow grants for everything else.

    curl -s localhost:8787/grants -H 'Authorization: Bearer change-me' -d '{
      "ns": "home",
      "principal": {"kind": "human", "name": "you"},
      "rights": ["admin"]
    }'

The token in the reply appears only once. A grant's `ns` can be `home`, `home/app` or `home/app/instance`, and it covers everything below that node. With no `useKeys`, `clients/utote.js/adapter.js` sends a write only if the manifest names the collection with `"sealed": false`. A `collections` or `insert` grant cannot read the manifest, so its page must name its collections in `useKeys`.

"Provider" means the first part of a namespace, such as `home`. It is not a setting: `DS_ROOT_NS` and `DS_HUMAN_ADMINS` name it, and `DS_PROVIDER` is only for the test suite. `principal.kind` is `human`, `device` or `agent`. An `agent` cannot hold `admin`. A `maintain` grant must name one whole instance and lasts 7 days at most. `human` grants bind to the first site that uses them. `device` and `agent` grants refuse every browser site, unless you set `origins`.

## Where the data is

| Path under `DS_DATA_DIR` | Holds |
|---|---|
| `store.duckdb` and its `.wal` | Documents, `kv`, grants, plans and the audit log |
| Other files and folders | Blobs, SQL files per instance, plan snapshots |

To back up one instance, use `GET /ns/{ns}/export`. It holds data and no grants. To back up the whole store, stop the daemon and copy `DS_DATA_DIR`. Nothing deletes plan snapshots, so watch the disk.

## When something is wrong

| Symptom | Cause | Fix |
|---|---|---|
| `403 bad_host` | The `Host` is not in `DS_HOSTS` | Add the name, without the port |
| Every token returns `401` | `DS_ROOT_TOKEN` is unset or misspelled, or `DS_DATA_DIR` is a different folder | Check the environment. Check the spelling of each variable. |
| The connect page says "Sign in" | The sign-in header did not arrive | Check the proxy, and check `DS_HUMAN_HEADER` |
| `403 forbidden`, "does not administer" | The login has no matching pair in `DS_HUMAN_ADMINS`, the pair is malformed, or its node does not cover the namespace | Write `login=node`, with an `=`, and restart |
| A connection string names the wrong host, or a page says `host_changed` | `DS_PUBLIC_HOST` is wrong or unset, or the person used another name of the store | Set it to the address that clients use, and connect to that address |
| An invite link starts with `https://` on a local test | The host is not `localhost` or `127.0.0.1` | Use one of those names to test on one machine |
| `Address already in use` at start | Another process has the port | Set `DS_PORT` |
| `503 engine_unavailable` | The remote SQL server for that instance is down | See the daemon's log, and try again |

## Known defects

- An MCP agent has no tool that reads the applied manifest, and the store does not keep `files`. A `maintain` agent needs the app's manifest source to write a plan.

## The code

| Path | What it is |
|---|---|
| `servers/utotepy/utotepy/app.py` | Every HTTP route, including documents, sign-in, origin checks and the connect and review pages |
| `servers/utotepy/utotepy/engine.py` | Namespaces, documents, `kv`, blobs, grants, plans, rollback and the audit log |
| `servers/utotepy/utotepy/sql.py` | The SQL capability on a local DuckDB file per instance |
| `servers/utotepy/utotepy/sql_remote.py`, `servers/utotepy/utotepy/quack_standin.py` | The same capability on a remote server over Quack |
| `servers/utotepy/utotepy/mcp_server.py` | The MCP server. It is a client over HTTP, and it imports nothing else from the daemon. |
| `clients/utote.js/adapter.js` | The JavaScript client. It is one file with no dependencies. |
| `clients/extension/` | The Chromium extension |
| `spec/conformance/` | The conformance suite. It uses only HTTP. |
| `e2e/` | Real browsers |
| `servers/utotepy/mcptests/` | The MCP server through a real client |

## Run the tests

Run all commands from the repo root. `spec/conformance/README.md` has the details.

| Command | Proves |
|---|---|
| `spec/conformance/run_conformance.sh` | The contract, against a fresh daemon that the script starts on port 18787. A full run takes minutes. Extra arguments go to pytest. To run one file, use `TARGET=spec/conformance/test_kv.py tests/run_conformance.sh`. |
| `TARGET=servers/utotepy/mcptests spec/conformance/run_conformance.sh` | The MCP server |
| `DS_SQL_ENGINE=quack spec/conformance/run_conformance.sh` | The contract on the second SQL engine. The script's daemon inherits the variable. |
| `clients/utote.js/test/run_adapter.sh` | The adapter, under Node |
| `.venv/bin/python -m pytest e2e` | Real browsers. First run `.venv/bin/python -m playwright install chromium firefox webkit`. |
| `spec/conformance/check_gate.sh` | The suite fails on a server that does nothing |
| `tools/mutants/mutants.py` | Each promise has a test. It breaks the daemon one way at a time. |
| `spec/conformance/durability.py` | `kill -9` keeps acknowledged writes |
| `.venv/bin/python -m pytest daemontests` | The daemon's own promises, including sign-in. Needs `caddy` on the path, and fails without it. |
| `tools/mutants/daemon_mutants.py` | Each of those promises has a test |

Read the count of tests that passed, not only the exit status. A suite that skipped everything also exits 0.

## Rules for changing this code

- The contract changes first. A behaviour with no line in `CONTRACT.md` and no test is an accident.
- A contract change needs one of these: two unrelated apps hit the same need, or a defect loses data or leaks access.
- Change the implementation or the tests, not both at once. A new behaviour gets a test that fails before the change.
- A new promise gets a mutant in `tools/mutants/mutants.py`. If the mutant survives, no test protects the promise.
- Every refusal is `{error, message, hint}`. The `hint` says what to change.
- `MANIFEST.md` §2 still describes some older upgrade steps. The contract wins.

## Build another provider

A provider is anything that passes the suite. Nothing in it reads this daemon's code. It can be a remote server, a hosted service, an in-browser app or an extension session. Providers do not sync yet. The sealed format already carries what sync will need, and `docs/sealed-contract-draft.md` section 10 holds the plan.

    DS_BASE_URL=https://your.provider DS_ROOT_TOKEN=... DS_PROVIDER=conf .venv/bin/python -m pytest spec/conformance/

`kv`, `docs` and `blobs` are required, and `sql` is optional. To add a SQL engine to this daemon, match the methods that `servers/utotepy/utotepy/sql_remote.py` has, then run the suite with your engine.

MotherDuck is the intended engine. It does not yet load on DuckDB 2.0, so Quack stands in. Quack proves the seam, and it does not prove MotherDuck. Its limits are in `CONTRACT.md` §5.

## Install the extension

1. Open `chrome://extensions`.
2. Turn on **Developer mode**.
3. Choose **Load unpacked**, and select the `clients/extension/` folder.

It is tested only in Chromium through Playwright.
