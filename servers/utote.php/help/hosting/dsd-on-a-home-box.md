# dsd on a home computer

**Status: draft, 2026-11-08.** `dsd` is the reference server in the datastore repo. It is **not deployed** anywhere yet. Its tests run on localhost. Nothing has run behind real `tailscale serve`, on an iPhone, or over https (datastore `README.md`).

`dsd` is a full server: it offers `docs`, `kv`, `blobs` and `sql`, plans, `export` and `import`, and the connect pages. It is written in Python, with FastAPI and DuckDB. Its source is the datastore repo's `main` branch. `docs/developers.md` there is the full guide, and it wins where this page differs.

## Requirements

- Python 3.12 or later, and [`uv`](https://docs.astral.sh/uv/).
- Network access for the install.
- A computer that stays on.
- A proxy in front for TLS: `tailscale serve`, or Caddy with a login service.

## Run it

    uv sync --extra mcp
    DS_ROOT_TOKEN=ds_EXAMPLE_ROOT DS_ROOT_NS=home DS_DATA_DIR=./data \
      DS_HUMAN_ADMINS='you@example.com=home' .venv/bin/python -m dsd

- It runs in the foreground and prints nothing.
- **It always listens on `127.0.0.1`**, port `8787` by default (`dsd/__main__.py`). A proxy must add TLS.
- It can take several seconds before it answers. A check before that gets "connection refused".

Check it from a second terminal:

    curl -s localhost:8787/whoami -H 'Authorization: Bearer ds_EXAMPLE_ROOT'

A reply that starts `{"principal":{"kind":"device","name":"root"}` means it works.

The root token is a secret, and the example above puts it on a command line. On a real install, set it in a service file or an environment file with mode `0600`, not in your shell history (inferred advice).

## Environment variables

Read from `dsd/app.py` (`Config`) and `dsd/__main__.py` on `main`:

| Variable | Default | Meaning |
|---|---|---|
| `DS_PORT` | `8787` | The port on `127.0.0.1` |
| `DS_DATA_DIR` | `./data` | Where the data goes. It is made at start. |
| `DS_ROOT_TOKEN` | none | A token with `admin`. Without it, nothing can make the first grant. |
| `DS_ROOT_NS` | empty, which means everything | The node that the root token covers, such as `home` |
| `DS_HOSTS` | `localhost,127.0.0.1` | The host names the daemon answers for, with no port. Any other `Host` gets `403 bad_host`. A value replaces the default. |
| `DS_PUBLIC_HOST` | the request's `Host` | `host[:port]` for connection strings and invite links |
| `DS_HUMAN_HEADER` | `Tailscale-User-Login` | The header that names a person. Only your proxy may set it. |
| `DS_HUMAN_SECRET` | none | A long random value that a login proxy sends as `X-DS-Proxy-Secret` |
| `DS_HUMAN_ADMINS` | empty | `login=node` pairs, separated by commas. These people can use the connect page and approve plans. |
| `DS_SQL_ENGINE` | `duckdb` | `quack` sends SQL to a remote DuckDB server |
| `DS_MAX_BODY` | 1 GiB | The largest request body, in bytes |
| `DS_TENANT_MAX_MB` | unset, which means no limit | The most one namespace may hold, in MiB |

- The daemon does not warn about a name it does not know. A misspelled variable has no effect and gives no message.
- An entry in `DS_HUMAN_ADMINS` with no `=` is ignored with no message.
- Restart the daemon to apply a change.

**The daemon refuses to start** without `DS_HUMAN_SECRET` in two cases (`could_be_forged` in `dsd/app.py`):

- `DS_HUMAN_HEADER` is not the default.
- `DS_HOSTS` or `DS_PUBLIC_HOST` names a host other than `localhost`, `127.0.0.1` or a `.ts.net` name.

So a public host name behind Caddy always needs the secret.

## TLS in front

### With `tailscale serve`

    tailscale serve --bg --https=443 http://127.0.0.1:8787

Then set `DS_HOSTS` and `DS_PUBLIC_HOST` to the machine's tailnet name. List your people in `DS_HUMAN_ADMINS` by their tailnet login.

**No test has run this step** (`docs/developers.md`). Before you rely on it, check two things from a phone. `/connect/plans` must show your plans. A request from outside the tailnet must not arrive.

A device outside the tailnet cannot reach this server. the planner app on a phone away from home then cannot sync (inferred from how a tailnet works).

### With Caddy and a login service

Use this when your people are not on a tailnet. `examples/proxy/Caddyfile` in the datastore repo passes a login service's answer to the daemon.

1. Make a long random value, such as the output of `openssl rand -hex 32`. Set it as `DS_HUMAN_SECRET` for both the daemon and Caddy. Keep it out of the Caddyfile itself. Put it in the environment of each service.
2. Set `DS_HUMAN_HEADER` for both, to the header that your login service sends, such as `X-Forwarded-Email`.
3. Set `DS_HOSTS` and `DS_PUBLIC_HOST` to the server's public name. List your people in `DS_HUMAN_ADMINS`.
4. For Caddy, also set `STORE_SITE`, `DS_UPSTREAM` and `LOGIN_SERVICE`. The Caddyfile's header explains each.

The proxy rules, which `daemontests/test_proxy.py` measures against Caddy with a stand-in login service:

| Rule | If it is wrong |
|---|---|
| Remove `X-DS-Proxy-Secret` and the name header from every incoming request | A client can name any person |
| Add the secret only after the login service agrees, and only on the sign-in routes | A client can name any person |
| Ask for no login on invite routes, `/connect/redeem`, requests with a token, or preflights | An invited device or an app cannot get in |

No test has run a real login service, or this Caddyfile on a public address with TLS (`docs/developers.md`).

## First grants

Keep the root token on the server. Give each person an `admin` grant of their own, and make narrow grants for everything else. `docs/developers.md` ("First grants") and `docs/users.md` (owner tasks) have the commands.

To invite a the planner app device, an admin calls `POST /invites` with `return` set to the app's address. The link opens the daemon's invite page, then the app (`docs/users.md`).

## Back up

| Kind | How | Holds |
|---|---|---|
| One namespace | `GET /ns/{ns}/export`, with a `read` token | A tar of the data. It keeps document versions. It holds **no grants**. |
| The whole server | Stop the daemon. Copy `DS_DATA_DIR`. Start it again. | Everything: documents, `kv`, grants, plans, the audit log, blobs, SQL files and plan snapshots |

- Under `DS_DATA_DIR`, `store.duckdb` and its `.wal` hold documents, `kv`, grants, plans and the audit log. Other files hold blobs, SQL files and plan snapshots.
- Nothing deletes plan snapshots. Watch the disk.
- To check an export, `tar tf backup.tar` must list `.manifest.json`, and files for what the app stores. Only a test restore proves that a restore works.
- A restore goes into a **new** namespace, with `POST /ns/{ns}/import`. Into a namespace that has data, it returns `409 not_empty`.
- After a restore from an export, invite the devices again, because an export holds no grants.

A copy of `DS_DATA_DIR` holds the grant table. Tokens are hashed at rest (`docs/security-model.md` §4). Plain documents are readable in the copy. Keep it as private as the server.

## Upgrade

1. Stop the daemon.
2. Copy `DS_DATA_DIR`. This is your way back.
3. Update the datastore checkout, and run `uv sync --extra mcp`.
4. Start the daemon.

**The daemon schema.** `dsd/engine.py` keeps a version for the shape of its own data directory, `LATEST_DAEMON_SCHEMA`. It is 4 on `main`.

- At start, a newer release runs each upgrade step in order, in one transaction, then records the new version.
- A release that finds a **newer** version than its own refuses to start: "this data directory is at daemon schema N, newer than this release (M). Upgrade the daemon."
- So you cannot go back to an older release on the same directory. To go back, restore the copy from step 2 (inferred from `upgrade_daemon`).

Each step exists so that an older release does not open a directory it would misread. One example is `add_key_binding`: a release from before key binding would accept `Bearer` for a bound grant (docstrings in `dsd/engine.py`).

## Test it

`tests/run_conformance.sh` in the datastore repo starts a fresh daemon on port 18787 and runs the contract suite against it. A full run takes minutes. Read the count of passed tests, not only the exit status (`docs/developers.md`).

## When something is wrong

| You see | Cause | Fix |
|---|---|---|
| `403 bad_host` | The `Host` is not in `DS_HOSTS` | Add the name, with no port |
| Every token gets `401` | `DS_ROOT_TOKEN` is unset or misspelled, or `DS_DATA_DIR` is another folder | Check each variable's spelling |
| The connect page says "Sign in" | The sign-in header did not arrive | Check the proxy and `DS_HUMAN_HEADER` |
| A connection string names the wrong host | `DS_PUBLIC_HOST` is wrong or unset | Set it to the address that devices use |
| `Address already in use` | Another program has the port | Set `DS_PORT` |

Source: `docs/developers.md`, "When something is wrong".
