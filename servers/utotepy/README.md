# utotepy

The reference utote server, in Python. It conforms to utote spec **0.1.0** (`spec/VERSION`) and passes the whole conformance suite.

It offers every capability in the spec: `docs`, `kv`, `blobs` and the optional `sql` (DuckDB), plus plans, grants, the connect and
OAuth 2.1 routes, and the MCP server.

## Run it

From the repo root, after `uv sync`:

    DS_ROOT_TOKEN=change-me DS_ROOT_NS=home DS_DATA_DIR=./data .venv/bin/python -m utotepy

It listens on `127.0.0.1` only (`DS_PORT`, default 8787). A proxy in front of it adds TLS and the sign-in header.
`docs/guides/developers.md` lists every setting.

The MCP server gives one agent the routes its grant allows:

    DS_CONNECTION='ds://<token>@<host>/<provider>/<app>/<instance>' .venv/bin/python -m utotepy.mcp_server

`python -m dsd` and `python -m dsd.mcp_server` still work, for one spec minor version after 0.1.0. They run the same code.

## Test it

| What | Command |
|---|---|
| The spec, against this server | `bash spec/conformance/run_conformance.sh` |
| This server's own promises | `.venv/bin/python -m pytest servers/utotepy/daemontests` |
| The MCP server | `TARGET=servers/utotepy/mcptests bash spec/conformance/run_conformance.sh` |

## Layout

- `utotepy/`: the package (`app.py` routes, `engine.py` storage and rules, `sql.py` DuckDB, `oauth.py`, `dpop.py`, `mcp_server.py`).
- `dsd/`: the old name, a shim.
- `daemontests/`, `mcptests/`: tests that only this server can pass.
