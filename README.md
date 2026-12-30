# utote

A shared document store for small apps. An app declares what it needs in a manifest. A person connects the app to a store they control. People, devices and agents each get their own grant, and each grant can be revoked. The developer hosts no server. Collections are sealed by default: the client encrypts, and the server stores what it cannot read.

The spec covers four stores: `kv`, `docs`, `blobs`, and the optional `sql`.

**Status: spec 0.1.0, not 1.0.0.** The reference server runs in tests on localhost. One relay serves one app in daily use. Do not keep the only copy of important data in a utote store yet.

## The parts

| Part | Folder | What it is |
|---|---|---|
| The spec | [`spec/`](spec/) | `CONTRACT.md`, `MANIFEST.md`, the version, and the conformance suite that proves a server |
| utotepy | [`servers/utotepy/`](servers/utotepy/) | The reference server, in Python, with DuckDB and the MCP server |
| utote.php | [`servers/utote.php/`](servers/utote.php/) | A relay for shared PHP hosting: documents only |
| utote-node | [`servers/utote-node/`](servers/utote-node/) | A planned server for Node.js. No code yet |
| utote.js | [`clients/utote.js/`](clients/utote.js/) | The reference client, for browsers and Node: the flagship |
| The extension | [`clients/extension/`](clients/extension/) | A browser extension that supplements utote.js |
| DuckDB | [`duckdb/`](duckdb/) | A planned DuckDB extension: attach a store and query it with SQL. No code yet |
| Tools | [`tools/`](tools/) | The mutant runners and the clean check |

Each part has a README and a ROADMAP. [`ROADMAP.md`](ROADMAP.md) holds only the work that crosses parts. `examples/` holds app manifests and a demo page. `e2e/` holds browser tests across parts.

## Start here

| You are | Read |
|---|---|
| A person who uses an app, or who owns the data | [docs/guides/users.md](docs/guides/users.md) |
| An agent or a person writing an app | [docs/guides/app-authors.md](docs/guides/app-authors.md) |
| An agent that works on data through MCP | [docs/guides/mcp.md](docs/guides/mcp.md) |
| A person who runs the daemon or changes this code | [docs/guides/developers.md](docs/guides/developers.md) |

## Reference

- [CONTRACT.md](spec/CONTRACT.md): every route and rule. Where another document differs, the contract wins.
- [MANIFEST.md](spec/MANIFEST.md): the manifest format and the file layout of an export.
- [docs/guides/security-model.md](docs/guides/security-model.md): the threats and the controls.
- [docs/guides/use-cases.md](docs/guides/use-cases.md): six apps that test the contract.

## Thirty seconds

    uv sync --extra mcp
    DS_ROOT_TOKEN=change-me DS_ROOT_NS=home DS_DATA_DIR=./data .venv/bin/python -m utotepy &
    sleep 5
    curl -s localhost:8787/ns/home/notes/mine/init -H 'Authorization: Bearer change-me' \
      -d '{"app":"notes","schema":1,"needs":{"docs":{"notes":{"key":"notes/{id}", "sealed": false}}}}'
    curl -s -X PUT localhost:8787/ns/home/notes/mine/docs/notes/notes/first -H 'Authorization: Bearer change-me' \
      -H 'If-Version: 0' -d '{"text":"hello"}'

The last reply is `{"key":"notes/first","version":1,...}`.

## Releasing utotepy

1. Bump `version` in `pyproject.toml` and merge it to `main` of the private repo.
2. Run `tools/export_public.sh` and push the export to the public repo.
3. On the public repo, push the tag `utotepy-vX.Y.Z`. X.Y.Z must equal the `pyproject.toml` version.
4. `.github/workflows/publish-pypi.yml` builds the wheel and publishes it with PyPI trusted publishing. It does not run in the private repo.

One-time setup: register the trusted publisher on pypi.org (repo `teaguesterling/utote`, workflow `publish-pypi.yml`, environment `pypi`).
