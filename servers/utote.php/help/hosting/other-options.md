# Other ways to host

**Status: proposed, not built.** Nothing on this page exists yet. Each section says what the option would take, and what it would cost. Nobody has decided to build any of them.

The goal: a person who is not an expert can run a server for an app such as the planner app. Each option must speak the contract subset in [what-a-server-must-speak.md](what-a-server-must-speak.md), and should pass the conformance suite.

## A container image of `dsd`

**Proposed, not built.**

What it would take:

- An image with Python 3.12, `uv`, and the datastore repo's `dsd/`.
- A compose file with two services: `dsd`, and Caddy for TLS.
- A volume for `DS_DATA_DIR`, so the data outlives the container.
- The secrets (`DS_ROOT_TOKEN`, `DS_HUMAN_SECRET`) from an environment file with mode `0600`, or from compose secrets. Never in the image, and never in the compose file.

Trade-offs:

| For | Against |
|---|---|
| One command to start. The Python version and the packages are fixed in the image. | The person still needs a computer that stays on, a host name and a login service. |
| The upgrade is a new image tag. A rollback is the old tag plus the copy of the data directory. | A newer image migrates the data directory, and an older image then refuses it. So each upgrade needs a copy of the volume first. |
| The Caddy rules that `daemontests/test_proxy.py` measures can ship inside the image. | `dsd` always listens on `127.0.0.1` (`dsd/__main__.py`). Caddy must share the container's network namespace, as a pod or `network_mode: service:…`. A normal compose network cannot reach it (inferred from the code). |

Notes:

- `run-local.sh` in the utote repo already uses a podman pod for the same reason (inferred: its PHP server and MariaDB share `127.0.0.1`).
- `DS_HUMAN_SECRET` is needed on any public host name, or the daemon refuses to start (`could_be_forged` in `dsd/app.py`).

## A Node server

**Proposed, not built.**

What it would take:

- A second implementation of the contract subset, in JavaScript.
- DPoP checks: ES256 signatures, the RFC 7638 thumbprint, and a replay cache of `jti` values for 600 seconds.
- Storage with a transaction for each write, so the version check and the write have no other writer between them.
- A conformance run, with the result published as a count of passed, failed and skipped tests.

Trade-offs:

| For | Against |
|---|---|
| Many hosts run Node and not Python. | It is a third implementation to keep in step with the contract. Each contract change then lands three times. |
| The adapter is already JavaScript. `examples/local-provider.js` is a page-only server in JavaScript, and a test checks that its replies agree with the daemon's (`tests/README.md`). It could be a starting point (inferred). | `local-provider.js` keeps its data in the page's IndexedDB. A Node server needs other storage, and that choice is open. |
| Node's `crypto` module can verify ES256 (inferred). | No measurement exists of its cost or of its fit. |

## A Cloudflare Worker

**Proposed, not built.**

What it would take:

- A Worker that answers the contract routes.
- Storage that gives each write a strict version, and exactly one winner when two writes send the same `If-Version` (§2).
- A replay cache for DPoP `jti` values.
- A conformance run.

**Storage is the hard part.**

| Store | Fits? | Why |
|---|---|---|
| Workers KV | **No** | KV is eventually consistent (the brief for these pages). Two writes can both read version 3, and both succeed. The contract needs exactly one success and one `409 conflict`. The change feed could also skip or repeat a change. |
| Durable Objects | Possible | One object for each namespace would serialize its writes, as the PHP relay does with a row lock (inferred). |
| D1 | **Needs The owner's ruling. Not recommended here.** | D1 is SQLite-based (the brief for these pages). the owner ruled out SQLite for the daemon's own storage: "DuckDB stays, no SQLite" (design, decision 1). The same decision says that ruling was about the daemon. Whether it also covers a Worker is open. |

Trade-offs:

| For | Against |
|---|---|
| No server to look after. TLS and the host name come with the platform. | The household's data sits with a third party. The relay's trust rules still apply: seal what matters, and keep `allow_plain` off where you can. |
| A free plan may cover a household's use (inferred, not checked). | Durable Objects tie the code to one vendor. A move away needs an export, and a relay has no export route yet. |
| | A Worker has request time limits (inferred, not checked). A large `list` with bodies may need paging tuned to them. |

## How to choose later

A decision would need, for each option:

1. A conformance result against the relay subset of the suite.
2. A measured install by a person who has not seen the code, as the `doctests/` agents do for the datastore guides.
3. A backup and a restore that someone has run.

These numbers do not exist yet for any option on this page.
