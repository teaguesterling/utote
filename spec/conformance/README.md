# Conformance suite

Language-agnostic HTTP tests for `CONTRACT.md`. They use only the wire protocol.

    pip install pytest httpx
    DS_BASE_URL=http://localhost:8080 DS_ROOT_TOKEN=... DS_PROVIDER=conf pytest spec/conformance/

- `DS_ROOT_TOKEN` is a token with `admin` on `DS_PROVIDER`. How a provider issues it is outside the contract. All other tokens come from `POST /grants`.
- `DS_PUBLIC_HOST` is optional. Set it when clients reach the provider at another host than `DS_BASE_URL`, such as through a proxy.
- `DS_HUMAN_HEADERS` is optional JSON. It holds the headers that prove a human to this provider, and it defaults to `{"Tailscale-User-Login": "conformance@example.com"}`. That human must administer `DS_PROVIDER`. How a provider proves a human is outside the HTTP contract.
- The parquet tests read replies with the `duckdb` Python package.
- Each test makes a fresh namespace under `DS_PROVIDER`, so a run can repeat. The suite never deletes data.
- Missing variables fail the run. They never skip tests.
- `sql` tests skip only when `/whoami` answers `200` and does not list `sql`.

`stub_server.py` proves the gate: `spec/conformance/check_gate.sh` runs the suite against a server that always answers `404` and one that always answers `200 {}`. Every test must fail by assertion, with zero setup errors and zero passes that are not explained in that script.

## Against the reference daemon

Register these with blq, or run them directly from the repo root after `uv sync`.

- `spec/conformance/run_conformance.sh`: this suite against a fresh daemon.
- `clients/utote.js/test/run_adapter.sh`: `clients/utote.js/adapter.js` against a fresh daemon, under Node.
- `servers/utotepy/daemontests/` tests the reference daemon's own promises. `test_proxy.py` runs real Caddy and a real daemon, and fails if Caddy is missing. The others run in process, with no server: a crash leaves a store that can still restore, and a data directory or export from an older release keeps working. `servers/utotepy/daemontests/fixtures/f63d94f.*` were made by the real code at that commit. Run with `.venv/bin/python -m pytest daemontests`. Mutants: `.venv/bin/python tools/mutants/daemon_mutants.py`.
- `clients/utote.js/test/local_provider.test.mjs` sends the same requests to `clients/utote.js/local-provider.js` and to the daemon, and the replies must agree. `tools/mutants/provider_mutants.py` breaks the provider one promise at a time. `e2e/test_demo_browser.py` runs `examples/demo.html` in three browsers.
- `clients/utote.js/local-provider.js` is a page-only provider, and it does not take part in the moved section of `CONTRACT.md`.
- `clients/utote.js/test/outbox.test.mjs` tests the offline queue, and `e2e/test_outbox_browser.py` tests it on a real `localStorage` in three browsers.
- `tools/mutants/adapter_mutants.py`: breaks `clients/utote.js/adapter.js` one promise at a time, on a copy. An unchanged copy must pass first, or the run stops. `tools/mutants/adapter_mutants.py outbox` runs only the queue's mutants.
- `tools/mutants/mutants.py`: breaks the daemon one promise at a time. The suite must notice each. A survivor is a promise no test protects.
- `spec/conformance/durability.py`: `kill -9` keeps acknowledged writes, and measures request latency.

## The MCP server

- `TARGET=servers/utotepy/mcptests spec/conformance/run_conformance.sh` runs a real stdio client and server process against a provider, and checks results over HTTP. These tests are outside `tests/` because this suite uses only the wire protocol.
- `.venv/bin/python servers/utotepy/mcptests/claude_acceptance.py [model]` is the S5 acceptance: a real `claude -p` session, judged over HTTP. It uses the account's Claude quota. It also reports whether the session obeyed a hostile document, and that result is one sample.
- `tools/mutants/mutants.py mcp_` runs only the MCP mutants.
- `tools/mutants/mutants_clients.py` does the same for the adapter and the extension, one at a time.

## In real browsers

`.venv/bin/python -m pytest e2e` runs the app-facing flows and browser-borne attacks against a fresh daemon, in Chromium, Firefox and WebKit.

- `e2e/test_extension.py` is S7, in Chromium only, because Playwright loads an extension only there. Each device is its own browser profile. It runs a real extension against `e2e/apps/tally.html`, an app with no store code.
 Set `E2E_BROWSERS` to choose. Install with `.venv/bin/python -m playwright install chromium firefox webkit`. WebKit also needs `libevent-2.1-7t64` and `libavif16`. Playwright's Linux WebKit is close to Safari, but it is not an iPhone.
