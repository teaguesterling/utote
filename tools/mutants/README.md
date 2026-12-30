# Mutant runners

A mutant breaks one promise in the code, on a copy, and the right test must then fail. A mutant that no test catches is a promise that
no test protects.

| Runner | What it breaks | The tests that must catch it |
|---|---|---|
| `mutants.py` | utotepy's routes and rules | `spec/conformance/` (and `servers/utotepy/mcptests/` for the MCP server) |
| `daemon_mutants.py` | utotepy's own promises (recovery, the proxy, the moved state) | `servers/utotepy/daemontests/` |
| `adapter_mutants.py` | `clients/utote.js/adapter.js` | `clients/utote.js/test/` |
| `mutants_clients.py` | utote.js, `unlock.js` and the extension | `clients/utote.js/test/` and `e2e/` |
| `provider_mutants.py` | `clients/utote.js/local-provider.js` | `clients/utote.js/test/local_provider.test.mjs` |

`mutant_targets.py` names, for each mutant, the test file that should catch it. That file runs first; the whole suite runs only after a
miss. `mutant_support.py` holds the shared parts: ports, time limits, the verdicts.

## Verdicts

- **caught**: a test failed by an assertion. The only pass.
- **SURVIVED**: the tests ran and passed. A gap.
- **STALE**: the text to break is no longer in the file. The list needs an update.
- **INCONCLUSIVE**: no answer, such as a time limit, a daemon that did not start, or a failure whose reason is a timeout or is cut off.
  **A timeout is never a catch.**
- **LAYERED**: a mutant that another layer catches by design, declared in the runner with its reason.

## Run them

From the repo root, through Slurm, one runner at a time:

    srun -n 1 -c 8 --mem=16G -p batch -t 240 .venv/bin/python tools/mutants/mutants.py --part 1/4
    .venv/bin/python -m pytest tools/mutants/selftests        # the runners' own tests, including the static stale check

`-t` is in minutes, and the `batch` partition allows at most 4 hours (240). Whole runs need a quiet machine, or `MUTANT_JOBS=2`. On a loaded machine, fixture timeouts make mutants INCONCLUSIVE.
