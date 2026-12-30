# utotepy roadmap

- **Drop the `dsd` shim** one spec minor version after 0.1.0. Callers outside this repo (scripts, Slurm commands, notes) move to
  `python -m utotepy` first.
- **Whole mutant runs on a quiet machine.** `tools/mutants/mutants.py` and `daemon_mutants.py` pass today only as a union of reruns under
  load. One clean whole run at `MUTANT_JOBS=2` comes before any tag.
- **Blob range requests**, when the spec adds them.
- **Feature parity with utote.php** (an operator's request: bring utotepy to parity with utote.php, and
  use PostgreSQL instead of the PHP store). Measured gaps on main e98576c:
  - **The relay profile.** utotepy answers `profile: "full"` (app.py:993) and has no `account` and no `allow_plain` (0 matches in
    `utotepy/`). utote.php has both, set per account (CONTRACT §11).
  - **An owner CLI with no admin token.** utote.php has `relay.php` (init, invite, grant, grants, revoke, allow-plain, dump) and
    `tools/tote` runs it over ssh. utotepy has only the daemon (`__main__.py`), so the owner works over HTTP with an admin token.
  - **Storage.** utotepy keeps each store in one DuckDB file (engine.py:294). It has no PostgreSQL or MySQL backend. A PostgreSQL
    backend is what that request asks for, and it is new work, not parity.
  - Next: a full gap list, made by running the relay conformance suite (`DS_EXPECT_PROFILE=relay`) against utotepy.
