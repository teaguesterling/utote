# utote spec roadmap

Work on the spec itself. Work that also needs servers or clients is listed here and in the top-level `ROADMAP.md`.

## Open

- **Simple functions.** Getters, setters and small stored procedures that a server runs on the client's behalf. GraphQL is too heavy for
  the spec. It may be a layer on top of utote.js instead.
- **Blob range requests.** `Range` on blob reads, so a client or the DuckDB extension can query a large file (such as an encrypted
  DuckDB file or Parquet) without a full download.
- **Name every code a server sends.** §0 does not name 11 codes that utotepy and utote.php raise (among them `forbidden` and
  `unauthenticated`), plus the relay's `internal`. utote.js's `ERRORS` lists them from a scan of the servers (B1, 2026-11-11); the
  contract should list them itself.
- §8 describes utote.js's API inside the spec; move it to clients/utote.js docs.
- **Optional needs on a relay.** CONTRACT §1 and §11 say a relay applies a manifest whose `sql` need is optional. utote.php's HTTP
  `init` refuses any `sql` need today. Either the relay changes, or the spec does.
- **Renames, each with its own migration story.** The `.datastore.json` suffix, the `DS_*` environment variables and the `ds-` storage
  keys keep their names in 0.x. Renaming any of them is a breaking change for every app and operator.
- **1.0.0.** Not yet. The spec reaches 1.0.0 when the relay profile, OAuth shapes and sealed collections have a second independent server
  that passes the conformance suite.
