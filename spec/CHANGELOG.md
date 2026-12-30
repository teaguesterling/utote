# utote spec changelog

The spec is `CONTRACT.md` (routes and rules) and `MANIFEST.md` (the manifest format and the export layout). Its version is in `VERSION`.
Each server and client README names the spec version it conforms to.

## 0.1.0 (2026-11-10)

The first numbered version. It is the contract as it stands at the start of the utote mono repo, with the relay profile (§11) and
OAuth 2.1 shapes (§12). Nothing on the wire changed for the number.

## Before 0.1.0: changes from the handoff draft

Copied from `CONTRACT.md` §10, which stays in the contract.

| change | reason |
|---|---|
| PATCH is JSON Merge Patch | The owner's ruling. Top-level merge erases checklist ticks in the planner app. |
| `set()` surfaces `conflict` | The owner's ruling. Resending erases the other writer's edit. |
| No migration JS in v1 | The owner's ruling. No app JS runs on a server. |
| `init` and `migrate` carry `files` inline | The owner's ruling. The draft had no way to deliver file contents. |
| `{ns}` is literal segments; keys have one encoding rule | The draft contradicted itself and `adapter.js`. |
| `409` uses the error format plus `current` | The draft stated two shapes. |
| Versions survive delete, and `If-Version: 0` means create only | A recreated document could pass a stale check. The task-request app needs create-if-free. |
| Reject `.` and `..` in keys | The task-request app had this path traversal bug. |
| 1 MiB document limit, 8 MiB list cap, paged lists with `has_more` | The task-request app threads reach 451,851 bytes, so 1,000 bodies could reach about 450 MB. |
| DDL needs `admin` | Sensor device and phone both need writes without `DROP TABLE`. |
| `format:"arrow"` replaced by `format:"parquet"` and table parquet | The owner's ruling. Clients run DuckDB-Wasm extensions in their own sandbox. |
| `maintain` right, plans, human approval | The owner's ruling. |
| Plans hold exact steps across every store. One token can run several plans. Dry run, in-place rollback, a review page | The owner's ruling, after real migrations failed: four of six example apps have no SQL, expand-backfill-contract died at step one, a person could not read a plan, and running a plan revoked the runner's own admin token. |
| An agent grant may not hold `admin` | `docs/guides/security-model.md` T6 claimed this control, and nothing enforced it until S5 measured the gap. |
| Origin-bound grants, no any-origin CORS | The owner's ruling. Any-origin CORS plus tailnet-only sign-in could hand a token to a hostile site. |
| Human sign-in by Tailscale identity, `Host` allowlist | The owner's ruling. Network position alone is not sign-in. |
| `where` filter on lists | The owner's ruling, crude at first. `where` with `since` is refused. |
| Code exchange, `ds_` tokens, default expiry, blob safety headers, audit log | `docs/guides/security-model.md`, threats T4, T7, T8. |
| `/whoami` lists `capabilities` | `sql` is optional, and nothing could detect it. |
| `POST /import` and `POST /invites/{code}/redeem` added | §9 and S3 both needed them, and neither had a route. |
| `migrate` takes the new manifest | The draft sent only `{to}`, so the daemon could not know the new schema. |
| `return` is validated | The redirect hands over a code for a token. |
| An archive may hold tombstones outside the manifest | A plan that renamed a collection or changed a key pattern made every later backup unrestorable, and every later rollback fail. The checks in `doctests/` work found it, and the suite had no test. |
| Red-team findings: strict `return`, `json_schema` with no remote reference or `pattern`, forward-only migrations, untrusted archives, key length limits, values that must round-trip | An independent review broke the first daemon with these. `spec/conformance/test_redteam.py` holds them. |
| `429 busy` and per-instance admission | A second review stalled SQL for every tenant, with one `read` token. |
| Blob `If-None-Match`, `key_conflict`, `.meta.json` rule | Repeat photo fetches, and collisions in the flat-file layout. |
| Provider name `home` in examples, not a machine name | A durable path should not name a machine. Final name is still open. |
