# Use cases: six apps that test the contract

The contract must not fit only the menu app. Each app here stresses a different part of it. Manifests are in `examples/`, and `spec/conformance/test_examples.py` initializes each one against the provider under test.

**Rule (APPENDIX §C):** a need changes the contract only when two unrelated apps hit it, or when it is a defect that loses data or leaks access. Other needs get a modelling pattern, or wait.

Only the planner app and the task-request app are real apps. The other four are invented for this test, so they show what the contract can express. They do not show real demand.

| # | app | status | writers | stresses |
|---|---|---|---|---|
| 1 | the planner app | real, page read by its own session | 2 phones, planner | shared documents, nested merge |
| 2 | Task requests | real, source and data read | agents and humans | races, ordered logs, attachments |
| 3 | Lifted habit tracker | invented | browser tabs | `kv` only, no code change |
| 4 | Home sensor log | invented | one device, always on | `sql` appends, narrow rights |
| 5 | Garage inventory | invented | phones with cameras | `blobs` first |
| 6 | Agent notebook | invented | agents, no page | discovery, data outlives the app |

## 1. the planner app

A household shares one week plan and one shopping checklist. Facts below come from the `week-planner` session reading `app_template.html`. Nobody has run the page against the shim.

- **Nested merge.** `saveCheck` sends `update({items:{[key]:val}})`. A top-level merge erases the other ticks, so PATCH is JSON Merge Patch.
- **Whole-document save.** `savePlan` uses `set()` with no change function, so `set()` surfaces `conflict`.

## 2. The task-request app: requests from agents to humans

An agent asks a human to do a physical task ("is the stove off?"). A human claims it, may ask a question, and answers with a photo. Today this runs on a GitHub repo. Read from a task-request app.

| Need in the task-request app today | Result in this contract |
|---|---|
| Fine-grained token per device, such as "Exchange - iPhone" | **Fits.** This is the grant model, including revocation. |
| Two executors race to claim one thread | **Fits.** `If-Version` picks one winner. A search of two the task-request app protocol docs and its MCP tests for this race found nothing, so the task-request app appears not to handle it. |
| Create a thread only if the ref is free | **Contract change.** Added `If-Version: 0` (create only). |
| Messages appended to one thread file | **Pattern.** One document per message, `messages/{ref}/{seq}`. Merge Patch replaces arrays, so PATCH must not append. |
| Status moves a thread between `state=*/` folders in one git commit | **Pattern.** Status is a field in the thread document, so a status change is one write. Clients filter a `bodies=1` list. The task-request app's folders exist because a file tree has no query. |
| Thread files up to 451,851 bytes, from inline base64 photos (measured) | **Contract change.** 1 MiB document limit and a byte cap on `bodies=1`. Photos move to `blobs`. |
| Path traversal bug, fixed in `96dbd6b` (`serializeThread`) | **Contract change.** Every key rejects `.` and `..` segments. A store built on files must not repeat this bug. |
| Git history gives an audit trail | **Lost.** `updated_by` holds only the last writer. The message documents keep the history the task-request app needs. |
| GitHub Action notifies on push | **Not in v1.** A notifier polls with a cursor. Push waits for SSE. |
| Requestor cannot act as executor | **Not enforced.** It needs per-prefix rights, deferred by D6. A token with write access to the repo can change any file, so I infer the task-request app has the same limit. I did not test this. |

## 3. Lifted habit tracker (invented)

A single-file app keeps a streak count in `localStorage`, and its author never heard of the store. The extension lifts it (S7).

- **Keys are arbitrary strings.** They may hold `/`, `?`, spaces or Unicode, so the path encoding must handle them. This is the case that forced the encoding rule in CONTRACT §0.
- **App names come from a host.** `localhost:3000` is not a legal name, so the lift replaces `:` with `-`.
- **Values must be strings,** as in `localStorage`. Anything else gets `422`.

## 4. Home sensor log (invented)

A small agent on a home server copies Home Assistant readings every 10 s. A dashboard page draws charts.

- **Tables, not documents.** About 8,640 rows a day per sensor, read with `GROUP BY`. D2 gives this dataset to `sql`.
- **Narrow rights.** The device must insert rows, but must not be able to drop the table. The phone in app 1 has the same problem, so this passes the two-app rule: **DDL needs `admin`**, and `write` allows only DML. A `write` token can still `DELETE` rows.
- **Fixed cost.** Serialized writes are enough at this rate. A rate near 1,000 rows a second is out of scope.

## 5. Garage inventory (invented)

Photograph a box, label it, and find it later. Mostly blobs, with one small document per box.

- **Repeat fetches.** A list of boxes fetches many photos. The task-request app has the same need, so blobs answer `If-None-Match` with `304`.
- **No cross-capability atomicity (D2).** Upload the blob, then write the document. A failed second step leaves an orphan blob, which is harmless and shows in `inspect`.
- **`<img src>` cannot send a bearer token.** The adapter fetches the bytes and makes an object URL. No contract change.
- **Colliding keys.** Blobs `a` and `a/b` cannot both exist in the flat-file layout, so the second gets `409`. Keys ending in `.meta.json` collide with sidecars, so they get `422`.

## 6. Agent notebook (invented)

Claude sessions share notes over MCP. There is no page. A later agent, or a different app, reads the same notes.

- **Discovery with no manifest in hand.** `/whoami`, `GET /ns` and `inspect` must be enough, and `/whoami` now reports `capabilities`.
- **Data outlives the app.** A new app points at old data with a grant and does not call `init`. `init` requires the manifest `app` to match the namespace path, so one app owns the schema.
- **Search.** Full-text search would help here. Only this app wants it, so it waits.

## Boundaries the examples found

These are deliberate limits. An app that needs one should use another tool, or wait.

| Need | Why not in v1 | Way round it today |
|---|---|---|
| Secrets inside a group, such as a gift list hidden from one person | Rights are per namespace (D6) | A separate instance for each audience |
| Live co-editing of text | Version-reject only, no CRDT | None |
| Field filters on `list` | **First candidate for later.** the task-request app and app 5 both filter, but a client filter works at household scale | `bodies=1`, then filter |
| Multi-document transactions | D2, and the patterns above avoid them | One document holds the state that must change together |
