# DuckDB roadmap

The direction the owner approved on 2026-11-10: utote stays light, and DuckDB is the analysis layer on top. It never holds the live data
or the keys of the source of truth.

- **utote is the source of truth.** Sync, sharing, conflicts and rollback stay in utote. Sealing happens in the client.
- **In the browser, DuckDB-Wasm only reads.** The page decrypts with WebCrypto, as utote.js does, and gives DuckDB plaintext buffers.
  Measured 2026-11-10 (DuckDB-Wasm 2.0.0, in Node): it reads encrypted DuckDB files and encrypted Parquet, but cannot write them securely
  ("Insecure random generation"). It has no JavaScript read callback: a `Blob`, OPFS or a URL only.
- **A native extension** `ATTACH`es one namespace (`TYPE tote`, `KEY_FILE`). It signs every request with DPoP itself, because DuckDB's
  own HTTP layer sends only fixed headers. Docs, kv and blobs appear as tables and files. The manifest's `views` become schemas.
- **v1 reads.** **Writes are v2** (owner, 2026-11-10): `INSERT` is a create (`If-Version: 0`); `UPDATE` and `DELETE` send the version
  they read; rows apply in order, with no atomicity across documents; `BEGIN … COMMIT` around writes is refused; a key never appears as
  a literal in a statement.
- **Later: an encrypted local cache** as a native DuckDB file under the same key (native `ENCRYPTION_KEY` files refuse a wrong or a
  missing key, measured).
- **A JavaScript add-on** maps docs, kv and blobs to DuckDB-Wasm tables (`clients/utote.js` add-ons).
- **Needs from the spec:** blob range requests, so a large file can be queried without a full download.
