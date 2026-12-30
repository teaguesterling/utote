// Server SQL (CONTRACT §5) as an add-on: functions that take a Store first and use only its documented add-on surface, req, raw and
// nsPath (README). Core never imports this file. SQL is optional in the spec, a relay never offers it, and it never reads a collection,
// sealed or plain: it runs on the tables of the manifest's sql.init. Every refusal passes through unchanged, with no fallback. A store
// without sql answers 404 capability_not_declared. Sealed data needs DuckDB-Wasm in the page (addons/sql-local.js, later).
export const query = (store, statement, params = []) => store.req('POST', store.nsPath('/sql'), { body: { statement, params } });
// Bytes for DuckDB-Wasm, which cannot send an auth header itself.
export const parquet = (store, statement, params = []) => store.raw('POST', store.nsPath('/sql'), { body: { statement, params, format: 'parquet' } }).then(r => r.arrayBuffer());
export const tableParquet = (store, name) => store.raw('GET', store.nsPath(`/sql/tables/${encodeURIComponent(name)}.parquet`)).then(r => r.arrayBuffer());
