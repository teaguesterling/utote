// An in-memory IndexedDB, enough for the device copy in unlock.js and the pairing secret in pairing.js: databases of one object store, with get,
// getAll by range, put, delete and a cursor. Values are kept by reference, as structured clone keeps a CryptoKey.
// Each database has its own rows. `db(name)` gives them, and `rows` are those of unlock.js.
export function memoryIdb() {
  const all = new Map(), db = name => { if (!all.has(name)) all.set(name, new Map()); return all.get(name); }, inRange = (k, r) => k >= r.lower && k <= r.upper;
  const storeOf = rows => ({ delete: x => { for (const k of [...rows.keys()]) if (typeof x === 'string' ? k === x : inRange(k, x)) rows.delete(k); return {}; },
    get: k => { const request = { result: rows.get(k) }; queueMicrotask(() => request.onsuccess?.()); return request; }, getAll: r => ({ result: [...rows].filter(([k]) => inRange(k, r)).map(([, v]) => v) }), put: (v, k) => { rows.set(k, v); return {}; },
    openCursor: () => {   // in microtasks, so the walk ends before the transaction completes
      const request = {}, keys = [...rows.keys()];
      const next = () => queueMicrotask(() => { const key = keys.shift(); request.result = key === undefined ? null : { key, value: rows.get(key), delete: () => { rows.delete(key); return {}; }, continue: next }; request.onsuccess(); });
      next();
      return request;
    } });
  const opened = rows => ({ createObjectStore() {}, close() {}, transaction: () => { const tx = { objectStore: () => storeOf(rows) }; setTimeout(() => tx.oncomplete?.()); return tx; } });
  return { db, rows: db('ds-unlock'), indexedDB: { open: name => { const o = { result: opened(db(name)) }; setTimeout(() => o.onsuccess()); return o; } }, IDBKeyRange: { bound: (lower, upper) => ({ lower, upper }) } };
}
export const withIdb = async (fake, fn) => {
  const saved = { indexedDB: globalThis.indexedDB, IDBKeyRange: globalThis.IDBKeyRange };
  Object.assign(globalThis, { indexedDB: fake.indexedDB, IDBKeyRange: fake.IDBKeyRange });
  try { return await fn(); } finally { for (const [k, v] of Object.entries(saved)) { if (v === undefined) delete globalThis[k]; else globalThis[k] = v; } }
};
