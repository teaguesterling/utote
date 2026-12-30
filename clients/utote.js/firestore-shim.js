// utote.js add-on: the Firestore-like shim, a view over store.docs. Since 0.4.0 it is its own file, not part of adapter.js.
// It takes the store first, imports nothing, and uses only documented calls (CONTRACT §8: docs, can, cached).
// The shape a page written for claude.use('db') already calls. The key's first segment names
// the collection, and the key keeps its prefix: 'weeks/2026-11-02' → collection 'weeks'.
export function firestoreLikeShim(store) {
  const collection = key => {
    const i = key.indexOf('/');
    if (i < 1) throw new Error(`a key or prefix must have the form <collection>/…: ${key}`);
    return key.slice(0, i);
  };
  return {
    doc(key) {
      const d = store.docs(collection(key));
      return {
        get: () => d.get(key),
        set: (body, options) => d.set(key, body, options),
        update: partial => d.update(key, partial),
        onSnapshot: (cb, err) => d.subscribe(key, (s, e) => (e ? err && err(e) : cb(s))),
      };
    },
    list: prefix => store.docs(collection(prefix)).list({ prefix }).then(items => items.map(i => i.key)),
    // The last copy this device holds, without waiting: a snapshot with fromCache, or null. A Promise on a sealed collection.
    cached: key => store.docs(collection(key)).cached(key),
    can: right => store.can(right),
  };
}
