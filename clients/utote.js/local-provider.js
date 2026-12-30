// A provider of the contract that runs in the page, for trying an app with no server. It covers `docs` and `kv`, and it refuses
// a manifest that needs `blobs` or `sql`. tests/adapter/local_provider.test.mjs sends the same requests here and to the reference
// daemon, and the replies must agree. It keeps data in this browser only, which can clear it, so back it up.
const MIB = 1024 * 1024, DOC_LIMIT = MIB, KV_LIMIT = MIB, BODIES_LIMIT = 8 * MIB;
const PLACEHOLDERS = { monday: '\\d{4}-\\d{2}-\\d{2}', id: '[A-Za-z0-9_-]{1,64}' };
const isObject = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const stamp = () => new Date().toISOString().replace(/\.\d+Z$/, 'Z');
class Refusal extends Error {
  constructor(status, error, message, hint = '', extra = {}) { super(message); Object.assign(this, { status, error, hint, extra }); }
}
const isSealed = spec => spec.sealed ?? true;
function checkKey(key) {
  const parts = key.split('/');
  if (!key || /[\x00-\x1f\x7f]/.test(key) || parts.some(s => s === '' || s === '.' || s === '..')) throw new Refusal(422, 'invalid_key', `key ${key.slice(0, 80)} is empty, has a control character, or has an empty, '.' or '..' segment`, 'Use a key with named segments.');
}
function keyRegex(pattern) {
  const source = pattern.replace(/\{([^}]+)\}|[.*+?^$()|[\]\\]/g, (m, name) => (name ? PLACEHOLDERS[name] ?? '[^/]+' : `\\${m}`));
  return new RegExp(`^(?:${source})$`, 'u');
}
function checkDocKey(spec, key) {
  checkKey(key);
  if (!keyRegex(spec.key).test(key)) throw new Refusal(422, 'invalid_key', `key ${key} does not match ${spec.key}`, 'Use a key of that form.');
}
function mergePatch(target, patch) {
  if (!isObject(patch)) return patch;
  const out = isObject(target) ? { ...target } : {};
  for (const [name, value] of Object.entries(patch)) {
    if (value === null) delete out[name]; else out[name] = mergePatch(out[name], value);
  }
  return out;
}
// The same rules as check_envelope in dsd/engine.py.
function checkEnvelope(spec, body, version) {
  const { clear, meta, sealed } = body, named = spec.clear ?? [];
  const extra = Object.keys(body).filter(k => !['clear', 'meta', 'sealed'].includes(k)).sort();
  const undeclared = isObject(clear) ? Object.keys(clear).filter(k => !named.includes(k)).sort() : [];
  let problem = null;
  if (extra.length) problem = `field ${extra[0]} would be readable: a body holds only clear, meta and sealed`;
  else if (!isObject(clear) || !isObject(meta) || !isObject(sealed)) problem = 'the body needs clear, meta and sealed as objects';
  else if (undeclared.length) problem = `field ${undeclared[0]} would be readable, and it is not declared in clear`;
  else if (!Object.values(clear).every(v => typeof v === 'string')) problem = 'clear values must be text';
  else if (meta.ver !== version) problem = `meta.ver must be ${version}, the version this write creates`;
  else if (!Number.isInteger(sealed.v) || sealed.v < 1) problem = 'sealed.v must be a positive integer';
  else if (sealed.v === 1) {
    if (Object.keys(meta).sort().join() !== 'parents,ver') problem = 'meta holds exactly ver and parents, and all else belongs in sealed';
    else if (!['alg', 'kid', 'iv', 'ct'].every(f => typeof sealed[f] === 'string' && sealed[f])) problem = 'sealed needs alg, kid, iv and ct as text';
    else if (!Array.isArray(meta.parents) || !meta.parents.every(p => typeof p === 'string')) problem = 'meta.parents must be a list of hashes';
  }
  if (problem) throw new Refusal(422, 'not_sealed', `this collection is sealed: ${problem}`, 'Encrypt the body in the client. Only fields named in clear may stay readable.');
}
function checkManifest(manifest, ns) {
  const bad = (why, hint = 'Fix the manifest.') => new Refusal(422, 'invalid_manifest', why, hint);
  if (!isObject(manifest) || !isObject(manifest.needs)) throw bad('a manifest needs an object in needs');
  if (manifest.app !== ns.split('/')[1]) throw bad(`the manifest names app ${manifest.app}, and this namespace is for ${ns.split('/')[1]}`);
  for (const name of Object.keys(manifest.needs)) if (!['docs', 'kv'].includes(name)) throw bad(`this provider has no ${name}`, 'Run the app against a server for this.');
  for (const [name, spec] of Object.entries(manifest.needs.docs ?? {})) {
    if (!isObject(spec) || typeof spec.key !== 'string') throw bad(`collection ${name} needs a key`);
    if (spec.json_schema) throw bad(`collection ${name}: this provider does not check a json_schema`);
    if (spec.clear !== undefined && (spec.sealed === false || !Array.isArray(spec.clear) || !spec.clear.every(f => typeof f === 'string' && f && /^[\x00-\x7f]+$/.test(f) && !f.startsWith('_')))) throw bad(`collection ${name}: clear must be a list of field names, on a sealed collection`, 'Name top-level fields, in ASCII. Names beginning with _ are reserved.');
  }
}

// One backend per store. It holds JSON values by string key, and `exclusive` runs one change at a time, across tabs where it can.
export function memoryBackend() {
  const map = new Map();
  let tail = Promise.resolve();
  return {
    get: async k => map.get(k), put: async (k, v) => { map.set(k, v); }, delete: async k => { map.delete(k); }, entries: async () => [...map.entries()],
    clear: async () => map.clear(),
    exclusive: fn => { const run = tail.then(fn); tail = run.catch(() => {}); return run; },
  };
}
export function indexedDbBackend(name = 'ds-local') {
  const opening = new Promise((done, fail) => {
    const r = indexedDB.open(name, 1);
    r.onupgradeneeded = () => r.result.createObjectStore('kv');
    r.onsuccess = () => done(r.result);
    r.onerror = () => fail(r.error);
  });
  const request = async (mode, act) => {
    const db = await opening;
    return new Promise((done, fail) => {
      const tx = db.transaction('kv', mode), r = act(tx.objectStore('kv'));
      tx.oncomplete = () => done(r.result);
      tx.onerror = tx.onabort = () => fail(tx.error);
    });
  };
  let tail = Promise.resolve();
  return {
    get: k => request('readonly', s => s.get(k)),
    put: (k, v) => request('readwrite', s => s.put(v, k)),
    delete: k => request('readwrite', s => s.delete(k)),
    clear: () => request('readwrite', s => s.clear()),
    entries: async () => {
      const [keys, values] = [await request('readonly', s => s.getAllKeys()), await request('readonly', s => s.getAll())];
      return keys.map((k, i) => [k, values[i]]);
    },
    exclusive: fn => {
      if (globalThis.navigator?.locks) return navigator.locks.request(`ds-local:${name}`, fn);   // two tabs must not both win a version
      const run = tail.then(fn); tail = run.catch(() => {}); return run;
    },
  };
}

// A plain ustar archive, which the reference daemon's import reads.
const encoder = new TextEncoder(), decoder = new TextDecoder();
function tarEntry(name, content) {
  const data = typeof content === 'string' ? encoder.encode(content) : content, full = encoder.encode(name);
  let path = full, prefix = new Uint8Array(0);
  if (full.length > 100) {
    let cut = -1;
    for (let i = full.length - 1; i >= 0; i--) if (full[i] === 47 && full.length - i - 1 <= 100 && i <= 155) { cut = i; break; }
    if (cut < 0) throw new Refusal(413, 'too_large', `the name ${name} is too long for an archive`, 'Use a shorter key.');
    prefix = full.subarray(0, cut); path = full.subarray(cut + 1);
  }
  const head = new Uint8Array(512), octal = (n, width) => encoder.encode(n.toString(8).padStart(width - 1, '0'));
  head.set(path, 0); head.set(octal(0o644, 8), 100); head.set(octal(0, 8), 108); head.set(octal(0, 8), 116);
  head.set(octal(data.length, 12), 124); head.set(octal(0, 12), 136); head.fill(32, 148, 156); head[156] = 48;
  head.set(encoder.encode('ustar\x0000'), 257); head.set(prefix, 345);
  head.set(octal(head.reduce((a, b) => a + b, 0), 7), 148);
  const out = new Uint8Array(512 + Math.ceil(data.length / 512) * 512);
  out.set(head); out.set(data, 512);
  return out;
}
function readTar(bytes) {
  const files = {}, text = (from, to) => { const part = bytes.subarray(from, to), end = part.indexOf(0); return decoder.decode(end < 0 ? part : part.subarray(0, end)); };
  for (let at = 0; at + 512 <= bytes.length;) {
    const name = text(at, at + 100);
    if (!name) break;
    const size = parseInt(text(at + 124, at + 136).trim() || '0', 8), kind = String.fromCharCode(bytes[at + 156] || 48), prefix = text(at + 345, at + 500);
    if (kind !== '0') throw new Refusal(422, 'invalid_archive', 'this archive has an entry that this provider cannot read', 'Use a backup made here.');
    files[prefix ? `${prefix}/${name}` : name] = bytes.slice(at + 512, at + 512 + size);
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}

export class LocalProvider {
  constructor(backend = memoryBackend(), who = 'this browser') {
    this.backend = backend; this.who = who;
    // A stand-in for fetch, for the adapter's `transport` option.
    this.fetch = async (url, init = {}) => {
      try {
        const out = await this.backend.exclusive(() => this.route(url, init));
        return new Response(JSON.stringify(out), { status: 200, headers: { 'Content-Type': 'application/json' } });
      } catch (e) {
        if (!(e instanceof Refusal)) throw e;
        return new Response(JSON.stringify({ error: e.error, message: e.message, hint: e.hint, ...e.extra }), { status: e.status, headers: { 'Content-Type': 'application/json' } });
      }
    };
  }
  async info(ns) { return this.backend.get(`ns:${ns}`); }
  async require(ns) {
    const info = await this.info(ns);
    if (!info) throw new Refusal(404, 'not_initialized', `${ns} has no manifest`, `POST /ns/${ns}/init with the app's manifest.`);
    return info;
  }
  async nextSeq(ns) { const info = await this.require(ns); info.seq += 1; await this.backend.put(`ns:${ns}`, info); return info.seq; }
  init(ns, manifest) { return this.backend.exclusive(() => this.initNow(ns, manifest)); }
  async initNow(ns, manifest) {
    checkManifest(manifest, ns);
    const info = await this.info(ns);
    if (info) {
      if (info.manifest.schema !== manifest.schema) throw new Refusal(409, 'schema_mismatch', `${ns} is at schema ${info.manifest.schema}`, 'Change the schema with a migrate or a plan.');
    } else await this.backend.put(`ns:${ns}`, { manifest, seq: 0, initialized_at: stamp() });
    return { app: manifest.app, schema: manifest.schema };
  }
  collection(info, col) {
    const spec = info.manifest.needs.docs?.[col];
    if (!spec) throw new Refusal(404, 'unknown_collection', `no collection ${col} in the manifest`, 'Declare it, then migrate.');
    return spec;
  }
  async route(url, init) {
    const { pathname, searchParams: q } = new URL(url), method = init.method ?? 'GET', parts = pathname.split('/').slice(1).map(decodeURIComponent);
    if (pathname === '/whoami') return { principal: { kind: 'human', name: this.who }, capabilities: ['kv', 'docs'], grants: [{ ns: '', rights: ['admin'] }] };
    if (parts[0] !== 'ns' || parts.length < 5) throw new Refusal(404, 'not_found', 'no such route', 'Read CONTRACT.md.');
    const ns = parts.slice(1, 4).join('/'), [area, ...rest] = parts.slice(4), json = () => this.bodyOf(init);
    if (area === 'init' && method === 'POST') return this.initNow(ns, await json());
    if (area === 'manifest' && method === 'GET') return (await this.require(ns)).manifest;
    const info = await this.require(ns);
    if (area === 'docs') {
      const [col, ...key] = rest, name = key.join('/'), spec = this.collection(info, col);
      if (!key.length) { if (method === 'GET') return this.list(ns, col, spec, q); throw new Refusal(405, 'method_not_allowed', 'not on a list', ''); }
      checkDocKey(spec, name);
      if (method === 'GET') return this.getDoc(ns, col, name);
      if (method === 'DELETE') return this.deleteDoc(ns, col, name, this.ifVersion(init));
      if (method === 'PUT') return this.putDoc(ns, col, spec, name, await json(), this.ifVersion(init));
      if (method === 'PATCH') return this.patchDoc(ns, col, spec, name, await json(), this.ifVersion(init));
    }
    if (area === 'kv') {
      if (!info.manifest.needs.kv) throw new Refusal(404, 'capability_not_declared', 'this manifest does not declare kv', 'Declare it in needs.');
      const name = rest.join('/');
      if (!name && method === 'GET') return { items: await this.kvAll(ns) };
      checkKey(name);
      return this.kv(ns, name, method, init);
    }
    throw new Refusal(404, 'capability_not_declared', `this manifest does not declare ${area}`, 'Declare it in needs.');
  }
  bodyOf(init) {
    let body;
    try { body = JSON.parse(init.body); } catch { throw new Refusal(422, 'invalid', 'the body is not usable JSON', 'Send a JSON object.'); }
    if (!isObject(body)) throw new Refusal(422, 'invalid', 'the body must be a JSON object', 'Send a JSON object.');
    return body;
  }
  ifVersion(init) {
    const entry = Object.entries(init.headers ?? {}).find(([k]) => k.toLowerCase() === 'if-version');
    if (!entry) return null;
    if (!/^\d+$/.test(entry[1])) throw new Refusal(422, 'invalid', `If-Version ${entry[1]} is not a version`, 'Send a whole number.');
    return Number(entry[1]);
  }
  checkVersion(key, row, want, sealed = false) {
    if (want === null) return;
    const live = row && !row.deleted;
    if (sealed ? (row ? row.version === want : want === 0) : ((want === 0 && !live) || (want > 0 && live && row.version === want))) return;
    const current = !row ? null : row.deleted ? { key, version: row.version, deleted: true } : { key, version: row.version, body: row.body, updated_at: row.updated_at, updated_by: row.updated_by };
    throw new Refusal(409, 'conflict', `${key} is not at version ${want}`, 'Read current, resolve, and write with its version.', { current });
  }
  async write(ns, col, key, body, row) {
    if (encoder.encode(JSON.stringify(body)).length > DOC_LIMIT) throw new Refusal(413, 'too_large', 'document is over the limit', 'The limit is 1 MiB (1048576 bytes). Move large values to a server with blobs.');
    const version = (row?.version ?? 0) + 1, updated_at = stamp();
    await this.backend.put(`doc:${ns}:${col}:${key}`, { collection: col, key, version, body, deleted: false, updated_at, updated_by: this.who, seq: await this.nextSeq(ns) });
    return { key, version, updated_at };
  }
  async getDoc(ns, col, key) {
    const row = await this.backend.get(`doc:${ns}:${col}:${key}`);
    if (!row || row.deleted) throw new Refusal(404, 'not_found', `no document ${key}`, 'List the collection to find keys.');
    return { key, version: row.version, body: row.body, updated_at: row.updated_at, updated_by: row.updated_by };
  }
  async putDoc(ns, col, spec, key, body, want) {
    const sealed = isSealed(spec);
    if (sealed && want === null) throw new Refusal(428, 'version_required', 'a sealed write binds the version it creates, so this write needs If-Version', 'Read the document. Send its version, or 0 if it was never written.');
    if (sealed) checkEnvelope(spec, body, want + 1);
    const row = await this.backend.get(`doc:${ns}:${col}:${key}`);
    this.checkVersion(key, row, want, sealed);
    return this.write(ns, col, key, body, row);
  }
  async patchDoc(ns, col, spec, key, patch, want) {
    if (isSealed(spec)) throw new Refusal(422, 'sealed_collection', `the server cannot merge into sealed collection ${col}`, 'Read the document, decrypt it, merge, encrypt it, and PUT it with If-Version.');
    const row = await this.backend.get(`doc:${ns}:${col}:${key}`);
    this.checkVersion(key, row, want);
    return this.write(ns, col, key, mergePatch(row && !row.deleted ? row.body : {}, patch), row);
  }
  async deleteDoc(ns, col, key, want) {
    const row = await this.backend.get(`doc:${ns}:${col}:${key}`);
    this.checkVersion(key, row, want);
    if (!row || row.deleted) throw new Refusal(404, 'not_found', `no document ${key}`, 'List the collection to find keys.');
    const version = row.version + 1;
    await this.backend.put(`doc:${ns}:${col}:${key}`, { collection: col, key, version, body: null, deleted: true, updated_at: stamp(), updated_by: this.who, seq: await this.nextSeq(ns) });
    return { key, version, deleted: true };
  }
  async rows(ns, col) {
    const start = `doc:${ns}:${col === null ? '' : `${col}:`}`;
    return (await this.backend.entries()).filter(([k]) => k.startsWith(start)).map(([, v]) => v).sort((a, b) => a.seq - b.seq);
  }
  async list(ns, col, spec, q) {
    const limit = q.get('limit') ?? '1000', since = q.get('since');
    if (!/^\d{1,4}$/.test(limit) || +limit < 1 || +limit > 1000) throw new Refusal(422, 'invalid', `limit ${limit} is not from 1 to 1000`, 'Send a limit from 1 to 1000.');
    if (since !== null && !/^\d+$/.test(since)) throw new Refusal(422, 'invalid', `cursor ${since} is not valid`, 'Pass a cursor from an earlier list, or 0.');
    let where = null;
    if (q.has('where')) {
      if (since !== null) throw new Refusal(422, 'invalid', 'where cannot be combined with since', 'A filtered feed never reports a document leaving the filter. Poll the filtered list.');
      try { where = JSON.parse(q.get('where')); } catch { where = undefined; }
      if (!isObject(where) || !Object.values(where).every(v => ['string', 'number', 'boolean'].includes(typeof v))) throw new Refusal(422, 'invalid', 'where must be a JSON object of strings, numbers and booleans', 'Send a flat object.');
      if (isSealed(spec)) {
        if (!Object.keys(where).every(f => (spec.clear ?? []).includes(f))) throw new Refusal(422, 'sealed_collection', `where may name only clear fields of sealed collection ${col}`, 'Fetch the documents and filter in the client.');
        if (!Object.values(where).every(v => typeof v === 'string')) throw new Refusal(422, 'sealed_collection', `where on sealed collection ${col} takes text only`, 'A clear value is always text. Send the value as text.');
      }
    }
    const prefix = q.get('prefix') ?? '', bodies = q.get('bodies') === '1', items = [];
    let spent = 0, more = false, last = null;
    for (const row of await this.rows(ns, col)) {
      if (prefix && !row.key.startsWith(prefix)) continue;
      if (since === null ? row.deleted : row.seq <= +since) continue;
      if (where) {
        const fields = isSealed(spec) ? row.body?.clear ?? {} : row.body ?? {};
        if (row.deleted || !Object.entries(where).every(([k, v]) => fields[k] === v)) continue;
      }
      if (items.length === +limit) { more = true; break; }
      if (row.deleted) items.push({ key: row.key, version: row.version, deleted: true });
      else {
        const item = { key: row.key, version: row.version, updated_at: row.updated_at };
        if (bodies) {
          spent += JSON.stringify(row.body).length;
          if (spent > BODIES_LIMIT && items.length) { more = true; break; }
          item.body = row.body;
        }
        items.push(item);
      }
      last = row.seq;
    }
    return { items, cursor: String(more ? last : (await this.require(ns)).seq), has_more: more };
  }
  async kvAll(ns) {
    const start = `kv:${ns}:`;
    return Object.fromEntries((await this.backend.entries()).filter(([k]) => k.startsWith(start)).map(([k, v]) => [k.slice(start.length), v]).sort(([a], [b]) => (a < b ? -1 : 1)));
  }
  async kv(ns, key, method, init) {
    const id = `kv:${ns}:${key}`, value = await this.backend.get(id);
    if (method === 'PUT') {
      const given = this.bodyOf(init).value;
      if (typeof given !== 'string') throw new Refusal(422, 'invalid', 'a kv value must be a string', 'Send {"value": "…"}.');
      if (encoder.encode(given).length > KV_LIMIT) throw new Refusal(413, 'too_large', 'value is over the limit', 'The limit is 1 MiB (1048576 bytes).');
      await this.backend.put(id, given);
      return { key };
    }
    if (value === undefined) throw new Refusal(404, 'not_found', `no key ${key}`, 'GET /kv lists every key.');
    if (method === 'GET') return { value };
    await this.backend.delete(id);
    return { key };
  }
  // What this provider holds, for showing a person, and for a backup.
  async stored(ns) { return (await this.rows(ns, null)).map(({ collection, key, version, body, deleted }) => ({ collection, key, version, body, deleted })); }
  async exportTar(ns) {
    const info = await this.require(ns), parts = [
      tarEntry('.format', '2'),
      tarEntry('.manifest.json', JSON.stringify({ ...info.manifest, initialized_at: info.initialized_at })),
      tarEntry('.schemas.json', '{}'),
      tarEntry('.cursor', String(info.seq)),
      tarEntry('kv.json', JSON.stringify(await this.kvAll(ns))),
    ];
    for (const row of await this.rows(ns, null)) {
      const doc = { version: row.version, updated_at: row.updated_at, updated_by: row.updated_by, seq: row.seq, ...(row.deleted ? { deleted: true } : { body: row.body }) };
      parts.push(tarEntry(`docs/${row.collection}/${row.key}.json`, JSON.stringify(doc)));
    }
    const size = parts.reduce((a, p) => a + p.length, 1024), out = new Uint8Array(size);
    parts.reduce((at, p) => { out.set(p, at); return at + p.length; }, 0);
    return out;
  }
  // An archive is untrusted. Everything is checked before anything is written.
  importTar(ns, bytes) { return this.backend.exclusive(() => this.importNow(ns, bytes)); }
  async importNow(ns, bytes) {
    const bad = message => new Refusal(422, 'invalid_archive', message, 'Use a backup made here.');
    if (await this.info(ns)) throw new Refusal(409, 'not_empty', `${ns} is already initialized`, 'Import into a new namespace.');
    const files = readTar(bytes);
    if (!files['.manifest.json']) throw bad('archive has no .manifest.json');
    const { initialized_at, ...manifest } = JSON.parse(decoder.decode(files['.manifest.json']));
    checkManifest(manifest, ns);
    const seq = Number(decoder.decode(files['.cursor'] ?? new Uint8Array())) || 0, rows = [];
    for (const [name, content] of Object.entries(files)) {
      if (!name.startsWith('docs/') || !name.endsWith('.json')) continue;
      const [, collection, ...key] = name.slice(0, -'.json'.length).split('/'), doc = JSON.parse(decoder.decode(content)), id = key.join('/');
      if (!doc.deleted) {
        const spec = manifest.needs.docs?.[collection];
        if (!spec) throw bad(`collection ${collection} is not in the manifest`);
        checkDocKey(spec, id);
        if (isSealed(spec)) checkEnvelope(spec, doc.body, doc.version);
      }
      rows.push({ collection, key: id, version: doc.version, body: doc.body ?? null, deleted: doc.deleted === true, updated_at: doc.updated_at, updated_by: doc.updated_by, seq: doc.seq });
    }
    const kv = JSON.parse(decoder.decode(files['kv.json'] ?? encoder.encode('{}')));
    await this.backend.put(`ns:${ns}`, { manifest, seq, initialized_at });
    for (const row of rows) await this.backend.put(`doc:${ns}:${row.collection}:${row.key}`, row);
    for (const [key, value] of Object.entries(kv)) await this.backend.put(`kv:${ns}:${key}`, value);
    return { app: manifest.app, schema: manifest.schema };
  }
}
