// Runs in the isolated world, which a page cannot read. It makes no request on a site that the person has not connected.
(() => {
  const ask = message => chrome.runtime.sendMessage(message);
  const baseFor = host => (/^(localhost|127\.0\.0\.1)(:\d+)?$/.test(host) ? 'http://' : 'https://') + host;
  const CONNECTION = /^ds:\/\/([^\s@/]+)@([A-Za-z0-9.-]+(?::\d+)?)\/([a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*\/[a-z0-9][a-z0-9._-]*)$/;
  const SYNC_MS = 3000;
  const RELOAD_FLAG = 'ds_lift_reloaded';
  let connection = null, unsyncable = {}, timer = null;

  const appName = () => location.host.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^[^a-z0-9]+/, '').slice(0, 64);
  const keyPath = key => key.split('/').map(encodeURIComponent).join('/');
  // A browser collapses . and .. in a URL, so such a key would reach another route. Never send it.
  const safeKey = key => key.length > 0 && !/[\u0000-\u001f\u007f]/.test(key) && key.split('/').every(s => s && s !== '.' && s !== '..');
  // The adapter's own keys: ds holds the connection string with its bearer token, and ds-* and ds:* hold its state. Uploaded, the token
  // would sit in plain kv. Downloaded, a writer to that kv could point the page at a store it chooses. So they are never read, sent or written.
  const adapterKey = key => key === 'ds' || key.startsWith('ds-') || key.startsWith('ds:');
  // An app can keep its connection string under a key it names (Store.fromLocation's key option), so the value is tested too, on either side.
  const connectionValue = value => typeof value === 'string' && value.trimStart().startsWith('ds://');
  const request = (method, path, body, extra = {}) => fetch(`${baseFor(connection.host)}/ns/${connection.ns}${path}`, {
    method, headers: { Authorization: `Bearer ${connection.token}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined, ...extra });
  const readLocal = () => { const out = {}; for (let i = 0; i < localStorage.length; i++) { const k = localStorage.key(i); const v = localStorage.getItem(k); if (!adapterKey(k) && !connectionValue(v)) out[k] = v; } return out; };

  function stop(state, detail) {
    clearInterval(timer); timer = null;
    return ask({ type: 'status', status: { state, detail, at: Date.now() } });
  }

  // Three-way merge per key against the last value both sides agreed on. kv has no versions, so a key changed on
  // both sides goes to this device. On first connection the store wins, so a second device receives the first one's data.
  async function sync({ first = false, boot = false } = {}) {
    if (!connection) return;
    let reply;
    try { reply = await request('GET', '/kv'); } catch { return ask({ type: 'status', status: { state: 'offline', at: Date.now() } }); }
    if (reply.status === 401 || reply.status === 403) return stop('refused', (await reply.json()).message);
    if (!reply.ok) return stop('error', (await reply.json()).message);
    const remote = (await reply.json()).items, local = readLocal();
    const base = (await ask({ type: 'base' })) ?? {}, next = {};
    let pulled = 0; unsyncable = {};
    for (const key of new Set([...Object.keys(local), ...Object.keys(remote), ...Object.keys(base)])) {
      if (adapterKey(key)) continue;
      if (!safeKey(key)) { unsyncable[key] = 'unsafe key'; continue; }   // both ways: a store that is not this daemon can hold any key
      const l = local[key], r = remote[key], b = base[key];
      if ([localStorage.getItem(key), r, b].some(connectionValue)) continue;   // a key that holds a connection string on any side is never synced
      if (l === r) { if (l !== undefined) next[key] = l; continue; }
      const remoteWins = l !== undefined && r !== undefined ? first || l === b : l === b;
      if (remoteWins || (first && l === undefined)) {
        if (r === undefined) localStorage.removeItem(key); else localStorage.setItem(key, r);
        if (r !== undefined) next[key] = r;
        pulled++;
        window.dispatchEvent(new StorageEvent('storage', { key, oldValue: l ?? null, newValue: r ?? null, url: location.href }));
      } else {
        const done = await (l === undefined ? request('DELETE', `/kv/${keyPath(key)}`) : request('PUT', `/kv/${keyPath(key)}`, { value: l })).catch(() => null);
        if (done && (done.ok || (l === undefined && done.status === 404))) { if (l !== undefined) next[key] = l; }
        else { unsyncable[key] = done ? { status: done.status, code: (await done.json().catch(() => ({}))).error ?? null } : 'network'; if (b !== undefined) next[key] = b; }
      }
    }
    await ask({ type: 'saveBase', base: next });
    // A 410 or a tenant_limit refuses every write, and "synced" would tell the person that their data is safe in a store that no longer takes it.
    // A too_large is one value, so "full" would send the person to delete data for nothing.
    const refused = test => Object.keys(unsyncable).filter(key => unsyncable[key]?.status && test(unsyncable[key]));
    const moved = refused(e => e.status === 410), full = refused(e => e.code === 'tenant_limit'), large = refused(e => e.code === 'too_large');
    const state = moved.length ? 'moved' : full.length ? 'full' : large.length ? 'too large' : 'synced';
    const detail = { moved: 'this store has moved. Open the store settings of this site.', full: 'this store is full. Delete data to make room.',
      'too large': `the value of ${large.join(', ')} is too large for this store. The other keys are synced.` }[state];
    await ask({ type: 'status', status: { state, detail, at: Date.now(), keys: Object.keys(next).length, unsyncable } });
    if (boot && pulled && !sessionStorage.getItem(RELOAD_FLAG)) {   // the app read its data before this pull, and it has no listener
      sessionStorage.setItem(RELOAD_FLAG, '1');
      location.reload();
    } else if (boot) {
      sessionStorage.removeItem(RELOAD_FLAG);
    }
  }

  // The last changes before the page closes. keepalive lets the request outlive the page.
  async function flush() {
    if (!connection) return;
    const base = (await ask({ type: 'base' })) ?? {}, local = readLocal();
    for (const [key, value] of Object.entries(local)) {
      if (value !== base[key] && safeKey(key) && !(key in unsyncable) && value.length < 60000) request('PUT', `/kv/${keyPath(key)}`, { value }, { keepalive: true }).catch(() => {});
    }
  }

  function startLoop() {
    timer = setInterval(() => { if (!document.hidden) sync(); }, SYNC_MS);
    document.addEventListener('visibilitychange', () => { if (document.hidden) flush(); else sync(); });
    window.addEventListener('pagehide', flush);
  }

  async function redeemFromRedirect() {
    const given = new URLSearchParams(location.search).get('ds_lift');
    const code = new URLSearchParams(location.hash.slice(1)).get('code');
    if (!given || !code) return false;
    const clean = new URLSearchParams(location.search); clean.delete('ds_lift');
    const rest = clean.toString();
    history.replaceState(null, '', location.pathname + (rest ? `?${rest}` : ''));
    const pending = await ask({ type: 'takePending', state: given });
    if (!pending) return false;                                    // a link that this browser did not start
    const reply = await fetch(`${baseFor(pending.host)}/connect/redeem`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ code }) });
    const data = await reply.json();
    if (!reply.ok) { await ask({ type: 'status', status: { state: 'refused', detail: data.message, at: Date.now() } }); return false; }
    await ask({ type: 'connected', connection: { host: pending.host, token: data.token, ns: data.ns } });
    return true;
  }

  function detect() {
    const declared = document.querySelector('link[rel="datastore-manifest"], script[type="application/datastore+json"]');
    return ask({ type: 'detected', kind: declared ? 'manifest' : 'lift' });
  }

  // --- from the popup ---
  chrome.runtime.onMessage.addListener((message, sender, reply) => {
    if (sender.id !== chrome.runtime.id || !sender.url?.startsWith(chrome.runtime.getURL(''))) return false;   // only the extension's own popup
    (async () => {
      if (message.type === 'liftWithSignIn') {
        const state = crypto.randomUUID().replaceAll('-', '');
        await ask({ type: 'remember', pending: { state, host: message.host } });
        const back = new URL(location.href); back.hash = ''; back.searchParams.set('ds_lift', state);
        location.assign(`${baseFor(message.host)}/connect?${new URLSearchParams({ app: appName(), lift: '1', return: back.href })}`);
        return { ok: true };
      }
      if (message.type === 'connectManifestApp') {                         // the app's own adapter redeems and holds the token
        const link = document.querySelector('link[rel="datastore-manifest"]');
        const state = crypto.randomUUID().replaceAll('-', '');
        sessionStorage.setItem('ds_state', state);
        const back = new URL(location.href); back.hash = ''; back.searchParams.set('ds_state', state);
        const q = { app: message.app, return: back.href, ...(link ? { manifest: new URL(link.getAttribute('href'), location.href).href } : {}) };
        location.assign(`${baseFor(message.host)}/connect?${new URLSearchParams(q)}`);
        return { ok: true };
      }
      if (message.type === 'liftWithString') {
        const match = CONNECTION.exec(message.connection.trim());
        if (!match) return { error: 'That is not a ds:// connection string.' };
        const [, token, host, ns] = match;
        const reply = await fetch(`${baseFor(host)}/ns/${ns}/kv`, { headers: { Authorization: `Bearer ${token}` } }).catch(() => null);
        if (!reply) return { error: `Could not reach ${host}.` };
        if (!reply.ok) return { error: (await reply.json()).message };
        connection = { host, token, ns };
        await ask({ type: 'connected', connection });
        await sync({ first: true, boot: true });
        if (!timer) startLoop();
        return { ok: true };
      }
      if (message.type === 'disconnected') { clearInterval(timer); timer = null; connection = null; return { ok: true }; }
      if (message.type === 'syncNow') { await sync(); return { ok: true }; }
      return { error: 'unknown request' };
    })().then(reply, error => reply({ error: String(error) }));
    return true;
  });

  (async () => {
    if (!/^https?:$/.test(location.protocol)) return;
    const redeemed = await redeemFromRedirect();
    connection = await ask({ type: 'connection' });
    if (connection) {
      await sync({ first: redeemed, boot: true });
      startLoop();
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', detect, { once: true }); else detect();
  })();
})();
