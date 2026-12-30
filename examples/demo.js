// The demo's app code. It is an ordinary app on the adapter: only `transport` tells it that the store is this browser.
import { Store } from '../clients/utote.js/adapter.js';
import { LocalProvider, indexedDbBackend } from '../clients/utote.js/local-provider.js';

const NS = 'demo/list/one', MANIFEST = { app: 'list', schema: 1, title: 'Shopping list', needs: { docs: { items: { key: '{id}' } } } };
const ITERATIONS = 600000;   // the password step is a stand-in for the real design, and it has had no review
const $ = id => document.getElementById(id);
const backend = indexedDbBackend('datastore-demo'), provider = new LocalProvider(backend), others = new BroadcastChannel('datastore-demo');
const say = text => { $('message').textContent = text; };
const toBase64 = bytes => { let s = ''; for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000)); return btoa(s); };
const fromBase64 = text => Uint8Array.from(atob(text), c => c.charCodeAt(0));
let store;

async function connect() {
  await provider.init(NS, MANIFEST);
  let keys = await backend.get('demo-keys');
  if (!keys) {
    // Extractable, because a backup carries it. A real app would not keep it this way.
    keys = { key: await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']), vault: crypto.randomUUID() };
    await backend.put('demo-keys', keys);
  }
  store = new Store({ token: 'local', host: 'local.invalid', ns: NS, transport: provider.fetch });
  store.rights = ['write'];
  store.useKeys({ items: { key: keys.key, kid: 'k1' } }, { vault: keys.vault });
  return keys;
}
const shorten = text => (text.length > 44 ? `${text.slice(0, 44)}…` : text);

async function draw() {
  const list = $('items'), held = $('held'), rows = (await store.docs('items').list({ bodies: true })).sort((a, b) => ((a.error ? '' : a.data().name) < (b.error ? '' : b.data().name) ? -1 : 1));
  list.replaceChildren(...rows.map(row => {
    const li = document.createElement('li');
    if (row.error) { li.textContent = 'This item would not open.'; return li; }
    const item = row.data(), box = document.createElement('input'), label = document.createElement('label'), gone = document.createElement('button');
    box.type = 'checkbox'; box.id = `item-${row.key}`; box.checked = item.done === true;
    box.onchange = () => change(() => store.docs('items').update(row.key, doc => (doc ? { ...doc, done: box.checked } : undefined)));
    label.htmlFor = box.id; label.textContent = item.name; li.classList.toggle('done', item.done === true);
    gone.textContent = 'Remove'; gone.className = 'quiet'; gone.setAttribute('aria-label', `Remove ${item.name}`);
    gone.onclick = () => change(() => store.docs('items').remove(row.key, { ifVersion: row.version }));
    li.append(box, label, gone);
    return li;
  }));
  if (!rows.length) { const li = document.createElement('li'); li.className = 'empty'; li.textContent = 'Nothing yet.'; list.append(li); }
  const stored = await provider.stored(NS);
  held.replaceChildren(...stored.map(doc => {
    const li = document.createElement('li');
    li.dataset.full = JSON.stringify(doc.body);
    li.textContent = doc.deleted ? `${doc.key}  version ${doc.version}  deleted` : `${doc.key}  version ${doc.version}  iv ${doc.body.sealed.iv}  ct ${shorten(doc.body.sealed.ct)}`;
    return li;
  }));
  if (!stored.length) { const li = document.createElement('li'); li.textContent = 'Nothing yet.'; held.append(li); }
}
async function change(act) {
  say('');
  try { await act(); others.postMessage('changed'); } catch (e) { say(e.message); }
  await draw();
}
others.onmessage = () => draw();

$('add').onsubmit = e => {
  e.preventDefault();
  const name = $('name').value.trim();
  if (!name) return;
  $('name').value = '';
  change(() => store.docs('items').set(crypto.randomUUID(), { name, done: false }));
};

const lockWith = async (password, salt) => crypto.subtle.deriveKey(
  { name: 'PBKDF2', hash: 'SHA-256', salt, iterations: ITERATIONS },
  await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey']),
  { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);

$('backup').onsubmit = async e => {
  e.preventDefault();
  say('Making the backup…');
  try {
    const keys = await backend.get('demo-keys'), salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
    const secret = JSON.stringify({ key: toBase64(new Uint8Array(await crypto.subtle.exportKey('raw', keys.key))), vault: keys.vault });
    const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, await lockWith($('password').value, salt), new TextEncoder().encode(secret));
    const text = JSON.stringify({ format: 'datastore-demo-backup', v: 1, iterations: ITERATIONS, salt: toBase64(salt), iv: toBase64(iv), ct: toBase64(new Uint8Array(ct)), archive: toBase64(await provider.exportTar(NS)) });
    $('text').value = text; $('password').value = '';
    const link = document.createElement('a');   // some hosts block a download, so the text above is the real copy
    link.href = URL.createObjectURL(new Blob([text], { type: 'application/json' })); link.download = 'datastore-demo-backup.json'; link.click();
    say('Backup made. Copy the text, or keep the downloaded file.');
  } catch (error) { say(error.message); }
};
$('file').onchange = async () => { if ($('file').files[0]) $('text').value = await $('file').files[0].text(); };

$('restore').onsubmit = async e => {
  e.preventDefault();
  const password = $('password').value;
  if (!password) { say('Enter the backup password first.'); return; }
  try {
    const backup = JSON.parse($('text').value);
    if (backup.format !== 'datastore-demo-backup' || backup.v !== 1) throw new Error('That is not a backup from this demo.');
    say('Opening the backup…');
    let secret;
    // Everything is opened and checked before this browser's list is touched.
    try { secret = JSON.parse(new TextDecoder().decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromBase64(backup.iv) }, await lockWith(password, fromBase64(backup.salt)), fromBase64(backup.ct)))); } catch { throw new Error('That password does not open this backup. Nothing changed.'); }
    const key = await crypto.subtle.importKey('raw', fromBase64(secret.key), 'AES-GCM', true, ['encrypt', 'decrypt']);
    const check = new LocalProvider();
    await check.importTar(NS, fromBase64(backup.archive));
    await backend.clear();
    await backend.put('demo-keys', { key, vault: secret.vault });
    await provider.importTar(NS, fromBase64(backup.archive));
    for (const name of Object.keys(localStorage)) if (name.startsWith('ds-high:') || name.startsWith('ds:')) localStorage.removeItem(name);   // a person chose this older state, so it is not a rollback
    await connect();
    $('password').value = '';
    others.postMessage('changed');
    await draw();
    say('Restored.');
  } catch (error) { say(error.message); }
};

await connect();
await draw();
window.ready = true;
