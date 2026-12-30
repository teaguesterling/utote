const $ = id => document.getElementById(id);
const say = text => { $('message').textContent = text || ''; };

async function targetTab() {
  const wanted = Number(new URLSearchParams(location.search).get('tab'));   // for a popup opened as a page
  if (wanted) return chrome.tabs.get(wanted);
  return (await chrome.tabs.query({ active: true, currentWindow: true }))[0];
}

(async () => {
  const tab = await targetTab();
  const origin = new URL(tab.url).origin;
  const toPage = message => chrome.tabs.sendMessage(tab.id, message);
  const toWorker = message => chrome.runtime.sendMessage(message);
  $('site').textContent = origin;
  if (!/^https?:/.test(tab.url)) { say('This page cannot be connected.'); return; }

  async function draw() {
    const info = await toWorker({ type: 'info', origin, tabId: tab.id });
    $('on').hidden = !info.connected; $('off-view').hidden = info.connected;
    if (info.connected) {
      $('ns').textContent = info.ns; $('host').textContent = info.host;
      const s = info.status ?? {}, skipped = Object.keys(s.unsyncable ?? {});
      $('state').textContent = s.state === 'synced' ? `Synced ${s.keys} keys.${skipped.length ? ` Not stored: ${skipped.join(', ')}.` : ''}` : `${s.state ?? 'waiting'}${s.detail ? `: ${s.detail}` : ''}`;
    } else {
      if (info.host) $('provider').value = info.host;
      const declared = info.detected === 'manifest';
      $('declares').hidden = !declared; $('lifts').hidden = declared; $('paste').hidden = declared;
    }
    return info;
  }

  const info = await draw();
  $('signin').onclick = async () => {
    const host = $('provider').value.trim();
    if (!/^[A-Za-z0-9.-]+(:\d+)?$/.test(host)) return say('Enter a host name, such as store.example.ts.net.');
    await toWorker({ type: 'rememberHost', host });
    const type = info.detected === 'manifest' ? 'connectManifestApp' : 'liftWithSignIn';
    const reply = await toPage({ type, host, app: new URL(origin).hostname.replace(/[^a-z0-9._-]+/g, '-') });
    if (reply?.error) say(reply.error); else window.close();
  };
  $('use').onclick = async () => {
    const reply = await toPage({ type: 'liftWithString', connection: $('string').value });
    $('string').value = '';
    if (reply?.error) say(reply.error); else { say(''); await draw(); }
  };
  $('now').onclick = async () => { await toPage({ type: 'syncNow' }); await draw(); };
  $('off').onclick = async () => { await toWorker({ type: 'disconnect', origin }); await toPage({ type: 'disconnected' }); await draw(); };
})();
