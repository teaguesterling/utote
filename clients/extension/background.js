// Holds every connection. A content script receives only the connection for its own origin, and that origin comes
// from the browser (sender.origin), never from the message. Web pages cannot reach this code at all.
chrome.storage.local.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' });

const load = async key => (await chrome.storage.local.get(key))[key];
const save = (key, value) => chrome.storage.local.set({ [key]: value });
const fromExtensionPage = sender => sender.id === chrome.runtime.id && sender.url?.startsWith(chrome.runtime.getURL(''));
const fromContentScript = sender => sender.id === chrome.runtime.id && !!sender.tab && !!sender.origin;

const handlers = {
  // --- from a content script, always about its own origin ---
  async detected(message, sender) {
    await chrome.storage.session.set({ [`detected:${sender.tab.id}`]: message.kind });
    await chrome.action.setBadgeText({ tabId: sender.tab.id, text: message.kind === 'manifest' ? '+' : '' });
  },
  connection: (_, sender) => load(`conn:${sender.origin}`),
  async connected(message, sender) {
    await save(`conn:${sender.origin}`, message.connection);
    await chrome.action.setBadgeText({ tabId: sender.tab.id, text: '' });
  },
  base: (_, sender) => load(`base:${sender.origin}`),
  saveBase: (message, sender) => save(`base:${sender.origin}`, message.base),
  status: (message, sender) => save(`status:${sender.origin}`, message.status),
  async remember(message, sender) { await save(`pending:${sender.origin}`, message.pending); },
  async takePending(message, sender) {            // one use: a stranger's link has no matching state
    const pending = await load(`pending:${sender.origin}`);
    await chrome.storage.local.remove(`pending:${sender.origin}`);
    return pending && pending.state === message.state ? pending : null;
  },
};

const popupHandlers = {
  async info({ origin, tabId }) {
    const [connection, status, host, detected] = await Promise.all([load(`conn:${origin}`), load(`status:${origin}`), load('host'),
      chrome.storage.session.get(`detected:${tabId}`)]);
    return { connected: !!connection, ns: connection?.ns, host: connection?.host ?? host, status, detected: detected[`detected:${tabId}`] };
  },
  rememberHost: ({ host }) => save('host', host),
  async disconnect({ origin }) { await chrome.storage.local.remove([`conn:${origin}`, `base:${origin}`, `status:${origin}`, `pending:${origin}`]); },
};

chrome.runtime.onMessage.addListener((message, sender, reply) => {
  const handler = fromExtensionPage(sender) ? popupHandlers[message.type] : fromContentScript(sender) ? handlers[message.type] : null;
  if (!handler) { reply(null); return false; }
  Promise.resolve(handler(message, sender)).then(value => reply(value ?? null), () => reply(null));
  return true;
});
