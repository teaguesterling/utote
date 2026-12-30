#!/usr/bin/env node
// A key file for a Node program, so its grant can be bound to a key (CONTRACT §7). The file is the secret: keep it out of git and logs.
import { webcrypto } from 'node:crypto';
import { open, readFile } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import { thumbprintOf } from './adapter.js';

globalThis.crypto ??= webcrypto;   // Node 18 has no global crypto, and the adapter needs one
const subtle = crypto.subtle;
const ES256 = { name: 'ECDSA', namedCurve: 'P-256' };

// Flag wx and mode 0o600 apply at creation, so the file is never readable by others, and an existing file is never overwritten.
export async function makeDeviceKey(path) {
  const pair = await subtle.generateKey(ES256, true, ['sign', 'verify']);
  const jwk = await subtle.exportKey('jwk', pair.privateKey);
  const file = await open(path, 'wx', 0o600);
  try { await file.writeFile(JSON.stringify(jwk)); } finally { await file.close(); }
  return { key: await loadDeviceKey(path), jkt: await thumbprintOf(pair.publicKey) };
}

// The private key comes back non-extractable. The public key is rebuilt from x and y.
export async function loadDeviceKey(path) {
  const { kty, crv, x, y, d } = JSON.parse(await readFile(path, 'utf8'));
  return {
    privateKey: await subtle.importKey('jwk', { kty, crv, x, y, d }, ES256, false, ['sign']),
    publicKey: await subtle.importKey('jwk', { kty, crv, x, y }, ES256, true, ['verify']),
  };
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const [command, path] = process.argv.slice(2);
  if (command !== 'new' || !path) { console.error('usage: node device-key.js new <path>'); process.exit(2); }
  console.log((await makeDeviceKey(path)).jkt);
}
