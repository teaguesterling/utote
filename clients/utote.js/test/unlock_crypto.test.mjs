// The unlock layer's key helpers: Secret Key, unlock key (2SKD) and the ECDH wrap. No daemon calls.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { webcrypto, pbkdf2Sync, hkdfSync, createECDH } from 'node:crypto';
import { toBase64, fromBase64 } from '../adapter.js';
import { makeSecretKey, normalizeSecretKey, makeRecoveryCode, normalizeRecoveryCode, __test, newAccountId, deriveUnlockKey, wrapCollectionKey, unwrapCollectionKey } from '../unlock.js';

globalThis.crypto ??= webcrypto;
const enc = text => new TextEncoder().encode(text);
const encrypt = (key, text) => { const iv = new Uint8Array(12); return crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, enc(text)).then(ct => ({ iv, ct })); };
const decrypt = (key, { iv, ct }) => crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct).then(pt => new TextDecoder().decode(pt));
const pair = () => crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, false, ['deriveBits', 'deriveKey']);

test('a secret key has 32 Crockford characters in 8 groups', () => {
  const key = makeSecretKey();
  assert.match(key, /^DS1-([0-9A-HJKMNP-TV-Z]{4}-){7}[0-9A-HJKMNP-TV-Z]{4}$/);
  assert.notEqual(key, makeSecretKey());
  assert.equal(normalizeSecretKey(key).length, 20);
});

test('normalizeSecretKey accepts lowercase, spaces, O and I', () => {
  const key = makeSecretKey();
  const bytes = normalizeSecretKey(key);
  const messy = ' ds1 ' + key.slice(4).toLowerCase().replaceAll('-', ' ').replaceAll('0', 'o').replaceAll('1', 'i') + '  ';
  assert.deepEqual(normalizeSecretKey(messy), bytes);
  assert.deepEqual(normalizeSecretKey('DS1-' + key.slice(4).replaceAll('1', 'L')), bytes);
  // a key with a known 0 and 1 so the substitution is certain to apply
  const fixed = 'DS1-0000-0000-0000-0000-0000-0000-0000-0001';
  assert.deepEqual(normalizeSecretKey('ds1 oooo-0000 oooo-0000 0000-0000-0000-000I'), normalizeSecretKey(fixed));
});

test('normalizeSecretKey refuses 31 characters', () => {
  const key = makeSecretKey();
  assert.throws(() => normalizeSecretKey(key.slice(0, -1)), { code: 'bad_secret_key' });
  assert.throws(() => normalizeSecretKey(key + 'A'), { code: 'bad_secret_key' });
  assert.throws(() => normalizeSecretKey('DS1-' + 'U'.repeat(32)), { code: 'bad_secret_key' });   // U is not in the alphabet
});

test('an account id is 22 base64url characters and differs each time', () => {
  const id = newAccountId();
  assert.match(id, /^[A-Za-z0-9_-]{22}$/);
  assert.notEqual(id, newAccountId());
});

test('the unlock key is the same for the same inputs', async () => {
  const account = newAccountId(), secret = makeSecretKey();
  const one = await deriveUnlockKey(account, 'correct horse', secret);
  const two = await deriveUnlockKey(account, 'correct horse', secret.toLowerCase().replaceAll('-', ' '));
  assert.equal(await decrypt(two, await encrypt(one, 'hello')), 'hello');
});

test('a different password gives a key that cannot decrypt', async () => {
  const account = newAccountId(), secret = makeSecretKey();
  const one = await deriveUnlockKey(account, 'correct horse', secret);
  const two = await deriveUnlockKey(account, 'wrong horse', secret);
  await assert.rejects(decrypt(two, await encrypt(one, 'hello')));
});

test('a different secret key gives a key that cannot decrypt', async () => {
  const account = newAccountId();
  const one = await deriveUnlockKey(account, 'correct horse', makeSecretKey());
  const two = await deriveUnlockKey(account, 'correct horse', makeSecretKey());
  await assert.rejects(decrypt(two, await encrypt(one, 'hello')));
});

test('the unlock key is not extractable', async () => {
  const key = await deriveUnlockKey(newAccountId(), 'correct horse', makeSecretKey());
  assert.equal(key.extractable, false);
  await assert.rejects(crypto.subtle.exportKey('raw', key));
});

test('a wrapping key from the ephemeral side equals the one from the person side', async () => {
  const account = newAccountId(), person = await pair();
  const { wrappingKey, epk } = await wrapCollectionKey(person.publicKey, account, 'weeks', 'k1');
  assert.equal(typeof epk, 'string');
  const theirs = await unwrapCollectionKey(person.privateKey, account, 'weeks', 'k1', epk);
  assert.equal(await decrypt(theirs, await encrypt(wrappingKey, 'wrapped')), 'wrapped');
});

test('a wrap for weeks.k1 does not open as weeks.k2', async () => {
  const account = newAccountId(), person = await pair();
  const { wrappingKey, epk } = await wrapCollectionKey(person.publicKey, account, 'weeks', 'k1');
  const sealed = await encrypt(wrappingKey, 'wrapped');
  const other = await unwrapCollectionKey(person.privateKey, account, 'weeks', 'k2', epk);
  await assert.rejects(decrypt(other, sealed));
  const otherCollection = await unwrapCollectionKey(person.privateKey, account, 'meals', 'k1', epk);
  await assert.rejects(decrypt(otherCollection, sealed));
});

test('a hand-typed prefix (DSl, DSI), an en dash and a bare 32-character key that starts with DS1 all read right', () => {
  const key = makeSecretKey(), body = key.slice(4), bytes = normalizeSecretKey(key);
  assert.deepEqual(normalizeSecretKey('DSl-' + body), bytes);
  assert.deepEqual(normalizeSecretKey('DSI ' + body.replaceAll('-', ' ')), bytes);
  assert.deepEqual(normalizeSecretKey('DS1\u2013' + body.replaceAll('-', '\u2013')), bytes);   // en dash
  assert.deepEqual(normalizeSecretKey('DS1\u2014' + body.replaceAll('-', '\u2014')), bytes);   // em dash
  // 32 characters that begin D S 1 are the key itself, not a prefix
  const bare = 'DS1' + 'A'.repeat(29);
  assert.deepEqual(normalizeSecretKey(bare), normalizeSecretKey('DS1-' + bare));
  assert.throws(() => normalizeSecretKey('DS1' + 'A'.repeat(28)), { code: 'bad_secret_key' });   // 31 characters
});

test('deriveUnlockKey refuses an empty account or a password that is not text, with a code', async () => {
  const secret = makeSecretKey();
  for (const [account, password] of [['', 'pw'], [undefined, 'pw'], ['acct', ''], ['acct', undefined], ['acct', 42], ['acct', '   ']]) {
    await assert.rejects(deriveUnlockKey(account, password, secret), { code: 'bad_input' });
  }
});

test('a bad epk is a coded seal_failed, not a DOMException', async () => {
  const person = await pair();
  for (const epk of ['!!', toBase64(new Uint8Array(65))]) {
    await assert.rejects(unwrapCollectionKey(person.privateKey, 'acct', 'weeks', 'k1', epk), { code: 'seal_failed' });
  }
});

// The format, derived a second way with node:crypto, so a change in unlock.js that stays self-consistent still fails here.
test('the unlock key and the wrapping key match node:crypto computed independently', async () => {
  const bytes = Uint8Array.from({ length: 20 }, (_, i) => (i * 37 + 11) & 255);
  const A = '0123456789ABCDEFGHJKMNPQRSTVWXYZ', bits = [...bytes].map(b => b.toString(2).padStart(8, '0')).join('');
  let s = ''; for (let i = 0; i < 160; i += 5) s += A[parseInt(bits.slice(i, i + 5), 2)];
  const secret = 'DS1-' + s.match(/.{4}/g).join('-');
  assert.deepEqual(normalizeSecretKey(secret), bytes);
  const account = 'acct-22-chars-aaaaaa', iv = new Uint8Array(12);
  const a = pbkdf2Sync(Buffer.from('caf\u00e9'), 'ds-unlock-v1:' + account, 650000, 32, 'sha256');
  const b = Buffer.from(hkdfSync('sha256', Buffer.from(bytes), account, 'ds-unlock-v1', 32));
  const reference = await crypto.subtle.importKey('raw', a.map((x, i) => x ^ b[i]), 'AES-GCM', false, ['encrypt', 'decrypt']);
  const ours = await deriveUnlockKey(account, '  cafe\u0301 ', secret.toLowerCase());   // NFD and padded: NFKC and trim must make it the same
  assert.equal(await decrypt(reference, await encrypt(ours, 'x')), 'x');

  const person = await crypto.subtle.generateKey({ name: 'ECDH', namedCurve: 'P-256' }, true, ['deriveBits']);
  const { wrappingKey, epk } = await wrapCollectionKey(person.publicKey, account, 'weeks', 'k1');
  assert.equal(fromBase64(epk).length, 65);
  const ecdh = createECDH('prime256v1');
  ecdh.setPrivateKey(Buffer.from((await crypto.subtle.exportKey('jwk', person.privateKey)).d, 'base64url'));
  const wk = Buffer.from(hkdfSync('sha256', ecdh.computeSecret(Buffer.from(epk, 'base64')), account, 'ds-wrap-v1:weeks.k1', 32));
  const wrapReference = await crypto.subtle.importKey('raw', wk, 'AES-GCM', false, ['encrypt', 'decrypt']);
  assert.equal(await decrypt(wrapReference, await encrypt(wrappingKey, 'y')), 'y');
});

test('makeRecoveryCode is DSR- and 26 Crockford characters, 4-4-4-4-4-4-2', () => {
  const c = makeRecoveryCode();
  assert.match(c, /^DSR-([0-9A-HJKMNP-TV-Z]{4}-){6}[0-9A-HJKMNP-TV-Z]{2}$/);
  assert.notEqual(makeRecoveryCode(), c);
});
test('normalizeRecoveryCode forgives case, spaces, dashes, the prefix and look-alikes', () => {
  const c = makeRecoveryCode(), bare = c.slice(4).replaceAll('-', '');
  for (const typed of [c, c.toLowerCase(), bare, bare.match(/.{1,4}/g).join(' '), c.replaceAll('-', '\u2013')]) assert.equal(normalizeRecoveryCode(typed), bare);
  assert.equal(normalizeRecoveryCode('DSR-' + 'O'.repeat(26)), '0'.repeat(26));
  assert.equal(normalizeRecoveryCode('i'.repeat(13) + 'L'.repeat(13)), '1'.repeat(26));
});
test('a malformed recovery code is 422 bad_input with a hint', () => {
  for (const typed of ['', 'DSR-ABCD', 'DS1-' + '0'.repeat(32), 'U'.repeat(26), '0'.repeat(27)])
    assert.throws(() => normalizeRecoveryCode(typed), e => e.code === 'bad_input' && e.status === 422 && typeof e.hint === 'string');
});
test('recoveryKey is AES-GCM 256, non-extractable, and differs by code and by account', async () => {
  const c = makeRecoveryCode(), k = await __test.recoveryKey(c, 'acct-a');
  assert.equal(k.algorithm.name, 'AES-GCM'); assert.equal(k.algorithm.length, 256); assert.equal(k.extractable, false);
  // same input gives the same key: a message sealed under one opens under the other
  const iv = new Uint8Array(12), msg = new TextEncoder().encode('x');
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, k, msg);
  assert.deepEqual(new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, await __test.recoveryKey(c.toLowerCase(), 'acct-a'), ct)), msg);
  for (const other of [await __test.recoveryKey(makeRecoveryCode(), 'acct-a'), await __test.recoveryKey(c, 'acct-b')])
    await assert.rejects(crypto.subtle.decrypt({ name: 'AES-GCM', iv }, other, ct));
});
test('recoveryKey is HKDF-SHA-256 over the normalized code, salt = account, info = ds-recovery-v1 (known answer)', async () => {
  const c = makeRecoveryCode(), account = 'acct-a';
  // independent derivation with node:crypto, not WebCrypto: pins the encoding, the salt and the info string
  const reference = await crypto.subtle.importKey('raw', Buffer.from(hkdfSync('sha256', normalizeRecoveryCode(c), account, 'ds-recovery-v1', 32)), 'AES-GCM', false, ['encrypt', 'decrypt']);
  const sealed = await encrypt(await __test.recoveryKey(c, account), 'recovery');
  assert.equal(await decrypt(reference, sealed), 'recovery');
});
