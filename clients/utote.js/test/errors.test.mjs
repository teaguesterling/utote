// VERSION and the exported error-code lists (ERRORS in adapter.js, UNLOCK_ERRORS in unlock.js). Roadmap B1, asks 2.8 and 2.9.
// Why: a page gives each code its own words, and tests that every code it can see has them. That only works if the list is
// complete. The source scans below are change detectors: a new code in a refusal fails here until it is listed. The behavior
// checks beside them prove that real refusals carry listed codes. An add-on can refuse a core whose VERSION it was not tested with.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readFileSync, readdirSync } from 'node:fs';
import { webcrypto } from 'node:crypto';
import { ERRORS, VERSION, segment } from '../adapter.js';
import { UNLOCK_ERRORS, normalizeSecretKey } from '../unlock.js';

globalThis.crypto ??= webcrypto;
const here = new URL('..', import.meta.url);
const read = name => readFileSync(new URL(name, here), 'utf8');
const contract = readFileSync(new URL('../../spec/CONTRACT.md', here), 'utf8');
const matches = (text, re) => [...text.matchAll(re)].map(m => m[1]);
const missing = (codes, list) => [...new Set(codes)].filter(c => !list.includes(c));
const isSortedFrozenText = list => Array.isArray(list) && Object.isFrozen(list) && list.every(c => typeof c === 'string' && /^[a-z][a-z0-9_]*$/.test(c))
  && list.every((c, i) => i === 0 || list[i - 1] < c);   // sorted, and no code twice

test('ERRORS and UNLOCK_ERRORS are frozen, sorted arrays of code strings, with no code twice', () => {
  assert.ok(isSortedFrozenText(ERRORS), 'ERRORS');
  assert.ok(isSortedFrozenText(UNLOCK_ERRORS), 'UNLOCK_ERRORS');
  assert.throws(() => { 'use strict'; ERRORS.push('x'); }, TypeError);
});

test('every code the adapter raises is in ERRORS', () => {
  const src = read('adapter.js');
  // failure(status, { error: '…' }) is the adapter's one refusal helper; an outbox entry it gives up on records code: '…'.
  const raised = [...matches(src, /\berror: '([a-z_]+)'/g), ...matches(src, /\bcode: '([a-z_]+)'/g)];
  assert.ok(raised.length >= 25, `the scan found ${raised.length} refusal sites, fewer than the 25 at B1: the pattern no longer matches the code`);
  assert.deepEqual(missing(raised, ERRORS), []);
});

test('every code the unlock layer raises is in UNLOCK_ERRORS, whichever of its files raises it', () => {
  // The layer is unlock.js and what it imports: each of these files has its own `refuse`, so a new file is in the scan with no change here.
  const files = readdirSync(here).filter(f => f.endsWith('.js') && /\bconst refuse = \(status, code, message, hint\)/.test(read(f)));
  // The fewest refusal sites that each file may show. Below that the pattern no longer matches the code.
  const least = { 'household.js': 2, 'pairing.js': 4, 'ring.js': 6, 'unlock.js': 125 };
  assert.deepEqual(Object.keys(least).filter(f => !files.includes(f)), []);
  for (const file of files) {
    const src = read(file);
    // refuse(status, '…', …) and coded('…', …) are its helpers; the others (bad, rollback, accountExists, …) call refuse.
    const raised = [...matches(src, /\brefuse\(\d{3}, '([a-z_]+)'/g), ...matches(src, /\bcoded\('([a-z_]+)'/g)];
    assert.ok(raised.length >= (least[file] ?? 1), `the scan found ${raised.length} refusal sites in ${file}, fewer than the ${least[file] ?? 1} it had: the pattern no longer matches the code`);
    assert.equal([...src.matchAll(/\brefuse\((?!\d{3}, '[a-z_]+')/g)].length, 0, `${file} calls refuse with a code that this scan cannot read`);
    assert.deepEqual(missing(raised, UNLOCK_ERRORS), [], file);
  }
});

test('every code the store inside the page raises is in ERRORS', () => {
  const src = read('local-provider.js'), raised = [...matches(src, /\bnew Refusal\(\d{3}, '([a-z_]+)'/g)];
  assert.ok(raised.length >= 30, `the scan found ${raised.length} refusal sites, fewer than the 30 at 0.15.0: the pattern no longer matches the code`);
  assert.deepEqual(missing(raised, ERRORS), []);
});

test('every code the contract names is in ERRORS', () => {
  const errors = contract.slice(contract.indexOf('**Errors.**'), contract.indexOf('**Tenant limit.**'));
  const table = errors.split('\n').filter(l => l.startsWith('|')).join('\n');
  const fields = ['error', 'message', 'hint', 'current'];   // the refusal's own fields, which the table's prose also names ("`hint` states the limit")
  const fromTable = matches(table, /`([a-z][a-z0-9_]+)`/g).filter(c => !fields.includes(c));
  const paired = matches(contract, /`\d{3} ([a-z][a-z0-9_]+)`/g);   // "`409 conflict`", anywhere in the contract
  const oauthLines = contract.split('\n').filter(l => /The OAuth codes are|The poll errors are/.test(l)).join('\n');
  const oauth = matches(oauthLines, /`([a-z][a-z0-9_]+)`/g);
  assert.ok(fromTable.length >= 20 && paired.length >= 30 && oauth.length >= 8, `found ${fromTable.length} table, ${paired.length} paired and ${oauth.length} OAuth codes: the contract's layout changed`);
  assert.deepEqual(missing([...fromTable, ...paired, ...oauth], ERRORS), []);
});

test('every code an in-repo server raises is in ERRORS', () => {
  // The contract does not yet name every code a server sends (forbidden, unauthenticated, …), so the servers are scanned too.
  // mcp_server.py is left out: it answers MCP tool calls, not HTTP, so a page never sees its codes.
  const dir = name => new URL(`../../servers/${name}`, here);
  const files = (name, ext) => readdirSync(dir(name)).filter(f => f.endsWith(ext) && f !== 'mcp_server.py').map(f => readFileSync(new URL(`${name}/${f}`, dir('')), 'utf8')).join('\n');
  const py = files('utotepy/utotepy/', '.py'), php = files('utote.php/', '.php');
  const fromPy = matches(py, /\bApiError\(\d{3}, "([a-z_]+)"/g), fromOauth = matches(py, /\berror\(\d{3}, "([a-z_]+)"/g);   // oauth.py's helper
  const fromPhp = matches(php, /\bApiError\(\d{3}, '([a-z_]+)'/g), fromReply = matches(php, /\breply\(\d{3}, \['error' => '([a-z_]+)'/g);   // the relay's 500
  assert.ok(fromPy.length >= 180 && fromOauth.length >= 7 && fromPhp.length >= 65 && fromReply.length >= 1,
    `found ${fromPy.length} utotepy, ${fromOauth.length} OAuth-helper, ${fromPhp.length} relay and ${fromReply.length} relay-reply refusals: the pattern no longer matches the code`);
  assert.deepEqual(missing([...fromPy, ...fromOauth, ...fromPhp, ...fromReply], ERRORS), []);
});

test('real refusals carry listed codes', async () => {
  assert.throws(() => segment('..'), e => ERRORS.includes(e.code) && e.code === 'invalid_key');
  assert.throws(() => normalizeSecretKey('DS1-short'), e => UNLOCK_ERRORS.includes(e.code) && e.code === 'bad_secret_key');
  const base = process.env.DS_BASE_URL;
  if (!base) return;   // run_adapter.sh sets it; the daemon check needs a store
  const r = await fetch(`${base}/ns/b1/errors/none/manifest`, { headers: { authorization: `Bearer ${process.env.DS_ROOT_TOKEN}` } });
  const body = await r.json();
  assert.equal(r.status, 404);
  assert.ok(ERRORS.includes(body.error), `the store refused with ${body.error}, which ERRORS does not list`);
});

test('VERSION is x.y.z, and the README and the CHANGELOG state it', () => {
  assert.match(VERSION, /^\d+\.\d+\.\d+$/);
  assert.ok(read('README.md').includes(`utote.js **${VERSION}**`), 'README');
  assert.match(read('CHANGELOG.md'), new RegExp(`^## ${VERSION.replaceAll('.', '\\.')} `, 'm'), 'CHANGELOG');
});
