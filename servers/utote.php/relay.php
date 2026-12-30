<?php
// Spike relay: admin CLI. Runs on the host with the same config as index.php. Nothing here goes over HTTP,
// so no admin secret is ever in a request. Commands:
//   php relay.php schema                                   create the tables
//   php relay.php root-hash <token>                        print the sha256 to put in root_token_sha256
//   php relay.php init <ns> <manifest.json or ->           apply an app's manifest (needs.sql is dropped, see the report)
//   php relay.php invite <ns> <read|write>[,invite] <app-url> [name]  print a link that joins one device
//   php relay.php admin-invite <manage|admin> <name> [node] [key-thumbprint]  print a 10 minute link for an admin page key; admin needs the thumbprint, and node "" is the whole relay
//   php relay.php allow-invite <grant-id>                  let a connected device invite others (CONTRACT §6 invite)
//   php relay.php allow-plain <ns> on|off                let this account's host hold collections it can read (off by default)
//   php relay.php signin <login> <node> on|off           map a sign-in name to an account, for the connect page (README)
//   php relay.php signins                                list the sign-in names and their nodes
//   php relay.php grant <ns> <device|agent> <read|write> <name> [origin ...]  print a connection string for a machine or agent
//   php relay.php grants <ns>                              list live grants
//   php relay.php revoke <grant-id> [--made-too]           revoke a grant; --made-too also all that it made or invited
//   php relay.php dump                                     print every table as JSON lines, for a backup
declare(strict_types=1);
if (PHP_SAPI !== 'cli') { http_response_code(404); exit; }
require __DIR__ . '/lib.php';

function fail(string $m): never { fwrite(STDERR, "relay: $m\n"); exit(1); }
$args = array_slice($argv, 1);
$cmd = array_shift($args) ?? 'help';

try {
    switch ($cmd) {
        case 'schema':
            foreach (array_filter(array_map('trim', explode(';', preg_replace('/--[^\n]*/', '', file_get_contents(__DIR__ . '/schema.sql'))))) as $stmt) db()->exec($stmt);
            // A table made before a column existed: CREATE TABLE IF NOT EXISTS leaves it as it was, so add the column once.
            $parent = 'VARCHAR(32) CHARACTER SET ascii COLLATE ascii_bin NULL';
            foreach ([['grants', 'collections', 'TEXT NULL'], ['grants', 'parent', $parent], ['codes', 'parent', $parent],
                      ['codes', 'challenge', 'CHAR(43) CHARACTER SET ascii COLLATE ascii_bin NULL'], ['codes', 'target', 'TEXT NULL'],
                      ['grants', 'made_by', $parent], ['codes', 'made_by', $parent], ['codes', 'grant_days', 'INT NULL']] as [$table, $column, $type]) {
                if (!db()->query("SHOW COLUMNS FROM $table LIKE '$column'")->fetch()) { db()->exec("ALTER TABLE $table ADD COLUMN $column $type"); echo "added $table.$column\n"; }
            }
            echo "schema applied\n";
            break;
        case 'root-hash':
            echo digest($args[0] ?? fail('root-hash <token>')), "\n";
            break;
        case 'init':
            [$ns, $file] = $args + [null, null];
            if (!$ns || !$file || !valid_ns($ns, 3)) fail('init <provider/app/instance> <manifest.json>');
            $m = parse_json((string)file_get_contents($file === "-" ? "php://stdin" : $file));
            if ($m instanceof stdClass && isset($m->needs->sql)) { unset($m->needs->sql); fwrite(STDERR, "relay: dropped needs.sql: this relay has no sql\n"); }
            [$app, $schema, $skipped] = init_namespace($ns, $m);
            echo "initialized $ns: app $app, schema $schema", $skipped ? ', skipped ' . implode(', ', $skipped) : '', "\n";
            break;
        case 'invite':
            // A connect code, written here and not through /connect/approve, because the relay has no sign-in page. The adapter's
            // fromLocation reads #code=…&invite=1&host=…, asks confirmInvite, and redeems it with a DPoP proof that binds the grant to its key.
            [$ns, $right, $url, $name] = $args + [null, null, null, 'invited device'];
            if (!$ns || !valid_ns($ns, 3) || !preg_match('/^(read|write)(,invite)?$/D', (string)$right) || !$url) fail('invite <provider/app/instance> <read|write>[,invite] <app-url> [name]');
            $origin = safe_return($url) ?? fail('app-url must be https://, or http://localhost');
            if (!one('SELECT ns FROM namespaces WHERE ns = ?', [$ns])) fail("$ns is not initialized: run init first");
            $host = config()['public_host'] ?: fail('set public_host: the link names it, and connection strings carry it');
            $code = new_secret();
            $hours = config()['invite_hours'];
            q('INSERT INTO codes (code_hash, ns, rights, origin, human, expires, used, jkt) VALUES (?,?,?,?,?,?,0,NULL)',
              [digest($code), $ns, enc(explode(',', $right)), $origin, $name, stamp(time() + (int)($hours * 3600))]);
            echo explode('#', $url)[0] . "#code=$code&invite=1&host=$host\n";
            fwrite(STDERR, "single use, for $origin, expires in {$hours} h\n");
            break;
        case 'admin-invite':
            // The only maker of manage (CONTRACT §11 **The manage right**). An empty node is the whole relay. The grant lasts 90 days.
            [$right, $name, $node, $jkt] = $args + [null, null, '', null];
            if (!in_array($right, ['manage', 'admin'], true) || !is_string($name) || $name === '' || strlen($name) > 128 || ($node !== '' && !valid_ns($node))
                || ($jkt !== null && !preg_match('/^[A-Za-z0-9_-]{43}$/D', $jkt))) fail('admin-invite <manage|admin> <name of 1 to 128 characters> [node, or ""] [key thumbprint of 43 characters]');
            if ($right === 'admin' && $jkt === null) fail('admin-invite admin needs the key thumbprint of the device: an admin link is never unbound');
            $host = config()['public_host'] ?: fail('set public_host: the link names it');
            if (config()['admin_origin'] !== '' && admin_origin() === '') fail('admin_origin must be an origin such as https://admin.example, with no path and no final slash');
            $origin = admin_origin() ?: relay_origin($host); $code = new_secret();
            q('INSERT INTO codes (code_hash, ns, rights, origin, human, expires, used, jkt, grant_days) VALUES (?,?,?,?,?,?,0,?,90)',
              [digest($code), $node, enc([$right]), $origin, $name, stamp(time() + 600), $jkt]);
            echo $origin, admin_origin() === '' ? '/admin' : '/', "#code=$code&invite=1&host=$host\n";
            fwrite(STDERR, "single use, $right on " . ($node === '' ? 'the whole relay' : $node) . ($jkt === null ? '' : ', bound to one key') . ", expires in 10 minutes\n");
            break;
        case 'allow-invite':
            // Adds the right to a grant that exists, so an owner's phone need not join again and no secret is made.
            $id = $args[0] ?? fail('allow-invite <grant-id>');
            $g = one('SELECT * FROM grants WHERE id = ?', [$id]) ?? fail('no such grant');
            if ($g['revoked'] || expired($g['expires'])) fail('that grant is revoked or expired');
            if ($g['parent'] !== null) fail('that grant was invited by another device, and invites do not chain');
            if (in_array('manage', json_decode($g['rights'], true), true)) fail('a manage grant holds no other right');
            $origins = json_decode($g['origins'], true);
            if (!valid_ns($g['ns'], 3) || $g['collections'] !== null || !is_array($origins) || !$origins) fail('invite needs a grant on one instance, with no collections, that lists a browser origin');
            $rights = array_values(array_unique([...json_decode($g['rights'], true), 'invite']));
            q('UPDATE grants SET rights = ? WHERE id = ?', [enc($rights), $id]);
            echo "grant $id \"{$g['name']}\" on {$g['ns']} now holds ", implode(', ', $rights), ', from ', implode(' ', $origins), "\n";
            break;
        case 'signin':
            // Who may use the connect page. The web server checks the password; this says which namespaces that name administers.
            [$login, $node, $state] = $args + [null, null, null];
            if (!$login || !preg_match('/^[^\x00-\x20\x7f:]{1,128}$/D', $login) || !$node || !valid_ns($node) || !in_array($state, ['on', 'off'], true)) fail('signin <login> <provider[/app[/instance]]> on|off');
            if ($state === 'on') q('INSERT IGNORE INTO signins (login, ns) VALUES (?,?)', [$login, $node]);
            else q('DELETE FROM signins WHERE login = ? AND ns = ?', [$login, $node]);
            echo "signin $state: $login on $node\n";
            break;
        case 'signins':
            foreach (q('SELECT login, ns FROM signins ORDER BY login, ns')->fetchAll() as $r) echo "{$r['login']}  {$r['ns']}\n";
            break;
        case 'allow-plain':
            [$ns, $state] = $args + [null, null];
            if (!$ns || !in_array($state, ['on', 'off'], true)) fail('allow-plain <provider/app/instance> on|off');
            if (!one('SELECT ns FROM namespaces WHERE ns = ?', [$ns])) fail("$ns is not initialized: run init first");
            q('UPDATE namespaces SET allow_plain = ? WHERE ns = ?', [$state === 'on' ? 1 : 0, $ns]);
            echo "allow_plain $state for $ns", $state === 'on' ? ': the host can read the documents in its plain collections' : '', "\n";
            break;
        case 'grants':
            foreach (q('SELECT id, kind, name, ns, rights, expires, jkt, made_by FROM grants WHERE revoked = 0 ORDER BY created')->fetchAll() as $g) {
                if (covers($args[0] ?? '', $g['ns'])) printf("%s  %-6s %-24s %-40s %s  expires %s  %s%s\n", $g['id'], $g['kind'], $g['name'], $g['ns'], $g['rights'], $g['expires'] ?? 'never', $g['jkt'] ? 'key-bound' : 'bearer', $g['made_by'] ? "  made by {$g['made_by']}" : '');
            }
            break;
        case 'grant':
            // A bearer grant for a machine or an agent. stdout carries only the connection string, so a caller can send it straight
            // to a mode-600 file; the id and expiry go to stderr. No admin and no maintain: an owner mints those with care, not here.
            [$ns, $kind, $right, $name] = $args + [null, null, null, null];
            $origins = array_slice($args, 4);
            if (!$ns || !valid_ns($ns, 3) || !in_array($kind, ['device', 'agent'], true) || !in_array($right, ['read', 'write'], true) || !is_string($name) || $name === '' || strlen($name) > 128) {
                fail('grant <provider/app/instance> <device|agent> <read|write> <name of 1 to 128 characters> [origin ...]');
            }
            foreach ($origins as $i => $o) $origins[$i] = (safe_return($o) ?? fail("origin $o must be https://, or http://localhost"));
            if (!one('SELECT ns FROM namespaces WHERE ns = ?', [$ns])) fail("$ns is not initialized: run init first");
            $host = config()['public_host'] ?: fail('set public_host: connection strings carry it');
            $rights = [$right];   // as invite stores it: write includes read (EXPANSION)
            $expires = default_expiry($rights);
            [$id, $token] = add_grant($ns, $kind, $name, $rights, array_values(array_unique($origins)), $expires);
            echo "ds://$token@$host/$ns\n";
            fwrite(STDERR, "grant $id: $kind \"$name\", " . implode('+', $rights) . " on $ns, expires $expires" . ($origins ? ', origins ' . implode(' ', $origins) : ', no browser origin') . "\n");
            break;
        case 'dump':
            db()->exec('SET TRANSACTION ISOLATION LEVEL REPEATABLE READ'); db()->beginTransaction();
            foreach (db()->query('SHOW TABLES')->fetchAll(PDO::FETCH_COLUMN) as $t) {
                echo json_encode(['table' => $t, 'create' => db()->query("SHOW CREATE TABLE `$t`")->fetch(PDO::FETCH_NUM)[1]]), "\n";
                foreach (db()->query("SELECT * FROM `$t`") as $row) {
                    foreach ($row as $k => $v) if (is_string($v) && !mb_check_encoding($v, 'UTF-8')) $row[$k] = ['b64' => base64_encode($v)];
                    echo json_encode(['table' => $t, 'row' => $row], JSON_THROW_ON_ERROR | JSON_UNESCAPED_SLASHES), "\n";
                }
            }
            db()->commit();
            break;
        case 'revoke':
            // --made-too is the revoke after a theft: it also ends each grant that this one made or invited, through the whole chain.
            // Their unused codes end with them. It also takes a grant that is revoked already, so it can run again.
            [$id, $flag] = $args + [null, null];
            if (!$id || count($args) > 2 || ($flag !== null && $flag !== '--made-too')) fail('revoke <grant-id> [--made-too]');
            if ($flag === null) {
                $n = q('UPDATE grants SET revoked = 1 WHERE id = ?', [$id])->rowCount();
                echo $n ? "revoked\n" : fail('no such grant');
                break;
            }
            if (!one('SELECT id FROM grants WHERE id = ?', [$id])) fail('no such grant');
            $all = [$id];
            for ($i = 0; $i < count($all); $i++) {
                q('UPDATE grants SET revoked = 1 WHERE id = ?', [$all[$i]]);   // first, so it makes nothing more
                foreach (q('SELECT id FROM grants WHERE made_by = ? OR parent = ?', [$all[$i], $all[$i]])->fetchAll() as $g) {
                    if (!in_array($g['id'], $all, true)) $all[] = $g['id'];
                }
            }
            echo 'revoked ', implode(' ', $all), ': ', count($all) - 1, " made by $id\n";
            break;
        default:
            echo preg_replace('/^\/\/ ?/m', '', implode("\n", array_slice(file(__FILE__, FILE_IGNORE_NEW_LINES), 1, 15))), "\n";
    }
} catch (ApiError $e) {
    fail("{$e->code_}: {$e->getMessage()} ({$e->hint})");
}
