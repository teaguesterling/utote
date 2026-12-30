<?php
// Spike relay: front controller. Every path comes here (php -S router script locally, .htaccess on Apache).
// The subset of CONTRACT.md that the planner app's adapter path needs, plus POST /grants so the conformance suite can run.
declare(strict_types=1);
ini_set('display_errors', '0');   // a warning in the body would break the JSON
require __DIR__ . '/lib.php';

$cors_origin = null;   // set once a request has proved it belongs to an origin, so a refusal after that is still readable

function header_value(string $name): ?string {
    $key = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
    if ($name === 'Authorization' && !isset($_SERVER[$key])) $key = 'REDIRECT_HTTP_AUTHORIZATION';   // Apache CGI after a rewrite
    return isset($_SERVER[$key]) ? (string)$_SERVER[$key] : null;
}

function reply(int $status, mixed $data, array $headers = []): never {
    global $cors_origin;
    http_response_code($status);
    header('Content-Type: application/json');
    $origin = header_value('Origin');
    if ($origin !== null) {
        header('Vary: Origin');
        // POST /invites tells a known origin only about a refused token. Otherwise its caller must hold invite or admin (CONTRACT §0).
        $known = (PATH !== '/invites' || $status === 401) && origin_known(PATH, $origin);
        $may = str_starts_with(PATH, '/grants') ? grants_cors($_SERVER['REQUEST_METHOD'], PATH, $origin)
            : !sensitive(PATH) && ($cors_origin === $origin || $known);
        if ($may) {
            header("Access-Control-Allow-Origin: $origin");
            header('Access-Control-Expose-Headers: ETag');
        }
    }
    foreach ($headers as $k => $v) header("$k: $v");
    echo enc($data);
    exit;
}

function refuse(ApiError $e): never {
    reply($e->status, ['error' => $e->code_, 'message' => $e->getMessage(), 'hint' => $e->hint] + $e->extra, $e->headers);
}

/** Routes that send no CORS headers (CONTRACT §0). */
function sensitive(string $path): bool {
    return $path !== '/connect/redeem' && (str_starts_with($path, '/grants') || str_starts_with($path, '/invites/') || str_starts_with($path, '/connect')
        || (bool)preg_match('#^/ns/[^/]+/[^/]+/[^/]+/(plans/[^/]+/(approve|rollback)|moved)$#', $path));
}

// CONTRACT §11 **The manage right**: an allow-list. A route lets manage through only where it calls this.
function manages(array $grant, string $ns): bool { return in_array('manage', $grant['rights'], true) && covers($grant['ns'], $ns); }

function may_invite(array $rights): bool { return (bool)array_intersect(['invite', 'admin', 'manage'], $rights); }

// CONTRACT §11 **The admin origin**: the two /grants calls of an admin page, from the admin_origin setting only, and only once a
// manage or admin grant lists it. A revoked or expired grant counts, so that its page can read why it is refused.
function grants_cors(string $method, string $path, string $origin): bool {
    if ($origin !== admin_origin()) return false;
    if (!($method === 'GET' && $path === '/grants') && !($method === 'DELETE' && preg_match('#^/grants/[^/]+$#D', $path))) return false;
    foreach (q('SELECT rights, origins FROM grants')->fetchAll() as $g) {
        $origins = json_decode($g['origins'], true);
        if (array_intersect(['manage', 'admin'], json_decode($g['rights'], true)) && is_array($origins) && in_array($origin, $origins, true)) return true;
    }
    return false;
}

function origin_known(string $path, string $origin): bool {
    if ($origin === 'null' || sensitive($path)) return false;
    if ($path === '/connect/redeem' || $path === '/oauth/token') return true;   // the code or the proof decides, at the POST
    $ns =preg_match('#^/ns/([^/]+/[^/]+/[^/]+)(/|$)#', $path, $m) ? $m[1] : null;
    $invites = $path === '/invites';   // known only where an inviting grant lists the origin by name: "first-use" does not count
    if ($ns === null && !$invites && !in_array($path, ['/whoami', '/ns'], true)) return false;
    foreach (q('SELECT ns, rights, origins, revoked, expires FROM grants')->fetchAll() as $g) {
        if ($ns !== null && !covers($g['ns'], $ns)) continue;
        if ($invites && !may_invite(json_decode($g['rights'], true))) continue;
        $origins = json_decode($g['origins'], true);
        $usable = !$invites && !$g['revoked'] && !expired($g['expires']);
        if (($origins === 'first-use' && $usable) || (is_array($origins) && in_array($origin, $origins, true))) return true;
    }
    return false;
}

function dpop_invalid(string $check): ApiError {
    $hint = $check === 'iat' ? DPOP_CLOCK_HINT : 'Sign a new proof for each request, with the key this grant is bound to.';
    return new ApiError(401, 'dpop_invalid', "the DPoP proof failed the $check check", $hint, [], ['WWW-Authenticate' => DPOP_CHALLENGE]);
}
function dpop_required(): ApiError {
    return new ApiError(401, 'dpop_required', 'this grant needs a DPoP proof from its key', DPOP_REQUIRED_HINT, [], ['WWW-Authenticate' => DPOP_CHALLENGE]);
}

/** The one DPoP header. PHP joins repeated headers with ", ", and a JWS holds no comma, so a comma means a second header. */
function proof_key(?string $token, ?string $jkt): string {
    $h = header_value('DPoP');
    if ($h === null || $h === '' || str_contains($h, ',')) throw new ProofError('format', 'send exactly one DPoP header');
    return verify_proof($h, $_SERVER['REQUEST_METHOD'], PATH, $token, $jkt);
}

function root_grant(): array {
    return ['id' => 'root', 'kind' => 'device', 'name' => 'root', 'ns' => '', 'rights' => ['admin'], 'origins' => [], 'expires' => null, 'revoked' => 0, 'jkt' => null, 'collections' => null];
}

function authenticate(): array {
    global $cors_origin;
    $header = header_value('Authorization') ?? '';
    $is_dpop = stripos($header, 'dpop ') === 0;
    $token = stripos($header, 'bearer ') === 0 ? substr($header, 7) : ($is_dpop ? substr($header, 5) : null);
    $grant = null;
    if ($token !== null && $token !== '') {
        $root = config()['root_token_sha256'];
        if ($root !== '' && hash_equals($root, digest($token))) $grant = root_grant();
        else if ($row = one('SELECT * FROM grants WHERE token_hash = ?', [digest($token)])) {
            $grant = $row; $grant['rights'] = json_decode($row['rights'], true); $grant['origins'] = json_decode($row['origins'], true);
            $grant['collections'] = $row['collections'] === null ? null : json_decode($row['collections']);
        }
    }
    if (!$grant) {
        if ($token) throw new ApiError(401, 'unauthenticated', 'this token is not valid', 'Check that it was copied whole and belongs to this store. An admin can issue a new grant.');
        throw new ApiError(401, 'unauthenticated', 'no token was sent', 'Send Authorization: Bearer <token>.');
    }
    if ($grant['revoked']) throw new ApiError(401, 'unauthenticated', 'this token was revoked', 'Ask an admin for a new grant.');
    if (expired($grant['expires'])) throw new ApiError(401, 'unauthenticated', 'this token has expired', 'Ask an admin for a new grant.');
    if (parent_limit($grant['parent'] ?? null) === false) throw new ApiError(401, 'unauthenticated', 'the grant that invited this one was revoked or has expired', 'Ask for a new invite.');
    if ($grant['jkt'] && !$is_dpop) throw dpop_required();
    if ($is_dpop || header_value('DPoP') !== null) {
        if (!$grant['jkt']) throw new ApiError(401, 'dpop_invalid', 'this grant is not bound to a key, so it takes no DPoP proof',
            'Send Authorization: Bearer <token>, and no DPoP header.', [], ['WWW-Authenticate' => DPOP_CHALLENGE]);
        try { proof_key($token, $grant['jkt']); } catch (ProofError $e) { throw dpop_invalid($e->check); }
    }
    $origin = header_value('Origin');
    if ($origin !== null) {
        $allowed = $grant['origins'];
        if ($origin === 'null' || $allowed === [] || (is_array($allowed) && !in_array($origin, $allowed, true))) {
            throw new ApiError(403, 'origin_refused', "this grant does not accept origin $origin", 'Connect the app from its own origin, or ask an admin for a grant.');
        }
        if ($allowed === 'first-use') q('UPDATE grants SET origins = ? WHERE id = ?', [enc([$origin]), $grant['id']]);
        $cors_origin = $origin;
    }
    return $grant;
}

// A grant with collections (CONTRACT §6) reaches only the collections it names in its own instance, and nothing outside documents:
// with no $col (kv, blobs, sql, inspect, grants, invites, init) it holds nothing. GET manifest is let through at its route.
function holds(array $grant, string $ns, string $right, ?string $col = null): bool {
    if (!covers($grant['ns'], $ns)) return false;
    $rights = $grant['rights'];
    if ($grant['collections'] !== null) {
        if ($col === null || $grant['ns'] !== $ns) return false;
        $rights = get_object_vars($grant['collections'])[$col] ?? [];
    }
    foreach ($rights as $r) if (in_array($right, EXPANSION[$r] ?? [], true)) return true;
    return false;
}

function allow(array $grant, string $ns, string $right, ?string $col = null): void {
    $where = $col === null ? $ns : "$ns/$col";
    if (!holds($grant, $ns, $right, $col)) throw new ApiError(403, 'forbidden', "this grant does not hold $right on $where", "Ask an admin for $right on $where.");
}

function read_body(int $limit = REQUEST_LIMIT): string {
    if ((int)($_SERVER['CONTENT_LENGTH'] ?? 0) > $limit) throw new ApiError(413, 'too_large', 'the request body is over the limit', "The limit is $limit bytes.");
    $raw = (string)file_get_contents('php://input', false, null, 0, $limit + 1);
    if (strlen($raw) > $limit) throw new ApiError(413, 'too_large', 'the request body is over the limit', "The limit is $limit bytes.");
    return $raw;
}

function if_version(): ?int {
    $v = header_value('If-Version');
    if ($v === null) return null;
    if (!preg_match('/^[0-9]{1,18}$/', $v)) throw new ApiError(422, 'invalid', "If-Version \"$v\" is not a whole number", 'Send the version you read, or 0 to create.');
    return (int)$v;
}

function namespace_info(string $ns, bool $lock = false): array {
    $row = one('SELECT * FROM namespaces WHERE ns = ?' . ($lock ? ' FOR UPDATE' : ''), [$ns]);
    if (!$row) throw new ApiError(404, 'not_initialized', "$ns has no manifest", "POST /ns/$ns/init with the app's manifest.");
    $row['manifest'] = json_decode($row['manifest']);
    return $row;
}

function collection_spec(array $info, string $col): stdClass {
    $spec = $info['manifest']->needs->docs->$col ?? null;
    if (!($spec instanceof stdClass)) throw new ApiError(404, 'unknown_collection', "no collection \"$col\" in the manifest", 'Declare it, then migrate.');
    return $spec;
}

function is_sealed(stdClass $spec): bool { return $spec->sealed ?? true; }

function doc_row(string $ns, string $col, string $key): ?array {
    return one('SELECT version, body, deleted, updated_at, updated_by FROM docs WHERE ns = ? AND collection = ? AND key_hash = ?', [$ns, $col, hash('sha256', $key, true)]);
}

// $insert: the writer holds insert and not write. It may only create where no document is live, and its conflict reply has no body,
// because insert holds no read (CONTRACT §6 insert).
function check_version(string $key, ?array $row, ?int $iv, bool $sealed, bool $insert = false): void {
    if ($iv === null) return;
    $live = $row && !$row['deleted'];
    $matches = $sealed ? ($row ? (int)$row['version'] === $iv : $iv === 0)
                       : (($iv === 0 && !$live) || ($iv > 0 && $live && (int)$row['version'] === $iv));
    if ($matches && !($insert && $live)) return;
    $current = null;
    if ($row) $current = $row['deleted'] ? ['key' => $key, 'version' => (int)$row['version'], 'deleted' => true]
        : ($insert ? ['key' => $key, 'version' => (int)$row['version']]
        : ['key' => $key, 'version' => (int)$row['version'], 'body' => json_decode($row['body']), 'updated_at' => $row['updated_at'], 'updated_by' => $row['updated_by']]);
    throw new ApiError(409, 'conflict', "$key is not at version $iv", 'Read current, resolve, and write with its version.', ['current' => $current]);
}

/** Shape only (port of dsd/engine.py check_envelope). The relay holds no key. */
function check_envelope(stdClass $spec, stdClass $body, int $version): void {
    $fields = array_keys(get_object_vars($body));
    $extra = array_values(array_diff($fields, ['clear', 'meta', 'sealed'])); sort($extra);
    $clear = $body->clear ?? null; $meta = $body->meta ?? null; $sealed = $body->sealed ?? null;
    $problem = null;
    if ($extra) $problem = "field \"{$extra[0]}\" would be readable: a body holds only clear, meta and sealed";
    elseif (!($clear instanceof stdClass) || !($meta instanceof stdClass) || !($sealed instanceof stdClass)) $problem = 'the body needs clear, meta and sealed as objects';
    elseif ($undeclared = array_diff(array_keys(get_object_vars($clear)), $spec->clear ?? [])) $problem = 'field "' . reset($undeclared) . '" would be readable, and it is not declared in clear';
    elseif (array_filter(get_object_vars($clear), fn($v) => !is_string($v))) $problem = 'clear values must be text';
    elseif (($meta->ver ?? null) !== $version) $problem = "meta.ver must be $version, the version this write creates";
    elseif (!is_int($sealed->v ?? null) || $sealed->v < 1) $problem = 'sealed.v must be a positive integer';
    elseif ($sealed->v > 1) return;
    else {
        $mk = array_keys(get_object_vars($meta)); sort($mk);
        if ($mk !== ['parents', 'ver']) $problem = 'meta holds exactly ver and parents, and all else belongs in sealed';
        else foreach (['alg', 'kid', 'iv', 'ct'] as $f) if (!is_string($sealed->$f ?? null) || $sealed->$f === '') { $problem = 'sealed needs alg, kid, iv and ct as text'; break; }
        if (!$problem && (!is_array($meta->parents) || array_filter($meta->parents, fn($p) => !is_string($p)))) $problem = 'meta.parents must be a list of hashes';
        if (!$problem) return;
    }
    throw new ApiError(422, 'not_sealed', "this collection is sealed: $problem", 'Encrypt the body in the client. Only fields named in clear may stay readable.');
}

function check_tenant(string $ns, string $incoming): void {
    $limit = (int)(config()['tenant_max_mb'] * MIB);
    if ($limit <= 0) return;
    $used = (int)one('SELECT COALESCE(SUM(LENGTH(body)), 0) AS n FROM docs WHERE ns = ? AND deleted = 0', [$ns])['n'];
    if ($used + strlen($incoming) > $limit) {
        throw new ApiError(413, 'tenant_limit', "$ns is at its tenant limit", sprintf('It holds %.2f MiB of its %.2f MiB limit. Delete data to make room. A delete always works.', $used / MIB, $limit / MIB));
    }
}

/** One write, under the namespace row lock: the version check, the seq and the row change happen with no other writer between.
 * $sealed_rules refuses what a sealed collection does not take. It gets the spec read under the lock, because an init may have sealed
 * the collection after the request arrived. */
function write_doc(string $ns, string $col, string $key, ?int $iv, array $grant, callable $sealed_rules, callable $make, bool $insert = false): array {
    return tx(function () use ($ns, $col, $key, $iv, $grant, $sealed_rules, $make, $insert) {
        $info = namespace_info($ns, true);   // read under the row lock, so an allow-plain off or a seal that lands first is seen
        $spec = collection_spec($info, $col);
        if (is_sealed($spec)) $sealed_rules($spec);
        if (!is_sealed($spec) && !$info['allow_plain']) {
            throw new ApiError(422, 'plain_not_allowed', "$col is not sealed, and the account for $ns does not allow plain collections",
                "The host could read this data. Seal the collection (useKeys in the app), or have the account owner turn plain collections on: php relay.php allow-plain $ns on.");
        }
        $row = doc_row($ns, $col, $key);
        check_version($key, $row, $iv, is_sealed($spec), $insert);
        $live = $row && !$row['deleted'];
        $body = $make($live ? json_decode($row['body']) : null);
        $encoded = enc($body);
        if (strlen($encoded) > DOC_LIMIT) throw new ApiError(413, 'too_large', 'document is over the limit', 'The limit is 1 MiB (1048576 bytes). Move large values to blobs.');
        check_tenant($ns, $encoded);   // after the version check, so a wrong If-Version keeps its own answer at the limit
        $version = ($row ? (int)$row['version'] : 0) + 1; $seq = (int)$info['seq'] + 1; $at = stamp();
        q('INSERT INTO docs (ns, collection, key_hash, k, version, body, deleted, updated_at, updated_by, seq) VALUES (?,?,?,?,?,?,0,?,?,?)
           ON DUPLICATE KEY UPDATE version = VALUES(version), body = VALUES(body), deleted = 0, updated_at = VALUES(updated_at), updated_by = VALUES(updated_by), seq = VALUES(seq)',
          [$ns, $col, hash('sha256', $key, true), $key, $version, $encoded, $at, $grant['name'], $seq]);
        q('UPDATE namespaces SET seq = ? WHERE ns = ?', [$seq, $ns]);
        return ['key' => $key, 'version' => $version, 'updated_at' => $at];
    });
}

// --- routes ---

function route_docs(string $ns, string $col, ?string $key): never {
    $method = $_SERVER['REQUEST_METHOD'];
    $grant = authenticate();
    // A PUT by a grant that holds insert and not write may only create (CONTRACT §6 insert). PATCH and DELETE need write.
    $insert = $method === 'PUT' && !holds($grant, $ns, 'write', $col) && holds($grant, $ns, 'insert', $col);
    if (!$insert) allow($grant, $ns, $method === 'GET' ? 'read' : 'write', $col);
    $info = namespace_info($ns);
    $spec = collection_spec($info, $col);
    if ($key !== null) {
        check_key($key);
        if (!preg_match(key_regex($spec->key), $key)) throw new ApiError(422, 'invalid_key', 'key ' . json_encode($key) . ' does not match ' . json_encode($spec->key), 'Use a key of that form.');
    }
    if ($key === null) {
        if ($method !== 'GET') throw new ApiError(405, 'invalid', "$method is not a method on a collection", 'Check the method and path against CONTRACT.md.');
        list_docs($ns, $col, $spec);
    }
    switch ($method) {
        case 'GET':
            $row = doc_row($ns, $col, $key);
            if (!$row || $row['deleted']) throw new ApiError(404, 'not_found', 'no document ' . json_encode($key), 'List the collection to find keys.');
            reply(200, ['key' => $key, 'version' => (int)$row['version'], 'body' => json_decode($row['body']), 'updated_at' => $row['updated_at'], 'updated_by' => $row['updated_by']]);
        case 'PUT':
            $iv = if_version();
            $body = parse_object(read_body());
            if ($insert && $iv === null) throw new ApiError(428, 'version_required', 'an insert creates only, so it needs If-Version', 'Send 0 to create, or the version of a deleted document.');
            $sealed_rules = function (stdClass $spec) use ($iv, $body) {
                if ($iv === null) throw new ApiError(428, 'version_required', 'a sealed write binds the version it creates, so this write needs If-Version', 'Read the document. Send its version, or 0 if it was never written.');
                check_envelope($spec, $body, $iv + 1);
            };
            reply(200, write_doc($ns, $col, $key, $iv, $grant, $sealed_rules, fn($old) => $body, $insert));
        case 'PATCH':
            $sealed_rules = fn($spec) => throw new ApiError(422, 'sealed_collection', "the server cannot merge into sealed collection $col", 'Read the document, decrypt it, merge, encrypt it, and PUT it with If-Version.');
            if (is_sealed($spec)) $sealed_rules($spec);   // also here, so this answer comes before one about the header or the body
            $iv = if_version();
            $patch = parse_object(read_body());
            reply(200, write_doc($ns, $col, $key, $iv, $grant, $sealed_rules, fn($old) => merge_patch($old ?? new stdClass(), $patch)));
        case 'DELETE':
            $iv = if_version();
            reply(200, tx(function () use ($ns, $col, $key, $iv, $grant) {
                $info = namespace_info($ns, true);
                $row = doc_row($ns, $col, $key);
                check_version($key, $row, $iv, is_sealed(collection_spec($info, $col)));
                if (!$row || $row['deleted']) throw new ApiError(404, 'not_found', 'no document ' . json_encode($key), 'List the collection to find keys.');
                $version = (int)$row['version'] + 1; $seq = (int)$info['seq'] + 1;
                q('UPDATE docs SET version = ?, body = NULL, deleted = 1, updated_at = ?, updated_by = ?, seq = ? WHERE ns = ? AND collection = ? AND key_hash = ?',
                  [$version, stamp(), $grant['name'], $seq, $ns, $col, hash('sha256', $key, true)]);
                q('UPDATE namespaces SET seq = ? WHERE ns = ?', [$seq, $ns]);
                return ['key' => $key, 'version' => $version, 'deleted' => true];
            }));
    }
    throw new ApiError(405, 'invalid', "$method is not a method on a document", 'Check the method and path against CONTRACT.md.');
}

function list_docs(string $ns, string $col, stdClass $spec): never {
    $limit = $_GET['limit'] ?? '1000';
    if (!is_string($limit) || !preg_match('/^[0-9]{1,4}$/', $limit) || (int)$limit < 1 || (int)$limit > 1000) throw new ApiError(422, 'invalid', 'limit ' . json_encode($limit) . ' is not from 1 to 1000', 'Send a limit from 1 to 1000.');
    $since = $_GET['since'] ?? null;
    if ($since !== null && (!is_string($since) || !preg_match('/^[0-9]{1,18}$/', $since))) throw new ApiError(422, 'invalid', 'cursor ' . json_encode($since) . ' is not valid', 'Pass a cursor from an earlier list, or 0.');
    if (isset($_GET['where'])) throw new ApiError(422, 'not_offered', 'this relay does not filter with where', 'List without where and filter in the client.');
    $prefix = $_GET['prefix'] ?? '';
    if (!is_string($prefix)) $prefix = '';
    $bodies = ($_GET['bodies'] ?? null) === '1';
    // One snapshot: the cursor and the rows come from the same moment, so a reader never misses a write that lands between two reads.
    [$rows, $cursor_now] = tx(function () use ($ns, $col, $prefix, $since, $limit) {
        $seq = (int)namespace_info($ns, true)['seq'];
        $sql = 'SELECT k, version, updated_at, deleted, body, seq FROM docs WHERE ns = ? AND collection = ?'; $p = [$ns, $col];
        if ($prefix !== '') { $sql .= ' AND LEFT(k, ?) = ?'; $p[] = strlen($prefix); $p[] = $prefix; }
        if ($since === null) $sql .= ' AND deleted = 0'; else { $sql .= ' AND seq > ?'; $p[] = (int)$since; }
        $sql .= ' ORDER BY seq LIMIT ' . ((int)$limit + 1);
        return [q($sql, $p)->fetchAll(), $seq];
    });
    $items = []; $spent = 0; $more = false; $last = null;
    foreach ($rows as $r) {
        if (count($items) === (int)$limit) { $more = true; break; }
        if ($r['deleted']) $item = ['key' => $r['k'], 'version' => (int)$r['version'], 'deleted' => true];
        else {
            $item = ['key' => $r['k'], 'version' => (int)$r['version'], 'updated_at' => $r['updated_at']];
            if ($bodies) {
                $spent += strlen($r['body']);
                if ($spent > BODIES_LIMIT && $items) { $more = true; break; }
                $item['body'] = json_decode($r['body']);
            }
        }
        $items[] = $item; $last = (int)$r['seq'];
    }
    reply(200, ['items' => $items, 'cursor' => (string)($more ? $last : $cursor_now), 'has_more' => $more]);
}

function check_rights(mixed $rights): array {
    if (!is_array($rights) || !$rights || array_diff($rights, array_diff(array_keys(EXPANSION), ['manage'])) || array_filter($rights, fn($r) => !is_string($r))) {
        throw new ApiError(422, 'invalid', 'rights ' . json_encode($rights) . ' are not valid', 'Use some of: ' . implode(', ', array_diff(array_keys(EXPANSION), ['manage'])) . '. Only the admin tool grants manage.');
    }
    return array_values($rights);
}

// CONTRACT §6 collections: {collection: [read|insert|write, ...]} for one instance, and rights must be exactly the rights it names.
function check_collections(mixed $collections, array $rights, string $ns): stdClass {
    $valid = $collections instanceof stdClass && get_object_vars($collections);
    foreach ($valid ? get_object_vars($collections) : [] as $named) {
        if (!is_array($named) || !$named || array_filter($named, fn($r) => !in_array($r, ['read', 'insert', 'write'], true))) $valid = false;
    }
    if (!$valid) throw new ApiError(422, 'invalid', 'collections must map each collection to some of read, insert and write', 'Send, for example, {"weeks": ["read"], "pending": ["insert"]}.');
    $named = array_unique(array_merge(...array_values(get_object_vars($collections))));
    if (array_diff($named, $rights) || array_diff($rights, $named)) throw new ApiError(422, 'invalid', 'rights must be exactly the rights that collections names', 'Make the two lists agree.');
    if (!valid_ns($ns, 3)) throw new ApiError(422, 'invalid', 'a grant with collections covers one instance', "Name one instance under $ns.");
    return $collections;
}

function connection_string(string $token, string $ns): string {
    $host = config()['public_host'] !== '' ? config()['public_host'] : (header_value('Host') ?? '');
    return "ds://$token@$host/$ns";
}

function route_grants(): never {
    $grant = authenticate();
    $method = $_SERVER['REQUEST_METHOD'];
    if (PATH === '/grants' && $method === 'POST') {
        $b = parse_object(read_body(65536));
        $ns = $b->ns ?? '';
        if (!is_string($ns) || ($ns !== '' && !valid_ns($ns))) throw new ApiError(422, 'invalid_namespace', json_encode($ns) . ' is not a namespace node', 'Each segment matches [a-z0-9][a-z0-9._-]{0,63}.');
        allow($grant, $ns, 'admin');
        $p = $b->principal ?? null;
        if (!($p instanceof stdClass) || !in_array($p->kind ?? null, ['human', 'device', 'agent'], true) || !is_string($p->name ?? null) || $p->name === '' || strlen($p->name) > 128) {
            throw new ApiError(422, 'invalid', 'principal needs a kind and a name of 1 to 128 characters', 'kind is human, device or agent.');
        }
        $rights = check_rights($b->rights ?? null);
        check_gives_admin($grant, $rights);
        $collections = property_exists($b, 'collections') ? check_collections($b->collections, $rights, $ns) : null;
        if (in_array('maintain', $rights, true) && !in_array('admin', $rights, true) && !valid_ns($ns, 3)) throw new ApiError(422, 'invalid', 'a maintain grant covers one instance', 'Name provider/app/instance.');
        if ($p->kind === 'agent' && in_array('admin', $rights, true)) throw new ApiError(422, 'invalid', 'an agent grant may not hold admin', 'Use write, or maintain for a plan a human approves.');
        $origins = $b->origins ?? ($p->kind === 'human' ? 'first-use' : []);
        if ($origins !== 'first-use' && !(is_array($origins) && !array_filter($origins, fn($o) => !is_string($o)))) throw new ApiError(422, 'invalid', 'origins must be a list or "first-use"', 'Name each origin, such as https://app.example.');
        $jkt = $b->jkt ?? null;
        if ($jkt !== null && !(is_string($jkt) && preg_match('/^[A-Za-z0-9_-]{43}$/D', $jkt))) throw new ApiError(422, 'invalid', 'jkt must be a key thumbprint: 43 characters of base64url', 'Send the RFC 7638 thumbprint of the public key, or leave jkt out.');
        $expires = default_expiry($rights);
        if (isset($b->expires)) {
            $t = is_string($b->expires) && preg_match('/(Z|[+-]\d\d:\d\d)$/', $b->expires) ? strtotime($b->expires) : false;
            if ($t === false) throw new ApiError(422, 'invalid', 'expires ' . json_encode($b->expires) . ' is not an RFC 3339 time with an offset', 'Use a form such as 2027-01-31T00:00:00Z.');
            $expires = stamp($t);
            if (in_array('maintain', $rights, true) && !in_array('admin', $rights, true) && $t > time() + 7 * 86400) throw new ApiError(422, 'invalid', 'a maintain grant may not last over 7 days', 'Name a nearer expiry.');
        }
        // One transaction, with the maker's row locked, so that a revoke of the maker waits for this grant and finds it, or comes
        // first and refuses it. root has no row.
        [$id, $token] = tx(function () use ($grant, $ns, $p, $rights, $origins, $expires, $jkt, $collections) {
            if ($grant['id'] !== 'root' && (one('SELECT revoked FROM grants WHERE id = ? FOR UPDATE', [$grant['id']])['revoked'] ?? 1)) {
                throw new ApiError(401, 'unauthenticated', 'this token was revoked', 'Ask an admin for a new grant.');
            }
            return add_grant($ns, $p->kind, $p->name, $rights, $origins, $expires, $jkt, $collections, null, $grant['id']);
        });
        reply(200, ['id' => $id, 'token' => $token, 'connection_string' => connection_string($token, $ns), 'expires' => $expires, 'origins' => $origins]);
    }
    if (PATH === '/grants' && $method === 'GET') {
        $ns = is_string($_GET['ns'] ?? null) ? $_GET['ns'] : '';
        if ($ns === '' && $grant['ns'] !== '') throw new ApiError(403, 'forbidden', 'with no ns, this lists the whole store, and this grant does not cover it', "Add ?ns={$grant['ns']}.");
        if (!manages($grant, $ns)) allow($grant, $ns, 'admin');
        $items = [];
        foreach (q('SELECT id, kind, name, ns, rights, origins, created, expires, collections, parent, made_by FROM grants WHERE revoked = 0')->fetchAll() as $g) {
            if (covers($ns, $g['ns'])) $items[] = ['id' => $g['id'], 'principal' => ['kind' => $g['kind'], 'name' => $g['name']], 'ns' => $g['ns'],
                'rights' => json_decode($g['rights']), 'origins' => json_decode($g['origins']), 'created' => $g['created'], 'expires' => $g['expires'], 'last_used' => null]
                + ($g['collections'] === null ? [] : ['collections' => json_decode($g['collections'])])
                + array_filter(['invited_by' => $g['parent'], 'made_by' => $g['made_by']], fn($v) => $v !== null);
        }
        reply(200, ['items' => $items]);
    }
    if (preg_match('#^/grants/([^/]+)$#', PATH, $m) && $method === 'DELETE') {
        $row = one('SELECT ns, rights FROM grants WHERE id = ?', [$m[1]]);
        if (!$row) throw new ApiError(404, 'not_found', "no grant {$m[1]}", 'GET /grants lists grants.');
        // manage revokes itself, or a grant under its node that holds neither admin nor manage.
        $plain = $m[1] === $grant['id'] || !array_intersect(['admin', 'manage'], json_decode($row['rights'], true));
        if (!($plain && manages($grant, $row['ns']))) allow($grant, $row['ns'], 'admin');
        q('UPDATE grants SET revoked = 1 WHERE id = ?', [$m[1]]);
        reply(200, ['id' => $m[1], 'revoked' => true]);
    }
    throw new ApiError(404, 'not_found', "no route $method " . PATH, 'Check the method and path against CONTRACT.md.');
}

function same_site_only(): void {
    $site = header_value('Sec-Fetch-Site');
    if ($site !== null && !in_array($site, ['same-origin', 'none'], true)) throw new ApiError(403, 'cross_site', 'this route refuses cross-site requests', "Open the provider's own page.");
    $origin = header_value('Origin');
    if ($origin !== null && (parse_url($origin, PHP_URL_HOST) . (parse_url($origin, PHP_URL_PORT) ? ':' . parse_url($origin, PHP_URL_PORT) : '')) !== header_value('Host')) {
        throw new ApiError(403, 'cross_site', 'this route refuses requests from other origins', "Open the provider's own page.");
    }
}

/** On a relay, a grant that has an expiry cannot give admin (CONTRACT §11), so an admin tool's key cannot renew itself. */
function check_gives_admin(array $grant, array $rights): void {
    if ($grant['expires'] !== null && in_array('admin', $rights, true)) {
        throw new ApiError(403, 'forbidden', 'a grant that has an expiry cannot give admin', 'Make the admin key with the admin tool on the host.');
    }
}

function route_invites(): never {
    global $cors_origin;
    $method = $_SERVER['REQUEST_METHOD'];
    if (PATH === '/invites' && $method === 'POST') {
        $grant = authenticate();
        if (!may_invite($grant['rights'])) $cors_origin = null;   // so its refusal carries no CORS (CONTRACT §0)
        $b = parse_object(read_body(65536));
        $ns = $b->ns ?? '';
        if (!is_string($ns) || !valid_ns($ns)) throw new ApiError(422, 'invalid_namespace', json_encode($ns) . ' is not a namespace node', 'Each segment matches [a-z0-9][a-z0-9._-]{0,63}.');
        $admin = holds($grant, $ns, 'admin');
        $manager = manages($grant, $ns);
        if (!$admin && !$manager && !($grant['ns'] === $ns && in_array('invite', $grant['rights'], true))) {
            throw new ApiError(403, 'forbidden', "this grant holds neither admin on $ns nor invite on exactly $ns", "Ask an admin for the invite right on exactly $ns.");
        }
        // Then the shape (422), then the limits of the invite right (CONTRACT §6 invite).
        $rights = check_rights($b->rights ?? null);
        if (in_array('maintain', $rights, true) && !in_array('admin', $rights, true) && !valid_ns($ns, 3)) throw new ApiError(422, 'invalid', 'a maintain grant covers one instance', 'Name provider/app/instance.');
        if (property_exists($b, 'collections')) throw new ApiError(422, 'not_offered', 'an invite carries no collections', 'Mint a scoped grant with POST /grants instead.');
        // A relay has no /connect page, so its invite is an out-of-band code (CONTRACT §7, §11), minted as `relay.php invite` mints one:
        // single use, for the return origin only, at most 24 hours, and the url is the link form on the app's own page.
        $uses = property_exists($b, 'max_uses') ? $b->max_uses : 1;
        if (!is_int($uses)) throw new ApiError(422, 'invalid', 'max_uses ' . json_encode($uses) . ' is not a whole number', 'Send max_uses 1, or leave it out.');
        $target = $b->return ?? null;
        if ($target === null) throw new ApiError(422, 'invalid', 'a relay invite needs return: the page the link opens', 'Send return, the https:// URL of the app page.');
        $origin = safe_return($target);
        if (!$origin) throw new ApiError(422, 'invalid', 'return is not safe', 'return must be https://, or http://localhost.');
        $asked = null;
        if (isset($b->expires)) {
            $asked = is_string($b->expires) && preg_match('/(Z|[+-]\d\d:\d\d)$/', $b->expires) ? strtotime($b->expires) : false;
            if ($asked === false) throw new ApiError(422, 'invalid', 'expires is not an RFC 3339 time with an offset', 'Use a form such as 2027-01-31T00:00:00Z.');
        }
        $has_days = property_exists($b, 'grant_days'); $days = $b->grant_days ?? null;
        if ($has_days && !(is_int($days) && $days >= 1 && $days <= 365)) throw new ApiError(422, 'invalid', 'grant_days is not a whole number from 1 to 365', 'Send 1 to 365, or leave it out.');
        $parent = null; $made_by = null; $name = 'invited device';
        if ($admin || $manager) {
            check_gives_admin($grant, $rights);
            $plain = !array_diff($rights, ['read', 'write', 'invite']);
            if (!$admin && !$plain) throw new ApiError(403, 'forbidden', 'manage invites only read, write and invite', 'Ask for some of: read, write, invite.');
            if ($has_days && !$plain) throw new ApiError(422, 'invalid', 'grant_days goes only with read, write and invite', 'Leave grant_days out, or ask for fewer rights.');
            if (property_exists($b, 'name')) {
                $name = $b->name;
                if (!is_string($name) || $name === '' || strlen($name) > 128) throw new ApiError(422, 'invalid', 'name must be 1 to 128 characters', 'Name the new device, or leave name out.');
            }
            $made_by = $grant['id'];
            if (!$admin) $days ??= 365;
            if ($uses !== 1) throw new ApiError(422, 'invalid', "max_uses $uses is not 1: a relay invite is single use", 'Send max_uses 1, or leave it out.');
            if ($asked > time() + 86400) throw new ApiError(422, 'invalid', 'a relay invite lasts at most 24 hours', 'Name an expiry within 24 hours.');
        } else {
            $no = fn(string $why, string $hint) => throw new ApiError(403, 'forbidden', $why, $hint);
            if ($has_days) $no('an invite from the invite right takes no grant_days', 'Leave grant_days out.');
            $most = array_values(array_diff(expand($grant['rights']), ['invite', 'maintain', 'admin']));
            if (array_diff($rights, $most)) $no('an invite hands out no more than the rights of its maker, and never invite, maintain or admin', 'Ask for some of: ' . implode(', ', $most) . '.');
            if ($uses !== 1) $no('an invite from the invite right is single use', 'Send max_uses 1, or leave it out.');
            if ($asked > time() + 86400) $no('an invite lasts at most 24 hours', 'Name an expiry within 24 hours.');
            if (!is_array($grant['origins']) || !in_array($origin, $grant['origins'], true)) $no("this grant does not list the origin of return, $origin", 'Return to the page this device connected from.');
            $parent = $grant['id'];
        }
        $expires = $asked ?? time() + (int)(min(24.0, config()['invite_hours']) * 3600);
        if ($parent !== null && $grant['expires'] !== null) $expires = min($expires, strtotime($grant['expires']));
        $host = config()['public_host'] ?: header_value('Host');
        $code = new_secret();
        q('INSERT INTO codes (code_hash, ns, rights, origin, human, expires, used, jkt, parent, made_by, grant_days) VALUES (?,?,?,?,?,?,0,NULL,?,?,?)',
          [digest($code), $ns, enc($rights), $origin, $name, stamp($expires), $parent, $made_by, $days]);
        reply(200, ['code' => $code, 'url' => explode('#', $target)[0] . "#code=$code&invite=1&host=$host"]);
    }
    if (preg_match('#^/invites/([^/]+)/redeem$#', PATH, $m) && $method === 'POST') {
        same_site_only();
        $b = parse_object(read_body(65536));
        $code = $m[1];
        $p = $b->principal ?? new stdClass();
        if (!($p instanceof stdClass) || !is_string($p->name ?? 'guest') || ($p->name ?? 'guest') === '' || strlen($p->name ?? 'guest') > 128 || !in_array($p->kind ?? 'human', ['human', 'device', 'agent'], true)) {
            throw new ApiError(422, 'invalid', 'principal needs a kind and a name of 1 to 128 characters', 'kind is human, device or agent.');
        }
        $name = $p->name ?? 'guest';
        reply(200, tx(function () use ($code, $name) {
            $row = one('SELECT * FROM invites WHERE code_hash = ? FOR UPDATE', [digest($code)]);
            if (!$row || $row['uses_left'] < 1 || expired($row['expires'])) throw new ApiError(410, 'invite_used', 'this invite is used, expired or unknown', 'Ask for a new invite.');
            q('UPDATE invites SET uses_left = uses_left - 1 WHERE code_hash = ?', [digest($code)]);
            $rights = json_decode($row['rights'], true);
            if ($row['target']) {
                $connect = new_secret();
                q('INSERT INTO codes (code_hash, ns, rights, origin, human, expires, used, jkt) VALUES (?,?,?,?,?,?,0,NULL)',
                  [digest($connect), $row['ns'], $row['rights'], safe_return($row['target']), $name, stamp(time() + 300)]);
                $host = config()['public_host'] ?: header_value('Host');
                return ['redirect' => explode('#', $row['target'])[0] . "#code=$connect&invite=1&host=$host"];
            }
            [$id, $token] = add_grant($row['ns'], 'human', $name, $rights, 'first-use', default_expiry($rights));
            return ['id' => $id, 'token' => $token, 'connection_string' => connection_string($token, $row['ns'])];
        }));
    }
    throw new ApiError(404, 'not_found', "no route $method " . PATH, 'Check the method and path against CONTRACT.md.');
}

/** Spends a code and makes its grant, for POST /connect/redeem and the authorization_code grant (CONTRACT §7, §12). $gone is the
 * route's refusal for a used, expired or unknown code. A refusal does not spend the code. Returns [token, ns, rights, expires]. */
function spend_code(string $code, mixed $verifier, mixed $redirect_uri, ApiError $gone): array {
    global $cors_origin;
    $row = one('SELECT * FROM codes WHERE code_hash = ?', [digest($code)]);
    $limit = $row ? parent_limit($row['parent'] ?? null) : null;   // a code of a revoked or expired inviter returns as used (CONTRACT §6)
    if (!$row || $row['used'] || expired($row['expires']) || $limit === false) throw $gone;
    $origin = header_value('Origin');
    if ($origin !== $row['origin']) throw new ApiError(403, 'origin_refused', 'this code belongs to another origin', 'Redeem it from the page it was sent to.');
    $cors_origin = $origin;
    // PKCE (CONTRACT §12). A code with a challenge needs its verifier, and a code with none takes none, which stops a downgrade.
    $challenge = $row['challenge'] ?? null;
    $matches = $challenge === null ? $verifier === null
        : is_string($verifier) && preg_match('/^[A-Za-z0-9._~-]{43,128}$/D', $verifier) && hash_equals($challenge, b64url(hash('sha256', $verifier, true)));
    if (!$matches) throw new ApiError(400, 'invalid_grant', $challenge === null ? 'this code takes no code_verifier' : 'this code needs its own code_verifier', 'Finish the sign-in in the tab that started it.');
    if ($redirect_uri !== null && $redirect_uri !== ($row['target'] ?? null)) throw new ApiError(400, 'invalid_grant', 'redirect_uri is not the return URL of this code', 'Send the same return URL, or leave redirect_uri out.');
    // Every code on a relay needs a DPoP proof when it is redeemed (CONTRACT §11). So every grant made here is bound to a key: a
    // leaked link or code redeemed with curl and no key gets nothing (owner, 2026-11-11).
    if (header_value('DPoP') === null)throw new ApiError(401, 'dpop_required', 'redeeming this code needs a DPoP proof from a key on this device',
        'Open the link in a browser that can keep a key, not a private window. The code is not spent.', [], ['WWW-Authenticate' => DPOP_CHALLENGE]);
    try { $jkt = proof_key(null, $row['jkt']); }
    catch (ProofError $e) { if ($row['jkt'] && $e->check === 'key') throw dpop_required(); throw dpop_invalid($e->check); }
    $rights = json_decode($row['rights'], true);
    return tx(function () use ($row, $code, $rights, $origin, $jkt, $limit, $gone) {
        // The conditional update spends the code once, even if two redeems race.
        if (q('UPDATE codes SET used = 1 WHERE code_hash = ? AND used = 0', [digest($code)])->rowCount() !== 1) throw $gone;
        // Fail closed until relay.php schema runs. With no grant_days an admin tool's admin code would get no expiry, and with no
        // made_by a grant would lose its maker. The throw rolls the transaction back, so the code stays unspent.
        foreach (['grant_days', 'made_by'] as $column)
            if (!array_key_exists($column, $row)) throw new RuntimeException("codes.$column is missing: run relay.php schema");
        // A revoke of the maker voids its unused codes (CONTRACT §11). The lock makes a revoke wait for this grant, so that
        // `revoke --made-too` finds it. root has no row here.
        if ($row['made_by'] !== null && (one('SELECT revoked FROM grants WHERE id = ? FOR UPDATE', [$row['made_by']])['revoked'] ?? 0)) throw $gone;
        $expires = $row['grant_days'] === null ? default_expiry($rights) : stamp(time() + 86400 * (int)$row['grant_days']);
        if ($limit !== null && ($expires === null || $limit < $expires)) $expires = $limit;
        [, $token] = add_grant($row['ns'], 'human', $row['human'], $rights, [$origin], $expires, $jkt, null, $row['parent'] ?? null, $row['made_by'] ?? null);
        return [$token, $row['ns'], $rights, $expires];
    });
}

function route_redeem(): never {
    $b = parse_object(read_body(65536));
    $code = is_scalar($b->code ?? null) ? (string)$b->code : '';
    [$token, $ns, $rights] = spend_code($code, $b->code_verifier ?? null, null,
        new ApiError(410, 'code_used', 'this code is used, expired or unknown', 'Start the connect flow again.'));
    reply(200, ['token' => $token, 'connection_string' => connection_string($token, $ns), 'ns' => $ns, 'rights' => $rights]);
}

/** POST /oauth/token, authorization_code only (CONTRACT §11, §12). A relay issues no refresh token. */
function route_token(): never {
    try {
        $type = $_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? '';
        if (strtolower(trim(explode(';', $type)[0])) !== 'application/x-www-form-urlencoded') throw new ApiError(400, 'invalid_request', 'the token request is a form body', 'Send Content-Type: application/x-www-form-urlencoded.');
        parse_str(read_body(65536), $f);
        if (!is_string($f['grant_type'] ?? null)) throw new ApiError(400, 'invalid_request', 'grant_type is missing', 'Send grant_type=authorization_code.');
        if ($f['grant_type'] !== 'authorization_code') throw new ApiError(400, 'unsupported_grant_type', 'this relay offers only the authorization_code grant', 'Send grant_type=authorization_code, or connect the device again.');
        if (!is_string($f['code'] ?? null)) throw new ApiError(400, 'invalid_request', 'code is missing', 'Send the code from the redirect or the invite link.');
        [$token, $ns, $rights, $expires] = spend_code($f['code'], $f['code_verifier'] ?? null, $f['redirect_uri'] ?? null,
            new ApiError(400, 'invalid_grant', 'this code is used, expired or unknown', 'Start the connect flow again.'));
        reply(200, ['access_token' => $token, 'token_type' => 'DPoP'] + ($expires === null ? [] : ['expires_in' => max(0, strtotime($expires) - time())])
            + ['scope' => implode(' ', array_map(fn($r) => "$ns:$r", $rights)), 'ns' => $ns, 'connection_string' => connection_string($token, $ns)],
            ['Cache-Control' => 'no-store']);
    } catch (ApiError $e) {
        if ($e->code_ !== 'origin_refused') $e->extra += ['error_description' => $e->getMessage()];   // OAuth's error form (§12)
        throw $e;
    }
}

// --- the connect page (CONTRACT §11) ---

/** Served once the admin tool has mapped a sign-in name (relay.php signin). Until then the relay leaves these routes out. */
function connect_served(): bool { return one('SELECT ns FROM signins LIMIT 1') !== null; }

// The connect page's password prompt (CONTRACT §11): wrong tries allowed per client address and per sign-in name, and how long the
// count and a lock last. The address limit is the lower one, so that one address alone cannot lock a name.
const SIGNIN_ADDRESS_TRIES = 5;
const SIGNIN_NAME_TRIES = 10;
const SIGNIN_LOCK_SECONDS = 900;

/** The address that a limit counts: an IPv4 address, or the /64 of an IPv6 one, which one client holds whole. No forwarding header. */
function client_net(): string {
    $raw = @inet_pton((string)($_SERVER['REMOTE_ADDR'] ?? ''));
    if ($raw === false) return 'unknown';
    if (strlen($raw) === 16) $raw = str_starts_with($raw, str_repeat("\0", 10) . "\xff\xff") ? substr($raw, 12) : substr($raw, 0, 8);
    return bin2hex($raw);
}

/** Counts a try before the password is checked, so that tries sent together cannot pass the limit. A right password gives it back. */
function signin_try(string $subject, int $limit): void {
    $now = time(); $until = $now + SIGNIN_LOCK_SECONDS;
    $row = tx(function () use ($subject, $limit, $now, $until) {
        // Left to right: the second assignment sees the new fails. The limit-th try starts the full lock.
        q('INSERT INTO signin_tries (subject, fails, until_at) VALUES (?,1,?) ON DUPLICATE KEY UPDATE '
            . 'fails = IF(until_at <= ?, 1, fails + 1), until_at = IF(until_at <= ? OR fails = ?, ?, until_at)', [$subject, $until, $now, $now, $limit, $until]);
        return one('SELECT fails, until_at FROM signin_tries WHERE subject = ?', [$subject]);
    });
    if ($row['fails'] <= $limit) return;
    $wait = max(1, (int)$row['until_at'] - $now);
    throw new ApiError(429, 'too_many_attempts', 'too many failed sign-ins, so sign-in is locked for now',
        'Wait ' . (int)ceil($wait / 60) . ' minutes and try again. An invite link still works.', [], ['Retry-After' => (string)$wait]);
}

/** The name whose password this request holds, checked here against the password file, within the limits. */
function password_login(): string {
    $file = (string)config()['signin_users'];
    if ($file === '' || !is_readable($file)) throw new ApiError(401, 'unauthenticated', 'nobody is signed in', 'This host has no sign-in set up: open an invite link instead.');
    $ask = fn(string $why) => new ApiError(401, 'unauthenticated', $why, 'Sign in with your name and password, or open an invite link.', [],
        ['WWW-Authenticate' => 'Basic realm="utote sign-in", charset="UTF-8"']);
    $header = header_value('Authorization') ?? '';
    $pair = stripos($header, 'basic ') === 0 ? base64_decode(substr($header, 6), true) : false;
    if ($pair === false || !str_contains($pair, ':')) throw $ask('nobody is signed in');
    [$login, $password] = explode(':', $pair, 2);
    $subjects = ['ip:' . client_net(), 'name:' . hash('sha256', $login)];
    signin_try($subjects[0], SIGNIN_ADDRESS_TRIES);   // first, so that a locked address adds nothing to a name
    signin_try($subjects[1], SIGNIN_NAME_TRIES);
    $hash = null;
    foreach (file($file, FILE_IGNORE_NEW_LINES) ?: [] as $line) {
        $parts = explode(':', $line, 2);
        if (count($parts) === 2 && $parts[0] === $login) { $hash = $parts[1]; break; }
    }
    // Only a cost-5 bcrypt hash signs in. Any other entry is an unknown name: a weak format never opens, and no name answers slower
    // or faster than another. An unknown name costs a check too, so the time does not say which names exist.
    if ($hash !== null && !str_starts_with($hash, '$2y$05$')) $hash = null;
    $right = password_verify($password, $hash ?? '$2y$05$qUsfMX55VONaHJMfIDi9x.YYHORUW9N9G05oaHmXeNboL8G3JTwua');
    if ($hash === null || !$right) throw $ask('that name or password is wrong');
    q('UPDATE signin_tries SET fails = fails - 1 WHERE subject IN (?,?) AND fails > 0', $subjects);
    q('DELETE FROM signin_tries WHERE until_at <= ?', [time()]);
    return $login;
}

/** The signed-in person, and the namespace nodes they administer. The relay checks the password itself, so that each try meets its
 * limit. Only the test router trusts REMOTE_USER. A client's headers arrive as HTTP_*, so they never count there either. */
function signed_in_person(): array {
    if (config()['signin_trust_remote_user']) {
        $login = (string)($_SERVER['REMOTE_USER'] ?? '');
        if ($login === '') $login = (string)($_SERVER['REDIRECT_REMOTE_USER'] ?? '');
        if ($login === '') throw new ApiError(401, 'unauthenticated', 'nobody is signed in', 'Sign in when the host asks. If it asks for no password, its sign-in is not set up: open an invite link instead.');
    } else $login = password_login();
    $nodes = q('SELECT ns FROM signins WHERE login = ? ORDER BY ns', [$login])->fetchAll(PDO::FETCH_COLUMN);
    if (!$nodes) throw new ApiError(403, 'forbidden', 'this sign-in has no account on this relay', 'Ask the owner to map your sign-in name with the admin tool.');
    return [$login, $nodes];
}

/** GET /connect. The person arrives by a navigation from the app, so a cross-site request is expected here. Only the button approves. */
function connect_page(): never {
    [$login, $nodes] = signed_in_person();
    $app = $_GET['app'] ?? null; $target = $_GET['return'] ?? null;
    $origin = safe_return($target);
    if (!is_string($app) || !valid_ns($app, 1) || !$origin) throw new ApiError(422, 'invalid', 'app and a safe return URL are required', 'return must be https://, or http://localhost.');
    $manifest = $_GET['manifest'] ?? null;
    if ($manifest !== null && safe_return($manifest) !== $origin) throw new ApiError(422, 'invalid', 'the manifest must be an absolute URL on the origin of return', "Pass an absolute URL, such as new URL('datastore.json', location.href).href.");
    $mine = fn(string $ns) => (bool)array_filter($nodes, fn($n) => covers($n, $ns));
    $have = array_values(array_filter(q('SELECT ns FROM namespaces WHERE app = ? ORDER BY ns', [$app])->fetchAll(PDO::FETCH_COLUMN), $mine));
    // With no instance yet, suggest one under the first node that can hold this app.
    $guess = $have[0] ?? null;
    foreach ($nodes as $n) {
        if ($guess !== null) break;
        $parts = explode('/', $n);
        if (count($parts) === 1) $guess = "$n/$app/main";
        else if ($parts[1] === $app) $guess = count($parts) === 2 ? "$n/main" : $n;
    }
    if ($guess === null) throw new ApiError(403, 'forbidden', "your sign-in administers no instance of $app", 'Ask the owner to map your sign-in name to an account.');
    $text = fn(?string $v) => htmlspecialchars((string)$v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $given = fn(string $k) => is_string($_GET[$k] ?? null) ? $_GET[$k] : null;
    $data = json_encode(['app' => $app, 'return' => $target, 'manifest' => $manifest, 'dpop_jkt' => $given('dpop_jkt'),
        'code_challenge' => $given('code_challenge'), 'code_challenge_method' => $given('code_challenge_method')],
        JSON_HEX_TAG | JSON_HEX_AMP | JSON_INVALID_UTF8_SUBSTITUTE | JSON_THROW_ON_ERROR);
    $options = implode('', array_map(fn($ns) => '<option value="' . $text($ns) . '">', $have));
    $nonce = new_secret(16);
    header('Content-Type: text/html; charset=utf-8');
    // Nothing loads from elsewhere but the app's own manifest, and nothing can frame a page that hands out access.
    header("Content-Security-Policy: default-src 'none'; script-src 'nonce-$nonce'; style-src 'nonce-$nonce'; connect-src 'self'" . ($manifest === null ? '' : " $origin") . "; form-action 'none'; base-uri 'none'; frame-ancestors 'none'");
    header('X-Frame-Options: DENY'); header('Referrer-Policy: no-referrer'); header('Cache-Control: no-store');
    echo <<<HTML
<!doctype html><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Connect {$text($app)}</title><style nonce="$nonce">body{font:16px/1.5 system-ui;max-width:32rem;margin:2rem auto;padding:0 1rem;overflow-wrap:anywhere}
input:not([type=checkbox]){font:inherit;width:100%;box-sizing:border-box}button{font:inherit;padding:.7em 1.2em}#m{color:#a33}</style>
<h1>Connect {$text($app)}</h1>
<p>Signed in as <b>{$text($login)}</b>.</p>
<p>The app <b>{$text($app)}</b> at <b>{$text($origin)}</b> asks to <b>read and write</b> your documents in this namespace.</p>
<form id=f><p><label>Namespace <input id=ns required autocapitalize=none autocomplete=off list=have value="{$text($guess)}"></label><datalist id=have>$options</datalist></p>
<p><label><input type=checkbox id=inv> This device may also invite other devices</label></p>
<p><button>Connect to {$text($origin)}</button></p></form><p id=m role=alert></p>
<script nonce="$nonce">const c = $data;
const loaded = c.manifest ? fetch(c.manifest).then(r => r.ok ? r.json() : null).catch(() => null) : Promise.resolve(null);
document.getElementById('f').onsubmit = async e => {
  e.preventDefault();
  const m = document.getElementById('m'); m.textContent = '';
  const rights = ['read', 'write']; if (document.getElementById('inv').checked) rights.push('invite');
  const body = {app: c.app, return: c.return, ns: document.getElementById('ns').value.trim(), rights};
  for (const k of ['dpop_jkt', 'code_challenge', 'code_challenge_method']) if (c[k] !== null) body[k] = c[k];
  const manifest = await loaded; if (manifest) body.manifest = manifest;
  try {
    const r = await fetch('/connect/approve', {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
    const j = await r.json();
    if (r.ok) location = j.redirect;
    else m.textContent = j.message + '. ' + j.hint + (c.manifest && !manifest ? " This page could not read the app's manifest." : '');
  } catch { m.textContent = 'The store did not answer. Try again.'; }
};</script>
HTML;
    exit;
}

/** POST /connect/approve: the person's one decision. Every check comes before init, so a refusal makes nothing. */
function connect_approve(): never {
    same_site_only();
    // A cross-site form can send text/plain with no preflight. A JSON body cannot cross sites without one.
    $type = $_SERVER['CONTENT_TYPE'] ?? $_SERVER['HTTP_CONTENT_TYPE'] ?? '';
    if (strtolower(trim(explode(';', $type)[0])) !== 'application/json') throw new ApiError(415, 'unsupported_media_type', 'this route takes a body of type application/json', 'Send the body with Content-Type: application/json.');
    [$login, $nodes] = signed_in_person();
    $b = parse_object(read_body(REQUEST_LIMIT));
    $ns = $b->ns ?? null; $target = $b->return ?? null;
    $origin = safe_return($target);
    if (!$origin) throw new ApiError(422, 'invalid', 'return is not safe', 'return must be https://, or http://localhost.');
    if (!is_string($ns) || preg_match('/\s/', $ns) || !valid_ns($ns, 3)) throw new ApiError(422, 'invalid_namespace', json_encode($ns) . ' is not a namespace', 'Use provider/app/instance, in lower case.');
    if (!array_filter($nodes, fn($n) => covers($n, $ns))) throw new ApiError(403, 'forbidden', "your sign-in does not administer $ns", 'Name a namespace under your own account: ' . implode(', ', $nodes) . '.');
    if (($b->app ?? null) !== explode('/', $ns)[1]) throw new ApiError(422, 'invalid_namespace', "$ns is not a namespace of this app", 'The second segment is the app name.');
    $rights = $b->rights ?? null;
    if (!is_array($rights) || array_filter($rights, fn($r) => !in_array($r, ['read', 'write', 'invite'], true) ? [$r] : false) || !array_intersect(['read', 'write'], $rights)) {
        throw new ApiError(422, 'not_offered', 'this page grants read, write and invite, with read or write', 'Send rights such as ["read", "write"].');
    }
    $b64 = fn($v) => is_string($v) && preg_match('/^[A-Za-z0-9_-]{43}$/D', $v);
    $jkt = $b->dpop_jkt ?? null; $challenge = $b->code_challenge ?? null; $how = $b->code_challenge_method ?? null;
    if ($jkt !== null && !$b64($jkt)) throw new ApiError(422, 'invalid', 'dpop_jkt must be a key thumbprint: 43 characters of base64url', 'Send the RFC 7638 thumbprint, or leave dpop_jkt out.');
    if (($challenge !== null || $how !== null) && !($b64($challenge) && $how === 'S256')) throw new ApiError(422, 'invalid', 'code_challenge needs 43 characters of base64url and code_challenge_method S256', 'Send both, or neither.');
    // init for a new namespace only. The page does not say it changes a schema, and any origin can name any app (CONTRACT §11).
    if (!one('SELECT ns FROM namespaces WHERE ns = ?', [$ns])) {
        if (!isset($b->manifest)) throw new ApiError(422, 'invalid', "$ns is new, and a new namespace needs the app's manifest", 'Open this page from the app, with manifest in the link.');
        init_namespace($ns, $b->manifest, new_only: true);
    }
    $code = new_secret();
    $return = explode('#', $target)[0];
    q('INSERT INTO codes (code_hash, ns, rights, origin, human, expires, used, jkt, challenge, target) VALUES (?,?,?,?,?,?,0,?,?,?)',
      [digest($code), $ns, enc(array_values(array_unique($rights))), $origin, $login, stamp(time() + 300), $jkt, $challenge, $return]);
    reply(200, ['redirect' => "$return#code=$code"]);
}

// --- dispatch ---

try {
    $raw_path = explode('?', $_SERVER['REQUEST_URI'] ?? '/', 2)[0];
    define('PATH', rawurldecode($raw_path));
    $method = $_SERVER['REQUEST_METHOD'];
    // A page for people at "/", which the contract does not use. It runs before the host check, and it reads no request data.
    if (PATH === '/' && ($method === 'GET' || $method === 'HEAD')) { require __DIR__ . '/status.php'; exit; }
    $host = strtolower(preg_replace('/:\d+$/', '', header_value('Host') ?? ''));
    if (!in_array($host, config()['hosts'], true)) throw new ApiError(403, 'bad_host', "this provider does not answer for \"$host\"", "Use the provider's configured host.");
    if (preg_match('/[\x00-\x1f\x7f]/', PATH)) throw new ApiError(422, 'invalid_key', 'the path holds a control character', 'Remove it.');
    $origin = header_value('Origin');
    if ($method === 'OPTIONS' && $origin !== null && header_value('Access-Control-Request-Method') !== null) {
        header('Vary: Origin');
        $asked = (string)header_value('Access-Control-Request-Method');
        if (!(str_starts_with(PATH, '/grants') ? grants_cors($asked, PATH, $origin) : origin_known(PATH, $origin))) { http_response_code(403); exit; }
        http_response_code(204);
        header("Access-Control-Allow-Origin: $origin");
        header('Access-Control-Expose-Headers: ETag');
        // On /grants only the asked method (grants_cors allows only GET or DELETE). This does not stop a POST: a browser needs no
        // permission for that method, and the cached Allow-Headers cover it. The /grants dispatch below refuses it.
        header('Access-Control-Allow-Methods: ' . (str_starts_with(PATH, '/grants') ? $asked : 'GET, PUT, PATCH, POST, DELETE'));
        header('Access-Control-Allow-Headers: Authorization, Content-Type, If-Version, DPoP');
        header('Access-Control-Max-Age: 300');
        exit;
    }
    if (PATH === '/whoami' && $method === 'GET') {
        $g = authenticate();
        // The account is the grant's namespace. A grant above one namespace, or on one not initialized, has no single answer: null.
        $acct = valid_ns($g['ns'], 3) ? one('SELECT allow_plain FROM namespaces WHERE ns = ?', [$g['ns']]) : null;
        // CONTRACT §11: a relay says so. This relay has one account per instance, so the account id is that instance's path.
        reply(200, ['principal' => ['kind' => $g['kind'], 'name' => $g['name']], 'profile' => 'relay', 'capabilities' => ['docs'], 'bound' => (bool)$g['jkt'],
                    'allow_plain' => $acct ? (bool)$acct['allow_plain'] : null, 'account' => $acct ? $g['ns'] : null,
                    'grants' => [['ns' => $g['ns'], 'rights' => expand($g['rights'])] + ($g['collections'] === null ? [] : ['collections' => $g['collections']])]]);
    }
    if (PATH === '/ns' && $method === 'GET') {
        $g = authenticate();
        $items = [];
        foreach (q('SELECT ns, app, schema_v, allow_plain FROM namespaces ORDER BY ns')->fetchAll() as $n) {
            if (covers($g['ns'], $n['ns'])) $items[] = ['ns' => $n['ns'], 'app' => $n['app'], 'schema' => (int)$n['schema_v'], 'rights' => expand($g['rights']), 'allow_plain' => (bool)$n['allow_plain']];
        }
        reply(200, ['items' => $items]);
    }
    if (PATH === '/connect/redeem' && $method === 'POST') route_redeem();
    if (PATH === '/oauth/token' && $method === 'POST') route_token();
    if (str_starts_with(PATH, '/grants')) {
        // CONTRACT §11: the admin origin gets GET and DELETE only. Refused here, before the token check, so nothing is written.
        if (admin_origin() !== '' && $origin === admin_origin() && !in_array($method, ['GET', 'DELETE', 'OPTIONS'], true)) {
            throw new ApiError(403, 'forbidden', "the admin origin cannot send $method to /grants", 'Make a grant with the admin tool on the host.');
        }
        route_grants();
    }
    if (str_starts_with(PATH, '/invites')) route_invites();
    if (preg_match('#^/ns/([^/]+)/([^/]+)/([^/]+)/(.+)$#s', PATH, $m)) {
        $ns = "$m[1]/$m[2]/$m[3]"; $rest = $m[4];
        if (!valid_ns($ns, 3)) throw new ApiError(422, 'invalid_namespace', json_encode($ns) . ' is not a namespace', 'Each segment matches [a-z0-9][a-z0-9._-]{0,63}.');
        if (preg_match('#^docs/([^/]+)(?:/(.*))?$#s', $rest, $d)) route_docs($ns, $d[1], isset($d[2]) ? $d[2] : null);
        if ($rest === 'init' && $method === 'POST') {
            $g = authenticate(); $manager = manages($g, $ns);
            if (!$manager) allow($g, $ns, 'admin');
            elseif (one('SELECT ns FROM namespaces WHERE ns = ?', [$ns])) throw new ApiError(403, 'forbidden', "manage only starts a new namespace, and $ns exists", 'Ask an admin to change its manifest.');
            [$app, $schema, $skipped] = init_namespace($ns, parse_json(read_body(REQUEST_LIMIT)), new_only: $manager);
            reply(200, ['app' => $app, 'schema' => $schema, 'skipped' => $skipped]);
        }
        if ($rest === 'settings' && $method === 'PUT') {
            // CONTRACT §11: the account's plain-data setting. The admin CLI's allow-plain does the same on the host.
            $g = authenticate(); $manager = manages($g, $ns);
            if (!$manager) allow($g, $ns, 'admin');
            $b = parse_object(read_body(4096));
            if (array_keys(get_object_vars($b)) !== ['allow_plain'] || !is_bool($b->allow_plain)) {
                throw new ApiError(422, 'invalid', 'the body is {"allow_plain": true} or {"allow_plain": false}', 'Send one boolean and no other field.');
            }
            if (!one('SELECT ns FROM namespaces WHERE ns = ?', [$ns])) throw new ApiError(404, 'not_found', "$ns is not initialized", 'Run init first.');
            tx(function () use ($ns, $b, $manager) {
                namespace_info($ns, true);   // the row lock write_doc takes, so no first document lands between the check and the change
                if ($manager && one('SELECT ns FROM docs WHERE ns = ? LIMIT 1', [$ns])) throw new ApiError(403, 'forbidden', "manage sets this only before the first document, and $ns has had one", 'Ask an admin to change it.');
                q('UPDATE namespaces SET allow_plain = ? WHERE ns = ?', [$b->allow_plain ? 1 : 0, $ns]);
            });
            reply(200, ['allow_plain' => $b->allow_plain]);
        }
        if ($rest === 'manifest' && $method === 'GET') {
            // A collections grant reads its own instance's manifest (CONTRACT §6): unlock needs the keyring and clear fields. Structure, not data.
            $g = authenticate();
            if ($g['collections'] === null || $g['ns'] !== $ns) allow($g, $ns, 'read');
            $info = namespace_info($ns);
            $out = $info['manifest']; $out->initialized_at = $info['initialized_at'];
            reply(200, $out);
        }
        if ($rest === 'inspect' && $method === 'GET') {
            allow(authenticate(), $ns, 'read');
            $limit = (int)(config()['tenant_max_mb'] * MIB) ?: null;
            $info = one('SELECT app, schema_v, manifest FROM namespaces WHERE ns = ?', [$ns]);
            $used = (int)one('SELECT COALESCE(SUM(LENGTH(body)), 0) AS n FROM docs WHERE ns = ? AND deleted = 0', [$ns])['n'];
            $cols = new stdClass();
            if ($info) {
                foreach (array_keys(get_object_vars(json_decode($info['manifest'])->needs->docs ?? new stdClass())) as $c) $cols->$c = ['count' => 0];
                foreach (q('SELECT collection, COUNT(*) AS n FROM docs WHERE ns = ? AND deleted = 0 GROUP BY collection', [$ns])->fetchAll() as $r) $cols->{$r['collection']} = ['count' => (int)$r['n']];
            }
            reply(200, ['app' => $info['app'] ?? null, 'schema' => isset($info) ? (int)$info['schema_v'] : null, 'kv' => ['count' => 0], 'collections' => $cols,
                        'blobs' => new stdClass(), 'sql' => ['tables' => []], 'usage' => ['bytes' => $used, 'limit_bytes' => $limit], 'moved' => false]);
        }
        if (preg_match('#^(kv|blobs|sql)(/|$)#', $rest, $c)) {
            allow(authenticate(), $ns, in_array($method, ['GET', 'HEAD'], true) || $c[1] === 'sql' ? 'read' : 'write');
            throw new ApiError(404, 'capability_not_declared', "this relay does not offer {$c[1]}", 'The relay holds documents only. Use a full provider for kv, blobs and sql.');
        }
    }
    if (PATH === '/connect' || str_starts_with(PATH, '/connect/')) {
        $served = connect_served();
        if ($served) {
            // An app reads this 405, with CORS, as "this host has a connect page". Without one it is the 404 below (CONTRACT §11).
            if (PATH === '/connect/redeem' && ($method === 'GET' || $method === 'HEAD')) throw new ApiError(405, 'invalid', "$method is not a method on this route", 'POST the code.', [], ['Allow' => 'POST']);
            if (PATH === '/connect' && ($method === 'GET' || $method === 'HEAD') && !isset($_GET['invite']) && !isset($_GET['user_code'])) connect_page();
            if (PATH === '/connect/approve' && $method === 'POST') connect_approve();
        }
        // CONTRACT §11: a route a relay leaves out is capability_not_declared, never not_found.
        throw new ApiError(404, 'capability_not_declared', $served ? 'this relay does not offer this page' : 'this relay has no sign-in page, so an app cannot connect by address',
            'Open an invite link on this device. The owner makes one on a connected phone with the invite right, or with the admin tool.');
    }
    throw new ApiError(404, 'not_found', "no route $method " . PATH, 'Check the method and path against CONTRACT.md. This relay offers a subset.');
} catch (ApiError $e) {
    refuse($e);
} catch (Throwable $e) {
    error_log('relay: ' . $e);
    reply(500, ['error' => 'internal', 'message' => 'the relay failed', 'hint' => 'Try again. If it persists, check the relay log.']);
}
