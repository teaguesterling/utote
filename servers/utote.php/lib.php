<?php
// Spike relay: shared code for index.php (HTTP) and relay.php (admin CLI). THROWAWAY. See the spike report for the subset and departures.
declare(strict_types=1);

const MIB = 1048576;
const DOC_LIMIT = MIB;
const BODIES_LIMIT = 8 * MIB;
const REQUEST_LIMIT = 8 * MIB;
const IAT_WINDOW = 300;
const REPLAY_WINDOW = 600;
const SEGMENT = '/^[a-z0-9][a-z0-9._-]{0,63}$/';
const PLACEHOLDERS = ['monday' => '\d{4}-\d{2}-\d{2}', 'id' => '[A-Za-z0-9_-]{1,64}'];
const EXPANSION = ['read' => ['read'], 'insert' => ['insert'], 'write' => ['read', 'write'], 'maintain' => ['read', 'maintain'],
                   'invite' => ['invite'], 'manage' => ['manage'], 'admin' => ['read', 'write', 'maintain', 'admin']];
const JSON_OUT = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_PRESERVE_ZERO_FRACTION;
const DPOP_CHALLENGE = 'DPoP error="invalid_dpop_proof", algs="ES256"';
const DPOP_REQUIRED_HINT = 'This token works only with the key it was issued to. Connect this device again.';
const DPOP_CLOCK_HINT = "This device's clock is more than 5 minutes off. Correct the clock, then try again.";

final class ApiError extends Exception {
    public function __construct(public int $status, public string $code_, string $message, public string $hint,
                                public array $extra = [], public array $headers = []) { parent::__construct($message); }
}

// --- configuration: config.local.php if present (shared host), otherwise RELAY_* environment variables (local podman) ---

function config(): array {
    static $c = null;
    if ($c !== null) return $c;
    $file = __DIR__ . '/config.local.php';
    $given = is_file($file) ? require $file : [];
    $env = fn($name, $default) => getenv($name) !== false ? getenv($name) : $default;
    $c = $given + [
        'db_dsn' => $env('RELAY_DB_DSN', 'mysql:host=127.0.0.1;port=3306;dbname=relay;charset=utf8mb4'),
        'db_user' => $env('RELAY_DB_USER', 'relay'),
        'db_pass' => $env('RELAY_DB_PASS', ''),
        // Host names this relay answers for, with no port. The proof's htu host must be one of these or public_host.
        'hosts' => array_filter(array_map('trim', explode(',', $env('RELAY_HOSTS', 'localhost,127.0.0.1')))),
        'public_host' => $env('RELAY_PUBLIC_HOST', ''),      // host[:port] that goes into connection strings
        // sha256 hex of the root token. Unset means no root token. The token itself is never stored here.
        'root_token_sha256' => $env('RELAY_ROOT_TOKEN_SHA256', ''),
        'tenant_max_mb' => (float)$env('RELAY_TENANT_MAX_MB', '0'),   // 0 is no limit
        // The one other origin that the admin page may live on (CONTRACT §11 **The admin origin**), such as https://admin.example.
        'admin_origin' => $env('RELAY_ADMIN_ORIGIN', ''),
        // The connect page's password file (htpasswd -B), outside the docroot. Unset, nobody can sign in.
        'signin_users' => $env('RELAY_SIGNIN_USERS', ''),
        // FOR TEST RUNS ONLY (e2e/signin-router.php): take REMOTE_USER as signed in. It skips the password and its rate limit.
        'signin_trust_remote_user' => $env('RELAY_SIGNIN_TRUST_REMOTE_USER', '0') === '1',
        'invite_hours' => (float)$env('RELAY_INVITE_HOURS', '24'),
        // FOR TEST RUNS ONLY: init turns allow_plain on, so the conformance suite (all plain collections) can reach the docs routes.
        'test_allow_plain_at_init' => $env('RELAY_TEST_ALLOW_PLAIN_AT_INIT', '0') === '1',
    ];
    return $c;
}

function db(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        $c = config();
        $pdo = new PDO($c['db_dsn'], $c['db_user'], $c['db_pass'], [PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC]);
    }
    return $pdo;
}

function q(string $sql, array $params = []): PDOStatement { $s = db()->prepare($sql); $s->execute($params); return $s; }
function one(string $sql, array $params = []): ?array { $r = q($sql, $params)->fetch(); return $r === false ? null : $r; }

function tx(callable $work) {
    db()->beginTransaction();
    try { $out = $work(); db()->commit(); return $out; }
    catch (Throwable $e) { if (db()->inTransaction()) db()->rollBack(); throw $e; }
}

// --- small helpers ---

function stamp(?int $t = null): string { return gmdate('Y-m-d\TH:i:s\Z', $t ?? time()); }
function expired(?string $s): bool { return $s !== null && $s <= stamp(); }   // one fixed format, so text order is time order
function digest(string $s): string { return hash('sha256', $s); }
function b64url(string $raw): string { return rtrim(strtr(base64_encode($raw), '+/', '-_'), '='); }
function new_secret(int $bytes = 32): string { return b64url(random_bytes($bytes)); }

/** Strict base64url: the alphabet only, and only the canonical form. Throws ValueError. */
function unb64(mixed $s): string {
    if (!is_string($s) || !preg_match('/^[A-Za-z0-9_-]*$/', $s) || strlen($s) % 4 === 1) throw new ValueError('not base64url');
    $raw = base64_decode(strtr($s, '-_', '+/') . str_repeat('=', (4 - strlen($s) % 4) % 4), true);
    if ($raw === false || b64url($raw) !== $s) throw new ValueError('not canonical base64url');
    return $raw;
}

function covers(string $grant_ns, string $target): bool {
    if ($grant_ns === '') return true;
    $have = explode('/', $grant_ns); $want = explode('/', $target);
    return array_slice($want, 0, count($have)) === $have;
}

function valid_ns(string $path, ?int $depth = null): bool {
    $parts = explode('/', $path);
    if (($depth !== null && count($parts) !== $depth) || count($parts) > 3) return false;
    foreach ($parts as $p) if (!preg_match(SEGMENT, $p)) return false;
    return true;
}

function expand(array $rights): array {
    $out = [];
    foreach ($rights as $r) foreach (EXPANSION[$r] ?? [] as $x) $out[$x] = true;
    $out = array_keys($out); sort($out); return $out;
}

// --- JSON that keeps {} and [] apart: objects decode to stdClass ---

function parse_json(string $raw): mixed {
    try { $v = json_decode($raw, false, 512, JSON_THROW_ON_ERROR); }
    catch (JsonException $e) { throw new ApiError(422, 'invalid', 'the body is not usable JSON: ' . $e->getMessage(), 'Send a JSON object.'); }
    // A number that overflows decodes to INF, which cannot be returned. Encoding again finds it.
    if (json_encode($v, JSON_OUT) === false) throw new ApiError(422, 'invalid', 'the body holds a value that cannot be returned', 'Send finite numbers.');
    return $v;
}

function parse_object(string $raw): stdClass {
    $v = parse_json($raw);
    if (!($v instanceof stdClass)) throw new ApiError(422, 'invalid', 'the body must be a JSON object', 'Send a JSON object.');
    return $v;
}

function enc(mixed $v): string { return json_encode($v, JSON_OUT | JSON_THROW_ON_ERROR); }

/** RFC 7386 over stdClass. */
function merge_patch(mixed $target, mixed $patch): mixed {
    if (!($patch instanceof stdClass)) return $patch;
    $out = $target instanceof stdClass ? clone $target : new stdClass();
    foreach (get_object_vars($patch) as $name => $value) {
        if ($value === null) unset($out->$name);
        else $out->$name = merge_patch($out->$name ?? null, $value);
    }
    return $out;
}

// --- keys (CONTRACT §0 Keys) ---

function check_key(string $key): void {
    $segments = explode('/', $key);
    if ($key === '' || preg_match('/[\x00-\x1f\x7f]/', $key) || array_intersect($segments, ['', '.', '..'])) {
        throw new ApiError(422, 'invalid_key', 'key ' . json_encode(substr($key, 0, 80)) . " is empty, has a control character, or has an empty, '.' or '..' segment",
            'Use a key with named segments.');
    }
    if (strlen($key) > 1024 || max(array_map('strlen', $segments)) > 200) {
        throw new ApiError(422, 'invalid_key', 'key is too long', 'The limits are 1024 bytes for a key and 200 bytes for a segment.');
    }
}

function key_regex(string $pattern): string {
    $out = ''; $last = 0;
    preg_match_all('/\{(\w+)\}/', $pattern, $m, PREG_OFFSET_CAPTURE);
    foreach ($m[0] as $i => [$whole, $at]) {
        $out .= preg_quote(substr($pattern, $last, $at - $last), '#') . (PLACEHOLDERS[$m[1][$i][0]] ?? '[^/]+');
        $last = $at + strlen($whole);
    }
    return '#^' . $out . preg_quote(substr($pattern, $last), '#') . '$#D';
}

// --- DPoP (port of dsd/dpop.py). Returns the proof key's thumbprint, or throws ProofError. The replay check runs last. ---

final class ProofError extends Exception { public function __construct(public string $check, string $m = '') { parent::__construct($m ?: $check); } }

function thumbprint(stdClass $jwk): string {
    return b64url(hash('sha256', json_encode(['crv' => $jwk->crv, 'kty' => $jwk->kty, 'x' => $jwk->x, 'y' => $jwk->y], JSON_UNESCAPED_SLASHES), true));
}

function der_int(string $bytes): string {
    $bytes = ltrim($bytes, "\0");
    if ($bytes === '' ) $bytes = "\0";
    if (ord($bytes[0]) & 0x80) $bytes = "\0" . $bytes;
    return "\x02" . chr(strlen($bytes)) . $bytes;
}

function jwk_public_key(mixed $jwk) {
    if (!($jwk instanceof stdClass)) throw new ProofError('jwk', 'the key is not a public P-256 JWK');
    $members = array_keys(get_object_vars($jwk)); sort($members);
    if ($members !== ['crv', 'kty', 'x', 'y'] || $jwk->kty !== 'EC' || $jwk->crv !== 'P-256' || !is_string($jwk->x) || !is_string($jwk->y)) {
        throw new ProofError('jwk', 'the key is not a public P-256 JWK');
    }
    try { $x = unb64($jwk->x); $y = unb64($jwk->y); } catch (ValueError) { throw new ProofError('jwk', 'the key is not a point on P-256'); }
    if (strlen($x) !== 32 || strlen($y) !== 32) throw new ProofError('jwk', 'the key is not a point on P-256');
    // SubjectPublicKeyInfo for id-ecPublicKey / prime256v1, uncompressed point. OpenSSL refuses a point that is not on the curve.
    $spki = hex2bin('3059301306072a8648ce3d020106082a8648ce3d03010703420004') . $x . $y;
    $pem = "-----BEGIN PUBLIC KEY-----\n" . chunk_split(base64_encode($spki), 64, "\n") . "-----END PUBLIC KEY-----\n";
    $key = @openssl_pkey_get_public($pem);
    if ($key === false) throw new ProofError('jwk', 'the key is not a point on P-256');
    return $key;
}

function check_htu(mixed $htu, string $path): void {
    $c = config();
    $u = is_string($htu) ? parse_url($htu) : false;
    if (!is_array($u) || !in_array($u['scheme'] ?? '', ['http', 'https'], true) || empty($u['host'])) throw new ProofError('htu', 'htu is not a URL');
    $host = strtolower($u['host']);
    $public = $c['public_host'] !== '' ? strtolower(parse_url('//' . $c['public_host'], PHP_URL_HOST) ?: '') : null;
    if (!in_array($host, $c['hosts'], true) && $host !== $public) throw new ProofError('htu', 'htu host is not this store');
    if ($u['scheme'] === 'http' && !in_array($host, ['localhost', '127.0.0.1'], true)) throw new ProofError('htu', 'htu must be https except on loopback');
    if (isset($u['query']) || isset($u['fragment']) || str_contains($htu, '?') || str_contains($htu, '#')) throw new ProofError('htu', 'htu has no query or fragment');
    if (rawurldecode($u['path'] ?? '') !== $path) throw new ProofError('htu', 'htu path is not the request path');
}

function verify_proof(string $proof, string $method, string $path, ?string $token, ?string $jkt): string {
    $parts = explode('.', $proof);
    if (count($parts) !== 3) throw new ProofError('format', 'a proof has three parts');
    try {
        [$header, $payload] = array_map(fn($p) => json_decode(unb64($p), false, 64, JSON_THROW_ON_ERROR), [$parts[0], $parts[1]]);
        $sig = unb64($parts[2]);
    } catch (ValueError | JsonException) { throw new ProofError('format', 'the proof is not base64url JSON'); }
    if (!($header instanceof stdClass) || !($payload instanceof stdClass)) throw new ProofError('format', 'header and payload are objects');
    if (($header->typ ?? null) !== 'dpop+jwt') throw new ProofError('typ', 'typ must be dpop+jwt');
    if (($header->alg ?? null) !== 'ES256') throw new ProofError('alg', 'only ES256 is accepted');
    $key = jwk_public_key($header->jwk ?? null);
    if (strlen($sig) !== 64) throw new ProofError('signature', 'bad signature');
    $inner = der_int(substr($sig, 0, 32)) . der_int(substr($sig, 32));
    $der = "\x30" . chr(strlen($inner)) . $inner;
    if (openssl_verify($parts[0] . '.' . $parts[1], $der, $key, OPENSSL_ALGO_SHA256) !== 1) throw new ProofError('signature', 'bad signature');
    if (($payload->htm ?? null) !== $method) throw new ProofError('htm', 'htm is not the request method');
    check_htu($payload->htu ?? null, $path);
    $iat = $payload->iat ?? null;
    if (!(is_int($iat) || is_float($iat)) || !is_finite((float)$iat) || abs(time() - $iat) > IAT_WINDOW) throw new ProofError('iat', 'iat is outside the window');
    if ($token === null) {
        if (property_exists($payload, 'ath')) throw new ProofError('ath', 'ath without a token');
    } elseif (($payload->ath ?? null) !== b64url(hash('sha256', $token, true))) throw new ProofError('ath', 'ath does not match the token');
    $jti = $payload->jti ?? null;
    if (!is_string($jti) || $jti === '') throw new ProofError('jti', 'jti is required');
    $thumb = thumbprint($header->jwk);
    if ($jkt !== null && !hash_equals($jkt, $thumb)) throw new ProofError('key', 'the proof key is not the bound key');
    $now = time();
    if (random_int(0, 99) === 0) q('DELETE FROM dpop_jti WHERE seen_at < ?', [$now - REPLAY_WINDOW]);
    // A row older than the window is not a replay. Replace it; a fresh one makes the insert fail.
    q('DELETE FROM dpop_jti WHERE jti_hash = ? AND seen_at < ?', [hash('sha256', $jti, true), $now - REPLAY_WINDOW]);
    try { q('INSERT INTO dpop_jti (jti_hash, seen_at) VALUES (?, ?)', [hash('sha256', $jti, true), $now]); }
    catch (PDOException $e) { if (($e->errorInfo[1] ?? 0) === 1062) throw new ProofError('jti', 'jti was already used'); throw $e; }
    return $thumb;
}

// --- grants ---

// $collections limits the grant to named collections of one instance (CONTRACT §6 collections), or is null for the whole ns.
function add_grant(string $ns, string $kind, string $name, array $rights, array|string $origins, ?string $expires, ?string $jkt = null, ?stdClass $collections = null, ?string $parent = null, ?string $made_by = null): array {
    $id = bin2hex(random_bytes(8)); $token = 'ds_' . new_secret();
    q('INSERT INTO grants (id, token_hash, kind, name, ns, rights, origins, created, expires, revoked, jkt, collections, parent, made_by) VALUES (?,?,?,?,?,?,?,?,?,0,?,?,?,?)',
      [$id, digest($token), $kind, $name, $ns, enc(array_values($rights)), enc($origins), stamp(), $expires, $jkt, $collections === null ? null : enc($collections), $parent, $made_by]);
    return [$id, $token];
}

function default_expiry(array $rights): ?string {
    if (in_array('admin', $rights, true)) return null;
    return stamp(time() + 86400 * (in_array('maintain', $rights, true) ? 7 : 90));
}

/** The origin of the relay's own pages: the only origin of an admin tool's key (CONTRACT §11 **The manage right**). */
function relay_origin(string $public_host): string {
    $host = strtolower($public_host);
    $scheme = in_array(parse_url("//$host", PHP_URL_HOST), ['localhost', '127.0.0.1'], true) ? 'http' : 'https';
    return "$scheme://" . preg_replace($scheme === 'https' ? '/:443$/' : '/:80$/', '', $host);
}

/** The admin_origin setting, or '' when it is unset or is not exactly an origin. */
function admin_origin(): string { $a = (string)config()['admin_origin']; return safe_return($a) === $a ? $a : ''; }

/** For a grant or a code that the invite right made (CONTRACT §6): false once its parent grant is gone, revoked or expired.
 * Otherwise the time the child may not outlive. null is no limit, which is also the answer with no parent. */
function parent_limit(?string $id): string|false|null {
    if ($id === null) return null;
    $p = one('SELECT revoked, expires FROM grants WHERE id = ?', [$id]);
    return !$p || $p['revoked'] || expired($p['expires']) ? false : $p['expires'];
}

/** The normal form of a return URL's origin, or null (port of dsd/engine.py safe_return). */
function safe_return(mixed $url): ?string {
    if (!is_string($url) || str_contains($url, '\\') || preg_match('/[\x00-\x20\x7f]/', $url)) return null;
    $p = parse_url($url);
    if (!is_array($p) || empty($p['host']) || isset($p['user']) || isset($p['pass']) || !preg_match('/^[a-z0-9.-]+$/', $p['host'])) return null;
    $port = $p['port'] ?? null;
    if (($p['scheme'] ?? '') === 'https') return 'https://' . $p['host'] . ($port !== null && $port !== 443 ? ":$port" : '');
    if (($p['scheme'] ?? '') === 'http' && $p['host'] === 'localhost') return 'http://localhost' . ($port !== null && $port !== 80 ? ":$port" : '');
    return null;
}

// --- manifest (a subset of dsd/engine.py validate_manifest) ---

/** Checks the manifest and edits it to the applied form (CONTRACT §1): the "optional" flags go, and so do the optional needs this
 * relay lacks. Returns those skipped needs. The relay serves docs. kv and blobs that are not optional are accepted and not served (a departure). */
function validate_manifest(mixed $m, string $app): array {
    $bad = fn($msg, $hint = 'Fix the manifest.') => new ApiError(422, 'invalid_manifest', $msg, $hint);
    if (!($m instanceof stdClass)) throw $bad('manifest is not an object');
    if (($m->app ?? null) !== $app) throw $bad('manifest app ' . json_encode($m->app ?? null) . " is not the namespace's app \"$app\"", "Set app to \"$app\".");
    if (!is_int($m->schema ?? null) || $m->schema < 0) throw $bad('schema must be an integer of 0 or more');
    if (!(($m->needs ?? null) instanceof stdClass)) throw $bad('needs must be an object');
    $skipped = [];
    foreach (get_object_vars($m->needs) as $cap => $spec) {
        $flag = $spec instanceof stdClass ? ($spec->optional ?? false) : false;
        if (in_array($cap, ['docs', 'blobs'], true) && $flag instanceof stdClass) throw $bad("$cap may not hold a collection named 'optional', because the name is the optional flag", 'Rename the collection.');
        if (!is_bool($flag)) throw $bad("needs.$cap.optional must be true or false");
        if ($cap !== 'docs' && $flag) { $skipped[] = $cap; unset($m->needs->$cap); continue; }   // this relay serves docs only
        if (!in_array($cap, ['docs', 'kv', 'blobs'], true)) {
            throw new ApiError(422, 'unsupported_capability', "this provider has no $cap capability", "Use a provider with $cap, or remove it from needs.");
        }
        if (!($spec instanceof stdClass)) throw $bad("needs.$cap must be an object");
        unset($spec->optional);
    }
    foreach (get_object_vars($m->needs->docs ?? new stdClass()) as $name => $spec) {
        if (str_starts_with((string)$name, '_') || !preg_match(SEGMENT, strtolower((string)$name))) throw $bad("collection name \"$name\" is not allowed", 'Names beginning with _ are reserved.');
        if (!($spec instanceof stdClass) || !is_string($spec->key ?? null) || $spec->key === '') throw $bad("collection \"$name\" needs a key pattern");
        $sealed = $spec->sealed ?? true; $clear = $spec->clear ?? null;
        if (!is_bool($sealed)) throw $bad("collection \"$name\": sealed must be true or false");
        if ($clear !== null) {
            $ok = $sealed && is_array($clear);
            foreach ((array)$clear as $f) $ok = $ok && is_string($f) && $f !== '' && !preg_match('/[^\x00-\x7f]/', $f) && $f[0] !== '_';
            if (!$ok) throw $bad("collection \"$name\": clear must be a list of field names, on a sealed collection", 'Name top-level fields, in ASCII. Names beginning with _ are reserved.');
        }
        if ($sealed && !empty($spec->json_schema)) throw $bad("collection \"$name\" is sealed, and the server cannot check a json_schema", 'The client checks the body. To have the server check it, set "sealed": false.');
    }
    foreach (get_object_vars($m->needs->blobs ?? new stdClass()) as $name => $spec) {   // accepted and not served, but checked like any manifest
        if (!is_string($spec->prefix ?? null) || $spec->prefix === '') throw $bad("blob store \"$name\" needs a prefix");
        $mb = $spec->max_mb ?? 1;
        if (!(is_int($mb) || is_float($mb)) || $mb <= 0 || $mb >= 1000000) throw $bad("blob store \"$name\" has an invalid max_mb");
        if (!is_array($spec->types ?? []) || array_filter($spec->types ?? [], fn($t) => !is_string($t))) throw $bad("blob store \"$name\" needs types as a list");
    }
    if (!is_array($m->migrations ?? [])) throw $bad('migrations must be a list');
    if (in_array('sql', $skipped, true)) foreach ($m->migrations ?? [] as $step) if ($step instanceof stdClass) unset($step->sql);
    return $skipped;
}

/** Object keys sorted at every level, so two manifests compare by content and not by key order. */
function canon(mixed $v): string {
    $sort = function ($x) use (&$sort) {
        if ($x instanceof stdClass) { $a = get_object_vars($x); ksort($a); return (object)array_map($sort, $a); }
        return is_array($x) ? array_map($sort, $x) : $x;
    };
    return enc($sort($v));
}

/**
 * The narrow manifest change (CONTRACT §11). $old is the stored manifest, $new the incoming one; both passed validate_manifest.
 * Allowed: a higher schema that only adds docs collections, or seals a plain one (clear may be added, json_schema must go).
 * Returns the names of the collections that go from plain to sealed. Anything else throws 422 invalid_manifest.
 */
function narrow_change(stdClass $old, stdClass $new): array {
    $no = fn($what) => new ApiError(422, 'invalid_manifest', "a higher schema may only add docs collections or seal one: $what",
        'Change the schema with a migration the relay does not run, or make the manifest differ only by added or sealed collections.');
    $old = clone $old; $new = clone $new; unset($old->files, $new->files);
    $keys = array_unique(array_merge(array_keys(get_object_vars($old)), array_keys(get_object_vars($new))));
    sort($keys);
    foreach ($keys as $k) {
        if (in_array($k, ['schema', 'needs', 'migrations'], true)) continue;
        if (!property_exists($old, $k) || !property_exists($new, $k) || canon($old->$k) !== canon($new->$k)) throw $no("\"$k\" differs");
    }
    $on = clone $old->needs; $nn = clone $new->needs; unset($on->sql, $nn->sql);
    $caps = array_unique(array_merge(array_keys(get_object_vars($on)), array_keys(get_object_vars($nn))));
    sort($caps);
    foreach ($caps as $cap) {
        if ($cap === 'docs') continue;
        if (!property_exists($on, $cap) || !property_exists($nn, $cap) || canon($on->$cap) !== canon($nn->$cap)) throw $no("needs.$cap differs");
    }
    $od = $old->needs->docs ?? new stdClass(); $nd = $new->needs->docs ?? new stdClass();
    $sealing = [];
    foreach (get_object_vars($od) as $name => $o) {
        if (!property_exists($nd, $name)) throw $no("collection \"$name\" is missing");
        $n = $nd->$name;
        if (canon($o) === canon($n)) continue;
        $was = $o->sealed ?? true; $now = $n->sealed ?? true;
        if ($was || !$now) throw $no("collection \"$name\" differs");   // sealed to plain, or a change that is not a seal
        $a = clone $o; $b = clone $n; unset($a->sealed, $a->json_schema, $b->sealed, $b->clear);
        if (canon($a) !== canon($b)) throw $no("collection \"$name\" differs by more than sealed, clear and json_schema");
        $sealing[] = $name;
    }
    return $sealing;
}

/** init (CONTRACT §1 and §11). Returns [app, schema]. Same schema is a no-op, a lower one is 409, a higher one must be a narrow change.
 * With $new_only, a namespace that exists stays as it is, also one that another request made a moment ago. */
function init_namespace(string $ns, mixed $manifest, bool $new_only = false): array {
    $app = explode('/', $ns)[1];
    $skipped = validate_manifest($manifest, $app);
    return tx(function () use ($ns, $manifest, $app, $skipped, $new_only) {
        $cur = one('SELECT app, schema_v, manifest FROM namespaces WHERE ns = ? FOR UPDATE', [$ns]);
        if ($cur) {
            $have = (int)$cur['schema_v'];
            if ($new_only) return [$cur['app'], $have, $skipped];
            if ($have === $manifest->schema) return [$cur['app'], $have, $skipped];
            if ($have > $manifest->schema) {
                throw new ApiError(409, 'schema_mismatch', "$ns holds schema $have, not {$manifest->schema}", "POST /ns/$ns/migrate to change the schema. This relay has no migrate.");
            }
            $sealing = narrow_change(json_decode($cur['manifest']), $manifest);
            foreach ($sealing as $col) {
                $n = (int)one('SELECT COUNT(*) AS n FROM docs WHERE ns = ? AND collection = ? AND deleted = 0', [$ns, $col])['n'];
                if ($n > 0) {
                    throw new ApiError(422, 'plain_documents_present', "$col holds $n live plain document" . ($n === 1 ? '' : 's') . ', so it cannot be sealed',
                        "Delete those documents first. Then seal $col, and write them again sealed.");
                }
            }
            $stored = clone $manifest; unset($stored->files);
            q('UPDATE namespaces SET schema_v = ?, manifest = ? WHERE ns = ?', [$manifest->schema, enc($stored), $ns]);
            return [$cur['app'], $manifest->schema, $skipped];
        }
        $stored = clone $manifest; unset($stored->files);
        q('INSERT INTO namespaces (ns, app, schema_v, manifest, initialized_at, seq, allow_plain) VALUES (?,?,?,?,?,0,?)',
          [$ns, $app, $manifest->schema, enc($stored), stamp(), config()['test_allow_plain_at_init'] ? 1 : 0]);
        return [$app, $manifest->schema, $skipped];
    });
}
