#!/bin/bash
# Start the spike relay locally in a podman pod: MariaDB 11 plus PHP 8.3's built-in server on PORT (default 18900).
# Usage: run-local.sh up | down. POD names the pod (default relay-spike) and PUBLIC_HOST the host in connection strings (default 127.0.0.1:PORT). TEST_ALLOW_PLAIN_AT_INIT=1 makes init turn allow_plain on, for the conformance suite only. ROUTER names the PHP router script (default index.php); the connect tests use e2e/signin-router.php. ADMIN_ORIGIN sets admin_origin, and SIGNIN_USERS the password file's path inside the PHP container. Prints the root token on `up`. Never use 18787 or 18788.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
PORT=${PORT:-18900}; POD=${POD:-relay-spike}
case "${1:-up}" in
down) podman pod rm -f "$POD" >/dev/null 2>&1 || true; echo "removed $POD"; exit 0 ;;
up) ;;
*) echo "usage: $0 up|down"; exit 2 ;;
esac
podman image exists relay-php-spike || podman build -q -t relay-php-spike -f "$here/Containerfile" "$here"
podman pod rm -f "$POD" >/dev/null 2>&1 || true
podman pod create --name "$POD" -p "127.0.0.1:$PORT:$PORT" >/dev/null
podman run -d --pod "$POD" --name "$POD-db" -e MARIADB_DATABASE=relay -e MARIADB_USER=relay -e MARIADB_PASSWORD=relay-local \
  -e MARIADB_RANDOM_ROOT_PASSWORD=1 docker.io/library/mariadb:11 >/dev/null
ROOT=${ROOT_TOKEN:-root-for-tests}
HASH=$(printf %s "$ROOT" | sha256sum | cut -d' ' -f1)
envs=(-e RELAY_DB_DSN="mysql:host=127.0.0.1;port=3306;dbname=relay;charset=utf8mb4" -e RELAY_DB_USER=relay -e RELAY_DB_PASS=relay-local
      -e RELAY_HOSTS=localhost,127.0.0.1 -e RELAY_PUBLIC_HOST="${PUBLIC_HOST:-127.0.0.1:$PORT}" -e RELAY_ROOT_TOKEN_SHA256="$HASH"
      -e RELAY_TENANT_MAX_MB="${TENANT_MAX_MB:-0}" -e RELAY_TEST_ALLOW_PLAIN_AT_INIT="${TEST_ALLOW_PLAIN_AT_INIT:-0}" -e PHP_CLI_SERVER_WORKERS=8
      -e RELAY_ADMIN_ORIGIN="${ADMIN_ORIGIN:-}" -e RELAY_SIGNIN_USERS="${SIGNIN_USERS:-}")
for _ in $(seq 60); do podman exec "$POD-db" mariadb -urelay -prelay-local relay -e 'SELECT 1' >/dev/null 2>&1 && break; sleep 1; done
podman run --rm --pod "$POD" "${envs[@]}" -v "$here:/app:ro,z" -w /app relay-php-spike php relay.php schema
podman run -d --pod "$POD" --name "$POD-php" "${envs[@]}" -v "$here:/app:ro,z" -w /app relay-php-spike \
  php -d display_errors=0 -d log_errors=1 -S "0.0.0.0:$PORT" "${ROUTER:-index.php}" >/dev/null
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$PORT/whoami" && break; sleep 0.2; done
echo "relay on http://127.0.0.1:$PORT  root token: $ROOT"
echo "admin CLI: podman exec $POD-php php relay.php <command>"
