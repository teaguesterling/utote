#!/usr/bin/env bash
# The connect page's password prompt: its rate limit and lockout (CONTRACT §11). It starts its own pod and removes it.
# Usage: bash e2e/signin-limit.sh   Env: POD (default relay-signin), PORT (default 18930). The passwords are made up.
set -uo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
export POD=${POD:-relay-signin} PORT=${PORT:-18930} ROUTER=index.php; R="http://127.0.0.1:$PORT"
trap '"$here/run-local.sh" down >/dev/null' EXIT
fails=0
ok() { if [ "$1" = "$2" ]; then echo "ok   $3"; else echo "FAIL $3 (got $1, wanted $2)"; fails=$((fails + 1)); fi; }
sql() { podman exec "$POD-db" mariadb -N -urelay -prelay-local relay -e "$1"; }
good=made-up-pass-right; page='/connect?app=notes&return=https://app.example/'
code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }
as() { code -u "$1:$2" "$R$page"; }
approve() { code -u "$1:$2" -X POST "$R/connect/approve" -H 'Content-Type: application/json' -d '{}'; }
setup() {
  podman exec "$POD-php" php -r 'foreach (["alice", "bob"] as $n) echo "$n:", password_hash($argv[1], PASSWORD_BCRYPT, ["cost" => 5]), "\n";' "$good" |
    podman exec -i "$POD-php" sh -c 'cat > /tmp/signin.users'
  for n in alice bob; do podman exec "$POD-php" php relay.php signin $n conf on >/dev/null; done
}
SIGNIN_USERS=/tmp/signin.users "$here/run-local.sh" up >/dev/null || exit 2
setup
head=$(curl -sI "$R/connect")
ok "$(grep -c '^HTTP/1.1 401' <<<"$head") $(grep -ci '^WWW-Authenticate: Basic' <<<"$head")" "1 1" 'HEAD with no password is 401 with a Basic prompt'
ok "$(curl -sI -u alice:wrong "$R/connect" | grep -ci '^WWW-Authenticate: Basic')" 1 'HEAD with a wrong password is 401 with a Basic prompt'
sql 'DELETE FROM signin_tries' 2>/dev/null
ok "$(code "$R$page" -H 'X-Test-Remote-User: alice')" 401 'a client header signs nobody in'
ok "$(as alice $good)" 200 'the right password gets the page'
ok "$(curl -s -D - -o /dev/null -u alice:$good "$R$page" | grep -ci "^Content-Security-Policy: default-src 'none'")" 1 'the page has its CSP'
ok "$(for _ in $(seq 12); do as alice $good; echo; done | grep -c 200)" 12 'right passwords do not count'
# per client address: 5 wrong tries, then the address is locked, for every name
ok "$(for _ in 1 2 3 4 5; do as alice wrong; echo -n ' '; done)" "401 401 401 401 401 " 'five wrong tries are 401'
ok "$(as alice $good)" 429 'then the right password is refused: the address is locked'
ok "$(as bob $good)" 429 'the locked address is refused for another name too'
r=$(curl -s -D - -u alice:$good "$R$page")
ok "$(grep -ci '^Retry-After: [0-9]' <<<"$r") $(grep -c '"too_many_attempts"' <<<"$r") $(grep -ci 'wait' <<<"$r" | sed 's/[1-9].*/1/')" "1 1 1" 'the lockout names itself and says how long to wait'
ok "$(approve bob $good)" 429 'the lockout covers approve'
# per account: 5 more from "another address" make 10 for alice
sql "DELETE FROM signin_tries WHERE subject LIKE 'ip:%'"
ok "$(for _ in 1 2 3 4 5; do approve alice wrong; echo -n ' '; done)" "401 401 401 401 401 " 'five more wrong tries on approve'
sql "DELETE FROM signin_tries WHERE subject LIKE 'ip:%'"
ok "$(as alice $good)" 429 'ten wrong tries lock the account from a fresh address'
ok "$(as bob $good)" 200 'another account still signs in'
sql 'UPDATE signin_tries SET until_at = 0'
ok "$(as alice $good)" 200 'the lock ends when its time passes'
# the limit holds against parallel tries
sql 'DELETE FROM signin_tries'
par=$(seq 30 | xargs -P 30 -I{} curl -s -o /dev/null -w '%{http_code}\n' -u alice:wrong "$R$page" | sort | uniq -c | tr -s ' \n' ' ')
ok "$par" " 5 401 25 429 " '30 parallel wrong tries: only 5 reach a password check'
# only $2y$05$ hashes sign in: any other format or cost is treated as an unknown name (CISO ruling utote-9b, fix B)
others='md5 sha256 sha512 des cost12'
podman exec -i "$POD-php" php -- "$good" <<'PHP' | podman exec -i "$POD-php" sh -c 'cat >> /tmp/signin.users'
<?php $p = $argv[1];
foreach (["md5" => '$1$abcdefgh$', "sha256" => '$5$abcdefgh$', "sha512" => '$6$abcdefgh$', "des" => "ab"] as $n => $salt) echo "$n:", crypt($p, $salt), "\n";
echo "cost12:", password_hash($p, PASSWORD_BCRYPT, ["cost" => 12]), "\n";
PHP
for n in $others; do
  podman exec "$POD-php" php relay.php signin $n conf on >/dev/null; sql 'DELETE FROM signin_tries'
  ok "$(as $n $good)" 401 "the right password with a $n hash is refused"
done
sql 'DELETE FROM signin_tries'
t=$(curl -s -o /dev/null -w '%{time_total}' -u cost12:wrong "$R$page")
ok "$(awk -v t="$t" 'BEGIN { print (t < 0.15) ? "same" : "slow " t }')" same 'a cost-12 name takes the time of an unknown name'
ok "$(as alice $good)" 200 'a $2y$05$ hash signs in'

# off by default: no password file, no sign-in and no prompt
"$here/run-local.sh" up >/dev/null || exit 2
setup
head=$(curl -sI -u alice:$good "$R/connect")
ok "$(grep -c '^HTTP/1.1 401' <<<"$head") $(grep -ci '^WWW-Authenticate' <<<"$head")" "1 0" 'with no password file set, nobody signs in'
ok "$(grep -c '^ *AuthType' "$here/.htaccess")" 0 'the web server checks no password: each try reaches the limit'
echo; [ "$fails" = 0 ] && echo "all passed" || { echo "$fails failed"; exit 1; }
