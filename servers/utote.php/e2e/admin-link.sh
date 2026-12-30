#!/usr/bin/env bash
# tools/tote admin-invite and admin-link against two local relays. It starts its own pods and removes them. No link is printed.
# Usage: bash e2e/admin-link.sh   Env: PORT (default 18932, and the next one)
set -uo pipefail
here=$(cd "$(dirname "$0")/.." && pwd); repo=$(cd "$here/../.." && pwd)
PORT=${PORT:-18932}; P2=$((PORT + 1)); admin=https://admin.example
work=$(mktemp -d "${TMPDIR:-/tmp}/admin-link.XXXXXX")
up() { POD=$1 PORT=$2 ADMIN_ORIGIN=${3-} "$here/run-local.sh" up >/dev/null || exit 2; }
trap 'for p in relay-link1 relay-link2; do POD=$p "$here/run-local.sh" down >/dev/null; done; rm -rf "$work"' EXIT
up relay-link1 "$PORT" $admin; up relay-link2 "$P2" $admin
for n in 1 2; do printf 'TOTE_REMOTE="podman exec -i relay-link%s-php bash -s"\nTOTE_DIR=/app\nTOTE_PHP=php\n' $n > "$work/store$n"; done
export TOTE_REMOTE="podman exec -i relay-link1-php bash -s" TOTE_DIR=/app TOTE_PHP=php TOTE_BACKUP_DIR="$work/backups"
tote() { "$repo/tools/tote" "$@" > "$work/term" 2>&1; }
fails=0
ok() { if [ "$1" = 0 ]; then echo "ok   $2"; else echo "FAIL $2"; fails=$((fails + 1)); fi; }
# row <store> <code> <python test on r>: the code row that this store holds
row() { podman exec "relay-link$1-php" php relay.php dump | python3 -c 'import sys,json,hashlib
h=hashlib.sha256(sys.argv[1].encode()).hexdigest()
rows=[d["row"] for d in map(json.loads,sys.stdin) if d["table"]=="codes" and "row" in d and d["row"]["code_hash"]==h]
sys.exit(0 if rows and eval(sys.argv[2],{"r":rows[0]}) else 1)' "$2" "$3"; }
codes() { podman exec "relay-link$1-php" php relay.php dump | grep -c '"table":"codes","row"'; }
field() { grep -o "[#&]$2=[^&]*" "$1" | sed -n "${3}p" | cut -d= -f2; }
thumb=$(printf 'a%.0s' $(seq 43))
refuse() { local what=$1; shift; local before; before=$(codes 1)
  tote "$@" --out "$work/no"; local rc=$?
  ok $([ $rc != 0 ] && [ ! -e "$work/no" ] && [ "$(codes 1)" = "$before" ] && echo 0 || echo 1) "$what: refused, no file, no code"; rm -f "$work/no"; }

tote admin-invite "Phone" --out "$work/a"; ok $? 'admin-invite makes a link'
ok $([ "$(stat -c %a "$work/a" 2>/dev/null)" = 600 ] && grep -Eq "^$admin/#code=[^&]+&invite=1&host=127\.0\.0\.1:$PORT\$" "$work/a" && echo 0 || echo 1) 'one link on the admin origin, mode 600'
ok $(grep -Fq "$(field "$work/a" code 1)" "$work/term" && echo 1 || echo 0) 'the code is not in the terminal output'
row 1 "$(field "$work/a" code 1)" 'r["rights"]=="[\"manage\"]" and r["jkt"] is None and r["ns"]=="" and r["human"]=="Phone"'; ok $? 'the default is an unbound manage key on the whole relay'
tote admin-invite "Phone two" --right admin --bind "$thumb" --node a-x --out "$work/b"; ok $? 'admin-invite --right admin --bind --node'
row 1 "$(field "$work/b" code 1)" "r['rights']=='[\"admin\"]' and r['jkt']=='$thumb' and r['ns']=='a-x'"; ok $? 'the code holds the right, the key and the node'
refuse '--right admin without --bind' admin-invite x --right admin
refuse 'a short thumbprint' admin-invite x --bind abc
refuse 'an empty thumbprint' admin-invite x --bind ''
refuse 'another right' admin-invite x --right write
refuse 'admin-invite with --store' admin-invite x --store "$work/store1"
tote admin-invite x; ok $([ $? != 0 ] && echo 0 || echo 1) 'no --out: refused'

tote admin-link "Phone" --out "$work/one"; ok $? 'admin-link with one store'
ok $([ "$(grep -o 'code=' "$work/one" | wc -l)" = 1 ] && grep -q "^$admin/#code=" "$work/one" && echo 0 || echo 1) 'one store, one code'
tote admin-link "Phone" --bind "$thumb" --store "$work/store1" --store "$work/store2" --out "$work/two"; ok $? 'admin-link with two stores'
ok $([ "$(stat -c %a "$work/two" 2>/dev/null)" = 600 ] && [ "$(wc -l < "$work/two")" = 1 ] && grep -Eq "^$admin/#code=[^&]+&invite=1&host=127\.0\.0\.1:$PORT&code=[^&]+&invite=1&host=127\.0\.0\.1:$P2\$" "$work/two" && echo 0 || echo 1) 'one link, a code and a host for each store, in order'
row 1 "$(field "$work/two" code 1)" "r['jkt']=='$thumb'" && row 2 "$(field "$work/two" code 2)" "r['jkt']=='$thumb'"; ok $? 'each store holds its own code, bound to the one key'
printf 'TOTE_REMOTE="false"\nTOTE_DIR=/app\n' > "$work/down"
refuse 'a store that does not answer' admin-link x --store "$work/store1" --store "$work/down"
printf 'TOTE_DIR=/app\n' > "$work/half"
refuse 'a store file with no TOTE_REMOTE' admin-link x --store "$work/half"
up relay-link2 "$P2"   # the second store now names no admin origin
tote admin-link x --store "$work/store1" --store "$work/store2" --out "$work/mix"; ok $([ $? != 0 ] && [ ! -e "$work/mix" ] && echo 0 || echo 1) 'stores with different admin pages: refused, no file'
echo; [ "$fails" = 0 ] && echo "all passed" || { echo "$fails failed"; exit 1; }
