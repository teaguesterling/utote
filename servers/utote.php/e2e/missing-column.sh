#!/usr/bin/env bash
# While a table lacks a new column, redeeming a code makes no grant (500), and `relay.php schema` repairs it.
# Usage: ./run-local.sh up, then: bash e2e/missing-column.sh    Env: POD (default relay-spike). It changes that test database.
set -uo pipefail
POD=${POD:-relay-spike}
relay() { podman exec "$POD-php" php relay.php "$@"; }
sql() { podman exec "$POD-db" mariadb -urelay -prelay-local relay -N -e "$1"; }
fails=0
ok() { if [ "$1" = 0 ]; then echo "ok   $2"; else echo "FAIL $2"; fails=$((fails + 1)); fi; }
for column in grants.made_by codes.made_by codes.grant_days; do
  t=${column%.*} c=${column#*.}
  code=$(relay admin-invite manage guard 2>/dev/null | sed -n 's/.*#code=\([^&]*\)&.*/\1/p')
  ok $([ -n "$code" ] && echo 0 || echo 1) "$column: an admin link is made"
  sql "ALTER TABLE $t DROP COLUMN $c" >/dev/null 2>&1; ok $? "$column: the column exists and is dropped"
  before=$(sql 'SELECT COUNT(*) FROM grants')
  if [ "$column" = codes.grant_days ]; then
    relay admin-invite manage guard >/dev/null 2>&1; rc=$?
    ok $([ "$rc" != 0 ] && echo 0 || echo 1) "$column: no new admin link without it"
  fi
  # PHP signs the proof key check before any write, so redeem through the test client.
  status=$(RELAY_CODE="$code" "${PYTHON:-python3}" "$(dirname "$0")/redeem.py")
  after=$(sql 'SELECT COUNT(*) FROM grants')
  ok $([ "$status" = 500 ] && [ "$before" = "$after" ] && echo 0 || echo 1) "$column: redeem is 500 and makes no grant ($status)"
  relay schema >/dev/null 2>&1; ok $? "$column: schema repairs it"
  ok $([ -n "$(sql "SHOW COLUMNS FROM $t LIKE '$c'")" ] && echo 0 || echo 1) "$column: the column is back"
done
echo; [ "$fails" = 0 ] && echo "all passed" || { echo "$fails failed"; exit 1; }
