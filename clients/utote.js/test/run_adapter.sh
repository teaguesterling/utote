#!/bin/bash
# Run the adapter tests against a fresh daemon. ADAPTER_TESTS names the files to run (default: all of clients/utote.js/test/).
cd "$(dirname "$0")/../../.." || exit 2
data=$(mktemp -d); port=${DS_ADAPTER_PORT:-18788}
# A daemon already on the port would answer for ours, and a failure against it would read as a catch.
if curl -s -o /dev/null "http://127.0.0.1:$port/whoami"; then echo "port $port already answers: another process holds it"; exit 2; fi
# owner@example.com approves connect flows under conf/, as a signed-in person on the connect page would (clients/utote.js/test/oauth.test.mjs)
DS_DATA_DIR="$data" DS_ROOT_TOKEN=root-for-tests DS_PORT=$port DS_HUMAN_ADMINS=owner@example.com=conf .venv/bin/python -m utotepy &
pid=$!
trap 'kill $pid 2>/dev/null; rm -rf "$data"' EXIT
up=
for _ in $(seq 600); do
  kill -0 $pid 2>/dev/null || { echo "daemon died before it answered"; exit 2; }
  curl -s -o /dev/null "http://127.0.0.1:$port/whoami" && { up=1; break; }
  sleep 0.1
done
[ -n "$up" ] && kill -0 $pid 2>/dev/null || { echo "daemon did not start"; exit 2; }
rc=0
DS_BASE_URL="http://127.0.0.1:$port" DS_ROOT_TOKEN=root-for-tests node --test ${ADAPTER_TESTS:-clients/utote.js/test/} || rc=1
# share.test.mjs a second time, with the household in a keys space (shared keys, Task 4). Only when the run includes share.test.mjs.
case "${ADAPTER_TESTS:-share.test.mjs}" in
  *share.test.mjs*|*clients/utote.js/test|*clients/utote.js/test/) UTOTE_TEST_GROUP=1 DS_BASE_URL="http://127.0.0.1:$port" DS_ROOT_TOKEN=root-for-tests node --test clients/utote.js/test/share.test.mjs || rc=1 ;;
esac
# unlock.test.mjs and recovery.test.mjs a second time, on accounts in the ring form, which every new account has. Only the ones that the run includes.
for f in unlock recovery; do
  case "${ADAPTER_TESTS:-/$f.test.mjs}" in
    */$f.test.mjs*|*clients/utote.js/test|*clients/utote.js/test/) UTOTE_TEST_FORMAT=2 DS_BASE_URL="http://127.0.0.1:$port" DS_ROOT_TOKEN=root-for-tests node --test clients/utote.js/test/$f.test.mjs || rc=1 ;;
  esac
done
exit $rc
