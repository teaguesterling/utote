#!/bin/bash
# Run the suite against a fresh daemon. Extra arguments go to pytest.
# DS_SKIP_START=1 starts nothing and runs against the given DS_BASE_URL and DS_ROOT_TOKEN, such as a local utote.php on port 18900.
cd "$(dirname "$0")/../.." || exit 2
if [ -n "$DS_SKIP_START" ]; then
  [ -n "$DS_BASE_URL" ] && [ -n "$DS_ROOT_TOKEN" ] || { echo "DS_SKIP_START needs DS_BASE_URL and DS_ROOT_TOKEN"; exit 2; }
  DS_PROVIDER=${DS_PROVIDER:-conf} exec .venv/bin/python -m pytest ${TARGET:-spec/conformance} --no-header -q -p no:cacheprovider --tb=short -rfEs "$@"
fi
data=$(mktemp -d); port=${DS_CONFORMANCE_PORT:-18787}
# A daemon already on the port would answer for ours, and a failure against it would read as a catch.
if curl -s -o /dev/null "http://127.0.0.1:$port/whoami"; then echo "port $port already answers: another process holds it"; exit 2; fi
DS_DATA_DIR="$data" DS_ROOT_TOKEN=root-for-tests DS_PORT=$port DS_HUMAN_ADMINS="conformance@example.com=conf" \
  .venv/bin/python -m utotepy &
pid=$!
trap 'kill $pid 2>/dev/null; rm -rf "$data"' EXIT
up=
for _ in $(seq 600); do
  kill -0 $pid 2>/dev/null || { echo "daemon died before it answered"; exit 2; }
  curl -s -o /dev/null "http://127.0.0.1:$port/whoami" && { up=1; break; }
  sleep 0.1
done
[ -n "$up" ] && kill -0 $pid 2>/dev/null || { echo "daemon did not start"; exit 2; }
DS_BASE_URL="http://127.0.0.1:$port" DS_ROOT_TOKEN=root-for-tests DS_PROVIDER=conf \
  .venv/bin/python -m pytest ${TARGET:-spec/conformance} --no-header -q -p no:cacheprovider --tb=short -rfEs "$@"
