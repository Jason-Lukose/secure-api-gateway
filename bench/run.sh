#!/usr/bin/env bash
# Compares calling the backend directly with two ways through the gateway: the
# public route measured in Milestone 1, and a route that checks an API key and a
# shared limit. Runs alternate, so background noise affects all of them.
set -euo pipefail
cd "$(dirname "$0")/.."
RATE=${RATE:-1000} DURATION=${DURATION:-10s} RUNS=${RUNS:-3}
source bench/common.sh
out=docs/results/$(date +%F)-access-$commit
mkdir -p "$out"

prepare_access
bin/samplebackend >tmp/backend.log 2>&1 & started $!
env -u DATABASE_URL bin/gateway -config bench/routes.yaml >tmp/bench-gateway.log 2>&1 & started $!
start_access 8081
check_started

load() { k6 run -q --no-usage-report -e RATE="$RATE" -e DURATION="$2" -e URL="$1" -e OUT="$3" bench/load.js; }
targets=(direct=http://127.0.0.1:9001/public/ok gateway=http://127.0.0.1:8080/public/ok key=http://127.0.0.1:8081/key/ok)
for t in "${targets[@]}"; do load "${t#*=}" 2s tmp/warmup.json; done
for i in $(seq "$RUNS"); do
  for t in "${targets[@]}"; do load "${t#*=}" "$DURATION" "$out/${t%%=*}-$i.json"; done
done

{
  echo "# Added latency"
  echo
  describe_machine
  echo "- Versions: $(go env GOVERSION), $(k6 version | head -1), Postgres 18.7 and Redis 8.12.2 in Docker"
  echo "- Command: \`RATE=$RATE DURATION=$DURATION RUNS=$RUNS make bench\`"
  echo "- Workload: GET with a small fixed JSON response over HTTP/1.1, no TLS"
  echo "- \`gateway\` is a public route. \`key\` also checks an API key, its scope, and a rate limit in Redis. The key's record is cached for 10 seconds, so few requests wait for Postgres"
  echo
  go run ./bench/summary "$out"
  echo
  echo "The load generator, gateway, and backend share one machine and compete for CPU."
  echo "There is no network between them, so these numbers do not predict cloud latency."
  echo "In the cloud, each request would also wait for a network trip to Redis."
} >"$out/README.md"
cat "$out/README.md"
