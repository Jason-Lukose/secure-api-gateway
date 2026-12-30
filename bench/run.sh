#!/usr/bin/env bash
# Compares calling the backend directly with calling it through the gateway.
# Direct and gateway runs alternate, so background noise affects both.
set -euo pipefail
cd "$(dirname "$0")/.."
RATE=${RATE:-1000} DURATION=${DURATION:-10s} RUNS=${RUNS:-3}
commit=$(git rev-parse --short HEAD)
[ -z "$(git status --porcelain -- cmd internal bench config go.mod go.sum)" ] || commit="$commit-dirty"
out=docs/results/$(date +%F)-baseline-$commit
mkdir -p "$out" tmp

go build -o bin/ ./cmd/...
bin/samplebackend >tmp/backend.log 2>&1 & be=$!
bin/gateway >tmp/bench-gateway.log 2>&1 & gw=$!
trap 'kill $be $gw 2>/dev/null; wait 2>/dev/null || true' EXIT
sleep 1
kill -0 "$be" "$gw" || { echo "a server did not start; is a port in use?" >&2; exit 1; }

direct=http://127.0.0.1:9001/orders/ok
gateway=http://127.0.0.1:8080/orders/ok
load() { k6 run -q --no-usage-report -e RATE="$RATE" -e DURATION="$2" -e URL="$1" -e OUT="$3" bench/load.js; }
load "$direct" 2s tmp/warmup.json; load "$gateway" 2s tmp/warmup.json
for i in $(seq "$RUNS"); do
  load "$direct" "$DURATION" "$out/direct-$i.json"
  load "$gateway" "$DURATION" "$out/gateway-$i.json"
done

cpu=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2)
cores=$(getconf _NPROCESSORS_ONLN)
{
  echo "# Baseline benchmark"
  echo
  echo "- Date: $(date '+%F %T %Z')"
  echo "- Commit: $commit"
  echo "- Hardware:$(printf ' %s' $cpu), $cores cores, $(uname -sm)"
  echo "- Versions: $(go env GOVERSION), $(k6 version | head -1)"
  echo "- Command: \`RATE=$RATE DURATION=$DURATION RUNS=$RUNS make bench\`"
  echo "- Workload: GET with a small fixed JSON response over HTTP/1.1, no TLS"
  echo
  go run ./bench/summary "$out"
  echo
  echo "The load generator, gateway, and backend share one machine and compete for CPU."
  echo "There is no network between them, so these numbers do not predict cloud latency."
} >"$out/README.md"
cat "$out/README.md"
