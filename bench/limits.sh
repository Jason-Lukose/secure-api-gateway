#!/usr/bin/env bash
# Measures how exact the rate limit is when one client spreads its calls over
# three gateway instances (S-14).
set -euo pipefail
cd "$(dirname "$0")/.."
source bench/common.sh
out=docs/results/$(date +%F)-limits-$commit
mkdir -p "$out"

prepare_access
bin/samplebackend >tmp/backend.log 2>&1 & pids+=($!)
for port in 8080 8081 8082; do start_access $port; done
check_started
{
  echo "# Rate limit accuracy across three instances"
  echo
  describe_machine
  echo "- Versions: $(go env GOVERSION), Redis 8.12.2 in Docker"
  echo "- Command: \`make bench-limits\`"
  echo
  go run ./bench/limits http://127.0.0.1:8080 http://127.0.0.1:8081 http://127.0.0.1:8082
} | tee "$out/README.md"
