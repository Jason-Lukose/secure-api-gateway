#!/usr/bin/env bash
# Starts the sample backend and the gateway, and stops both on exit.
#   local.sh run     keep running until Ctrl-C
#   local.sh smoke   check the main behaviours, then stop
set -euo pipefail
cd "$(dirname "$0")/.."

GW=http://127.0.0.1:8080
pids=()
stop() { for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done; wait 2>/dev/null || true; }
trap stop EXIT
trap 'exit 0' INT TERM

for port in 8080 9001; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "port $port is already in use" >&2; exit 1
  fi
done
mkdir -p tmp
go build -o bin/ ./cmd/...

if [ "${1:-run}" = run ]; then
  bin/samplebackend & pids+=($!)
  bin/gateway & pids+=($!)
  echo "Try: curl -i -H 'Host: api.acme.test' $GW/orders/echo"
  wait
  exit 0
fi

bin/samplebackend >tmp/backend.log 2>&1 & pids+=($!)
bin/gateway >tmp/gateway.log 2>&1 & gw_pid=$!; pids+=("$gw_pid")
for _ in $(seq 50); do
  curl -s -o /dev/null "$GW" && curl -s -o /dev/null http://127.0.0.1:9001/ok && break
  sleep 0.1
done

fail=0
check() { # name, wanted status, curl arguments
  local name=$1 want=$2 got id; shift 2
  got=$(curl -s -m 10 -o tmp/body -D tmp/headers -w '%{http_code}' -H 'Host: api.acme.test' "$@" || true)
  id=$(tr -d '\r' <tmp/headers | awk 'tolower($1)=="x-request-id:"{print $2}')
  if [ "$got" = "$want" ] && [ -n "$id" ] && grep -qF "$id" tmp/gateway.log >/dev/null; then
    printf 'ok    %-28s %s  %s\n' "$name" "$got" "$id"
  else
    printf 'FAIL  %-28s got %s, want %s, id "%s"\n' "$name" "$got" "$want" "$id"; fail=1
  fi
}
head -c 2000000 /dev/zero >tmp/big
check "forwards a request"     200 "$GW/orders/echo"
check "unknown path"           404 "$GW/nowhere"
check "ambiguous path"         400 --path-as-is "$GW/orders/../admin"
check "body too large"         413 --data-binary @tmp/big "$GW/orders/echo"
check "chunked body too large" 413 -H 'Transfer-Encoding: chunked' --data-binary @tmp/big "$GW/orders/echo"
check "slow backend"           504 "$GW/reports/delay?ms=3000"
check "retry hides one failure" 200 "$GW/orders/fail?key=smoke&times=1"

kill "$gw_pid"
if wait "$gw_pid"; then echo "ok    clean shutdown"; else echo "FAIL  shutdown"; fail=1; fi
exit $fail
