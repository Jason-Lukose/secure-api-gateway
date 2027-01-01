#!/usr/bin/env bash
# Starts the programs on this machine and stops them on exit.
#   local.sh run      public routes from a file; needs only Go
#   local.sh access   sign-in, limits, and routes from Postgres; needs `make up`
#   local.sh console  the second, plus the admin console on http://localhost:8090
#   local.sh smoke    check the main behaviours of both, then stop
#   local.sh down     stop programs that an interrupted run left behind
#   local.sh quickstart   run the code in docs/QUICKSTART.md against the second
#   local.sh partner-demo run the sample partner app against the second
#   local.sh attack   run the attack tests against the second
set -euo pipefail
cd "$(dirname "$0")/.."

GW=http://127.0.0.1:8080
pids=()
stop() {
  for p in "${pids[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  pids=(); rm -f "tmp/pids.$$"
}
started() { pids+=("$1"); mkdir -p tmp; echo "$1" >>"tmp/pids.$$"; } # `down` reads this file
trap stop EXIT
trap 'exit 0' INT TERM

if [ "${1:-}" = down ]; then # stop what an interrupted run left behind, and nothing else
  for p in $(cat tmp/pids.* 2>/dev/null); do
    case "$(ps -o command= -p "$p" 2>/dev/null)" in
      bin/gateway|bin/gateway\ *|bin/samplebackend*|bin/sampleissuer*|bin/webhookworker*|bin/console*) kill "$p" && echo "stopped $p" ;;
    esac
  done
  rm -f tmp/pids.*; trap - EXIT; exit 0
fi

for port in 8080 8090 9001 9443 9444; do
  if (exec 3<>"/dev/tcp/127.0.0.1/$port") 2>/dev/null; then
    echo "port $port is already in use" >&2; exit 1
  fi
done
mkdir -p tmp
go build -o bin/ ./cmd/...

# The demo backends and issuer are on this machine, which tenant URLs may not
# normally reach. Allow exactly these ports; our own Postgres and Redis stay closed.
export GATEWAY_ALLOW_PRIVATE=127.0.0.1/32:9001,127.0.0.1/32:9443,127.0.0.1/32:9444

wait_for() { # URL
  for _ in $(seq 50); do curl -sk -o /dev/null "$1" && return; sleep 0.1; done
  echo "$1 did not start; see tmp/" >&2; exit 1
}

start_public() {
  bin/samplebackend >tmp/backend.log 2>&1 & started $!
  env -u DATABASE_URL bin/gateway >tmp/gateway.log 2>&1 & gw_pid=$!; started "$gw_pid"
  wait_for http://127.0.0.1:9001/ok; wait_for "$GW"
}

# These passwords work only against the containers in compose.yaml.
start_access() {
  local db=127.0.0.1:55432/gateway?sslmode=disable
  export OWNER_DATABASE_URL="postgres://gateway_owner:local-owner@$db"
  export ADMIN_DATABASE_URL="postgres://gateway_admin:local-admin@$db"
  export GATEWAY_EXTRA_CA_FILE=tmp/issuer-ca.pem
  bin/gatewayctl migrate 2>tmp/ctl.log || { cat tmp/ctl.log >&2; echo 'Is Postgres up? Run "make up".' >&2; exit 1; }
  bin/gatewayctl apply -f config/access.yaml 2>>tmp/ctl.log
  for t in acme globex; do bin/gatewayctl client-create -tenant $t -client partner-1 2>>tmp/ctl.log || true; done # may exist already
  bin/gatewayctl client-enable -tenant globex -client partner-1 2>>tmp/ctl.log # an interrupted smoke run leaves it off
  bin/gatewayctl client-create -tenant acme -client acme-backend 2>>tmp/ctl.log || true
  KEY=$(new_key acme orders:read,gateway:webhooks)
  PUBLISH_KEY=$(bin/gatewayctl key-create -tenant acme -client acme-backend -scopes gateway:events -expires 1h 2>>tmp/ctl.log)
  GLOBEX_KEY=$(new_key globex orders:read,gateway:webhooks)
  export KEY GLOBEX_KEY PUBLISH_KEY
  # Kept between runs, or secrets already in the local database could not be opened.
  [ -s tmp/sealing.key ] || (umask 077; openssl rand -base64 32 >tmp/sealing.key)
  WEBHOOK_SEALING_KEY=$(cat tmp/sealing.key)
  export WEBHOOK_SEALING_KEY WEBHOOK_ALLOW_HTTP=true
  # What the quick start and the example need. The keys work for one hour, here only.
  (umask 077; printf 'export GATEWAY_URL=%s GATEWAY_HOST=api.acme.test\nexport PARTNER_KEY=%s\nexport COMPANY_KEY=%s\n' \
    "$GW" "$KEY" "$PUBLISH_KEY" >tmp/partner.env)
  export BACKEND_TLS_DIR=tmp/backend-tls
  bin/samplebackend >tmp/backend.log 2>&1 & started $!
  bin/sampleissuer >tmp/issuer.log 2>&1 & started $!
  wait_for https://127.0.0.1:9443/keys; wait_for http://127.0.0.1:9001/ok # both have written their certificates
  BACKEND_TLS_FILE=config/backend-tls.yaml DATABASE_URL="postgres://gateway_app:local-app@$db" REDIS_ADDR=127.0.0.1:56379 GATEWAY_LISTEN=127.0.0.1:8080 \
    bin/gateway >tmp/gateway.log 2>&1 & gw_pid=$!; started "$gw_pid"
  # Local receivers may listen on any port.
  GATEWAY_ALLOW_PRIVATE=127.0.0.1/32 WORKER_DATABASE_URL="postgres://gateway_worker:local-worker@$db" bin/webhookworker >tmp/worker.log 2>&1 & worker_pid=$!; started "$worker_pid"
  wait_for http://127.0.0.1:9001/ok; wait_for "$GW"
}
start_console() {
  local dex=http://127.0.0.1:5556/dex who
  for who in "acme admin@acme.test admin" "acme viewer@acme.test viewer" "globex admin@globex.test admin"; do
    # shellcheck disable=SC2086 # three words on purpose
    set -- $who; bin/gatewayctl user-invite -tenant "$1" -email "$2" -role "$3" -issuer $dex 2>>tmp/ctl.log || true # may exist already
  done
  [ -d console/out ] || echo "The pages are not built; run \"make console-build\". Serving the API only." >&2
  # The client secret is the made-up one in deploy/local/dex.yaml.
  CONSOLE_DATABASE_URL="postgres://gateway_console:local-console@127.0.0.1:55432/gateway?sslmode=disable" CONSOLE_URL=http://localhost:8090 \
    CONSOLE_STATIC_DIR="$([ -d console/out ] && echo console/out)" OIDC_ISSUER=$dex OIDC_CLIENT_ID=console-local OIDC_CLIENT_SECRET=local-console-only \
    bin/console >tmp/console.log 2>&1 & console_pid=$!; started "$console_pid"
  wait_for http://localhost:8090/healthz
}
new_key() { bin/gatewayctl key-create -tenant "$1" -client partner-1 -scopes "$2" -expires 1h 2>>tmp/ctl.log; }
token() { # scope
  curl -s --cacert tmp/issuer-ca.pem -d client_id=partner-2 -d audience=acme-api -d "scope=$1" https://127.0.0.1:9443/token |
    sed 's/.*"access_token":"\([^"]*\)".*/\1/'
}

fail=0
check() { # name, wanted status, curl arguments
  local name=$1 want=$2 got id; shift 2
  got=$(curl -s -m 10 -o tmp/body -D tmp/headers -w '%{http_code}' -H "Host: ${HOST:-api.acme.test}" "$@" || true)
  id=$(tr -d '\r' <tmp/headers | awk 'tolower($1)=="x-request-id:"{id=$2} END{print id}')
  if [ "$got" = "$want" ] && [ -n "$id" ] && grep -qF "$id" tmp/gateway.log >/dev/null; then
    printf 'ok    %-30s %s  %s\n' "$name" "$got" "$id"
  else
    printf 'FAIL  %-30s got %s, want %s, id "%s"\n' "$name" "$got" "$want" "$id"; fail=1
  fi
}
check_shutdown() {
  kill "$gw_pid"
  if wait "$gw_pid"; then echo "ok    clean shutdown"; else echo "FAIL  shutdown"; fail=1; fi
  [ -n "${worker_pid:-}" ] || return 0
  kill "$worker_pid"
  if wait "$worker_pid"; then echo "ok    clean worker shutdown"; else echo "FAIL  worker shutdown"; fail=1; fi
}

smoke_public() {
  head -c 2000000 /dev/zero >tmp/big
  check "forwards a request"      200 "$GW/orders/echo"
  check "unknown path"            404 "$GW/nowhere"
  check "ambiguous path"          400 --path-as-is "$GW/orders/../admin"
  check "path differs only by case" 400 "$GW/Orders/echo"
  check "body too large"          413 --data-binary @tmp/big "$GW/orders/echo"
  check "chunked body too large"  413 -H 'Transfer-Encoding: chunked' --data-binary @tmp/big "$GW/orders/echo"
  check "slow backend"            504 "$GW/reports/delay?ms=3000"
  check "retry hides one failure" 200 "$GW/orders/fail?key=smoke&times=1"
  check_shutdown
}

json() { grep -o "\"$1\":\"[^\"]*\"" tmp/body | head -1 | cut -d'"' -f4 || true; } # the first such string in the last response
smoke_webhooks() {
  local api=$GW/_gateway/v1 endpoint event delivery state="" i
  local as_partner=(-H "X-API-Key: $KEY") json_body=(-H 'Content-Type: application/json')
  check "register a webhook"      201 "${as_partner[@]}" "${json_body[@]}" -d '{"url":"http://127.0.0.1:9001/ok"}' "$api/webhook-endpoints"
  endpoint=$(json id)
  check "partner cannot publish"  403 "${as_partner[@]}" "${json_body[@]}" -d '{}' "$api/events"
  check "company publishes"       202 -H "X-API-Key: $PUBLISH_KEY" -H "Idempotency-Key: smoke-$endpoint" "${json_body[@]}" \
    -d '{"client_id":"partner-1","type":"smoke.test","data":{}}' "$api/events"
  event=$(json id)
  for i in $(seq 50); do
    curl -s -m 5 -o tmp/body -H 'Host: api.acme.test' "${as_partner[@]}" "$api/deliveries?event_id=$event&endpoint_id=$endpoint"
    state=$(json state); [ "$state" = succeeded ] && break; sleep 0.2
  done
  if [ "$state" = succeeded ]; then echo "ok    webhook delivered"; else echo "FAIL  webhook is '$state'; see tmp/worker.log"; fail=1; fi
  delivery=$(json id)
  check "replay a delivery"       202 -X POST "${as_partner[@]}" "$api/deliveries/$delivery/replay"
  check "delete the webhook"      204 -X DELETE "${as_partner[@]}" "$api/webhook-endpoints/$endpoint"
}

smoke_access() {
  local tok admin i id got
  tok=$(token orders:read) admin=$(token "orders:read admin")
  check "no credential"           401 "$GW/orders/echo"
  check "wrong key"               401 -H "X-API-Key: ${KEY%????}aaaa" "$GW/orders/echo"
  check "API key"                 200 -H "X-API-Key: $KEY" "$GW/orders/echo"
  check "access token"            200 -H "Authorization: Bearer $tok" "$GW/orders/echo"
  check "altered token"           401 -H "Authorization: Bearer ${tok%????}AAAA" "$GW/orders/echo"
  check "key and token together"  400 -H "X-API-Key: $KEY" -H "Authorization: Bearer $tok" "$GW/orders/echo"
  check "missing scope"           403 -H "Authorization: Bearer $tok" "$GW/admin/echo"
  check "has the scope"           200 -H "Authorization: Bearer $admin" "$GW/admin/echo"
  HOST=api.globex.test check "another tenant's key" 401 -H "X-API-Key: $KEY" "$GW/orders/echo"
  HOST=api.globex.test check "own tenant's key" 200 -H "X-API-Key: $GLOBEX_KEY" "$GW/orders/echo"
  check "public route"            200 "$GW/status/ok"
  check "backend is cloud metadata" 502 "$GW/metadata/ok"
  check "backend is our Redis"    502 "$GW/redis/ok"
  # Redis would cause a 502 too, so make sure that the address check refused it.
  if grep -F "$(tr -d '\r' <tmp/headers | awk 'tolower($1)=="x-request-id:"{print $2}')" tmp/gateway.log | grep -q 'not allowed'; then
    echo "ok    refused before connecting"
  else echo "FAIL  the address check did not refuse Redis"; fail=1; fi
  check "mutual TLS backend"      200 "$GW/secure/ok"
  HOST=api.globex.test check "another tenant's certificate" 502 "$GW/borrow/ok"
  bin/samplebackend -reissue 2>>tmp/backend.log; sleep 4 # the gateway looks for new files every 3 seconds
  check "after certificate rotation" 200 "$GW/secure/ok"
  got=$(curl -sk -m 5 -o /dev/null -w '%{http_code}' https://127.0.0.1:9444/ok || true)
  if [ "$got" = 000 ]; then echo "ok    backend refuses direct calls"; else echo "FAIL  backend answered a direct call: $got"; fail=1; fi
  smoke_webhooks
  for i in 1 2 3; do curl -s -o /dev/null -H 'Host: api.acme.test' -H "X-API-Key: $KEY" "$GW/limited/ok"; done
  check "over the rate limit"     429 -H "X-API-Key: $KEY" "$GW/limited/ok"
  grep -qi '^retry-after: [1-9]' tmp/headers || { echo "FAIL  no Retry-After"; fail=1; }
  id=${KEY#gwk_}; id=${id%%_*}
  bin/gatewayctl key-revoke -tenant acme -key "$id" 2>>tmp/ctl.log
  bin/gatewayctl client-disable -tenant globex -client partner-1 2>>tmp/ctl.log
  sleep 10 # a revoked key may stay in the cache this long
  check "revoked key"             401 -H "X-API-Key: $KEY" "$GW/orders/echo"
  HOST=api.globex.test check "client turned off" 401 -H "X-API-Key: $GLOBEX_KEY" "$GW/orders/echo"
  bin/gatewayctl client-enable -tenant globex -client partner-1 2>>tmp/ctl.log
  check_shutdown
}

case "${1:-run}" in
run)
  start_public
  echo "Try: curl -i -H 'Host: api.acme.test' $GW/orders/echo"
  tail -f -n +1 tmp/gateway.log & started $!
  wait "$gw_pid" ;;
access)
  start_access
  echo "Ready. In another terminal: source tmp/partner.env, then follow docs/QUICKSTART.md"
  tail -f -n +1 tmp/gateway.log & started $!
  wait "$gw_pid" ;;
console)
  start_access; start_console
  echo "Open http://localhost:8090 in Chrome or Firefox. Users and password: deploy/local/dex.yaml"
  tail -f -n +1 tmp/console.log & started $!
  wait "$console_pid" ;;
console-e2e)
  start_access; start_console
  (cd console && CONSOLE_URL=http://localhost:8090 DEX_PASSWORD=local-only-password npx --no-install playwright test) ;;
smoke)
  start_public; smoke_public; stop
  start_access; smoke_access
  exit $fail ;;
quickstart)
  start_access
  source tmp/partner.env
  ./scripts/check-quickstart.sh ;;
partner-demo)
  start_access
  source tmp/partner.env
  (cd examples/partner-orders && npm ci --no-audit --no-fund --silent && npm run --silent demo) ;;
attack)
  start_access; start_console
  ATTACK_TARGET=127.0.0.1:8080 go test -count=1 -tags attack ./internal/attack ${ATTACK_FLAGS:-} ;;
*) echo "usage: $0 run|access|console|console-e2e|smoke|quickstart|partner-demo|attack" >&2; exit 2 ;;
esac
