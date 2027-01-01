# Shared by the benchmark scripts. Source it from the repository root.
export GATEWAY_ALLOW_PRIVATE=127.0.0.1/32
WEBHOOK_SEALING_KEY=$(openssl rand -base64 32) # required to start; benchmarks store no webhooks
export WEBHOOK_SEALING_KEY
export GATEWAY_MAX_CONNECTIONS_PER_ADDRESS=1000 # k6 is one address
db=127.0.0.1:55432/gateway?sslmode=disable # local containers only; see compose.yaml
commit=$(git rev-parse --short HEAD)
[ -z "$(git status --porcelain -- cmd internal bench go.mod go.sum)" ] || commit="$commit-dirty"
pids=()
mkdir -p tmp
started() { pids+=("$1"); echo "$1" >>"tmp/pids.$$"; } # `make down` reads this file
trap 'kill "${pids[@]}" 2>/dev/null; wait 2>/dev/null || true; rm -f "tmp/pids.$$"' EXIT
go build -o bin/ ./cmd/...

start_access() { # one gateway on the given port, with Postgres and Redis
  DATABASE_URL="postgres://gateway_app:local-app@$db" REDIS_ADDR=127.0.0.1:56379 GATEWAY_LISTEN="127.0.0.1:$1" \
    bin/gateway >"tmp/bench-$1.log" 2>&1 & started $!
}
prepare_access() { # sets KEY
  export ADMIN_DATABASE_URL="postgres://gateway_admin:local-admin@$db" OWNER_DATABASE_URL="postgres://gateway_owner:local-owner@$db"
  bin/gatewayctl migrate 2>tmp/ctl.log
  bin/gatewayctl apply -f bench/access.yaml 2>>tmp/ctl.log
  bin/gatewayctl client-create -tenant bench -client load 2>>tmp/ctl.log || true # may exist already
  KEY=$(bin/gatewayctl key-create -tenant bench -client load -scopes bench -expires 1h 2>>tmp/ctl.log)
  export KEY
}
check_started() {
  sleep 1
  kill -0 "${pids[@]}" || { echo "a server did not start; is a port in use?" >&2; exit 1; }
}
describe_machine() {
  local cpu
  cpu=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || grep -m1 'model name' /proc/cpuinfo | cut -d: -f2)
  echo "- Date: $(date '+%F %T %Z')"
  echo "- Commit: $commit"
  echo "- Hardware:$(printf ' %s' $cpu), $(getconf _NPROCESSORS_ONLN) cores, $(uname -sm)"
}
