#!/usr/bin/env bash
# Tests up.sh, down.sh, and smoke.sh without any cloud: gcloud, terraform,
# docker, and curl are replaced by small fakes. Run by `make cloud-check`.
# It shows that the scripts use the right account and notice what is wrong. It
# cannot show that Google behaves like the fakes: only part 4B can.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
t=$(mktemp -d)
trap 'rm -rf "$t"' EXIT

# A copy, because up.sh writes into the bootstrap folder.
mkdir -p "$t/repo/deploy/cloud/bootstrap" "$t/repo/deploy/cloud/environment" "$t/bin"
cp "$here"/*.sh "$t/repo/deploy/cloud/"
echo '# made up' >"$t/repo/deploy/cloud/bootstrap/terraform.tfvars"
printf '#!/bin/bash\necho "images $PUSH" >>"$LOG"\n' >"$t/repo/deploy/cloud/images.sh"

cat >"$t/bin/gcloud" <<'F'
#!/bin/bash
all="$*"
case "$all" in
  "auth print-access-token") echo owner-token ;;
  "auth print-access-token --impersonate-service-account=gw-deploy@example-project.iam.gserviceaccount.com")
    [ "$BREAK" != no-right ] || exit 1
    if [ "$BREAK" = slow-right ] && [ ! -f "$T/asked" ]; then touch "$T/asked"; exit 1; fi
    echo limited-token ;;
  "config get-value account") echo owner@example.com ;;
  "projects describe"*) echo 123456789012 ;;
  "storage buckets describe"*) exit 1 ;;
  "run jobs execute"*) echo "gcloud $all" >>"$LOG" ;;
  "logging read"*requests*)
    [[ $all == *'requestUrl:"smoke-'* ]] || exit 1
    ip=203.0.113.9:4242; [ "$BREAK" != google-differs ] || ip=203.0.113.10
    echo "[{\"httpRequest\":{\"remoteIp\":\"$ip\"}}]" ;;
  "logging read"*)
    ip=203.0.113.9; [ "$BREAK" != believes-address ] || ip=198.51.100.7
    [ "$BREAK" != no-logs ] || { echo '[]'; exit; }
    echo "[{\"jsonPayload\":{\"remote_ip\":\"$ip\"}}]" ;;
  "compute instances list"*)
    ac=""; [ "$BREAK" != public-vm ] || ac=',"accessConfigs":[{"natIP":"203.0.113.50"}]'
    echo "[{\"networkInterfaces\":[{\"networkIP\":\"10.8.0.2\"$ac}]}]" ;;
  "compute forwarding-rules list"*) if [ "$BREAK" = load-balancer ]; then echo '[{}]'; else echo '[]'; fi ;;
  "compute firewall-rules list"*)
    from=10.8.0.0/24; [ "$BREAK" != open-firewall ] || from=0.0.0.0/0
    echo "[{\"network\":\"x/gateway\",\"direction\":\"INGRESS\",\"allowed\":[{\"ports\":[\"5432\",\"6379\",\"9444\"]}],\"sourceRanges\":[\"$from\"]},
      {\"network\":\"x/gateway\",\"direction\":\"INGRESS\",\"denied\":[{}],\"sourceRanges\":[\"0.0.0.0/0\"]},
      {\"network\":\"x/default\",\"direction\":\"INGRESS\",\"allowed\":[{}],\"sourceRanges\":[\"0.0.0.0/0\"]}]" ;;
  *"--secret gw-database"*)
    [ "$BREAK" != no-secret ] || exit 1
    b() { printf '%s %s\n' "$1" "$(printf '%b' "$2" | base64 | tr -d '\n')"; }
    b roles 'owner=pw-one\nadmin=pw-two\napp=pw-three\nworker=pw-four\nconsole=pw-five\n'
    b redis.conf 'requirepass pw-six\n'
    for k in ca server client; do b $k-key.pem "-----BEGIN MADE UP-----\nkey-$k-1\nshared-public-half\n-----END MADE UP-----\n"; done ;;
  *"--secret gw-gateway"*) echo '{"env":{"WEBHOOK_SEALING_KEY":"sealing-value"}}' ;;
  *"--secret gw-console"*) echo '{"env":{"OIDC_CLIENT_SECRET":"oidc-value"}}' ;;
  *) echo "the fake gcloud does not know: $all" >&2; exit 1 ;;
esac
F
cat >"$t/bin/terraform" <<'F'
#!/bin/bash
echo "terraform $(basename "$PWD") $1 with ${GOOGLE_OAUTH_ACCESS_TOKEN:-nothing}" >>"$LOG"
case "$*" in
  "output -json tenant_hosts") echo '{"acme":"acme.example","globex":"globex.example"}' ;;
  "output -raw image_tag") printf abc ;;
  "output -raw secrets_version") printf 1 ;;
  plan*) [ "$BREAK" != drift ] || { echo '  # google_compute_instance.database must be replaced'; exit 2; } ;;
  "state pull")
    extra=""
    [ "$BREAK" != password-in-state ] || extra=pw-three
    [ "$BREAK" != key-in-state ] || extra=key-server-1
    echo "{\"resources\":[{\"a\":\"shared-public-half $extra\"}]}" ;;
esac
F
cat >"$t/bin/curl" <<'F'
#!/bin/bash
url=${!#} out="" head="" key="" method=GET body="" status=200 location=""
[[ "$*" != *gwk_* ]] || { echo "the key is visible in the arguments" >&2; echo leaked >>"$LOG"; }
while [ $# -gt 0 ]; do
  case $1 in
    -o) out=$2; shift ;;
    -D) head=$2; shift ;;
    -H) [[ $2 != @* ]] || key=$(cat "${2#@}"); shift ;;
    -X) method=$2; shift ;;
    -d) method=POST; shift ;;
  esac
  shift
done
case "$method $url" in
  *http://*) status=302 location="https://${url#http://}"; [ "$BREAK" != plain-http ] || status=200 location="" ;;
  *//acme.example/orders/*) [ "$BREAK" != backend-down ] || status=502 ;;
  *//acme.example/reports/*) [ -n "$key" ] || status=401; [ "$BREAK" != open-route ] || status=200 ;;
  *//globex.example/reports/*) status=401; [ "$BREAK" != shared-key ] || status=200 ;;
  "POST "*/webhook-endpoints) status=201 body='{"id":"we_1"}' ;;
  "POST "*/events) status=202 body='{"id":"evt_1"}' ;;
  "GET "*/deliveries\?*) body='{"data":[{"id":"dl_1"}]}' ;;
  "GET "*/deliveries/dl_1)
    r=address_not_allowed; [ "$BREAK" != metadata-reached ] || r=success
    [ -f "$T/attempted" ] || { touch "$T/attempted"; r=unknown; } # still running the first time
    body="{\"attempts\":[{\"result\":\"$r\"}]}" ;;
  "DELETE "*/webhook-endpoints/we_1) status=204; echo "endpoint deleted" >>"$LOG" ;;
esac
printf '%s' "$body" >"$out"
printf 'HTTP/2 %s\r\nX-Request-ID: req-1\r\nLocation: %s\r\n' "$status" "$location" >"$head"
printf '%s' "$status"
F
printf '#!/bin/bash\n[ "$1" != login ] || echo "docker login with $(cat)" >>"$LOG"\n' >"$t/bin/docker"
printf '#!/bin/bash\n[[ "$*" != *rev-parse* ]] || echo 0123456789ab\n' >"$t/bin/git"
printf '#!/bin/bash\n' >"$t/bin/sleep"
chmod +x "$t"/bin/* "$t/repo/deploy/cloud/images.sh"

# run BREAK script: sets $code; the output is in $t/out and the calls in $t/log.
run() {
  : >"$t/log"
  rm -f "$t/asked" "$t/attempted" "$t/repo/deploy/cloud/bootstrap/backend_override.tf"
  code=0
  echo example-project | env PATH="$t/bin:$PATH" T="$t" LOG="$t/log" BREAK="$1" TERRAFORM="$t/bin/terraform" \
    PROJECT_ID=example-project SMOKE_KEY="${KEY-gwk_example}" ADMIN_EMAIL=owner@example.com \
    TF_VAR_oidc_client_id=id TF_VAR_oidc_client_secret=value \
    "$t/repo/deploy/cloud/$2" >"$t/out" 2>&1 || code=$?
}
die() {
  echo "FAIL  $*" >&2
  cat "$t/out" "$t/log" >&2
  exit 1
}
has() { grep -qF -- "$2" "$t/$1" || die "$3: no '$2'"; }
hasnt() { ! grep -qF -- "$2" "$t/$1" || die "$3: found '$2'"; }

# The owner's login is for the bootstrap only (S-38).
for case in none slow-right; do
  run $case up.sh
  [ $code -eq 0 ] || die "up.sh, $case: exit $code"
  has log 'terraform bootstrap apply with owner-token' up.sh
  has log 'docker login with limited-token' up.sh
  has log 'terraform environment apply with limited-token' up.sh
  has log '--impersonate-service-account=gw-deploy@' up.sh
  hasnt log 'environment apply with owner' up.sh
done
run no-right up.sh
[ $code -ne 0 ] || die "up.sh goes on without the limited account"
hasnt log 'terraform environment' "up.sh without the limited account"
run none down.sh
has log 'terraform environment destroy with limited-token' down.sh
hasnt log owner-token down.sh
run no-right down.sh
[ $code -ne 0 ] || die "down.sh goes on without the limited account"
hasnt log 'terraform environment' "down.sh without the limited account"
echo "ok    up.sh and down.sh use the limited account for the environment"

run none smoke.sh
[ $code -eq 0 ] || die "smoke.sh fails on a healthy demo"
hasnt out 'FAIL' smoke.sh
hasnt out '??' smoke.sh
has log 'endpoint deleted' smoke.sh
hasnt log leaked smoke.sh
hasnt log owner-token smoke.sh
for secret in gwk_example pw- key-ca sealing-value oidc-value; do hasnt out "$secret" "smoke.sh shows a secret"; done

# Each fault must be noticed, by the right check.
while IFS='|' read -r fault want text; do
  run "$fault" smoke.sh
  [ $code -eq "$want" ] || die "smoke.sh with $fault: exit $code, want $want"
  has out "$text" "smoke.sh with $fault"
done <<'CASES'
backend-down|1|FAIL  acme.example: status 502
plain-http|1|FAIL  acme.example: status 200 without TLS
believes-address|1|FAIL  the caller's made-up address was believed
google-differs|1|FAIL  our log and Google's log
no-logs|2|??    our log line did not arrive
open-route|1|FAIL  no key is refused
shared-key|1|FAIL  the key is refused by the other tenant
metadata-reached|1|FAIL  webhook to the metadata address
public-vm|1|FAIL  one machine, without a public address
load-balancer|1|FAIL  no load balancer rule
open-firewall|1|FAIL  the firewall lets only our subnet in
drift|1|FAIL  a second plan wants changes: google_compute_instance.database must be replaced
password-in-state|1|FAIL  the state holds a secret
key-in-state|1|FAIL  the state holds a secret
no-secret|2|??    could not read the 11 secret values
CASES
KEY="" run none smoke.sh
[ $code -eq 2 ] || die "smoke.sh without a key: exit $code, want 2"
echo "ok    smoke.sh passes on a healthy demo and notices 15 faults"
