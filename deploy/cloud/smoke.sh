#!/usr/bin/env bash
# make cloud-smoke: checks the running demo. It changes nothing except one
# webhook endpoint of the demo client, which it deletes again.
#   PROJECT_ID=your-project-id deploy/cloud/smoke.sh
# It asks for an API key of tenant acme, made in the console for a client named
# "smoke" with the scopes reports:read, gateway:webhooks, and gateway:events.
# Exit 0: all good. 1: a check failed. 2: something could not be checked.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
need_project "${1:-}"
need_tools gcloud curl jq

failed=0
unknown=0
ok() { printf 'ok    %s\n' "$*"; }
bad() {
  printf 'FAIL  %s\n' "$*"
  failed=1
}
unsure() {
  printf '??    %s\n' "$*"
  unknown=1
}
# verdict TITLE command...: ok if the command succeeds.
verdict() {
  local title=$1
  shift
  if "$@" >/dev/null 2>&1; then ok "$title"; else bad "$title"; fi
}

umask 077
work=$(mktemp -d)
endpoint=""
finish() {
  if [ -n "$endpoint" ]; then
    call -X DELETE -H "@$work/key" "$api/webhook-endpoints/$endpoint"
    [ "$status" = 204 ] || echo "Delete the webhook endpoint $endpoint by hand, in the console." >&2
  fi
  rm -rf "$work"
}
trap finish EXIT

# call curl-arguments...: sets $status, and leaves the answer in $work.
call() {
  : >"$work/body"
  : >"$work/headers"
  # IPv4, so that Google's log and ours write the address in the same way.
  status=$(curl -4 -s -m 60 -o "$work/body" -D "$work/headers" -w '%{http_code}' "$@") || true
}
header() { tr -d '\r' <"$work/headers" | awk -v name="$1:" 'tolower($1) == name { print $2; exit }'; }
field() { jq -r "$1 // empty" "$work/body" 2>/dev/null || true; }

limited_login 3
cd "$repo/deploy/cloud/environment"
"$terraform" init -input=false -reconfigure -backend-config="bucket=$PROJECT_ID-tfstate-environment" >/dev/null
hosts=$("$terraform" output -json tenant_hosts)
acme=$(jq -r '.acme // empty' <<<"$hosts")
globex=$(jq -r '.globex // empty' <<<"$hosts")
[ -n "$acme" ] && [ -n "$globex" ] || die "the demo is not running, or not with the tenants acme and globex"
api=https://$acme/_gateway/v1

echo "== Addresses and TLS (T-24)"
for host in "$acme" "$globex"; do
  # curl checks the certificate. Only the VM's backend answers /orders/echo, and
  # its only open port asks for our client certificate.
  call "https://$host/orders/echo"
  if [ "$status" = 200 ] && [ -n "$(header x-request-id)" ]; then
    ok "$host reaches the backend"
  else
    bad "$host: status $status from the public route"
  fi
  call "http://$host/orders/echo"
  case "$status $(header location)" in
    30[1278]\ https://* | 000*) ok "$host gives no data without TLS" ;;
    *) bad "$host: status $status without TLS" ;;
  esac
done

echo "== The caller's address (T-49)"
fake=198.51.100.7 # an address reserved for documentation
mark=smoke-$$-$RANDOM$RANDOM # to find this request in Google's log
call -H "X-Forwarded-For: $fake" "https://$acme/orders/echo?mark=$mark"
id=$(header x-request-id)
if [[ ! $id =~ ^[A-Za-z0-9._-]+$ ]]; then
  bad "no request ID to look for in the logs"
else
  ours=""
  googles=""
  for _ in $(seq 24); do # the logs arrive a little later
    entry=$(gcloud logging read "resource.type=\"cloud_run_revision\" AND jsonPayload.request_id=\"$id\"" \
      --project "$PROJECT_ID" --freshness=1h --limit=1 --format=json 2>/dev/null) || entry='[]'
    ours=$(jq -r '.[0].jsonPayload.remote_ip // empty' <<<"$entry")
    [ -z "$ours" ] || break
    sleep 5
  done
  if [ -z "$ours" ]; then
    unsure "our log line did not arrive"
  elif [ "$ours" = "$fake" ]; then
    bad "the caller's made-up address was believed"
  else
    ok "a made-up X-Forwarded-For is ignored"
    # Google's own log of the same request must name the same caller.
    for _ in $(seq 24); do
      entry=$(gcloud logging read "logName:\"run.googleapis.com%2Frequests\" AND httpRequest.requestUrl:\"$mark\"" \
        --project "$PROJECT_ID" --freshness=1h --limit=1 --format=json 2>/dev/null) || entry='[]'
      googles=$(jq -r '.[0].httpRequest.remoteIp // empty | sub("^(?<ip>[0-9.]+):[0-9]+$"; "\(.ip)")' <<<"$entry")
      [ -z "$googles" ] || break
      sleep 5
    done
    if [ -z "$googles" ]; then
      unsure "Google's log line was not found, so the real address is not compared"
    else
      verdict "our log and Google's log name the same caller" [ "$ours" = "$googles" ]
    fi
  fi
fi

echo "== Sign-in and webhooks"
call "https://$acme/reports/echo"
verdict "no key is refused" [ "$status" = 401 ]
if [ -z "${SMOKE_KEY:-}" ] && [ -t 0 ]; then
  read -r -s -p "API key of client smoke in acme (not shown, Enter to skip): " SMOKE_KEY
  echo
fi
if [ -z "${SMOKE_KEY:-}" ]; then
  unsure "no API key given: key, tenant, and webhook checks were skipped"
else
  # In a file, because other programs can read a command's arguments.
  printf 'X-API-Key: %s\n' "$SMOKE_KEY" >"$work/key"
  unset SMOKE_KEY
  call -H "@$work/key" "https://$acme/reports/echo"
  if [ "$status" != 200 ]; then
    bad "the key was refused with status $status, so the checks that need it were skipped"
  else
    ok "the key works for its own tenant"
    call -H "@$work/key" "https://$globex/reports/echo"
    verdict "the key is refused by the other tenant" [ "$status" = 401 ]

    call -H "@$work/key" -H 'Content-Type: application/json' -d '{"url":"https://169.254.169.254/"}' "$api/webhook-endpoints"
    endpoint=$(field .id)
    call -H "@$work/key" -H 'Content-Type: application/json' -H "Idempotency-Key: smoke-$endpoint" \
      -d '{"client_id":"smoke","type":"smoke.test","data":{}}' "$api/events"
    event=$(field .id)
    result=""
    if [ -n "$endpoint" ] && [ -n "$event" ]; then
      for _ in $(seq 20); do
        call -H "@$work/key" "$api/deliveries?event_id=$event&endpoint_id=$endpoint"
        delivery=$(field '.data[0].id')
        [ -z "$delivery" ] || call -H "@$work/key" "$api/deliveries/$delivery"
        result=$(field '.attempts[0].result')
        # "unknown" is an attempt that has not ended yet.
        [ -z "$result" ] || [ "$result" = unknown ] || break
        sleep 3
      done
    fi
    if [ "$result" = address_not_allowed ]; then
      ok "a webhook to the metadata address is refused"
    else
      bad "webhook to the metadata address: result '$result', last status $status"
    fi
  fi
fi

echo "== The database machine is private (T-83)"
# list TITLE FILTER gcloud-arguments...: the JSON answer must match the filter.
list() {
  local title=$1 filter=$2 found
  shift 2
  if ! found=$(gcloud "$@" --project "$PROJECT_ID" --format=json --quiet 2>/dev/null); then
    unsure "$title: could not check"
  elif jq -e "$filter" <<<"$found" >/dev/null 2>&1; then
    ok "$title"
  else
    bad "$title"
  fi
}
list "one machine, without a public address" \
  'length == 1 and ([.[].networkInterfaces[] | (.accessConfigs // []) + (.ipv6AccessConfigs // []) | .[]] | length == 0)' \
  compute instances list
list "no load balancer rule" 'length == 0' compute forwarding-rules list
list "the firewall lets only our subnet in" \
  '[.[] | select((.network | endswith("/gateway")) and .direction == "INGRESS" and .allowed and (.disabled | not))]
   | length == 1 and .[0].sourceRanges == ["10.8.0.0/24"] and ([.[0].allowed[].ports[]] | sort) == ["5432", "6379", "9444"]' \
  compute firewall-rules list

echo "== Terraform (T-81)"
TF_VAR_project_number=$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')
TF_VAR_image_tag=$("$terraform" output -raw image_tag)
TF_VAR_secrets_version=$("$terraform" output -raw secrets_version)
# Google's sign-in client is needed only when a new version is written.
export TF_VAR_project_id=$PROJECT_ID TF_VAR_region=$REGION TF_VAR_oidc_client_id=none TF_VAR_oidc_client_secret=none
export TF_VAR_project_number TF_VAR_image_tag TF_VAR_secrets_version
plan=0
"$terraform" plan -input=false -lock=false -no-color -detailed-exitcode >"$work/plan" 2>&1 || plan=$?
case $plan in
  0) ok "a second plan changes nothing" ;;
  2) bad "a second plan wants changes: $(sed -n 's/^  # //p' "$work/plan" | head -n 5 | paste -s -d ';' -)" ;;
  *) unsure "the plan failed: $(grep -m 1 Error "$work/plan" || true)" ;;
esac

# Look for the real values. They stay in this process: printf is part of bash,
# and grep gets them through a pipe.
secret() { gcloud secrets versions access latest --secret "gw-$1" --project "$PROJECT_ID" 2>/dev/null; }
values=$(
  # One line for each password, and the first line of each private key. A key's
  # later lines hold the public half, which certificates show too.
  secret database | jq -Rr 'split(" ") | .[1] | @base64d' | sed -n 's/^[a-z]*=//p; s/^requirepass //p; /BEGIN/{n;p;}'
  secret gateway | jq -r '.env.WEBHOOK_SEALING_KEY // empty'
  secret console | jq -r '.env.OIDC_CLIENT_SECRET // empty'
) || values=""
if [ "$(grep -c . <<<"$values")" -ne 11 ] || ! state=$("$terraform" state pull) || [ "$(jq '.resources | length' <<<"$state")" -eq 0 ]; then
  unsure "could not read the 11 secret values or the state"
elif grep -qF 'PRIVATE KEY' <<<"$state" || grep -qFf <(printf '%s\n' "$values") <<<"$state"; then
  bad "the state holds a secret"
else
  ok "the state holds none of the 11 passwords and keys"
fi

echo
[ $failed -eq 0 ] || { echo "Something is wrong. Destroy the demo if you cannot fix it now."; exit 1; }
[ $unknown -eq 0 ] || { echo "Not everything could be checked."; exit 2; }
echo "All checks passed."
