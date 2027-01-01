#!/usr/bin/env bash
# Lists what is left in the project after destroy. It only reads.
#   deploy/cloud/check-empty.sh your-project-id
# Exit 0: nothing left. 1: something left. 2: something could not be checked.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
need_project "${1:-}"
need_tools gcloud

left=0
unknown=0
# check TITLE gcloud-arguments...: anything printed is a leftover.
check() {
  local title=$1 found
  shift
  if ! found=$(gcloud "$@" --project "$PROJECT_ID" --quiet 2>&1); then
    printf '??  %s: could not check: %s\n' "$title" "$(printf '%s' "$found" | head -n 1)"
    unknown=1
  elif [ -n "$found" ]; then
    printf 'LEFT  %s:\n%s\n' "$title" "$(printf '%s\n' "$found" | sed 's/^/        /')"
    left=1
  else
    printf 'ok  %s\n' "$title"
  fi
}
name='--format=value(name)'

check "virtual machines" compute instances list "$name"
check "disks" compute disks list "$name"
check "disk snapshots" compute snapshots list "$name"
check "our own disk images" compute images list --no-standard-images "$name"
check "reserved addresses" compute addresses list "$name"
check "load balancer rules" compute forwarding-rules list "$name"
check "routers and NAT" compute routers list "$name"
# Google makes a network called "default" in every new project. It is not ours.
check "networks" compute networks list --filter='name!=default' "$name"
check "subnets" compute networks subnets list --filter='name!=default' "$name"
check "firewall rules" compute firewall-rules list --filter='NOT network~/default$' "$name"
check "Cloud Run services" run services list '--format=value(metadata.name)'
check "Cloud Run jobs" run jobs list '--format=value(metadata.name)'
check "Cloud Run worker pools" run worker-pools list '--format=value(metadata.name)'
check "own log buckets" logging buckets list --location=- --filter='NOT name~/(_Default|_Required)$' "$name"
check "other storage buckets" storage buckets list --filter="NOT name~^$PROJECT_ID-tfstate-" "$name"
check "other service accounts" iam service-accounts list \
  --filter='NOT email~^gw- AND NOT email~-compute@developer.gserviceaccount.com$' '--format=value(email)'

if secrets=$(gcloud secrets list --project "$PROJECT_ID" "$name" --quiet 2>/dev/null); then
  for secret in $secrets; do
    check "live versions of secret $secret" secrets versions list "$secret" --filter='state!=destroyed' "$name"
  done
else
  echo "??  secrets: could not check"
  unknown=1
fi

echo
echo "Kept on purpose by the bootstrap (free while the images stay under 0.5 GB):"
gcloud artifacts repositories describe gateway --location "$REGION" --project "$PROJECT_ID" \
  --format='value(sizeBytes)' 2>/dev/null | awk '{ printf "  images: %.0f MB\n", $1 / 1000000 }' ||
  echo "  image size: could not check"

[ $left -eq 0 ] || exit 1
[ $unknown -eq 0 ] || exit 2
echo "Nothing is left of the demo environment."
