#!/usr/bin/env bash
# make cloud-up: creates the demo on Google Cloud. It costs nothing only within
# the free amounts, so destroy it afterwards (deploy/cloud/down.sh).
#   PROJECT_ID=your-project-id deploy/cloud/up.sh
# Optional: ADMIN_EMAIL invites you to the console as an admin of tenant acme.
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
need_project "${1:-}"
need_tools gcloud docker git
settings=$repo/deploy/cloud/bootstrap/terraform.tfvars
[ -f "$settings" ] || die "write $settings first (see docs/CLOUD.md)"

tag=$(git -C "$repo" rev-parse --short=12 HEAD)
[ -z "$(git -C "$repo" status --porcelain)" ] || tag=$tag-local-$(date +%s) # a new tag, so that the change is deployed

cat <<PLAN
This will, in Google Cloud project $PROJECT_ID, region $REGION:
  1. bootstrap: enable APIs, set the budget alert, make the state buckets, the
     image registry, the service accounts, empty secrets, and GitHub's trust
  2. build seven images (tag $tag), scan them, and push them
  3. environment: make the network, the VM, five secret versions, the database
     jobs, two Cloud Run services, and the webhook worker
Terraform shows each change and asks again before it makes it.
PLAN
confirm
owner_login
TF_VAR_laptop_user=$(gcloud config get-value account 2>/dev/null)
export TF_VAR_laptop_user
TF_VAR_project_number=$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')
export TF_VAR_project_number TF_VAR_project_id=$PROJECT_ID TF_VAR_region=$REGION

# 1. The first run keeps the state on this computer, because the bucket does not
#    exist yet. Then the state moves into the bucket.
cd "$repo/deploy/cloud/bootstrap"
remote=backend_override.tf
write_backend() {
  printf 'terraform {\n  backend "gcs" {\n    bucket = "%s-tfstate-bootstrap"\n    prefix = "bootstrap"\n  }\n}\n' "$PROJECT_ID" >$remote
}
if [ ! -f $remote ] && gcloud storage buckets describe "gs://$PROJECT_ID-tfstate-bootstrap" >/dev/null 2>&1; then
  write_backend
fi
"$terraform" init -input=false
"$terraform" apply
if [ ! -f $remote ]; then
  write_backend
  "$terraform" init -migrate-state -force-copy -input=false
  rm -f terraform.tfstate terraform.tfstate.backup
fi

# From here on with the limited account.
# 2.
limited_login 30
printf '%s' "$GOOGLE_OAUTH_ACCESS_TOKEN" | docker login -u oauth2accesstoken --password-stdin "https://$REGION-docker.pkg.dev"
REGISTRY=$REGION-docker.pkg.dev/$PROJECT_ID/gateway IMAGE_TAG=$tag PUSH=true "$repo/deploy/cloud/images.sh"
docker logout "$REGION-docker.pkg.dev" >/dev/null

# 3.
if [ -z "${TF_VAR_oidc_client_id:-}" ]; then
  read -r -p "OAuth client ID: " TF_VAR_oidc_client_id
fi
if [ -z "${TF_VAR_oidc_client_secret:-}" ]; then
  read -r -s -p "OAuth client secret (not shown): " TF_VAR_oidc_client_secret
  echo
fi
export TF_VAR_oidc_client_id TF_VAR_oidc_client_secret TF_VAR_image_tag=$tag
limited_login 3 # the first one may have ended during the build
cd "$repo/deploy/cloud/environment"
"$terraform" init -input=false -reconfigure -backend-config="bucket=$PROJECT_ID-tfstate-environment"
"$terraform" apply || die "apply failed. If the database job could not connect, run this script again."
"$terraform" output

invite=(gcloud run jobs execute gw-migrate --project "$PROJECT_ID" --region "$REGION" --wait
  "--impersonate-service-account=$DEPLOY_ACCOUNT"
  "--args=user-invite,-tenant,acme,-role,admin,-issuer,https://accounts.google.com,-email,${ADMIN_EMAIL:-YOUR_EMAIL}")
if [ -n "${ADMIN_EMAIL:-}" ]; then
  "${invite[@]}"
else
  echo "Invite yourself to the console:"
  echo "  ${invite[*]}"
fi
echo "Check it: make cloud-smoke PROJECT=$PROJECT_ID"
echo "When the demo is over: PROJECT_ID=$PROJECT_ID deploy/cloud/down.sh"
