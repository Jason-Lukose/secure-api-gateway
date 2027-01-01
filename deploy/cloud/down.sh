#!/usr/bin/env bash
# make cloud-down: destroys the demo environment and then lists what is left.
# The bootstrap folder stays; it is free.
#   PROJECT_ID=your-project-id deploy/cloud/down.sh
set -euo pipefail
# shellcheck source=lib.sh
. "$(dirname "$0")/lib.sh"
need_project "${1:-}"
need_tools gcloud

cat <<PLAN
This will DESTROY the demo environment in project $PROJECT_ID: the Cloud Run
services, worker, and jobs, the VM WITH ITS DATABASE, the secret versions, and
the network. The data cannot be brought back. Terraform lists everything and
asks again. The bootstrap resources and the images stay.
PLAN
confirm
TF_VAR_project_number=$(gcloud projects describe "$PROJECT_ID" --format='value(projectNumber)')
limited_login 3
export TF_VAR_project_number TF_VAR_project_id=$PROJECT_ID TF_VAR_region=$REGION
# Destroy needs these set, but uses none of them.
export TF_VAR_image_tag=none TF_VAR_oidc_client_id=none TF_VAR_oidc_client_secret=none

cd "$repo/deploy/cloud/environment"
"$terraform" init -input=false -reconfigure -backend-config="bucket=$PROJECT_ID-tfstate-environment"
status=0
"$terraform" destroy || status=$?
if [ $status -ne 0 ]; then
  cat <<'WAIT'

Destroy did not finish. If the error is about the subnet or a serverless address:
Cloud Run keeps its addresses for 1 to 2 hours after its services are gone.
A network, a subnet, and such an address cost nothing. Run this script again
later.
WAIT
fi
"$repo/deploy/cloud/check-empty.sh" "$PROJECT_ID" || status=1
exit $status
