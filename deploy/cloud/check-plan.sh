#!/usr/bin/env bash
# Reads `terraform show -json` of a plan and refuses one that would delete the
# database VM. A deploy that nobody watches must never lose the data.
set -euo pipefail
if jq -e '[.resource_changes[]? | select(.type == "google_compute_instance" and (.change.actions | index("delete")))] | length == 0' >/dev/null; then
  echo "the plan keeps the database"
else
  echo "error: this plan would delete the database VM and its data." >&2
  echo "Is GCP_SECRETS_VERSION the number of the last 'make cloud-up'? To replace the VM on purpose, use make cloud-up." >&2
  exit 1
fi
