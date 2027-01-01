# Shared by the cloud scripts. Source it; do not run it.

die() {
  echo "error: $*" >&2
  exit 1
}

# The project must be named every time, so that no script can touch whatever
# project gcloud happens to point at.
need_project() {
  PROJECT_ID=${1:-${PROJECT_ID:-}}
  [ -n "$PROJECT_ID" ] || die "give the project ID: PROJECT_ID=your-project-id"
  [[ $PROJECT_ID =~ ^[a-z][a-z0-9-]{4,28}[a-z0-9]$ ]] || die "not a project ID: $PROJECT_ID"
  REGION=${REGION:-us-central1}
  export PROJECT_ID REGION CLOUDSDK_CORE_PROJECT=$PROJECT_ID
}

need_tools() {
  local tool
  for tool in "$@"; do
    command -v "$tool" >/dev/null || die "$tool is not installed (see docs/CLOUD.md)"
  done
}

confirm() {
  local answer
  read -r -p "Type the project ID to go on: " answer
  [ "$answer" = "$PROJECT_ID" ] || die "stopped; nothing was changed"
}

# Both logins are tokens that end after an hour. No key file is made or used.

# The owner may do anything, so this is for the bootstrap only.
owner_login() {
  GOOGLE_OAUTH_ACCESS_TOKEN=$(gcloud auth print-access-token) || die "run: gcloud auth login"
  export GOOGLE_OAUTH_ACCESS_TOKEN
}

# The rights of the deploy account, which are the ones GitHub gets. Used for
# everything after the bootstrap (S-38). New rights can take minutes to work.
#   limited_login TRIES
limited_login() {
  local tries=$1
  unset GOOGLE_OAUTH_ACCESS_TOKEN # never fall back to the owner
  DEPLOY_ACCOUNT=gw-deploy@$PROJECT_ID.iam.gserviceaccount.com
  until GOOGLE_OAUTH_ACCESS_TOKEN=$(gcloud auth print-access-token --impersonate-service-account="$DEPLOY_ACCOUNT"); do
    tries=$((tries - 1))
    [ $tries -gt 0 ] || die "cannot use $DEPLOY_ACCOUNT; only the person who ran make cloud-up may"
    echo "Waiting for the right to use $DEPLOY_ACCOUNT ..." >&2
    sleep 10
  done
  export GOOGLE_OAUTH_ACCESS_TOKEN
}

repo=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
terraform=${TERRAFORM:-$repo/bin/tools/terraform}
[ -x "$terraform" ] || terraform=$(command -v terraform) || die "terraform 1.17.3 is not installed"
