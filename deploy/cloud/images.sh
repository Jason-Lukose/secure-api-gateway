#!/usr/bin/env bash
# Builds the images for the cloud, scans them, and pushes them.
#   REGISTRY=REGION-docker.pkg.dev/PROJECT/gateway IMAGE_TAG=commit deploy/cloud/images.sh
# Without PUSH=true it only builds and scans. Log in to the registry first.
set -euo pipefail
cd "$(dirname "$0")/../.."
registry=${REGISTRY:?set REGISTRY}
tag=${IMAGE_TAG:?set IMAGE_TAG}
trivy=aquasec/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 # 0.77.0
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# The VM's three images keep fixed tags (environment/main.tf).
images=(
  "gateway $tag" "webhookworker $tag" "console $tag" "gatewayctl $tag"
  "samplebackend demo" "postgres 18.7" "redis 8.12.2"
)
for entry in "${images[@]}"; do
  read -r name version <<<"$entry"
  image=$registry/$name:$version
  # One platform and no attestation: both would count against the free 0.5 GB.
  docker build --platform linux/amd64 --provenance=false -f deploy/docker/Dockerfile --target "$name" -t "$image" .
  # Stop on a serious weakness that has a fix.
  docker image save "$image" -o "$work/image.tar"
  docker run --rm -v "$work:/scan:ro" "$trivy" image --quiet --scanners vuln \
    --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1 --input /scan/image.tar
done
if [ "${PUSH:-}" = true ]; then
  for entry in "${images[@]}"; do
    read -r name version <<<"$entry"
    docker push -q "$registry/$name:$version"
  done
fi
