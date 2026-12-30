# One file for every image. Build one with, for example:
#   docker build -f deploy/docker/Dockerfile --target gateway -t gateway .
#
# Base images are pinned by digest, because a tag can be moved to other content.
# The digests cover several platforms, so this builds on a Mac and for Cloud Run.
# Our programs run as user 65532 in an image with no shell and no package manager.
#
# No HEALTHCHECK: Cloud Run has its own probes and ignores it, and these images
# have no program that could run one. (The scanner reports this, DS-0026.)

FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS source
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS="-mod=readonly -trimpath -buildvcs=false" GOTOOLCHAIN=local
COPY go.mod go.sum ./
RUN go mod download
COPY cmd cmd
COPY internal internal
ARG TARGETOS TARGETARCH
ENV GOOS=$TARGETOS GOARCH=$TARGETARCH

# One stage for each program, so Docker builds only what the target needs.
FROM source AS build-gateway
RUN --mount=type=cache,target=/root/.cache/go-build go build -ldflags="-s -w -buildid=" -o /out/gateway ./cmd/gateway
FROM source AS build-webhookworker
RUN --mount=type=cache,target=/root/.cache/go-build go build -ldflags="-s -w -buildid=" -o /out/webhookworker ./cmd/webhookworker
FROM source AS build-gatewayctl
RUN --mount=type=cache,target=/root/.cache/go-build go build -ldflags="-s -w -buildid=" -o /out/gatewayctl ./cmd/gatewayctl
FROM source AS build-samplebackend
RUN --mount=type=cache,target=/root/.cache/go-build go build -ldflags="-s -w -buildid=" -o /out/samplebackend ./cmd/samplebackend
FROM source AS build-console
RUN --mount=type=cache,target=/root/.cache/go-build go build -ldflags="-s -w -buildid=" -o /out/console ./cmd/console

# The console's pages are plain files, the same on every platform.
FROM --platform=$BUILDPLATFORM node:26.15.1-alpine@sha256:5f34ae846dc28d3666d2929d94301a3cf79ca946c36f467525ee869dfb171e33 AS pages
WORKDIR /console
ENV NEXT_TELEMETRY_DISABLED=1
COPY console/package.json console/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY console .
RUN npm run build

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5 AS base
USER 65532:65532

FROM base AS gateway
COPY --from=build-gateway /out/gateway /app
ENTRYPOINT ["/app"]

FROM base AS webhookworker
COPY --from=build-webhookworker /out/webhookworker /app
ENTRYPOINT ["/app"]

FROM base AS gatewayctl
COPY --from=build-gatewayctl /out/gatewayctl /app
ENTRYPOINT ["/app"]

FROM base AS samplebackend
COPY --from=build-samplebackend /out/samplebackend /app
ENTRYPOINT ["/app"]

FROM base AS console
COPY --from=build-console /out/console /app
COPY --from=pages /console/out /pages
ENV CONSOLE_STATIC_DIR=/pages
ENTRYPOINT ["/app"]

# Postgres and Redis for the database VM: the versions of compose.yaml in their
# small variants, plus our settings. The VM cannot reach Docker Hub.
FROM postgres:18.7-alpine@sha256:8b91ad9fee480dd9c050dd82285299bd6922db2a7cf19afb00fdb936ec561ce5 AS postgres
# Fixes that are newer than the pinned image (found by the image scan).
RUN apk upgrade --no-cache busybox busybox-binsh ssl_client krb5-libs
# gosu only helps a container that starts as root. This one never does.
RUN rm /usr/local/bin/gosu
COPY deploy/docker/database/postgresql.conf deploy/docker/database/pg_hba.conf /etc/gateway/
COPY --chmod=0555 deploy/docker/database/10-roles.sh /docker-entrypoint-initdb.d/
USER postgres
CMD ["postgres", "-c", "config_file=/etc/gateway/postgresql.conf"]

FROM redis:8.12.2-alpine@sha256:7c001f908c1ff6b7cb87fabf75dce17abea4de0f4a4a1e26d94a43a7c2a4ddb2 AS redis
RUN apk upgrade --no-cache busybox busybox-binsh ssl_client
COPY deploy/docker/database/redis.conf /etc/gateway/
USER redis
ENTRYPOINT ["redis-server", "/etc/gateway/redis.conf"]
CMD []
