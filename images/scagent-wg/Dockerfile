# SPDX-License-Identifier: Apache-2.0

# scagent-wg: the WireGuard sidecar for the core deployment (guide §4.3).
# Multi-stage build: compile the static binary, then assemble a minimal
# runtime image with the wireguard-tools (wg) and iproute2 (ip) binaries.
# The build context is the repository root:
#   docker build -f images/scagent-wg/Dockerfile .
#
# Run with:
#   --cap-add=NET_ADMIN --device=/dev/net/tun --network=host
#   --privileged   (the sidecar creates its own network namespace)
#   -e SCA_WG_ADDRESS=10.77.1.5/16
#   -v /etc/scagent-wg/peers.d:/etc/scagent-wg/peers.d:ro
#   -v /var/lib/scagent-wg:/var/lib/scagent-wg

# ---- build stage: compile the static binary ----
# On the builder's own architecture: Go cross-compiles faster than QEMU runs.
FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
ARG TARGETOS TARGETARCH
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w" -o /out/scagent-wg ./cmd/scagent-wg

# ---- tools stage: collect wg and ip with their shared libs ----
FROM alpine:3.20 AS tools
RUN apk add --no-cache wireguard-tools iproute2

# ---- runtime stage ----
FROM alpine:3.20
RUN apk add --no-cache libmnl libcap libelf zlib zstd
COPY --from=build /out/scagent-wg /usr/local/bin/scagent-wg
COPY --from=tools /usr/bin/wg /usr/bin/wg
COPY --from=tools /sbin/ip /sbin/ip
ENTRYPOINT ["/usr/local/bin/scagent-wg"]
