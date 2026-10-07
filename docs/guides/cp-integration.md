# Control-Plane Integration Guide

**Audience:** developers building a control plane (CP) that deploys and
manages containers on VMs running `simple-container-agent`.

## The model

The agent exposes a `v1` HTTPS API to the control plane. The control
plane is the source of truth for fleet policy; the agent runs workloads,
enforces limits, and reports state. The full request/response contract is
`docs/api/openapi.yaml`; the detailed guide is `docs/spec/simple-container-agent.md`.

## Transport and authentication

- Every connection is TLS with mutual authentication (the agent pins the
  control-plane's TLS client SPKI).
- Every request carries a signature over its canonical JSON (plus the
  prior UID for replay prevention). The agent verifies the signature
  against the pinned control-plane keys before processing.
- Admin operations require a key with role `admin`; read-only operations
  accept a `read-only` key.

## Registering a VM

1. Provision a VM and install the agent.
2. Have the agent register with your control plane: `scagent register
   --url https://cp.example --pin <spki> ...`, or push a signed fleet
   bundle that the agent applies at startup.
3. Confirm with the agent's health endpoint and by observing the first
   heartbeat arrive at the CP.

`scagent doctor` on the agent reports the same readiness you should check
from the CP before scheduling to a VM.

## Deploying a stack

```http
POST /v1/deployments        { stack: { service: { image, ... } } }
POST /v1/deployments/dry-run
```

Deployments are long-running operations: the `POST` returns an operation
object; poll `GET /v1/operations/{id}` until it is `succeeded` or
`failed`. On success you can read logs (`GET /v1/deployments/{id}/logs`),
metrics (`GET /v1/deployments/{id}/metrics`), and lifecycle events
(`GET /v1/deployments/{id}/events`). Update with `PUT`/`PATCH`, stop/start/
restart via `POST /v1/deployments/{id}/{stop,start,restart}`.

## Capacity and scheduling

`GET /v1/agent/capacity` and `GET /v1/agent/info` give you the VM's
resource envelope. `GET /v1/metrics/host` gives live host metrics. The
agent enforces per-deployment limits, so schedule against the reported
capacity and let the agent reject over-commit.

## Fleet configuration

Fleet policy (endpoints, keys, tunnel, proxy groups, backup targets,
feature flags) is delivered as a **signed bundle**. Verification is over
the canonical JSON minus the `signature` field (§17.1, see the signing
test vectors). Apply a bundle with:

```text
PUT /v1/agent/config       (full config)
PUT /v1/agent/network      (network section only)
```

The agent rejects stale generations, invalid signatures, and bundles that
violate local safety rails, and reports the applied generation in the next
heartbeat.

## Monitoring

The agent emits events you can subscribe to (`GET /v1/events`, plus a
webhook target configured via `PUT /v1/agent/webhooks`) and a Prometheus
text endpoint (`GET /v1/metrics/prometheus`).

## The Go client

`pkg/client` is the official Go client. `client.New` pins to the agent's
SPKI and signs every request. Every client method maps to a server route;
the `TestContract_*` suite in the repo enforces that the client and server
cannot drift apart.
