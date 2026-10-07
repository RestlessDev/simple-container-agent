# Development Guide

How the repository is structured and how to work on it effectively. For the
merge gate and commit conventions, see `CONTRIBUTING.md`; for the sprint,
see the sprint plan in the docs repo.

## Repository layout

- `cmd/` — entry points: `scagent` (the daemon) and `scactl` (the on-host
  admin CLI) and `fakecp`, `admin-key`, `sign-release` tools.
- `pkg/` — public packages:
  - `pkg/apitypes` — the API wire types, canonical JSON, and the guide
    fixture contract.
  - `pkg/client` — the Go client for a control plane, whose `RouteTable`
    is the authoritative list of routes.
- `internal/` — implementation:
  - `apiserver/` — the HTTP server and the per-surface handler packages
    (`agentapi`, `deployments`, `logsapi`, `eventsapi`, `metricsapi`,
    `fleetapi`, `backupapi`).
  - `backup/` and `backup/archive/` — backup orchestration and the archive
    format (encryption, manifest MAC, key wrapping, tar/untar).
  - `reconcile/` — the reconciler loop.
  - `crypto/{sign,seal}` — request signatures and sealed values.
  - `engine/`, `podman/`, `compose/`, `firewall/`, `wireguard/`,
    `capacity/`, `state/`, `ops/`, `fleet/`, `identity/`, `register/`,
    `selfupdate/`, `events/`, `version/`.
- `docs/` — the finished public documentation: `spec/`, `api/`,
  `guides/`, `deploy/`, and `sprints/`.
- `install/` — the installer and its tests.
- `dev/` — development scripts including `vm-test.sh` for the VM-based
  integration harness.

## The contract-first build

Code and docs are one artifact. When you change a wire type, the guide
fixture tests in `pkg/apitypes` and the OpenAPI coverage test enforce that
the docs keep up. The client `RouteTable` in `pkg/client` is checked
against `apiserver.Routes()` both ways. Change these together:

1. Change the type and its validation.
2. Update the guide's marked JSON examples (in the docs repo) and the
   OpenAPI spec.
3. Add/update the client method and its `RouteTable` entry.
4. Let the drift tests confirm all three agree.

## Running the suite

```bash
make check              # the merge gate (fmt, vet, lint, race, sh-check)
make test-race ./pkg/…  # a single package with the race detector
make vm-test            # VM integration tests (needs the VM harness)
```

## Debugging

- Logs: journald structured logs from `scagent`; `scagent doctor logs`
  for a non-root view.
- Diagnostics: `scagent doctor` prints a numbered health report.
- The fake control plane (`cmd/fakecp`) drives registration and config
  without a real CP: `fakecp serve`, then register an agent against it.

## Adding a VM-backed test

The integration harness lives in `dev/vm-test.sh` with scenarios under
`install/test/`. A scenario builds a clean VM, runs the installer, and
asserts `scagent doctor` shows no `FAIL`. Locally these need libvirt and a
`default` network (`make vm-up`, then `make vm-test`).

## Tooling expectations

- Go 1.25+, `make`, and optionally `shellcheck` and `golangci-lint`.
- Both repos checked out as siblings so the docs-drift tests can read the
  guide.
