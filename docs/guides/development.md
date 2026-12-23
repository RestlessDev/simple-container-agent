# Development Guide

How the repository is structured and how to work on it effectively. For the
merge gate and commit conventions, see `CONTRIBUTING.md`; for the sprint,
see the sprint plan in the docs repo.

## Repository layout

- `cmd/` — entry points: `scagent` (the daemon), `scactl` (a CLI over the
  Go SDK), `scagent-wg` (the WireGuard sidecar) and `fakecp` (the fake
  control plane used by the VM harness). `hack/` holds release tooling
  (`relwrap`, `mkinstaller`, `sign-release`, `verify-release.sh`) and the
  test-vector generator (`hack/testvectors`).
- `pkg/` — public packages:
  - `pkg/apitypes` — the API wire types, canonical JSON, and the guide
    fixture contract.
  - `pkg/client` — the Go client for a control plane, whose `RouteTable`
    is the authoritative list of routes; `pkg/client/helpers` (sealing,
    fleet signing, setup codes).
  - `pkg/cpkit` — CP-side helpers: registration/heartbeat/config handlers,
    agent-request and webhook verification, overlay allocation, peer files.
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
- `docs/` — the public documentation: `spec/` (incl. `testvectors/`),
  `api/openapi.yaml`, `guides/`, `deploy/`, `releasing.md`. The API guide
  itself is the body of the root `README.md` (mirrored in the docs repo's
  `spec/api-documentation.md`, which the guide-fixture tests read).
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
make check              # the merge gate (fmt, vet, lint, race, coverage, shell)
go test -race ./pkg/… # a single package with the race detector
make vm-test            # VM integration tests (needs the VM harness)
```

## Debugging

- Logs: `journalctl -u scagent` (structured slog lines).
- Diagnostics: `scagent doctor` prints one line per check.
- The fake control plane (`cmd/fakecp`) drives registration and config
  without a real CP; `dev/vm-test.sh` starts it for the VM suites.

## Adding a VM-backed test

The harness is `dev/vm-test.sh` (libvirt/QEMU + cloud-init, snapshot
revert). Integration tests are `//go:build integration` files next to the
code they test; end-to-end scenarios live in `test/e2e` (`//go:build
e2e`); installer shell tests are `install/test/install_test.sh` (run with
`sh`, no VM needed). `make vm-up`, then `make vm-test` (or
`vm-integration`, `vm-e2e`).

When a wire format changes, regenerate the published vectors with
`SCA_WRITE_VECTORS=1 go test ./hack/testvectors` (the test fails while
they are stale).

## Tooling expectations

- Go 1.25+, `make`, and optionally `shellcheck` and `golangci-lint`.
- Both repos checked out as siblings so the docs-drift tests can read the
  guide.
