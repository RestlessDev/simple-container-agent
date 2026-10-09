# Compose Support

Authoritative list of what the agent accepts in a compose document, and
what it rejects — with the tests that pin each behavior (spec §6.1).
The source of truth for the allowlist is `internal/compose/parse.go`
(`serviceKeyAllowlist`, `unsupportedKeys`, `unsupportedDeploy`); the
policy gate is `internal/compose/policy.go` (spec §3.6, §12.3).

Anything not listed is rejected by the policy engine with a named rule
id; nothing unsupported is silently ignored. `POST /deployments?dry_run=true`
(or `POST /compose/validate`) reports exactly what a given file would do,
including unsupported keys, without side effects.

## Service keys

| Key | Status | Notes | Tests |
|---|---|---|---|
| `image` | ✅ supported | Fully qualified references required (short-name mode enforcing); `build:` rejected | `TestParse_Minimal`, `TestPolicy_RulesReject` (RuleBuild) |
| `command`, `entrypoint` | ✅ supported | | `TestParse_Full` |
| `environment` | ✅ supported | map and list forms; `${VAR}` interpolates from CP `env`/`env_secret` only — never the agent's environment | `TestParse_EnvListAndMapForms`, `TestParse_Interpolation*` |
| `ports` | ✅ supported | short & long syntax, TCP/UDP, ranges; host port and host IP ignored — the agent allocates; per-deployment cap enforced | `TestParse_ShortAndLongPortSyntax` |
| `expose` | ✅ supported | internal to the stack network only | `TestParse_Full` |
| `volumes` | ✅ named + `tmpfs` | host bind mounts rejected; `volumes_from` within stack allowed; read-only honored | `TestParse_VolumeShortSyntax` |
| `networks` | ✅ within stack | stack-scoped names, `aliases`, `internal`; `external`, `host`, `none` rejected | policy: `network_mode` check |
| `depends_on` | ✅ | list and map (`condition:`) forms | `TestParse_DependsOnListAndMapForms` |
| `healthcheck` | ✅ | | `TestParse_Full` |
| `restart` | ✅ | `no`, `always`, `on-failure[:n]`, `unless-stopped` | `restartRe` in policy.go |
| `user`, `working_dir`, `hostname` | ✅ | `user` still runs inside the user namespace | `TestParse_Full` |
| `init`, `read_only`, `tty`, `stdin_open`, `labels` | ✅ | | `TestParse_Full` |
| `stop_grace_period`, `stop_signal` | ✅ | | `TestParse_DurationsAndByteSizes` |
| `secrets` | ✅ | sourced from `env_secret`; mounted via Podman secrets; `file:` rejected | `TestParse_Full` |
| `deploy.resources.limits.{memory,cpus,pids}` | ⚠️ as requests | honored only as requests, clamped to overlay/agent limits (§6.4); conflict with `mem_limit`/`cpus` rejected | `TestParse_DeployLimitsAlias`, `TestParse_DeployLimitsConflict` |
| `deploy.replicas` | ⚠️ | must equal 1 (`deploy` allowed set small on purpose) | `unsupportedDeploy` |
| `profiles` | ⚠️ | ignored; all listed services start | allowlist |
| `name` | ✅ | CP-supplied project name wins over `name:` in the document | `TestParse_ProjectNameValidation` |
| `cap_add` | ⚠️ | only the CP-configured allowlist (`AllowedCaps`); `CAP_ALL` and anything else rejected (RuleCapAdd) | `TestPolicy_RulesReject` |
| `cap_drop` | ✅ | | allowlist |
| `cpu_shares` | ✅ | | allowlist |
| `network_mode` | ⚠️ | only `bridge` | `TestPolicy_RulesReject` (RuleHostNetwork) |
| `security_opt` | ⚠️ | only `no-new-privileges` | `safeSecurityOpts` in policy.go |
| `sysctls` | ⚠️ | only `net.ipv4.ip_unprivileged_port_start`, `net.ipv4.ping_group_range` | `safeSysctls` in policy.go |

## Rejected (hard)

| Key | Rule id | Notes |
|---|---|---|
| `build:` | RuleBuild | images must be pullable |
| `privileged: true` | RulePrivileged | |
| `pid`, `ipc`, `uts`, `userns_mode`, `cgroup`, `cgroup_parent` | RuleHostPidIpc | host namespace sharing |
| `devices`, `device_cgroup_rules` | RuleDevices | |
| `env_file` | invalid_compose | no host files; use `environment` or CP `env` |
| `extends`/`include` (local files) | invalid_compose | |
| `network_mode: host/none/<other>` | RuleHostNetwork | only `bridge` |
| `external:` (networks/volumes), `file:`/`external` configs | invalid_compose | |
| sysctls/security_opts outside the safe sets | RuleSysctls / RuleSecurityOpt | |
| `deploy.resources.reservations` and any other deploy subkey | invalid_compose | recorded per key by `unsupportedDeploy` |

Other unknown service keys are recorded in `Service.Unsupported` as
dotted paths and rejected by the policy engine with a named (not silent)
error.

## Document limits (§3.6)

- ≤ 256 KiB document, ≤ 32 services, ≤ 128 published ports/deployment.
- YAML anchor/alias expansion capped.
- Interpolation restricted to CP-supplied `env`/`env_secret`; the agent's
  own environment is never visible to interpolation.

## How to add a key

1. Add it to `serviceKeyAllowlist` in `internal/compose/parse.go`.
2. Give the model a field in `internal/compose/model.go` (or keep it in
   `Unsupported`).
3. Add policy handling in `internal/compose/policy.go` if it touches
   confinement or resources.
4. Add a parse + policy test in `internal/compose/parse_test.go` /
   `internal/compose/policy_test.go`, and a fixture in the e2e compose
   test (`test/e2e/deploy_test.go`).
