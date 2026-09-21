Fixtures copied from docs/spec/api-documentation.md (the API guide).
Each file is byte-for-byte the guide's JSON example, except where the
guide abbreviates a value with "..." — those elisions are replaced with
concrete valid values, listed below. The files are NOT reformatted.

create_request.json            guide §11.1 (fixture: deployment_create) — no elisions
deployment.json                guide §11.1 (fixture: deployment) — no elisions
dry_run.json                   guide §11.1 (fixture: dry_run_result) — no elisions
policy_violation.json          guide §12.4 (fixture: error_policy_violation) — no elisions
operation.json                 guide §9.3 — example is prose; shape follows the
                               guide's operation description (id, kind, deployment_id,
                               state, created_at, updated_at, steps, result, error)
error_insufficient_capacity.json  guide §9.4 / §14.2 — no elisions
agent_info.json                guide §10.1 — no elisions
health.json                    guide §10.2 — no elisions
capacity.json                  guide §14.1 (fixture: agent_capacity) — no elisions
wireguard.json                 guide §6.3 — example is prose; values are plausible
                               (interface wg-sca, mtu 1380, one core peer)
event.json                     guide §15.3 (fixture: event) — no elisions
webhook_batch.json             guide §15.3 (fixture-skip) — "time": "..." replaced
                               with "2026-09-20T15:04:41Z"
register_request.json          guide §5.3 (fixture: register_request) — no elisions
register_response.json         guide §5.3 (fixture: register_response) — no elisions
heartbeat.json                 guide §5.3 (fixture: heartbeat) — no elisions
fleet_config.json              guide §17.1 (fixture: fleet_config) — no elisions
backup_targets.json            guide §16.1 (fixture-skip) — sealed "enc":"..."/"ct":"..."
                               replaced with 43-char base64url strings; recipient
                               "pub":"base64 X25519 public key" replaced with
                               44-char base64 keys
manifest.json                  guide §16.2 (fixture: backup_manifest) — no elisions
backup_request.json            guide §16.3 (fixture-skip) — recipient "pub":"..."
                               replaced with a 44-char base64 key
backup_result.json             guide §16.3 (fixture: backup_result) — no elisions
restore_request.json           guide §16.6 (fixture: restore_request) — no elisions
minimal_request.json           guide §21.4 (fixture: deployment_create_minimal) — no elisions
post_deploy.json               guide §11.2 (fixture-skip: fragment) — the fragment is
                               the post_deploy array itself
exec_request.json              guide §11.6 (fixture: exec_request) — no elisions
webhooks_request.json          guide §10.5 (fixture: webhooks_request) — no elisions
upgrade_request.json           guide §10.7 (fixture-skip) — "sha256": "..." replaced
                               with a 64-hex digest; "signature": "base64 Ed25519
                               signature by the release key" replaced with a
                               43-char base64url string
rotate_key_response.json       guide §10.6 (fixture-skip) — "tls_spki": "sha256:77c0..."
                               expanded to a full 64-hex pin; "sign":"..."/"enc":"..."
                               replaced with 44-char base64 keys
setup_code.txt                 guide §5.1 — the example string, byte-for-byte
