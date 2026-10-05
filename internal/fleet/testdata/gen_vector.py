#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generates testdata/canonical_vector.json for the fleet-config
known-answer test (guide 17.1, task 37).

The vector is produced by an INDEPENDENT implementation (Python's
cryptography library), not by the Go code under test. Ed25519 is
deterministic, so the Go implementation must reproduce the canonical
bytes and the signature exactly.

Run:  python3 gen_vector.py > canonical_vector.json
"""

import base64
import json

from cryptography.hazmat.primitives.asymmetric import ed25519

# Same seed as the task-06 vector: 00 01 02 ... 1f.
priv = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
pub = priv.public_key()
pub_b64 = base64.b64encode(pub.public_bytes_raw()).decode()

bundle = {
    "generation": 42,
    "issued_at": "2026-09-20T15:00:00Z",
    "cp_keys": [
        {"id": "k1", "ed25519": pub_b64, "role": "admin"},
        {"id": "mon", "ed25519": pub_b64, "role": "read-only"},
    ],
    "cp_tls_client_spki": ["sha256:41ab" + "0" * 60],
    "data_path": "wireguard",
    "overlay": {"cidr": "10.77.0.0/16", "listen_port": 51820},
    "core_endpoint": "core.example.com:51820",
    "proxy_groups": {
        "default": [
            {"name": "core-1", "wg_public_key": "A" * 44, "tunnel_ip": "10.77.1.5", "api": True}
        ],
        "eu-edge": [
            {"name": "edge-eu-1", "wg_public_key": "B" * 44, "tunnel_ip": "10.77.2.5"}
        ],
    },
    "api_sources": [{"cidr": "198.51.100.0/24"}],
    "heartbeat_interval_s": 30,
    "min_agent_version": "0.1.0",
    "webhook_url": "https://cp.example.com/api/agents/events",
    "metrics_url": None,
    "backup_targets": {},
    "feature_flags": {"exec": False},
    "signed_by": "k1",
}


def canonical(obj):
    """Sorted keys at every level, arrays in their given order, no
    insignificant whitespace, UTF-8 not escaped (guide 17.1)."""
    if isinstance(obj, dict):
        return "{" + ",".join(
            canonical(k) + ":" + canonical(obj[k]) for k in sorted(obj)
        ) + "}"
    if isinstance(obj, list):
        return "[" + ",".join(canonical(e) for e in obj) + "]"
    if isinstance(obj, bool):
        return "true" if obj else "false"
    if obj is None:
        return "null"
    if isinstance(obj, str):
        return json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    return str(obj)


canon = canonical(bundle)
sig = priv.sign(canon.encode("utf-8"))
vector = {
    "bundle": bundle,
    "canonical": canon,
    "signature_b64url": base64.urlsafe_b64encode(sig).decode().rstrip("="),
}
print(json.dumps(vector, indent=2))
