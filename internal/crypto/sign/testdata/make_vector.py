#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generates testdata/vector.json for the request-signing known-answer test.

The vector is produced by an INDEPENDENT implementation (Python's
cryptography library), not by the Go code under test. Ed25519 is
deterministic, so the Go implementation must reproduce the signature
exactly)Skip.

Run:  python3 make_vector.py > vector.json
"""

import base64
import hashlib
import json
from urllib.parse import parse_qsl, urlencode

from cryptography.hazmat.primitives.asymmetric import ed25519

# Same seed as the guide's worked example: 00 01 02 ... 1f.
priv = ed25519.Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
pub = priv.public_key()

method = "POST"
path = "/v1/hostnames/a%2Fb"          # escaped path, must not be decoded
raw_query = "b=2&a=1&a=0"             # multi-parameter; sorted -> a=0&a=1&b=2
query = urlencode(sorted(parse_qsl(raw_query, keep_blank_values=True)))
ts = 1789946012
nonce = "Zx3yQp0mF7aBn2cD9eG5hA"
body = b'{"pull":true}'               # 13 bytes

canonical = "\n".join([
    "SCA-ED25519-V1",
    method.upper(),
    path,
    query,
    str(ts),
    nonce,
    hashlib.sha256(body).hexdigest(),
])

sig = priv.sign(canonical.encode())

vector = {
    "seed_hex": bytes(range(32)).hex(),
    "public_key_b64": base64.b64encode(pub.public_bytes_raw()).decode(),
    "method": method,
    "path": path,
    "raw_query": raw_query,
    "query": query,
    "timestamp": ts,
    "nonce": nonce,
    "body_b64": base64.b64encode(body).decode(),
    "body_len": len(body),
    "canonical": canonical,
    "signature_b64url": base64.urlsafe_b64encode(sig).rstrip(b"=").decode(),
}

print(json.dumps(vector, indent=2))
