#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate the task-43 recipient-wrap known-answer vector.

Independent of the Go implementation: uses pyhpke (RFC 9180 base mode,
the guide §8.2 suite: DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 /
ChaCha20-Poly1305) with info "scagent-backup-v1" and aad
"<deployment_id>|<backup_id>|data_key".

Requires pyhpke (dev-time dependency of this script only):

    pip install pyhpke
    python3 gen_wrap_kat.py

Writes kat_wrap_v1.json. If pyhpke is unavailable the wrap is still
covered by the Go round-trip tests plus task 07's RFC 9180 Appendix A.2
vectors and its frozen backup_wrap_frozen.json.
"""

import base64
import json
import os

from pyhpke import AEADId, CipherSuite, KDFId, KEMId


def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def main():
    suite = CipherSuite.new(
        KEMId.DHKEM_X25519_HKDF_SHA256,
        KDFId.HKDF_SHA256,
        AEADId.CHACHA20_POLY1305,
    )
    # Fixed recipient key pair (X25519), like the Go tests' seeded keys.
    recipient_priv = bytes(range(32))
    recipient_pub = suite.kem.derive_key_pair(recipient_priv)[0]
    data_key = bytes(range(32))
    deployment_id = "app-7f3a9c"
    backup_id = "2026-09-20T03-00-00Z"
    info = b"scagent-backup-v1"
    aad = (deployment_id + "|" + backup_id + "|data_key").encode()

    enc, ct = suite.encap(recipient_pub, info)
    ct = suite.seal(enc, ct, info, aad, data_key)

    vector = {
        "recipient_priv_hex": recipient_priv.hex(),
        "recipient_pub_hex": recipient_pub.hex(),
        "data_key_hex": data_key.hex(),
        "deployment_id": deployment_id,
        "backup_id": backup_id,
        "info": info.decode(),
        "enc": b64u(enc),
        "ct": b64u(ct),
    }
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "kat_wrap_v1.json"), "w") as f:
        json.dump(vector, f, indent=2, sort_keys=True)
        f.write("\n")
    print("wrote kat_wrap_v1.json")


if __name__ == "__main__":
    main()
