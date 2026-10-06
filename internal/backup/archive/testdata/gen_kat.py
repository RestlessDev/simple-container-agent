#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate the task-43 stream-cipher and manifest-MAC known-answer vectors.

Independent of the Go implementation: uses the `cryptography` package's
AESGCM, HKDF and hmac/hashlib. Run from this directory:

    python3 gen_kat.py

Writes kat_v1.json (stream cipher) and kat_manifest_v1.json (manifest MAC).
The Go tests (kat_test.go) must reproduce the ciphertext byte for byte and
decrypt it, and must compute the same manifest MAC.
"""

import base64
import hashlib
import hmac
import json
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes

DATA_KEY = bytes(range(32))  # 00 01 ... 1f
BACKUP_ID = "2026-09-20T03-00-00Z"
CHUNK_SIZE = 1048576
CHUNKS_PER_PART = 2
PART_SIZE = CHUNKS_PER_PART * (CHUNK_SIZE + 16)


def stream_key(data_key, stream):
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"scagent-part-v1|" + stream.encode(),
    ).derive(data_key)


def encrypt_chunk(key, chunk_index, backup_id, stream, plaintext, final):
    nonce = b"\x00" * 4 + chunk_index.to_bytes(8, "big")
    aad = (backup_id + "|" + stream + "|").encode() + (b"F" if final else b"M")
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def plaintext_rule(size):
    return bytes((i * 31) % 251 for i in range(size))


def sha256_hex(b):
    return hashlib.sha256(b).hexdigest()


def gen_stream_kat():
    dk = DATA_KEY
    key = stream_key(dk, "volume:pgdata")
    pt = plaintext_rule(2 * CHUNK_SIZE + CHUNK_SIZE // 2)  # 2.5 MiB
    chunks = []
    for i in range(3):
        start = i * CHUNK_SIZE
        end = min(start + CHUNK_SIZE, len(pt))
        final = end == len(pt)
        chunks.append(encrypt_chunk(key, i, BACKUP_ID, "volume:pgdata", pt[start:end], final))
    part0 = chunks[0] + chunks[1]
    part1 = chunks[2]
    parts = [
        {"name": "volumes/pgdata.tar.zst.enc.000", "size": len(part0), "sha256": sha256_hex(part0)},
        {"name": "volumes/pgdata.tar.zst.enc.001", "size": len(part1), "sha256": sha256_hex(part1)},
    ]
    # secrets stream: 5-byte plaintext, one final chunk, full ciphertext.
    secrets_pt = b"hello"
    secrets_ct = encrypt_chunk(stream_key(dk, "secrets"), 0, BACKUP_ID, "secrets", secrets_pt, True)
    return {
        "data_key_hex": dk.hex(),
        "backup_id": BACKUP_ID,
        "stream": "volume:pgdata",
        "plaintext_rule": {"size": len(pt), "byte_i": "(i*31) mod 251"},
        "chunk_size": CHUNK_SIZE,
        "chunks_per_part": CHUNKS_PER_PART,
        "parts": parts,
        "secrets": {
            "stream": "secrets",
            "plaintext_hex": secrets_pt.hex(),
            "part_name": "secrets.json.enc",
            "ciphertext_hex": secrets_ct.hex(),
        },
    }


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def gen_manifest_kat():
    manifest = {
        "v": 1,
        "backup_id": "2026-09-20T03-00-00Z",
        "deployment_id": "app-7f3a9c",
        "agent_id": "agt_01HZXK3M9P",
        "agent_version": "0.1.0",
        "created_at": "2026-09-20T03:00:12Z",
        "consistency": "stop",
        "cipher": "aes-256-gcm-chunked-v1",
        "chunk_size": 1048576,
        "compression": "zstd",
        "recipients": [
            {"kid": "app-1", "enc": "HOYG_93ZnnTqAD7Ogw-O4zsqZFbrTQJXtjQywjIeQPU", "ct": "cC3ZM5LjDKiLFsnVw-jJRpKzQo7lCBBlJ9ri5N0I3hdwLdkzkuMMqIsWydXD6MlG"},
            {"kid": "recovery", "enc": "XmKwjfIXvmXUaHffC4WUvnb9prWfrZcbDkJIBuJlgXg", "ct": "my7YTZ2apYhyAM5qFszwj4L4DqufLdf5Yjq-eSV--8KbLthNnZqliHIAzmoWzPCP"},
        ],
        "parts": [
            {"name": "spec.json.enc", "size": 4112, "sha256": "59e0a3cc7a0c45f96735bf1f06325db90b4bb742f257df12b6b18df3d2126499"},
            {"name": "secrets.json.enc", "size": 1088, "sha256": "474d3c9a0b52b768b7c54affb2c386a921a6b33007109c70be7b536eba176bb4"},
            {"name": "volumes/pgdata.tar.zst.enc.000", "size": 67108864, "sha256": "8f74d8eb6bd64d4e823757bdecff2fbe245673f3c79edb092baef88396eb02e0"},
            {"name": "volumes/pgdata.tar.zst.enc.001", "size": 12582912, "sha256": "8e60de76de0c6c50e0f02043d9bfd32ba53b5f0ac0aa06faeb4e3a5cc51f0435"},
        ],
        "volumes": [{"name": "pgdata", "parts": ["volumes/pgdata.tar.zst.enc.000", "volumes/pgdata.tar.zst.enc.001"]}],
    }
    mac_input = {k: v for k, v in manifest.items() if k not in ("mac", "recipients")}
    mac_key = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"scagent-manifest-mac-v1",
    ).derive(DATA_KEY)
    mac = hmac.new(mac_key, canonical(mac_input), hashlib.sha256).digest()
    mac_b64 = base64.urlsafe_b64encode(mac).rstrip(b"=").decode()
    return {
        "data_key_hex": DATA_KEY.hex(),
        "manifest": manifest,
        "mac": mac_b64,
    }


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "kat_v1.json"), "w") as f:
        json.dump(gen_stream_kat(), f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(here, "kat_manifest_v1.json"), "w") as f:
        json.dump(gen_manifest_kat(), f, indent=2, sort_keys=True)
        f.write("\n")
    print("wrote kat_v1.json, kat_manifest_v1.json")


if __name__ == "__main__":
    main()
