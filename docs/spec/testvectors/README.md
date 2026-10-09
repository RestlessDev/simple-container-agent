# Test vectors

Generated from the agent's own code by `hack/testvectors` (`SCA_WRITE_VECTORS=1 go test ./hack/testvectors`); the test suite fails if these files drift from what the code produces. All keys here are throwaway test keys.

| File | Covers |
|---|---|
| `signing.json` | Request signing (guide §7.2): Ed25519 seed and public key, canonical strings and expected `X-SCA-Signature` for several requests (the guide's worked example, empty body, multi-value sorted query, escaped path, DELETE with query), plus a query-canonicalization example. Signatures are deterministic: reproduce them exactly. |
| `sealed.json` | Sealed values (guide §8): an X25519 recipient key pair and one sealed value per AAD form (`env_secret`, `registry_auth`, backup-target credentials, restore key). HPKE output is randomized, so **open** these with the private key; to compare your own sealing byte-for-byte you must control the ephemeral key. |
| `fleet_config.json` | Fleet-config signing (guide §17.1): signing seed and key, a signed bundle, its canonical JSON (signature removed, `signed_by` kept, nulls kept as sent) and the signature. The agent's own verifier accepts it (checked by a test). |
| `backup.json` | Backup format (guide §16.2): data key, recipient key pair, wrapped data key (open it to get the data key), the per-stream key for stream `spec`, an encrypted stream split into parts (16-byte chunks instead of 1 MiB so the vector stays small), and a manifest with its MAC. |
| `setup_code.json` | Setup codes (guide §5.1): the JSON fields and the resulting `sca1.` string. |
