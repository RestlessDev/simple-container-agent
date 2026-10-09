# Releasing the agent

This document records the release pipeline and, importantly, **the exact
bytes a release signature covers** (guide §18.1/§18.2). Keep it in sync
with `internal/selfupdate/keys.go`.

## What a release signature covers (final rule)

An agent self-update downloads a `.tar.gz` and must verify both:

1. **Integrity** — the tarball's SHA-256 matches the `sha256` field of the
   `POST /v1/agent/upgrade` request.
2. **Authenticity** — the `signature` field is an Ed25519 signature, made
   by the **release private key**, over this exact ASCII string:

   ```
   scagent-release-v1
   <version>
   <sha256 hex, lowercase>
   ```

   i.e. `scagent-release-v1\n<version>\n<sha256 hex>\n`. The signature
   therefore **binds the version to the exact artifact bytes** the
   operator names. `signature` is base64 of the raw 64-byte Ed25519
   signature.

The public half of the release key is compiled into the agent via
`//go:embed internal/selfupdate/release-key.pub`. A `release` build must
carry the **real** key; the dev repo carries an all-zero placeholder and
`TestUpdate_ReleaseKeyEmbedded` fails unless it is replaced (so a release
can't be cut from a placeholder build).

## Key generation

```sh
go run ./hack/sign-release keygen
```

This writes the public key to `internal/selfupdate/release-key.pub` and
prints the private key. Store the private key only in a secret manager (a
GitHub Actions secret) — never commit it. If you lose it you cannot cut
releases (the key is not recoverable).

## Signing a release tarball

```sh
export SCA_RELEASE_KEY="<base64 of the PKCS8 Ed25519 private key>"
./hack/relwrap 0.2.0 linux amd64
```

`relwrap` builds `/usr`-style binary for the given `version/os/arch`,
packages `scagent-<version>-linux-<arch>.tar.gz`, signs it (writing
`<tarball>.sig`), publishes a byte-identical copy as
`scagent_linux_<arch>.tar.gz` (the name `install.sh` downloads), and prints
the exact `POST /v1/agent/upgrade` request body (version / url / sha256 /
signature). With no `SCA_RELEASE_KEY` it still builds and packages but
skips signing, so a maintainer can sign offline.

## Verifying a staged release

```sh
./hack/verify-release.sh dist/releases/<version>
```

Checks that `SHA256SUMS` is present and `sha256sum -c` accepts it for every
installer-named tarball, and that every versioned tarball's `.sig` verifies
against the embedded release public key for exactly that version.

## GitHub Actions

- `.github/workflows/release.yml` — on any `v*` tag, builds `linux/amd64`
  and `linux/arm64` tarballs, signs them with the `SCA_RELEASE_KEY`
  secret, and uploads them as a GitHub Release.
- `.github/workflows/release-test.yml` — on every push/PR touching the
  build path, runs the full release build with a throwaway key to prove
  the pipeline still works without publishing.

## Full release checklist

1. Bump `VERSION` where appropriate and finalize changelog.
2. `git tag v0.2.0 && git push origin v0.2.0`.
3. Nightmare-case check: confirm `SCA_RELEASE_KEY` is a secret the workflow
   can see; if it's missing the workflow fails loudly rather than shipping
   an unsigned release.
4. The agent's upgrade request is issued by the control plane
   (`scactl upgrade`) or by posting to `/v1/agent/upgrade`; the agent
   verifies the signature, checksum, direction, and pinned host before it
   swaps its own binary.
