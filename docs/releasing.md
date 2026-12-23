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

   i.e. `scagent-release-v1\n<version>\n<sha256 hex>` (no trailing newline). The signature
   therefore **binds the version to the exact artifact bytes** the
   operator names. `signature` is base64 of the raw 64-byte Ed25519
   signature.

The public half of the release key is compiled into the agent via
`//go:embed internal/selfupdate/release-key.pub`. A fork makes its own key
and commits its public half there. `TestUpdate_ReleaseKeyEmbedded` fails on
an all-zero placeholder.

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

`relwrap` builds the agent binary for the given `version/os/arch`,
packages `scagent-<version>-linux-<arch>.tar.gz`, signs it (writing
`<tarball>.sig`), publishes a byte-identical copy as
`scagent_linux_<arch>.tar.gz` (the name `install.sh` downloads), writes the
installer bundle `scagent-installer.tar.gz` plus a copy of `install.sh`
(`hack/mkinstaller`), rewrites `SHA256SUMS` over every installer-named file
in the directory, and prints the exact `POST /v1/agent/upgrade` request
body (version / url / sha256 / signature). With no `SCA_RELEASE_KEY` it
still builds and packages but skips signing, so a maintainer can sign
offline.

Run it once per architecture into the same directory:

```sh
./hack/relwrap 0.1.0 linux amd64
./hack/relwrap 0.1.0 linux arm64
ls dist/releases/0.1.0/
# install.sh  scagent-installer.tar.gz  scagent_linux_amd64.tar.gz
# scagent_linux_arm64.tar.gz  SHA256SUMS  scagent-0.1.0-linux-*.tar.gz(.sig)
```

## Release locations: GitHub Releases or self-hosted

VMs install from a *release location*: any HTTPS directory serving
`install.sh`, `scagent-installer.tar.gz`, `scagent_linux_<arch>.tar.gz` and
`SHA256SUMS`.

- **GitHub Releases** (the installer's default): the release workflow
  uploads all of these to the tag's release. VMs fetch them anonymously,
  so this needs a **public** repository.
- **Self-hosted** (works with a private repository): copy
  `dist/releases/<version>/` to any HTTPS location (your control plane, an
  object-store bucket, a CDN) and install with
  `--release-base https://<that location>`. The installer records the
  release host in a systemd drop-in
  (`/etc/systemd/system/scagent.service.d/10-release-host.conf`,
  `SCA_UPDATE_ALLOWED_HOSTS`), so later `POST /v1/agent/upgrade` requests may
  download from that host; by default the agent downloads upgrades only from
  GitHub.

The installer verifies every download against `SHA256SUMS` from the same
location; the trust anchor for installation is therefore that HTTPS
location. Self-updates additionally require the release signature below.

## Verifying a staged release

```sh
./hack/verify-release.sh --signed dist/releases/<version>
```

Checks that `SHA256SUMS` is present and `sha256sum -c` accepts it for every
installer-named tarball, and that every versioned tarball's `.sig` verifies
against the embedded release public key for exactly that version.
`--signed` also fails when a tarball has no signature; leave it out only for
a build that is not published.

## GitHub Actions

- `.github/workflows/release.yml` — on any `v*` tag, builds `linux/amd64`
  and `linux/arm64` tarballs, signs them with the `SCA_RELEASE_KEY`
  secret, checks them with `verify-release.sh --signed`, and uploads them as
  a GitHub Release with the version's section of `CHANGELOG.md` as notes. It
  stops before publishing anything when the secret is missing, does not
  match the committed public key, or the changelog has no such section.
- `.github/workflows/release-test.yml` — on every push/PR touching the
  build path, runs the full release build with a throwaway key to prove
  the pipeline still works without publishing.

## Full release checklist

0. Once per project: `go run ./hack/sign-release keygen`, commit the
   public key in `internal/selfupdate/release-key.pub`, and store the
   private key as the `SCA_RELEASE_KEY` Actions secret (repository
   Settings, Secrets and variables, Actions, New repository secret: the
   name is `SCA_RELEASE_KEY`, the value is what follows `SCA_RELEASE_KEY=`
   in the output). Keep a copy elsewhere: GitHub does not show it again.
1. Head the changelog section `## v<version> - <date>`; check it with
   `./hack/release-notes <version>`.
2. `git tag v0.2.0 && git push origin v0.2.0`.
3. Watch the workflow: a missing or wrong `SCA_RELEASE_KEY` fails it before
   anything is published.
4. The agent's upgrade request is issued by the control plane
   (`scactl upgrade`) or by posting to `/v1/agent/upgrade`; the agent
   verifies the signature, checksum, direction, and pinned host before it
   swaps its own binary.
