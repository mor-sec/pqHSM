# Reproducible build --- pqHSM

This document describes how to reproduce the **bit-identical** `libpqhsm.so` and `pqhsm-*` tools shipped in a given release. Reproducibility is required by **CC EAL4+ ALC_CMC.4** ("production support, acceptance procedures, automation") and is the standard FIPS 140-3 lab expectation for binary-level conformance.

## 1. Quick verification

```bash
git clone https://github.com/mor-sec/pqHSM.git
cd pqHSM
git checkout vX.Y.Z
podman build -f Dockerfile.build -t pqhsm-build .
mkdir -p out-dist
podman run --rm --userns=keep-id:uid=2000,gid=2000 -v "$PWD":/src:ro -v "$PWD/out-dist":/out pqhsm-build
```

The image builds as its user `freehsm` (uid 2000), which must be able to write `out-dist`: `--userns=keep-id:uid=2000,gid=2000` makes that uid you, so the outputs are yours (without it, rootless podman fails with *Permission denied* on `/out/digest.txt`). With `docker`, drop that option and run `chmod a+w out-dist` first. Instead of building the image, you can pull the one CI and the release use, `ghcr.io/mor-sec/pqhsm-build:debian13-20261006-rust1.99.1-nightly2026-11-10`.

The container copies the read-only source, without the host's `modernized/pqHSM/target*`, `out/` and `.git`, runs `make` (build and sign) in the copy, and writes the SHA-256 of `libpqhsm.so` and of every `out/pqhsm-*` file (the tools, the service, and the service's `.integrity-sha384` record) to `out-dist/digest.txt`. The `libpqhsm.so` line must match `dist/refs/vX.Y.Z.sha256` and the `libpqhsm.so.sha256` published with the release. Expected output ends :

```
[repro] build complete (signed)
<sha256>  libpqhsm.so
<sha256>  pqhsm-audit
...
```

No Rust release is tagged yet (the workspace version is 0.1.0). The references of the C releases are in `legacy/dist/refs/`.

## 2. What is pinned

| Layer                   | Pinning mechanism                                |
|-------------------------|--------------------------------------------------|
| Base OS image           | `debian:trixie-20261005-slim@sha256:a29215f6...` (digest, not tag) |
| Debian packages (OpenSSL 3.5, binutils, the C linker) | `snapshot.debian.org` at `ARG SNAPSHOT` |
| Rust                    | 1.99.1, the standalone archive checked against its published SHA-256 |
| Crates                  | `modernized/pqHSM/Cargo.lock`; every build passes `--locked` |
| Absolute paths          | `RUSTFLAGS=--remap-path-prefix=<checkout>=/pqhsm` (top-level `Makefile`) |
| Timestamps              | `SOURCE_DATE_EPOCH=1735689600`                   |
| Signature               | deterministic: `scripts/sign_module.sh` patches the module's own SHA-384 into `.fhsm_digest` |

## 3. Sources of nondeterminism eliminated

| Source                                  | Defense                                      |
|-----------------------------------------|----------------------------------------------|
| Checkout path in panic messages and debug info | `--remap-path-prefix`; `make` replaces the caller's `RUSTFLAGS` rather than extending them |
| Compiler and linker versions            | Rust 1.99.1 and the apt snapshot (§6)        |
| Crate versions                          | `Cargo.lock`, `--locked`                     |
| Feature set                             | fixed by `make` from `PROFILE` and `AUDIT` (`override FEATURES`) |
| `.comment` section (toolchain version)  | base-image digest, apt snapshot and Rust pin (§6) |
| Leftovers of an earlier build           | the container builds in a copy without the host's target directories |
| Locale-dependent collation              | `LC_ALL=C.UTF-8`, `LC_COLLATE=C` inside the image |

## 4. Manual reproduction (no container)

If your environment cannot run containers (air-gapped lab), you can reproduce manually as long as you replicate the toolchain :

```bash
# Rust 1.99.1 and the Debian 13 packages of Dockerfile.build's snapshot
export SOURCE_DATE_EPOCH=1735689600
export LC_ALL=C.UTF-8 TZ=UTC
make clean
rm -rf modernized/pqHSM/target-release   # make clean keeps Cargo's target directories
make
sha256sum out/libpqhsm.so   # compare to the published digest
```

The checkout's path does not matter: `make` remaps it. Any version drift in `rustc`, the C linker (`build-essential`) or `libssl-dev` will cause the digest to differ. The `.comment` section of the produced ELF embeds the toolchain version strings ; use `readelf -p .comment out/libpqhsm.so` to inspect.

## 5. CI integration

Three workflows touch reproducibility, and they are meant to agree:

| workflow | builds in | does |
|---|---|---|
| `ci.yml`, job `reproducibility` (every CI run) | `ghcr.io/…/pqhsm-build:debian13-20261006-rust1.99.1-nightly2026-11-10` | rebuilds in another directory and compares with the signed `nist-approved-only` output of the `build` job, which ran on another runner |
| `baseline.yml` (on demand) | the same image | builds and signs twice, the second time from an empty target directory, refuses if the two differ, and gives `dist/refs/vX.Y.Z.sha256` to commit |
| `release.yml` (on a tag) | the same image | refuses to publish a build that does not match `dist/refs/` |

The ghcr image is itself built from `Dockerfile.build` (`build-image.yml`,
whenever that file changes on `main`). All three rows therefore measure the
release image. Whether someone else, starting from the repository alone, gets
the same bytes is the path of §1, which no workflow runs any more:
`dist-verify.yml`, which ran it on every tag for the C, was withdrawn with
the C build.

From v2.2.0 to v2.3.1 the two did not agree: `dist-verify` failed on every tag while
`release.yml` passed. `Dockerfile.build` named `debian:trixie-slim` by tag and
installed whatever apt offered that day, so the ghcr image kept the toolchain
of the day it was built — later rebuilds came from the Actions layer cache —
and every fresh build moved on with Debian's point releases. The published
binaries matched their references throughout; an independent rebuild could
not have. Pinned on 2026-10-14, for v2.4.0 (§6).

## 6. Bumping the build environment

`Dockerfile.build` fixes the toolchain by three pins, and nothing else should
move it:

- the base image, `debian:trixie-YYYYMMDD-slim@sha256:…` — the multi-arch
  index digest of a dated tag, read from Docker Hub;
- `ARG SNAPSHOT`, a `snapshot.debian.org` timestamp: apt reads the archive as
  it was at that instant, so every package version follows from it;
- `ARG RUST_VERSION` and `ARG RUST_SHA256`, the Rust archive and its published
  SHA-256. (`ARG NIGHTLY` pins the nightly of the sanitizer and fuzz jobs,
  which build nothing shipped.)

To move them, for a toolchain or OpenSSL update:

1. Pick a dated `trixie-*-slim` tag and its index digest, and a `SNAPSHOT` at
   or after that date, or a Rust version and its SHA-256. Change them in
   `Dockerfile.build` in one commit, with the image tag every workflow names:
   the tag carries the snapshot date, the Rust version and the nightly.
2. Merging to `main` rebuilds the ghcr image (`build-image.yml`). Check that
   CI is green on it.
3. Bump the version: a new toolchain gives new bytes, and a reference belongs
   to one version.
4. Run `baseline.yml`, commit the reference, then run the outsider's path (§1)
   on that commit: it must agree with the reference before the tag is made,
   not after.
5. State the new pins in the release notes.

## 7. Verification by an evaluator

For CMVP / CESTI evaluators :

1. Pull the published source archive : `pqhsm-vX.Y.Z-src.tar.xz` (and the sidecar `.sha256`).
2. Verify the archive digest matches the release notes.
3. Run the container build of §1 on it ; the produced `libpqhsm.so` SHA-256 MUST match the one in the release notes and `dist/refs/vX.Y.Z.sha256`, and its `.fhsm_digest` section MUST hold the signature, not the all-zero placeholder (see `docs/FIPS_140_3.md` §6.1).
4. Optionally, run the same on a second host (different distribution, different CPU vendor) to confirm the build is host-independent.

A successful match closes the **ALC_CMC.4** evidence requirement for the release.

<!-- doc-audit: allow .github/workflows/dist-verify.yml -- historical record of the C's v2.0.2 verification -->

## 8. First independent verification — v2.0.2, 2026-09-04

Until this date the procedure above had never been executed to completion by
anyone, including the maintainer: `make dist-verify` needs Docker, which the
development machine does not have, and the path carried four defects stacked
behind one another — a read-only mount that `make clean` wrote to, `out/`
inside that mount, `/out` not writable by the container's uid, and finally the
two sides hashing different artefacts (unsigned versus signed). Each was
invisible until the one before it was fixed. Three of the four were reported by
an external user following this document.

With those closed, **four independent environments produced the same bytes for
v2.0.2**:

| environment | digest |
|---|---|
| maintainer's development VM (Debian 13, OpenSSL 3.5.7) | `25b5051362eff…` |
| `.github/workflows/baseline.yml`, `ghcr.io/…/freehsm-c-build:debian13-openssl-3.5` | `25b5051362eff…` |
| `.github/workflows/dist-verify.yml`, image built from `Dockerfile.build` | `25b5051362eff…` |
| **an unaffiliated third party's machine**, issue #4 | `25b5051362eff…` |

and that digest is the SHA-256 of the published `libfreehsm.so` asset, recorded
at `dist/refs/v2.0.2.sha256` (now `legacy/dist/refs/v2.0.2.sha256`).

The fourth row is the one that matters. The first three share this repository's
assumptions; the fourth does not, and it is the row §7 step 4 asks an evaluator
to produce. It exists because someone outside the project ran the documented
instructions, reported what happened four times over two weeks, and kept going.

What this does **not** show: that the build is deterministic across
distributions or CPU vendors. All four are Debian 13 on x86-64. §7 step 4 is
therefore still open in its stronger form.
