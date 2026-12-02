# Contributing to FreeHSM C

Thank you for your interest in contributing to FreeHSM C. This project is a PKCS#11 cryptographic module written to the FIPS 140-3 Level 1 and CC EAL4+ methodologies, holding no certificate ; contributions are welcome, but that discipline imposes constraints on what can be merged and how. Please read this guide carefully before submitting a pull request.

Maintainer: [mor-sec](https://github.com/mor-sec). pqHSM derives from FreeHSM; this guide is FreeHSM's, adapted to the Rust build.

---

## Quick links

- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Security policy](SECURITY.md)
- [Architecture overview](docs/ARCHITECTURE.md)
- [Build instructions](README.md#build)
- [Mechanism list](docs/MECHANISMS.md)

---

## 1. Ground rules

1. **License.** All contributions are licensed under the project's [Apache 2.0 LICENSE](LICENSE). By opening a pull request you agree that your contribution is licensed under those terms.
2. **DCO sign-off.** Every commit must carry a `Signed-off-by:` trailer (Developer Certificate of Origin). Use `git commit -s`.
3. **No secrets, no keys.** Do not commit private keys, PINs, audit logs, or `.fhsm_digest` blobs from local builds. The `.gitignore` is meant to catch the obvious cases ; double-check `git status` before pushing.
4. **No `FHSM_INTEGRITY_ALLOW_UNSIGNED` in production paths.** This env var is dev-only ; see [`docs/AGD_PRE.md`](docs/AGD_PRE.md) §7.5.
5. **Be respectful.** See [Code of Conduct](CODE_OF_CONDUCT.md).

---

## 2. Branch model

- `main` is the integration branch.
- Release branches are `release/v<major>.<minor>` and receive backports of security fixes only.
- Feature branches are `feature/<short-name>`.
- Security-sensitive work happens off-tree and lands as a single signed commit after coordinated disclosure (see [SECURITY.md](SECURITY.md)).

---

## 3. Pull-request checklist

Before opening a PR, run :

```bash
# Format and lint, as CI's lint job runs them (from modernized/pqHSM)
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo clippy --locked -p pqhsm-module --features all-mechanisms,audit-optional -- -D warnings

# Build, sign and test (from the top level, as yourself)
make clean && make
make test
bash tests/coverage_matrix.sh          # full PKCS#11 surface, against the installed module
```

`make` re-signs the module on every build ; there is no separate re-signing step.

The CI workflow re-runs all of the above on every PR. A PR is mergeable when :

- [ ] All CI checks are green.
- [ ] At least one maintainer has approved.
- [ ] The CHANGELOG has an entry under `## [Unreleased]`.
- [ ] Touched documentation files (`docs/`) are bilingual (`.md` + `.fr.md`) for the audited surface (CC documents).
- [ ] Every new source file (`.rs`, `.c`, `.h`) carries the SPDX header (CI's REUSE step rejects otherwise).
- [ ] No `TODO` / `XXX` / `FIXME` introduced without a tracking issue link.

---

## 4. Coding style

- **Language** : Rust, edition 2024 (`rust-version = "1.99"`), formatted by `cargo fmt`. The GUI (`modernized/pqHSM/gui/`) stays C.
- **Indentation** : 4 spaces. Never tabs.
- **Line width** : 80 columns soft, 100 hard.
- **Naming** : Rust's conventions ; a symbol exported to C keeps its C name (`fhsm_<module>_<verb>`).
- **Comments** : explain the *why*, not the *what*.
- **No silent failures** : every `Result` and `CK_RV` returned by a sub-call is checked. CI runs clippy with `-D warnings` on both profiles.
- **Constant-time discipline** : never branch on secrets. Use `mem::ct_diff` (`modernized/pqHSM/crypto/src/mem.rs` ; C ABI: `fhsm_ct_memcmp`). See [`docs/SIDE_CHANNEL.md`](docs/SIDE_CHANNEL.md).
- **Memory** : SSPs MUST live in the secure heap (`mem::alloc_zeroed` ; C ABI: `fhsm_secure_zalloc`). Zeroise via the `zeroize` crate or `fhsm_zeroize` (calls `OPENSSL_cleanse`).

---

## 5. Tests

The project ships four kinds of tests :

| Test | When | What |
|---|---|---|
| `make test` | Every PR, both profiles | The Rust suites, `tests/abi` against a dev-bypass module, the GUI's tests, the tool suites (`make test-tools`) |
| `tests/coverage_matrix.sh` | Every PR | Every `C_*` function against every wired mechanism, plus error paths |
| `tests/full_crypto_pkcs11.sh` | By hand | 20 assertions via `pkcs11-tool` |
| Wycheproof, fuzzing (`wycheproof.yml`, `fuzz.yml`) | Nightly | Wycheproof vectors ; cargo-fuzz targets |

Adding a new mechanism implies adding :
1. Its row in `scripts/gen_p11_thunks.py` (then `python3 modernized/pqHSM/scripts/gen_mechs_rs.py`) and its handler in `modernized/pqHSM/p11/src/ffi/`.
2. At least one CAVP-derived KAT vector in `modernized/pqHSM/selftest/src/kat/` or `kat/cavp/` (cite the source).
3. One assertion in `tests/coverage_matrix.sh`.

---

## 6. Documentation contributions

- The CC documents (`docs/ARCHITECTURE.md`, `AGD_*`, `ALC_*`, `ATE_*`, `AVA_*`, `EAL4_PLUS.md`, `FIPS_140_3.md`) are the project's evaluation documents, published as worked examples of method. Changes MUST be bilingual (add the matching `.fr.md` change).
- `docs/MECHANISMS.md` is auto-generated by `scripts/gen_p11_thunks.py` — don't hand-edit ; modify the generator. It also writes the C's generated header and dispatch table under its `--root`: run it with a scratch directory as `--root` and copy back only `docs/MECHANISMS.md`, so no C tree appears at the top of the repository.
- For new docs that are NOT CC artifacts (e.g. `docs/RNG.md`, `docs/POST_QUANTUM.md`), an English-only file is acceptable.

---

## 7. Security disclosures

Do NOT open a public issue for a security vulnerability. Follow the process in [SECURITY.md](SECURITY.md) :

- Open a private report: [Report a vulnerability](https://github.com/mor-sec/pqHSM/security/advisories/new).
- Expect an acknowledgement within 5 business days.

---

## 8. Maintainer responsibilities

If you become a maintainer :

- Review code with the CC evaluator's eyes : every change to a TSF (Target Security Function) potentially triggers re-evaluation. (The flaw-remediation procedure, ALC_FLR, is not written yet — this line used to cite a `docs/ALC_FLR.md` that does not exist.)
- Never merge a security fix without a coordinated disclosure timeline agreed with the reporter.
- Tag releases with GPG-signed annotated tags (`git tag -s v<x.y.z>`).

---

## 9. Acknowledgements

Contributors will be listed in `AUTHORS.md` (created at the first external contribution). The DCO sign-off is sufficient ; no Contributor License Agreement is required.
