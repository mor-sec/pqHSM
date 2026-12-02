# pqHSM

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

pqHSM is a Rust modernization of [FreeHSM](https://github.com/afchine1337/freehsm) 2.6.0, a PKCS#11 v3.2 software HSM on the OpenSSL 3.x FIPS provider.
It is an independent derivative work under Apache-2.0 (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)), not affiliated with or endorsed by FreeHSM or Simorgh Labs.

**Status.** The PKCS#11 module, the command-line tools and the HTTP service run on Rust, in [`modernized/pqHSM/`](modernized/pqHSM).
The C is frozen in [`legacy/`](legacy) as the test oracle; it is no longer built, shipped or installed.
Every intended behaviour change from C is recorded in [`analysis/pqHSM/DIVERGENCES.md`](analysis/pqHSM/DIVERGENCES.md); the plan is [`analysis/pqHSM/MODERNIZATION_BRIEF.md`](analysis/pqHSM/MODERNIZATION_BRIEF.md).

The upstream FreeHSM README follows, updated where it describes the build that now ships.

---

> French version: see [`README.fr.md`](README.fr.md). Documentation index: [`docs/DOC_INDEX.md`](docs/DOC_INDEX.md).
>
> **FreeHSM** is the open-source PKCS#11 library, stewarded by **[Simorgh Labs](https://chaharsou.com)**. PKI and signing tooling on top of it is planned, not built. *(Repository renamed from `freehsm-c` to `freehsm` in July 2026; old URLs redirect.)*
>
> **Uncertified.** A CMVP or CC certificate costs more than this project will ever have, and that cost is precisely the barrier that keeps public bodies, universities, teaching institutions and developing countries away from auditable cryptography. The ten evaluation documents are published as worked examples — material that is hard to find outside a paid engagement. What a certificate attests, discipline can make checkable: by anyone, for free.
>
> This is software given away. It is not sold, it is not positioned against anyone's product, and it makes no claim to be first at anything.

Native **Rust** implementation of a PKCS#11 v3.2 software HSM, written to the FIPS 140-3 Level 1 and Common Criteria EAL4+ (ALC_FLR.2 + AVA_VAN.5) methodologies — not to obtain either certificate.

## Why native code ?

The Python POC is functionally complete (165 passing tests, façade + engine + store + CFFI binding + TPM/KMS sealing + PQ FIPS 203/204/205 coverage), but Python is not evaluable :

- The interpreter is inside the module boundary, which becomes unmanageable.
- The Python allocator is garbage-collected --- no zeroization guarantee.
- The crypto primitives delegate to `cryptography` (CFFI → libssl), adding an untraceable boundary.

The C port removed these obstacles, and the Rust rewrite keeps its design : a single `.so` (`libpqhsm.so`) directly loading the **OpenSSL 3.x FIPS provider** (separately validated), with a `mlock()`-ed *secure heap* for all SSP, and a boundary made exclusively of the `C_*` PKCS#11 symbols.

## Structure

```
pqHSM/
├── Makefile                       # Cargo build, signing, tests, install (make, make test, make install)
├── Dockerfile.build               # Pinned image for reproducible builds (Debian 13, Rust 1.99.1, OpenSSL 3.5)
├── Dockerfile.test                # Test image (Debian 13 + PKCS#11 tools)
├── modernized/pqHSM/              # The Cargo workspace (edition 2024, Rust 1.99)
│   ├── core/                      # Module state machine, sessions, templates, [GENERATED] mechanism table
│   ├── crypto/                    # Secure heap, DRBG, configuration file, FIPS-approved primitives
│   ├── selftest/                  # Boot integrity self-test (.fhsm_digest), KATs, pair-wise checks
│   ├── audit/                     # HMAC-chained audit log
│   ├── audit-verify/              # pqhsm-audit, the offline audit verifier
│   ├── token/                     # Token store, PIN throttle and lockout, TPM sealing
│   ├── p11/                       # C_* entry points (TSFI) and the mechanism handlers
│   ├── module/                    # The cdylib built as libpqhsm.so
│   ├── pki/                       # X.509, composite signatures, revocation database, OCSP
│   ├── pkiops/                    # The library under the tools: keys, CA, signing, CMS
│   ├── cli/                       # pqhsm-csr, pqhsm-token, pqhsm-crypt, pqhsm-sign, pqhsm-ca
│   ├── service/                   # pqhsm-service, the HTTP service
│   └── gui/                       # fhsm-gui, the GTK 4 window (C) over pqhsm-pkiops
├── legacy/                        # The C this replaced (FreeHSM 2.6.0), frozen as the test oracle
├── scripts/
│   ├── gen_p11_thunks.py          # Single source of truth for the mechanism table
│   └── sign_module.sh             # Patches the SHA-384 digest into .fhsm_digest
├── kat/
│   └── cavp/                      # CAVP vectors (.rsp)
├── tests/                         # tests/abi (the C ABI), shell suites for the tools and the service
└── docs/
    ├── DOC_INDEX.md               # Bilingual doc index
    ├── ARCHITECTURE.md            # Modular decomposition + data flow
    ├── FIPS_140_3.md              # Non-proprietary Security Policy (FIPS 140-3)
    ├── EAL4_PLUS.md               # Target of Evaluation (CC EAL4+)
    ├── MECHANISMS.md              # [GENERATED] Mechanism reference (105 CKM_*)
    ├── REPRODUCIBLE_BUILD.md      # Bit-identical build procedure
    ├── ATE_FUN.md                 # Functional Test (ATE_FUN.1 + COV.2 + DPT.1)
    ├── AVA_VAN.md                 # Vulnerability Analysis (AVA_VAN.5)
    ├── ALC_CMC.md                 # Configuration Management (ALC_CMC.4)
    ├── AGD_PRE.md                 # Preparative Procedures (admin install guide)
    └── AGD_OPE.md                 # Operational Guidance (operator manual)
```

## Build

```bash
# Prerequisites (Debian 13): Rust 1.99.1, build-essential, binutils, python3, pkg-config,
# libssl-dev; or the pinned image, Dockerfile.build. Running a signed module also needs the
# OpenSSL FIPS provider: docs/DEPLOYING_THE_SERVICE.md, "What the host must have".
make                           # build and sign: out/libpqhsm.so, out/pqhsm-* (Cargo, then scripts/sign_module.sh)
make PROFILE=all-mechanisms    # with the mechanisms NIST has not approved (audit use)
make AUDIT=optional            # a module whose audit trail may be switched off
make test                      # the Rust suites, the C ABI tests (tests/abi), the GUI's tests
sudo make install              # what out/ holds, under /opt/freehsm; sudo make uninstall removes it
make -C legacy                 # developers only: the C this replaced, built as the test oracle; never installed
```

## Mechanisms (105 `CKM_*`)

105 mechanisms, generated from one source of truth (`scripts/gen_p11_thunks.py` → `modernized/pqHSM/core/src/mechs/table.rs`): 92 approved by NIST, and 13 it has not approved: 9 of those run only in a `make PROFILE=all-mechanisms` build, and 4 (DSA and DH key generation, RC4, DES key generation) are refused in every build. The full list, with each mechanism's family and status, is [`docs/MECHANISMS.md`](docs/MECHANISMS.md). KMAC was removed and the two hybrid PQ mechanisms withdrawn in FreeHSM 2.x; the module exposes neither.

## Evaluation status

| Step                                          | Status | Evidence |
|-----------------------------------------------|--------|----------|
| Rust, lint-clean                              | ✅     | `.github/workflows/ci.yml` (rustfmt, clippy `-D warnings`) |
| Single cryptographic boundary                 | ✅     | `docs/FIPS_140_3.md` §2 (describes the C; to be rewritten) |
| mlock-ed secure heap for SSPs                 | ✅     | `modernized/pqHSM/crypto/src/mem.rs` |
| FIPS 140-3 §7.4.2 state machine               | ✅     | `modernized/pqHSM/core/src/state.rs` |
| Boot KAT (AES-GCM, SHA, HMAC, DRBG)           | ✅     | `modernized/pqHSM/selftest/src/kat/vectors.rs` |
| **Boot integrity** (SHA-384 of .so)           | ✅     | `modernized/pqHSM/selftest/src/integrity.rs` + `scripts/sign_module.sh` |
| HMAC-chained audit log                        | ✅     | `modernized/pqHSM/audit/src/chain.rs` |
| Algorithms restricted to approved set         | ✅     | `make` default `PROFILE=nist-approved-only` |
| Exponential PIN throttle + lockout            | ✅     | `modernized/pqHSM/token/src/token.rs` |
| **Full dispatch (105 `CKM_*`)**               | ✅     | `scripts/gen_p11_thunks.py` + `modernized/pqHSM/core/src/mechs/table.rs` |
| Non-proprietary Security Policy               | ✅     | `docs/FIPS_140_3.md` (describes the C; to be rewritten) |
| CC EAL4+ Target of Evaluation                 | ✅     | `docs/EAL4_PLUS.md` (describes the C; to be rewritten) |
| Auto-generated mechanism reference            | ✅     | `docs/MECHANISMS.md` |
| **Concrete handlers**                         | ✅     | `modernized/pqHSM/p11/src/ffi/` |
| **Concatenate / XOR KDFs**                    | ✅     | `modernized/pqHSM/p11/src/ffi/derive.rs` |
| **CAVP `.rsp` parser + 83 vectors**           | ✅     | `modernized/pqHSM/selftest/src/kat/cavp.rs` + `kat/cavp/` |
| Full CAVP set (100+/algo)                     | 🟡     | infrastructure ready, set to download |
| **Reproducible build** (pinned Dockerfile)    | ✅     | `Dockerfile.build` + CI `reproducibility` job (`.github/workflows/ci.yml`) |
| **Complete CC EAL4+ docs** (ATE/AVA/ALC/AGD)  | ✅     | 10 documents in `docs/` (describes the C; to be rewritten) |
| Fuzzing tests + coverage ≥ 95 %               | 🟡     | cargo-fuzz over seven targets (`.github/workflows/fuzz.yml`); coverage not measured |
| Validated OpenSSL FIPS provider               | n/a    | deployment choice; the module runs against whichever provider the operator installs |
| Third-party code audit (CC lab)               | ⏳     | commercial step |
| CMVP / CC lab submission                      | n/a    | not planned — see the note on certification below |

Legend : ✅ implemented · 🟡 partial/scaffold · ⏳ to do

## Synthesis

- **Rust** (edition 2024; rustfmt and clippy `-D warnings` in CI), single cryptographic boundary (`libpqhsm.so` + OpenSSL 3.x FIPS provider).
- **105 `CKM_*`** (92 NIST-approved + 13 not: 9 run only with `PROFILE=all-mechanisms`, 4 in no build), generated from a single auditable source of truth.
- **Concrete handlers** in `modernized/pqHSM/p11/src/ffi/`, one file per operation (digest, sign, crypt, derive, kem, keygen, wrap), including the CONCATENATE/XOR KDFs.
- **Boot self-test FIPS 140-3 §7.10.2** : `.fhsm_digest` ELF section patched post-build, SHA-384 of the .so (digest area zeroized) verified before the FIPS provider loads.
- **Reproducible build** : `Dockerfile.build` pinned by digest (Rust 1.99.1 by SHA-256). `make` remaps the checkout path, and CI's `reproducibility` job rebuilds in another directory and asserts identical SHA-256.
- **CAVP `.rsp` parser** + **83 sample vectors** Python cross-validated.
- **10 evaluation documents** covering what a full CC EAL4+ / FIPS 140-3 dossier contains (Security Policy, TOE, Architecture, Mechanisms, Reproducible Build, ATE_FUN, AVA_VAN, ALC_CMC, AGD_PRE, AGD_OPE) — written to the methodologies and published as worked examples, not submitted anywhere.
- **~ 62 000 lines** of Rust in 12 crates.
- **Certification.** FreeHSM holds no certificate. A CMVP or CC submission costs more than this project will ever have, and that cost is exactly the barrier that keeps public bodies, universities and developing countries away from auditable cryptography. The ten evaluation documents are published as worked examples of how such a module is specified and tested — material that is otherwise hard to find outside a paid engagement. What a certificate attests, discipline can make verifiable: by anyone, at no cost.

---

## Acknowledgements

Most of what has been fixed since v1.4.0 was found by people outside this
project, and several of those things could not have been found inside it. Who
found what, specifically: [`ACKNOWLEDGEMENTS.md`](ACKNOWLEDGEMENTS.md).

## Maintainer & brand

**Simorgh Labs — Open Source Cryptography and Digital Trust** — sponsoring entity for the FreeHSM project, which ships the PKCS#11 library together with `fhsm-token`, `fhsm-csr`, `fhsm-ca`, `fhsm-sign`, the `fhsm-gui` desktop interface and the `fhsm-service` daemon, including PQC composite signatures per IETF LAMPS (in pqHSM: `pqhsm-token`, `pqhsm-csr`, `pqhsm-ca`, `pqhsm-sign`, `pqhsm-crypt`, `fhsm-gui` and `pqhsm-service`). Maintained by Afchine Madjlessi (`afchine.mad@gmail.com`). All releases are GPG-signed with key `743A 6A59 04A1 461A 6464 08DE 4856 0162 DBBF 28A2` (Ed25519, unchanged across the rebrand). The FreeHSM module reports `manufacturerID = "Simorgh Labs"` (truncated to the 32-octet field per PKCS#11 v3.2 §C.6.1); pqHSM's reports `"pqHSM"`. The library binary name `libfreehsm.so` and all PKCS#11 identifiers are stable — the rebrand changes no consumer-facing interface; pqHSM's library is `libpqhsm.so`, installed with a `libfreehsm.so` link to it.
