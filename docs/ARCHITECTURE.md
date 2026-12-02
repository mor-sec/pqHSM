# pqHSM --- Architecture & module decomposition

## 1. Goals

This document describes the internal architecture of pqHSM, the Rust rewrite of FreeHSM's C module (the C is kept in `legacy/` as the test oracle; it is no longer built or shipped). The primary goal is to make the cryptographic boundary auditable in isolation, which is required by both FIPS 140-3 (single boundary, well-defined interfaces) and CC EAL4+ (ADV_TDS.3 basic modular design, ADV_FSP.4 complete functional specification).

The Python POC remains the *reference implementation* for behavioural conformance at the **API** level: the C suite re-runs the same PKCS#11 traces. It is **not** an on-disk format reference — the POC used JSON, this module uses a fixed-layout binary store, and a POC `.tok` file does not open here. `docs/TOKEN_STORE_FORMAT.md` is authoritative on that, and said so while this line claimed byte-for-byte interop enforced by a `tests/test_token_interop.c` that has never existed.

The source is the Cargo workspace `modernized/pqHSM/`. Paths below that name a crate's files (`core/src/…`, `scripts/gen_mechs_rs.py`, `scripts/sanitize.sh` and the like) are relative to it; `docs/`, `tests/` and the other `scripts/` are at the repository root.

## 2. Layer cake

```
                          ┌──────────────────┐
   ABI / TSFI ───────────►│  PKCS#11 C_* ABI │
                          │  module, p11     │
                          └─────────┬────────┘
                                    │ thin dispatch
        ┌───────────────────────────┼───────────────────────────┐
        ▼                           ▼                           ▼
   ┌──────────┐              ┌────────────┐              ┌──────────┐
   │ Sessions │              │   Tokens   │              │  Crypto  │
   │ core::   │              │   token    │              │  crypto  │
   │ session  │              │            │              │          │
   └────┬─────┘              └─────┬──────┘              └────┬─────┘
        │                          │                          │
        ▼                          ▼                          ▼
        ┌───────────────────────────────────────────────────────┐
        │  Cross-cut : state machine, secure memory, audit log  │
        │   core::state, crypto::mem, audit                     │
        └───────────────────────────────────────────────────────┘
                                    │
                                    ▼
                          ┌──────────────────┐
                          │ OpenSSL 3.x FIPS │
                          │     provider     │
                          └──────────────────┘
```

The arrows are one-way : the higher layers depend on the lower, never the reverse. Cross-cuts (state, memory, audit) are crates the others depend on, and have no caller-specific state.

## 3. Module responsibilities

| Module                        | Responsibility                                                                 | TSFI       |
|-------------------------------|--------------------------------------------------------------------------------|------------|
| `core/src/state.rs`           | Module state machine (FIPS 140-3 §7.4.2). One lock.                             | internal   |
| `crypto/src/mem.rs`           | Secure heap (OpenSSL's mlocked arena), zeroisation, constant-time comparison.  | internal   |
| `crypto/src/lifecycle.rs`, `crypto/src/ffi/` | EVP_* wrappers, FIPS provider load/unload, the order of the power-on checks. | internal |
| `audit/src/log.rs`, `audit/src/chain.rs` | Append-only HMAC-chained log.                                       | internal   |
| `token/src/token.rs`, `token/src/store.rs` | Token file I/O, PIN derivation, DEK wrap/unwrap, throttle, lockout. | internal   |
| `core/src/session.rs`         | Bounded session table, slot↔token attach, role tracking.                        | internal   |
| `p11/src/ffi/`                | C_* entry points: validate args, emit audit, dispatch.                          | **TSFI**   |
| `selftest/src/integrity.rs`   | Boot integrity self-test (FIPS 140-3 §7.10.2).                                  | internal   |
| `selftest/src/kat/`           | CAVP-derived KAT vectors and runner.                                            | internal   |

Only `module/src/lib.rs` exports symbols: the 62 `C_*` and `fhsm_kat_results`, each forwarding to its crate. The cdylib links with `--exclude-libs,ALL` (`module/build.rs`), so nothing of the other crates reaches the dynamic table; CI's build job compares the exports with `testdata/abi/libpqhsm.txt`.

## 4. Mechanism dispatch table

The full PKCS#11 mechanism set is fed by a code-generated table: `scripts/gen_p11_thunks.py`, at the repository root, holds the list, and `scripts/gen_mechs_rs.py` writes it into `core/src/mechs/table.rs` (CI's lint job checks that the two agree). Each entry is:

```rust
Mech { ckm: 0x00001087, family: "AES", op: "encrypt", approved: true, handled: true }, // CKM_AES_GCM
Mech { ckm: 0x0000000D, family: "RSA", op: "sign", approved: true, handled: true }, // CKM_RSA_PKCS_PSS
Mech { ckm: 0x0000000F, family: "ML-KEM", op: "keypair", approved: true, handled: true }, // CKM_ML_KEM_KEY_PAIR_GEN
Mech { ckm: 0x00000133, family: "TDES", op: "encrypt", approved: false, handled: true }, // CKM_DES3_CBC
...
```

The table decides what `C_GetMechanismList` and `C_GetMechanismInfo` advertise. Each entry point checks the mechanism and the operator role itself; in the `nist-approved-only` build an unapproved mechanism is neither advertised nor accepted.

## 5. Data flow for a typical operation (C_Encrypt)

```
C_Encrypt(session, pData, len, pOut, *pulOutLen)      module/src/lib.rs
       │
       ▼
pqhsm_C_Encrypt                                        p11/src/ffi/crypt.rs
       │
       │  1. API lock (shared); state INITIALIZED or later ? else fail
       │  2. Encryption under way in this session ? else fail
       │     (C_EncryptInit checked the mechanism and the key)
       │  3. Session's token: key handle → CKA_VALUE, class, key type
       ▼
encrypt(...) : the mechanism's path (AES-GCM here)
       │
       │  4. EVP_CIPHER_CTX through crypto/src/ffi/cipher.rs :
       │     EncryptInit / Update / Final / GET_TAG
       │  5. The context is freed with the operation
       │     (EVP_CIPHER_CTX_free also clears the internal key)
       ▼
emit : the operation ends, the audit record is made, and only then
       do the bytes reach pOut (DIV-001)
       ▼
return CKR_OK
```

The call makes one audit record, after the operation and before its output: a single-part success whose record fails returns `CKR_DEVICE_ERROR` and writes nothing (DIV-001, `analysis/pqHSM/DIVERGENCES.md`).

Sensitive bytes (`pData`, `pOut`, the key value) never appear in the log.

## 6. Build & reproducibility

The build is `make`: Cargo builds the workspace, then `scripts/sign_module.sh` signs the module and the service into `out/`. `Dockerfile.build` pins Debian 13 by digest, its packages (OpenSSL 3.5 among them) by a `snapshot.debian.org` date and Rust 1.99.1 by SHA-256; `docs/REPRODUCIBLE_BUILD.md` says how to rebuild the same bytes, and is the authoritative input to ALC_CMC.4.

## 7. Threading

| Lock                                  | Scope                                  | Held duration         |
|---------------------------------------|-----------------------------------------|----------------------|
| `State` (`core/src/state.rs`)         | Process global                          | Microseconds         |
| the chain (`audit/src/log.rs`)        | Process global                          | One write+fsync      |
| the table (`core/src/session.rs`)     | Process global                          | Table walk           |
| token lock (`token/src/ffi/lock.rs`)  | Per slot                                | Login / wrap / unwrap |
| API lock (`p11/src/ffi/apilock.rs`)   | Process global, shared or exclusive     | The whole `C_*` call  |

The API lock is held for the whole of every `C_*` call, its OpenSSL calls included: shared by most calls, exclusive for those that change the module's state. The OpenSSL FIPS provider is itself reentrant per its own validation, so shared calls run in OpenSSL concurrently.

## 8. Code-generation pipeline

```
scripts/gen_p11_thunks.py            (the mechanism list, one source of truth)
        │
        ├──►  modernized/pqHSM/scripts/gen_mechs_rs.py
        │             │
        │             └──►  modernized/pqHSM/core/src/mechs/table.rs   (mechanism table)
        │
        └──►  docs/MECHANISMS.md      (auto-generated reference)
```

The profile is a Cargo feature that `make` sets: `make PROFILE=nist-approved-only` (the default) builds a module in which no unapproved mechanism is advertised or accepted, and nothing at run time can turn one on, which simplifies the AVA_VAN.5 analysis.

## 9. Testing & coverage

| Suite               | Driver                                | Scope                                       |
|---------------------|---------------------------------------|---------------------------------------------|
| KAT                 | `selftest/src/kat/vectors.rs`         | Every approved primitive at init time       |
| PKCS#11 ABI         | `tests/abi/`, `make test`             | The module through its C interface only, as any consumer loads it |
| Mechanism table     | `core/src/mechs.rs` (unit tests)      | Table ordering, the strict profile's rows   |
| Audit               | `audit/tests/`                        | Chain verification, line injection rejection, group commit, concurrent writers |
| Token interop       | *(none)*                              | **Not built.** See `docs/ATE_FUN.md` §Known gaps — and note that byte-level interop with the POC is not a goal: the store formats differ by design |
| Fuzzing             | `core/fuzz/`, `token/fuzz/`, `pki/fuzz/` + cargo-fuzz (`fuzz.yml`) | Token file and store parsers, PKCS#11 attribute templates, DER inputs |
| Coverage            | `tests/coverage_matrix.sh` (CI job `coverage`) | The PKCS#11 coverage matrix         |
| Sanitizers          | `scripts/sanitize.sh` (CI job `sanitizers`) | The Rust suites under ASan and TSan, on every CI run |

## 10. Migration from the Python POC

The C TOE reads and writes the *exact same JSON token format* as the Python POC. An organization in production can therefore:

1. Stop the Python service.
2. Replace `libfreehsm.so` with `libfreehsm.so` (same SONAME).
3. Start the C service.
4. All slots, all keys, all PIN counters, all audit chains carry over.

**Nothing enforces this, because it is not true of the on-disk format.** A test of that shape was described here and in `docs/ATE_FUN.md` as the L4 integration level; it was never written, and writing it would fail, because the POC's JSON store and this module's binary store are different formats on purpose. What is shared is the PKCS#11 API and the behaviour behind it.

## 11. v1.1.0 layered additions

The CST-evidence work batch adds 4 transverse modules. They sit at the same architectural layer as the existing crypto primitives but are wired into different lifecycle stages:

### 11.1 Hardened DRBG (`crypto/src/drbg.rs`)

A second-tier wrapper around OpenSSL CTR_DRBG-AES-256. Sits BEFORE every `fhsm_rng_bytes` consumer. Adds :
- Multi-source entropy aggregation : `getrandom(2)`, RDRAND, `/dev/urandom`, TSC jitter, each with its share of the pool (DIV-043, `crypto/src/ffi/entropy.rs`) → SHA-384 conditioner → `RAND_add`.
- NIST SP 800-90B §4.4 health tests : RCT (cutoff 6), APT (W=512, cutoff 19, DIV-032), CRNGT (every 16-byte block, DIV-037).
- Auto-reseed every 1 MiB output or every hour on `CLOCK_BOOTTIME` (DIV-036); a failed reseed latches ERROR (DIV-033).
- Alarm → `fhsm_state_latch_error` → ERROR state.

Lifecycle : `crypto/src/lifecycle.rs` starts the DRBG AFTER FIPS provider load but BEFORE KAT runs (KATs may consume DRBG output).

### 11.2 Pair-wise consistency check (`selftest/src/ffi/pairwise.rs`)

Independent of the dispatch table. Called inline by `C_GenerateKeyPair` AFTER `EVP_PKEY_Q_keygen` returns and BEFORE the key is serialised to disk. Routes to family-specific paths : RSA encrypt-decrypt round-trip, EC sign-verify, ML-KEM encap-decap, ML-DSA/SLH-DSA sign-verify. Failure → ERROR latch + refusal to persist.

### 11.3 TPM 2.0 sealing glue (`token/src/tpm.rs`)

Companion-file approach : `{path}.tpm` next to `{path}.tok`. Zero changes to the `.tok` binary format → forward/backward compatible across opt-in.

```
              fhsm_token_init                         fhsm_token_login (success)
                     │                                       │
                     ▼                                       ▼
              FHSM_TPM_SEALING=1 ?               {path}.tpm exists ?
                     │ yes                              │ yes
                     ▼                                       ▼
              fhsm_tpm_seal(DEK)            fhsm_tpm_unseal → compare DEKs
                     │                              │
                     ▼                              ▼ mismatch
              write {path}.tpm                CKR_PIN_INCORRECT
```

`token/src/tpm.rs` calls the `tpm2` CLI via fork+exec, over memfds (rather than libtss2 direct), to avoid TSS API churn.

### 11.4 Runtime mode switch (the C's `legacy/src/fhsm_mode.c`)

Not ported to the Rust: the build profile (`make PROFILE=nist-approved-only|all-mechanisms`, which sets `fhsm_build_fips_strict`) is the only mode switch, and the module reads neither `FHSM_MODE` nor `mode =` (brief Q16, `analysis/pqHSM/MODERNIZATION_BRIEF.md`). The C's runtime mode was already inert (`analysis/pqHSM/ASSESSMENT.md`, D5). In the C, it read `FHSM_MODE` env first, then `/etc/freehsm/freehsm.conf` `mode =` directive, cached the result after first lookup, and was used by `dispatch_reject_fips` (generated thunk) to decide between `FHSM_RV_FIPS_NOT_APPROVED` (strict) and delegation to `fhsm_legacy_dispatch` (legacy, weak symbol overridable via `legacy/src/dispatch/fhsm_dispatch_legacy.c`).

### 11.5 Updated layer cake

```
┌────────────────────────────────────────────────┐
│ PKCS#11 v3.2 façade (module, p11)              │
├────────────────────────────────────────────────┤
│ Pair-wise check (selftest::pairwise)           │  ← new in .1
│ Dispatch (core::mechs + per-family paths)      │
├────────────────────────────────────────────────┤
│ Token store (token)                            │
│ TPM glue (token::tpm)                          │  ← new in .1
├────────────────────────────────────────────────┤
│ Crypto primitives (crypto)                     │
│ Hardened DRBG (crypto::drbg)                   │  ← new in .1
├────────────────────────────────────────────────┤
│ Audit log + integrity + state machine          │
├────────────────────────────────────────────────┤
│ OpenSSL 3.5.x FIPS provider                    │
└────────────────────────────────────────────────┘
```
