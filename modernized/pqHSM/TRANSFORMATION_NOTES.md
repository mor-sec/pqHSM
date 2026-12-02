# Transformation Notes: Phase 1, audit trail (C → Rust)

*Brief: `analysis/pqHSM/MODERNIZATION_BRIEF.md` §3 Phase 1. Divergences: `analysis/pqHSM/DIVERGENCES.md`. Written 2026-10-30.*

## What was replaced

| Legacy | Lines | Rust | Lines |
|---|---:|---|---:|
| `src/fhsm_audit.c` | 838 | `audit/src/` (crate `pqhsm-audit`) + `audit/shim/audit_event.c` | 1,345 + 37 |
| `tools/freehsm_audit.c` | 386 | `audit-verify/src/` (crate `pqhsm-audit-verify`, binary `pqhsm-audit`) | 516 |

In the hybrid build, the module links the Rust code in place of `src/fhsm_audit.c`. The C sources stay untouched as the oracle until Phase 6 (brief Q4). The Rust is longer than the C for three reasons:
- the C ABI layer (`ffi/c_abi.rs`, 366 lines);
- doc comments that state each rule;
- a verifier that copies `strtoll`/`sscanf`/`fgets` quirks so its verdicts match C's exactly.

## How equivalence was proved

The legacy code builds and runs here, so equivalence is shown by **running both implementations**, not only by recorded traces.

1. **Characterization tests:** 205 tests in `audit/tests/` and `audit-verify/tests/`.
   - Their expected values come from running the C code. Regenerate them with `tests-support/golden/regen.sh`.
   - Records written by C are reproduced byte for byte. The only exceptions are the DIV-006 records, which are checked against the Rust rendering.
   - The C verifier's result and broken-line number are reproduced for 31 tampered and hand-made logs.
   - The C tool's stdout, stderr and exit code are reproduced for 63 cases.
   - Property tests check that both verifiers reject any flipped byte, deleted line or swapped pair.
   - Result: **203 pass, plus 2 opt-in tests that pass in the hybrid run.**
2. **Hybrid run** (`tests-support/hybrid/run.sh`). It builds `libfreehsm.so` with `hybrid.mk` on a copy of the tree, in `localhost/pqhsm-rust:1.99.1`:

   | Check | Result |
   |---|---|
   | Legacy `make tests` against the hybrid library | **106/106 pass**, as in the pure-C baseline (`analysis/pqHSM/BASELINE.md`) |
   | `nm -D` exported symbols, compared with the pure-C build | identical, 63 symbols |
   | `NEEDED` libraries | identical: `ld-linux`, `libc`, `libcrypto.so.3` |
   | Rust tool on the C-written baseline fixture | 3 records OK |
   | C tool and Rust tool on a log written by the hybrid module | both OK |
   | `cross_impl` tests (C tool run on Rust-written logs) | 2/2 |
3. **Lint and format:** `cargo clippy --all-targets -D warnings`, with and without `--features ffi`, and `cargo fmt --check` are clean.

## Mapping: legacy → Rust

| Behaviour | Rule | Legacy | Rust |
|---|---|---|---|
| Event code → name | RULE-007 | `src/fhsm_audit.c:91-135` | `audit/src/record.rs:39-82` |
| Safe-ASCII filter | RULE-027 | `src/fhsm_audit.c:147-155` | `audit/src/record.rs:85-94` |
| Actor: cut to 127 bytes, then check | RULE-027 | `src/fhsm_audit.c:161-171` | `record.rs:102-106`, `ffi/c_abi.rs:136-141` |
| Params rendering, `{}` collapse, missing `}` at 1023 bytes | RULE-027, DIV-004, DIV-006 | `src/fhsm_audit.c:612-641` | `audit/src/record.rs:118-136` |
| Line body and suffix, 2048-byte limit | RULE-007 | `src/fhsm_audit.c:643-683` | `audit/src/record.rs:172-200` |
| Chain head and HMAC (`EVP_MAC` "HMAC"/SHA256, default library context) | RULE-007 | `src/fhsm_audit.c:497-505`, `src/fhsm_crypto.c:506` | `audit/src/chain.rs`, `audit/src/ffi/libcrypto.rs` |
| Highest existing sequence number (`strtoul` quirks) | RULE-094 | `src/fhsm_audit.c:430-454` | `audit/src/log.rs:28-65` |
| Open: stream target, or numbered file with `O_EXCL`, mode 0600, 4096 attempts | RULE-094, DIV-003 | `src/fhsm_audit.c:456-525` | `log.rs:159-190`, `log.rs:291-310` |
| Append; group-commit barrier; sticky failure | RULE-007, RULE-096, DIV-002 | `src/fhsm_audit.c:587-783` | `audit/src/log.rs:202-276` |
| Latch reasons | RULE-096 | `src/fhsm_audit.c` (5 call sites) | `audit/src/log.rs:106-121` |
| Re-entry guard; events before open dropped; ERROR-state gate | RULE-096 | `src/fhsm_audit.c:565-596`, `src/fhsm_crypto.c:508` | `audit/src/ffi/c_abi.rs` (`pqhsm_audit_event_v`) |
| Close, process-wide counters, current path | RULE-094 | `src/fhsm_audit.c:527-570` | `audit/src/ffi/c_abi.rs:127-185` |
| Key provisioning (TPM blob, mode and size checks, `O_EXCL`, lost race) | RULE-093 | `src/fhsm_audit.c:199-367` | `key.rs:58-197`, `ffi/c_abi.rs:260-332` |
| In-module verifier | RULE-008, DIV-007 | `src/fhsm_audit.c:370-384`, `:785-838` | `audit/src/verify.rs:41-134` |
| Variadic `fhsm_audit_event`, `fhsm_audit_mandatory` | — | `src/fhsm_audit.c:562`, `:587` | `audit/shim/audit_event.c` |
| Tool `dump` | RULE-008 | `tools/freehsm_audit.c:71-180` | `audit-verify/src/lib.rs:66-214` |
| Tool `verify` for a file or a directory | RULE-008 | `tools/freehsm_audit.c:184-368` | `audit-verify/src/lib.rs:217-366` |
| Tool CLI and usage text | RULE-008 | `tools/freehsm_audit.c:290-386` | `audit-verify/src/lib.rs:40-62` |

## Deliberate deviations

**Registered and decided** (`analysis/pqHSM/DIVERGENCES.md`):
- **DIV-002:** `ts` is sampled after the chain lock.
- **DIV-003:** `open` accepts only 32-byte keys.
- **DIV-006:** an unsafe parameter name becomes `INVALID`.
- **DIV-007:** the in-module verifier fails on a read error instead of reporting OK.

**Invisible to the harness, listed for reviewers:**
- **Key-provisioning stderr prefix:** `[pqhsm]` instead of `[freehsm-c]`. The harness does not compare stderr. Operator scripts that grep for the old prefix will stop matching.
- **Counters:** the safe `AuditLog::stats()` counts per log. The C ABI keeps C's process-wide counters by adding in the counters of closed logs (`ffi/c_abi.rs:82-88`).
- **A failed `fhsm_audit_open` while a log is already open:** C clears the reported current path but keeps writing to the old file. Rust keeps both the old file and its path. Reaching this takes a second `C_Initialize` without a `C_Finalize` in between, and the second open must also fail: `src/fhsm_pkcs11.c` has no `CKR_CRYPTOKI_ALREADY_INITIALIZED` guard (RULE-072, the brief's Q13, Phase 4). A *successful* reopen behaves the same in both: the new file replaces the old one. C leaks the old descriptor; Rust closes it.
- **Zeroisation:** the key, chain state and sealed blob are zeroised on drop (`zeroize`). The actor and path buffers, which C also wipes, are dropped without wiping; neither holds secret data.
- **Pairs beyond 256 in one event:** the shim passes none, which renders `{}`, the same output C produces once the 1024-byte buffer overflows.

**HMAC path:** `chain.rs` calls `EVP_Q_mac` directly, not through the `openssl` crate, because:
- it takes the same `EVP_MAC_fetch(NULL, "HMAC", NULL)` route as `fhsm_hmac`, so the FIPS provider sees the same request;
- the `openssl` crate's initialisation would have added `libssl` to the module's dependencies.

## Not migrated, and why

- **`chain_resume`:** already removed from the C source (`src/fhsm_audit.c:386-428`, a comment only).
- **The unused `numbered` variable and the 64-byte key buffer:** both go away with DIV-003.
- **`fhsm_audit_mandatory`:** stays in C, in the shim, because it is the compile-time constant `FHSM_AUDIT_MANDATORY`.
- **The `make audit-switch` target:** builds the `FHSM_AUDIT_MANDATORY=0` variant with a recursive `$(MAKE)`, which falls back to the plain legacy Makefile. Under `hybrid.mk` it would therefore test C, not Rust. It is not in `make tests`, so the 106/106 result does not depend on it. See the follow-ups.

## Follow-ups

- **Phase 2:** `src/fhsm_token.c`'s 11 `(void)fhsm_audit_event` calls start failing closed with `CKR_DEVICE_ERROR` (DIV-001). Key provisioning still calls the C TPM and DRBG through `ffi/c_abi.rs` (`LegacyEnv`). Swap that implementation when Phase 2 and Phase 3 move them; no trait change is needed.
- **Phase 3:** run the hybrid proof under the FIPS provider configuration that the baseline deferred, so the `EVP_Q_mac` path is confirmed under FIPS.
- **Phase 4:** the 47 call sites in `pkcs11.c` and `state.c` start failing closed (DIV-001). Revisit params truncation (DIV-004) and correct the FATAL message (DIV-005).
- **Harness:**
  - Add a `hybrid-audit-switch` target that passes `-f modernized/pqHSM/hybrid.mk` to the recursive make.
  - Store `tests-support/hybrid/run.sh` results under `analysis/pqHSM/` as the Phase 1 exit evidence.
- **Standalone tool:** it still reports OK after a read error, as C does; DIV-007 covers only the module. It also does not model a `0x` prefix inside `sscanf("%2x")`. No valid log or key contains one there.
- **`Containerfile.rust`:** downloads rustup at build time and needs the network. Pin a rustup-init checksum, or vendor it, before using it in CI.

## Architecture review (Step 5)

The `code-modernization:architecture-critic` agent reviewed the port. Below is what was done with each finding.

**HIGH, applied:**
1. **Abort at exit.** The thread-local actor had a destructor. `C_Finalize` called from an `atexit` handler emits an event after TLS teardown, the access panicked, and the process aborted.
   - Reproduced on the pre-fix hybrid library with `tests-support/hybrid/atexit_finalize.c`.
   - Fixed: the actor is now a destructor-free `Cell<Option<([u8; 127], u8)>>`.
   - `panic = "abort"` is set for release builds (brief risk 1).
   - The probe is now part of `tests-support/hybrid/run.sh`.
4. **Exit criteria, partly applied:**
   - All `unsafe` now lives in `audit/src/ffi/`: the libcrypto bindings in `ffi/libcrypto.rs`, the C ABI in `ffi/c_abi.rs`.
   - `deny.toml` is added, and `cargo deny check` is clean.
   - The hybrid run checks that `EVP_Q_mac` is imported from the system `libcrypto`.
   - Still open: see the follow-ups.

**HIGH, inherited from C, decided and applied (user: "I agree with what you have proposed"):**
2. **Verifiers ignore bytes after the MAC:** DIV-008.
3. **A forked child appends to the parent's chain:** DIV-009. It shipped together with finding 5: the log is an `Arc` behind a short lock, never held across I/O.

**MEDIUM and LOW, applied because they were Rust-introduced aborts or wrong text:**
- **6.** `eprintln!` panics when stderr cannot be written. Key provisioning now writes its messages and ignores write errors.
- **7.** The re-entry-guard comment claimed the guard stops latch recursion. It now says what actually ends it (`src/fhsm_state.c:136`).
- **Dead code:** `LogPath` is removed.

**Not applied, carried into the follow-ups:**
- **8.** New log and key files are never directory-fsynced; this is inherited from C. Proposing it as a divergence for Phase 2, since key custody is in scope there.
- **9.** The standalone tool still reports OK after a read error; DIV-007 covers only the module.
- **10.** `verify <dir>` silently stops at 4,096 files, as C does. It should fail when the cap is reached.
- **LOW:**
  - An HMAC failure always returns `0x6`; C propagates `fhsm_hmac`'s own value. Visible only once ERROR is latched.
  - Unzeroised key copies are left on the stack by moves. Box the key.
  - The provisioning loser can read the winner's file while it is still empty. Use write-to-temp then `link()`.
  - The counter snapshot can double-count during a close.
  - Seven-digit file suffixes are invisible to the numbering scan. Inherited from C.
  - Link flags apply to every target in `hybrid.mk`. Phase 2 must merge all crates into one staticlib, because two Rust staticlibs in one `.so` duplicate `std`.
- **Unregistered improvement:** in C, `fhsm_audit_close` racing a writer that waits on the barrier can run `fdatasync(-1)` and latch ERROR. In Rust the log lock rules that out.

## Phase 1 exit criteria: status

| Criterion | Status |
|---|---|
| Hybrid `libfreehsm.so` passes the full `make tests` with the baseline's per-test results | **Met:** 106/106 |
| Harness shows zero unexplained diffs in audit records across the test corpus | **Met.** 68 commands wrote 8,913 records. 64 are identical; the 4 that differ are explained in `analysis/pqHSM/PILOT_PLAYBOOK.md` §4.10: three are C's own run-to-run variance, one is DIV-009 |
| Cross-verification both ways; property tests reject edits, deletions and reorders | **Met** |
| Every P0 rule gated at Phase 1 passes | **Met** for RULE-007, 008, 027, 093, 094 and 096 (library side); DIV-008 and DIV-009 are decided and implemented |
| `unsafe` only in the FFI module; clippy `-D warnings` and `cargo deny check` clean | **Met** |
| `PILOT_PLAYBOOK.md` written | **Met:** `analysis/pqHSM/PILOT_PLAYBOOK.md` |
| Brief regenerated or re-approved against the playbook | **Open:** needs the user |
| Risk mitigations: TSan run of the fork and concurrency tests on the hybrid build; `catch_unwind` | **Done:** 4/4 tests pass with 0 TSan reports, hybrid and C. Rust code is not instrumented. `panic = "abort"` is set; `catch_unwind` has no effect under abort |

## Representative behaviour, side by side

Params rendering: `src/fhsm_audit.c:612-641` (left) and `audit/src/record.rs:118-136` (right). Both overflow rules show here: a pair that does not fit the 1024-byte buffer collapses the object to `{}`, and a buffer filled to exactly 1023 bytes loses its closing `}`.

```text
                                                                                    |  pub fn render_params(pairs: &[(&[u8], &[u8])]) -> String {
    /* Variadic key/value params --- copied verbatim, only safe-ASCII               |      let mut out = String::from("{");
     * accepted. Length-only convention: callers never pass key material. */        |      for (i, (k, v)) in pairs.iter().enumerate() {
    va_list ap; va_start(ap, rv);                                                   |          let (k, v) = match (safe_str(k), safe_str(v)) {
    char params[1024]; size_t pp = 0;                                               |              (Some(k), Some(v)) => (k, v),
    int first = 1;                                                                  |              (Some(k), None) => (k, INVALID),
    params[pp++] = '{';                                                             |              (None, _) => (INVALID, INVALID),
    while (1) {                                                                     |          };
        const char *k = va_arg(ap, const char*);                                    |          let sep = if i == 0 { "" } else { "," };
        if (!k) break;                                                              |          let pair_len = sep.len() + k.len() + v.len() + 5; // 4 quotes and a colon
        const char *v = va_arg(ap, const char*);                                    |          if out.len() + pair_len >= PARAMS_MAX {
        if (!safe_ascii(k) || !safe_ascii(v)) {                                     |              return "{}".to_owned();
            v = "INVALID";                                                          <
        }                                                                                      }
        int n = snprintf(params + pp, sizeof(params) - pp,                          |          let _ = write!(out, "{sep}\"{k}\":\"{v}\"");
                          "%s\"%s\":\"%s\"", first ? "" : ",", k, v);               <
        if (n < 0 || (size_t)n >= sizeof(params) - pp) {                            <
            pp = 0; /* truncate --- evaluator sees an empty params object */        <
            break;                                                                  <
        }                                                                           <
        pp += (size_t)n;                                                            <
        first = 0;                                                                  <
    }                                                                                      }
    va_end(ap);                                                                     |      if out.len() < PARAMS_MAX - 1 {
    if (pp == 0) {                                                                  |          out.push('}');
        params[0] = '{'; params[1] = '}'; pp = 2;                                   <
    } else {                                                                        <
        if (pp < sizeof(params) - 1) { params[pp++] = '}'; }                        <
    }                                                                                      }
    params[pp] = '\0';                                                              |      out
```


---

# Transformation Notes: Phase 2, token store, TPM sealing, revocation DB (C → Rust)

*Brief: `analysis/pqHSM/MODERNIZATION_BRIEF.md` §3 Phase 2. Plan: `analysis/pqHSM/PHASE2_PLAN.md`. Divergences: `analysis/pqHSM/DIVERGENCES.md`. Written 2026-11-01.*

## What was replaced

| Legacy | Lines | Rust | Lines |
|---|---:|---|---:|
| `src/fhsm_token.c` | 2,687 | `token/src/` (crate `pqhsm-token`): `token.rs`, `store.rs`, `header.rs`, `crypto.rs`, `ffi/token_abi.rs`, `ffi/mem.rs`, `ffi/lock.rs`, `ffi/sys.rs`, `ffi/cprim.rs`, `ffi/libcrypto.rs` | 3,398 |
| `src/fhsm_tpm.c`, `src/fhsm_token_tpm.c` | 557 | `token/src/tpm.rs`, `token/src/ffi/c_abi.rs` | 517 |
| `src/fhsm_revocation.c` | 572 | `pki/src/` (crate `pqhsm-pki`) | 1,554 |

3,816 lines of C are retired in the hybrid build: `hybrid.mk` empties `fhsm_token.o`, `fhsm_tpm.o`, `fhsm_token_tpm.o` and `fhsm_revocation.o`, and the one staticlib `pqhsm-module` supplies the code. The C tree is unchanged (brief Q4). The Rust is longer mainly because of the C ABI layers (`token_abi.rs` 878, `pki/src/ffi/c_abi.rs` 650 lines), which reproduce C's argument checks in C's order, and the two crypto backends behind one seam.

## How equivalence was proved

The legacy code builds and runs here, so equivalence is shown by running both implementations.

1. **Characterization tests,** expected values from running C (`tests-support/golden/regen_{token,store,tpm,rev}.sh`):
   - `pqhsm-token`: 269 tests on the safe API; 289 with feature `ffi`, which adds the C-ABI row replay and the 14 RNG-failure sites (DIV-025). 131 store scenarios replay C step by step, with C's token file bytes after each step under a pinned RNG.
   - `pqhsm-pki`: 322 safe-API and 14 C-ABI tests.
   - Workspace: 829 pass, 0 fail, 3 ignored (opt-in, run by the harness).
2. **Golden corpus both ways** (§5.1). Rust loads every C-written file in `testdata/` with C's verdicts (`token/tests/corpus.rs`). The harness builds `gen_token` against the Rust store, has it write the same corpus, and has the pure-C `gen_token describe` read it back: C's reading equals `testdata/manifest.tsv` exactly, serials masked (17 of 17 lines, object values included, the TPM-sealed and zero-DEK tokens included).
3. **Token side effects** (§5.4). Every token file the 106 legacy test commands leave is read by C from both runs, and by Rust from the C run, PIN-free (size, `.tpm` presence, load code, label, counters, lock flags); see the exit-criteria table.
4. **Hybrid run** (`tests-support/hybrid/run.sh`): see the exit-criteria table.
5. **Fuzzing** (`token/fuzz/`, nightly `cargo fuzz`): `token_file` (header, blob framing, public view) and `store_plaintext` (store parse, with a write-and-reparse check), seeded from `testdata/*.tok`, the 131 golden token files, the crafted malformed inputs in `tests/golden/store/in/`, and the 19 C-written plaintexts. 5 minutes each: 18.4 M and 6.7 M runs, no crash, no artifact. Rerun 2026-11-02 on the code with all review fixes: 13.9 M and 6.4 M runs, no crash, no artifact.
6. **Divergence tests:** one per DIV, each failing on C and passing on Rust.

## Mapping: legacy → Rust

| Behaviour | Legacy | Rust |
|---|---|---|
| Header layout and read (RULE-004) | `src/fhsm_token.c:289-311`, `:1306-1334` | `token/src/header.rs:1-91` |
| Load and public view (RULE-062) | `src/fhsm_token.c:1021-1090`, `:1306-1355` | `token/src/token.rs:403-448`, `store.rs:449-506` |
| Init and re-init (RULE-079, RULE-080) | `src/fhsm_token.c:1214-1305`, `:1817-1897` | `token/src/token.rs:449-541`, `:822-876` |
| PIN check, counters, throttle, lock (RULE-084, RULE-085) | `src/fhsm_token.c:276`, `:1366-1644` | `token/src/token.rs:546-726` |
| Set PIN, init user PIN | `src/fhsm_token.c:1714-1816` | `token/src/token.rs:757-821` |
| The one token-file transaction (H1–H3, DIV-012, DIV-013) | `src/fhsm_token.c:1092-1213` (`write_atomic`) | `token/src/token.rs:186-300`, `:739-756` (`commit`, `Flock`) |
| Object store parse and serialise (RULE-090–092) | `src/fhsm_token.c:591-915`, `:916-1020` | `token/src/store.rs:188-448` |
| Value allocation and release (RULE-078, M2) | `src/fhsm_token.c:537-590` | `token/src/ffi/mem.rs:1-115`, `store.rs:24-60` |
| Object attributes, policy, templates (RULE-061, RULE-062) | `src/fhsm_token.c:1898-2687` | `token/src/token.rs:914-1283` |
| C ABI of `fhsm_token.h` | `include/fhsm_token.h` | `token/src/ffi/token_abi.rs` |
| TPM seal and unseal (RULE-089) | `src/fhsm_tpm.c:183-408`, `src/fhsm_token_tpm.c` | `token/src/tpm.rs:74-330`, `ffi/c_abi.rs` |
| Revocation DB load and save (RULE-024, RULE-100) | `src/fhsm_revocation.c:159-272` | `pki/src/revocation.rs:268-427` |
| Revocation dates | `src/fhsm_revocation.c:92-121` | `pki/src/revocation.rs:106-175` |
| OCSP responder check and answer | `src/fhsm_revocation.c:274-572` | `pki/src/revocation.rs:428-663` |
| Zero-DEK migration (DIV-010, replaces the silent fallback) | `src/fhsm_token.c:942-1020` (the fallback) | `token/src/token.rs:360-402` (`migrate_zero_dek`) |

## Deliberate deviations

**Decided divergences, all implemented and tested:** DIV-010 to DIV-016 and DIV-019 to DIV-027, and DIV-001's 11 token audit sites (an operation whose audit fails now fails; when the call is already failing, the original error wins). See `DIVERGENCES.md` for each entry's legacy behaviour, target and test.

**Recorded as DIV entries after the review (M-6, 2026-11-02):**
- **DIV-028:** login or `set_pin` with a role other than SO or user returns `ARGUMENTS_BAD`. C carried on: it used the user's counters and wrap key and recorded the bad role as the logged-in one.
- **DIV-029:** `FHSM_TPM_SEALING` is read when the token is loaded or created. C re-read it at every login.
- **DIV-030:** `-DFHSM_MAX_OBJECTS=` no longer reaches the store, whose cap is fixed at 1,024. No make target sets it.

**Not in a DIV entry; recorded here:**
- **Key custody:** object values and the DEK are allocated where C put them (the secure heap for sensitive values and the DEK, `malloc` otherwise) and released through `fhsm_api_free_value`. The reference implementation used to plan the port kept them in pageable Rust memory; that would have reversed review M2 and C's fix #127.
- **The token mutex** is a `pthread_mutex_t` under `ffi` (`token/src/ffi/lock.rs`), as C's `t->mu` was. With std's `Mutex`, ThreadSanitizer cannot see the locking in an uninstrumented staticlib and reported 35 false races in `test_concurrency_store`.

## Not migrated, and why

- **The zero-DEK fallback** (SEC-002) is gone, as Q6 decided. `migrate_zero_dek` is the explicit offline way back for tokens the ≤2.5.0 bug left.
- **Throttle deadlines in the header** (bytes 301–316) are still written as zero and ignored on read, as in C. They are derived from the counters at load.
- **Candidates 4 and 5** (`mech_allowed` RULE-061, `destroy_session_objects` RULE-090) are deferred to Phase 4, as decided; candidate 7 is kept as C.

## Follow-ups

1. **Token `.tmp` and `.tpm.new` files:** fixed 2026-11-02 as DIV-031 (a) and (b), the way DIV-022 fixed the revocation DB. A FIFO staged at `.tpm.new` is now replaced too, so the DIV-015(d) row no longer reaches the fsync-failure branch; the check stays in the code.
2. **`make ocsp-delegated`** is not in the harness: it runs `make clean` and rebuilds under another PROFILE.
3. **Phase 3:** the crypto seam (`token/src/crypto.rs`) calls C's `fhsm_pbkdf2`, `fhsm_aes_gcm_*` and `fhsm_rng_bytes` over FFI (plan §6.1). When `fhsm_crypto` moves, `ffi/cprim.rs` is the one file to replace.
4. **Phase 4:** DIV-001's 45 `fhsm_pkcs11.c` and 2 `fhsm_state.c` sites; deferred candidates 4 and 5.
5. **Fuzzing in CI** needs a nightly toolchain; the pinned image has none (the run above used the host's nightly inside the image).

## Architecture review (Step 5)

The architecture-critic reviewed `token/`, `pki/`, `hybrid.mk` and `token/fuzz/` on 2026-11-01: 3 HIGH, 6 MEDIUM, 6 LOW. Each HIGH was checked against the code before it was fixed. It confirmed as sound: the argument order of all 43 ABI functions, the TLS copies, the `PolicyAttr` layout, the variadic audit call, `Buf`'s `Send`/`Sync`, the lock after fork, the memfd flags and `hybrid.mk`.

**HIGH, applied:**
- **H-1 KEK and DEK left in unzeroised memory.** The KEK is now `Zeroizing<[u8; 32]>`, `unwrap_dek` returns a `Zeroizing` DEK, and `crypto::gcm_decrypt` returns `Zeroizing<Vec<u8>>` from both backends, so every decrypted DEK and store plaintext is wiped on drop.
- **H-2 `store::serialize` reallocating.** The output's exact length is computed first and allocated once; a debug assertion checks the capacity never changed. Before, each growth freed a prefix of the plaintext store, key values included.
- **H-3 The DIV-010 command was missing.** `pqhsm-token migrate-zero-dek <slotN.tok>` now exists (`token/src/bin/pqhsm-token.rs`, feature `tool`, never with `ffi`). It reads the PIN without echo into a `Zeroizing` buffer. `migrate_zero_dek` now takes the token-file lock before it reads. Tested end to end in `token/tests/tool.rs`.

**LOW, applied:** L-1, the `object_find` copy into a NULL `handles_out` (undefined behaviour even for 0 elements; `test_public_objects` passes NULL). Guarded.

**MEDIUM, applied 2026-11-02** (user: "fix M-1 to M-4 and M-6 before Phase 3"). The M-1 and M-2 tests assert exactly what the old code got wrong (the token's serial, the throttle deadline). M-4 has a unit test of the bounded wait. M-3 is checked by a unit test of `wipe` and a debug assertion that the DEK is not shared when it is wiped, not by inspecting freed memory. The DIV entries carry the amendments.
- **M-1** A failed reseal at re-init left the token with its old serial, so every later write failed the identity check, and no `SEAL_FAILURE` record was written. Now the token follows the re-initialised file, the stale `.tpm` is removed, and `SEAL_FAILURE` (`tpm-seal-reinit`) is written. The call still fails with the TPM's error (DIV-015 amendment).
- **M-2** `Flock::take` refreshed the failure counters from disk but not the throttle deadline. Now a changed count restarts the deadline, as load does, and every transaction carries the deadlines with the counters (DIV-012 amendment).
- **M-3** The DEK is zeroised in place (`Buf::wipe`) before it is released: at logout, after create and re-init, and on the DIV-013 forced logout. A debug assertion checks that nothing else holds it at that moment (DIV-014 amendment).
- **M-4** The `flock` wait gives up after 10 s (`FLOCK_WAIT`) with `FUNCTION_FAILED`, and `flock` is retried on EINTR (DIV-012 amendment).
- **M-6** The three undocumented behaviour changes are now DIV-028, DIV-029 and DIV-030, each with a Rust-only test row. They were recorded, not reverted.

**Recorded for later:**
- **M-5** Plan H1 asked for one transaction helper; `set_pin`, `init_user_pin`, `reinit` and `object_destroy` still write their own, and no second record is written when the write fails after the audit succeeded.
- **L-2** The pthread `Guard` should not be `Send`. **L-3** One SAFETY comment gives the wrong reason (re-init is safe because it runs under the exclusive API lock). **L-4** A fork while another thread holds a cloned store can keep key copies alive in the child. **L-5** A directory-fsync failure is reported after the rename. **L-6** Dead code: `Token::close`, test-only `Token::object_get`, a duplicated `PIN_MIN` check, and `CAudit` silently dropping all but one audit pair.

## Phase 2 exit criteria: status

Final hybrid run, 2026-11-02, after the HIGH, L-1 and MEDIUM (M-1 to M-4, M-6) review fixes, with the same results as the 2026-11-01 run:

| Brief exit criterion | Evidence | Status |
|---|---|---|
| Hybrid build passes `make tests` | 106/106; `nm -D` (63 symbols) and NEEDED identical; the C token, TPM and revocation objects are empty and the module's code is Rust | ✅ |
| File compatibility round-trip clean | Rust reproduces `manifest.tsv` and `revocation.tsv`; C's reading of the Rust-written corpus equals `manifest.tsv`; all 66 token files the tests leave load in both readers. Recorded exception: `zero_dek_2_5_0.tok` (DIV-010) | ✅ |
| Zero unexplained on-disk diffs | Audit logs: 64 same, the same 4 explained (playbook §4.10). Token files: 64 of 66 identical; `test_pkiops_algs` and `test_pkiops_envelope_rsa` differ in size by 1 byte, from the DER length of freshly generated keys. A C-only control, 3 runs each, varies 51,963–51,966 and 5,739–5,742 bytes; both Rust sizes fall inside | ✅ |
| `cargo-fuzz` header and blob parsers | `token/fuzz/`, 5 minutes each: 18.4 M and 6.7 M runs, no crash | ✅ |
| `test_concurrency_store`; SEC-004 as Q8 decided | Pass; TSan 0 races in all 4 concurrency tests; DIV-012 `flock` | ✅ |
| Every P0 rule gated at Phase 2 | All 30 covered by a characterization, corpus or DIV test; RULE-056 deferred to Phase 4 (Q12) | ✅ |

Also: workspace 834 pass, token 275 with `tool` and 294 with `ffi`. Rerun after DIV-031 (2026-11-02): workspace 836, token 277 / 296; harness unchanged (106/106, `nm -D` and NEEDED identical, TSan 0 races, corpus 64 same / 4 explained); token files 65 of 66 identical, the 66th `test_pkiops_envelope_rsa` at 5,740 bytes, inside the C-only range. Throughout: fmt and clippy `-D warnings` clean in every feature set, `cargo deny` clean, `unsafe` only in `ffi/`.

## Representative behaviour, side by side

The token header read: C `src/fhsm_token.c:1315-1334` (left) and Rust `token/src/header.rs:49-70` (right). The offsets are the same; Rust also refuses an iteration count other than 200,000 (DIV-011), and C's throttle re-imposition, which follows on the left, is in `Token::load` on the right.

```
    if (memcmp(buf, FHSM_TOK_MAGIC, 4) != 0) return FHSM_RV_FUNCTION_F	  |	    pub fn parse(file: &[u8]) -> Result<Header, Rv> {
    if (get_u32_le(buf + 4) != FHSM_TOK_VERSION) return FHSM_RV_FUNCTI	  |	        if file.len() < LEN || file[..4] != MAGIC || u32_at(file, 4) !
									  |	            return Err(Rv::FUNCTION_FAILED);
    fhsm_token_t *t = calloc(1, sizeof(*t));				  |	        }
    if (!t) return FHSM_RV_HOST_MEMORY;					  |	        let h = Header {
    pthread_mutex_init(&t->mu, NULL);					  |	            label: arr(file, 8),
									  |	            serial: arr(file, 72),
    snprintf(t->path, sizeof(t->path), "%s", path);			  |	            pbkdf2_iter: u32_at(file, 136),
    memcpy(t->label,  buf + 8,  sizeof(t->label));			  |	            salt_so: arr(file, 140),
    memcpy(t->serial, buf + 72, sizeof(t->serial));			  |	            so_wrap_nonce: arr(file, 156),
    t->pbkdf2_iter = get_u32_le(buf + 136);				  |	            so_wrap_ct: arr(file, 168),
    memcpy(t->salt_so,         buf + 140, 16);				  |	            salt_user: arr(file, 216),
    memcpy(t->so_wrap_nonce,   buf + 156, 12);				  |	            user_wrap_nonce: arr(file, 232),
    memcpy(t->so_wrap_ct,      buf + 168, 48);				  |	            user_wrap_ct: arr(file, 244),
    memcpy(t->salt_user,       buf + 216, 16);				  |	            user_initialized: file[292] != 0,
    memcpy(t->user_wrap_nonce, buf + 232, 12);				  |	            failed_so: u32_at(file, 293),
    memcpy(t->user_wrap_ct,    buf + 244, 48);				  |	            failed_user: u32_at(file, 297),
    t->user_initialized      = buf[292] ? 1 : 0;			  |	        };
    t->failed_so             = get_u32_le(buf + 293);			  |	        if h.pbkdf2_iter != PBKDF2_ITER {
    t->failed_user           = get_u32_le(buf + 297);			  |	            return Err(Rv::FUNCTION_FAILED);
									  >	        }
									  >	        Ok(h)
```

# Transformation Notes: Phase 3, crypto core (C → Rust)

Plan: `analysis/pqHSM/PHASE3_PLAN.md` (approved 2026-11-02). One section per slice.

## Slice 1 (pilot): secure heap and conf reader

### What was replaced

`src/fhsm_conf.c` (93 lines) and `src/fhsm_memory.c` (274 lines) are now `crypto/` (`pqhsm-crypto`), linked into the module through `pqhsm-module`. `hybrid.mk` empties `fhsm_conf.o` and `fhsm_memory.o`. The remaining C, including the token crate's `Buf`, calls the same ten `fhsm_conf_*`, `fhsm_secure_*`, `fhsm_zeroize` and `fhsm_ct_memcmp` symbols, which the Rust crate now defines. The heap is still OpenSSL's secure arena, one per process, as in C.

### How equivalence was proved

Equivalence is dual-execution: the legacy C was run in the pinned image.

1. **Goldens from the C:** `tests-support/golden/gen_crypto.c` (run by `regen_crypto.sh`) produces 127 rows in `crypto/tests/golden/`:
   - 39 `fhsm_conf_lookup` rows: exact and prefix keys, comments and sections, CRLF, NUL bytes, truncation with rtrim, a key hidden in the second 511-byte piece of a long line, and argument checks.
   - 23 `fhsm_conf_secure_heap_bytes` rows: bounds, power-of-two rounding, `strtoul`'s `+`, `-0` and wrap, the 31-byte cut, overflow.
   - 8 heap scenarios, one process each: default, lazy init, `FHSM_CONF=""`, a 100 kB arena exhausted with no fallback, mlock refused (rc 2), allocation refused (rc 0), adopting a locked arena, refusing an unlocked one. The stderr of each is kept and compared byte for byte.

   `crypto/tests/golden.rs` replays every row through the Rust C ABI, all 127 passing, one of them as Rust-only (DIV-038). Getting there caught one slip: a lost two-space indent in the operator message.
2. **Property tests:** `parse_ulong` against libc's `strtoul`, on random strings and on every `u64` with and without a sign.
3. **Hybrid harness** (2026-11-02):
   - 106/106; `nm -D` (63 symbols) and NEEDED identical.
   - Crypto swap: C objects with code 0; `fhsm_secure_malloc` in the module, from Rust.
   - Audit corpus 64 same / 4 explained; token files 65/66 identical, the 66th the known DER-length size variance; TSan 0 races.
   - `test_conf`, `test_smoke` and `test_secure_heap_shared` (two module copies, one arena adopted) pass.
   - New step 4b runs `test_secure_heap` and `probe_secure_heap`, which `make tests` does not, on C and hybrid.
     - `probe_secure_heap`: 8192 kB locked by `C_Initialize` on both builds, output identical.
     - `test_secure_heap`, as shipped, exits 2 on both builds before any heap check. It logs in as USER while SO is still logged in, and the token refuses with `0x104`. The harness adds the missing `fhsm_token_logout` to its copies; the C tree is untouched.
     - With the logout added, `test_secure_heap` passes on both, output identical: secure heap for sensitive values only, and a 64 kB `secure_heap_kb` arena exhausted to `DEVICE_MEMORY` before the object cap.
     - This step ran on the reviewed code in the rerun's work tree.
4. Workspace: 844 pass. fmt and clippy `-D warnings` clean with and without `ffi`.

### Mapping: legacy → Rust

| Behaviour | Legacy | Rust |
|---|---|---|
| Config path (`FHSM_CONF`, default) | `fhsm_conf.c:21-24` | `conf.rs:28` `path` |
| Key lookup, line rules, truncation, rtrim | `fhsm_conf.c:26-61` | `conf.rs:37` `lookup_in`, `:47` `value`; C ABI `ffi/c_abi.rs:18` |
| `secure_heap_kb` parse, bounds, rounding | `fhsm_conf.c:63-93` | `conf.rs:68` `secure_heap_bytes_in`, `:84` `parse_ulong` |
| Arena created once, refused unless locked | `fhsm_memory.c:104-203` | `mem.rs:20-53` `arena`, `create_once` (`pthread_once`, `ffi/sys.rs` `heap_once`), `create` |
| Adopt another copy's arena (smaps `lo`) | `fhsm_memory.c:72-102` | `mem.rs:56` `adopt`, `:68` `locked_mapping_size` |
| Operator messages | `fhsm_memory.c:110-116`, `:174-202` | `mem.rs:137`, `:145` (text unchanged) |
| init, malloc, zalloc, free, used, total | `fhsm_memory.c:205-253` | `mem.rs:92-125`; `ffi/sys.rs`; C ABI `ffi/c_abi.rs:45-77` |
| `fhsm_zeroize` | `fhsm_memory.c:255-261` | `ffi/c_abi.rs:80` (`zeroize` on `MaybeUninit<u8>`) |
| `fhsm_ct_memcmp` | `fhsm_memory.c:263-274` | `mem.rs:134` `ct_diff`; C ABI `ffi/c_abi.rs:90` |

### Deliberate deviations

- **DIV-038 (DECIDED, Fix):** the size reported after adopting another copy's arena is the mapping's real size, not C's address-sized number from a `sscanf` side effect.
- **DIV-039 (recorded):** `fhsm_conf_lookup` leaves `out` untouched when it returns 0. Checked by the golden replay.
- **DIV-030(b):** `-DFHSM_SECURE_HEAP_BYTES` and `-DFHSM_SECURE_HEAP_MINSIZE` no longer reach the arena; `secure_heap_kb` does.
- The Rust-only `ct_diff` returns non-zero for unequal lengths (review M2a). The C ABI always passes one length, so its results are C's, including the OR-of-XOR value.

### Not migrated

The `FHSM_SECURE_HEAP_*` build-time overrides (DIV-030(b)). The Makefile comment at `Makefile:761` ("promises a re-check ... and does not perform one") is stale in the C: the `== 1` test is that re-check. The C tree is left alone (Q4).

### Architecture review (Step 5)

No HIGH findings. Applied: M1 (user: "Fix now with pthread_once"; first use now runs under `pthread_once`, so a child forked while another thread is inside the init reruns it, as in C; `tests/fork_init.rs` failed on `OnceLock` and passes now), M2a (unequal lengths), L1 (no overflow on a malformed smaps line), L2 (zeroise through `MaybeUninit`), L8 (two citations), T1 (DIV-039 asserted), T4 (unequal-length test).

Recorded for later:

- **M2b:** `ct_diff` relies on `black_box`. `CRYPTO_memcmp` (as `audit/src/chain.rs`) would be constant-time by construction. Changing the C ABI's result to 0/1 would need a DIV entry; all three C callers test `== 0`.
- **L3:** the conf file is read whole; C read 512 bytes at a time and stopped at the first match. `/dev/zero` or a FIFO behaves differently.
- **L4:** 64-bit only. C's `unsigned long` wraps at 32 bits on ILP32; no 32-bit target in the tree.
- **L5:** `isspace` is always the C locale.
- **L6:** add `#![deny(unsafe_code)]` outside `ffi/`; the `strtoul` test helper is `unsafe` in `conf.rs`.
- **L7:** the raw-pointer `mem::alloc`/`free` are public, with no Rust caller yet.
- **T2:** fork during first use is tested (`fork_init`); concurrent first use from N threads is not.
- **T3:** an unreadable smaps is untested.
- **T5:** the heap scenarios assume no CAP_IPC_LOCK.
- **T6:** no differential fuzzing of the conf parser.

### Follow-ups for slice 2 (DRBG)

- The DRBG's buffers can use `mem::alloc`, or better a `sys::Block`-style owner. Any secret comparison uses `ct_diff` (equal lengths) or `CRYPTO_memcmp`.
- The DRBG's and the init latch's process-global state follow the same rule as the arena: `pthread_once` where C uses it, so fork behaves as in C.

## Slice 2: hardened DRBG

### What was replaced

`src/fhsm_drbg.c` (471 lines) is now `crypto/src/drbg.rs` (the logic), `crypto/src/ffi/entropy.rs` (OpenSSL's generator, the entropy pool, SHA2-384 conditioning, the clock) and the DRBG section of `crypto/src/ffi/c_abi.rs` (the four `include/fhsm_drbg.h` exports). `hybrid.mk` empties `fhsm_drbg.o`. `fhsm_rng_bytes` (`src/fhsm_crypto.c`, still C) and the audit key provisioning reach the Rust DRBG through those exports. The module state stays in C (`fhsm_state.c`, Phase 4): Rust calls `fhsm_state_get` and `fhsm_state_latch_error`.

### How equivalence was proved

Equivalence is dual-execution: the legacy C was run in the pinned image.

1. **Goldens from the C:** `tests-support/golden/gen_drbg.c` (run by `regen_crypto.sh`) links `fhsm_drbg.o` alone with `--wrap` seams. `RAND_bytes` becomes a fixed xorshift stream that can inject byte runs, APT patterns, repeated blocks and failures; `RAND_add` is counted; `time` is a scripted clock; `EVP_MD_fetch` can be made to fail the conditioner. It writes 127 rows over 25 scenarios, each in its own process: chunking, reseed by bytes and by time (inside one request too), lazy seeding and its failure, the RCT, APT and CRNGT edges, a generator failure mid-request, conditioner failures at init, at an explicit reseed and at a periodic one, and the ERROR state. Each output buffer is recorded as an FNV-1a sum (`sum=`); when a check cleansed it, what the generator produced is recorded too (`gen=`).
2. **Replay:** `crypto/tests/drbg_golden.rs` drives `Drbg` with a scripted source that mirrors the C seams byte for byte. All 127 rows pass; 19 of them are Rust-only rows for DIV-032, DIV-033, DIV-037, DIV-042 and DIV-044. Their expected sums are taken from the C rows (`gen=` for output C cleansed and Rust keeps, the zero-buffer sums for the reverse), not from the Rust code. Only `cond_fail_periodic_mid`'s `gen` has no C counterpart, and that one field is not compared.
3. **Unit tests:** APT 18 passes and 19 fails (DIV-032); the cutoff formula reproduces SP 800-90B Table 2 (W = 512, α = 2^-20: 13, 62, 177, 311) and 19 at α = 2^-40; CRNGT on every block and never under 16 bytes (DIV-037); `OsSource` seeds from getrandom (the C's `src=1`), each source fills only what is left, SHA2-384 against its test vector.
4. **Hybrid harness** (2026-11-02):
   - 106/106; `nm -D` (63 symbols) and NEEDED identical.
   - DRBG swap: the C object has no code; `fhsm_drbg_bytes` in the module is Rust's.
   - Every earlier swap is unchanged. Audit corpus 64 same / 4 explained; token files: only the known DER-length size variance (one to two files a run); TSan 0 races; secure-heap test and probe identical on both builds.
   - New step 4c runs `tests/probe_keygen_drbg`, which has no Makefile rule, on C and hybrid. The token is provisioned first with `tools/fhsm-token init` (PINs invented for the harness), because the probe opens a session before `C_InitToken`. Both builds draw 96 / 96 / 96 bytes for RSA-2048, RSA-4096 and P-256, the legacy probe's own recorded figures; the output is identical.
5. Workspace: 851 pass, five runs in a row. fmt and clippy `-D warnings` clean with and without `ffi`.

### Mapping: legacy → Rust

| Behaviour | Legacy | Rust |
|---|---|---|
| Cutoffs, limits | `fhsm_drbg.c:94-111` | `drbg.rs:14-26` |
| Module statics, `g_mtx` | `fhsm_drbg.c:116-131` | `drbg.rs:85` `Drbg`; `ffi/c_abi.rs:120` `DRBG` |
| Entropy sources, pool, SHA2-384, `RAND_add` | `fhsm_drbg.c:142-275` | `ffi/entropy.rs:26-57` `OsSource`, `:62-150` sources, `sha384` |
| Seed bookkeeping (time, counters) | `fhsm_drbg.c:271-274` | `drbg.rs:175` `seed` |
| RCT, APT | `fhsm_drbg.c:280-336` | `drbg.rs:194` `health` |
| CRNGT | `fhsm_drbg.c:338-351` | `drbg.rs:194` `health` (every block, DIV-037) |
| init, reseed, stats | `fhsm_drbg.c:356-370`, `:466-471` | `drbg.rs:124-140`; C ABI `ffi/c_abi.rs:141-175` |
| bytes: state, arguments, lazy seed, chunks, reseed, cleanse | `fhsm_drbg.c:372-464` | `drbg.rs:145` `bytes`, `:187` `reseed_due`; C ABI `ffi/c_abi.rs:153` |
| Return codes, latch reasons | throughout | `drbg.rs:65-82` `Error::rv`, `latch_reason` |

### Deliberate deviations

- **DIV-032 (APT C = 19, B ≥ C), DIV-033 (a failed periodic reseed latches ERROR, `CKR_FUNCTION_FAILED`, the request's output cleansed), DIV-036 (`CLOCK_BOOTTIME`), DIV-037 (every 16-byte block against the one before it):** DECIDED and done. DIV-037's `docs/FIPS_140_3.md:157` update waits for cutover (Q4).
- **DIV-040 (recorded):** `fhsm_drbg_bytes` zeroes the caller's buffer before filling it. A failed call leaves 0 where C left the old contents.
- **DIV-041:** `fhsm_drbg_bytes` checks the module state again once it holds the DRBG lock, so no output follows another thread's latch (review M1).
- **DIV-042:** a generator failure cleanses the request's output (golden `rand_fail_mid`).
- **DIV-043:** each entropy source has a share of the pool (256/128/120/8 bytes); in C getrandom filled it all. The goldens' scripted source still reports C's `src=1`; `OsSource`'s own test pins the new mask.
- **DIV-044:** a failed first seed inside a request latches ERROR, as a failed reseed does (golden `lazy_fail`).
- Kept as C, and pinned by a golden: `fhsm_drbg_reseed` works in ERROR (`error_state`).

### Not migrated

RDRAND off x86_64 (C also took it on i386); the hybrid builds x86_64 only. A `shortcut:` comment marks it in `ffi/entropy.rs`.

### Architecture review (Step 5)

No HIGH findings. Applied: M1 (DIV-041, user: "Fix: re-check under lock"), M3 (golden scenario `lazy_fail`), L4 (DIV-040), L7 (the `OsSource` test no longer assumes a full 512-byte read, which a signal can cut short).

Recorded for later:

- **M2:** no test catches the C ABI failing to call `fhsm_state_latch_error`; the goldens model the latch from `latch_reason`. It needs a hybrid probe that injects a failure.
- **L5:** untested: CRNGT across a 64 KiB chunk boundary in one request (correct, since 65536 is a multiple of 16), an APT window spanning two requests, and the `CLOCK_BOOTTIME` choice itself.
- **L6:** `libc::getrandom` needs glibc 2.25 or later; C used `syscall(SYS_getrandom)`.
- **Nit:** `Error::Halted` is produced only by the C ABI and the replay.

### Follow-ups for slice 3 (crypto core)

- `fhsm_rng_bytes` and `fhsm_rng_reseed` (`src/fhsm_crypto.c:326-345`) move with slice 3 and call `drbg` directly.
- The probe's equal draws (RSA-2048 = RSA-4096 = P-256) show key generation uses OpenSSL's RAND, not this DRBG (`tests/probe_keygen_drbg.c`). Slice 3 owns `EVP_PKEY_Q_keygen(NULL, ...)`; closing that gap would change the probe's numbers and needs a DIV.

## Slice 3: crypto core

### What was replaced

`src/fhsm_crypto.c` (608 lines, 13 exports) is now:

- `crypto/src/lifecycle.rs`: init and finalize as pure logic over a `Platform`.
- `crypto/src/ffi/prim.rs`: digests, HMAC, AES-GCM and PBKDF2 over OpenSSL, with C's explicit fetches and C's argument checks in C's order.
- The crypto core section of `crypto/src/ffi/c_abi.rs`: the 13 exports, the real `Platform`, and the module's one `Core`.

`hybrid.mk` empties `fhsm_crypto.o` and builds the staticlib with `dev-bypass` (DIV-034).

Still C, called over FFI:
- Until slice 4: the integrity check (`fhsm_integrity_verify`) and the KATs (`fhsm_kat_run_all`).
- Until Phase 4: the module state.

`fhsm_rng_bytes` is `fhsm_drbg_bytes`. The DRBG's SHA2-384 conditioner now uses `prim::digest`.

The token crate's seam (`token/src/ffi/cprim.rs`) still declares the `fhsm_*` primitives as externs. In the hybrid those symbols now resolve to the Rust exports in the same staticlib, so the token reaches Rust crypto without a code change. Collapsing `cprim.rs` and `libcrypto.rs` onto `pqhsm_crypto::prim` is a follow-up (see below).

### How equivalence was proved

Equivalence is dual-execution: the legacy C was run in the pinned image.

1. **Goldens from the C.** `tests-support/golden/gen_core.c` (run by `regen_crypto.sh`) links `fhsm_crypto.o` with these seams:
   - The integrity check, the KATs, the DRBG and the module state are stubbed.
   - `--wrap` seams cover `OSSL_PROVIDER_load`/`unload`, `EVP_default_properties_enable_fips`, `RAND_status` and `RAND_add`. They record every call and fail on demand.

   It writes 162 rows over 19 scenarios, each in its own process, with each scenario's stderr kept:
   - Every branch of the init: the integrity, FIPS, base, property, DRBG and KAT failures; the dev mode with the default provider loaded or failing; the KAT bypass with and without the integrity bypass; finalize and re-init.
   - The RNG wrappers.
   - Every primitive, for each hash id 0 to 13. This includes NULL and short buffers, every GCM tamper (tag, AAD, ciphertext), the HMAC length query with a NULL `mac`, PBKDF2's iteration floor and length bounds, an 8-byte salt, and the ERROR state.
2. **Replay.** `crypto/tests/core_golden.rs` replays the rows in two ways:
   - The lifecycle scenarios run through `Core` on a platform scripted as the C seams are, comparing the call trace, the latch reason and stderr byte for byte.
   - The primitives run through the C ABI on OpenSSL's default provider.

   157 rows pass:
   - 2 are Rust-only, for DIV-035: init after finalize runs again.
   - Trace normalisation: C's `unload(NULL)` calls are dropped from its traces, because Rust holds no NULL handle to unload.
   - 5 RNG rows are not replayed. `fhsm_rng_bytes` is `fhsm_drbg_bytes`, whose own goldens are `drbg.tsv`, and a `RAND_status` failure cannot be injected into the real libcrypto.
3. **Unit tests.**
   - DIV-034: a build without `dev-bypass` ignores both variables, says so once, and latches ERROR on a failed KAT.
   - DIV-035: finalize forgets the result and the KAT records; after a fork child's `forget`, the self-tests run on the providers already loaded, with no second load.
   - In place: digest, HMAC, GCM encrypt and decrypt with one buffer as input and output give what two buffers give, and a refused call leaves the output untouched (review H1, L1).
4. **Fork test.** `crypto/tests/core_fork.rs` covers three cases:
   - A child forked while a parent thread holds the init runs its own init instead of hanging (slice 2 review M1's class of bug).
   - A child forked after the init runs the self-tests again (DIV-035).
   - A child forked while a parent thread holds the DRBG lock seeds the DRBG instead of hanging (slice 3 review M1).

   Mutation checks showed the tests detect the bugs: without the fork handler the first two cases fail; without the DRBG's reset the third does; with the output zeroed before the call, the in-place test does.
5. **Workspace:** 856 pass. fmt and clippy are clean with and without `ffi,dev-bypass`.
6. **Hybrid harness** (2026-11-02, after the review fixes):
   - 106/106; `nm -D` (63 symbols) and NEEDED identical.
   - Core swap: the C object defines only `fhsm_kat_results`, from `crypto/shim/kat_results.c`. The first run, before the shim, lost that export: it is the module's one non-PKCS#11 symbol, and `--exclude-libs,ALL` hides everything from the staticlib.
   - Every earlier swap is unchanged. Audit corpus 64 same / 4 explained; token files: only the known DER-length size variance; DIV-009's fork log intact on the hybrid; TSan 0 races.
   - New step 9, the FIPS provider (PHASE3_PLAN.md §4.3), installed offline from the cached `.deb`s. On both profiles the module is built and signed, `scripts/run_fips_tests.sh` passes with its 99 OK lines identical to `BASELINE.md` § FIPS (93/93 tests), and the signed KAT report (62/62), the operation probe (155 / 92 and 167 / 99) and the curve refusal are byte for byte the baseline's, timings aside. This is the first proof that the Rust provider loading gives the FIPS configuration C gave.
7. **Wycheproof** (PHASE3_PLAN.md §5.2), recorded at the start of slice 4 because it was missed here: the C baseline (`BASELINE.md` § Wycheproof, 0 violations over 10 adapters) and this slice's hybrid module print the same summary, every adapter's match, violation and skip counts equal. From slice 4 the harness runs it (step 10).

### Mapping: legacy → Rust

| Behaviour | Legacy | Rust |
|---|---|---|
| Init-once, cached result | `fhsm_crypto.c:53-54`, `:282-285` | `lifecycle.rs:69` `init`; lock `ffi/sys.rs:42` `ForkMutex`; `ffi/c_abi.rs:321` `CORE` |
| Integrity first, bypass | `fhsm_crypto.c:66-78` | `lifecycle.rs:118` `run`, `:97` `honoured` (DIV-034) |
| FIPS, base providers, FIPS default property, their failures and messages | `fhsm_crypto.c:94-185` | `lifecycle.rs:118` `run`, `:110` `fail` |
| Dev mode: default provider, the issue-#6 NOTE | `fhsm_crypto.c:186-227` | `lifecycle.rs:118` `run` |
| DRBG init, KATs, the KAT bypass | `fhsm_crypto.c:229-280` | `lifecycle.rs:118` `run`; `ffi/c_abi.rs:242` `OsPlatform` |
| Finalize | `fhsm_crypto.c:287-293` | `lifecycle.rs:80` `finalize` (DIV-035) |
| `fhsm_fips_mode`, `fhsm_kat_results` | `fhsm_crypto.c:295-306` | `ffi/c_abi.rs:394`, `:400` |
| `fhsm_rng_bytes`, `fhsm_rng_reseed` | `fhsm_crypto.c:325-344` | `ffi/c_abi.rs:412`, `:419` |
| Hash table, size, name | `fhsm_crypto.c:348-376` | `ffi/prim.rs:58` `HASHES`, `:82`, `:87` |
| AES-GCM encrypt, decrypt (tag mismatch cleanses the whole buffer) | `fhsm_crypto.c:378-475` | `ffi/prim.rs:201`, `:260`; C ABI `ffi/c_abi.rs:508`, `:543` |
| Hash, HMAC | `fhsm_crypto.c:477-548` | `ffi/prim.rs:121`, `:145`; C ABI `ffi/c_abi.rs:444`, `:473` |
| PBKDF2 | `fhsm_crypto.c:550-608` | `ffi/prim.rs:316` `check_pbkdf2`, `:328`; C ABI `ffi/c_abi.rs:585` |
| Return codes | `include/fhsm_common.h:150-214` | `lib.rs:14` `rv` |

### Deliberate deviations

- **DIV-034 (crypto core part):**
  - `FHSM_INTEGRITY_ALLOW_UNSIGNED` and `FHSM_KAT_ALLOW_FAIL` are honoured only by a `dev-bypass` build. A release build says once that it ignored them.
  - The hybrid builds with `dev-bypass`, so the harness shows no difference.
  - The integrity check's own bypass, and the release-build latch test, come with slice 4.
- **DIV-035:**
  - Finalize forgets the result, so the next init reloads the providers and re-runs the integrity check, the DRBG init and the KATs.
  - A fork child does the same at its first init, through the core's `pthread_atfork` child handler. The integrity check inside is still C's, cached per process until slice 4.
- **Output buffers (not a divergence on success):** OpenSSL writes into a buffer of the core's own, copied to the caller's on success and wiped either way. Callers pass one buffer for input and output (`C_Digest`, `C_Sign` over HMAC), which a Rust view of the output would alias (review H1). A call that fails leaves the caller's buffer as it was, where C could have left part of a result; GCM's tag mismatch still cleanses the whole buffer.
- **DIV-045 (recorded, mine):** a NULL pointer with a length, and HMAC's NULL `mac_len`, are `ARGUMENTS_BAD`. In C these crashed, failed inside OpenSSL, or, for a NULL GCM `ciphertext`, returned OK having treated the plaintext as AAD.
- **Kept as C:**
  - The HMAC length query with a NULL `mac`.
  - Failed inits are cached until finalize.
  - In dev mode, a DRBG or KAT failure leaves the default provider loaded until finalize.
  - `fhsm_kat_results` returns a pointer into module storage that is read without the lock.
- **Fork children (DIV-035, review M1, M2):** the DRBG's lock is reset in the child as the core's is, and a child forked by the thread holding either lock (fork+exec inside it) leaves that lock to the thread. The child's init uses the providers it inherited; it does not reload them.

### Representative behaviour, side by side

AES-GCM decrypt, `src/fhsm_crypto.c:425-473` against `crypto/src/ffi/c_abi.rs:560-602`:

```
delta --side-by-side <(sed -n 425,473p src/fhsm_crypto.c) <(sed -n 560,602p modernized/pqHSM/crypto/src/ffi/c_abi.rs)
```

- **Checks, same order:** ERROR state → `FUNCTION_FAILED`; key length not 16/24/32 → `KEY_SIZE_RANGE`; IV not 12 → `ARGUMENTS_BAD`; NULL `plaintext_len` or `tag` → `ARGUMENTS_BAD`; capacity under the ciphertext length → `ARGUMENTS_BAD`. Rust adds only DIV-045's NULL-with-length refusals, after these.
- **The cipher work:** C's `EVP_aes_*_gcm` getters, AAD update, ciphertext update, `SET_TAG`, final are in `prim::gcm_decrypt`, in the same calls.
- **Tag mismatch:** C zeroizes `*plaintext_len` bytes of the caller's buffer (§7.10.4) and returns `ENCRYPTED_DATA_INVALID`; Rust wipes its own buffer, then zeroes the same `cap` bytes of the caller's. The golden `prims` rows `gcm_dec:…:tag|aad|ct:8` (a 5-byte ciphertext, capacity 8) pin all 8 bytes zero.

### Architecture review (Step 5)

One HIGH, applied:

- **H1:** zeroing the caller's output before the call destroyed the input whenever one buffer was both, so an in-place `C_Digest` hashed zeros and returned OK, and the aliasing views were undefined behaviour. Now OpenSSL writes into a local buffer (see Deliberate deviations); test `in_place_buffers_give_what_separate_ones_do`.

Also applied:

- **M1:** a fork child's init could hang on the DRBG lock, which a parent thread held at the fork. The DRBG now uses the core's `ForkMutex` and the same child handler; third `core_fork` case.
- **M2:** a fork child's init loaded the providers again over the handles it inherited, leaking them. It now reuses them. DIV-035 says what a child does and does not re-run.
- **L1:** a refused call leaves the output untouched (follows from H1).
- **L2:** `ForkMutex` records its holder. A re-entrant call aborts with a message instead of deadlocking silently, and a child forked by the holder leaves the lock alone.
- **L3:** the DRBG exports latch ERROR after releasing the DRBG lock, since a latch reaches the audit log, which can draw from the DRBG.
- **Nit:** a NULL KAT string prints "(null)", as C's printf did.

Recorded for later:

- `gen_core.c` has no seam for a failing fetch, so the MECHANISM_INVALID and HOST_MEMORY paths are replayed only by the unit tests, not against C goldens, and the primitives only on the default provider (the FIPS step in the harness runs them on the FIPS provider through the module).
- Nits not applied: `prim` repeats checks the ABI layer has made; the `(|| {...})()` closures could be named helpers.

### Not migrated

Nothing in `fhsm_crypto.c`. The comment block at `:307-321` describes a CRNGT that now lives in the DRBG (slice 2).

### Follow-ups

- **Token seam:** collapse `token/src/ffi/cprim.rs` and `token/src/ffi/libcrypto.rs` (about 120 lines, which duplicate PBKDF2 and GCM with different error mapping) onto `pqhsm_crypto::prim`. The ERROR-state check this needs in Rust arrives with the module state in Phase 4.
- **Slice 4:**
  - The integrity check and the KATs move to Rust behind `Platform::integrity` and `Platform::kats`.
  - DIV-034's release-build test.
  - Integrity re-runs after finalize, which makes DIV-035 complete.
- **Phase 4:** key generation uses `EVP_PKEY_Q_keygen(NULL, ...)` in `fhsm_pkcs11.c:6646-6657`, so it draws from OpenSSL's RAND rather than the DRBG (slice 2's probe). This was listed as slice 3 work, but the code is in `fhsm_pkcs11.c`.

## Slice 4: self-tests

### What was replaced

3,055 legacy lines in four files are now the `pqhsm-selftest` crate:

- `src/fhsm_integrity.c` (425 lines) → `selftest/src/integrity.rs` (the check over a file's bytes: the `.fhsm_digest` section, the digest, the bypass and messages) and the integrity section of `selftest/src/ffi/c_abi.rs` (finding the module through `dl_iterate_phdr`, C's statics, the five exports). The 48-byte digest array stays a C definition, `selftest/shim/integrity_digest.c`, because `scripts/sign_module.sh` patches it in the built file.
- `kat/fhsm_kat_vectors.c` (379) → `selftest/src/kat/mod.rs` (`run_all`: the smoke KATs through the crypto core's primitives, the CAVP file, the DRBG stuck check), `selftest/src/kat/cavp.rs` (the `.rsp` reader, as glibc's `fgets`, `atoi` and `%2x` read it) and `selftest/src/kat/vectors.rs` (every vector table, generated byte for byte from the C arrays).
- `kat/cavp_extended.c` (1,997) → `selftest/src/ffi/evp.rs`: the 47 extended KATs over OpenSSL, in C's order with C's names.
- `src/fhsm_pairwise.c` (254) → `selftest/src/ffi/pairwise.rs` and `fhsm_pairwise_check` in `c_abi.rs`.

The crypto core's init now calls `pqhsm_integrity_run` (re-runs each init, DIV-035) and the Rust `fhsm_kat_run_all`. `hybrid.mk` empties `fhsm_integrity.o`, both `kat/*.o` and `fhsm_pairwise.o`. `C_GenerateKeyPair` (`fhsm_pkcs11.c:6769`, Phase 4) calls the Rust pair-wise check through the unchanged C ABI.

### How equivalence was proved

Dual execution: the legacy C was run in the pinned image (`tests-support/golden/regen_selftest.sh`).

1. **Integrity.** `make_integrity_elf.py` lays out ELF64 files, each breaking one bound the C checks; `gen_integrity.c` runs the legacy check on each in its own process (`--wrap` seams on `dl_iterate_phdr` and `EVP_MD_fetch`). `tests/integrity_golden.rs` replays the 76 rows and each scenario's stderr byte for byte through `integrity::verify`; `tests/integrity_abi.rs` runs the C ABI, including DIV-034's latch.
2. **KAT vectors.** `gen_kat vectors` dumps every C array (85 rows); `kat_golden.rs` checks each Rust table against it byte for byte, the repeated rows included.
3. **KAT runs.** `gen_kat runs` links the legacy KAT sources with recording stubs of the crypto primitives and plays 131 scenarios: each primitive failing, returning a flipped byte, accepting a bad tag or a fixed value at each call, every CAVP file shape (`make_kat_rsp.py`, 20 files: the installed path, empty, CRLF, no final newline, lines split past 2,047 bytes, signed, spaced and `0x` hex, odd and negative `Len`, records out of order, repeated or incomplete, more vectors than the report holds), the report full at every size, concurrent runs and the NULL arguments (2,146 rows). `kat_golden.rs` replays each through a fake with the same faults and compares the report and the whole call trace, every argument and capacity. DIV-046 changes nine scenarios' return code and nothing else; DIV-047 adds one Rust-only case.
4. **Pair-wise.** `gen_pairwise.c` runs the legacy check on 15 key types, each under ten family selectors (−1 to 8), its mismatched pair (another key's public half through `EVP_PKEY_fromdata`) under the same ten, and the NULL key: 247 rows, replayed by `tests/pairwise_golden.rs`.
5. **Mutation checks** (on a copy, against the goldens):
   - CAVP reader: every mutant killed. Two branches that could not be killed were equivalent to C (a header-line skip, a `0x` prefix) and were deleted; a duplicated line bound became one bound and a unit test.
   - Pair-wise: killed for the dispatch, EdDSA, the ECM recompute and the KEM compare. The KEM compare was first missed, so the mismatched pairs were extended to every family (a mismatched EC key reaches it through OpenSSL's DHKEM). Survivors: `== 1` against `> 0` for the verify calls (OpenSSL returns 1 or ≤ 0, equivalent), and RSA's plaintext compare, which a mismatched key never reaches because PKCS#1 v1.5 decryption fails first.
   - KATs: the PSS salt length survives on both sides (OpenSSL verifies with the length it was given).
6. **Workspace:** 869 pass; fmt and clippy clean, with and without `ffi`.
7. **Hybrid harness** (2026-11-03, after the review fixes):
   - 106/106; `nm -D` (63 symbols) and NEEDED identical.
   - New swap checks: the integrity object defines only `fhsm_module_integrity_digest`; both KAT objects and the pair-wise object define nothing, and the module's `fhsm_pairwise_check` is Rust's. Every earlier swap is unchanged.
   - `make test-integrity` output the same as C's (its filter was fixed: it had kept the compiler's command lines).
   - FIPS, both profiles: `run_fips_tests.sh` 99 OK lines identical, and the signed module's 62-KAT report, the operation probe and the curve refusal byte for byte the baseline's, timings aside. This is the first run with the Rust KATs on the FIPS provider.
   - Wycheproof: 0 violations, hybrid equal to C. TSan 0 races; audit corpus 64 same / 4 explained; token files: only the known DER-length size variance (`slot0.tok`, 2 bytes).

### Mapping: legacy → Rust

| Behaviour | Legacy | Rust |
|---|---|---|
| Find the module's own file | `fhsm_integrity.c:104-222` | `ffi/c_abi.rs:75` `locate` |
| Section lookup, bounds, digest, compare, bypass, messages | `fhsm_integrity.c:223-378` | `integrity.rs:50` `find_section`, `:106` `verify`, `:143` `check` |
| Once per process; the getters | `fhsm_integrity.c:379-425` | `ffi/c_abi.rs:150` `fhsm_integrity_verify`, `:163` `pqhsm_integrity_run` (DIV-035), `:172-183` |
| Smoke KATs, early returns | `fhsm_kat_vectors.c:161-284` | `kat/mod.rs:140` `run_all`, `:153` `smoke` |
| CAVP file | `fhsm_kat_vectors.c:286-349` | `kat/cavp.rs:23` `Reader`, `:118` `atoi`, `:140` `hex2`; DIV-047 |
| DRBG stuck check | `fhsm_kat_vectors.c:350-363` | `kat/mod.rs` `smoke` |
| Report, identifier pool | `fhsm_kat_vectors.c:151-158` | `ffi/c_abi.rs:336` `VIDS`, `:344` `report`, `:380` `fhsm_kat_run_all` |
| Extended KATs | `cavp_extended.c:1610-1997` | `ffi/evp.rs:158` `extended`; `ffi/c_abi.rs:417` |
| Pair-wise dispatch and checks | `fhsm_pairwise.c:65-254` | `ffi/pairwise.rs:47` `check`, `:71-207` |

### Deliberate deviations

- **DIV-034 (done):** the integrity bypass is honoured only by a `dev-bypass` build.
- **DIV-035 (done):** the integrity check re-runs with every init; `fhsm_integrity_verify` called on its own keeps C's cache.
- **DIV-046 (done):** a failed KAT record fails the init.
- **DIV-047 (done; decided Fix 2026-11-03, user: "Keep the fix"):** a CAVP `Len` past the 256-byte buffer, or negative, is a failed vector, where C read past its stack buffer.
- **Kept as C:** the CAVP identifiers live in a 64-slot pool rewritten by the next run; the extended set generates its RSA and PQ keys before checking for room; a missing CAVP file is no failure; `fhsm_kat_cavp_extended` advances the caller's cursor only on OK.

### Architecture review (Step 5)

No HIGH. Applied:

- **M1:** the CAVP identifier pool's lock had no fork-child reset, so a child forked while a parent thread was writing the report would hang at its own init's KATs (DIV-035), the class of slice 3's M1. The child handler now resets it, and the report registers the handler.
- **M2:** the integrity messages went through `eprint!`, which panics (an abort, inside `C_Initialize`) if stderr cannot be written. Now a write whose error is ignored, as the audit crate does.
- **M3:** nothing showed an extended KAT could fail; the C goldens cannot inject faults into direct OpenSSL calls. Unit tests in `ffi/evp.rs` now refuse a flipped expected value for every comparison and a key of the wrong type for every round trip.
- **L1:** the harness checks the pair-wise swap.
- **L3:** a re-run whose `locate` failed read the previous run's path; now it has no path, as C's first run would.
- **N3:** a NULL program-header pointer gives an empty table instead of an undefined slice.

Recorded for later:

- **M1's test:** there is no fork test for the pool's reset; holding that lock from a thread at the fork needs a seam the crate does not have. The fix is the slice 3 pattern line for line.
- **L2:** a signed module loaded with `dlopen` and checked without the bypass runs only in the FIPS step, skipped when the `.deb`s are absent. A default-harness step (sign a copy, expect OK, flip a byte, expect INTEGRITY_FAILED, compare with C) would cover it.
- **N1:** the getters return pointers into storage a DIV-035 re-run rewrites; C wrote it once per process. The strings stay NUL-terminated.
- **N2:** checked: the workspace run includes `integrity_abi` and `kat_abi` through feature unification; `cargo test -p pqhsm-selftest` alone skips them.

### Not migrated

Nothing. The comment at `cavp_extended.c:37` saying a mismatch latches ERROR was false in C; DIV-046 makes it true.

### Follow-ups

- The token crate's crypto seam consolidation (slice 3 follow-up) is still open.
- **Slice 5 (PKI):** Wycheproof is re-run after it, as the plan says.

## Slice 5: PKI encoders

### What was replaced

`src/fhsm_composite.c` (2,917 lines) is now in the `pqhsm-pki` crate, ported in four parts (5a-5d) and swapped in once at the end:

- **5a** (`:1-481`, composite ML-DSA-65 + Ed25519 parameters, M', keys, sign, verify): `pki/src/composite.rs` (blob layout, pure) and `pki/src/ffi/composite.rs` (OpenSSL).
- **5b** (`:482-1450`, raw and SPKI key forms, PKCS#10, self-signed roots, issuance): `pki/src/ffi/x509.rs` `csr`, `selfsigned`, `issue`. The extension values (SAN, CRL distribution points, key identifiers) are DER-encoded in safe Rust in `pki/src/x509.rs`. OpenSSL still assembles names, validity and the SPKI slot.
- **5c** (`:1451-2128`, CRL, OCSP; and `fhsm_pki_algid`, `:2678`): `x509.rs` `crl_tbs`, `ocsp_single`, `ocsp_tbs` and `ffi/x509.rs` `crl`, `ocsp`. The OCSP responder (`pki/src/revocation.rs`, Phase 2) now calls the Rust encoder; its two C-encoder test doubles are gone.
- **5d** (`:2129-2917`, ECDSA raw-to-DER, CMS encode and verify): `x509.rs` `ecdsa_sig`, `cms_signerinfo`, `cms_wrap`, `cms_signed_attrs`, and the DER reader `tlv_at` / `cms_signed_attrs_of`; `ffi/x509.rs` `cms`, `cms_digest`, `composite_cms_verify`, `pki_cms_verify`.

All 38 symbols the C object defined are exported from `pki/src/ffi/c_abi.rs` with C's signatures. `hybrid.mk` empties `fhsm_composite.o`, so the module, the five PKI tools and the `test_pkiops*` links take the staticlib's code.

### How equivalence was proved

Dual execution: the legacy C was run in the pinned image (`tests-support/golden/regen_composite.sh`).

1. **Goldens.** `gen_composite.c` (140 rows) and `gen_x509.c` (571 rows) drive every C entry point, including NULL and empty arguments, each `der_len` ceiling on both sides (a cap of 1 reports the size without a 16 MiB buffer), every signer kind and every buffer size boundary. A deterministic stand-in signer and a `time()` defined in both the generator and the test pin every byte. `composite_golden.rs` and `x509_golden.rs` replay the rows in order. For CMS verification, the generator verifies 61 structures: 29 real signatures and their tampered copies, and 32 assembled by hand: wrong digest or signature, attributes out of order or missing, two signers, two certificates, PSS parameters, an unknown algorithm, a SignerIdentifier naming another certificate. Each structure and its digest are fixtures, so all three readers answer as C did on inputs C never produced itself.
2. **The OCSP responder:** `revocation_ffi.rs` replays all 56 non-synth answer rows through the Rust encoder (clock pinned, C's signatures handed back). Each response is C's bytes.
3. **Mutation checks** (on a copy, against the goldens): 5a 13 with 12 killed, 5b 25/24, 5c 31/30, 5d 39/38. The survivors: the digest-failure path (unreachable without fault injection); one equivalent mutant in 5b; the nextUpdate time failure (unreachable with an `int` days); and `fhsm_composite_cms`'s digest-length check, which repeats the one `fhsm_pki_cms` makes for SHA-512. Three 5d survivors of the first round (`tlv_at`'s four-octet limit, the last-element tag) were killed by unit tests in `x509.rs`.
4. **Fuzzing** (PHASE3_PLAN.md §4.6): `pki/fuzz/`, two targets (`pki/tests/README.md`). Before the review: 5 minutes each, 31.5 M and 1.39 M runs, no crash. With the review's selectors (M3) the SPKI selector found a 26-byte leak C shares (a tag-0 parameter, see Deliberate deviations); after its fix, 5 minutes each: 29.7 M and 1.52 M runs, no crash, no leak. There is no PEM parser in `src/fhsm_composite.c`, so the plan's "PEM" has nothing to fuzz.
5. **Workspace:** 873 pass; fmt and the three clippy runs clean.
6. **Hybrid harness** (2026-11-03):
   - 106/106; `nm -D` (63 symbols) and NEEDED identical.
   - The composite swap: `fhsm_composite.o` defines nothing, the module's `fhsm_composite_sign` and `fhsm-ca`'s `fhsm_pki_issue` are Rust's. Every earlier swap is unchanged.
   - New PKI step (§4.3, `tests-support/hybrid/pki_artifacts.c`): a root, a request, a leaf, a CRL, an OCSP response (and its BasicOCSPResponse) and a CMS for Ed25519, P-256 (RFC 6979 nonces) and RSA PKCS#1 v1.5 keys made in the container, through the C object and the staticlib. First run: 18 files, 0 differ; `openssl req -verify`, `verify`, `crl`, `ocsp` and `cms -verify` all OK on both. After the review fixes (M2): 21 files (the BasicOCSPResponses added), 0 differ; the tampered Ed25519 set is refused for every signed part, as expected.
   - Wycheproof re-run (the plan's "after slice 5"): 0 violations, hybrid equal to C. FIPS, both profiles: 99 OK lines, the KAT report, the probe and the curve refusal identical. TSan 0 races; audit corpus 64 same / 4 explained (the same four commands as slice 4; `test_cbc_pad_oracle`'s timing-dependent log was order-only in the second run, DIFF in the first); token files: only the known 2-byte DER-length variance.

### Mapping: legacy → Rust

| Behaviour | Legacy | Rust |
|---|---|---|
| Parameters, M', blob layout | `fhsm_composite.c:60-238` | `composite.rs:46` `params`, `:65` `layout`, `:83` `pack`; `c_abi.rs:744` `fhsm_composite_mprime*` |
| Keygen, split, sign, verify | `:239-522` | `ffi/composite.rs:144` `keygen`, `:158` `ph`, `:311` `verify_mprime`; `c_abi.rs:867`, `:926`, `:1047` |
| Raw and SPKI key forms | `:523-728`, `:1007-1102` | `ffi/x509.rs:521` `raw_pub`, `:544` `pub_from_raw`, `pub_from_slot`, `spki_into_slot`; `x509.rs:76` `composite_spki` |
| PKCS#10, self-signed | `:729-1006` | `ffi/x509.rs:436` `csr`, `:485` `selfsigned` |
| Issuance (PoP, profile, SAN, CRL DP, serial) | `:1105-1470` | `ffi/x509.rs:682` `issue`; `x509.rs:119` `san`, `:185` `crl_dp`, `:81` `ski`, `:86` `akid` |
| CRL | `:1471-1827` | `x509.rs:226` `crl_tbs`, `:258` `crl_extensions`; `ffi/x509.rs:881` `crl` |
| OCSP | `:1828-2150` | `x509.rs:284` `ocsp_single`, `:320` `ocsp_tbs`; `ffi/x509.rs:965` `ocsp` |
| `fhsm_pki_algid` | `:2678-2697` | `x509.rs:17` `pki_algid` |
| CMS SignerInfo, ContentInfo, signed attributes | `:2151-2531` | `x509.rs:403` `cms_signerinfo`, `:432` `cms_wrap`, `:457` `cms_signed_attrs`; `ffi/x509.rs:1049` `cms` |
| CMS readers | `:2532-2677`, `:2759-2917` | `x509.rs:469` `tlv_at`, `:497` `cms_signed_attrs_of`; `ffi/x509.rs:1151` `cms_digest`, `:1201` `composite_cms_verify`, `:1339` `pki_cms_verify` |
| ECDSA r ‖ s to DER | `:2698-2758` | `x509.rs:517` `ecdsa_sig`; `c_abi.rs:2242` |

### Representative behaviour, side by side

`fhsm_pki_ecdsa_raw_to_der` (`src/fhsm_composite.c:2698-2725`) against `ecdsa_sig` (`pki/src/x509.rs:515-529`): C builds two BIGNUMs and an `ECDSA_SIG` to have OpenSSL write two minimal INTEGERs; Rust strips leading zeros and prefixes one where the top bit is set. The argument checks and the out/out_len contract stay in `c_abi.rs:2242`, as C's.

```
fhsm_rv_t fhsm_pki_ecdsa_raw_to_der(const uint8_t *rs, ...)   |  pub fn ecdsa_sig(rs: &[u8]) -> Vec<u8> {
    BIGNUM *r = BN_bin2bn(rs, (int)h, NULL);                  |      let int = |b: &[u8]| {
    BIGNUM *s = BN_bin2bn(rs + h, (int)h, NULL);              |          let b = &b[b.iter().take_while(|&&x| x == 0).count()..];
    if (ECDSA_SIG_set0(sig, r, s) != 1) goto out;             |          match b.first() {
    int n = i2d_ECDSA_SIG(sig, NULL);                         |              None => tlv(0x02, &[&[0]]),
    if (*out_len < (size_t)n) { ... BUFFER_TOO_SMALL; }       |              Some(x) if x & 0x80 != 0 => tlv(0x02, &[&[0], b]),
    if (i2d_ECDSA_SIG(sig, &p) != n) goto out;                |              Some(_) => tlv(0x02, &[b]),
                                                              |      ...
                                                              |      tlv(0x30, &[&int(r), &int(s)])
```

### Deliberate deviations

- **DIV-048 (done; decided Fix 2026-11-03, user: "keep refusing a signer callback that reports a longer signature than its buffer"):** a signer callback that reports more signature than its room fails with FUNCTION_FAILED; C read past its 8 KiB buffer.
- **DIV-049 (done; review M1, reproduced on C; decided Fix 2026-11-03, user: "keep refusing BOOLEAN key parameters"):** a public key whose AlgorithmIdentifier parameters are a BOOLEAN is ARGUMENTS_BAD; C crashed copying it, also from an issued request's key after proof of possession.
- **Not observable:** C's `static` buffers in the CMS verifier and issuance (`pubblob`, `reqpub`) are locals, so concurrent calls no longer share them. A NULL signature AlgorithmIdentifier is checked before use where C would dereference it (unreachable from a parsed structure). OIDs are compared through 128-byte `OBJ_obj2txt` buffers where C used 64 in one place; every OID in play fits both. A key whose parameters have tag 0 (EOC) leaked their copy (C has the same code; its leak inferred, not measured), because `X509_ALGOR_set0` neither takes nor frees a type-0 parameter; Rust frees it (found by the fuzzer after review M3, 26 bytes per call; the output is unchanged).
- **Kept as C:** both CMS verifiers trust whichever certificate the file carries, and the composite path ignores the SignerIdentifier and the digestAlgorithm (golden rows `assembled/composite_names_other_cert`, `assembled/composite_digalg_sha1`; review H1, below). `fhsm_pki_cms` returns BUFFER_TOO_SMALL without updating `*out_len` when the SignerInfo alone exceeds 16,384 bytes (row `pki_cms:big_issuer`); a caller that grows its buffer to `*out_len` would loop.

### Architecture review (Step 5)

No memory-safety defect, leak or double free found; every return code and byte matched C apart from DIV-048. Applied:

- **H1** (a design property kept from C, not a port defect): "CMS verified" means "signed by the certificate inside the file". C's behaviour is pinned by two new golden rows so a change is deliberate. The fix (return the signer certificate or its fingerprint, print it in `fhsm-sign`, accept a pinned CA, check the SignerIdentifier on the composite path) is a Phase 5 decision; see Follow-ups.
- **M1:** DIV-049.
- **M2:** the harness's tampered OCSP response still verified: its last byte belongs to the embedded responder certificate, which `-VAfile` does not need. The OCSP tamper now flips a byte of producedAt, inside tbsResponseData; the tampered line is compared with the expected one and says UNEXPECTED otherwise; and `fhsm_pki_ocsp`'s own BasicOCSPResponse is written and compared, not only OpenSSL's re-encoding of it.
- **M3:** the fuzz targets could not reach the SPKI copy behind M1 (a mutated request fails proof of possession first). `der_inputs` now also fuzzes the signer's SPKI and AlgorithmIdentifier through `fhsm_pki_csr` and a raw composite public key, and asserts the verifiers answer only OK, SIGNATURE_INVALID or ARGUMENTS_BAD. The README's coverage claim is corrected.
- **M4 (part):** the SignerIdentifier and SHA-1 digestAlgorithm rows above.
- **L1:** `revocation::tlv` wrote a truncated three-octet length past 16 MiB; it now writes the four-octet form OpenSSL writes (reachable only through the Rust API; the C ABI refuses earlier).
- **L2:** `tagged` indexed an empty slice (a panic, so an abort, through the safe Rust API); it now refuses it.
- **L4:** DIV-048 said "stack buffer"; C's is `OPENSSL_malloc`'d.

Recorded for later:

- **M4 (rest):** no golden row for an embedded certificate with a non-composite OID but a 1,984-byte key under the composite verifier, nor for a third-party `openssl cms -sign` structure (three or more signed attributes) through `fhsm_pki_cms_verify`.
- **L3:** two RAII wrappers (`Own<T>` in `ffi/composite.rs`, an untyped `Own` in `ffi/x509.rs`) and two identical `refused()`; about 140 libcrypto prototypes declared as `*mut c_void` where `openssl-sys` has typed ones (each checked against the OpenSSL 3 headers, none wrong); `ffi::x509` calls the exported `c_abi::fhsm_composite_verify` and `fhsm_composite_ph_len` instead of a safe helper; the magic index `pki_algid(3)`.
- **M1's second half:** a composite key's parameters MUST be absent; `pub_from_slot` checks only the OID, as C does. Refusing present parameters refuses inputs C accepts.

### Not migrated

`fhsm_ocsp_answer`'s "no composite AlgorithmIdentifier" branch (slice 5c): unreachable, because `fhsm_pki_algid` never fails for the composite. Its ALGID_FAIL test is removed.

### Follow-ups

- **Phase 5:** CMS signer identity (H1): the verifier should report who signed and the tool print it or check it against a pinned certificate. A DIV and a user decision.
- **Phase 5:** DIV-021/069 clamping (the plan's slice 5 row) is still Phase 5.
- The harness has no gate: its summary is read, not asserted. Step 4e's tampered line now says UNEXPECTED when wrong, like the others say DIFF.
- Still open from earlier slices: the token crate's crypto seam consolidation; slice 4's L2 and N1.

## Phase 3 exit criteria: status

Closed 2026-11-03 (user: "Close Phase 3 (Recommended)"). Final hybrid run `p3x2`, after slice 5's commit (`2e1fedb`) and the two additions below.

| Brief exit criterion | Evidence | Status |
|---|---|---|
| KAT, CAVP and Wycheproof byte for byte, default mode and FIPS provider | The KAT goldens (slice 4) replay in default mode. The FIPS step's KAT report (62 vectors, CAVP and extended set included) is the same as `BASELINE.md` on both profiles. Wycheproof: hybrid = C = baseline in default mode, 0 violations. **New:** Wycheproof again on a C and a hybrid build of each profile, signed, with the provider active: hybrid = C on both, 0 violations. The runner needs `FHSM_EVIDENCE=1` for this; without it, it sets the integrity bypass itself, and the module never loads the provider (the first try, run `p3x1`, measured that by mistake). Without a bypass, init loads the provider and makes it the default for every fetch, or fails (`crypto/src/lifecycle.rs:128-161`, as C). The counts equal default mode's, as `docs/PQC_VEILLE.md` found for C | ✅ |
| Composite, X.509, CSR, CRL, OCSP: `make tests` and the `openssl` CLI | The 17 `test_composite_*`, `test_pki_classic` and `test_pkiops*` tests pass. PKI step: 21 DER files C = hybrid; the CLI verifies all 18 artifacts on both builds; the tampered set is refused | ✅ |
| DRBG health tests pass property tests at their cutoffs | **New:** four `proptest` properties in `crypto/src/drbg.rs`: the RCT fails exactly at a run of 6 wherever it sits; the APT fails exactly at the window's 19th occurrence and counts each 512-sample window afresh; the CRNGT fails exactly on a block equal to the one before. The cutoffs are written out, not the constants under test: a first version that read the constants missed both RCT mutants. 7 of 7 mutants killed (RCT 5 and 7, APT 18 and 20, the window doubled, the CRNGT off, the CRNGT not carried over) | ✅ |
| Self-test bypasses as Q11; integrity against the Rust module | Slice 4: DIV-034, DIV-035, DIV-046; integrity swap and FIPS step | ✅ |
| Secure heap mlocked and zeroed on free | Slice 1, harness step 4b | ✅ |
| Every P0 rule gated at Phase 3 | All 15 are covered. RULE-001, 002: core goldens, the token's vectors, DIV-011, DIV-045. RULE-006: core rows (999 iterations, output 0 and 257, the PRF codes); its PKCS#11 part is Phase 4. RULE-009: integrity goldens. RULE-010 to 013: DRBG goldens, the properties above, DIV-032/033/036/037/042 to 044. RULE-021, 022: x509 rows (days, serials, CRL numbers 0 to 6), byte for byte with the clock pinned; the `fhsm-ca` database parts are Phase 5. RULE-025: composite rows (M′ 127, signature lengths, ctx 256), DIV-048. RULE-069: DIV-049. RULE-073: DIV-041. RULE-074: KAT runs, DIV-034, DIV-046, DIV-047. RULE-076: lifecycle goldens, DIV-035 | ✅ |

Also in `p3x2`: 106/106, `nm -D` (63 symbols) and NEEDED identical, all swaps, TSan 0 races, corpus 64 same / 4 explained, FIPS identical on both profiles. Workspace 877 pass, 0 fail; fmt and clippy `-D warnings` clean in the three feature sets. Token files: 64 of 66 identical. The other two are the pair Phase 2 explained, whose size follows the DER length of freshly generated keys: `test_pkiops_envelope_rsa` at 5,741 bytes, inside the C-only range, and `test_pkiops_algs` at 51,962, one byte under the 51,963–51,966 that three C runs gave. Every field but the size is identical.

**Not done in Phase 3, and why:** the token crate's crypto seam still declares the `fhsm_*` primitives as externs. In the hybrid they resolve to the Rust exports, so the token already runs on Rust crypto. Collapsing the seam into the crate would bypass those exports' check of the module state, which is C until Phase 4. It moves with the state, in Phase 4.

# Phase 4: PKCS#11 API layer (PHASE4_PLAN.md, approved 2026-11-03)

## Slice 0: takeover of the function tables

### What was replaced

`src/fhsm_pkcs11.c:13050-13386`: the v2.40, v3.0 and v3.2 function tables and `C_GetFunctionList`, `C_GetInterfaceList`, `C_GetInterface`. New crate `pqhsm-p11` (`p11/src/ffi.rs`). The tables are constants; C filled them at run time under `pthread_once`. Every other slot still names the C entry point, which `fhsm_pkcs11.o` still exports.

`hybrid.mk` makes C's three table calls local in `fhsm_pkcs11.o` (`objcopy --localize-symbol`) and links `p11/shim/interface.c` into the same object with `ld -r`. The shim defines the three exports, because `--exclude-libs,ALL` hides every symbol from the staticlib; neither a version script nor `--export-dynamic-symbol` overrides that (checked with GNU ld 2.44).

### How equivalence was proved

- `tests-support/hybrid/p11_tables.c`, harness step 4f: every slot of the three tables by exported symbol name ("unexported" for the not-supported stub), the stub's return code, and the argument checks of the three calls: NULL outputs, interface names, versions 3.2, 3.0, 2.40, 3.1, 3.3 and 0.0, flags, a short buffer, and that a returned record is not rewritten by a later call. C: 292 lines, 84 not-supported slots (0x54), one stub address. Hybrid: identical (run `p4s0b`).
- Mutation: slots 50 and 51 swapped in the Rust table; the probe reports both lines in all three tables.
- `p4s0b`: 106/106, `nm -D` (63 symbols) and NEEDED identical, TSan 0 races in the four tests (`test_concurrency_store --tables` among them), Wycheproof 0 violations hybrid = C, all-mechanisms FIPS identical. Token, fork-log and corpus lines as in `p3x2`.
- **Open:** in the nist-approved-only FIPS run, `test_composite_cms` was filed under "opens the signed .so" instead of "signed copy" (`run_fips_tests.sh` decides by the binary's `.fhsm_digest` section), so the OK lines differ from the baseline; 99 OK and 93 of 93 against the provider either way. Two strict-profile builds of the same tree (parallel, and serial with `make integrity`) give the section in that binary and 28 embedded tests, as the baseline. Not reproduced; the rerun (`p4s0c`) was stopped by the system for low memory before it finished.
- Workspace: 877 pass, 0 fail; the three clippy sets clean.

### Deliberate deviations

The tables are read-only statics; C's were writable. No legacy test, tool or script writes to them (grep of `tests/`, `tools/`).

### Follow-ups

- The first commit of the shim (`294e3d6`) lacks prototypes, and the legacy `-Werror=missing-prototypes` breaks the build; fixed in the working tree (uncommitted).
- The FIPS classification line above.

## Slice 1: lifecycle, sessions and login (the pilot)

Split as slice 5 of Phase 3 was: 1a the session table, 1b the module state, 1c the API lock, then the entry points. Each support file's code moves to `pqhsm-core` (safe) with its C ABI in `pqhsm-p11/src/ffi/`, and `hybrid.mk` empties its object; the C callers in `fhsm_pkcs11.c` and the Rust crates' externs reach the same symbols.

### 1a: the session table (`src/fhsm_session.c`, 267 lines)

`core/src/session.rs`, generic over the token it names (a trait with `login`, `logout`, `role`); `p11/src/ffi/session.rs` instantiates it with the C token pointer and calls `fhsm_token_*`. The PIN passes through as C's pointer and length, so the token still decides what a NULL PIN means. The cap is fixed at 128: no build sets `-DFHSM_MAX_SESSIONS`.

- Golden: `tests-support/golden/gen_session.c` links the legacy file alone against a scripted stub token and records 274 calls, results and token calls (`core/tests/golden/session.tsv`, `regen_session.sh`). It covers handles 0, 128, 129 and `ULONG_MAX` on every call, the lowest-free reuse, the cap, the read-only refusal of an SO login, the last close logging the token out, the post-fork reset, and the two quirks below. Rust replays all 274.
- Mutation: 12 mutants, 12 killed. The first run let one survive (setting the entry's role on `USER_ALREADY_LOGGED_IN`), because the role is visible only once the token is detached; the generator gained that case.
- Quirks kept: an unattached session keeps its own role field, which `role` and `info` show; `logout` on it clears the field and still returns `USER_NOT_LOGGED_IN`.
- Unreachable difference: `fhsm_session_open` with a NULL out pointer returns `ARGUMENTS_BAD`; C wrote through it. `C_OpenSession`, its one caller, refuses NULL first.

### 1b: the module state (`src/fhsm_state.c`, 143 lines)

`core/src/state.rs` (the whitelist, the latch, the fork reset); `p11/src/ffi/state.rs` emits the transition events through `fhsm_audit_event` after the lock is released, as C did.

- Golden: `gen_state.c` links the legacy file alone against a recording `fhsm_audit_event`: every from/to pair of states 0-3 plus 4, 5 and -1, the fork reset from each state, and the latch with NULL (in a forked child, marked by `fork`/`join` rows), a 200-byte reason and an empty one. 186 rows with their events (`core/tests/golden/state.tsv`); Rust replays all.
- Mutation: 10 mutants, 9 killed. The survivor is equivalent: no whitelisted transition starts from ERROR, so the explicit latch check in `set` never changes a result. It stays, because it states the FIPS latch directly.
- Not carried over: `g_error_reason`, a copy of the latch reason that nothing reads.
- Harness `p4s1ab` (1a and 1b swapped): 106/106, `nm -D` (63 symbols) and NEEDED identical, p11 tables identical, TSan 0 races in the four tests, corpus 64 same / 4 explained, token and fork-log lines as in `p3x2`. Wycheproof and FIPS skipped: the `.deb` and vector caches of the earlier runs are gone, and re-fetching them needs the user (Phase 3 approved them "once").

### 1c: the API lock (`src/fhsm_apilock.c`, 178 lines)

`p11/src/ffi/apilock.rs`, all of it: the lock is taken in `fhsm_api_enter` and released in `fhsm_api_leave`, two C calls apart, which no `std` guard spans, so it stays a pthread rwlock (writer-preferring, `PTHREAD_RWLOCK_PREFER_WRITER_NONRECURSIVE_NP`, defined locally because the libc crate has it only for uClibc). Nothing safe is left for `pqhsm-core::apilock`, which the plan named. Kept from C: the per-thread mode (a nested call takes nothing), the drain at each EXCLUSIVE entry and at a SHARED exit that wins `trywrlock`, the fork-child reset (fresh lock and mutex; parked values zeroized, non-secure ones freed), newest-first release, and the leak when the parking list cannot grow.

- No new golden: `tests/test_apilock.c` already drives the API directly (mode nesting, parking, the drain on the last SHARED exit) and runs in `make tests` and under TSan, with `test_concurrency_store --destroy` for the use-after-free it exists to prevent.
- Harness `p4s1c` (1a, 1b and 1c swapped): as `p4s1ab`, with `test_apilock` passing plain and under TSan (0 races, as the other three). Token files: the Phase 2 pair only (`envrsa` 5,740 C / 5,741 Rust-written, `algs` 51,964 / 51,962; C alone gave 51,963 in `p4s1ab`), size only.
- Workspace: 879 pass, 0 fail (877 plus the two goldens), run as the harness does: root without `DAC_OVERRIDE`/`DAC_READ_SEARCH`, with `analysis/` mounted for the DIV-table tests. Clippy `-D warnings` clean for p11 and core in both feature sets and for the module.

### 1d: the entry points (`src/fhsm_pkcs11.c:393-1789`)

Fifteen `C_*` move: `C_Initialize`, `C_Finalize`, `C_GetInfo`, `C_GetSlotList`, `C_GetSlotInfo`, `C_GetTokenInfo`, `C_InitToken`, `C_OpenSession`, `C_CloseSession`, `C_CloseAllSessions`, `C_GetSessionInfo`, `C_Login`, `C_Logout`, `C_InitPIN`, `C_SetPIN`, with the slot registry and the fork and finalize teardowns. `p11/src/ffi/lifecycle.rs`, `slots.rs`, `login.rs`; the pure parts (field packing, the label and PIN rules, the session state) in `core/src/p11.rs`. Faithful port: every DIV of slice 1 comes after, each with its own test. `C_GetMechanismList`/`Info`, `C_WaitForSlotEvent`, `C_SeedRandom`, `C_GetFunctionStatus` and `C_CancelFunction` are not in the plan's slice 1 and stay C.

- **How the Rust reaches C's statics** (the decision 1c left open). The operation, find and OAEP tables stay C's until their slices. `p11/shim/pkcs11_tu.c` `#include`s the legacy `fhsm_pkcs11.c` unchanged and appends five accessors (`pqhsm_c_session_ops_reset`, `_has_active_op`, `_ctx_auth_grant`, and the two halves of the teardowns, in C's order), plus `pqhsm_c_audit_mandatory`, so `-DFHSM_AUDIT_MANDATORY=0` (`make audit-switch`) still reaches `C_Initialize`. `hybrid.mk` compiles that file in place of `fhsm_pkcs11.c` and localises C's fifteen with slice 0's three; `p11/shim/interface.c` exports Rust's under the same names (`--exclude-libs` hides the staticlib's). `-fvisibility=hidden` keeps the accessors out of `nm -D`. No legacy file changes, and no C outside the fifteen called them.
- **Kept from C:** the slot table built once per process at C's first-use points (C reset a flag its `pthread_once` never read again, so a deleted `.tok` stays "present"); a token loaded on first use and retried if it fails to load; the check order of every call, so each bad argument gets C's code; the `char[16]` cut of `pin_len` in the login event; `snprintf`'s 511-byte bound on the log and slot paths; every stderr message, word for word.
- **Golden:** `tests-support/hybrid/p11_lifecycle.c`, written against the C first, drives fifteen scenarios in forked children (each its own tokens dir), 244 rows of return codes and output bytes (outputs pre-filled with `0xAA`, so untouched bytes show; serials masked): every call before `C_Initialize` and after `C_Finalize`, slot lists and infos for slots 0-4, every `C_InitToken`, `C_InitPIN`, `C_SetPIN` argument refusal, the role and read-only rules, `CKU_CONTEXT_SPECIFIC` with and without an operation, operation state across a closed handle and a restart, lockout of both PINs, a forked child, and each `C_Initialize` refusal (audit off, `0`, an unusable dir, a group-readable key, an unparsable log, `/dev/null`). Harness step 4g runs it on C and hybrid and compares output and every scenario's audit log. The raw diff is three recorded divergences and nothing else, so the step suppresses exactly those: DIV-035 (the integrity NOTE again in a forked child and after a restart), the Phase 1 `[pqhsm]` key-message prefix, and DIV-009 (the fork scenario's child keeps its own log; step 5 checks it).
- **Mutation:** 23 mutants of the three Rust files, each built into the module and run through the driver with step 4g's suppressions; 22 killed. The first round left three alive and the driver gained rows for two: a `CKA_ALWAYS_AUTHENTICATE` EC key whose `C_Sign` refuses without `C_Login(CKU_CONTEXT_SPECIFIC)` and signs after it (the grant), and `C_DigestUpdate` on a handle just closed (the close's operation reset; `C_DigestUpdate` checks only the operation table). On the way: C stores the flag on private keys only, so `C_GenerateKey` and a secret `C_CreateObject` ignore it (slice 6 and 2's to judge). The survivor is equivalent at the API: finalize's release of the operation contexts, whose only effect beyond the reset every `C_OpenSession` does is freeing them, a leak a leak checker would see and the driver cannot.
- **Bugs found on the way, both mine:** a `\`-continued Rust string drops the next line's indentation, which would have cut the two spaces in C's messages (rewritten as `concat!`); the driver first masked `flags` instead of the serial.

### DIV-051: "not initialized" is enforced

- **Where:** `lifecycle::initialized()` (`p11/src/ffi/lifecycle.rs`): refused while the state is POWER_OFF or the caller is not the process that initialised (`INIT_PID`), which covers before `C_Initialize`, after `C_Finalize` and a forked child that has not re-initialised. Rust's fourteen check it after taking the API lock; `C_Finalize` checks `pReserved` first. The 44 entry points still in C get it from `p11/shim/interface.c`: `hybrid.mk` renames each `C_X` in the C object to `pqhsm_c_C_X` (`objcopy --redefine-sym`) and the shim's `C_X` calls `pqhsm_p11_gate()` and then it. The Rust function tables name the exported symbols, so they reach the wrappers too. The exported set is unchanged.
- **Shortcut, recorded:** in the wrappers the gate is read before the C takes its lock, so a call racing `C_Finalize` on another thread can pass it. PKCS#11 makes that race the application's; the check moves under the lock as each slice brings its entry points into Rust.
- **Test:** `tests-support/hybrid/p11_notinit.c`, harness step 4h: all 59 calls in each of the three states. C: 0 of 59 refused in each state (`C_OpenSession` and `C_Login` return CKR_OK after `C_Finalize`, the reproduced defect). Hybrid: 59 of 59.
- **Golden changes:** step 4g sets aside, and nothing more, scenario 0's calls before its first `C_Initialize` with that scenario's log, `C_Finalize(pReserved)`, and the forked child's call before its `C_Initialize`. Those rows were C's defect; step 4h checks what replaces them.
- **Two things the first harness run caught:** the renamed C symbols stayed in `nm -D` (C declares its entry points visible), so `hybrid.mk` makes them local after linking the shim; and TSan reported a race in `test_concurrency --cold` between the thread that built the slot paths and one reading them. The hand-over was synchronised, but by std's `OnceLock` and `Mutex`, which TSan cannot see because the Rust is not instrumented (slice 1d's run passed by timing). The registry now sits under a pthread mutex, as the rest of `ffi` does.
- **Harness `p4d51b`:** 106/106, `nm -D` (63 symbols) and NEEDED identical, p11 tables identical, step 4g identical less the recorded rows, step 4h C fails and hybrid passes, TSan 0 races in the four tests, corpus 64 same / 4 explained, token files the Phase 2 size pair only (`envrsa`, `algs`). Workspace 883 pass, 0 fail; clippy `-D warnings` clean.

### RULE-071, RULE-083, DIV-059

- **RULE-071:** a second `C_Initialize` in the process that initialised, while INITIALIZED, is 0x191. In ERROR it stays C's 0x6 (`fhsm_state_set` refuses ERROR to INITIALIZING); DIV-053 decides ERROR.
- **RULE-083:** `C_Login(CKU_USER)` maps the token's 0x101 to 0x102 when the token's user PIN was never set. Done where `C_Login` returns, not in the token crate, so `fhsm_token_login`'s Phase 2 contract and goldens stay as they are; the LOGIN_FAIL event records 0x102.
- **DIV-059:** `new_pin_len_ok` (8..64) for every PIN being set: `C_InitToken` (fresh and re-init), `C_InitPIN`, `C_SetPIN`'s new one; `ulMinPinLen` 8. `pin_len_ok` (C's 4..64) stays for a PIN checked against the token.
- **Tests:** `tests-support/hybrid/p11_divs.c`, one function per DIV, each in its own child and tokens dir; harness step 4h. On C: RULE-071 0x6, RULE-083 0x101, DIV-059 five checks off (0xA0 for a fresh 7-byte SO PIN, InitPIN accepting 7, `ulMinPinLen` 4, ...). Hybrid: all pass.
- **Step 4g from here:** `p11_lifecycle_expect.py` turns C's output into what Rust must print, one table row per changed call (DIV, label, rv) plus `ulMinPinLen` in every `tokinfo` row, and both sides get DIV-035's and the key prefix's normalisation. It replaces the awk filter, so each later DIV adds its rows there.
- **Audit in step 4g:** scenarios 1 and 2 leave the exact log comparison (with 0 and 5): a short new PIN is now refused before the token layer, so C's TOKEN_INIT or SET_PIN event for it is not written and every later sequence number moves, and the 0x102 login is logged as such. Rewriting C's records to match would be guesswork about which record came from which call; the rows of those scenarios still compare, and the remaining ten scenarios' logs must match exactly.
- **Intended test change:** `test_input_validation`'s `ulMinPinLen != 4` is patched to 8 in the harness's copy (the plan's §4.2); the original is the C's.
- **Harness `p4s1e2`:** 106/106, `nm -D` and NEEDED identical, step 4g identical after the recorded rows (logs: ten scenarios exact), step 4h: every DIV test fails on C and passes on the hybrid, TSan 0 races, corpus 64 same / 4 explained, token files the Phase 2 size pair only. Workspace 883 pass; clippy clean.

### DIV-055: `C_CloseAllSessions` per slot

- Slots 0-3 accepted, past 3 0x3; each session whose slot (`Table::info`) is the one given goes through the same `close_session` as `C_CloseSession`, so its operations, session objects and the last-session logout of that slot's token follow C's per-session path. As in C, only sessions with a token attached are visited.
- **Test:** `p11_divs.c` DIV-055: SO sessions on slots 0 and 1, `closeall 4` 0x3, `closeall 1` closes slot 1's session only and slot 0's stays logged in as SO, then `closeall 0`. C: `closeall 1` is 0x3 and the session survives.
- **Golden:** step 4g's `closeall 1` row is 0 and the slot-1 session after it is gone (0xB3, output untouched); `p11_lifecycle_expect.py` gained an optional printed-output column for that row.

- **Harness `p4d55`:** as `p4s1e2`, with DIV-055 failing on C and passing on the hybrid; token files the Phase 2 size variance only.

### RULE-084: the PIN warning flags

- `C_GetTokenInfo` sets `CKF_USER_PIN_COUNT_LOW`/`CKF_SO_PIN_COUNT_LOW` while 1 <= failures < 5 and `*_FINAL_TRY` at 4, from `fhsm_token_failed_count` (`core::p11::pin_warning`, unit-tested). Locked (5) shows `*_PIN_LOCKED` only, as before.
- The dead mapping goes: the token never returns `FHSM_RV_PIN_THROTTLED` (a throttled login waits and then answers), so `login_event`'s arm for it and `EV_LOGIN_THROTTLED` are removed. `audit-verify` keeps the name, to read old logs.
- **Test:** `p11_divs.c` RULE-084: the user flags after 0-5 wrong logins (0, LOW, LOW, LOW, LOW|FINAL, LOCKED), the SO's after 1 and 4, cleared by a good SO login. C: no warning bit ever.
- **Golden:** five `tokinfo` rows of step 4g gain the bits, recorded in `p11_lifecycle_expect.py`'s `FLAGS` table.

### DIV-054: `C_SetPIN` works

- **Token:** a new `Token::change_pin(role, old, new)`: the role must be the one logged in with its DEK live (else 0x101), the old PIN goes through `verify_pin` (the counter, throttle and lock a login applies, without logging in again), then the shared `rewrap` wraps the live DEK under the new PIN with a fresh salt and nonce, audits SET_PIN, and writes through the locked transaction. `set_pin` keeps C's log-in-first behaviour: the token's Phase 2 golden (`set_pin_logged_out_rule082`) pins it, and only the token's own callers use it. ABI: `pqhsm_token_change_pin`, PINs by length (PKCS#11 does not terminate them).
- **`C_SetPIN`:** the handle, then a login (0x101), then a read-write session (0xB5, PKCS#11's `CKR_SESSION_READ_ONLY`), then `change_pin` for the session's role. The new PIN's length is DIV-059's.
- **Audit:** one SET_PIN event a call. A success is the token's (role, OK; session -1, since the token does not know it), written before the file so a failed audit suppresses the change (DIV-001); a refusal from the token (0xA0, 0xA4, ...) is `C_SetPIN`'s, with the session. Argument and session refusals write none, as before.
- **Tests:** `token_props.rs` `change_pin_rewraps_for_the_logged_in_role`; `p11_divs.c` DIV-054: nobody logged in 0x101, SO change then old refused and new accepted, a wrong old user PIN counted (COUNT_LOW), a read-only session 0xB5, user change with the session still logged in, and the new PIN after `C_Finalize` and a fresh `C_Initialize` (it is on disk). C: every change 0x100.
- **Golden:** three step 4g rows recorded (`setpin so` 0, `setpin so wrong old` 0xA0, `setpin user` on a read-only session 0xB5).

- **Harness `p4d54`:** as `p4r84`, with DIV-054 failing on C and passing on the hybrid. Workspace 885 pass, 0 fail; clippy clean (workspace default, token `ffi` and `tool`, p11 `ffi`).

### DIV-053: what ERROR refuses

- `pqhsm_p11_gate(status)`: after DIV-051's check, ERROR refuses with C's 0x6 unless `status`. The shim's `GATE` passes 0 and `STATUS` 1 (`C_GetMechanismList`, `C_GetMechanismInfo`); Rust's fifteen already refused, the four status calls among them excepted, and `C_Finalize` runs. An operation under way refuses at its next call because its next call is gated.
- **Test:** `p11_notinit.c` DIV-053. ERROR is latched from outside: a digest started, then `RLIMIT_FSIZE` at the open log's size and an audited call, whose failed write latches "audit write failed". Then the digest's update and final and every entry point: 0x6 for all but the six status calls the driver exercises and `C_Finalize`. C: 29 calls run on, among them the digest (0x0), `C_FindObjects*` and the key-use Inits (0x70, they reach the mechanism check).
- **DIV-052** moves to slice 6 whole (`PHASE4_PLAN.md` revised): its one call site is the pairwise check in `C_GenerateKeyPair`, and only fault injection there reaches it.
- **Harness `p4d5350`** (with DIV-050): tests 106/106, `nm -D` and NEEDED identical, 4g identical less recorded DIVs, every step 4h test fails on C and passes on the hybrid, TSan 0 races. Workspace 886 pass, 0 fail.

### DIV-050, the logout half: logout drops the private objects

- **Token:** `Token::logout` drops the private token objects, the classes RULE-055 hides (`store::is_private_class`: secret and private keys; C derives CKA_PRIVATE from the class), keeps every other token object and the session objects, and marks the store unloaded with what is left visible. (First cut used the file's public view, which also dropped data objects and sensitive public keys; the slice 2 golden caught it, 2026-11-05.) Each dropped object goes from the store; its value's `Buf` is zeroised when its last reader lets go. Every logout goes through it: `C_Logout`, the last session closing, and re-init. The next login reloads the file, as a first login does, and puts the kept session objects back, with `next_handle` past their handles so none is reused (also on the DIV-010 and DIV-024 refusals, which fall back to the public view).
- **Recorded:** the token goldens `logout_keeps_objects_rule086` steps 5-7 (the AES key is 0x60, `find` returns the three public-class objects) and `session_objects_rule090` step 19 (the user's secret token key is gone, the public session key stays). RULE-086's "logout keeps objects" is superseded for the private ones.
- **Test:** `p11_divs.c` DIV-050, SEC-001's reproduction: an AES token key works logged in; after `C_Logout`, `C_EncryptInit` is 0x60 and `C_FindObjects` does not return it; after a new login it works again. C: 0x0 after logout, and the operation left active gives 0x90 later. The key-use refusals, and an operation continued past the logout, are left to the slices that own those entry points.
- **Harness `p4d5350`:** as for DIV-053 above, with DIV-050 failing on C and passing on the hybrid; no other diff, as expected.

### Slice 1 review (architecture-critic, 2026-11-05)

Range `e956620..7ac859e`. Two HIGH, four MEDIUM, five LOW; each checked against the code.

| # | Finding | Done |
|---|---|---|
| H1 | DIV-001 not applied at the audit sites slice 1 moved | Fixed: `audit` returns its result, `audited` maps it; see DIVERGENCES § DIV-001 in Phase 4. Test `p11_divs.c` DIV-001. One legacy assertion changes (a stream audit target: `C_Initialize` 0x30), recorded (user: "Record it (Recommended)"). |
| H2 | `C_Logout` SHARED, so the objects DIV-050 drops wait for the shared readers before they are zeroised | Fixed: `C_Logout` takes the lock EXCLUSIVE. |
| M1 | Private session objects survive logout, still usable by the C key-use paths | As DIV-050's Target; stated in its status. The key-use slices close it. |
| M2 | In ERROR nobody can log out or close a session, so the keys stay loaded until `C_Finalize` | Decided (user: "Allow the three (Recommended)"): the three run in ERROR; DIV-053 amended, `p11_notinit.c` checks they are not refused. |
| M3 | No atfork reset for the registry, session-table and state mutexes; a fork while another thread holds one deadlocks the child's `C_Initialize` | Follow-up, as C (`g_slots_mu`, `g_sess_mu`). For the slice that makes the module `pqhsm-p11`'s cdylib. |
| M4 | RULE-035: a read-only session can open during an SO login's PIN check | Fixed: `Table::login` checks again after a successful SO login, and logs out with 0xB7. |
| L1 | `change_pin` checks the role and rewraps under separate locks | Fixed: `rewrap` checks again. |
| L2 | PIN copies zeroised by hand on every path | Fixed: `PinBuf` zeroises on drop. |
| L3 | The slot registry's pthread mutex while the session table uses std | Kept: the registry is the one the C still calls; noted for the cdylib slice. |
| L4 | `p11_notinit.c` accepts any 0x6 in ERROR; DIV-050's find check does not separate C from Rust | Noted: the 0x6 is the decided code; DIV-050's distinguishing check is the 0x60. |
| L5 | `Table::with` asks the token for its role under the session-table mutex | Slice 2's object calls copy the token handle out first. |


### Slice 2a: find, size and destroy in Rust

- `p11/src/ffi/objects.rs`: `C_FindObjectsInit`, `C_FindObjects`, `C_FindObjectsFinal`, `C_GetObjectSize`, `C_DestroyObject`, in C's check order over the token's C ABI, as C called it. Each applies DIV-051's and DIV-053's gate itself, as the shim's wrapper did. `hybrid.mk` moves the five from the gated list to the Rust-owned one; `p11/shim/interface.c` forwards them.
- **Find state:** C's `g_finds` becomes `objects::FINDS`, reset where C reset it (finalize, after a fork). Kept as C: a find is set active even when the token's search fails (that rv is returned); the result is clamped to the store's 1,024; an object whose class lookup fails is not hidden; a CKA_ID over 32 bytes is no filter at all; the label is cut at 63 bytes.
- **Candidate defect, kept (wrong: C clears it, `:8987`; fixed after slice 8b-ii, below):** a session's find is not cleared when the session closes, so the next session on that handle inherits it (`C_FindObjectsInit` 0x90, or the old results). C's `fhsm_session_ops_reset` clears the operation tables, not `g_finds`.
- **Destroy:** as C, no visibility check yet. That is DIV-050's destroy part (0x82), the next commit, with its test.
- **Golden:** step 4i identical before and after the port (1,877 rows).

### DIV-050, the destroy part

- `C_DestroyObject` looks the object's class up first, and a secret or private key is 0x82 unless the token is logged in as the user: the SO could destroy the user's keys in C. The check comes before the read-only-session check, so a read-only session's 0xB5 does not tell a caller the key exists. An object whose lookup fails goes on to C's checks unchanged (its rv stays C's 0x60 until RULE-092's commit).
- **Golden fixed first:** the driver's three SO logins ran with a read-only session open, so they failed (0xB7) and the "so" rows tested nobody. Each now closes it first; with the fix, only the two rows it changes differ from C. Step 4i records the two rows the fix changes, by exact match.

### Slice 2b: get and set attribute in Rust

- `p11/src/ffi/attrs.rs`: `C_GetAttributeValue` (every arm of C's switch: the withheld CKA_VALUE and its 0x11, the nested templates filled in the caller's own buffers, the usage defaults by class, the CK_UNAVAILABLE_INFORMATION shapes) and `C_SetAttributeValue` (validate every row, then apply; the one-way SENSITIVE, EXTRACTABLE, COPYABLE and WRAP_WITH_TRUSTED rules; CKA_TRUSTED only by the SO). C's order of checks and of the three error codes is kept.
- **Still C, through `p11/shim/pkcs11_tu.c` (ported in slice 8b-ii, below):** the OpenSSL readbacks: `extract_pubkey_attr` (RSA and EC components), `extract_cert_attr` (subject, issuer, serial), `fhsm_pset_selector_of`, and the raw PQC public key the CKA_VALUE arm decoded inline (`pqhsm_c_pqc_raw_pub`, the same five lines). They move with the PKI side, by slice 5.
- **Kept as C in the port:** `C_SetAttributeValue` checks no visibility (`C_GetAttributeValue` and `C_GetObjectSize` do), so the SO may relabel the user's key or turn on its CKA_SENSITIVE. Decided 2026-11-05 as a new part of DIV-050 (user: "Fix, under DIV-050 (Recommended)"); the next commit.
- **Golden:** step 4i identical (all rows but the two DIV-050 records).

### DIV-050, the set-attribute part

- `C_SetAttributeValue` answers 0x82 for a secret or private key unless the token is logged in as the user, after the argument checks and before the read-only check, as `C_DestroyObject` does. Decided 2026-11-05 when the 2b port found it (user: "Fix, under DIV-050 (Recommended)").
- **Test:** `p11_divs.c` DIV-050, the SO's relabel, placed before the SO's destroy: on C the destroy succeeds, and a relabel after it would have answered 0x82 for a missing key and passed for the wrong reason. The first run showed exactly that.

### Slice 2c-i: the create-template parser in Rust

- `src/fhsm_create_attrs.c` becomes `pqhsm_core::template` (safe, no `unsafe`), exported under C's own `fhsm_parse_create_attrs` by `p11/src/ffi/create_attrs.rs`; `hybrid.mk` empties the C object. `C_CreateObject`, still C, calls the Rust parser through the same header.
- **Kept as C:** the paths, the order of checks, the partial fill before a failure, the pointers into the caller's template (identity kept, so a zero-length value keeps its pointer). One difference, unreachable from `C_CreateObject` (its `fhsm_check_template` refuses it first): a NULL value with a length counts as no bytes, where C read through it.
- **Proof:** harness step 4j, `tests-support/hybrid/create_attrs_diff.c`, built once with the C file and once with the staticlib, over the 273-file fuzz corpus and 200,000 seeded templates biased to the parser's types (all eight paths and all five rvs reached): every field and pointer offset identical. Plan §6.6's proptest properties are `fuzz_create_attrs.c`'s invariants (`parse_holds_c_s_invariants`, 4,096 cases); cargo-fuzz still waits on the network fetch.
- **Harness hygiene, again:** `run.sh` snapshots the tree, but the container runs `tests-support/hybrid/inner.sh` from the live repo, and sh reads a script as it goes; adding step 4j during run p4d50s cut it off ("Syntax error: "done" unexpected"). The set-attribute part was rerun alone from a git worktree (HEAD plus that change), which also keeps each commit's tested state exact. No edits to `inner.sh` while a run is going.

### Slice 2d: copy in Rust

- `C_CopyObject` is `p11/src/ffi/copy.rs`, in C's order: the ERROR and not-initialized gate, NULL out, `check_template`, CKA_TRUSTED (SO only), the read-only check, the session, CKA_COPYABLE=FALSE on the source (0x1B) before the login check, then the source read, the override template, the add, and the helpers. Any helper's failure destroys the copy.
- **The helpers** C's other creation paths apply after the object exists are here too: `check_trusted`, `check_ro_token`, `apply_allowed_mechs`, `apply_nested_all` (unwrap, derive, wrap), `apply_encap_flags`, `apply_obj_meta`. `C_CreateObject`, generate, unwrap and derive keep calling C's static copies until they move (slice 6, plan §6 revised 2026-11-05, user: "Helpers + copy now (Recommended)").
- **Kept as C:**
  - ~~a nonzero source flags2 byte replaces the copy's~~: fixed as DIV-060 (the next commit; a copy asked to be uncopyable came out copyable from a restricted source). flags3 is still copied as C copies it.
  - the session marking's result is ignored (RULE-091, a later commit).
  - a mechanism list truncates each CK_ULONG to the record's u32.
- **Golden first:** `p11_objects.c`'s copy scenario gained 19 cases and shows 16 attributes of each copy (1,995 rows). They showed that copy's override loop refuses, as 0x12, every attribute outside its list: dates, CKA_APPLICATION, CKA_ALLOWED_MECHANISMS, the nested templates and CKA_DECAPSULATE. A copy keeps the source's dates and application but cannot set its own, and the helpers, called after the add as C calls them, find nothing to apply. **Their logic is therefore not yet exercised by any golden**; that comes when create, generate, unwrap and derive call them (slice 6). Recorded with the defect above: a copy template cannot restrict a copy the way the spec allows (candidate, not fixed).

### DIV-060, a copy keeps its restrictions

- `copy.rs` ORs the source's flags2 into the copy's instead of replacing it. Test `p11_divs.c` DIV-060 (C fails, Rust passes); step 4i's sed records the one golden row (`copy made uncopyable attr 0x171`, 01→00).

### DIV-056, a copy keeps its source's usage and policy

- `copy.rs` reads the source's usage byte and mechanism list before the override template, and writes them, with the three nested templates, to the copy after the add. The template may narrow: a usage attribute TRUE→FALSE (`attrs.rs`'s `usage_of` and `usage_defaults`, shared with get-attribute), or a mechanism list that is a subset of the source's. Widening is 0x10, a nested template 0xD1. A copy inheriting CKA_TOKEN from a token object needs a read-write session (0xB5), checked before CKA_COPYABLE.
- Step 4i's recorded rows moved from inline `sed -e` into `tests-support/hybrid/p11_objects_expect.sed`, one commented block per DIV. DIV-056's 74 lines: SIGN FALSE and the list carried on every copy of the source, the new codes, the narrowing copy's 16 attribute rows, and the handles of the copies after it, each one more.
- `apply_nested_all` has no caller now (copy refuses nested templates); kept, marked, for slice 6. With it go `apply_nested_tmpl`, `policy_kind`, `wrap_tmpl_supported` and their tables, reachable only through it. `apply_encap_flags` and `apply_obj_meta` are called but never act yet: copy's override loop refuses ENCAPSULATE, DECAPSULATE, the dates and APPLICATION (0x12) before they run. All of it is first exercised in slice 6.

### RULE-092 and RULE-091

- **RULE-092:** `C_DestroyObject`'s result goes through `lookup_rv`, as every other object lookup does, so an unknown handle is 0x82, not 0x60. Test `p11_divs.c` RULE-092; three golden rows recorded.
- **RULE-091, sessions:** C advertised 128 sessions and held 127 (handles 1 to `FHSM_MAX_SESSIONS - 1`). `core::session::MAX` is 129, and `hybrid.mk` builds C's five per-session operation tables, its find table and `C_CloseAllSessions` loop with `-DFHSM_MAX_SESSIONS=129`, so handle 128 is inside every table on both sides. Test `p11_divs.c` RULE-091 opens 128 and digests on the last. `session.tsv` was regenerated by `regen_session.sh` from the legacy C at 129 (`gen_token.mk`), 275 rows: the same scenario at the new size.
- **RULE-091, marking:** copy destroys a copy it cannot mark as a session object and returns the error. Untested: the marking fails only when the store's rewrite does. The destroy rewrites the store too, so when the marking fails it likely fails as well, leaving a token object the caller holds no handle to; and the copy is in the token file before it is marked, as in C. The fix guarantees the error is returned, not that nothing persists.

### RULE-061

- `Token::object_mech_allowed` (`token/src/token.rs`) refused nothing it could not find: an unknown handle and a token with nothing loaded both answered OK, as C's `fhsm_token_object_mech_allowed` does. It now returns the lookup's own error: 0x60 for an unknown handle, 0x101 when nothing is visible. The decision assumed every caller looks the key up first. Seven of the eleven `fhsm_check_allowed_mech` sites do (the encrypt, decrypt, sign and verify inits; encapsulate and decapsulate). `C_DeriveKey`, `C_WrapKey`, `C_UnwrapKey` and `C_DigestKey` do not: C let an unknown key through to later checks, so which error comes back can change, though every such call still fails. Recorded with the user ("Keep, record"); test `p11_divs.c` RULE-061: logged out with the public view loaded, `C_UnwrapKey` with an unknown key is 0x60 (C: 0x101). No harness golden changed.
- Token test: three steps of the token golden (`token/tests/scenarios.rs` `DIVS`, RULE-061) pin C's 0x0 and require Rust's error. `the_div_table_matches_divergences_md` now also accepts a RULE id listed in DIVERGENCES.md's rule table, since Phase 4 rules are not in PHASE2_PLAN.md.

### RULE-059 (in part)

- ALWAYS_SENSITIVE and NEVER_EXTRACTABLE were read from the current flags, so a key created readable and later made sensitive answered "always sensitive". History is lost only where a flag moves, and the only moves allowed are SENSITIVE on and EXTRACTABLE off, in set-attribute and copy, both Rust now. `attrs.rs` `history(before, after)` gives the bits a move must record, `OBJF3_WAS_NOT_SENSITIVE` (0x02) and `OBJF3_WAS_EXTRACTABLE` (0x04) in the third flags byte; set-attribute writes them before the flags, copy ORs them into the source's byte. The getter is the flag and not its history bit.
- Not in the token layer: setting the bits at `object_add` would rewrite the record of every key created readable and break the byte-for-byte token golden, for no change in what anyone reads, since at creation the flags are the history. Old records have both bits clear and read as before (Q5); a build older than the third byte clears them on its next write (`fhsm_token.h`).
- Left for slice 6: imported and unwrapped keys start with both bits set (PKCS#11), which needs `C_CreateObject`'s and `C_UnwrapKey`'s own code; and DIV-057's derived keys, which take the base key's history.
- Test `p11_divs.c` RULE-059: set-attribute and copy, C answers TRUE for all four reads. Four `p11_objects` rows recorded.

### Slice 2 review (architecture critic, 2026-11-05)

No HIGH findings. Applied:
- **M2:** copy works out each flags byte whole and writes it once, checked, undoing the copy on failure; the source metadata write is checked too. Before, a failed flags2 or flags3 write returned OK with a copy that had lost a DIV-060 restriction or read ALWAYS_SENSITIVE TRUE. Two of the three flags2 read-modify-writes, each a full token-file rewrite, are gone.
- **M1:** `div_056` now checks that a copy keeps its source's wrap template (C: no rows; DIVERGENCES.md already claimed the test covered it).
- **L4:** `rule_059` copies the locked key with no template and expects the history inherited.
- **L3:** `hybrid.mk`'s `-DFHSM_MAX_SESSIONS=129` is `override`, so a `CFLAGS=` on the make command line cannot drop it.
- **L5, M3:** recorded above (RULE-091's undo; what in copy.rs is dead until slice 6).

Not applied: L1 (copy computes its scope twice, with opposite defaults on a failed lookup) and L2 (a failed mechanism-list read skips the subset check); neither is reachable, since the source's value lookup fails first.

## Slice 3: digest

### 3a: golden first

- `tests-support/hybrid/p11_digest.c` (harness step 4k), written from the C before the port: C_DigestInit's checks in order and every digest mechanism (12, plus an HMAC and RSA) one-shot and in parts, with size queries and 1-byte buffers; C_Digest's and C_DigestUpdate's argument checks and which of them end the operation; C_DigestKey over secret, sensitive, non-private, session, mechanism-restricted, data and unknown objects, logged in and out, mixed with data; two sessions at once, a closed and reused handle, context login, logout, finalize and a fork. 385 rows on C.
- Against the hybrid before the port it differed in 12 lines, all recorded: DIV-050 (logged out, C digested the user's secret keys; the hybrid answers 0x60) and DIV-051 (0x190 after `C_Finalize`). `p11_digest_expect.sed` records the five rows by exact match.

### 3b: the five entry points in Rust

- `p11/src/ffi/digest.rs`: `C_DigestInit`, `C_Digest`, `C_DigestUpdate`, `C_DigestKey`, `C_DigestFinal`, in C's check order. Each takes the API lock shared and applies DIV-051's and DIV-053's gate under it, so for these five the shim's shortcut (gate read before the lock) is gone. `hybrid.mk` moves them from the gated list to the Rust-owned one; `interface.c` forwards them.
- **The table:** C's `g_op_dig` becomes `digest::DIGESTS`, one `Mutex` per session handle, so two threads on one session (an application error) cannot race on the context as they could in C. Reset where C reset it: session open and close, finalize (contexts freed), after a fork (forgotten, not freed: the parent's). `C_Login(CKU_CONTEXT_SPECIFIC)` counts an active digest as C did. C's `g_op_dig` stays in the TU, always idle. C's context-auth grant is not carried over for digests: no digest path reads it.
- **Crypto:** the multipart context is `pqhsm_crypto::prim::Hasher` (EVP, C's lazy-init order and error codes: HOST_MEMORY, then FUNCTION_FAILED), and `md_available` is C's `fhsm_md_available`, both beside `prim::digest`. The one-shot paths call `fhsm_hash_oneshot` through its C ABI, as the C did, which keeps its ERROR check. `pqhsm-p11` now depends on `pqhsm-crypto`.
- **Kept as C:** `C_Digest` after updates hashes only its own data; its DATA_LEN_RANGE and NULL-data errors end the operation but leave the context for the next `C_DigestInit` to free; a NULL length pointer to `C_Digest` or `C_DigestFinal` does not end it; `C_DigestKey`'s refusals (allowed mechanisms, sensitive, lookup, class) and its failed update do not end it; the key handle is narrowed to 32 bits.
- **Candidate defect, kept:** PKCS#11 says any error but BUFFER_TOO_SMALL ends a digest; `C_DigestKey`'s refusals and the NULL length pointer do not. No DIV; recorded for a decision.
- shortcut: a fork while another thread is inside a digest call makes the child's `C_Initialize` deadlock (it locks every slot to forget it), and a digest call can hash 2 GiB. Worse than the find state's window (review M1); first in M3's atfork work.
- **Golden:** step 4k identical to C, less the recorded rows, before and after the port. Unit tests: every digest mechanism names a hash of its size; a `Hasher` in parts equals the one-shot.

### DIV-050, the C_DigestKey part

- `C_DigestKey` answers 0x60 for a secret or private key unless the token is logged in as the user, before the allowed-mechanism check and the value read; a key whose lookup fails goes on to C's checks. In C (and the 3b port, which kept it) the SO could digest the user's non-sensitive secret keys, and anyone a private session key after logout: a digest of a key is a test of a guess at it. Found by the automated security review of 3b; decided 2026-11-05 (user: "Fix, under DIV-050 (Recommended)").
- **Test:** `p11_divs.c` DIV-050, the SO's `C_DigestKey` on the user's key (C 0, hybrid 0x60). The digest golden has no SO scenario, so step 4k is unchanged.
- **Test** (review M2): `p11_divs.c` DIV-050 also digests a private session key after logout (C 0, hybrid 0x60); the logged-out golden rows use token objects, which logout already unloads.

### Slice 3 review (architecture critic, 2026-11-05)

No HIGH findings. Applied: M1 (the fork shortcut is a deadlock of the child's `C_Initialize`, not a stuck slot; text corrected, first in M3's atfork work), M2 (the session-key test above), L4 (the SAFETY comment on the token value cites apilock.rs's parking).
Recorded, not applied:
- **L2:** a digest that has absorbed a key with `C_DigestKey` survives logout, so `C_DigestFinal` gives H(key) afterwards. In scope for DIV-050's "operations under way end at logout" work (slices 4-7).
- **L1:** golden gaps: handles 128 and 129 on all five calls, a key handle above 32 bits, `*pulDigestLen` on the error paths, a threaded digest test. The build is the strict profile, so SHA-1 and MD5 are only refused, and the provider-missing branch is not reached.
- **L3:** not observable: on an EVP failure in `C_DigestFinal`, C writes back the length cast to 32 bits; Rust leaves it.

## Slice 4: encrypt and decrypt

### 4a: golden first

- `tests-support/hybrid/p11_crypt.c` (harness step 4l), written from the C before the port: Init's checks in order and every parameter shape; single-part round trips for AES-ECB, CBC, CBC-PAD, CTR, GCM, CCM, KW and KWP at three key sizes, with size queries, 1-byte buffers and tampered input; the same in parts; RSA-OAEP over nine digests, labels and length limits; key classes, usage, allowed mechanisms, logged out and as SO; two sessions, close and reuse, context login, logout, finalize, a fork, and a multipart context left by an error. 2142 rows on C. `p11_crypt_expect.sed` records the DIV rows.

### 4b: the eight entry points in Rust

- `p11/src/ffi/crypt.rs`: `C_EncryptInit`, `C_Encrypt`, `C_EncryptUpdate`, `C_EncryptFinal` and the four `C_Decrypt*`, in C's check order, each under the shared API lock with DIV-051's and DIV-053's gate. `hybrid.mk` moves them to the Rust-owned list; `interface.c` forwards them.
- **The tables:** C's `g_op_enc` and `g_op_dec` (and the OAEP parameters) become `crypt::ENC` and `DEC`, one `Mutex<Op>` per handle. Reset at session open and close, finalize, after a fork (contexts forgotten); `C_Login(CKU_CONTEXT_SPECIFIC)` counts them and grants them (`grant`), and decryption of an ALWAYS_AUTHENTICATE key needs that grant, as C.
- **Crypto:** `pqhsm_crypto::cipher` holds thin EVP wrappers (cipher context, RSA key and OAEP context), so the call sequences and each failure's code stay in `crypt.rs`, where C had them. The AAD, the label and every scratch output are cleansed on drop.
- **Kept as C:** GCM tag_bits 0 is taken as 128; the bare 12-byte GCM IV from any block of 12-47 bytes; GCM and CCM are always audited, a failure with its rv; a tag mismatch zeroes the caller's whole buffer; `C_Decrypt` checks its arguments before looking up the key, `C_Encrypt` after; the RSA PKCS#1 v1.5, X.509 and DES3 paths are ported but refused in the strict build (MECHANISM_INVALID, as C). Multipart GCM decryption never succeeds: nothing sets the tag, so `C_DecryptFinal` is 0x40 after `C_DecryptUpdate` has returned unauthenticated plaintext (step 4l records it). A candidate defect, no DIV.
- **DIV-001:** a single-part success is computed into scratch, recorded, then copied out, so a failed record writes nothing.
- shortcut: the same fork window as the digest slots (review M1 of slice 3); first in M3's atfork work.
- **Golden:** step 4l identical to C less the recorded rows: DIV-050 (logged-out and SO key use 0x60, operations ended at logout 0x91), DIV-051, DIV-061, DIV-062. Unit tests: the parameter parser's shapes and bounds for GCM, CTR, CCM, CBC, KW and OAEP; ECB in parts equals one call; a GCM tag round trip.
- **Untested by the harness:** the all-mechanisms profile's RSA PKCS#1, X.509 and DES3 paths (the harness builds only strict).

### DIV-050, the encrypt and decrypt part

- Init answers 0x60 for a secret or private key, token or session, unless the user is logged in, right after the key lookup. `C_Logout` ends every encryption and decryption under way on such a key of that token (`crypt::end_private`, under C_Logout's exclusive lock). The logged-out session key is the SEC-001 hole that slice 1 left (review M1); sign and the rest close it in slices 5-7.
- **Test:** `p11_divs.c` DIV-050, the session key logged out and as SO (C 0, hybrid 0x60) and an encryption across a logout (C 0, hybrid 0x91).

### DIV-061 and DIV-062

- DIV-061: single-part AES-ECB, CBC, CBC-PAD and CTR with a key of another length is 0x62 (C read 32 bytes of it). DIV-062: each Init builds a fresh operation, so no context an error left carries on. Both found by the 4a golden; tests `p11_divs.c` DIV-061 and DIV-062.

### Slice 4 review (architecture critic, 2026-11-06)

No HIGH findings. Applied:
- **M1:** `end_private` frees the operation whole (`Op::IDLE`), so the logout drops the user's key schedule in the cipher context, not only the operation's flag.
- **M2:** recorded under DIV-001: a failing single-part call writes nothing (C left partial plaintext); test `p11_divs.c` DIV-001 case 5.
- **M3:** scratch is allocated with `try_reserve_exact`; failure is HOST_MEMORY, not an abort of the host. A cost of DIV-001: a single-part call holds a second copy of its output.
- **L1:** the DIV-001 login rollback also ends operations begun on the user's keys meanwhile.
- **L2:** scratch is cleansed over its whole allocation.
- **L3:** the `C_DigestKey`-after-logout item joins DIV-050's remaining list; multipart GCM decryption is listed above.
- **L4 (in part):** `p11_divs.c` DIV-050 checks that a logout ends another session's encryption and a decryption in parts.
- Nit: `rv::MECHANISM_PARAM_INVALID` in place of the bare 0x71.
Recorded, not applied:
- **L4 rest:** no test that an operation on a public key survives logout (needs an RSA key in `p11_divs.c`), or that another token's survive.
- Nits: `cipher::cleanse` beside `sys::zeroize` (the second calls C, which the unit tests cannot link); `kind()` keeps C's integer codes; `object`'s lifetime is not tied to the `Held` guard.


## Slice 5: sign and verify

### 5a: golden first

- `tests-support/hybrid/p11_sign.c` (harness step 4m), written from the C before the port: every Init check and parameter shape (GMAC, PSS, ML-DSA, HashML-DSA, EdDSA); eleven HMACs, CMAC and GMAC at each key size; ECDSA P-256/384/521, Ed25519, Ed448, RSA PKCS#1 and PSS, raw RSA, ML-DSA-44/65/87 with contexts, HashML-DSA per hash and generic, SLH-DSA SHA2-128f and SHAKE-128f; size queries, 1-byte buffers, tampered and short signatures, the same in parts; ALWAYS_AUTHENTICATE, the 16 MiB multipart ceiling, a reused handle, logout, SO, a fork and finalize. Randomised signatures print as `rnd:<len>` and are checked by verifying. 3994 rows on C, the same twice. `p11_sign_expect.sed` records the DIV rows.

### 5b: the eight entry points in Rust

- `p11/src/ffi/sign.rs`: `C_SignInit`, `C_Sign`, `C_SignUpdate`, `C_SignFinal` and the four `C_Verify*`, in C's check order, under the shared API lock with DIV-051's and DIV-053's gate. `hybrid.mk` moves them to the Rust-owned list; `interface.c` forwards them.
- **The tables:** C's `g_op_sig` and `g_op_ver` become `sign::SIG` and `VER`, with the same hooks as `crypt.rs` (session open and close, finalize, fork, the context login's count and grant, DIV-050's logout).
- **Crypto:** `pqhsm_crypto::sig` holds thin EVP wrappers: the MAC and digest streams, DigestSign/DigestVerify contexts with their init and post-init OSSL_PARAMs, the raw `EVP_PKEY_sign`/`verify` context, `pss_apply_params`, the raw ML-DSA public key import and a constant-time compare. The call sequences and each failure's code stay in `sign.rs`.
- **ECDSA raw r||s and DER:** `src/fhsm_ecdsa_raw.c` becomes `pqhsm_core::ecdsa`, pure Rust. The plan had core call pqhsm-pki's raw-to-DER; core does not depend on pki, and the twenty lines each way were smaller than the dependency. The C file stays in the build while other C calls it.
- **Composite (all-mechanisms profile only):** ported over pqhsm-pki's `fhsm_composite_*` exports; the strict build refuses it at both Inits, as C (Q17; step 4m's composite rows are those refusals).
- **Kept as C:** OPERATION_ACTIVE after the key, type, allowed-mechanism and usage checks; GMAC's struct form reading any block of 48 bytes or more, and its raw IV of 12 to 512 bytes; PSS with an unknown MGF accepted at Init and FUNCTION_FAILED at the signature (0x71 at a hashed verification); an HMAC key created with CKA_ALWAYS_AUTHENTICATE signs without the context login (step 4m's `sign without context login` is 0 on both); composite updates that fail leave the operation active; a too-long ML-DSA context refused at SignInit and false at Verify; MACs not audited, asymmetric signatures and verifications audited; a short buffer keeps the operation and the retry signs again.
- **Not observable:** CMAC's and GMAC's key length is checked before the MAC is fetched (C: after the fetch and the context, whose failures cannot happen); a NULL DigestSign context in the hashed path is FUNCTION_FAILED, as C, elsewhere HOST_MEMORY, as C.
- **DIV-063 (review M1):** a NULL signature with a length at `C_Verify` is 0x7 up front; C crashed at the right length and answered 0xC0 at a wrong one.
- **DIV-001:** every signature is made in scratch, recorded, then copied out; a verification that succeeds but cannot be recorded is 0x30.
- shortcut: the same fork window as the digest and cipher slots (review M1 of slice 3); first in M3's atfork work.
- **Golden:** step 4m identical to C less the recorded rows: DIV-050 (logged-out and SO key use 0x60, operations ended at logout 0x91, and two rows that follow from them), DIV-051, DIV-062. Unit tests: the mechanism tables, M' for HashML-DSA, the PSS arguments, the MAC and digest wrappers, raw r||s to DER and back.
- **Untested by the harness:** the all-mechanisms profile's SHA1-RSA, raw RSA X.509 and composite paths.

### DIV-050, the sign and verify part

- SignInit and VerifyInit answer 0x60 for a secret or private key, token or session, unless the user is logged in, right after the key lookup. `C_Logout` ends every signature and verification under way on such a key of that token. A verification with a public key goes on.
- **Test:** `p11_divs.c` DIV-050, HMAC with the session key logged out, across a logout and as SO.

### DIV-062, the sign and verify part

- C's `op_init` never freed an operation's MAC stream, so after an update and a single-part `C_Sign` (which ends the operation and leaves the stream), the next Init's update went on with the old stream. Each Init now starts afresh. Found by the 5a golden (`life verify needs no context login`, 0xC0 on C); test `p11_divs.c` DIV-062's HMAC case.

### Slice 5 review (architecture critic, 2026-11-06)

No HIGH findings. Applied:
- **M1:** DIV-063 above (user: "0x7 up front, new DIV (Recommended)"); the per-path refusals are gone, and the composite gets the caller's pointer, so pki refuses a NULL one at length 0, as C.
- **M2:** the buffered message is a cleansed `crypt::Secret`, grown by hand so no reallocation leaves an uncleansed copy (C cleansed `mp_buf`).
- **M3:** the logout frees ended operations on the user's keys too: their MAC stream or cipher context held the key. In `crypt.rs` as well.
- **L1:** `Md::finish` copies only after a digest that fits (it sliced before checking).
- **L2:** `Params` keeps its ints in a Vec behind one raw pointer and carries the octets' lifetime.
- **L3:** every use of an operation on a user's key, logged out or as SO, ends it (0x91), a backstop to the logout's sweep that a concurrent Init could slip past on the DIV-001 login rollback. In `crypt.rs` as well.
- **L4 (in part):** `p11_divs.c` DIV-001 cases 7 and 8 (an audited verification, a signature in parts).
- **N2:** the ECDSA DER parser's unreachable two-byte length is gone.
Recorded, not applied:
- **L4 rest:** no asymmetric private-key operation is taken across a logout in `p11_divs.c` (step 4m's `life signfinal ed after logout` is one).
- **N1:** the slot code is the second copy of `crypt.rs`'s; one generic table before slice 6 makes a third.
- **N3:** a failing HMAC leaves `*pulSignatureLen` as passed, where C set it; that failure cannot happen.

## Slice 6: key generation, creation, wrap and derive

### 6a: C_GenerateKey and C_GenerateKeyPair

- **Golden first:** `tests-support/hybrid/p11_keys.c` (harness step 4n), written from the C before the port: every argument and template check in order, each secret mechanism and length (AES, generic, HKDF, DES3, PBKDF2 with each PRF and parameter shape), each pair mechanism (RSA bits and exponents, EC curves by OID and the refusals, Ed and X curves by OID and name, ML-KEM, ML-DSA and SLH-DSA by selector and name), the flags and nested templates, sessions, roles, fork and finalize; each key's 41 attributes. A handle prints as its distance from the last handle written and a refusal as the change in the object count, so a key that a DIV now refuses renumbers no later row, while a key added and destroyed on the way still shows as a gap.
- **The port:** `p11/src/ffi/keygen.rs`, in C's check order, under the shared API lock with DIV-051's and DIV-053's gate; `hybrid.mk` moves both to the Rust-owned list, `interface.c` forwards them. The template helpers only these two use (`fhsm_compute_usage`, `fhsm_apply_token_scope`, `fhsm_parse_unwrap_template`, `fhsm_apply_ed_curve_name`, the length checks, the parameter sets) are here; the ones copy already had (`check_trusted`, `check_ro_token`, the allowed mechanisms, the nested templates, the encapsulation flags, the dates) are `copy.rs`'s, now `pub(super)`.
- **Crypto:** `pqhsm_crypto::keygen`: EVP keygen by name, EC by curve, RSA by bits and exponent, the DER encodings (cleansed before they are freed), and C's curve matcher (`match_curve_ex`, `fhsm_ec_curve_refusal`: P-256/384/521, any other prime curve of 256-521 bits OpenSSL serves except SM2, the named refusals 0x140).
- **Kept as C:** the handle written before the nested templates and scope are applied (a failure there destroys the key but leaves the handle); the SO can generate keys; an unknown template KEY_TYPE for AES or generic keygen ignored; DES3 in the all-mechanisms build only; a private key's DERIVE by default (not PQC, #125).
- **DIVs:** DIV-052 (a pairwise failure latches ERROR), DIV-064 (PBKDF2 key type and length), RULE-006 (iterations past 32 bits 0x71), RULE-014 (strict: generic under 14 bytes 0x62, and `C_GetMechanismInfo` advertises 14-64 through the shim's wrapper, user: "Advertise 14-64 (Recommended)"), RULE-015 (RSA e odd, 2^16 < e < 2^256, and used), RULE-017 (a parameter-set name of another family 0x13, before any key is made). DIV-001: the pairwise check's record before the pair is stored.
- **Tests:** `p11_divs.c` DIV-052, DIV-064, RULE-006, RULE-014, RULE-015, RULE-017 and DIV-001 case 9, each failing on C. DIV-052's fault: the test binary is linked `-rdynamic` and defines `EVP_PKEY_decapsulate`, which the module's libcrypto calls bind to first; nothing in the module changes for it. Unit tests: the parameter sets, the exponent bounds, the usage defaults, the curve matcher, both DER halves.
- **Golden:** step 4n identical to C less the recorded rows (DIV-050's SO handles and token key, DIV-051, and each DIV above). Harness p4s6c: 106/106, the 25 DIV tests each failing on C, TSan 0; audit corpus 62 same and 6 DIFF, the five before plus `test_generic_secret_len` (RULE-014: C makes 13 more keys).
- **Untested by the harness:** the all-mechanisms profile's DES3, X25519/X448 and composite pairs.

### Slice 6a review (architecture critic, 2026-11-06)

No High findings. Applied:
- **M1:** in the strict build, CKA_EC_PARAMS holding a known curve's OID with bytes after it was 0x140; C's `fhsm_ec_curve_refusal` takes only a whole OID as a curve, so it is 0x13. `ec_curve` now takes `strict` and follows C's match-then-refuse; unit test both builds.
- **M2:** a key OpenSSL does not make prints C's `[freehsm-c] C_GenerateKeyPair: key generation failed.` with the mechanism and OpenSSL's reasons (field issue #5), which also empties the thread's error queue (`keygen::report_keygen_failure`).
- **M3:** the golden printed a stored handle as `h`, which could not tell refuse-before-store from store-then-destroy. Each handle is now its distance from the last handle written: a key a DIV refuses renumbers nothing, a transient object shows as a gap (step 4n's `unwrap templates` and `dates` start at +4 after the destroyed `allowed mechanisms` keys, on both). DIV-050's token key after the logout reload is recorded (+4 on C, +0 on the hybrid).
- **L1 (hardening):** the DIV-052 interposer aborts if it cannot find libcrypto's own function, instead of recursing into itself.
- **L2:** the private DER is made after the public and goes straight into the zeroizing `Pair`.
- **L5:** the class, key-type, flag and usage constants come from `attrs.rs` instead of being redefined.
- **L6:** RULE-014's test detects the build (DES3 keygen is 0x70 only in the strict one) and expects 1-64 in the other.
- **Nits:** the curve matcher's C names in these notes; `state::cnum` shared; the RSA unit test asks for e = 2^17+1, which a FIPS provider also makes.
- **L3 (decision):** RULE-014's floor stays on `CKM_GENERIC_SECRET_KEY_GEN` (user: "Record as limited (Recommended)"); see DIVERGENCES.

Recorded, not applied:
- **M3, DIV-001 case 9's object count:** the failed audit write latches ERROR, which refuses a find, and the pair would be session objects a restart drops; the unwritten handles are what the test can see.
- **L1, the audit record of DIV-052's KAT_REPORT:** the code writes it before the latch; no test reads `audit.log` for it.
- **L4:** `composite_pair`, X25519/X448 and DES3 run in no test (the all-mechanisms build is not in the harness).
- **Nit:** `ED_CURVES`/`ECM_CURVES` move next to `APPROVED` when 6b's `C_CreateObject` needs them; RULE-014's 14 is in `keygen.rs` and the shim.

### 6b: `C_CreateObject`

- **Golden:** step 4n scenario 3 (`p11_keys.c` `s_create`), written from `src/fhsm_pkcs11.c:3559-4138` before the port: every builder (EC public, bare, off the curve, on another or an unsupported curve; EC private from its scalar, zero, on a larger curve, unsupported curves, no curve; Edwards by OID and by curveName; X25519; RSA public and components; ML-KEM, ML-DSA and SLH-DSA raw and SPKI, the parameter set agreeing or not; the SO's trusted keys), each new object dumped. The keys are made in the driver by libcrypto, so their material prints as its length and step 4n links `-lcrypto`. C is deterministic run to run.
- **Port:** `p11/src/ffi/create.rs` in C's order (token, template, RO, private login, trusted, attribute lengths, parse, the PQC parameter-set requirement), then C's three builders. Each ends in `Store::finish`: the handle written, then allowed mechanisms, nested templates, encapsulation flags (DIV-066: C skipped them on a rebuilt key), the Edwards curveName (not for a certificate), scope, metadata, usage, the object destroyed if a step fails. The libcrypto half is `crypto/src/ffi/import.rs`: `Pkey::raw_private`, `from_data` over `OSSL_PARAM_BLD`, `ec_from_scalar` (`fhsm_ec_priv_from_scalar`), `check`; `raw_public` and `is_a` are slice 5's (`sig.rs`), `ec_curve` slice 6a's. `fhsm_ec_curve_refusal` is `ec_curve(der, true)`: anything but `Invalid` is a curve. `fhsm_parse_create_attrs` stays for `fuzz/fuzz_create_attrs.c`.
- **DIV-065:** an RSA public key passes `EVP_PKEY_public_check` (C ran it for EC and Edwards only), an RSA private key `EVP_PKEY_pairwise_check` (C trusted `EVP_PKEY_KEYPAIR` to check), and one without all five CRT components is 0xD0 before OpenSSL (C: 0x6 at `i2d_PrivateKey`). Test `p11_divs.c` DIV-065, which now links `-lcrypto` for its keys (libcrypto declared by hand there: `evp.h`'s `EVP_PKEY_decapsulate` would clash with DIV-052's interposer).
- **RULE-017 reaches here:** `pset_read_in` (6a's `pset_read` with C's buffer size: 64 here, 32 for key generation) is shared, so a parameter-set name of another family is unknown on import too (C took any of the eighteen, then compared names or lengths). No golden row names one.
- **Shortcuts:** a BIGNUM or builder allocation failure in `from_data` is `None`, so 0x13 (C: HOST_MEMORY or FUNCTION_FAILED), reachable only out of memory. `ED_CURVES`/`ECM_CURVES` and the other helpers create shares with keygen stay in `keygen.rs`, now `pub(super)`.

### Slice 6b review (architecture critic, 2026-11-07)

The unsafe code in `import.rs` was found correct (builder lifetimes, BIGNUM ownership, every early return freed, the DER wiped after `add`). Applied:
- **H1 (decision):** DIV-065's checks are the loaded provider's; under the FIPS provider they are SP 800-56B's, so a signed module also refuses e = 3, short moduli and a d computed mod φ(n). Recorded per provider in DIVERGENCES (user: "Record per provider (Recommended)"); unverified until a FIPS run.
- **H2:** C's create reads CKA_PARAMETER_SET into 64 bytes, key generation into 32. `pset_read` had 32 everywhere, so a NUL-padded `char[32]` name was 0xD1 on import; `pset_read_in` takes the size, unit test.
- **M1:** the golden's `rsa priv extractable` gave only n, e and d, so no successful row set EXTRACTABLE or ALWAYS_AUTHENTICATE on a rebuilt private key; it now has the CRT five (0 on both, SENSITIVE, EXTRACTABLE and ALWAYS_AUTH read 01).
- **M2 (decision):** C dropped CKA_ENCAPSULATE FALSE on a rebuilt public key: DIV-066 (user: "Fix as DIV-066 (Recommended)"). `Store::finish` lost its `encap` switch.
- **L1:** the key type is compared whole (`key_type`), as C compared the CK_ULONG; it is narrowed only where C narrowed it, at the store.
- **Nits:** `first_set` was `bbool` once `check_lengths` has run, so it went; the RSA parameter names are `import::RSA_PARAMS`, once.

Recorded, not applied:
- **L2:** the OSSL_PARAM array holding d, the primes or an EC scalar is freed without wiping (C the same). libcrypto 3.5 exports no `OSSL_PARAM_clear_free`; the BIGNUMs and the DER are wiped.

### 6c: `C_WrapKey` and `C_UnwrapKey`

- **Golden first:** step 4n's scenario 4 (`p11_keys.c` `s_wrap`, commit before the port): wrap by AES-KW, KWP and RSA-OAEP over keys made from fixed bytes, so each AES blob prints whole; every refusal in C's order, the wrapping key's and the unwrapping key's templates, WRAP_WITH_TRUSTED under an SO-made trusted key, the SO and the logged-out session; then the unwrap template, each blob and length, and each new key's attributes. It found DIV-067. RSA PKCS#1 v1.5 and X.509 wrap are refused by the strict build the harness runs (0x70), so their bodies are covered only by reading.
- **Port** (`p11/src/ffi/wrap.rs`): both entry points in C's order, the RSA transports (`:8631-8829`) inline. AES-KW runs on `crypt.rs`'s `keyed` and `run`; OAEP on `PkeyCtx::oaep`. Its own: `fhsm_check_wrap_tmpl` with `fhsm_read_obj_attr` (`obj_attr`), `fhsm_check_nested_tmpl` for the unwrap, `kw_iv_from_mech`, and `fhsm_oaep_params_from_mech`, which takes a label of any length (Init's copy caps it at 64, the wrap's never did; unit test).
- **DIV-050:** both keys of a wrap and the unwrapping key are refused (0x60) before C's first key check, so a logged-out wrap is 0x60 where C said 0x101, and the SO's is 0x60 where C wrapped. In the unwrap the check runs where the token is first there, before C's three key checks, which C ran without one.
- **DIV-058:** a target without EXTRACTABLE is 0x6A where C checked only SENSITIVE and not EXTRACTABLE. That also refuses a public key and a data object, which carry no EXTRACTABLE; C wrapped both.
- **DIV-067:** CKA_CLASS other than CKO_SECRET_KEY is 0xD1, a key type outside the five secret types 0x13; both checked on the whole CK_ULONG, after the unwrap, where C read the type.
- **DIV-001:** a wrap's blob is made in scratch and recorded (EV_WRAP 44) before it reaches the caller; an unwrapped key whose record (EV_UNWRAP 45) fails is destroyed and the call is 0x30. A size query has no record, as C. Tests: `p11_divs.c` DIV-001 cases 10 and 11.
- **RULE-059 completed:** a key from `C_CreateObject` (secret or private) or `C_UnwrapKey` starts with both history bits (`attrs.rs` `imported`), so it reads ALWAYS_SENSITIVE and NEVER_EXTRACTABLE FALSE, per PKCS#11. Slice 6b missed the create half; it lands here. Recorded rows: step 4n scenarios 3 and 4, step 4i's `aes-s` and `gen`.
- **Shortcut:** an RSA unwrap whose blob length exceeds `isize::MAX` is 0x110 without being read (a caller lying about its buffer; C handed it to OpenSSL).

### Slice 6c review (architecture critic, 2026-11-07)

Nothing high: every path traced against C, the five divergences where their entries put them, the unsafe code sound. Applied:
- **M1:** no test refused the key being wrapped (every DIV-050 case wrapped under a user key, refused first). `p11_divs.c` DIV-050 now has the SO wrap the user's key under an RSA public key with OAEP: 0x60. Without the target check, the hybrid would answer 0x6A (DIV-058). C answers 0x60 here only because its SO had destroyed the key earlier in the test.
- **L3:** the OAEP digests are fetched (`md_known`), as C's `fhsm_oaep_params_from_mech` and `crypt.rs` do, so an unfetchable one is 0x71 before the size query.
- **L4:** a label past C's `(int)` cast is 0x6 before it is read, a recorded shortcut.
- **Nits:** `aes_name(..).ok_or(..)` in place of `expect` (no panic site across the FFI); `audited` for the unwrap's record; `imported` before `set_usage`, as in `create.rs`; `OBJF_UNWRAP_SENS` from `keygen.rs`; DIV-067's entry states the whole-CK_ULONG comparison, with a test (2^32 + CKK_AES: 0x13; C stored it as AES).

Recorded, not applied:
- **M2:** DIV-001 case 11 checks the 0x30 but not that the key is gone. The failed write latches ERROR, which refuses every later find in that process, and the destroy's result is ignored as C ignored it. **Fixed (2026-11-08):** that destroy failed on its own record, so the key stayed; see DIVERGENCES § DIV-001 in Phase 4, "The undo, fixed". Case 11 never reached the site (the add's OBJECT_CREATE record fails first).
- **L5:** `kw_iv`, `oaep_params`, `raw_ctx` and `rsa_run` repeat `crypt.rs`'s Init-side code with different codes and no label cap. Merging them means giving the Init parse optional switches; left until slice 7 needs a third caller.
- **L6:** RSA PKCS#1 v1.5 and X.509 wrap and unwrap are refused by the strict build the harness runs, so their bounds (11 bytes, the 1024 cap, the zero strip, the blob length) are checked by reading only. A unit test needs a token. Due with the all-mechanisms harness. **Done (2026-11-08):** `p11_misc.c` scenario `rsa wrap`, run by steps 4o and 4p; see "6c L6" after Phase 4.
- **Nit 10:** the OAEP label is a plain `Vec`, as C did not wipe it either.
- **Gaps:** no rows for OAEP parameter refusals other than none at all, or for a KW blob of exactly 4104 bytes.

### 6d: `C_DeriveKey`

- **Golden first:** step 4n's scenario 5 (`p11_keys.c` `s_derive`, commit 3afecfb before the port): HKDF (every parameter check, salt kind, digest, length bound, class and key type), the concatenation family (each operand form, the 4096 bound, XOR's data-sets-the-length) and ECDH (each peer-point form: SPKI, bare, compressed, short and long DER OCTET STRING; off-curve, garbage, wrong curve), over keys made from fixed bytes and EC points computed from fixed scalars, so each derived value prints whole. A key that becomes sensitive on one side is also wrapped under a fixed key, so its value shows as the blob. It found DIV-068 and the second-key half of DIV-057.
- **Port** (`p11/src/ffi/derive.rs`): the entry point and `derive_store_secret` (`Store::store`) in C's order. HKDF is `pqhsm-crypto`'s new `prim::hkdf` (checked against RFC 5869's first vector); ECDH is `Pkey::derive` and `Pkey::group`, also new, over `sig.rs`'s and `import.rs`'s `Pkey` helpers for the peer. `fhsm_check_key_mech_type` reduces, for the combiners, to "the base is CKK_GENERIC_SECRET", inline. `wrap.rs`'s nested-template check now takes which template (`check_nested`), and `attrs.rs`'s `imported` is `mark` with both bits.
- **DIV-050:** the base is refused (0x60) where the token is first there, before C's three key checks, as the unwrap: logged out is 0x60 where C said 0x101, the SO's derive 0x60 where C derived. The salt key and the second key are read only after the base, which is always a secret or private key, so they need no check of their own.
- **DIV-057:** a derived secret key is SENSITIVE if a secret input is (the base; for CKM_CONCATENATE_BASE_AND_KEY the second key too, §6.20.1); SENSITIVE FALSE from such an input is 0xD1. It is ALWAYS_SENSITIVE and NEVER_EXTRACTABLE only if every input was, kept as RULE-059's history bits (`mark`) after the object's metadata. CKA_CLASS = CKO_DATA is 0xD1 but for CKM_HKDF_DATA, whose data object reads as C (no history). Every EC private key is sensitive, so `test_ecdh_peer_point` and `probe_ecdh_curves` derive with SENSITIVE FALSE and get 0xD1: the harness runs patched copies (`inner.sh`). The probe's leaves SENSITIVE out; the peer-point test's also reads each secret through a wrap and an unwrap (`div057_peer_value.c`), so its three value checks still run. DIV-057's entry had planned only the first change, which would have left the value reads at 0x11.
- **DIV-068:** a CKA_KEY_TYPE outside the five secret types is 0x13, compared whole; a CKK_AES value that is not 16, 24 or 32 bytes, or a CKK_DES3 value that is not 24, is 0x62. Both at C's key-type read, before the object is added.
- **DIV-001:** a derived object whose record (EV_DERIVE 46) fails is destroyed and the call is 0x30. Test: `p11_divs.c` DIV-001 case 12.
- **RULE-020:** the derive bounds (HKDF 1..255·HashLen, extract-only HashLen; the combiners 1..4096) are kept as C has them; the rule's fix is at the ML-KEM truncation, slice 7.
- **Tests:** `p11_divs.c` DIV-057, DIV-068, DIV-050's derive step, DIV-001 case 12. `user_key` and DIV-050's session key now carry CKA_DERIVE, which no other check reads.
- **Shortcut:** an ECDH peer point longer than `isize::MAX` breaks `from_raw_parts`' contract (a caller lying about its buffer; C handed it to d2i).

### Slice 6d review (architecture critic, 2026-11-07)

Every path traced against C (:4277-4878); the four divergences where their entries put them; no memory-safety finding. A background security review raised H1 too. Applied:
- **H1:** the combiners could copy a sensitive, non-extractable base into an extractable key (empty data, or XOR with zeros), which `C_WrapKey` then exported. Now 0xD1, recorded as a widening of DIV-057's scope (PKCS#11 §6.20). Test: `p11_divs.c` DIV-057 (C: 0).
- **M1:** `div_057` now checks NEVER_EXTRACTABLE both ways (the derived key's own EXTRACTABLE TRUE clears it) and two clean inputs (both keys generated sensitive: ALWAYS_SENSITIVE and NEVER_EXTRACTABLE TRUE, the no-`mark` path the golden never reaches); `div_068` checks DES3's size (16 bytes: 0x62).
- **L1:** an input whose flags cannot be read fails the derive (C ignored it; read as 0, the key would have been neither sensitive nor ever extractable).
- **L2:** the AES/DES3 size rule is `wrap.rs` `size_ok`, for unwrap (0x63, DIV-067) and derive (0x62, DIV-068).
- **L3:** DIV-068 applies to keys only, as its entry says; a data object's KEY_TYPE is stored as C. ECDH on P-384 with CKK_AES is 0x62, now in DIV-068's entry.
- **Nits:** `secret` borrows for the caller's lifetime, not `'static`; `TEMPLATE_INCOMPLETE` from `keygen.rs`.

Found by the harness, not the review: the patched `probe_ecdh_curves` left `t_false` unused, which `-Werror` refused, and the failed build skipped every test binary after it (p4s6k: 70/106). The patch now drops the declaration too, and both copies are compiled with the build's flags before a run.

Recorded, not applied:
- **M1 (part):** DIV-001 case 12 does not check that the object is gone: the failed write latches ERROR, so no later call can look (as 6c's M2). **Fixed (2026-11-08)** with 6c's M2.
- **L4:** the history bits are written after the object is stored; recorded in RULE-059's row.
- **Security review, second finding:** the salt key and second key get no DIV-050 check of their own. Both are read only after the base passes it, so the session is already the user's; a mechanism allow-list check on them would go past C and the spec.
- **Nits:** `check_nested` still takes `bit` beside `which`; the two `store` calls in `derive_concat`; `param`/`guarded` beside the inline readers in `keygen.rs`, `wrap.rs` and `crypt.rs`. The fragment does no `dlsym` NULL checks (a missing symbol crashes the test, which fails it); AES-KW fits the P-256 and P-384 secrets the test uses.

### 7: `C_EncapsulateKey` and `C_DecapsulateKey`

- **Golden first:** step 4n's scenario 6 (`p11_keys.c` `s_kem`, committed before the port): ML-KEM keys of all three parameter sets from fixed seeds, imported raw, and each one's ciphertext from an encapsulation with fixed entropy (OpenSSL's `ikme`), so every decapsulated secret prints whole beside libcrypto's own; the module's random encapsulations print their length, and two round trips (a seeded key, a generated pair) compare the two secrets. Then every check in C's order for both entry points, the ciphertext's size query and bounds, an altered ciphertext (ML-KEM's implicit rejection, a fixed secret too), the new key's template one attribute at a time and what it then allows, the read-only session, logged out and the SO. It found DIV-069. DIV-066 shows here too: the key imported with ENCAPSULATE FALSE, now kept FALSE by the Rust `C_CreateObject`, is refused (0x68) where C's encapsulated.
- **Port** (`p11/src/ffi/kem.rs`): both entry points in C's order, sharing `key` (the guards up to the key's flag). OpenSSL's KEM calls are `PkeyCtx::kem_init`, `encapsulate` and `decapsulate`, new in `pqhsm-crypto`; the private key loads as DER, else by C's raw fallback (`expanded`, the parameter set by the length). The secret is stored by `derive.rs`'s `Store`, now shared, whose audit record became optional (`event`: the KEM calls have none, as C).
- **DIV-050:** the key of either call is refused (0x60) if it is a secret or private key and the token is not the user's, where the token is first there, before the role check, as derive's base: a decapsulation logged out is 0x60 where C said 0x101, the SO's 0x60 where C made the key; a private key handed to encapsulate logged out or as the SO is 0x60 too (C: 0x101, 0x63). A public key is anyone's, so encapsulation to one keeps C's answers.
- **RULE-037(a):** CKA_TOKEN TRUE from a read-only session is 0xB5, among the template guards, before the encapsulation; C made a token object.
- **DIV-069** (RULE-020's ML-KEM site): `Store::store` refuses a class other than CKO_SECRET_KEY (0xD1), a key type outside the secret types compared whole (0x13), an AES or DES3 key of the wrong size (0x62), and applies the template's usage and metadata, which C's copies of the store dropped: `decap encrypt false` reads ENCRYPT FALSE and may not encrypt (0x68); dates read back; a malformed date is 0x13 after the add (the handle written, the key destroyed). CKA_VALUE_LEN keeps C's truncation, before the store so the size check sees the truncated key.
- **RULE-058:** preserved: no sensitivity is inherited, so a KEM secret is SENSITIVE FALSE unless the template says otherwise, and readable when EXTRACTABLE. C's comment saying otherwise (`:5459`) is not carried over.
- **Tests:** `p11_divs.c` DIV-069 (CKO_DATA 0xD1, CKK_EC 0x13, a 5-byte AES key 0x62, an AES-128 key with ENCRYPT FALSE then 0x68 at EncryptInit, a token object from a read-only session 0xB5) and DIV-050's decapsulation step; `kem_pair` makes their keys.
- **Shortcut:** the ciphertext becomes a slice only after its length is checked against the key's parameter set, so a lying length is 0x41 as in C; only a key of no known set (none reaches here) would skip that check.

### Slice 7 review (architecture critic, 2026-11-07)

Nothing high: every path's order and codes as C's, the four divergences where their entries put them, nothing `Store` does with the mechanism firing for CKM_ML_KEM, no legacy test affected by a DIV. Applied:
- **M1:** DIV-069 records usage, so a KEM secret derives only with CKA_DERIVE TRUE (PKCS#11's default, as every other secret key; C allowed any). Recorded in DIV-069's scope, tested in `p11_divs.c` DIV-069 (HKDF from a decapsulated secret: 0x68 without CKA_DERIVE, 0 with it; C: 0, 0).
- **M2:** C's raw-key fallback pointed its parameter at the stored key; the port's went through `Pkey::from_data`, whose parameter block copied the 1632-3168 byte key and freed it unwiped. Now `Pkey::expanded_private` (`sig.rs`, sharing `raw_public`'s body) points at the key, as C. (`OSSL_PARAM_clear_free`, the other fix offered, is not in this libcrypto.)
- **L1:** the ciphertext is made a slice only after its length is checked against the key's parameter set, so a length past `isize::MAX` is 0x41, as C, not undefined behaviour.
- **L2:** `pulCiphertextLen` stays a pointer, read and written where C did: a caller passing one address for it and `phNewKey` no longer aliases a `&mut`.
- **L3:** DIV-050's status and these notes say what the code does: a secret or private key handed to either call is refused for anyone but the user.
- **L4:** no audit record for the KEM calls, as C, now stated in DIV-069's scope.
- **Nits:** the storage constants come from `attrs.rs`; `PkeyCtx::new`'s errors pass through; its `enc` documented for a KEM; `div_069` makes its session with `user_key` without keeping the key.

Recorded, not applied: `from_data`'s unwiped parameter block also holds the RSA private parts `C_CreateObject` imports (`create.rs`); it needs a builder that wipes, due with the next change there.

### 8a: the mechanism calls, random and the stubs

- **Golden first:** step 4o (`p11_misc.c`, committed before the port): the mechanism list (slot, NULL count, size query, short and fitting buffers), the info of every advertised mechanism and the refusal of every other type below 0x4400, random and seed (bad, closed and read-only sessions, NULL, zero), the three stubs, each after `C_Finalize` and in ERROR. C prints the same twice; the hybrid less RULE-014's, DIV-051's and DIV-053's rows (`p11_misc_expect.sed`).
- **The table:** `scripts/gen_mechs_rs.py` imports `MECHANISMS` from the legacy `scripts/gen_p11_thunks.py` (unchanged, Q4; no bytecode left behind) and writes `core/src/mechs/table.rs` (105 rows: value, family, operations, approved, whether the source gives it a handler), sorted as C's. `--check` says whether the checked-in file is current. `core/src/mechs.rs` is `fhsm_mechanism_lookup` (the type narrowed to 32 bits, as C), `fhsm_mech_flags_for` and `fhsm_mech_keysizes_for`; a row is dispatchable when it has a handler and, in the strict build, is approved (C's generator pointed the rest at `dispatch_reject_fips`).
- **Port** (`p11/src/ffi/misc.rs`): the seven entry points in C's order. `advertised` is C's: dispatchable, the ECM family only if X25519 and X448 load (`ecm_available`), a digest only if its hash fetches (`md_available`). The list is computed once per call where C walked the table twice; the same answer.
- **DIV-051 and DIV-053:** now the entry points' own checks under the lock (`initialized` for the two mechanism calls, `gate` for the other five), which retires the shim's GATE/STATUS wrappers and `pqhsm_p11_gate`; `hybrid.mk` renames nothing any more.
- **RULE-014:** the 14-byte minimum for CKM_GENERIC_SECRET_KEY_GEN in the strict build moved from the shim into `pqhsm_C_GetMechanismInfo`.
- **Tests:** `p11_notinit.c` DIV-051 and DIV-053 (C fails, hybrid passes), `p11_divs.c` RULE-014, `core` `mechs::tests` (sorted and found, flags ORed, the strict profile).

### Slice 8a review (architecture critic, 2026-11-07)

Nothing high: every path's order, codes and writes as C's; the profile rule equals the generator's substitution row for row (`src/gen/fhsm_dispatch.c` against `table.rs`: only the 13 rows not approved differ, `dispatch_reject_fips` there, `approved: false` here); flags and key sizes arm for arm; no C entry point left ungated (all 62 are in `PQHSM_P11_RUST`); the gate now under the lock, which closes the race the shim's shortcut admitted. Applied (user: "keep going and select the recommended option"):
- **M1:** step 4o ran only the strict profile, where the non-strict arm of `dispatchable`, TDES's key sizes and the ECM probe are never reached. New step 4p runs `p11_misc` on unsigned all-mechanisms builds of C and the hybrid, against the same recorded rows less RULE-014's (the finalized rows' counts made profile-free). Not applied: the same run in step 9's FIPS loop, which alone reaches the probes' provider-absent branches; it needs `/debs`, which this environment does not have (the fetch is not approved), so it would be code no run checks. Due when the FIPS provider is available.
- **M2:** a stale `table.rs` printed STALE and failed nothing; the 4o line now says FAIL.
- **L1:** the golden pins the 32-bit narrowing: `0x100000250` is SHA-256's info, `0x100000350` the GENERIC family's minimum 1 (RULE-014 compares the type whole).
- **L2:** stale comments in `hybrid.mk` and `p11_misc_expect.sed`.
- **Nits:** the generator refuses an unknown argument rather than overwrite the table; `misc.rs` cites `:1455-1653`.

### 8b-i: the operation-table hooks removed

- `pqhsm_c_session_ops_reset`, `_has_active_op`, `_ctx_auth_grant`, `pqhsm_c_ops_forget_all` and `_release_all` (`p11/shim/pkcs11_tu.c`) reached C's operation tables, find state and OAEP tables. Only C's entry points fill those, and since 8a none runs, so every hook read zeros and reset nothing. Removed with their calls (`login.rs`, `lifecycle.rs`) and declarations (`sys.rs`).
- The one answer they gave that could differ, `fhsm_session_has_active_op`'s -1 for handle 0 or one past its tables (`:2161-2165`), is now `context_login`'s own check against `core::session::MAX`, the 129 C's tables were built with (RULE-091, `hybrid.mk`). Golden: step 4h's `s_context` ("context bad handle 0", "context bad handle 999").

### 8b-ii: the attribute readbacks in Rust

- `crypto/src/ffi/readback.rs`: the OpenSSL calls of `extract_pubkey_attr` (`:6951-7120`), `extract_cert_attr` (`:7128-7151`), `fhsm_pset_selector_of` (`:6505-6526`) and the shim's `pqhsm_c_pqc_raw_pub`: `Pkey::bn`, `octets`, `group_oid`, `raw_pub`, and `cert_field`. `p11/src/ffi/attrs.rs` keeps C's branches (`pubkey_attr`, the CKA_VALUE, CKA_PARAMETER_SET and certificate arms); the four wrappers leave `pkcs11_tu.c`, which keeps only the audit switch.
- C's -1/-2/0 contract is `Option<Vec<u8>>`: `two_pass` answers the length to a size query, copies into a buffer that fits, and answers CK_UNAVAILABLE_INFORMATION with rv unchanged otherwise. -1 and -2 differed only in the size query, where None is unavailable and Some its length.
- Golden: step 4n scenario 7 (`s_attrs`, committed first): fixed RSA, EC (P-256, P-384, P-521's long-form point, secp256k1), Edwards by OID and by name, Montgomery, ML-DSA, ML-KEM raw and SPKI keys and a fixed certificate, each read-back attribute sized, read one byte short and read whole. Identical less RULE-059's history bits on its 11 private keys.

### Slice 8b review (architecture critic, 2026-11-07)

Covering 8b-i and 8b-ii. No defect in the port: every branch, failure and edge (an empty or over-256-byte point, a failed flags3 read, a raw key over 2592 bytes, the SLH-DSA order) as C's, every pattern constant a const. Applied (user: "keep going and select the recommended option"):
- **H1:** a session's find is not cleared when its handle is reused; C clears `g_finds[h]` in `fhsm_session_ops_reset` at open and close (`:8987`, `:786`, `:798`). Slice 2a's note said the opposite. Fixed in the next commit, with its golden row.
- **M1:** a buffer too small for these ten attributes answers CKR_OK with CK_UNAVAILABLE_INFORMATION, where every other attribute answers 0x150. A DIV, after H1.
- **M2:** stale comments in `sys.rs`, `hybrid.mk` and the slice 2a/2b notes.
- **L1:** the certificate subject from the DER: kept as C (`DIVERGENCES.md`, Phase 4 table).
- **L2-L5:** `group_oid`'s lookups stop at the first, as C's; flags3 read for Edwards keys only; the functions openssl-sys binds imported, not redeclared; a test of `octet_string`'s long form.

### Slice 8b review H1: a session's find cleared at open and close

- C's `fhsm_session_ops_reset` (`:8975-8989`), called by `C_OpenSession` (`:786`) and `C_CloseSession` (`:798`), clears `g_finds[h]` with the operation tables. Since slice 2a the find state is `objects::FINDS`, and only finalize and fork cleared it, so a handle's next session inherited a find left open: `C_FindObjectsInit` answered 0x90, and `C_FindObjects` the old session's handles, found under its login. Slice 2a's note read C the wrong way round (corrected above).
- `objects::reset_find(h)`, called beside `digest`/`crypt`/`sign::reset` in `pqhsm_C_OpenSession` and `close_session` (`login.rs`), where C reset.
- Golden: step 4i `s_find` gains "ro find left open" ... "reopened find init" (C 0; the hybrid answered 0x90 before the fix). A port fix, not a DIV: the hybrid now answers as C.

### DIV-070: a short buffer for an OpenSSL readback is 0x150

- The slice 8b review's M1. C's two-pass extractors answered a buffer too small with CK_UNAVAILABLE_INFORMATION and CKR_OK, where every other attribute answers 0x150. The modulus, its bits, the exponent, the EC params and point and the certificate's subject, issuer and serial now give their bytes to `C_GetAttributeValue`'s common copy, so `two_pass` is gone: a size query, a fitting buffer and a short one are answered as for every other attribute.
- Test: `p11_divs.c` DIV-070 (C fails, hybrid passes). Recorded rows: step 4i's ten 1-byte reads, step 4n scenario 7's 36 short reads.

### 8c: the unlink

- `hybrid.mk` compiles no C of `src/fhsm_pkcs11.c`: `fhsm_pkcs11.o` is the export shim (`p11/shim/interface.c`) and `p11/shim/build_config.c`, which defines the two constants the Rust read from the C: `pqhsm_c_audit_mandatory` (`FHSM_AUDIT_MANDATORY`, `include/fhsm_common.h`'s default, 0 under `make audit-switch`) and `fhsm_build_fips_strict` (0 for `PROFILE=all-mechanisms`, else 1: the formula the Makefile's `check-profile` asserts the generated `src/gen/fhsm_dispatch.c` holds; the object depends on the generated `src/gen/fhsm_dispatch.c`, which regenerates on a change of profile, as the legacy chain through `gen/fhsm_dispatch.o` did, so `check-profile` still holds: review H1). Recommended over cargo features, whose build a change of profile would not invalidate. `p11/shim/pkcs11_tu.c` is deleted.
- Emptied with §1's: `fhsm_ecdsa_raw.o`, `fhsm_pq_params.o`, `gen/fhsm_dispatch.o`, and (Q16: not ported) `fhsm_mode.o` and the twelve `src/dispatch/*.o`. `tests/test_conf` unit-tests `fhsm_mode.c` through `$(LIB_OBJ)`; its link alone takes the C object (`fhsm_mode_unit.o`), so the module carries none.
- `-DFHSM_MAX_SESSIONS=129` is gone: nothing compiled reads it (`tests/test_session_cap.c` names it in comments only).
- Exit (§1): `nm -D` 63 symbols, the same list as C's; NEEDED identical; no object of the legacy C files in the module (each emptied object holds no symbol, `fhsm_pkcs11.o` the export forwarders and the two constants). The C linked is the shims: export (`interface.c`, `build_config.c`), audit's variadic entry point, the KAT results export, and the integrity digest section.

### Slice 8c review (architecture critic, 2026-11-07)

`PQHSM_FIPS_STRICT` equals the generator's value for every profile and alias; `test_conf`'s link order, the flag's removal and the C still linked (the shims, and the service's read of `fhsm_build_fips_strict`, now `build_config.c`'s) checked. Applied (user: "keep going and select the recommended option"):
- **H1:** with `gen/fhsm_dispatch.o` emptied nothing depended on `src/gen/fhsm_dispatch.c`, so a hybrid build that changed profile (step 4p) never regenerated it and stopped at `check-profile`. `fhsm_pkcs11.o` now depends on the generated source instead of the stamp.
- **M1:** nothing ran the hybrid with `-DFHSM_AUDIT_MANDATORY=0` (`make audit-switch` recurses without `-f`). New step 4q: C and the hybrid built that way on fresh copies, `tests/audit_switch.sh optional` on each.
- **M2:** §1's exit sentence says what the 8c note does: no object compiled from the legacy C sources; the shims stay C.
- **L1-L3:** RULE-091's record notes the flag's removal; `hybrid.mk`'s header says "in the module"; an emptied object holds no symbol.

### Contract tests (harness step 11, 2026-11-07)

PHASE4_PLAN §5.3, user: "Fetch once (Recommended)". The seven .debs (OpenSC 0.26.1 with libeac3, pkcs11-provider 1.0, p11-kit 0.25.5 with its modules, libglib) were already in `netcache/debs`; `run.sh` checks them against `netcache/debs.sha256` and mounts them read-only, and step 11 installs them offline. It runs before steps 10 and 9, since step 9 replaces the container's OpenSSL configuration.
- `contract.sh LIB` runs, on a fresh token: pkcs11-tool init token, init PIN, `-L`, `-M`, an EC P-256 pair and `-O`; `openssl storeutl` through pkcs11-provider; `p11-kit server` (it needs `XDG_RUNTIME_DIR`), then `-L`, `-M` and `-O` through `p11-kit-client.so`. It prints one transcript with what is random per run replaced (serials, key bytes, PEM, paths).
- Run pct: C 10/10 rc=0, hybrid 10/10. The raw diff is 8 lines, the two recorded divergences a consumer sees, each direct and through p11-kit: DIV-059 (`pin min/max 8/64`) and RULE-014 (generic secret from 14 bytes). Less those, it is identical (`contract_expect.sed`).
- Not covered: signing through a consumer (neither earlier measurement did it), and a token holding a composite key, which pkcs11-provider refuses in its entirety (`docs/THIRD_PARTY_CONSUMERS.md`; upstream's limit).

## Phase 4 exit criteria: status (2026-11-07)

Closed 2026-11-07 (user: "Close Phase 4 (Recommended)"). Last commits: contract tests `8348cff`, fuzzing `ea13f2b`.

Evidence run `pct`, after the contract tests (`8348cff`): 106/106, `nm -D` (63 symbols) and NEEDED identical, every PKCS#11 probe (steps 4f to 4n) identical less recorded DIVs, all-mechanisms build identical, audit optional C = hybrid, contract 10/10 both, TSan 0 races, corpus 61 same / 7 expected DIFF, 32 DIV and RULE tests "C fails, hybrid passes".

| Brief exit criterion | Evidence | Status |
|---|---|---|
| No C object in the module; `nm -D` the exports plus the documented extras | Slice 8c: no object compiled from the legacy C sources; what stays C is the export shim (`p11/shim/interface.c`) and `build_config.c`'s two constants, as the Phase 1 and 3 shims. `nm -D` = C's 63 | ✅ (shims as noted) |
| Zero unexplained diffs over the call-sequence corpus and the mechanism probe | Steps 4f-4n, 4p (105-row table; all-mechanisms 0x65), corpus: every diff is a recorded DIV, each suppressed by its own `*_expect.sed` rule | ✅ |
| A test failing on C and passing on Rust for every intended divergence | DIV-050 to DIV-070 and the fixed RULE rows in `p11_divs.c` (32 lines); DIV-051, DIV-001 and the fork rows in `p11_lifecycle.c` | ✅ |
| Contract tests: pkcs11-tool, pkcs11-provider, p11-kit | Step 11 | ✅ (enumeration and keygen) |
| `test_concurrency` and `test_apilock` under TSan; cargo-fuzz on the parsers | TSan: step 7, 0 races. cargo-fuzz: `core/fuzz/` and `token/fuzz/`, five targets, no crash (below) | ✅ |
| Every P0 rule gated at Phase 4 | All 50, below | ✅ |

**The 50 P0 rules.** Fixed, each with its DIV or RULE test in `p11_divs.c`: RULE-005 and 082 (DIV-054), 006, 014, 015, 017, 020 (DIV-067, 068, 069), 036 (DIV-059), 037 (DIV-056, 069), 041 (DIV-056), 056 and 086 (DIV-050), 059 (DIV-057), 061, 063 (DIV-058), 064 (DIV-057), 071, 072 (DIV-051), 073 (DIV-053), 075 (DIV-052), 076 and 077 (DIV-051, DIV-009, `test_fork_child`), 079 and 080 (DIV-014, 015, 059), 083, 084 (DIV-012, 028, 059), 090 (DIV-055), 091, 092 (DIV-050, 053), 096 (DIV-001: `p11_lifecycle.c` `s_bad_log`, `s_stream`). RULE-035: fixed by construction (the login re-checks under the API lock), with `test_login_conflicts`' 0xB7 and 0xB8. Preserved, each with a C golden plus its legacy test: RULE-016 (`p11_keys` `s_pair`, `test_ec_curve_bounds`, `test_ec_curve_refusal`), 018 (`p11_crypt` `s_init`, `test_gmac_params`), 019 (core goldens, `p11_sign` `s_asym`, `test_ecdsa_verify_edge`), 038 (`p11_objects` `s_set`, `test_wrap_with_trusted`), 039 (`p11_objects` `s_attrs`, `test_sensitive_value`), 040 (`s_set`, `test_copyable_oneway`), 042 and 060 (`p11_crypt` `s_keys`, `p11_sign` `s_init`, `test_attributes`), 043 (`p11_keys` `s_wrap`, `test_unwrap_len`), 055 (`p11_objects` `s_find`, `test_public_objects`), 057 (`p11_objects`, `p11_keys` 0x101 rows), 058 (`p11_keys` `s_attrs`), 062 (`s_wrap`, `s_derive`, `test_nested_templates`), 065 (strict table in 4p and `p11_misc` `s_mechs`; the service part is Phase 6), 070 (`p11_lifecycle` `s_preinit`, `p11_misc` `s_error`), 078 (`token/src/ffi/mem.rs`, `p11/src/ffi/apilock.rs`; `test_concurrency_store` under TSan), 081 (`p11_lifecycle` `s_lockout`, `test_pin_length`), 087 (the CONTEXT_SPECIFIC rows of the crypt, sign and keys probes, `test_always_authenticate`), 095 (step 4q, `s_audit_off`, `s_audit_zero`).

**Open at exit:** the older review items (6c L5 and L6, DIV-001's destroy checks, RULE-059's write window; RSA `from_data` done after the exit, below); the 8a FIPS-loop run, which needs `FIPS_DEBS`.

### Fuzzing at exit (2026-11-07)

User: "Fetch once (Recommended)". The host's nightly (rustc 1.101.0-nightly 2026-10-28) and cargo-fuzz 0.13.2 were already installed (preflight), so only `libfuzzer-sys` 0.4.13 and its dependencies were fetched, pinned in `core/fuzz/Cargo.lock`.
- **New `core/fuzz/`:** the Rust side of the legacy C harnesses, with their invariants. `create_attrs` runs `template::parse` on the C harness's template encoding (P2-P11, E1, the truncation pass). `attr_template` runs `strip_octet_string`. `ecdsa_raw` runs `der_to_raw` on any DER, and the raw round trip bit for bit. They are seeded from `fuzz/corpus`. `fuzz_pq_params.c` has no counterpart: the block is three CK_ULONGs read in place.
- **Mutation:** with `strip_octet_string` accepting a short-form length one too long, the C harness's property (a suffix of the input) passed 18.6 M runs. The target now also checks the declared length against the payload, and catches it at once.
- **Runs, 300 s each, no crash, no artifact:** `create_attrs` 21.3 M, `attr_template` 32.0 M, `ecdsa_raw` 25.8 M. Rerun, since the token crate changed in Phase 4: `token_file` 14.1 M, `store_plaintext` 5.9 M (the stored policy and nested templates; in the image, for OpenSSL, with the host's nightly mounted).

## After Phase 4: the review items left open

### RSA `from_data` parameters wiped (2026-11-07)

Recorded at slice 6 (`from_data`'s parameter block holds the RSA private parts `C_CreateObject` imports). `OSSL_PARAM_BLD_to_param` copies each pushed BIGNUM into the array, and `OSSL_PARAM_free` clears only the array's secure block, where a BIGNUM goes when it is secure. OpenSSL 3.5 has no `OSSL_PARAM_clear_free`. `crypto/src/ffi/import.rs` `secure_bn` now builds `from_data`'s BIGNUMs and `ec_from_scalar`'s scalar with `BN_secure_new`, so RSA d, p, q, the CRT parts and an EC scalar are cleared at free. No visible behaviour changes. Test: `imported_bignums_come_from_the_secure_heap` (the flag and the value). Harness `prsa`: 106/106, `nm -D` 63 identical, secure heap test and probe C = hybrid, every p11 step identical less recorded DIVs, contract 10/10, TSan 0, corpus DIFF 7.

### One write per create: RULE-059's write window closed (2026-11-08, DIV-071)

Recorded at slice 6d (review L4): an object's history bits were written after the object itself, so a crash between the two left an imported key reading ALWAYS_SENSITIVE and NEVER_EXTRACTABLE TRUE. The same window held for every attribute set after the add (allowed mechanisms, nested templates, metadata, usage), as in C. The user chose to close all of it ("One write per create (Recommended)"). The token adds an object pending (`object_add_pending`; in memory, out of every file image), its setters change it without writing, and `object_publish` writes it once; a failed publish drops it. The six PKCS#11 create paths use the pair; the legacy C callers keep the plain add. A session object is still published with a file write, because the first harness run (`pend`) showed why: skipping it left the file's next handle behind, so an SO login reload reissued two handles (step 4i, 4 rows) and token files that only ever held session objects stayed header-only (70 lines of step 10's token listing). Recorded harness diff: step 4c's DRBG draws per key pair, 96 → 24 bytes (one 12-byte nonce per write), now compared less DIV-071.

The same run caught a flaky probe: `p11_misc.c` `random 1` checks that a one-byte `C_GenerateRandom` changed a 0xAA byte, which fails one time in 256 (the C side drew 0xAA). It now draws up to four times.

Evidence: cargo workspace 925 passed, 0 failed (repository root mounted, so the DIVERGENCES.md table tests run); harness `pend2`: 106/106, `nm -D` (63 symbols) and NEEDED identical, every PKCS#11 probe (steps 4f to 4n) and the all-mechanisms build identical less recorded DIVs, contract 10/10 both, audit optional C = hybrid, TSan 0 races, corpus 61 same / 7 expected DIFF, token files the known `envrsa` size pair only. Step 4c's new comparison line was checked against `pend2`'s outputs by hand (the expectation equals the hybrid's output), not by a further run.

### Post-Phase-4 review (architecture critic, 2026-11-08: 1cfd1fc, e4eb56b, 69ace55)

Nothing high: no path puts a pending object in a file image, publish and destroy keep memory and file in step, and each of the six create paths publishes once and drops on every error (all of a create runs under the shared API lock, which logout, close and destroy take exclusive). Applied:
- **M1:** a failed publish records OBJECT_DESTROY for each object it drops (best effort), so a failed unwrap or derive no longer ends the log on a success record for a key that never existed.
- **M2:** `object_find` skips pending objects, so another session cannot find, or copy, a key whose restrictions are not all set. A guessed handle still reaches it, from the same process only. shortcut: copy does not refuse a pending source by handle; add a getter if a guess ever matters.
- **M3:** a key pair's halves are published in one write (`fhsm_token_object_publish_pair`), so a failure leaves neither. Step 4c's expectation: 96 → 12 bytes per pair.
- **M4:** tests for the claims the first had not covered: pending objects in neither image nor a find while another object is written, a pending session object gone at logout, a failed publish dropping and recording (`token_props.rs`, the two `*_div071` tests).
- **L1:** `p11_divs.c` DIV-001 case 13 reaches the EV_UNWRAP site (one record through the limit) and a second process finds no key.
- **L2, N2, N3:** comments: a write can fail after its rename; the in-memory commit skips the lock; a pending destroy that fails still removes.
- **L4:** logout drops pending objects.
- **N1:** the failed-destroy drop keeps the find order (`remove`, not `swap_remove`).

Recorded, not applied: **L3**, a failed create's handle can be handed out again after a logout and login (DIV-071's entry); **N4**, RSA n and e also come from the secure heap.

Step 4c's DIV-071 line, checked by hand at e4eb56b, was confirmed by harness `pend3` ("less recorded DIVs same").

Found by the harness run after the fixes (`rev1`), not the review: `p11_divs` and `p11_notinit` set RLIMIT_FSIZE for DIV-001 and DIV-053 with stdout redirected to a file, so on C (whose output is longer) a child's lines were cut at the limit and the parent's verdict joined the cut line: `pend3` read "  derive, aDIV-001: FAIL", and the summary's `^DIV-001: ` grep left DIV-001 out without a word. Both now write through a pipe, which the limit does not cover.

### 6c L6: RSA PKCS#1 v1.5 and X.509 wrap bounds under the harness (2026-11-08)

`p11_misc.c` gains a scenario, `rsa wrap`, so step 4p's all-mechanisms build of C and of the hybrid serves both mechanisms (step 4o's strict build refuses each, both sides). Over p11_keys.c's fixed RSA-2048 key: the size query and a short buffer; v1.5 wraps 245 bytes and refuses 246 (0x62), X.509 wraps 256 and refuses 257; a zero-led key comes back from X.509 one byte shorter (the strip), from v1.5 whole; blobs of 255 and 257 bytes are 0x112; either key in the other's place is 0x68; a junk blob unwraps to the same bytes on both (v1.5's implicit rejection). X.509 blobs and every unwrapped value print whole, v1.5 blobs by length. The 1024-byte cap needs an importable modulus past it: a made-up one is stored by C and refused by the hybrid's public check (DIV-065), so the scenario uses the product of 33 distinct 256-bit primes (8448 bits), which passes: X.509 is 0x114 at the cap, v1.5 wraps 1056 bytes, on both. Harness `l6b`: every row identical, both builds; the summary otherwise as `rev2`, less run-to-run counts.

## Phase 5

### Before slice 1: the characterisation script proved, and the decisions' rows (2026-11-09)

`tests/pki_tools_characterize.sh`, run twice on the all-mechanisms C tree in the image (harness step 5a, run standalone from a worktree of 5d28034): identical, both before the new rows (981 lines) and after (1,231). New section at its end, rows 43 to 64, each on a copy of the database so the rows above keep their bytes:
- **DIV-073:** `--days` abc, 10x, 0, -1, 2147483648 in `issue`, `crl`, `ocsp-respond`. C: `crl` and `ocsp` refuse all but 10x ("--days must be positive.", exit 2); `issue` refuses them at the encoder ("issuing the certificate failed (0x7)", exit 2; 2^31 wraps negative); 10x is 10 in all three (exit 0). Expected diff: the five `issue` refusals change message, the three 10x rows exit 2.
- **DIV-075:** `cms-verify --signer` (its own cert DER and PEM, another cert) is usage, exit 1, on C. `badsid.cms` (the SignerInfo serial's last byte flipped, so the identifier names a certificate the CMS does not carry) verifies on C, exit 0: the composite path ignores the identifier, as the DIV says. Expected diff: 0, 0, 4, and 2.
- **DIV-074:** the race itself is not repeatable on C (a lost update is intermittent), so it stays for slice 5's harness test, against the hybrid only. The transcript holds the lock instead (`flock -x` on the database around the tool): C revokes, numbers a CRL and answers OCSP, exit 0 each; the target waits 10 seconds and exits 2 with the database unchanged.

The script now also needs `python3` (to build `badsid.cms`) and `flock`, and checks for both.

### Slice 0: the loader, pkiops_load to _unload, the call log (2026-11-10)

**What moved.** New crate `pqhsm-pkiops` (`pkiops/`, staticlib + rlib). Safe (`src/lib.rs`): the table of the 31 module functions the tools call, in `p11_util.h`'s field order with their slot numbers (`FUNCTIONS`); `p11_resolve_slot_e` and `p11_label_of` (`resolve`, `label_of`); the call log's summaries (`calllog`); `struct p11_err` (`Error`, cut at 4,095 bytes as vsnprintf cuts it). `src/ffi/`: `p11_load_module_e` (dlopen, `C_GetFunctionList` or the per-symbol fallback), the 31 `w_*` wrappers, and `pkiops_load`, `_open`, `_close`, `_unload`, `_set_call_log`.

**How the C not yet ported reaches the module** (until slice 5, which deletes the shim). It calls through `p11_util.h`'s `static` table `p11`, which no other file can reach. `pkiops/shim/pkiops_tu.c` includes `tools/pkiops.c` unchanged, renames C's five copies (`#define pkiops_load pqhsm_c_pkiops_load`, ...; nothing in `pkiops.c` calls them, checked by grep) and adds `pqhsm_c_pkiops_install`, through which the Rust loader fills `p11` with its wrappers, or clears it. So every call, from Rust or C, goes through one wrapper and one log, as C's did. A `_Static_assert` on the table's size and a unit test against `p11_util.h` (field order and every `P11_SLOT_*`) keep the copy honest, as `tests/test_p11_loader.c` does for the header's.

**Build.** `hybrid.mk` links the five tools and the six `test_pkiops*` against `libpqhsm_pkiops.a`, which carries `pqhsm-pki`'s C ABI too (the composite and revocation code their links took from `pqhsm-module`), compiling the shim in place of `tools/pkiops.c`. The legacy recipes name `tools/pkiops.c` literally, so the eleven are overridden (make prints "overriding recipe" for each). `tools/fhsm-gui` stays pure C until slice 6.

**Deviations from PHASE5_PLAN.md §2 slice 0.**
- No Rust forwarders for the functions not yet ported: C keeps exporting them, under their own names, from the shim's object, and each slice renames the ones it takes. Forwarders would have been about 60 `extern` declarations that each slice deletes, for the same link.
- No `pqhsm-cli` crate yet: an empty one proves nothing. It comes with its first binary, `fhsm-csr`, in slice 1.

**Kept from C.** Every message; the check order of the loader (the first missing function named, in table order); a function the module leaves unset stays unset in C's table, not a wrapper around NULL; the mechanism queries not looked for on the fallback path; the library never dlclose'd. **Differences, none reachable through the tools:** a call through an unset entry aborts instead of jumping to NULL; a second `C_GetSlotList` answer larger than the buffer is cut to the buffer (C read past it); a NULL `p11_err` or slot output is not written through.

**Evidence (standalone, before the harness).**
- `tests-support/hybrid/pkiops_calllog.c` (harness step 5b): every call record and `p11_err` through `tools/pkiops.c` and through `pqhsm-pkiops`, both over the C module, so a difference can only be the loader's: the two load refusals (no file; `libc.so.6`, which exports neither entry point), each intent with and without `--slot`, two tokens (the refusal that lists them by label), a wrong PIN, keys, CSR, root, issue, sign and verify, AES key, file encryption, objects, attributes, destroy, slots, a reload and the log turned off. 299 lines, 28 of the 31 functions logged (the other three, `C_GetMechanismList`, `C_GetMechanismInfo`, `C_DigestInit`, nothing in `pkiops.c` calls), identical.
- The six `test_pkiops*`, hybrid against C (all-mechanisms): all PASS; logs identical but `test_pkiops`'s, whose 14 extra lines are the module's integrity NOTE after each re-initialise (DIV-035, which step 4g already suppresses); 47 calls logged on both.
- `pki_tools_characterize.sh`, hybrid tools and module against C: 6 lines differ, all DIV-059's PIN length (4..64 → 8..64).
- Cargo: workspace 931 passed, 0 failed (928 + 3 new); clippy `-D warnings` clean for the workspace and for `pqhsm-pkiops --features ffi`.
- Harness `p5s0` (working tree on 84b9e52): 106/106, `nm -D` (63 symbols) and NEEDED identical, every PKCS#11 probe and the all-mechanisms build identical less recorded DIVs, contract 10/10 both, TSan 0 races, corpus 61 same / 7 expected DIFF, token files the known size pair only. Step 5b: hybrid tools on the C module vs C identical; on the hybrid module vs C less DIV-059 identical; call log 227 records, identical. Wycheproof and FIPS skipped (no caches), as in `rev2`.

### Slice 1, the pilot: `fhsm-csr` (2026-11-10)

**What moved.** The twelve `pkiops.h` functions `fhsm-csr` calls: `pkiops_parse_slot`, `_alg_name`, `_alg_list`, `_alg_parse`, `_alg_digest`, `_key_alg`, `_session_user`, `_session_close`, `_keygen`, `_keygen_alg`, `_csr`, `_root`, with the helpers behind them (`p11_find_one_e`, `get_attr`, `get_ulong`, `alg_of`, `point_of`, `spki_of`, `tok_sign`, `token_signer`). Safe: `pkiops/src/keys.rs` (the `ALG` table, `point_of`, the SubjectPublicKeyInfo DER), `strtol` and `parse_slot` in `lib.rs`. `pkiops/src/ffi/ops.rs`: the module calls, as safe functions for Rust callers and under the C names. `tools/fhsm-csr` is now `pqhsm-cli`'s binary (`cli/src/bin/fhsm-csr.rs`); `cli/src/lib.rs` holds what the other tools will share (the PIN, `atoi`/`atol`, `fail`, `perror`, PEM).

**How.**
- The request and root are still built by `pqhsm-pki`, through the same C ABI C called (`fhsm_pki_csr`, `fhsm_pki_selfsigned`, `fhsm_composite_spki`, `fhsm_pki_ecdsa_raw_to_der`), so their argument checks (serial and days > 0, the buffer's room) are one copy.
- `spki_of` built each key with `EVP_PKEY_fromdata` then wrote it with `i2d_PUBKEY`. The port writes the SubjectPublicKeyInfo by hand from the same attributes and has OpenSSL read it (`d2i_PUBKEY`, which checks the point or the length as `fromdata` did) and write it again, so the bytes are OpenSSL's as before, with three libcrypto calls instead of the parameter builder.
- The shim renames the twelve. C not yet ported that calls one (`alg_of`'s message calls `pkiops_alg_list`; `pkiops_keygen` calls `pkiops_keygen_alg`) calls the C copy, still in the shim's object; nothing outside it reaches them.
- `pqhsm-pkiops`'s feature `ffi` became `shim`: the module calls are always compiled (the CLI needs them), and only the hand-over to `pkiops_tu.c` needs that file linked.
- `fhsm-csr` restores SIGPIPE's default disposition first: Rust's runtime ignores it, which would turn `fhsm-csr csr ... | head -c1` from C's death by signal into a write error and exit 2.
- `--days` and `--serial` keep `atoi` and `atol` (glibc's: `(int)strtol` and `strtol`): DIV-073 is `fhsm-ca`'s.

**DIV-072 (done here, shared by the later tools).** `pqhsm_cli::pin`: FHSM_PIN as C reads it; unset or empty with stdin a terminal, `fhsm-csr: user PIN: ` on stderr with echo off (ECHONL keeps the newline) and a line read; otherwise C's message and exit 1. An empty answer is "not set". The PIN is a `Zeroizing` buffer, dropped after `C_Login`. Recorded limit (a `shortcut:` comment): a signal while it waits leaves echo off, as `getpass(3)` does.

**Evidence (standalone, before the harness).**
- `pkiops_calllog.c`, C `pkiops.c` against Rust over the C module: 299 lines identical, now with the Rust sessions, wrong-PIN refusal, composite and ECDSA key pairs, `key_alg`, the composite root and the ECDSA request on the Rust side, call for call.
- `test_pkiops*` (all-mechanisms, hybrid): all PASS; logs as C's but `test_pkiops`'s 14 DIV-035 lines, as at slice 0. `test_pkiops_algs` drives every algorithm through `keygen_alg`, `csr` and `root` from C.
- `pki_tools_characterize.sh`, hybrid tools and module against C less DIV-059: identical.
- The prompt, on a pseudo-terminal (`tests-support/hybrid/pin_prompt.py`, harness step 5b): asked, PIN not echoed, exit 0 with the right PIN, 2 (`C_Login failed`) with a wrong one; without a terminal, C's message and exit 1 (the script's "csr without FHSM_PIN" row).
- Cargo: workspace 937 passed, 0 failed (6 new: `strtol` and `parse_slot` against C's edge cases, the table against `tools/pkiops.c`, `point_of`, the DER, PEM and glibc's `atoi`); clippy `-D warnings` clean for the workspace and for `pqhsm-pkiops --features shim`.
- Harness `p5s1` (working tree on 76da657): the summary is `p5s0`'s line for line but three. Step 5b gains "PIN prompt (DIV-072): asked, PIN not echoed, rc=0". "C reading Rust-written vs C-written" lists 4 lines, not 2: two size-only pairs (1 and 5 bytes; every other field equal) on tokens holding freshly generated RSA and ECDSA keys, whose DER length varies run to run; `p5s0` had one such pair. The corpus has 9893 records, not 9803, on the C side as on the hybrid, from `test_cbc_pad_oracle` and `test_concurrency_store`, whose record counts follow timing; both were already among the 7 expected DIFFs. `make tests` 106/106 ran `tests/fhsm_crypt_cli.sh` on the Rust `fhsm-csr` (`ocsp_delegated.sh`, its `ocsp-delegated` target, is not in the harness).

### Slices 0-1 review (architecture-critic, 2026-11-10)

Range `84b9e52..a2accb4`. Three HIGH, three MEDIUM, two LOW, nits; each checked against the code. Fixed in slice 2's change unless the row says otherwise.

| # | Finding | Done |
|---|---|---|
| H1 | DIV-072's "wiped" was false: the prompt read through `io::stdin()`, whose process-wide 8 KiB buffer kept the PIN | Fixed: `read_line_unbuffered` reads fd 0 a byte at a time into a `Zeroizing` buffer reserved up front (1024 bytes; a longer line is cut, and fails the module's length check). DIV-072 gains an "As built" line: the environment PIN stays in the environment, as in C. |
| H2 | The safe API lived in `ffi` and copied C's out-parameters (`csr(.., der, len)`, a 32 KiB buffer in the CLI) | Fixed: the safe operations are `pkiops/src/ops.rs` at the crate root (`load`, `open`, `close`, `unload` re-exported there); `ffi/capi.rs` holds only the C-ABI shims. `ops::csr` and `ops::root` return `Vec<u8>`; the C exports call `csr_into`/`root_into` with the caller's buffer. Newtype handles (slot, session, object) wait for slice 3, as the review allows. |
| H3 | Signing goes Rust → `pqhsm-pki`'s C ABI → C callback → Rust | Slice 4: make `pqhsm_pki`'s safe `x509::csr` and friends public, pass a closure signer, delete `tok_sign`; the serial and days checks move into the Rust. |
| M1 | Nothing checked the shim's rename list | Fixed: test `exports_match_shim_renames` (the `extern "C" fn pkiops_*` in `src/ffi/` against the shim's `#define`s). |
| M2 | Raw-pointer hygiene | `der_buf`'s slice over a possibly uninitialised caller buffer: fixed, the pointer goes to the encoder untouched. `pkiops_set_call_log`: now `unsafe`. The PIN arguments share `pin_arg`, which aborts on NULL with a length where C passed NULL to the module (`CKR_ARGUMENTS_BAD`): a caller contract violation; none of the callers does it, kept and recorded here. `put`, `fail`, `out`, `any`, `mech`, `types` as `unsafe fn`: with H3 in slice 4, when the boundary shrinks. |
| M3 | `token_signer` always fetches the SPKI; C's CMS-sign path (`want_spki=0`) does not | Slice 4, with CMS sign. |
| L1 | `pin_prompt.py` could hang | Fixed: `signal.alarm(30)`. |
| L2 | Unrecorded benign differences | Recorded: the prompt goes to stderr (DIV-072 "As built"); `fhsm-csr` exits 2 on a DER write error (ENOSPC) where C's unchecked buffered `fwrite`/`fclose` exit 0; the composite `CKA_VALUE` read is clamped to its buffer where C read past it. |
| nits | `pki_algid(alg as i32)` relies on `Alg`'s order; `real!` looks names up at run time; one `unsafe` without SAFETY | With slice 3, which adds to `keys.rs` and the wrappers. |

### Slice 2: `fhsm-token` (2026-11-10)

**What moved.** `pkiops_token_info` and `pkiops_token_init` (`pkiops/src/ops.rs`; the plan's count of 6 included `parse_slot` and the slot resolution, which moved earlier). `tools/fhsm-token` is `pqhsm-cli`'s binary (`cli/src/bin/fhsm-token.rs`): C's usage, flags, messages and exit codes (1, 2, 5), and C's calls in C's order, including the second `pkiops_token_info` before the `--force` refusal. The review's H2 reshaping (above) lands in the same change, so `fhsm-csr` now calls `ops::csr`/`ops::root` for a `Vec`.

**How.**
- `CK_TOKEN_INFO` is a `#[repr(C)]` struct (test: 208 bytes, `ulMaxPinLen` at 136, as `struct tok_info` on LP64); `struct pkiops_token_info` is the same `TokenInfo` the safe function returns, so the C export copies it out whole. `field` trims trailing spaces and NULs as C's does.
- `token_init` pads the label to 32 spaces, then `C_InitToken`, `C_OpenSession`, `C_Login` as SO, `C_InitPIN`, `C_CloseSession`, each failure C's message and code.
- DIV-072 for both PINs: `pqhsm_cli::pin` now takes C's whole "not set" message (`fhsm-token`'s are three lines). SO PIN first, then the new user PIN, each asked only if its variable is unset; both wiped after `C_InitPIN`.

**Evidence.**
- `pki_tools_characterize.sh` (info on an empty slot, init without `FHSM_SO_PIN`, a short PIN, `--pin` refused, init, init again without `--force`, info), hybrid against C: identical on the C module, identical less DIV-059 on the hybrid module.
- `pkiops_calllog.c` drives `pkiops_token_init` on two slots and `pkiops_token_info` through the C ABI: C and Rust 227 records, identical.
- New harness check (step 5b): `fhsm-token init` on a terminal with neither PIN set, then a login with the PIN it set: "asked 2 times, PIN not echoed, rc=0 login with it rc=0".
- Cargo: workspace 939 passed, 0 failed (new: `exports_match_shim_renames`, `token_info_as_c`); clippy `-D warnings` clean for the workspace and for `pqhsm-pkiops --features shim`. `cargo fmt --check` flags only `token/tests/token_props.rs`, untouched since `2e6653b`.
- Harness `p5s2` (`run3`, working tree on a2accb4): `p5s1`'s summary but the new check, and the run-to-run lines: "C reading Rust-written" 2 lines (as `p5s0`; `p5s1` had 4), corpus 9630 records (`p5s1` 9893; timing-dependent `test_cbc_pad_oracle` and `test_concurrency_store`, among the 7 expected DIFFs). `make tests` 106/106.

**Not covered by a golden row:** `init --force`, a `--label` over 32, `--so-pin` refused, init without `FHSM_PIN`. Each is C's code path line for line; rows can go into the characterisation script when it is next regenerated.

### Slice 3: `fhsm-crypt` and `cms_env` (2026-11-10)

**What moved.** The twelve `pkiops.h` functions `fhsm-crypt` calls: `pkiops_keys`, `_objects`, `_obj_class_name`, `_object_attrs`, `_destroy`, `_skey_name`, `_skey_list`, `_skey_parse`, `_keygen_secret`, `_encrypt_file`, `_encrypt_file_for_cert`, `_decrypt_file`; and all of `tools/cms_env.c`. Safe: `pkiops/src/objects.rs` (listing, `show`'s attribute lines, delete, secret keys and the OAEP pair), `pkiops/src/cms_env.rs` (AuthEnvelopedData's head and tail, written and read, pure Rust), `pkiops/src/envelope.rs` (the files: AES-GCM and RSA-OAEP through the `openssl` crate, wrap, unwrap and OAEP decryption on the token). `keys.rs` gains the `Skey` table. `tools/fhsm-crypt` is `pqhsm-cli`'s binary (`cli/src/bin/fhsm-crypt.rs`). `tools/cms_env.c` stays on the C links: the C copies in the shim still call it.

**How.**
- The records (`struct pkiops_key`, `_object`, `_attr`) are `#[repr(C)]`, sizes checked by a test and against `pkiops.h` with a C compiler (112, 152, 248). The C exports `calloc` the arrays the C callers `free`: NULL for no keys or objects, as C's `realloc`-grown lists; room for 40 attribute lines, as C's.
- C's fixed fields and 200-byte comma lists are kept, cut as `snprintf` cuts them (`fill`, `append_capped`: a piece that does not fit leaves its cut text, which a later piece that fits writes over), so `show` prints what C printed for a list that overflows.
- Optional module functions (`C_DestroyObject`, `C_GenerateKey`, `C_Encrypt*`, `C_Decrypt*`) are checked with `ffi::has`, C's `if (!p11.X)`.
- A certificate's subject and issuer still come from `X509_NAME_print_ex` (bound by hand: `openssl-sys` lacks it) with C's flags, `XN_FLAG_ONELINE & ~ASN1_STRFLGS_ESC_MSB` (0x82031b, a test derives it); serial and dates from the same libcrypto calls.
- `envelope.rs`: OpenSSL's `CipherCtx` (AES-GCM, 64 KiB chunks, 12-byte nonce, 16-byte tag) and `PkeyCtx` (OAEP, SHA-256, MGF1-SHA-256); the subjectKeyIdentifier is SHA-1 over the SubjectPublicKeyInfo's key bits, and issuer-and-serial is the issuer's DER plus the serial's TLV taken from the certificate's own DER (a test with a serial needing a leading zero). Keys and buffers are `Zeroizing`. Output goes to `mkstemp`'s file beside the destination (0600), `fsync`ed, `close`'s result checked, renamed only once complete (for decryption, once the tag verified), removed otherwise.
- `pkiops_decrypt_file` writes `used` when the key is found, as C does, before the content is decrypted, an empty label included.
- `read_cert` opens the file as `BIO_new_file` does: an open that fails is "cannot read" (2); once open, a read that fails (a directory) is "not a certificate" (1), as in C.
- `fhsm-crypt` holds its stdout as C's stdio does: on a terminal each line goes out before the stderr message that follows it (the list before "nothing destroyed", an object's lines before a later object's error); otherwise once, at exit. Widths (`%-32s` and the rest) are padded in bytes: labels need not be UTF-8.

**Deliberate differences (malformed input or a broken module; no golden row reaches them):**
- `cms_env` refuses a recipient whose TL runs past the RecipientInfos SET ("a malformed recipient"); C's unsigned subtraction wrapped and let it through to the next check. The reader is panic-free (a test feeds every prefix of a good head).
- A module that answers `C_FindObjects` with more handles than it was given room for gets 16 read; C read past its array.
- Writes are unbuffered: on ENOSPC the message is "cannot write OUT" or "cannot encrypt into OUT" as the failing write is reached; C's buffered `fwrite` usually reported it at the flush in `temp_finish`. Same code (2), same cleanup.

**Review nits deferred to slice 3:**
- `pki_algid(alg as i32)` relying on `Alg`'s order: unchanged. `keys::tests` holds the order to `tools/pkiops.c`'s table, not to `pqhsm-pki`'s; the call goes with H3 in slice 4.
- `real!` looking names up at run time: unchanged; one index per call, only on the tools' path.
- The missing SAFETY comment: `clippy::undocumented_unsafe_blocks` flags every C-ABI argument read in `capi.rs`, which the crate documents in each function's `# Safety` section instead. Not changed.
- Newtype handles: still raw `c_ulong` (`Handle`, `SlotId`). The review below rejects the earlier reason (H3 does not change the safe signatures). They are left to their own change before slice 4, so this slice's diff stays a port. See the review's M4.

### Slices 2-3 review (architecture-critic, 2026-11-10)

Range `a2accb4..03ef0f2` plus slice 3's working tree. One HIGH, four MEDIUM, four LOW, nits; each checked against the code. Fixed before slice 3's commit unless the row says otherwise.

| # | Finding | Done |
|---|---|---|
| H1 | `fhsm-crypt` wrote stdout only at exit, so on a terminal "nothing destroyed. Add --yes" came above the list it refers to (C's stdout is line-buffered there); the note claimed parity | Fixed: on a terminal, stdout is written before each stderr line that can follow it (`show`'s per-object error, `delete`'s warning). Note corrected. |
| M1 | `pkiops_keygen_secret` aborted on an out-of-range key type; C returns 1, "no such key type" | Fixed: C's check and message. |
| M2 | `--cert` on a directory: Rust exit 2 "cannot read", C exit 1 "not a certificate" | Fixed: open, then a read whose failure leaves nothing to parse. |
| M3 | No harness evidence under slice 3 | Harness `p5s3` below. |
| M4 | Newtype handles deferred on a wrong reason | Reason corrected. They wait for their own change before slice 4 (decision recorded at the commit). |
| L1 | "Panic-free" was tested on prefixes only | Fixed: every single-byte XOR (0x01, 0x80, 0xFF) of a KEK, an SKI and an issuer-and-serial file, head and tail. |
| L2 | `used` not written for a found key with an empty label when decryption then fails | Fixed: `decrypt_file` reports the key found (`Option`), not inferred from the label. |
| L3 | Carried from C: decrypt pass 1 tries OAEP decryption with every RSA private key, signing keys included, relying on the module to refuse | Kept for parity. Phase 6 candidate: skip keys whose `CKA_DECRYPT` is false or whose allowed mechanisms omit OAEP. |
| L4 | Carried from C: "never written over" is a stat then `rename`, which replaces a file created between them | Kept for parity. Phase 6 candidate: `renameat2(RENAME_NOREPLACE)`. |
| nits | `cert_attrs` wider `unsafe` than the one unbound call; `Option<Option<[u8; 20]>>` for C's three-state `have`; a partial head read dropped after EIO; two `strerror`s, `libc::strerror` not thread-safe for the GUI's threads (as in C) | Not changed in this slice; with the newtype change. |

**Evidence (slice 3).**
- `pki_tools_characterize.sh` gains an fhsm-crypt section (appended; 1998 lines): the refusals, keygen of all four kinds, list and show, encryption by AES-128, AES-256 and the OAEP pair and for certificates (a token RSA signer's; an OpenSSL one without subjectKeyIdentifier, named by issuer and serial, which `openssl cms -decrypt` opens), the altered file (exit 4, nothing left behind), and delete. Two C runs identical (handles need no mask); hybrid tools against C identical on the C module, identical less DIV-059 on the hybrid module.
- `pkiops_calllog.c` drives every slice 3 function through the C ABI (each key kind, both recipient kinds, the certificate's holder, the refusals, every object's fields and attribute lines, a stale handle): C and Rust 684 records, identical. Its paths are now relative to the token directory: `run4` differed in 3 lines only by the mktemp name inside messages.
- DIV-072 check (step 5b): `fhsm-crypt keygen` on a terminal without FHSM_PIN: "asked, PIN not echoed, rc=0".
- `test_pkiops_objects`, `_secret`, `_envelope`, `_envelope_rsa` and `tests/fhsm_crypt_cli.sh` run against the Rust in `make tests`, 106/106.
- Cargo: workspace 947 passed, 0 failed (new: the records' layout, the snprintf cuts, curves and name flags, the `Skey` table, cms_env's round trips, writer bytes, refusals and single-byte mutations, issuer-and-serial and the SKI). Clippy `-D warnings` clean for the workspace and for `pqhsm-pkiops --features shim`.
- Harness `p5s3` (`run5`, working tree on 03ef0f2): `p5s2`'s summary but the new fhsm-crypt prompt line and the run-to-run corpus count (9593 records; `run4` 9767, `p5s2` 9630; timing-dependent, among the 7 expected DIFFs). "C reading Rust-written" 2 lines, as `p5s2`.

### Before slice 4: newtype handles (2026-11-10; slices 0-1 review H2, slices 2-3 review M4)

`ops::Slot`, `ops::Session` and `ops::ObjHandle`: `#[repr(transparent)]` wrappers over `c_ulong`, with `Display` as the number. They are the safe API's types: `open` returns a `Slot`; `token_info`, `token_init` and `session_user` take one; `session_user` returns a `Session`, which every operation takes; `keygen_alg`, `keygen_secret`, `destroy`, `object_attrs` and the `handle` fields of `objects::Key` and `objects::Object` hold `ObjHandle`s. The records' layout is unchanged (`records_as_c` still passes). Each public function unwraps once at its top; the internal helpers and the module wrappers stay raw. The C exports wrap at the boundary, since `pkiops_handle` is one type in C. A `compile_fail` doctest on `objects::destroy` shows that a swapped session and object no longer compile. No behaviour change: cargo 947 passed, 0 failed, plus the doctest; clippy clean, also with `--features shim`. The harness is run with slice 4. Not done here: the review nits (the narrower `unsafe` in `cert_attrs`, a single `strerror`, the three-state `have`); they stay listed against slice 4.

### Slice 4: `fhsm-sign` (2026-11-10)

**What moved.** The twelve `pkiops.h` functions `fhsm-sign` calls that were still C: `pkiops_hash_begin`, `_update`, `_end`, `pkiops_sign_begin`, `_update`, `_end`, `pkiops_verify_begin`, `_update`, `_end`, `pkiops_cms_sign`, `_cms_digest`, `_cms_verify`. Safe: `pkiops/src/sign.rs` (`Hash`, `Signing`, `Verifying`, `cms_sign`, `cms_digest`, `cms_verify` with `Verdict`, `read_der` = C's `slurp_der`, `describe_cert`). The C exports and the renames as before; `tools/fhsm-sign` is `pqhsm-cli`'s `fhsm-sign` (`hybrid.mk`).

**How.**
- `Hash` is OpenSSL's `EVP_MD_fetch` and `EVP_MD_CTX`, through the `openssl` crate; `pkiops_hash_end` frees the hash whatever happens, as C's, which the GUI relies on.
- C's `g_stream_alg` is `capi.rs`'s `STREAM_ALG` (set by a successful begin; 0, the composite, before any). The safe API carries the algorithm in `Signing` and `Verifying` instead.
- ECDSA: the signature out is DER (`ops::ecdsa_der`, fhsm_pki's encoder after `fhsm_pki_ecdsa_raw_to_der`'s checks); the signature in is parsed whole by `d2i_ECDSA_SIG` and padded with `BN_bn2binpad`, and a signature that is not one still ends the operation with zeros, as C.
- `fhsm-sign` keeps C's order: the signature or certificate files, then the input, then the PIN, the module and the operation; `cms` reads and digests all of its input before the PIN. Writes go through a 4096-byte buffer as glibc's stdio, the file's close checked ("close: ..."), standard output's flush not.
- H3 (slices 0-1 review): `pqhsm-pki`'s `ffi::x509` is public, and every builder (request, root, CMS) is called with a closure signer, `TokenSigner::sign`; `tok_sign`, `fhsm_pki_signer_t` and the C-ABI round trip are gone from `pqhsm-pkiops`. `fhsm_pki_selfsigned`'s serial and days checks are `root_into`'s, and `signed_by` writes the caller's buffer as fhsm_pki's `emit` (the length back once built, BUFFER_TOO_SMALL past the room). M3: `token_signer` looks up the public key only when the builder wants the SPKI (`cms` does not, as C's `want_spki = 0`). M2's rest: `put`, `fail`, `out`, `any`, `mech`, `types` are `unsafe fn`.
- DIV-075 as decided; "As built" in `DIVERGENCES.md`.

**Deliberate differences (no golden row reaches them):** a `--signer` file with bytes after the certificate is "not a certificate" (exit 2). A hash name EVP cannot fetch, or not UTF-8, is "digest init failed" as C's NULL fetch.

**Not done here.** The newtype change's nits (a narrower `unsafe` in `cert_attrs`, one `strerror`, the three-state `have`) move to slice 5. No test reaches the C ABI's -1 for a composite CMS whose SignerInfo names another certificate (what the GUI sees); the transcript row covers the tool.

### Slice 4 review (architecture-critic, 2026-11-10)

No HIGH, one MEDIUM, four LOW, nits; each checked against the code. Fixed before the commit unless the row says otherwise.

| # | Finding | Done |
|---|---|---|
| M1 | `--out`'s close was not checked: on NFS or quota a failure at close left a truncated signature and exit 0, where C exits 2 "close: ..." | Fixed: a 4096-byte `BufWriter`, then `into_inner` and `close(2)`, each failure `perror("fhsm-sign: close")`. |
| L1 | Standard output line-buffered: a write to `/dev/full` exited 2 or 0 by the signature's bytes; C ignores `fflush` | Fixed: fd 1 through the same buffer, flush ignored. |
| L2 | `--signer` accepted a certificate with bytes after it, then exit 4 against its own signer | Fixed: `cert_subject` requires the whole input (a test). |
| L3 | DIV-072's slice 4 line said `cms` asks once its input is open; it asks after reading it | Fixed. |
| L4 | No test of the C ABI's new -1 (badsid composite) | Not done; listed above. |
| nits | `Hash._md`; the 96-byte zero buffer; `read_sig` beside `read_der`; `say` twice; `RV_*` repeated | First two fixed; `pqhsm-pki`'s `rv` is crate-private; the rest left. |

**Evidence (slice 4).**
- `pki_tools_characterize.sh` (unchanged, 1998 lines; C runs identical): the Rust `fhsm-sign` on the C module matches C less DIV-075, and on the hybrid module C less DIV-059 and DIV-075, both identical. The DIV-075 expectation is `tests-support/hybrid/div075_expect.py`: the signer lines on the three rows that verify, the `--signer` rows as options instead of usage (exit 0, 0, 4), the badsid row exit 2, `--signer` in the usage.
- `pkiops_calllog.c` drives every slice 4 function through the C ABI (ECDSA wrong data and non-DER, the composite and RSA-PSS streamed, the digests and their refusals, a CMS signed, named and checked three ways, the refusals): C and Rust 875 records, identical.
- DIV-072 check: `fhsm-sign sign` on a terminal without FHSM_PIN: "asked, PIN not echoed, rc=0".
- `test_pkiops_algs` and `pki_tools_algs.sh` against the Rust in `make tests`, 106/106; `pki_artifacts` 21 DER files, 0 differ; openssl CLI 18 ok each.
- Cargo: workspace 952 passed, 0 failed (new: digests, ECDSA DER parsed whole, `read_der` as `slurp_der`, CMS verdicts on garbage, a certificate with trailing bytes). Clippy `-D warnings` clean for the workspace and for `pqhsm-pkiops --features shim`.
- Harness `p5s4` (`run8`, the final tree; `run6` before the review fixes and H3 the same): `p5s3`'s summary but the new prompt line, the call log's 875 records, and run-to-run noise (corpus 9628 records, `run6` 10265; "C reading Rust-written" 2 lines, RSA-keyed token sizes differing by 1-3 bytes either way, `algs` and `envrsa`).

### Slice 5: `fhsm-ca`, and the last of `pkiops.h` (2026-11-11)

**What moved.** `pkiops_issue`, `_crl`, `_ocsp` (`pkiops/src/ca.rs`, over the closure signer), `pkiops_slots` (`ffi::slots`), and `pkiops_sha512_begin`, `_update`, `_end`, which no tool or test calls but `pkiops.h` declares (found by the new export test; thin wrappers over `Hash`). `tools/fhsm-ca` is `pqhsm-cli`'s `fhsm-ca` (`cli/src/bin/fhsm-ca.rs`), over `pqhsm_pki::revocation` for the database and `check_responder`. With every `pkiops.h` function Rust, `pkiops/shim/pkiops_tu.c`, the `shim` feature, the C `p11` table hand-over and the three wrappers only that C used (`C_DigestInit`, `C_GetMechanismList`, `C_GetMechanismInfo`; `FUNCTIONS` still lists them, so a module's load is refused as before) are deleted, and `test_pkiops*` link no `tools/pkiops.c` or `tools/cms_env.c` (`hybrid.mk`). `tools/fhsm-gui` keeps its legacy recipe, all C (slice 6).

**How.**
- `ops::signed_by` is `with_signer` (the token signer as a closure, any builder) plus `emit_into` (fhsm_pki's `emit`); `issue` maps the proof-of-possession refusal (0xC0) to "not valid", nothing written, before the emit. Serials come from `C_GenerateRandom` on the session, as `p11_rng`. `fhsm_pki_issue`'s and `_crl`'s `days <= 0` checks are the Rust's, after the key lookup, as C.
- `pqhsm_pki::ffi::x509::ocsp_for` is what `fhsm_ocsp_answer_ex`'s encoder did through `fhsm_pki_ocsp`'s C ABI (the same refusals and room); that C ABI's closure now calls it too. `to_db` is public for the C ABI's `fhsm_rev_db_t`.
- `cli/src/lib.rs` gains `fill` (from `fhsm-sign`) and `write_der` (from `fhsm-csr`'s `emit`, which `fhsm-ca`'s is).
- DIV-072, 073, 074 as decided; each has its "As built (slice 5)" in `DIVERGENCES.md`. DIV-074 after the review: `crl` reserves its number under the lock and signs after it (user: "Reserve, then sign (Recommended)"), and the Target is reworded to "no lock file appears; a writer on a missing database creates it" (user: "Keep, reword Target (Recommended)").
- Harness: `phase5_expect.py` (was `div075_expect.py`) adds DIV-073's fifteen rows and DIV-074's three locked rows and `lock.db` as copied; `inner.sh` adds `fhsm-ca`'s PIN prompt and `race_ca.txt` (twelve revokes at once on a missing database, four CRLs at once, compared with the expected line); `pkiops_calllog.c` drives every slice 5 function and refusal through the C ABI; the two `nm` checks on `tools/fhsm-ca` look for the Rust `Db::load` and `x509::issue`, which it now calls without the C ABI.

**Deliberate differences (no golden row reaches them):** `pkiops_ocsp` clears `*resp`, `*resp_len` and `*stats` first, also when the key lookup fails, where C cleared them only after it. A non-UTF-8 path in an OCSP or responder message is printed with U+FFFD where C printed its bytes.

**Not done here.** RULE-021/022 over the database (PHASE5_PLAN.md §4) was not a separate run at slice 5 (done after slice 6, `rule021_dates.sh`: see the exit table). The GUI still writes the database without the lock (DIV-074; slice 6).

### Slice 5 review (architecture-critic, 2026-11-11)

No HIGH, four MEDIUM, four LOW, three nits; each checked against the code.

| # | Finding | Done |
|---|---|---|
| M1 | An exclusive `DbLock` on a dangling link went ahead unlocked: the path loaded as an empty database, so two revokes could lose one | Fixed: refused, "cannot lock PATH: strerror"; a test. |
| M2 | The C GUI writes the database without the lock | Recorded in DIV-074; slice 6. |
| M3 | `crl` held the lock across module load, login and signing, so a slow module made `revoke` fail | Decided: the number is reserved under the lock and the list signed after it; DIV-074. |
| M4 | DIV-074's Target said "no new file appears"; a writer creates a missing database | Decided: Target reworded. |
| L5 | The comment on gaps in CRL numbers did not match the code | Rewritten with M3. |
| L6 | The race check was printed, not compared | Fixed: same/DIFF against the expected line; with M3 no CRL holds the lock across its login. |
| L7 | The 10 s wait restarted on each inode re-check | Fixed: one deadline. |
| L8 | The lock test lacked the create race and the dangling link | Fixed: both. |
| nits | three behaviours for non-UTF-8 paths; the export test is textual; the notes still described the shim | The third fixed; the first two left. |

**Evidence (slice 5).**
- `pki_tools_characterize.sh` (unchanged, 1998 lines; C runs identical): the Rust `fhsm-ca` (and the other four) on the C module match C less DIV-073 to 075, on the hybrid module C less DIV-059 and DIV-073 to 075, both identical. The expectation is `tests-support/hybrid/phase5_expect.py`: the fifteen `--days` rows refused ("--days must be positive.", exit 2, before the module), the three rows run under `flock -x` refused after 10 s with nothing changed, and `lock.db` as copied (`crlNumber 1`, one entry).
- `race_ca.txt`: twelve revokes at once on a missing database, all kept; four CRLs at once, numbers 1 to 4, `crlNumber 4`: same as expected.
- `pkiops_calllog.c` drives every slice 5 function through the C ABI (issue with every option, a request whose signature does not match, days 0, no such key, 16 bytes of room; CRLs over one entry and none and their refusals; an OCSP answer and its refusals; SHA-512): C and Rust 940 records, identical.
- DIV-072 check: `fhsm-ca crl` at a terminal without FHSM_PIN: "asked, PIN not echoed, rc=0".
- `test_pkiops*` linked against `pqhsm-pkiops` alone (no `tools/pkiops.c`, no `tools/cms_env.c`): `make tests` 106/106; `pki_artifacts` 21 DER files, 0 differ; openssl CLI 18 ok each. The `nm` checks find the Rust `Db::load` and `x509::issue` in `tools/fhsm-ca`.
- Cargo: workspace 954 passed, 0 failed (new: `div074_lock` with the create race and a dangling link, `fhsm-ca`'s `--days` parser, `exports_are_pkiops_h` in place of the shim's rename test). Clippy `-D warnings` clean for the workspace.
- Harness `p5s5` (`run10`, the final tree; `run9` before the review fixes the same but for the two `nm` checks): `p5s4`'s summary but the new rows, and run-to-run noise (corpus 9597 records; "C reading Rust-written" 2 lines, RSA-keyed token sizes).

### Slice 6: the GUI stays C, on the Rust library (2026-11-11)

**Decided** (user: "Keep C GUI on Rust (Recommended)"; GTK fetch: "Fetch once (Recommended)"). `tools/fhsm_gui.c` stays; `hybrid.mk` overrides `tools/fhsm-gui`'s recipe to link `libpqhsm_pkiops.a` in place of `tools/pkiops.c` and `tools/cms_env.c`, so every `pkiops_*` and `fhsm_rev_*` the window calls is Rust. GTK 4.18.6, Xvfb and D-Bus: 236 .debs (84 MB) from the image's snapshot (20261006T000000Z) in `netcache/gtkdebs`, checksums in `netcache/gtkdebs.sha256`, installed offline by harness step 12.

**DIV-074 in the GUI.** The first edit to the legacy C on this branch, all of it under `PQHSM_REV_LOCK`, which only `hybrid.mk` sets; from this tree's Makefile the window is C's, stubs in place of the lock (`RESERVE_FIRST` 0). In the hybrid build: revoke locks from before its load to after its save (`run_revoke` split into `run_revoke` and `revoke_db`), CRL reserves its number under the lock and signs after it, as `fhsm-ca crl`, and OCSP takes a shared lock for its load. The lock is `pqhsm-pki`'s `fhsm_rev_db_lock`/`_unlock` (C ABI over `DbLock`; test `div074_lock_c_abi`), declared in `fhsm_gui.c` (a `shortcut:` comment) so `include/` stays C's. Jobs run on a `GTask` thread, so a 10 s wait does not block the main loop.

**Review (architecture-critic, slice 6):** no HIGH.

| # | Finding | Done |
|---|---|---|
| M1 | Revoke and publish whose CRL step was refused the lock said "…Nothing was changed." after its revocation was saved | Fixed: "Recorded, but not published: …", and the GUI shows the lock message's first line only. |
| M2 | No automated test runs the GUI's new code; the smoke test only opens and closes the window | Accepted: the manual UAT below is the gate; the symbol checks are not evidence of locking. |
| M3 | The harness's pure-C GUI was the baseline's `fhsm_gui.c`, not this branch's `#else` branch | Fixed: step 12 builds this branch's file with the legacy Makefile. |
| L | After a reserved number was spent by a failed signing, the window still named the old next number | Fixed: the database view is refreshed. |
| L | Symbol checks could pass on a failed build; nothing detected `pkiops.c` linked | Fixed: "absent" when not built; the build log is checked for `pkiops.c`/`cms_env.c`. |
| L | dpkg's result unreported, no time bound; an unlisted .deb would install unchecked | Fixed: rc in `gui.txt`, `timeout 600`; `run.sh` refuses a .deb not in the checksum list. |
| L | While waiting on the lock the status reads "Signing the CRL…" and close is ignored | Accepted: UAT step 6. |
| L | The C prototypes are not checked against the Rust | Accepted: `shortcut:` comment. |
| nits | display reads unlocked (atomic renames make them safe); scheduled_tasks.lock | Left; kept out of the commit. |

**Manual UAT on the hybrid `tools/fhsm-gui`** (with `docs/FHSM_GUI.md`'s walkthrough; the harness cannot drive the window):
1. `flock -x rev.db sleep 20` held, Revoke: waits about 10 s, refuses, the database unchanged. Released at about 5 s: recorded.
2. The same for CRL; OCSP under `flock -s` does not wait, under `flock -x` waits and refuses.
3. A GUI CRL beside `fhsm-ca crl`: distinct, increasing numbers.
4. Revoke and publish with the lock held after the revoke (or a CA key that cannot sign): "Recorded, but not published: …", `crlNumber` advanced, the view shows the next number.
5. Revoke on a new database name: the file appears; a failed CRL on a new name leaves one holding number 1.
6. Close the window during a lock wait: ignored until the job ends, then closes cleanly.
7. The pure-C build (`make gui`): the same steps show no waiting.

**Evidence (slice 6).** Harness `run12` (the final tree): step 12 "install rc=0, 0 unconfigured; c build rc=0 smoke rc=0 (PASS); hybrid build rc=0 smoke rc=0 (PASS); hybrid link names pkiops.c/cms_env.c: 0, rust pkiops symbols 288, fhsm_rev_db_lock 1". The rest as `run10` but run-to-run noise (corpus 9426 records), and the module's `fhsm_rev_*/OCSP_*` count 28 (was 26): the two lock functions, which `pqhsm-module` carries with the rest of `pqhsm-pki`'s C ABI, local under `--exclude-libs,ALL` as those are. Transcripts identical to C less DIV-059/073-075; call log 940 records identical; `make tests` 106/106; `pki_artifacts` 0 differ. Cargo: workspace 955 passed, 0 failed (new: `div074_lock_c_abi`); clippy `-D warnings` clean. The window's own behaviour under the lock is the manual UAT above, not yet run.

## Phase 5 exit criteria: status (2026-11-11)

Open: the GUI's manual UAT. Last commits: slice 5 `a0cafbb`, slice 6 `14a363d`. Evidence run `run12` (slice 6's final tree).

| Brief exit criterion | Evidence | Status |
|---|---|---|
| Each tool's output matches C's for the same inputs and token; random signatures cross-verified | `pki_tools_characterize.sh` (1998 lines, two C runs identical) on the five Rust tools: identical to C less DIV-059, 072-075, on the C and the hybrid module; `fhsm_crypt_cli.sh` in `make tests`; `pki_artifacts` 21 DER files 0 differ, openssl CLI 18/18 each way; signatures verified across, not compared (slices 1-5) | ✅ |
| `test_pkiops*` pass re-pointed at the Rust | All six link `pqhsm-pkiops` alone, no `tools/pkiops.c` or `tools/cms_env.c` (slice 5); 106/106; the call log drives every `pkiops.h` function C vs Rust, 940 records identical | ✅ |
| Flags and exit codes equivalent, or renamed under Q18 | Same binary names and hand-parsed flags; every usage and refusal row of the golden; the Q18 rename is Phase 6 | ✅ |
| GUI manual UAT | `tools/fhsm-gui` on `pqhsm-pkiops`, pure C and hybrid each through `gui_smoke.sh` (step 12); the walkthrough of `docs/FHSM_GUI.md` and the seven DIV-074 steps under slice 6 | ⏳ the user's |
| Every P0 rule gated at Phase 5 | RULE-021 (serial, validity, the 365/30 defaults and the >90 NOTE: golden rows; the date arithmetic byte for byte under a pinned clock is Phase 3's `x509_golden.rs`, the builder unchanged since); RULE-022 (crlNumber + 1: golden `crl` rows, `race_ca` numbers 1-4; the order is now reserve-then-sign, DIV-074). Both over `fhsm-ca` itself: `tests-support/hybrid/rule021_dates.sh`, on the C tools and the Rust, under the real clock bounded by the times before and after (the tools take no clock override): `issue --days 10` gives notAfter − notBefore = 10 d + 3600 s and notBefore in [t0 − 3600, t1 − 3600]; `crl --days 7` on a database at crlNumber 41 gives nextUpdate − thisUpdate = 7 d, thisUpdate in [t0, t1], CRL number 42 and database 42. Harness `run13`: both "same"; the rest of the summary is `run12`'s but run-to-run noise ("C reading Rust-written" 4 lines, size-only, as `run1`/`6`/`8`/`9`); RULE-069 (proof of possession: golden and call-log rows, a tampered request refused, nothing written); RULE-099, 100 (duplicates refused, save and load: golden `revoke` rows, `revocation_db` step, DIV-074's lock tests) | ✅ |

## Phase 6

Plan: `analysis/pqHSM/PHASE6_PLAN.md`, approved 2026-11-11 (user: "Approve, std HTTP (Recommended)"): the HTTP layer is a hand-written reader on std, no new crates. Phase 5 is still open on the GUI's manual UAT, and the plan, as approved, starts slices 0 and 1 meanwhile. Q18 to Q21 and the RULE-065/068/098/023 decisions are asked before the slices that need them.

### Slice 0: goldens and scaffold (2026-11-11)

**The golden transcript** (the brief's Phase 6 entry criterion: "golden HTTP transcripts recorded from the C service for every route"). `tests-support/hybrid/service_transcripts.sh`, run in a built all-mechanisms tree, with `service_client.py` for each exchange (send and half-close, hold open, silent, hang up). Each response is printed whole: status line, headers and body. Binary bodies are printed by length; the signature is checked through `/verify`, the certificate against its file, and the OCSP answers through `openssl ocsp -resp_text`. 129 rows:
- **Start-up:** 24 refusals (usage, every option-combination refusal, policy missing and malformed, the pool and descriptor checks, no token, the PIN file missing, empty and wrong, the socket path) and `--profile`.
- **The private listener:** `/health`, `/token`, the identity header (missing, repeated, 127 and 128 bytes, empty), every reader limit (method, target, version, request line, header count, name and value bounds, control bytes, 8 KiB of headers, Content-Length twice, malformed, 10 digits and 65537, Transfer-Encoding, a short body, closed before the blank line), header names in any case, no space after the colon, bare LF, two requests on one connection, unknown routes, `/certificates` and `/ocsp` sent here (404 with `Link`), and 405 for `GET /sign` and `GET /verify`.
- **`/sign` and `/verify`:** every refusal (no key, key twice, 64 bytes, empty body, not in the policy, in the policy but absent; signature length missing, twice, 0, -1, `1x`, 65537, 20 digits, covering the body), a signature verified, another message (422), and a key that is not the signer's.
- **Budget:** five refusals (the fifth earns its delay), and an identity restored from the budget file at ten refusals, held on any route right after start-up.
- **Deadlines and the queue:** the acceptor's 408, a hang-up, the worker's 408 on a body that never finishes, and a queue of 1 refusing the next connection with 503.
- **SIGHUP:** a new rule takes effect; a malformed file leaves the old rules in force.
- **The public listener:** `/health` (an offered identity ignored), `/certificates`, `GET /ocsp` (405 `Allow: POST`), malformed and successful OCSP (revoked and good), `/sign`, `/verify` and `/token` refused there (404), and the deadline.
- **Other configurations:** the delegated responder (CN=svc-responder signs, its certificate attached); a service with neither certificate nor responder; another proxy uid on both sockets (403).
- **Audit:** the records written after setup (`corpus_norm.py`: ts and MACs normalised), and the budget file.

Masked: the token serial, the uid, the work directory, and a held identity's Retry-After in those two rows only (30 to 32 s). Retry-After is printed as is everywhere else, since its value is what tells the budget's 429 from the in-flight cap's. Harness step 5c builds C's service in step 4p's all-mechanisms C tree and runs the transcript twice; the two runs must be identical.

**Left to the legacy scripts and to slice 2**, which run unchanged on both services: the in-flight cap (`too_many_in_flight`, `service_guards.sh`) and `identity_resumed` (counted only there; slice 2 adds rows), and the database re-read on change (`service_public.sh`). Pool exhaustion cannot be reached: start-up enforces `--pool-max` ≥ the workers. The strict build's `/sign` (RULE-065, a 500 today) is recorded when RULE-065 is decided, before slice 2.

**The scaffold.** `pqhsm-service`, a staticlib holding `pqhsm-module` (now an rlib as well) and `pqhsm-pkiops`, so the service and the module share one copy of std. `service/shim/main.c` is the binary's `main`. `hybrid.mk` links it as C's service is linked: `$(LIB_OBJ)` for the C shims, the service's archive in place of the module's, and `-Wl,--export-dynamic-symbol=C_GetFunctionList`. `pkiops::load(None)` is `dlopen(NULL)`, which finds the program's own `C_GetFunctionList`: the symbol is in `p11/shim/interface.c`, a C object, so `--exclude-libs,ALL` does not hide it. Slice 0 answers `--profile` as C does; any other invocation loads and initialises the module through that path, says so, and exits 2. It is built as `service/pqhsm-service`, beside C's `service/fhsm-service`, which ships until slice 3.

**Deviations from PHASE6_PLAN.md §2 slice 0.** The transcript lives in `tests-support/hybrid/`, not `tests/`, so the C tree stays untouched (Q4; the plan is corrected). `pqhsm-module` gains `crate-type = "rlib"` (review M5), so there is one definition of the module's crates.

### Slice 0 review (architecture-critic, 2026-11-11)

| # | Finding | Done |
|---|---|---|
| H1 | Retry-After masked in every row hid the one value that tells the budget's 429 from the cap's, and the held rows ran ~75 exchanges after start-up against a 32 s hold | Held rows moved straight after start-up; the mask applies only there (`RA=1`), narrowed to 30..32 |
| H2 | The delegated responder's success path was pinned nowhere (only its refusals; `service_public.sh` never passes `--responder-cert`) | Rows added: a responder certificate issued with `--profile ocsp-responder`; revoked and good answers with the Responder Id, the attached certificate and its EKU |
| M3 | Reader cases a std port could get wrong and still pass, among them `/sign` on the public socket (a security boundary) | Rows added: header-name case, no space after the colon, blanks around a value, bare LF, pipelining, lower-case `/sign` headers; `/sign`, `/verify` and `/token` on the public socket |
| M4 | Queue-full 503 and the worker's 408 (which, unlike the acceptor's, records the route) not in the transcript | Both added (`--queue-depth 1`; `service_client.py` hold mode); `too_many_in_flight`, `identity_resumed` and pool exhaustion recorded above |
| M5 | The service copied the module's crate list instead of linking `pqhsm-module` | `pqhsm-module` is staticlib + rlib; the service depends on it and on `pqhsm-pkiops` |
| L6 | Step 5c recorded `tail`'s exit status, not the service's | The exit is captured before the tail |
| L7 | `start` waited for the private socket only | It waits for the "listening on" line, written once every socket is bound |
| L8 | `sleep 6` against the 5 s burst cooldown | Polls the audit log for `hung_up_early_over` |
| NIT | `ulimit -n 1024` assumes a hard limit of at least 1024; RULE-065's strict-build baseline not on file | Kept (the image's hard limit is higher); RULE-065 above |
| (link "never built") | The reviewer's checkout had no `libpqhsm_service.a` | It was built and run in the image before the review, and in `run14` |

**Evidence (slice 0).** Harness `run15` (the final tree; `run14` before the review fixes, 114 rows): step 5c "service transcript: build rc=0, C run 1 rc=0, 129 rows, 1136 lines, run 2 vs run 1 same; pqhsm-service: build rc=0, dynamic exports 1 (C_GetFunctionList 1), --profile same as C (all-mechanisms), load: the module answered through the program's C_GetFunctionList; slice 0 serves nothing rc=2". The rest of the summary is `run13`'s but run-to-run noise ("C reading Rust-written" 2 lines). Two local runs of the final transcript, alongside a harness run loading the machine, were identical too. Cargo: workspace 955 passed, 0 failed; clippy `-D warnings` clean.

### Slice 1: start-up and the read-only side (2026-11-11)

`pqhsm-service` now runs as a service: the arguments and usage (`usage.txt`, C's text extracted from its literals), the start-up order and the one-shot PIN login (RULE-097), both listeners behind SO_PEERCRED (RULE-067), the acceptor and its workers (first-byte 408, queue-full 503, burst compression), the request reader, `/health`, `/token`, and `/certificates` on the public listener. Messages still say `fhsm-service` (the rename is slice 4).

| C (`service/fhsm_service.c`) | Rust (`service/src/`) |
|---|---|
| `usage`, `main`'s argument loop and start-up checks (2325-2620) | `lib.rs`: `parse`, `num` (C's `strtol` through `pqhsm_pkiops::strtol`), `check_ocsp`, `run` |
| `main`'s start-up and shutdown (2620-2812) | `lib.rs`: `run`, `bind`, `handle` (sigaction), the stop pipe in `listen.rs` |
| `read_request`, `wait_readable`, `respond_with`, `refuse_now` (955-1335, 2129) | `http.rs` (`c_str` stands for `strstr`'s stop at a NUL) |
| `listener_t`, `acceptor`, `worker`, `burst_*`, `ready_push` (2036-2324) | `listen.rs`: `Listener` |
| `serve`, `serve_public` (1516-1745, 1941-2035) | `serve.rs` |
| `policy_load`, the pool, `login_once`, `ident_*`, `budget_load`/`_retry_after` (160-830, 1746-1815) | `state.rs` (`fgets_pieces` reads as `fgets` does, a long line in pieces) |
| `C_*` calls | `pqhsm-pkiops`: `load(None)`, `ffi::slots`, `ops::token_info`, and two new primitives `ops::session_open` and `ops::login_user` (`session_user` now uses them) |
| `fhsm_audit_event`, `fhsm_audit_set_actor` | `audit.rs`: the module's own `pqhsm_audit_event_v`, the same log and thread actor |

**Not yet:** POST `/sign` and `/verify` answer 404 `unknown_route` and POST `/ocsp` 503 until slices 2 and 3; the budget is loaded and enforced but not charged, and SIGHUP sets the reload flag that slice 2 reads. RULE-068's tables stay fail-open as C's until it is decided (before slice 2).

**Proof.** The slice 0 transcript run on `service/pqhsm-service` (harness step 5c) and compared row by row with C's run 1 (`service_rows.py`). `service_pending.txt` names the rows a later slice owes: whole rows for sign, verify, the budget's refusals, the SIGHUP reload and OCSP; for the six aggregate rows (the five "stopped" rows and the audit records) only the lines matching a pattern (the reload and budget-restored log lines; sign, verify and `identity_limited` records and the route refusals of `/sign` and `/verify`), so the rest of each, the start and stop audit, every accepted and refused record, the bursts, "listening on", "stopped" and the exit status, must match now (105 of the 149 audit lines). A row that differs outside the list, or matches inside it, is UNEXPECTED. A mutated `window_s` and a misspelled "stopped" were both caught. Unit tests: the reader's refusals (NUL included), `fgets` pieces, the budget's delay and decay, the fairness cap, the argument parser.

**Deviations.** From the review, each decided after it (2026-11-11): DIV-076 (an acceptor that fails takes the other with it; errno read before the burst flush), DIV-077 (a directory as `--policy` is refused), DIV-080 (`--proxy-uid` must be a real uid; the transcript's row 130). Not C's to the byte, and recorded rather than matched: `/token` drops trailing NULs as well as spaces from the label (only a label holding a NUL shows it); paths print through `Path::display` (non-UTF-8 bytes as U+FFFD); the slot is found through `pkiops::ffi::slots` (C_GetSlotList twice and C_GetTokenInfo, where C makes one call into 16 slots); C's second pool check (`--pool-max` below `--workers` alone) cannot fire after its first and is not ported; a failed C_Initialize prints pkiops' message with C's sentence after it.

### Slice 1 review (architecture-critic, 2026-11-11)

No unsound `unsafe`, no descriptor leak, no byte-level divergence found on the slice's paths (the reader, the responses, the usage text, the argument edge cases, the start-up messages and exit codes, the pool and the fairness table, the acceptor's compaction, the shutdown order).

| # | Finding | Done |
|---|---|---|
| H1 | The aggregate rows (the audit records, the five "stopped" rows) were excused whole, so the slice's own audit trail, start and stop output and exit status were never compared | `service_pending.txt` entries take a pattern; only the owed lines are excused (Proof above) |
| M1 | The acceptor tests errno after the burst flush's audit write; one SIGHUP can then stop the daemon with exit 0 (no public listener), hang it for good (the private acceptor gone, the main thread joining a public one that never stops), or leave the public listener dead (inherited) | DIV-076 |
| M2 | `eprintln!`/`println!` panic on a write error (EPIPE with SIGPIPE ignored): abort where C's fprintf carries on | `errw!`/`errln!`/`outln!`, which ignore the error, everywhere |
| L1 | A failed thread spawn panicked | `thread::Builder`, C's "cannot start …" and exit 1 |
| L2 | `--ca-cert`/`--responder-cert` read whole (`/dev/zero`) | Read through `take(65536)`; C's bound kept |
| L3 | `--policy DIR` refused where C starts with no rules | DIV-077 |
| L4 | `--proxy-uid` past `u32` truncates (4294967296 admits uid 0), inherited | DIV-080 (decided after the review): 0 to 4294967294 only, else the usage; a golden row |
| L5 | A second `strtol` with hand-set errno | `pqhsm_pkiops::strtol`; two `unsafe` blocks gone |
| Nits | A second 64 KiB body buffer; `write_all` that writes once; constants twice; the label's NULs; `Path::display` | Body read in place; `write_once`; `http.rs`' constants shared; the last two recorded above |
| (unchecked) | Whether the token's TPM unseal can spawn a child after bind, inheriting the non-CLOEXEC sockets (as C's) | Open: the login, the only unseal, happens before bind |

**Evidence (slice 1).** Harness `run17` (the final tree; `run16` before the review fixes, whole aggregate rows excused): step 5c "pqhsm-service: build rc=0, dynamic exports 1 (C_GetFunctionList 1), --profile same as C (all-mechanisms), run rc=0, against C: 139 rows, 102 same, 37 differ, every difference pending", C's two runs the same. The rest of the summary is `run15`'s but run-to-run noise ("C reading Rust-written" 2 or 4 lines, the corpus record count) and pkiops' two new symbols (290). Cargo: workspace 960 passed, 0 failed; clippy `-D warnings` clean. Legacy retired: none yet; C's service ships until the slice 5 cutover.

### Slice 2: signing (2026-11-11)

POST `/sign` and `/verify` under the policy, the SIGHUP reload, the refusal budget's charge, its file and the identity_limited record, the decisions taken before the slice, and DIV-001's service sites.

| C (`service/fhsm_service.c`) | Rust (`service/src/`) |
|---|---|
| `find_key`, `do_sign`, `do_verify` (1338-1515) | `serve.rs`: `permitted_key`, `sign`, `verify`, `record` |
| `policy_permits`, `policy_reload_if_asked` (251-279, 2184) | `state.rs`: `Policy::permits`, `Policy::reload_if_asked` (called by `listen.rs` before each private request, under a mutex as C's) |
| `budget_charge`, `budget_save_locked` (666-684, 755-795) and identity_limited (1665-1685) | `state.rs`: `Budget::charge`, `Budget::save`; `serve.rs`: `serve` |
| `C_FindObjects*`, `C_SignInit`/`C_Sign`, `C_VerifyInit`/`C_Verify` | `pqhsm-pkiops`: `ops::find_first`, `ops::sign_once`, `ops::verify_once`; `C_Verify` loaded as an optional extra (`EXTRA`, after the tools' table) |

**Decided before the slice** (`PHASE6_PLAN.md` §6): DIV-078 (full tables: the identity table reuses the oldest idle entry, the budget gives up the fewest refusals; re-asked after the review), DIV-079 (a failed reload is audited, `request_refused` with reason `policy_reload_failed`), DIV-081 (the strict build refuses to start; RULE-065 re-asked with corrected facts). DIV-001's Phase 6 part: the sign, verify, `/token` and `/health` answers are withheld (500 `audit_failed`) when their record fails, and a failed SERVICE_START record stops start-up; the other records stay best effort. Recorded under "DIV-001 in Phase 6".

**Not yet:** POST `/ocsp` (slice 3: 503 until then).

**Proof.** Harness step 5c: the transcript's sign, verify, budget, reload and stopped rows now match C byte for byte, and `service_pending.txt` is down to the six OCSP rows, the audit lines of the OCSP signatures (slice 3) and DIV-079's record, and row 130 (DIV-080). Step 5c also starts the strict builds (C's and the hybrid's) with a missing policy (DIV-081). Unit tests: the full identity table and the budget's announcement and eviction (DIV-078, each failing under the first rules), `C_Verify`'s slot against the module's table. The DIV-001 sites are checked by reading: no transcript row can fail the log at the service's own record and not at the module's first.

### Slice 2 review (architecture-critic, 2026-11-11)

Checked and found right: the pool released on every path, the reload's lock as C's, no lock nesting, the verify split's bounds, the 8192-byte buffer, DIV-001's four withheld answers and the start-up stop, DIV-079's record, DIV-081's place, every new `unsafe` block.

| # | Finding | Done |
|---|---|---|
| H1 | DIV-078's 503 `identity_table_full` is reached only through idle entries (at most 127 in flight); 128 clients calling `/health` every 30 s shut out every new one. The test used an illegal 256 workers | Re-asked: the oldest idle entry, not mid-burst first, is reused and counted (C's comment); test with 127 workers and 128 present entries |
| M1 | A module with no `C_Verify` (loaded optional) aborts the daemon at the first permitted `/verify` | `verify_once` answers 0x54, so 500 `verify_failed` |
| M2 | `/verify`'s rv cut to 32 bits: 0x1_0000_0000 would read as valid | The whole `CK_ULONG` compared; the record's rv set explicitly |
| L1 | "Least time owed" can evict a heavy offender whose delay ran out | Re-asked: the fewest refusals after decay, oldest first; the test ages one out |
| L2 | An oversized signature was cut to 8192 and answered 200 | 0x150, so 500 `sign_failed` |
| L3 | `EXTRA`'s slot 49 unchecked | Test against `p11/src/ffi/tables.rs` |
| L4 | The budget lock held across the save's fsync (as C's); a trailing slash in the tokens directory counted once where C counts it twice | Lock kept as C; the length check counts as C's `"%s/budget"` does |

### Slice 3: the OCSP responder, shipped, and the parallel run (2026-11-11)

| C (`service/fhsm_service.c`) | Rust (`service/src/`) |
|---|---|
| `rev_db_refresh` and its globals (858-930) | `ocsp.rs`: `Ocsp::refresh` (mtime and size, a broken file keeping the last good database, as C) |
| `ocsp_sign_cb`, `respond_ocsp`, `do_ocsp` (1816-1939) | `ocsp.rs`: `Ocsp::answer`, `status`; `pqhsm_pki::revocation::answer` and `ffi::x509::ocsp_for` encode, `ops::sign_once` signs |
| the `/ocsp` branch of `serve_public` (1988-2010), start-up (2535-2556) | `serve.rs`: `serve_public`; `lib.rs`: `check_ocsp` returns the responder, `--ocsp-days` kept |
| `make service/fhsm-service` | `hybrid.mk`: the Rust service copied to `service/fhsm-service` every time (FORCE), so `service-guards`, `service-budget` and `service-public` run it |

**Q20 (decided, user: "Keep 'good', document (Recommended)"):** a serial of this CA not in the database answers "good", and every serial does while the file is missing (a first run). RFC 6960 4.2.1 allows it for a CA that keeps no issuance record, and `fhsm-ca` keeps none; "unknown" would need one. No DIV.

**Proof.** Harness step 5c: every transcript row matches C but the two permanent ones (DIV-079's record, DIV-080's row), with four new rows after row 130 for the database re-read and the tryLater and internalError responses; `parallel_run.py`, one stream of 240 requests to both services over copies of one token (OCSP compared by what openssl reads, the database changed half way, signatures cross-verified, both audit logs' new records compared); the legacy `service_guards.sh`, `service_budget.sh` and `service_public.sh` on the C service and on the shipped Rust one. Unit test: the database read, re-read on change, and a broken file keeping the last good one.

### Slice 3 review (architecture-critic, 2026-11-11)

Checked and found equivalent: the refresh against in-flight answers (the read guard across the signature, as C), the lock order, the error mapping, the sign callback's buffer and rv, the start-up messages and exit codes, `$<` under the override.

| # | Finding | Done |
|---|---|---|
| H1 | Neither exit check ran: no caller of `parallel_run.py`, the legacy suites never run on the Rust binary; the override's comment named an install rule that does not install the service | Harness step 5c runs both and checks the shipped binary is the Rust one; the comment corrected (the install rule is slice 4's) |
| H2 | `parallel_run.py` could pass vacuously (setup failure exit 0, "no response" equal on both sides, OCSP bodies by length only) and its audit check could never pass (each side's socket names in SERVICE_START) | PASS/FAIL and exit 1; unanswered requests counted; OCSP by content, certificates and status-only responses byte for byte; per-side directories with the same socket names; only the records each log gained, at least one |
| M1 | The re-read on change was pinned nowhere; the unit test could not fail on it | The test reads the contents after each change; a transcript row and the parallel run revoke a serial under the running service |
| M2 | tryLater and internalError reached by no row | Two transcript rows |
| M3 | The override could leave a stale binary either way | FORCE; the harness compares the shipped binary with `pqhsm-service` |
| L1 | Change detection in whole seconds and size (as C): a same-size fix within the second is missed | DIV-082 (user, 2026-11-12: "Add inode + nanoseconds (Recommended)"): the inode and the mtime's nanoseconds compared too; the unit test rewrites the file at the same size within the second |
| L2 | The parse error printed under the write lock | Printed before it, as C |
| L3 | A `--ca-cert` that does not parse starts, then every answer is malformedRequest (as C) | DIV-083 (user, 2026-11-12: "Refuse to start (Recommended)"): refused at start-up when OCSP is configured, exit 2; transcript row 135 |

**Evidence (slices 2 and 3).** Harness `run21` (the final tree; `run18` DIV-080's row, `run19` slice 2, `run20` the strict row corrected): step 5c "against C: 146 rows, 144 same, 2 differ, every difference pending" (DIV-079, DIV-080); rows 131-134 good then revoked after `fhsm-ca revoke`, tryLater `30030a0103`, internalError `30030a0102`; "strict builds: C ... cannot load the policy ... exit 1, Rust ... nist-approved-only ... exit 2" (DIV-081); "shipped (the Rust binary as service/fhsm-service) rc=0"; "parallel run: PASS: 420 requests to both, 420 answered alike, 0 unanswered, 60/60 signature pairs valid on both sides, the re-read seen: True, exit C 0 Rust 0, audit records gained 636 vs 636 same"; the legacy suites `service_guards.sh`, `service_budget.sh`, `service_public.sh` "PASS : 0 failure(s)" each, on C and on Rust. The rest of the summary as `run17`, less the known noise (C reading Rust-written tokens: 2 or 4 lines; pkiops symbols 292 with the new primitives). Cargo: 964 passed, 0 failed; clippy clean.

### Slice 4: rename and packaging (2026-11-12)

Decisions (brief Q18, Q19, Q21, all the user's, "(Recommended)" each): pqhsm names with fhsm compatibility; the pqHSM CK_INFO, slot and token strings; `pqhsm-X:` message prefixes; NOTICE kept and the brand assets dropped; the service in `$(PREFIX)/libexec`.

| What | Where |
|---|---|
| `PQHSM_X` read first, `FHSM_X` its fallback, at every Rust read of an `FHSM_*` name | `core/src/lib.rs`: `pqhsm_core::env`; its callers in crypto, p11, token, selftest, cli, service |
| CK_INFO, slot and token strings (DIV-084) | `p11/src/ffi/slots.rs` (`MANUFACTURER`, shared with `lifecycle.rs`), `lifecycle.rs` |
| Message prefixes `pqhsm-X:` (109); usage text and hints keep `fhsm-*` | `cli/src/bin/*.rs` (`PROG`), `service/src/*.rs` |
| `install-pqhsm`: a signed release build (no dev-bypass, `PQHSM_FEATURES=`, `target-release`); `libpqhsm.so` with `libfreehsm.so` a link (soname unchanged), `pqhsm-*` with `fhsm-*` links, `pqhsm-audit` with `freehsm-audit`; the service and its unit (`/etc/systemd/system`, ExecStart rewritten) in an all-mechanisms build only (DIV-081); each old name replaced by one rename | `hybrid.mk` |
| NOTICE: a pqHSM section, the eight crates linked and their licences, openssl-sys's MIT notice as `LICENSES/MIT.txt`; `docs/assets/` and `docs/SIMORGH_LABS_BRAND_REFERENCE.md` removed | `NOTICE`, `LICENSES/MIT.txt`, `docs/ROADMAP.md` |
| The harness maps the new names back before each comparison with C that they reach (p11 lifecycle, the PKI tools' transcripts, DIV-074's check, the service rows, the contract tests) | `tests-support/hybrid/rename_back.py` (self-check first in `inner.sh`) |
| `install-pqhsm` from a copy of the all-mechanisms tree, twice, then the installed tools, module and service run with no bypass; refused in the harness's dev-bypass tree; the PQHSM_* names alone reach the tools | `tests-support/hybrid/install_check.sh`, `inner.sh` step 5c |

Not changed (not in Q18, or data): the config file and state paths (`freehsm.conf`, `/var/lib/freehsm`, the `freehsm` user: renaming them would orphan installed tokens), the `x-fhsm-*` headers, the budget file's header, the `fhsm-pin` credential name, the module's `[freehsm-c]` message tag. Three legacy assertions on "Simorgh Labs" (`tests/integration_pkcs11.sh:125,164`, `tests/coverage_matrix.sh:212`) run in neither the harness nor `make tests`; slice 5 rewrites them.

### Slice 4 review (architecture-critic, 2026-11-12)

Checked and found as decided: the strings and prefixes, every `FHSM_*` read through the helper, plain `getenv` in C (no `secure_getenv`), the unit sed, the recursive install, setcap surviving a rename, consumers loading through the link.

| # | Finding | Done |
|---|---|---|
| H1 | `install-pqhsm` installed the harness's dev-bypass module and service (DIV-034's seams) | The features are `PQHSM_FEATURES` (dev-bypass by default, the harness's); install-pqhsm refuses unless it is empty, and a release build has its own target dir (`target-release`, ignored, outside the harness copy) |
| M1 | The mapping mapped every `pqhsm-X`, so a hint changed to the new name compared equal | Only the prefix with its colon; self-check |
| M2 | Text-mode padding ate separators and hid untrimmed fields | Plain words in text; padding only inside hex, and only where C's string fits the field |
| M3 | The installed service could not start: a strict build refuses (DIV-081), and nothing was signed | The library and the service signed (`sign_module.sh`); the service installed in an all-mechanisms build only; `install_check.sh run` runs the installed tools and service with no bypass. A signed module requires the FIPS provider, which this harness has only with `FIPS_DEBS` (absent from the runs of this slice, so step 9 was skipped in them): without it each stops at the provider, which `C_Initialize` reaches only after the integrity check passes, so the signing is proved that far; with it (step 9) the service must answer `/health` |
| M4 | The unit went where systemd never reads; its header pointed to the unrenamed unit | `UNITDIR ?= /etc/systemd/system`; the header line rewritten |
| M5 | NOTICE named every crate in Cargo.lock and shipped no MIT text | The eight linked crates and their licences; `LICENSES/MIT.txt` |
| L1 | An empty `PQHSM_X` overrides `FHSM_X` | Kept (it is "when set"); in DIV-084, and a test |
| L2 | `PQHSM_X` from the manager's environment beats the unit's `Environment=FHSM_X` | The user chose to rename them (2026-11-12): install-pqhsm writes `Environment=PQHSM_`; `install_check.sh` checks it |
| L3 | The generic `pqHSM` rule matched inside paths, words and URI values | Word boundaries in text; self-check |
| L4 | `rename_back.py` truncated before mapping; its status unchecked | Mapped, then written; the self-check stops the harness if it fails |
| L5 | `libfreehsm.so` absent between `mv` and `ln`; idempotence untested | A hard link, then the old name replaced by one rename; installed twice in the harness, the library checked a regular file |
| L6 | The soname stays `libfreehsm.so`, so the link cannot go after one release without breaking binaries linked to it | The user chose `libpqhsm.so` (2026-11-12): a release build links with `-Wl,-soname,libpqhsm.so`, the harness build keeps `libfreehsm.so`; `install_check.sh` reads the installed soname |
| L7 | `setcap cap_ipc_lock` on a library is inert (predates the slice) | `LimitMEMLOCK=128M` in `systemd/fhsm-service.service` (above the 64 MiB maximum heap); the inert setcap left in the legacy install. Not run under systemd here |
| L8 | No uninstall for the new layout; `pin_prompt.py` left `PQHSM_PIN` | `pin_prompt.py` strips both; `uninstall-pqhsm` (the legacy uninstall, then the pqHSM layout); `install_check.sh` installs under a third prefix and uninstalls: nothing left |
| L9 | The Rust files carry no copyright or SPDX header; install ships neither LICENSE nor NOTICE | `REUSE.toml` annotates `modernized/**` Apache-2.0, both holders (user, 2026-11-13); install-pqhsm installs LICENSE, NOTICE and LICENSES/{Apache-2.0,MIT}.txt to share/doc/pqhsm. `reuse lint` (not in CI, not run here) may report MIT.txt as unused: no file carries the MIT identifier |

### After slice 4: PIN typed twice (DIV-085, 2026-11-12)

`pqhsm-token init` asks at a terminal for each PIN twice and stops on a mismatch before the slot is opened (`cli/src/lib.rs` `new_pin`, used only by init; the logins keep `pin`). `pin_prompt.py` takes the answers as a comma-separated list; `inner.sh` adds a mismatch check (rc=1, no token file).

### Slice 5, first part: Rust in CI (2026-11-13)

Decisions (user): Rust 1.99.1 pinned in `Dockerfile.build` ("Pin it in Dockerfile.build (Recommended)"); the image tag carries the toolchain, `debian13-<date>-rust<version>` ("Tag adds the toolchain (Recommended)"), so the image of past releases, `debian13-20261006`, is never rewritten.

| What | Where |
|---|---|
| The standalone 1.99.1 archive, checked by the SHA-256 static.rust-lang.org publishes, installed under `/usr/local` without its docs; `CARGO_HOME=/opt/rust/cargo` (1777) | `Dockerfile.build` |
| The tag from `ARG SNAPSHOT` and `ARG RUST_VERSION`; the check that every workflow names it | `.github/workflows/build-image.yml` |
| All 16 image references moved to `debian13-20261006-rust1.99.1`; the Security Target's two mentions likewise (the release notes and CHANGELOG are history and keep the old tag) | `ci.yml`, `pkcs11-check.yml`, `release.yml`, `baseline.yml`, `wycheproof.yml`, `docs/FIPS_140_3_SECURITY_TARGET.md` |
| A `rust` job: clippy and `cargo test` as the image's `freehsm` user (the unreadable-file goldens need no CAP_DAC_OVERRIDE), then the hybrid build | `ci.yml` |

Not yet: the image must be rebuilt and published (build-image.yml, on push to main or by hand) before any job can start, since every workflow now names the new tag. The C jobs then run in an image that differs only by `/usr/local`'s Rust, so their outputs should not move; the reproducibility job checks that. The hybrid harness, the Rust module's reproducible build and the C build's removal from the default pipeline remain for the cutover.

### Slice 5a: the module on Cargo alone (2026-11-24)

Plan: `PHASE6_PLAN.md` §8.2 5a (user: "Approve, Cargo alone (Recommended)"). `cargo build --release -p pqhsm-module` now links `libpqhsm.so` itself; the hybrid build's `$(LIB)` is a copy of it.

| What | Where |
|---|---|
| `cdylib` beside `staticlib` and `rlib`; the 62 `C_*` and `fhsm_kat_results` defined in the module crate, each forwarding to the crate entry point with `interface.c`'s C-level types (`C_GetSlotList`'s `CK_BBOOL` as `u8`) | `module/src/lib.rs`, `module/Cargo.toml` |
| The link: soname `libpqhsm.so`; `--exclude-libs,ALL`, so no symbol of a dependency rlib reaches the dynamic table and the exports are the module crate's own; std's unwinder from `libgcc_eh.a` (hybrid.mk's `-static-libgcc`), so `NEEDED` has no `libgcc_s.so.1`; `-z defs` | `module/build.rs` |
| `fhsm_build_fips_strict` a Rust static (0 with feature `all-mechanisms`), the audit switch a const (false with `audit-optional`); the module and the service forward both features | `p11/src/ffi/sys.rs`, `p11`, `module`, `service` `Cargo.toml` |
| The `.fhsm_digest` array a `#[used]` `#[link_section]` static, read only through volatile loads; `sign_module.sh` patches it unchanged | `selftest/src/ffi/c_abi.rs` |
| The Rust callers of C's variadic `fhsm_audit_event` call `pqhsm_audit_event_v` with the pairs flattened (at most two, as before; the token one) | `p11/src/ffi/sys.rs`, `state.rs`, `token/src/ffi/token_abi.rs` |
| Deleted: `p11/shim/interface.c`, `p11/shim/build_config.c`, `crypto/shim/kat_results.c`, `selftest/shim/integrity_digest.c`. `audit/shim/audit_event.c` stays for the C callers until 5d | |
| hybrid.mk: the three objects empty; the profile and `-DFHSM_AUDIT_MANDATORY=0` mapped to the features; cargo run on every make (`+`, so `make -n` agrees) and left to decide; the service link without `--exclude-libs` | `hybrid.mk` |
| Token tests: no audit double; `pqhsm-audit` with `ffi` as a dev-dependency (no log is open, so it drops each event), and two unreachable state doubles | `token/Cargo.toml`, `token/tests/store_common/c_doubles.rs` |
| The ABI report and its reference | `scripts/abi_report.sh`, `testdata/abi/libpqhsm.txt` |

Differences from the plan: the export set is held by `--exclude-libs` and forwarders in the module crate, not a version script (rustc passes its own, listing every `#[no_mangle]` of every crate as global, and a second script's wildcard `local` does not override it); the report is the guard. The cargo output is `libpqhsm_module.so` (the crate keeps its name, for pqhsm-service's `extern crate`); installs copy it as `libpqhsm.so`.

Evidence: `abi_report.sh` on the signed Cargo-built library is identical to the hybrid's for both profiles (soname, NEEDED, RELRO, BIND_NOW, no exec stack, no TEXTREL, the 48-byte digest, the same 63 exports); its other undefined symbols are versioned libc/libcrypto ones and four weak ones. The release module, signed, passes its integrity check and stops at the absent FIPS provider (0x80000009); with one `.text` byte changed, or the digest zeroed, it refuses (0x80000002), and `FHSM_INTEGRITY_ALLOW_UNSIGNED=1` changes nothing (DIV-034). `cargo clippy --workspace --all-targets -D warnings`, `cargo test --workspace`, the selftest and token crates with `ffi`, and clippy with both features: clean. Harness run 32 (rc=0) against run 29: every row the same but the swap counts above, the record total (which varies run to run) and one extra command, `make -n`'s `cp` of the cdylib to `libfreehsm.so` (a dry run cannot re-stat; the list now filters it). The installed release module still passed its integrity check after `install-pqhsm`'s recursive `make install`, so a real make does not re-copy over the signed library. pqhsm-service: dynamic exports 1 (C_GetFunctionList 1). The library is 1.2 MB against the hybrid's 6.5 MB: cargo's `--gc-sections` drops what the module never calls (the revocation code, which the tools reach through pqhsm-pkiops, never exported), so the harness's symbol-table counts for the revocation, heap, DRBG, core and KAT swaps fall (revocation 28 to 0).

### Slice 5a review (architecture-critic, 2026-11-24)

| # | Finding | Resolution |
|---|---|---|
| H1 | pqhsm-service's `C_GetFunctionList` now comes from its staticlib, which `--exclude-libs` hides; `--export-dynamic-symbol` cannot bring it back | Confirmed (run 30: exports 0). The service link filters the flag out; `inner.sh` prints FAIL if the export is missing |
| M1 | The tables point at the exported `C_*`, so another `RTLD_GLOBAL` module's symbols can interpose (as C's did) | Pre-existing; not changed here: `-Bsymbolic-functions` or the tables on `pqhsm_C_*` would be a behaviour difference, for the user to decide as a DIV |
| M2 | The test_tpm staticlib ignored the profile and the audit switch | It takes `$(PQHSM_CFG)` |
| L1 | The feature stamp could leave a stale `.so` after a manual cargo build | Cargo on every make; first without `+`, which made `make -n tests` print the rebuild and run 31 ran it as 41 extra commands; with `+` |
| L2 | No version script, as the plan said | Recorded above |
| L3 | Undefined symbols were not checked at link time | `-z defs` |
| L4 | The digest static was `pub` | Private |
| L5 | Stale comments (hybrid.mk, `token.rs`, `p11/Cargo.toml`) | Updated |
| L6 | A `Vec` per token audit event | A two-pointer array |

### Slice 5b: the binaries on Cargo alone (2026-11-25)

Plan: `PHASE6_PLAN.md` §8.2 5b, with the two §8.4 decisions (user: "Move it unchanged (Recommended)" for the GUI, "The Rust one (Recommended)" for the verifier).

| What | Where |
|---|---|
| pqhsm-service a Cargo `[[bin]]`: `#![no_main]` and a C `main`, so start-up is as with `main.c` (no std runtime set-up; the library installs its own signal dispositions); `test = false`, since that `main` would replace the test harness's. `pqhsm_service_main` is a plain Rust function now. `service/shim/main.c` deleted, the staticlib crate type dropped | `service/src/main.rs`, `service/Cargo.toml`, `service/src/lib.rs` |
| The binary's link: `--export-dynamic-symbol` and `--undefined` for `C_GetFunctionList` (exported and kept, nothing else), the unwinder from `libgcc_eh.a` | `service/build.rs` |
| hybrid.mk: `service/pqhsm-service` a copy of the cargo binary, made every time; `install-pqhsm` copies the cargo outputs over `$(LIB)` and the service before signing | `hybrid.mk` |
| The installed verifier is audit-verify's `pqhsm-audit`, `freehsm-audit` its link; `tools/freehsm-audit` stays as the oracle until 5d. `install_check.sh` asserts the installed file is the Rust binary and not the C one | `hybrid.mk`, `install_check.sh` |
| Both verifiers on every corpus log (step 6b): same output and exit code, with a floor of logs both find intact | `inner.sh` |
| The GUI: `tools/fhsm_gui.c` and `tests/gui_smoke.sh` moved (`git mv`), the C unchanged; a makefile linking `pqhsm-pkiops` alone (the composite and revocation objects it also linked were empty in the hybrid build); copies of the five legacy headers it includes, which the harness compares with the originals until 5d. The legacy Makefile's and hybrid.mk's GUI rules removed; CI's `gui-smoke` job and `docs/FHSM_GUI.md` name the new commands | `gui/`, `Makefile`, `hybrid.mk`, `ci.yml`, `docs/FHSM_GUI.md` |

Differences from the plan: none in substance. The GUI's headers are copies rather than moved, because the legacy tree still builds from them until 5d; the comments inside `fhsm_gui.c` that say "make gui" are left as they were, since the decision was to move the C unchanged.

Evidence: in the pinned image the binary exports exactly `C_GetFunctionList`, its NEEDED is libssl, libcrypto, libc and the loader (no libgcc_s), it carries `.fhsm_digest`, and `--profile` answers for both feature sets. Clippy (`-D warnings`) and `cargo test --workspace` pass. Harness run 33: rc=0, the same as run 32 except the new rows: the verifiers agree on all 160 corpus logs, the GUI built from its makefile passes `gui_smoke` (292 Rust pkiops symbols, `fhsm_rev_db_lock` present), and `install-pqhsm` installs the Rust verifier. Run 34, with the review's fixes: rc=0; the service's ELF row hardened (RELRO, BIND_NOW, no exec stack, no TEXTREL, the 48-byte digest, the one export); the header copies as the legacy ones; the verifiers agree on 160 logs, 159 intact for both and one that both report not intact, alike (step 6b keeps only differing logs, so which one is not recorded).

### Slice 5b review (architecture-critic, 2026-11-25)

| # | Finding | Resolution |
|---|---|---|
| M1 | After a feature switch Cargo can put back an older build with its old mtime, so make keeps a stale copy of the service (and of `$(LIB)`, since 5a), which `install-pqhsm` would sign and install | The service copy runs every time; `install-pqhsm` copies both cargo outputs before signing. `$(LIB)` itself stays mtime-driven: with `FORCE` every make would relink the tests |
| M2 | Step 6b would pass with both tools failing alike, or with no logs | It counts logs intact for both and prints FAIL at zero or on any difference |
| L1 | Nothing checked the binary's RELRO, BIND_NOW, stack or exports | `abi_report.sh` on it in the harness, FAIL unless hardened, digest present, `C_GetFunctionList` the only export and no libgcc_s |
| L2 | Keeping the export depended on something referencing it | `--undefined=C_GetFunctionList` |
| L3 | The header copies could drift | The harness compares them with the legacy originals |
| L4 | The GUI makefile: `_FORTIFY_SOURCE` redefinition on compilers that predefine it, no header prerequisites, pkg-config noise | `-U` first; headers and the makefile as prerequisites; stderr silenced |
| L5 | `docs/FHSM_GUI.md` named the removed targets | Updated; the comments inside `fhsm_gui.c` left (the C moves unchanged) |
| L6 | The link-line count could pass on a different `CC`; a stale GUI binary could reach the harness | The count dropped (the nm checks are the evidence); `run.sh` excludes the binary |
| L7 | A redundant `extern crate`, an exported `pqhsm_service_main` | Both removed; `rerun-if-changed` not added (cargo reruns on any package change) |

### Slice 5c: the tests (2026-11-26)

Plan: `PHASE6_PLAN.md` §8.2 5c, with the §8.4 decision (user: "Keep as tests/abi/ (Recommended)"). Every move is a `git mv`; the binaries stay `tests/<name>` in the legacy Makefile, so the harness's commands are unchanged.

The 116 C test sources of `tests/`, sorted by their link line in the legacy Makefile:

| Group | Count | To | Why |
|---|---|---|---|
| `-ldl` only (dlopen the module) | 56 | `tests/abi/` | the PKCS#11 ABI alone |
| the 21 mixed ones, below | 14 + 7 | 14 `tests/abi/`, 7 `legacy/tests/` | one by one |
| the library objects (`$(LIB_OBJ)`, internal `fhsm_*` calls) | 33 | `legacy/tests/` | test C internals; the oracle's |
| the pkiops C ABI | 6 | `modernized/pqHSM/gui/tests/` | the GUI is that ABI's only consumer |

The mixed ones (the plan counted 20; the `bench_fsync_floor` rule makes 21):
- On `$(LDFLAGS)`, which links libcrypto: `test_p11_loader`, `probe_fips_loaded`, `probe_secure_heap`, `test_secure_heap_shared`, `test_aes_gmac_multipart`, `test_aes_sizes`, `test_rsa_oaep`, `test_ecdh_peer_point`, `test_derive_hkdf`, `test_pbkd2` and `test_gmac_params` go to `tests/abi/`. Each dlopens the module and uses libcrypto only to check its output.
- `probe_digestsign_stream` and `probe_hash_ml_dsa` go to `legacy/tests/`. They are OpenSSL alone, with no module.
- `bench_fsync_floor` goes to `legacy/tests/`. It is the OS alone.
- Of the seven with no rule, `mldsa_e2e`, `mlkem_e2e` and `slhdsa_e2e` (prebuilt by `tests/coverage_matrix.sh`, ABI) go to `tests/abi/`.
- `make_v3_fixture`, `probe_keygen_drbg`, `probe_pqc_key_lengths` and `test_dispatch` go to `legacy/tests/`. The first two use internals, the third is OpenSSL alone, and the last is read by `extract_topology.py`.

| What | Where |
|---|---|
| `tools/p11_util.h`, `tools/p11_err.h` moved with the ABI tests; the legacy Makefile's CFLAGS gain `-Itests/abi`, so `tools/pkiops.c` still builds | `tests/abi/`, `Makefile` |
| The ABI tests' own build: a makefile against any module, `check.sh` running the legacy `tests` recipe's 63 lines plus one new (`runs.txt`) each in a fresh directory holding the module as `./libfreehsm.so`; a built program with no run line that is not on the "built only" list fails | `tests/abi/{Makefile,check.sh,runs.txt}` |
| DIV-059 (`ulMinPinLen` 8) and DIV-057 (no `CKA_SENSITIVE` FALSE in an ECDH template), which `inner.sh` patched into its copy, are in the `tests/abi/` sources; the C tree (`/c`) keeps C's. `div057_peer_value.c` deleted | `tests/abi/test_input_validation.c`, `probe_ecdh_curves.c`, `test_ecdh_peer_point.c` |
| Harness: `make -C tests/abi check` on the default and all-mechanisms modules (dev bypass: no FIPS provider in the container, and a release module stops at it); the heap test, the DRBG probe and the call log find their sources at the new paths | `inner.sh` |
| The tampered-module case of `test_integrity.c`, end to end: a copy of the installed signed module with one `.text` byte flipped is refused by the signature check; an untouched copy, the control, reaches the provider | `install_check.sh` |
| hybrid.mk: the pkiops tests' main source is the rule's `.c` prerequisite | `hybrid.mk` |
| `make clean` removes the binaries of all three source directories; `make dist` ships them | `Makefile` |

Rust twins, where a legacy test was the only cover (the test engineer's gap list, highest first):

| Legacy test | Twin |
|---|---|
| `fuzz/fuzz_pq_params.c` | `p11/src/ffi/sign.rs` `pq_context_block_is_parsed_as_the_c_fuzzer_required`: every hedge, context length, NULL context and block length, NULL `pParameter`, for ML-DSA and SLH-DSA |
| `test_wrong_pin_store.c` | `token/tests/token_props.rs` `a_wrong_pin_after_a_logout_keeps_every_object_rule088` |
| `test_token_capacity.c` | `token_props.rs` `a_full_token_is_written_and_read_back`: 1024 objects, eight 12000-byte certificates, `DEVICE_MEMORY` past the cap, all back after a reload |
| `test_audit_multiproc.c` | `audit/tests/log.rs` `two_simultaneous_opens_of_one_base_get_adjacent_files_that_each_verify` (threads: the numbering relies on `O_EXCL` alone, no in-process lock) |
| `test_composite_sign.c` | `pki/tests/composite_golden.rs` `fresh_key_pairs_differ_and_a_signature_fails_under_the_other_key` |
| `test_v3_fixture.c` | `token/tests/corpus.rs` `the_c_written_v3_fixture_loads_and_migrates` (the fixture copied to `token/tests/golden/v3/`) |
| `test_pin_length.c` | `token/tests/token_ffi.rs` `login_reads_exactly_the_pin_length` (a PIN ending at a `PROT_NONE` page) |
| `test_apilock.c` (the one true gap) | `p11/tests/apilock.rs`, its own binary: the deferred release step by step |
| `test_smoke.c`'s export check | `tests/abi/test_kat_results.c`: `fhsm_kat_results` after `C_Initialize`, by dlsym |

Not twinned, low risk or covered in part elsewhere: `test_tpm`'s eight threads; the secure-heap routing (`test_secure_heap`; the cap is in `c_doubles`); the audit C ABI's latch; the cargo-fuzz targets have no CI (slice 5e ports `fuzz.yml`).

Differences from the plan: the plan's "20 mixed" are 21. The harness runs `tests/abi` on the dev-bypass module, not the signed one, since the container has no FIPS provider. The signed module's integrity is exercised by `install_check.sh` instead. The pkiops tests went to the GUI rather than `tests/abi`, because they link `pqhsm-pkiops`, not the module.

Evidence:
- In the pinned image, clippy (`-D warnings`, plain and with features) is clean. `cargo test --workspace` and the ffi feature tests pass, with each twin run.
- Harness run 39 (rc=0), against run 34 (5b's last), shows only these differences:
  - The new rows: `tests/abi` passes 64 of 64 on the default module and 64 of 64 on the all-mechanisms one. The tampered copy is refused by the signature check, and the untouched copy reaches the provider.
  - The corpus record count, which follows timing (61 same and 7 expected DIFFs, as before).
  - "C reading Rust-written" lists 2 lines, not 4. These are the size-only pairs of freshly generated keys.
- `make tests` passes 106 of 106. The verifiers agree on all 160 corpus logs. The installed module and service pass their integrity check and stop at the provider.
- Runs 35 to 38 found what the table below records.

Left for later: the legacy Makefile still builds `gui/tests/*.c` and the GUI makefile does not (5d, with the move). `make asan` and the FIPS job in `ci.yml` build the C module and run every `tests/test_*`, now including `test_input_validation` with DIV-059, which fails on C (5e; Actions are off until then). `analysis/pqHSM/extract_topology.py` has failed since 5b (`tools/fhsm_gui.c` moved); its outputs are Phase 0 snapshots, and the 5c path is updated in it anyway.

### Slice 5c review (architecture-critic, 2026-11-26)

| # | Finding | Resolution |
|---|---|---|
| H1 | hybrid.mk's pkiops recipe used `$<`, which with that rule's own recipe is the library (its prerequisite comes first), so the six tests linked without `main` | `$(firstword $(filter %.c,$^))`; run 35 had shown it (rc 127, and `test_secure_heap_shared`, after them in `TEST_BINS`, not built) |
| H2 | The harness's heap-test patch named the old path, so the hybrid test ran unpatched (0x104) | The function takes the file; each tree passes its own |
| H3 | The call-log build could not find `p11_err.h` | `-Itests/abi` in its flags |
| H4 | `make asan` and the FIPS job run the DIV-patched `test_input_validation` on the C module | Left for 5e, which rebuilds CI; Actions are off until then |
| M1 | `make clean` matched no test binary after the move; `make dist` left out two source directories | Both fixed |
| M2 | The capacity twin accepted any error | `Err(Rv::DEVICE_MEMORY)`, as C asserted |
| M3 | The tampered-module case passed on any failure | Requires the signature-mismatch message, and an untouched copy run the same way reaches the provider |
| M4 | `check.sh` set `LD_LIBRARY_PATH` before `eval`, which dash does not export | Exported in the subshell |
| L1 | The PQ twin left out a NULL `pParameter` | Added |
| L2 | The wrong-PIN twin does not show the store refuses a zero DEK | Implied: a store under a zero DEK no longer logs in (DIV-010, `corpus.rs`), and the twin's reload logs in with the PIN and finds every object |
| L3 | `check.sh`: a truncated `runs.txt` passed; stdin was `runs.txt` | Every built program must have run or be on the "built only" line; stdin `/dev/null`. No per-test timeout: the lines begin with assignments, which `timeout` cannot run, and the harness has its own. The probes still exit 0 whatever happens; they print, and the harness has no C side for them |
| L4 | The v3 twin did not show the file became v4 | It asserts the file was rewritten larger (825 to 2261 bytes; the load or login already rewrites it, before the label write) |
| L5 | `extract_topology.py` named the old header path | Updated (the script fails since 5b for another moved file; see above) |
| L6 | The GUI makefile does not build `gui/tests` | 5d |
| L7 | `test_ecdh_peer_point.c` did not check its second dlopen | Checked |

Found by the harness after the review:

| Run | Finding | Resolution |
|---|---|---|
| 35 | `tests/abi` did not build: `p11_util.h` includes `fhsm_composite.h`, from `include/` | `-I../../include` in its makefile; `test_kat_results.c` takes its function pointers as the other tests do (`-Wpedantic`) |
| 36 | The installed module was unsigned. The tree copy (GNU tar keeps whole seconds) left the profile stamp a second newer than the generated headers, so the install regenerated them, recompiled, and the inner `make install` copied the unsigned cargo output over the signed `libfreehsm.so`. `make generate` writes the stamp after the headers, so once one regeneration happens, the next make regenerates again (a legacy-build quirk, gone with 5d). A defect of `install-pqhsm` since 5b's M1 fix, which only this timing showed | The inner make runs with `-o $(LIB)`, so the signed file is never remade. The harness did not reproduce the sequence on demand: aging the generated files (runs 38, 39) makes the outer make regenerate, before signing, and the inner make then has nothing to do. `-o` was shown on a makefile of `install-pqhsm`'s shape instead (a prerequisite made newer after signing: without it the inner make installs the unsigned copy, with it the signed one) |
| 36 | `probe_ecdh_curves` failed on the all-mechanisms module. With DIV-057 its X25519 secrets stay sensitive, and it compared them by reading `CKA_VALUE`. Before 5c the harness never ran it there (the default profile skips X25519) | It compares them wrapped under one session AES key (AES-KW is deterministic), as `test_ecdh_peer_point.c` exports its secret |
| 36 | The new tampered-module line pushed the install row out of the summary's `tail -2` | `tail -3`; the FIPS step's `tail -1` takes two |

### Slice 5d: the move (2026-11-26)

Two decisions first (user, 2026-11-26): the Cargo workspace stays at `modernized/pqHSM/` for this PR ("Keep it for this PR (Recommended)"), and `hybrid.mk` with its harness is frozen into `legacy/` rather than rewired or deleted ("Freeze into legacy/ (Recommended)"). The frozen hybrid runs at `0f481e9`, the last hybrid state; run 39 was its last full run.

| Where | What |
|---|---|
| `legacy/` (`git mv`, history kept) | `src/`, `include/`, `tools/`, `service/`, `probes/`, `disabled/`, `dist/`, the legacy `Makefile`, `Dockerfile.test`, `CHANGELOG.md`, the 25 `RELEASE_v*.md`; `kat/`'s C (`kat/cavp/` stays: the module reads `sha2_256_short.rsp`); `fuzz/`'s C targets and makefile (`fuzz/corpus/` stays: the cargo-fuzz targets use it); 18 of `scripts/` |
| `legacy/hybrid/` | `hybrid.mk`, the harness (`harness/`), the golden generators (`golden/`), `audit_event.c` and `module/empty.c`, which only the hybrid compiled |
| Stayed in `scripts/` | `sign_module.sh`; `gen_p11_thunks.py`, the mechanism database the Rust table is generated from (`gen_mechs_rs.py`); the three KAT extractors behind `tests/vectors/`; the pkcs11-check scripts; `ci_install_openssl_fips.sh`; the docs checks (5f's) |
| Stayed in `tests/` | `abi/` and the shell suites, which drive tools by their C names and run against either build |
| New | the top-level `Makefile`; `tests/install_check.sh`; `legacy/README.md`; `gui/Makefile`'s `tests` and `check` |

The legacy `Makefile` now runs from `legacy/`: its own tree is `./`, the rest `../` (paths rewritten by script, then checked by building and running the C suite). The C reads some files relative to its working directory; six links in `legacy/` point at the copies that stayed (`kat/cavp`, `fuzz/corpus`, `tests/{vectors,fixtures,wycheproof,tpm2-stub.sh}`). Its `install`, `uninstall`, `dist` and `dist-verify` refuse to run: the first two would replace the pqHSM layout with the C's.

The top-level `Makefile` is Cargo alone:
- `make [PROFILE=all-mechanisms] [AUDIT=optional]` builds the module, service, tools and verifier into `target-release/`, copies them to `out/` and signs the module and service (fresh copies, as `sign_module.sh` refuses a signed file). `FEATURES` is `override`, so `make FEATURES=dev-bypass` cannot sign and install a bypassable module (DIV-034, which `install-pqhsm` refused).
- `make test`: `cargo test --workspace` and the two `ffi` suites; a dev-bypass module (in `target/`) for `tests/abi` and the GUI's tests; and the tool suites (below).
- `sudo make install` installs what `out/` holds and builds nothing, so root needs no toolchain: `install-pqhsm`'s layout plus the legacy install's state directories, conf file, capability and KAT file. `uninstall` as before.

Found while verifying (the pinned image, as `freehsm`, not root as the harness ran):

| Finding | Resolution |
|---|---|
| `token/tests/scenarios.rs` read the generators' copy of `store_scenarios.txt` at run time, through a path the first search missed | The comparison is gone: with the generators frozen, the golden copy is the only one. `pkiops/src/keys.rs`, which read `tools/pkiops.c`, holds C's names and rows as constants (review H1) |
| `test_audit_key_diag` re-ran itself as `./tests/test_audit_key_diag`. Under `tests/abi` that path is the repository's `tests/`, where the hybrid's `make tests` had left a binary: the harness's 64 of 64 ran a different build as the child | It re-runs `/proc/self/exe`. As a non-root user its unwritable-directory case now runs against the Rust for the first time, and passes |
| `make -C legacy tests` failed `test_input_validation`: since 5c it carries DIV-059 (minimum PIN length 8) and the oracle compiles it | The oracle compiles a copy with that comparison put back to C's 4; `tests/abi` keeps the Rust's |
| `test_tpm` found no stub: it runs `sh tests/tpm2-stub.sh` from its working directory | Linked, with the other data |
| `audit_switch.sh` against the Rust (the new tool suites): a stream audit target fails `C_Initialize`. DIV-001, which the harness had patched into its copy only | The script carries DIV-001; the oracle runs it with C's line put back (`AUDIT_SWITCH_C`) |

Evidence, in the pinned image from a copy of the tree (`git ls-files`), as the unprivileged `freehsm` (runs in `pqHSM-runs/5d`, out4 and out5):
- `cargo clippy --workspace --all-targets -- -D warnings` clean.
- `make`: module, service, tools and verifier built and signed into `out/`; soname `libpqhsm.so`.
- `make test`: the Rust suites and both `ffi` suites pass; `tests/abi` 64 of 64; the GUI's tests 6 of 6; the tool suites 8 of 8 (`fhsm_crypt_cli`, `pki_tools_algs`, `audit_switch`, `service_guards`, `service_budget`, `service_public`, `revocation_db`, `ocsp_delegated`).
- `make -C legacy` and `make -C legacy tests` pass (no FAIL line), and `make -C legacy audit-switch` both sides.
- `tests/install_check.sh`, as root: built, installed twice, layout, conf, KAT file, unit and soname as expected, uninstall leaves nothing; the installed tools and service pass their integrity check and stop at the provider (none in the image); a copy with one `.text` byte flipped is refused by the signature check, an untouched copy reaches the provider.

Left for later: CI still calls the C build and `hybrid.mk` (5e rewrites it; Actions are off); the docs name the C build (5f); the audit switch's optional side needs a second build (5e, with the ABI tests in both profiles); `extract_topology.py` and the frozen hybrid's how-to (`PILOT_PLAYBOOK.md`) still describe the old layout.

### Slice 5d review (architecture-critic, 2026-11-26)

| # | Finding | Resolution |
|---|---|---|
| H1 | `cargo test --workspace` read `legacy/` (the pkiops names, the store script) | Constants; the comparison removed (above). `git grep legacy/ -- modernized/pqHSM` now finds only comments and one panic message |
| M1 | `check_mech_codepoints.py` read `gen_p11_thunks.py` beside itself | It reads the root's `scripts/` |
| M2 | An interrupted `make` left a new unsigned module beside the old `out/profile`, which `install` trusts | `sign` removes `out/profile` first and writes it last |
| M3 | `make FEATURES=dev-bypass` overrode the `:=` | `override` |
| M4 | The shell suites that drive the tools and the service ran only under the legacy build: since 5d nothing ran them against the Rust | `make test-tools` (part of `make test`): an all-mechanisms dev-bypass build in `target-tools/`, laid out as they expect in `out/stage`, runs eight of them. The audit switch's optional side is 5e's |
| M5 | `legacy/hybrid/` lost the `modernized/**` REUSE annotation | Added to it |
| L1, L3 | The legacy `dist`, `install` and `uninstall` still ran | They refuse |
| L2 | `uninstall`'s warning named only `STATEDIR`; no `daemon-reload` | It names the conf and the unit; `daemon-reload` added |
| L4 | `CARGO_TARGET_DIR` in the environment would move the dev-bypass build away from `$(DEV)` | `--target-dir` explicit |
| L5 | `.gitignore` missed the legacy build's outputs; an empty `tests-support/` was left | Both fixed |
| L6 | The module still built the staticlib only the hybrid linked | `crate-type = ["cdylib", "rlib"]` |
| L7 | The golden regeneration messages named scripts that do not run at this commit | They name `0f481e9` |

### Slice 5e: CI and images on Cargo (2026-12-02)

Decision first (user, 2026-12-02): sanitizers on a pinned nightly, for the sanitizer and fuzz jobs only ("Pinned nightly, sanitizer jobs only (Recommended)"); 1.99.1 still builds everything shipped.

| Where | What |
|---|---|
| `Dockerfile.build` → image `pqhsm-build` | Rust 1.99.1 as before; the nightly of 2026-11-10 (1.102.0, rustc, cargo, std and rust-src for `-Zbuild-std`, each archive checked against its SHA-256) under `/opt/rust/nightly`; cargo-deny 0.20.2, cargo-fuzz 0.13.2 and `reuse`; the entry point builds with `make` in a copy and hashes the signed outputs. Tag `debian13-20261006-rust1.99.1-nightly2026-11-10`, which `build-image.yml` derives and checks every workflow names; `:latest` only from main |
| `Dockerfile.test` → image `pqhsm-test` | back from `legacy/`, renamed |
| `ci.yml` | `lint` (rustfmt, clippy in both profiles and with `audit-optional`, cargo-deny, REUSE over pqHSM's own files, the bilingual docs, LICENSE and NOTICE, the code points, the generated mechanism table); `build` in both profiles (make, the ABI report against `testdata/abi`, `install_check.sh` with the tampered copy); `test` in both profiles (`make test`) and the audit switch's optional side; `sanitizers` (ASan, TSan: `scripts/sanitize.sh`); `fips-provider` (Debian's provider, `tests/abi` against the signed module in `FIPS=1` mode, the installed service to `/health`); `coverage` (the matrix, permissive and strict, in `pqhsm-test`, on the `test` job's dev-bypass module); `gui-smoke`; `reproducibility` (below) |
| `pkcs11-check.yml`, `wycheproof.yml` | the dev-bypass Rust module for the unsigned runs (the release one ignores the bypass), the signed `make` output for the gated ones; Wycheproof's smoke job now runs on pull requests (its `if: push` matched no trigger, so it had never run) |
| `fuzz.yml` | cargo-fuzz over the seven Rust targets (core 3, token 2, pki 2), seeded from `fuzz/corpus` and the crates' `seeds/` |
| `baseline.yml`, `release.yml` | the version from the workspace, `make` (which signs), `out/libpqhsm.so`; the bin tarball carries `out/`'s module and binaries |
| Deleted | `mirror.yml` (upstream's mirrors), `dist-verify.yml` (`make dist-verify`, retired with 5d) |
| New | `legacy.yml` (by hand: `make -C legacy all tests`); `scripts/sanitize.sh`, `scripts/tsan.supp`; `scripts/check_mech_codepoints.py` back at the root, over the Rust's `const CK*_` |

Reproducibility: the top-level `Makefile` builds the signed outputs with `RUSTFLAGS` set to exactly `--remap-path-prefix=<checkout>=/pqhsm` (the caller's flags replaced, review M2). The CI job rebuilds in another directory and compares with the `build` job's artifact, from another runner.

Found while verifying (each job's `run:` steps, taken from the YAML, in fresh containers of the two images; `pqHSM-runs/5e`):

| Finding | Resolution |
|---|---|
| **ASan: a stack-buffer overflow in the pair-wise self-test.** `selftest` `kem()` gave `EVP_PKEY_encapsulate` a 64-byte secret buffer; OpenSSL writes a key's whole secret whatever it is told, and an RSA key checked as ML-KEM (RSASVE) writes 256. C's `pairwise_mlkem` had the same buffer. Production passes each key its own family; the golden test mixes them on purpose | The sizes are asked first and an oversized secret refused before anything is written: FUNCTION_FAILED, C's result, so the golden holds. `evp.rs` `kem_export` has the pattern with its own ML-KEM-768 key only |
| The pkcs11-check gate reads the profile from the module's `fhsm_build_fips_strict`; in the Rust build its reads are folded and the linker dropped it | `#[used]`: a local symbol in `.rodata`, the ABI report unchanged |
| The coverage matrix still asserted C's manufacturer, library name and a readable ECDH secret | DIV-084's strings (the `Manufacturer` line itself, review M8); DIV-057's refusal is the pass |
| pkcs11-check (signed, both profiles): nine ECDH tests derive `{SENSITIVE: False, EXTRACTABLE: True}` from a sensitive key | DIV-057; each read (CKR_TEMPLATE_INCONSISTENT, nothing else) and listed in `tests/pkcs11_check_known_failures.txt` with the reason |
| `tests/abi` lines and `test_audit_key_diag`'s child set `OPENSSL_CONF=/dev/null` and the bypass, so under the provider 61 of 64 failed | `check.sh` `FIPS=1` strips both, as `run_fips_tests.sh` ran the C suite; the child honours `FIPS` |
| The sanitizers could not link the module: `-z defs` refuses the runtime's symbols, which the instrumented executable provides | `module/build.rs` drops it only when `CARGO_CFG_SANITIZE` is set (a nightly build, never signed) |
| TSan re-executes itself without ASLR; the container's default seccomp refuses `personality(2)` | The sanitizer job's container runs with `seccomp=unconfined` |
| TSan: `fork_init` forks while another thread is inside the init, which TSan does not follow (the child hangs in its runtime) | It skips itself under `PQHSM_SANITIZER_THREAD`, which only `sanitize.sh thread` sets |
| TSan reported a race between libcrypto's memcpy and memcmp in `EVP_MAC_fetch` (`audit/tests/props`): OpenSSL 3.5's lock-free reads are invisible without instrumentation | `called_from_lib:libcrypto.so.3`, whose real scope `tsan.supp` states (review M3) |
| `cargo fuzz run` takes no `--locked` | Dropped |
| cargo-deny refused six workspace crates' path dependencies as wildcards | `publish = false`, as the other nine |
| rustfmt had never run: ten files drifted | Formatted with the pinned 1.99.1, in its own commit (`ef5af59`) |
| A full `reuse lint` lists about 440 files never annotated (upstream's, `analysis/`, the fuzz corpus, a BSD-3-Clause text undeclared) | The job lints pqHSM's own files (`reuse lint-file`); the rest is open |

Evidence, in the images built from this commit's Dockerfiles:
- `lint`, `build` (both), `test` (both: the Rust suites, `tests/abi` 64 of 64, the GUI's 6, the tool suites 8 of 8), the audit switch's optional side, `fips-provider` (both: `tests/abi` 64 of 64 with the provider loaded, the service to `/health`), `coverage` (29 pass, 0 fail, 4 skip, both modes), `gui-smoke`, ASan and TSan (72 suites each, `fork_init` skipped under TSan) pass.
- Reproducibility: the `build` job's `libpqhsm.so` `e700128c…` and its seven binaries rebuilt identically in another directory; `baseline.yml`'s two builds (the second from an empty target dir) give the same digest.
- The seven fuzz targets, 60 s each: 1.1 to 8.9 million runs, no crash. Wycheproof smoke and the legacy oracle pass. pkcs11-check, dev-bypass module: 2502 passed, 11 failed, 157 xfailed, no crash; signed, gated: nist-approved-only 2502 passed, 11 failed, all 11 listed; all-mechanisms 2594 passed, 12 failed, all 12 listed (the nine DIV-057 entries above plus those of 2026-10-06).
- Durations here (4 cores): lint 31 s, build 19 to 51 s, test 6 to 8 min, ASan 5 min, TSan 7 min, fips-provider 2 to 3 min, coverage 16 s, the signed pkcs11-check 14 to 17 min. GitHub's are measured once Actions are on.

On GitHub (user, 2026-12-02: "yes, enable Actions and publish the images"): Actions enabled; `build-image.yml` (46764018871) and `test-image.yml` (46764027260) dispatched on the branch published `pqhsm-build` and `pqhsm-test`, public with the repository and pulled anonymously. On `ca1dfff`:
- `CI` (46765249763): all 13 jobs green in 6 min 31 s, start to finish (Q21's open item). The longest jobs: TSan 5 min 29 s, `test` 4 min 34 s and 5 min 3 s, ASan 3 min 37 s; `reproducibility` matched the `build` job's artifact.
- Wycheproof smoke (pull request, 46765249510) and the full run (46765330374); fuzz, 300 s per target (46765322580).
- pkcs11-check, full corpus (46765311848, 38 min): gated, nist-approved-only 93580 tests, 11 failed, all 11 listed; all-mechanisms 93711 tests, 12 failed, all 12 listed; no crash.

Left for later: the release key (`release.yml` imports upstream's `afchine-pubkey.asc`); the docs naming the old images, workflows and `make dist-verify` (`docs/AGD_PRE.md`, `REPRODUCIBLE_BUILD`, the Security Target: 5f); the full REUSE annotation.

### Slice 5e review (architecture-critic, 2026-12-02)

| # | Finding | Resolution |
|---|---|---|
| H1 | `baseline.yml`'s second build reused Cargo's target dir: it re-signed the first build | The target dir is removed first; the two builds agree |
| M1 | The reproducibility job compared two builds in one container | Against the `build` job's artifact, rebuilt in another directory |
| M2 | `REPRO` appended the caller's `RUSTFLAGS` to the signed build: a `--cfg feature="dev-bypass"` there got past `override FEATURES` | Replaced, not appended; `CARGO_ENCODED_RUSTFLAGS` and `CARGO_BUILD_RUSTFLAGS` unset |
| M3 | The TSan suppression's comment overstated its narrowness | The comment states its scope; frames there are unsymbolized, so a function match would not hold |
| M4 | The code-point regex skipped `u32`/`u64`-typed constants | Matched: 251 constants agree (233 before); the unprefixed `rv` codes named as not covered |
| M5 | The PR's jobs name image tags that do not exist until the images are published; a branch dispatch overwrote `:latest` | The order is: publish both images from the branch, then CI. `:latest` from main only |
| M6 | Wycheproof, pkcs11-check and fuzz have no pull-request trigger; the smoke job never ran | Smoke on pull requests; the other three dispatched on the branch for the exit evidence |
| M7 | `dist-verify.yml` deleted while `docs/AGD_PRE.md` sends evaluators to `make dist-verify` | 5f, with the docs (the image's entry point is the outsider's build; `baseline.yml` the reference) |
| M8 | The manufacturer check matched the library line | The `Manufacturer` line itself |
| L1 | `sanitize.sh` ran only the workspace, not the two `ffi` suites | All three runs of `make test` |
| L2 | `release.yml` ships unsigned tarballs when the GPG secret is missing, anchors only the module, ships the nist build's refusing service | Open: release policy, with the key |
| L3 | `runuser` keeps the container's `HOME` | Not changed: nothing under test writes there (the local runs had an unwritable `HOME` too) |
| L4 | `Dockerfile.test`'s header is stale and its base unpinned | Open |

### Slice 5f: the docs (2026-12-03)

Decisions first (user): scope, 2026-12-02, "Operator docs now, mark evaluation (Recommended)": the operator and developer docs rewritten for the Rust build, the FIPS and Common Criteria documents marked as describing the C until they are rewritten, the blog and the records left as history. The security contact, 2026-12-02, "GitHub private reporting (Recommended)": private vulnerability reporting enabled on `mor-sec/pqHSM`, and upstream's address and GPG key gone from `SECURITY.md` and `CONTRIBUTING.md`. `docs/index.md`, 2026-12-03, "Rewrite for pqHSM".

| Where | What |
|---|---|
| README twins | The build (prerequisites on Debian 13, `make` targets, `make -C legacy` for developers only), the 105 mechanisms (92 approved; of the 13 others, 9 run only in `PROFILE=all-mechanisms` and 4 in no build), the build profile as the only mode switch, the evaluation rows marked as describing the C |
| `docs/DEPLOYING_THE_SERVICE.md` | The installed paths and unit, the OpenSSL FIPS provider's real steps, the policy directory's mode, a system-wide all-mechanisms module, check 2 rewritten (below), the audit check as the `freehsm` user |
| The tool manuals (`FHSM_{TOKEN,CSR,CA,SIGN,CRYPT,GUI}.md`) | The `pqhsm-*` names and old-name links, and how to run them on an installed host: full path, `--module /opt/freehsm/lib/libpqhsm.so`, as `freehsm`; keys a nist-approved-only build makes (`--alg ecdsa-p384`) |
| `ARCHITECTURE`, `REPRODUCIBLE_BUILD` (twins), `TOKEN_STORE_FORMAT`, `RNG`, `DAEMON_PIN`, `P11_KIT_REMOTING`, `AUDIT_DURABILITY`, `THIRD_PARTY_CONSUMERS`, `REST_API_DESIGN`, `RATE_LIMIT`, `DEPENDENCIES`, `PKCS11_CHECK_CAMPAIGN`, `tests/wycheproof/README`, `contrib/p11-kit/README`, `CONTRIBUTING`, `SECURITY`, `DOC_INDEX` | The Rust build, crates and paths. The outsider's reproducible build under rootless podman (`--userns=keep-id:uid=2000,gid=2000`), checked to give the CI's digest |
| Marked `<!-- pqhsm-doc: describes-c -->`, with a visible note | `AGD_OPE`, `AGD_PRE`, `ALC_CMC`, `ATE_FUN`, `AVA_VAN`, `EAL4_PLUS`, `FIPS_140_3` (and their `.fr`), `FIPS_140_3_SECURITY_TARGET`, `SIDE_CHANNEL`, `CST_LAB_SUBMISSION_CHECKLIST` |
| Marked `<!-- pqhsm-doc: record -->`, with a visible note | `ROADMAP`, `REBRAND_CHECKLIST`, `PKCS11_CHECK_FINDINGS`, `OPENSSF_BEST_PRACTICES`, `POST_QUANTUM`, `COMPOSITE_SIGS_GAP`, and four plans |
| `docs/index.md`, `_config.yml` | pqHSM's landing page; FreeHSM's blog listed as history. Pages is off |
| `scripts/doc_audit.py` | Knows the `pqhsm-*` tools; skips a marked file only if it is on the `MARKED` list; a name found only under `legacy/` no longer makes a citation current. Runs in the CI lint job |
| `scripts/gen_p11_thunks.py` | The FIPS column's text (which 4 mechanisms no build handles); `MECHANISMS.md` regenerated |
| `Makefile` | The installed `freehsm.conf` drops `mode`; install warns when an old conf sets it, and when a nist-approved-only install leaves an all-mechanisms service behind; installs `DEPLOYING_THE_SERVICE.md` with the service, which the unit's `Documentation=` names. Uninstall shreds everything under the state directories and removes the unit's drop-ins |
| `crypto/src/conf.rs` | Comment only: `mode` is not read |

Found while verifying:

| Finding | Resolution |
|---|---|
| Check 2 in the deployment guide expected 400 for a client-sent subject header. nginx's `proxy_set_header` replaces the header, so a correct proxy served the request (200), and 400 only meant a proxy that adds | The client claims another subject that owns another key: 403 with a correct proxy, 200 with one that does not set the header, 400 with one that adds |
| The outsider's build under rootless podman could not write `out-dist` | `--userns=keep-id:uid=2000,gid=2000`; docker: `chmod a+w out-dist` |
| `pqhsm-token migrate-zero-dek` (DIV-010) is the token crate's `tool` binary, which `make` neither builds nor installs; the installed `pqhsm-token` is the provisioning tool | `TOKEN_STORE_FORMAT.md` says how to build it, back up the store and run it as `freehsm` (checked: it builds and prints its usage). The two binaries sharing a name is open |
| The RNG doc said SHA-256 conditions the pool; it is SHA2-384 | Corrected |
| `THIRD_PARTY_CONSUMERS` gave the C's PKCS#11 URI | DIV-084's `model` and `manufacturer` beside it |
| doc_audit counted a name present only in `legacy/`, so live citations of C files passed | Their `legacy/` paths; four C-era analyses marked as records; the French README's C to-do list removed (the English had none) |

Evidence (`pqHSM-runs/5e`, batch7, `localhost/pqhsm-build:5e`): `check_doc_twins` 10 pairs, no difference; `doc_audit --build out/stage` no option and no path missing (`pqhsm-audit` not staged by `make test-tools`, so its flags are not checked); the lint job with the new step, and the all-mechanisms build job (`install_check.sh`: conf, docs, unit, uninstall leaving nothing) pass; actionlint 1.7.7 on `ci.yml` clean. An install sequence in the image: all-mechanisms then nist-approved-only over it with `mode = fips` added to the conf prints both warnings; uninstall removes the state directory, the drop-in directory and the service.

Open: the release key (5e L2); the module's error messages cite `AGD_PRE` and `AGD_OPE` sections, which describe the C (`DOC_INDEX` says so); `systemd-creds` usage in `DAEMON_PIN` is not run here; ci.yml's coverage matrix still varies `FHSM_MODE`, which nothing reads; the two `pqhsm-token` binaries; the tools' default `--module ./libfreehsm.so`; the full REUSE annotation.

### Slice 5f review (architecture-critic, 2026-12-03)

| # | Finding | Resolution |
|---|---|---|
| H1 | Deployment check 2's expectation was backwards | Rewritten (above) |
| H2 | The manuals' examples, run as written on an installed host, use a tool not on `PATH`, the wrong module, and as root leave root-owned files in the token directory that the service cannot open | A paragraph in each manual: full path, `--module`, `sudo -u freehsm` |
| H3 | The documented zero-DEK recovery command is not installed | Build and run steps |
| M1 | "Then `openssl fipsinstall`" was not enough to load the provider | The steps from `ci_install_openssl_fips.sh` |
| M2 | Error messages cite the marked AGD documents | `DOC_INDEX` flags them; open |
| M3 | The README's prerequisites were the C's (`/usr/local/ssl`) | Debian 13 packages |
| M4 | An old conf keeps `mode` silently | Install warns |
| M5 | A nist install over an all-mechanisms one leaves the service | Install warns; the guide says the module is system-wide |
| M6 | doc_audit: any marker skipped any file; `legacy/` names counted; patterns too broad; `pqhsm-audit` unknown; not in CI | `MARKED` list, `legacy/` excluded, patterns narrowed, `pqhsm-audit` added, lint step |
| M7 | Build prerequisites incomplete | build-essential, binutils, python3 |
| M8 | `systemd-creds` usage untested | Open |
| M9 | The walkthroughs' default composite key is refused by the default build | `--alg ecdsa-p384` |
| M10 | `OPENSSF_BEST_PRACTICES` mixed upstream's entry with pqHSM's claims | Restored and marked as a record |
| L1 | SHA-256 for SHA2-384 | Corrected |
| L2 | `make -C legacy` mentions | Developers only, and the two probes said to be standalone |
| L3 | "13 only in all-mechanisms" | 9 and 4, in the READMEs and the generator |
| L4 | Uninstall missed `tokens/audit.key`, the logs and the drop-ins | Fixed, checked |
| L5 | `make install` resets `/etc/freehsm`'s mode | Said in the guide |
| L6 | The GUI doc lacked `0x80000009` | Added |
| L7 | Three records had no visible note | Added |
| L8 | README rows cite marked documents | Annotated |
| L9 | The coverage matrix's `FHSM_MODE` is a no-op | Open |
| L10 | `gen_p11_thunks` writes a C tree under `--root` | `CONTRIBUTING` says to use a scratch root |
| Nits | Verify the unit after install; `pqhsm-audit`'s path and user; `DAEMON_PIN` wording; `digest.txt`'s contents; the `conf.rs` comment | Done |

### Phase 6 exit: the UAT dry run (2026-12-03)

User, 2026-12-03: "go, start the phase-exit UAT". Before handing over the checklist (`analysis/pqHSM/PHASE6_UAT.md`), each of the brief's four walkthroughs was run once on the all-Rust build, deployed by following `docs/DEPLOYING_THE_SERVICE.md` literally: a Debian 13 container booted with systemd 257, the `PROFILE=all-mechanisms` build installed by `make install`, the guide's FIPS provider steps, PIN block, credential and unit, nginx 1.26 with mTLS (`~/Projects/pqHSM-runs/uat`).

| Finding | Resolution |
|---|---|
| **Every request through nginx answered 400 "refused".** The daemon reads `HTTP/1.1` only (as C's did) and nginx proxies HTTP/1.0 unless told; the audit log said `"reason":"version"`. The guide's nginx block had never been run against the daemon: `tests/proxy_nginx.sh` puts a Python stand-in behind nginx | `proxy_http_version 1.1;` in the guide's block, and in the test's three blocks, which say they copy it (the test passes with it, as an ordinary user) |
| The guide never created the keys its policy names, and did not say the service signs with the composite mechanism only (C's did too): an ECDSA key in the policy answers 500 | A "The keys" step: `pqhsm-csr keygen`'s default, as `freehsm` |
| The PIN block `unset` the SO PIN in the line after "keep the SO PIN" | It prints it, to be copied, before the `unset` |
| `systemd-creds list` describes the calling shell ("No credentials passed") | `systemd-run -p LoadCredentialEncrypted=… systemd-creds list`, which shows what a unit receives (`weak` in a rootless container) |
| The public listener (OCSP, `/certificates`) had neither a unit nor a proxy example. Found while wiring it: `--ca-cert` must be DER (a PEM refuses the start, DIV-083, though `pqhsm-ca` takes PEM); the OCSP key must be composite (an ECDSA CA answers every query `internalError`, logged nowhere) | A section with the drop-in, the nginx block and those three conditions |
| Check 5 sent the auditor to `AGD_OPE` §4.4 (which describes the C) for the key | The `od` line that turns `audit.key` into the verifier's hex; and where a refusal's reason is (the `request_refused` event) |

Not findings: the tools' hints name `fhsm-csr` and `fhsm-ca` (DIV-084 keeps the old names in hints for one release); an issued certificate's subject was double-encoded because the test's own `openssl req -subj` lacked `-utf8`.

Evidence, a fresh container from the final image: `setup.sh` (the guide's steps) then every `bash` block of `PHASE6_UAT.md`, extracted and run verbatim: A, sign 200 (3 373 bytes), verify 200, the client naming itself 403, the two other-key refusals 403 and byte-identical, a subject not in the policy 403, an altered message 422; B, issued, the SAN and CRL URL in place; C, `/certificates` 200 and the CA's, OCSP good, revoked after `pqhsm-ca revoke` without a restart, another issuer's certificate unknown, GET 405; D, 7 logs contiguous and intact, the service's signatures naming web01, the refusals with their reasons, an altered record caught (rc 1). The GUI is the user's: it needs a display (its libraries resolve in the image).
