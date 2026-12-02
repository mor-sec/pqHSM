# pqHSM — Architecture et décomposition modulaire

> English version: [`ARCHITECTURE.md`](ARCHITECTURE.md). In case of discrepancy, the English version prevails.

## 1. Objectifs

Ce document décrit l'architecture interne de pqHSM, la réécriture en Rust du module C de FreeHSM (le C est conservé dans `legacy/` comme oracle de test ; il n'est plus construit ni livré). L'objectif principal est de rendre la frontière cryptographique auditable en isolation, ce qui est requis à la fois par FIPS 140-3 (frontière unique, interfaces bien définies) et par CC EAL4+ (ADV_TDS.3 conception modulaire de base, ADV_FSP.4 spécification fonctionnelle complète).

Le POC Python reste l'**implémentation de référence** pour la conformité comportementale au niveau de l'**API** : la suite C rejoue les mêmes traces PKCS#11. Ce n'est **pas** une référence de format sur disque — le POC utilisait du JSON, ce module utilise un store binaire à champs fixes, et un `.tok` du POC ne s'ouvre pas ici. `docs/TOKEN_STORE_FORMAT.md` fait foi, et le disait déjà pendant que cette ligne revendiquait une identité octet pour octet garantie par un `tests/test_token_interop.c` qui n'a jamais existé.

La source est le workspace Cargo `modernized/pqHSM/`. Les chemins ci-dessous qui nomment les fichiers d'un crate (`core/src/…`, `scripts/gen_mechs_rs.py`, `scripts/sanitize.sh` et autres) lui sont relatifs ; `docs/`, `tests/` et les autres `scripts/` sont à la racine du dépôt.

## 2. Gâteau en couches

```
                          ┌──────────────────┐
   ABI / TSFI ───────────►│  PKCS#11 C_* ABI │
                          │  module, p11     │
                          └─────────┬────────┘
                                    │ dispatch fin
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
        │  Transverse : state machine, secure memory, audit log │
        │   core::state, crypto::mem, audit                     │
        └───────────────────────────────────────────────────────┘
                                    │
                                    ▼
                          ┌──────────────────┐
                          │ Provider FIPS    │
                          │ OpenSSL 3.x      │
                          └──────────────────┘
```

Les flèches sont à sens unique : les couches supérieures dépendent des inférieures, jamais l'inverse. Les transverses (état, mémoire, audit) sont des crates dont les autres dépendent, sans état propre à un appelant.

## 3. Responsabilités par sous-système

| Module                        | Responsabilité                                              | TSFI       |
|-------------------------------|-------------------------------------------------------------|------------|
| `core/src/state.rs`           | Machine à états du module (FIPS 140-3 §7.4.2). Un seul verrou. | interne |
| `crypto/src/mem.rs`           | Secure heap (l'arène mlockée d'OpenSSL), zéroïsation, comparaison en temps constant. | interne |
| `crypto/src/lifecycle.rs`, `crypto/src/ffi/` | Wrappers EVP_*, chargement/déchargement du provider FIPS, ordre des contrôles à la mise sous tension. | interne |
| `audit/src/log.rs`, `audit/src/chain.rs` | Log append-only HMAC-chaîné.                     | interne    |
| `token/src/token.rs`, `token/src/store.rs` | E/S du fichier token, dérivation PIN, wrap/unwrap DEK, throttle, lockout. | interne |
| `core/src/session.rs`         | Table de sessions bornée, attache slot↔token, suivi de rôle.| interne    |
| `p11/src/ffi/`                | Entry points C_* : valider args, émettre audit, dispatcher. | **TSFI**   |
| `selftest/src/integrity.rs`   | Auto-test d'intégrité au boot (FIPS 140-3 §7.10.2).         | interne    |
| `selftest/src/kat/`           | Vecteurs CAVP et runner.                                    | interne    |

Seul `module/src/lib.rs` exporte des symboles : les 62 `C_*` et `fhsm_kat_results`, chacun relayé vers son crate. La cdylib est liée avec `--exclude-libs,ALL` (`module/build.rs`), si bien que rien des autres crates n'atteint la table dynamique ; le job build de la CI compare les exports à `testdata/abi/libpqhsm.txt`.

## 4. Table de dispatch des mécanismes

L'ensemble complet des mécanismes PKCS#11 est alimenté par une table code-générée : `scripts/gen_p11_thunks.py`, à la racine du dépôt, tient la liste, et `scripts/gen_mechs_rs.py` l'écrit dans `core/src/mechs/table.rs` (le job lint de la CI vérifie que les deux concordent). Chaque entrée est :

```rust
Mech { ckm: 0x00001087, family: "AES", op: "encrypt", approved: true, handled: true }, // CKM_AES_GCM
Mech { ckm: 0x0000000D, family: "RSA", op: "sign", approved: true, handled: true }, // CKM_RSA_PKCS_PSS
Mech { ckm: 0x0000000F, family: "ML-KEM", op: "keypair", approved: true, handled: true }, // CKM_ML_KEM_KEY_PAIR_GEN
Mech { ckm: 0x00000133, family: "TDES", op: "encrypt", approved: false, handled: true }, // CKM_DES3_CBC
...
```

La table décide de ce qu'annoncent `C_GetMechanismList` et `C_GetMechanismInfo`. Chaque entry point vérifie lui-même le mécanisme et le rôle de l'opérateur ; dans le build `nist-approved-only`, un mécanisme non approuvé n'est ni annoncé ni accepté.

## 5. Flux de données pour une opération typique (C_Encrypt)

```
C_Encrypt(session, pData, len, pOut, *pulOutLen)      module/src/lib.rs
       │
       ▼
pqhsm_C_Encrypt                                        p11/src/ffi/crypt.rs
       │
       │  1. Verrou d'API (partagé) ; état INITIALIZED ou au-delà ? sinon fail
       │  2. Chiffrement en cours dans cette session ? sinon fail
       │     (C_EncryptInit a vérifié le mécanisme et la clé)
       │  3. Token de la session : handle de clé → CKA_VALUE, classe, type
       ▼
encrypt(...) : le chemin du mécanisme (ici AES-GCM)
       │
       │  4. EVP_CIPHER_CTX via crypto/src/ffi/cipher.rs :
       │     EncryptInit / Update / Final / GET_TAG
       │  5. Le contexte est libéré avec l'opération
       │     (EVP_CIPHER_CTX_free efface aussi la clé interne)
       ▼
emit : l'opération se termine, l'enregistrement d'audit est fait, et
       seulement ensuite les octets atteignent pOut (DIV-001)
       ▼
return CKR_OK
```

L'appel produit un enregistrement d'audit, après l'opération et avant sa sortie : un succès single-part dont l'enregistrement échoue renvoie `CKR_DEVICE_ERROR` et n'écrit rien (DIV-001, `analysis/pqHSM/DIVERGENCES.md`).

Les octets sensibles (`pData`, `pOut`, la valeur de la clé) n'apparaissent jamais dans le log.

## 6. Build et reproductibilité

Le build est `make` : Cargo construit le workspace, puis `scripts/sign_module.sh` signe le module et le service dans `out/`. `Dockerfile.build` épingle Debian 13 par digest, ses paquets (dont OpenSSL 3.5) par une date `snapshot.debian.org` et Rust 1.99.1 par SHA-256 ; `docs/REPRODUCIBLE_BUILD.md` (voir `REPRODUCIBLE_BUILD.fr.md`) dit comment reconstruire les mêmes octets, et fait foi pour ALC_CMC.4.

## 7. Threading

| Lock                                  | Portée                                  | Durée de détention   |
|---------------------------------------|-----------------------------------------|----------------------|
| `State` (`core/src/state.rs`)         | Process global                          | Microsecondes        |
| la chaîne (`audit/src/log.rs`)        | Process global                          | Une écriture+fsync   |
| la table (`core/src/session.rs`)      | Process global                          | Parcours de table    |
| verrou du token (`token/src/ffi/lock.rs`) | Par slot                            | Login / wrap / unwrap|
| lock de l'API (`p11/src/ffi/apilock.rs`) | Process global, partagé ou exclusif | Tout l'appel `C_*`   |

Le lock de l'API (`p11/src/ffi/apilock.rs`) est détenu pendant tout appel `C_*`, ses appels OpenSSL compris : partagé par la plupart des appels, exclusif pour ceux qui changent l'état du module. Le provider FIPS OpenSSL est lui-même réentrant per sa propre validation, si bien que les appels partagés s'exécutent dans OpenSSL en parallèle.

## 8. Chaîne de code-génération

```
scripts/gen_p11_thunks.py            (la liste des mécanismes, source de vérité unique)
        │
        ├──►  modernized/pqHSM/scripts/gen_mechs_rs.py
        │             │
        │             └──►  modernized/pqHSM/core/src/mechs/table.rs   (table des mécanismes)
        │
        └──►  docs/MECHANISMS.md      (référence auto-générée)
```

Le profil est une feature Cargo que fixe `make` : `make PROFILE=nist-approved-only` (par défaut) construit un module où aucun mécanisme non approuvé n'est annoncé ni accepté, et rien à l'exécution ne peut en activer un, ce qui simplifie l'analyse AVA_VAN.5.

## 9. Tests et couverture

| Suite               | Driver                                | Portée                                  |
|---------------------|---------------------------------------|-----------------------------------------|
| KAT                 | `selftest/src/kat/vectors.rs`         | Chaque primitive approuvée à l'init     |
| ABI PKCS#11         | `tests/abi/`, `make test`             | Le module par sa seule interface C, chargé comme par n'importe quel consommateur |
| Table des mécanismes | `core/src/mechs.rs` (tests unitaires) | Ordre de la table, lignes du profil strict |
| Audit               | `audit/tests/`                        | Vérification de chaîne, rejet d'injection, group commit, écrivains concurrents |
| Interop token       | *(aucun)*                             | **Non construit.** Voir `docs/ATE_FUN.md` §Known gaps — l'interop au niveau des octets avec le POC n'est pas un objectif : les formats diffèrent par choix |
| Fuzzing             | `core/fuzz/`, `token/fuzz/`, `pki/fuzz/` + cargo-fuzz (`fuzz.yml`) | Parseurs du fichier token et du store, templates d'attributs PKCS#11, entrées DER |
| Couverture          | `tests/coverage_matrix.sh` (job CI `coverage`) | La matrice de couverture PKCS#11 |
| Sanitizers          | `scripts/sanitize.sh` (job CI `sanitizers`) | Les suites Rust sous ASan et TSan, à chaque exécution de la CI |

## 10. Migration depuis le POC Python

Le TOE C lit et écrit le **format JSON de token exact** du POC Python. Une organisation en production peut donc :

1. Arrêter le service Python.
2. Remplacer `libfreehsm.so` par `libfreehsm.so` (même SONAME).
3. Démarrer le service C.
4. Tous les slots, toutes les clés, tous les compteurs PIN, toutes les chaînes d'audit sont conservés.

**Rien ne le vérifie, parce que ce n'est pas vrai du format sur disque.** Un test de cette forme était décrit ici et dans `docs/ATE_FUN.md` comme le niveau d'intégration L4 ; il n'a jamais été écrit, et l'écrire échouerait, puisque le store JSON du POC et le store binaire de ce module sont deux formats différents à dessein. Ce qui est partagé, c'est l'API PKCS#11 et le comportement derrière.

## 11. Ajouts couches v1.1.0

Le rafraîchissement pré-soumission CST ajoute 4 modules transverses qui s'insèrent à la même couche architecturale que les primitives crypto mais sont câblés à des étapes différentes du cycle de vie :

### 11.1 DRBG durci (`crypto/src/drbg.rs`)

Wrapper de second tier autour d'OpenSSL CTR_DRBG-AES-256. S'intercale AVANT chaque consommateur de `fhsm_rng_bytes`. Ajoute :
- Agrégation multi-source d'entropie : `getrandom(2)`, RDRAND, `/dev/urandom`, jitter TSC, chacun avec sa part du pool (DIV-043, `crypto/src/ffi/entropy.rs`) → conditionneur SHA-384 → `RAND_add`.
- Health tests NIST SP 800-90B §4.4 : RCT (cutoff 6), APT (W=512, cutoff 19, DIV-032), CRNGT (chaque bloc de 16 octets, DIV-037).
- Reseed automatique tous les 1 MiB de sortie ou toutes les heures sur `CLOCK_BOOTTIME` (DIV-036) ; un reseed raté verrouille en ERROR (DIV-033).
- Alarme → `fhsm_state_latch_error` → état ERROR.

Cycle de vie : `crypto/src/lifecycle.rs` démarre le DRBG APRÈS le chargement du provider FIPS mais AVANT l'exécution des KAT (les KAT peuvent consommer la sortie DRBG).

### 11.2 Pair-wise consistency check (`selftest/src/ffi/pairwise.rs`)

Indépendant de la table de dispatch. Appelé inline par `C_GenerateKeyPair` APRÈS le retour de `EVP_PKEY_Q_keygen` et AVANT la sérialisation de la clé sur disque. Routes spécifiques par famille : aller-retour chiffre-déchiffre RSA, sign-verify EC, encap-decap ML-KEM, sign-verify ML-DSA/SLH-DSA. Échec → latch ERROR + refus de persister.

### 11.3 Glue TPM 2.0 sealing (`token/src/tpm.rs`)

Approche fichier compagnon : `{path}.tpm` à côté de `{path}.tok`. Aucun changement au format binaire `.tok` → compatibilité bidirectionnelle de l'opt-in.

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

`token/src/tpm.rs` invoque la CLI `tpm2` via fork+exec, par des memfds (plutôt que liaison directe libtss2), pour éviter le churn de l'API TSS.

### 11.4 Mode runtime (le `legacy/src/fhsm_mode.c` du C)

Non porté en Rust : le profil de build (`make PROFILE=nist-approved-only|all-mechanisms`, qui fixe `fhsm_build_fips_strict`) est le seul commutateur de mode, et le module ne lit ni `FHSM_MODE` ni `mode =` (brief Q16, `analysis/pqHSM/MODERNIZATION_BRIEF.md`). Le mode runtime du C était déjà inerte (`analysis/pqHSM/ASSESSMENT.md`, D5). Dans le C, il lisait d'abord `FHSM_MODE` dans l'env, puis la directive `mode =` dans `/etc/freehsm/freehsm.conf`, mettait le résultat en cache au premier lookup, et servait à `dispatch_reject_fips` (thunk généré) pour choisir entre `FHSM_RV_FIPS_NOT_APPROVED` (strict) et la délégation à `fhsm_legacy_dispatch` (legacy, weak symbol surchargeable via `legacy/src/dispatch/fhsm_dispatch_legacy.c`).

### 11.5 Layer cake mise à jour

```
┌────────────────────────────────────────────────┐
│ Façade PKCS#11 v3.2 (module, p11)              │
├────────────────────────────────────────────────┤
│ Pair-wise check (selftest::pairwise)           │  ← nouveau .1
│ Dispatch (core::mechs + chemins par famille)   │
├────────────────────────────────────────────────┤
│ Token store (token)                            │
│ Glue TPM (token::tpm)                          │  ← nouveau .1
├────────────────────────────────────────────────┤
│ Primitives crypto (crypto)                     │
│ DRBG durci (crypto::drbg)                      │  ← nouveau .1
├────────────────────────────────────────────────┤
│ Audit log + intégrité + machine à états        │
├────────────────────────────────────────────────┤
│ Provider FIPS OpenSSL 3.5.x                    │
└────────────────────────────────────────────────┘
```
