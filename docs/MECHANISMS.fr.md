# pqHSM — Référence des mécanismes PKCS#11 v3.2

> English version : [`MECHANISMS.md`](MECHANISMS.md) (auto-généré par `scripts/gen_p11_thunks.py`).

<!-- doc-twins: pointer -- ce fichier n'est pas une traduction de son jumeau
     mais un aiguillage vers lui ; scripts/check_doc_twins.py ne compare pas
     leurs revendications. -->

Ce document est **auto-généré** depuis la base de mécanismes de `scripts/gen_p11_thunks.py`. Le générateur produit uniquement la version anglaise — la table et les colonnes restent identiques quelle que soit la langue, et le vocabulaire technique (CKM, FIPS, NIST SP, RFC) est uniquement disponible en anglais dans les standards normatifs.

Ce wrapper français fournit le contexte général et les conventions de lecture ; pour la table complète des 105 mécanismes, voir le fichier canonique [`MECHANISMS.md`](MECHANISMS.md).

## Synthèse

- **105 mécanismes** déclarés. Depuis v1.1.0, 5 IDs PKCS#11 réservés en plus : Kyber (alias ML-KEM), Falcon, LMS, XMSS, HQC — voir [`POST_QUANTUM.md`](POST_QUANTUM.md).
- **92 approuvés** (dispatchables dans le profil `nist-approved-only`)
- **13 non approuvés** : présents seulement dans le profil `all-mechanisms`, choisi **au build**.

## Un seul axe : le profil de build

Le profil de build est le seul commutateur de mode : `make PROFILE=nist-approved-only` (par défaut) ou `make PROFILE=all-mechanisms`, qui fixe `fhsm_build_fips_strict`. Le mode runtime du C (`FHSM_MODE`, `mode =` dans `/etc/freehsm/freehsm.conf`, `legacy/src/fhsm_mode.c`) n'a pas été porté en Rust (décision Q16 du brief, `analysis/pqHSM/MODERNIZATION_BRIEF.md`) ; rien à l'exécution ne peut atteindre un mécanisme que le profil a laissé de côté.

| Profil | Mécanismes non approuvés |
|---|---|
| `nist-approved-only` (défaut) | ni annoncés ni acceptés |
| `all-mechanisms` | dispatchables |

## Conventions de lecture de la table

- **Colonne « FIPS »** : `✅` = approuvé (toujours dispatchable), `❌` = non-approuvé (dispatchable seulement dans `all-mechanisms`).
- **Colonne « Op »** : la catégorie d'opération PKCS#11 (`encrypt`, `decrypt`, `sign`, `verify`, `digest`, `keygen`, `keypair`, `wrap`, `derive`, `encap`, `decap`).
- **Colonne « Handler »** : le symbole de la table de dispatch C pour laquelle la liste a été écrite (`legacy/src/gen/fhsm_dispatch.c`). Le module Rust ne garde que le fait qu'un mécanisme a un handler propre (`handled` dans `modernized/pqHSM/core/src/mechs/table.rs`).

## Renvois croisés

- La **source unique de vérité** est `scripts/gen_p11_thunks.py`.
- La **table des mécanismes** du module est générée dans `modernized/pqHSM/core/src/mechs/table.rs` par `modernized/pqHSM/scripts/gen_mechs_rs.py`.
- Les **valeurs CKM_*** sont vérifiées contre le `pkcs11t.h` OASIS par `scripts/check_mech_codepoints.py` (job lint de la CI).
- La §4 de `FIPS_140_3.fr.md` liste les mêmes algorithmes approuvés groupés par famille — l'évaluateur peut faire un diff de ce document avec la version anglaise auto-générée pour confirmer la conformité.

## Localisation du générateur

La localisation française complète du `MECHANISMS.md` auto-généré est suivie comme amélioration future dans le tracker d'issues (label `i18n/mechanisms`). Tant qu'elle n'est pas implémentée, la version anglaise prévaut.
