# pqHSM — Build reproductible

> English version: [`REPRODUCIBLE_BUILD.md`](REPRODUCIBLE_BUILD.md). In case of discrepancy, the English version prevails.

Ce document décrit comment reproduire le `libpqhsm.so` et les outils `pqhsm-*` **bit-pour-bit identiques** livrés dans une release donnée. La reproductibilité est requise par **CC EAL4+ ALC_CMC.4** et est l'attente standard des laboratoires FIPS 140-3.

## 1. Vérification rapide

```bash
git clone https://github.com/mor-sec/pqHSM.git
cd pqHSM
git checkout vX.Y.Z
podman build -f Dockerfile.build -t pqhsm-build .
mkdir -p out-dist
podman run --rm --userns=keep-id:uid=2000,gid=2000 -v "$PWD":/src:ro -v "$PWD/out-dist":/out pqhsm-build
```

L'image construit sous son utilisateur `freehsm` (uid 2000), qui doit pouvoir écrire dans `out-dist` : `--userns=keep-id:uid=2000,gid=2000` fait de cet uid le vôtre, et les sorties vous appartiennent (sans cette option, podman sans root échoue avec *Permission denied* sur `/out/digest.txt`). Avec `docker`, retirez cette option et lancez d'abord `chmod a+w out-dist`. Au lieu de construire l'image, on peut tirer celle qu'utilisent la CI et la release, `ghcr.io/mor-sec/pqhsm-build:debian13-20261006-rust1.99.1-nightly2026-11-10`.

Le conteneur copie la source montée en lecture seule, sans les `modernized/pqHSM/target*`, `out/` et `.git` de l'hôte, lance `make` (build et signature) dans la copie, et écrit le SHA-256 de `libpqhsm.so` et de chaque fichier `out/pqhsm-*` (les outils, le service, et l'empreinte `.integrity-sha384` du service) dans `out-dist/digest.txt`. La ligne de `libpqhsm.so` doit correspondre à `dist/refs/vX.Y.Z.sha256` et au `libpqhsm.so.sha256` publié avec la release. La sortie attendue se termine par :

```
[repro] build complete (signed)
<sha256>  libpqhsm.so
<sha256>  pqhsm-audit
...
```

Aucune release Rust n'est encore taguée (la version du workspace est 0.1.0). Les références des releases C sont dans `legacy/dist/refs/`.

## 2. Ce qui est épinglé

| Couche                  | Mécanisme d'épinglage                          |
|-------------------------|------------------------------------------------|
| Image OS de base        | `debian:trixie-20261005-slim@sha256:a29215f6...` (digest, pas tag) |
| Paquets Debian (OpenSSL 3.5, binutils, l'éditeur de liens C) | `snapshot.debian.org` à `ARG SNAPSHOT` |
| Rust                    | 1.99.1, l'archive autonome vérifiée contre son SHA-256 publié |
| Crates                  | `modernized/pqHSM/Cargo.lock` ; chaque build passe `--locked` |
| Chemins absolus         | `RUSTFLAGS=--remap-path-prefix=<checkout>=/pqhsm` (`Makefile` de premier niveau) |
| Horodatages             | `SOURCE_DATE_EPOCH=1735689600`                 |
| Signature               | déterministe : `scripts/sign_module.sh` écrit le SHA-384 du module lui-même dans `.fhsm_digest` |

## 3. Sources de non-déterminisme éliminées

| Source                                  | Défense                                      |
|-----------------------------------------|----------------------------------------------|
| Chemin du checkout dans les messages de panique et les infos de débogage | `--remap-path-prefix` ; `make` remplace les `RUSTFLAGS` de l'appelant au lieu de les compléter |
| Versions du compilateur et de l'éditeur de liens | Rust 1.99.1 et le snapshot apt (§6) |
| Versions des crates                     | `Cargo.lock`, `--locked`                     |
| Ensemble de features                    | fixé par `make` à partir de `PROFILE` et `AUDIT` (`override FEATURES`) |
| Section `.comment` (version toolchain)  | digest de l'image de base, snapshot apt et épingle Rust (§6) |
| Restes d'un build précédent             | le conteneur construit dans une copie sans les répertoires cibles de l'hôte |
| Collation dépendant de la locale        | `LC_ALL=C.UTF-8`, `LC_COLLATE=C` dans l'image |

## 4. Reproduction manuelle (sans conteneur)

Si votre environnement ne peut pas exécuter de conteneurs (labo air-gappé), vous pouvez reproduire manuellement à condition de répliquer la toolchain :

```bash
# Rust 1.99.1 et les paquets Debian 13 du snapshot de Dockerfile.build
export SOURCE_DATE_EPOCH=1735689600
export LC_ALL=C.UTF-8 TZ=UTC
make clean
rm -rf modernized/pqHSM/target-release   # make clean garde les répertoires cibles de Cargo
make
sha256sum out/libpqhsm.so   # comparer au digest publié
```

Le chemin du checkout est sans effet : `make` le remappe. Toute dérive de version de `rustc`, de l'éditeur de liens C (`build-essential`) ou de `libssl-dev` fera diverger le digest. La section `.comment` de l'ELF produit embarque les chaînes de version de la toolchain ; utiliser `readelf -p .comment out/libpqhsm.so` pour inspecter.

## 5. Intégration CI

Trois workflows touchent à la reproductibilité, et ils doivent concorder :

| workflow | construit dans | fait |
|---|---|---|
| `ci.yml`, job `reproducibility` (à chaque exécution de la CI) | `ghcr.io/…/pqhsm-build:debian13-20261006-rust1.99.1-nightly2026-11-10` | reconstruit dans un autre répertoire et compare à la sortie signée `nist-approved-only` du job `build`, qui a tourné sur un autre runner |
| `baseline.yml` (à la demande) | la même image | construit et signe deux fois, la seconde depuis un répertoire cible vide, refuse si les deux diffèrent, et donne `dist/refs/vX.Y.Z.sha256` à commiter |
| `release.yml` (sur un tag) | la même image | refuse de publier un build qui ne correspond pas à `dist/refs/` |

L'image ghcr est elle-même construite depuis `Dockerfile.build`
(`build-image.yml`, dès que ce fichier change sur `main`). Les trois lignes
mesurent donc l'image de release. Savoir si quelqu'un d'autre, partant du seul
dépôt, obtient les mêmes octets, c'est le chemin du §1, qu'aucun workflow ne
lance plus : `dist-verify.yml`, qui le lançait sur chaque tag pour le C, a été
retiré avec le build C.

<!-- doc-audit: allow dist-verify.yml -- workflow du C, retiré ; nommé comme historique -->


De v2.2.0 à v2.3.1, les deux ne concordaient pas : `dist-verify` a échoué sur chaque
tag pendant que `release.yml` passait. `Dockerfile.build` désignait
`debian:trixie-slim` par son tag et installait ce qu'apt proposait le jour même
: l'image ghcr gardait la toolchain du jour de sa construction — les
reconstructions suivantes venaient du cache de couches d'Actions — et chaque
build à neuf suivait les mises à jour de Debian. Les binaires publiés
correspondaient toujours à leurs références ; une reconstruction indépendante
n'aurait pas pu les retrouver. Épinglé le 2026-10-14, pour v2.4.0 (§6).

## 6. Mise à jour de l'environnement de build

`Dockerfile.build` fixe la toolchain par trois épingles, et rien d'autre ne doit
la faire bouger :

- l'image de base, `debian:trixie-AAAAMMJJ-slim@sha256:…` — le digest de
  l'index multi-architecture d'un tag daté, lu sur Docker Hub ;
- `ARG SNAPSHOT`, un horodatage `snapshot.debian.org` : apt lit l'archive telle
  qu'elle était à cet instant, et toutes les versions de paquets en découlent ;
- `ARG RUST_VERSION` et `ARG RUST_SHA256`, l'archive Rust et son SHA-256
  publié. (`ARG NIGHTLY` épingle la nightly des jobs sanitizers et fuzz, qui ne
  construisent rien de livré.)

Pour les déplacer, lors d'une mise à jour de la toolchain ou d'OpenSSL :

1. Choisir un tag `trixie-*-slim` daté et son digest d'index, et un `SNAPSHOT`
   à cette date ou après, ou une version de Rust et son SHA-256. Les changer
   dans `Dockerfile.build` dans un seul commit, avec le tag d'image que nomme
   chaque workflow : ce tag porte la date du snapshot, la version de Rust et la
   nightly.
2. La fusion sur `main` reconstruit l'image ghcr (`build-image.yml`). Vérifier
   que la CI est verte sur cette image.
3. Monter la version : une nouvelle toolchain donne de nouveaux octets, et une
   référence n'appartient qu'à une version.
4. Lancer `baseline.yml`, commiter la référence, puis lancer le chemin d'un
   tiers (§1) sur ce commit : il doit concorder avec la référence avant le tag,
   pas après.
5. Indiquer les nouvelles épingles dans les notes de version.

## 7. Vérification par un évaluateur

Pour les évaluateurs CMVP / CESTI :

1. Télécharger l'archive source publiée : `pqhsm-vX.Y.Z-src.tar.xz` (et son sidecar `.sha256`).
2. Vérifier que le digest d'archive correspond aux release notes.
3. Lancer dessus le build en conteneur du §1 ; le SHA-256 du `libpqhsm.so` produit DOIT correspondre à celui des release notes et à `dist/refs/vX.Y.Z.sha256`, et sa section `.fhsm_digest` DOIT porter la signature, pas le placeholder tout à zéro (voir `FIPS_140_3.fr.md` §6.1).
4. Optionnellement, lancer le même processus sur un second host (distribution différente, vendor CPU différent) pour confirmer l'indépendance du host.

Une correspondance réussie ferme l'exigence de preuve **ALC_CMC.4** pour la release.
