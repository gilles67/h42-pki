# ADR-0024 — Versionnement et publication

- **Statut** : accepté
- **Date** : 2026-12-04

## Contexte

La phase 7 prépare la première release, celle qui sera déployée avec des données à conserver. Il faut fixer :
- ce que promet un numéro de version ;
- comment une version est publiée ;
- ce que la chaîne de publication contrôle avant de publier.

Le projet n'a qu'un mainteneur, publie une image de conteneur et rien sur PyPI.

## Décision

### SemVer, à partir de 1.0.0
- La version est dans `pyproject.toml` (`X.Y.Z`, Semantic Versioning 2.0.0). La première release est **1.0.0**.
- **Engagements de la 1.x** :
  - **API** : `/api/v1` est stable. On n'y fait que des ajouts : une route, un champ de réponse, un champ de requête
    facultatif, une valeur d'énumération dans une réponse. Toute rupture impose une `/api/v2` et une version
    majeure. Les règles détaillées sont dans `docs/api-stability.md` ;
  - **données** : toute version 1.x ouvre la base d'une version 1.x antérieure, par les migrations, appliquées au
    démarrage après une sauvegarde (ADR-0023). Une base plus récente que le code est refusée ;
  - **configuration** : les variables d'environnement `H42_PKI_*` et les réglages en base documentés gardent leur
    nom, leur type et leur sens. Un réglage peut être ajouté. Un défaut ne change que dans une version mineure, et
    le `CHANGELOG` le dit ;
  - **protocoles** : EST, SCEP, ACME, OCSP, CRL et la fédération suivent leur RFC ou leur document ; une
    correction de conformité n'est pas une rupture.
- **Mineure** (`X.Y`) : fonctions nouvelles, nouveaux réglages, migrations. **Correctif** (`X.Y.Z`) : corrections
  seulement ; une migration n'y apparaît que pour corriger des données.

### Release par tag manuel
- Le mainteneur met à jour `CHANGELOG.md` (format Keep a Changelog, section `## [X.Y.Z] - AAAA-MM-JJ`) et la
  version de `pyproject.toml`, puis **pose à la main le tag `vX.Y.Z`**. Pas de release-please ni de version
  calculée par un outil.
- Le workflow `.github/workflows/release.yml`, déclenché par ce tag :
  1. vérifie que le tag, la version et une section datée du `CHANGELOG` concordent (`scripts/release_check.py`) ;
  2. lance `make check` et `pip-audit` ;
  3. lance **tous les scénarios** Podman (`deploy/all-tests.sh`, conteneurs en lecture seule) ;
  4. construit l'image pour **amd64 et arm64** (Podman, QEMU pour arm64) et la scanne avec Trivy ;
  5. publie sur **`ghcr.io/gilles67/h42-pki`**, avec les tags `X.Y.Z`, `X.Y`, `X` et `latest` ;
  6. crée la **release GitHub**, dont les notes reprennent la section du `CHANGELOG`.
- Permissions minimales : `contents: read` partout, `packages: write` pour la seule publication, `contents: write`
  pour la seule release. Toutes les actions sont **épinglées par empreinte** (SHA du commit, tag en commentaire).
- Une branche `ci/release-dry-run*` déclenche les mêmes jobs **sans publication ni release** : c'est l'essai à blanc
  du workflow.
- La checklist du mainteneur est dans `docs/release.md`. Elle comprend la vérification des bogues externes
  (`docs/bugs/external/`).

### Image
- `python:3.13-slim`, utilisateur non-root, un seul volume `/data`, `HEALTHCHECK` (format docker).
- **Système de fichiers racine en lecture seule** : seuls `/data` et un tmpfs `/tmp` sont écrits. `/tmp` reçoit le
  fichier de battement et, le temps de les charger, les fichiers de la clé TLS (chiffrée, dossier `0700`). Le
  bytecode Python est compilé à la construction. Les exemples, `compose.yaml` et tous les scénarios utilisent
  `--read-only --tmpfs /tmp` (`read_only: true`, `tmpfs: [/tmp]`).
- Labels OCI `org.opencontainers.image.*` : titre, description, version, révision (commit), date, source, licence
  (MIT).
- **Construction multi-architecture** : Podman et un manifeste, en une seule tâche sur un runner `ubuntu-24.04`,
  QEMU (`docker/setup-qemu-action`) pour arm64. Chaque architecture est construite, démarrée en lecture seule
  (`h42pki version`), scannée, puis les deux images rejoignent un manifeste poussé sous chaque tag. Rien n'est
  compilé pendant la construction, puisque toutes les dépendances existent en roues arm64 : QEMU reste assez
  rapide. Les images de base ne sont pas épinglées par empreinte : un correctif Debian ou Python arrive ainsi à la
  construction suivante, et Trivy le vérifie.

### Contrôles de la chaîne de publication
- **`pip-audit`** sur les dépendances verrouillées (`uv.lock`, sans le groupe dev) : échec sur toute vulnérabilité
  connue, sauf celles de `.pip-audit-ignore`, chacune avec sa justification (`scripts/pip-audit.sh`).
- **Trivy** sur l'image (`scripts/trivy-scan.sh`, Trivy en conteneur, épinglé par empreinte) : échec sur toute
  vulnérabilité CRITICAL ou HIGH qui a un correctif, sauf celles de `.trivyignore`, chacune justifiée par un
  commentaire.
- Les deux tournent en CI à chaque push sur `main` et à chaque pull request (`ci.yml`, image amd64), et dans le
  workflow de release.
- **Pas de SBOM ni de signature de l'image en v1** : c'est dans les évolutions futures (roadmap).

## Alternatives considérées

- **release-please, semantic-release** : version et `CHANGELOG` déduits des commits. Avec un seul mainteneur, un
  `CHANGELOG` écrit à la main par grandes fonctions est plus lisible qu'une liste de commits, et un tag posé à la
  main reste un acte délibéré.
- **Docker Buildx** : moteur de référence différent (ADR-0016). Podman construit et pousse les manifestes
  multi-architectures lui-même.
- **Runners arm64 natifs** : plus rapides, mais deux tâches et un manifeste à assembler après coup. À reprendre si
  la construction sous QEMU devient lente.
- **Images de base épinglées par empreinte** : reproductibles, mais chaque correctif de sécurité de l'image de base
  exigerait un changement manuel ; on préfère Trivy à chaque construction.
- **SBOM (Syft, CycloneDX) et signature (cosign)** : utiles, mais pas nécessaires pour une première release
  personnelle. Reportés.

## Conséquences

- Une rupture de `/api/v1`, des données ou des réglages attendra une 2.0.
- Un tag publie : pas de tag sans la checklist de `docs/release.md`.
- Un nouveau correctif de sécurité de l'image de base peut faire échouer Trivy sans changement du code. On
  reconstruit, ou on justifie une exception dans `.trivyignore`.
- Les scénarios de bout en bout tournent sur chaque tag ; une branche `ci/release-dry-run` les lance à volonté,
  sans rien publier.
