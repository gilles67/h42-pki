# Checklist de release

Décision : ADR-0024. Une release est un tag `vX.Y.Z` posé **à la main** par le mainteneur. Le workflow
`.github/workflows/release.yml` fait le reste : vérifications, scénarios, image amd64 et arm64, publication sur
`ghcr.io/gilles67/h42-pki`, release GitHub. Rien n'est publié avant que tous ses contrôles soient passés.

Choisir le numéro (SemVer, ADR-0024) :
- correctif `X.Y.Z+1` : corrections seulement ;
- mineure `X.Y+1.0` : fonctions, réglages, migrations, ajouts à `/api/v1` ;
- majeure : rupture de `/api/v1`, des données ou des réglages. **Interdit en 1.x.**

## 1. `make check`

```bash
git switch main && git pull --ff-only
uv sync --all-groups --frozen
make check          # ruff, format, mypy strict, pytest (dont « aucun changement de modèle sans migration »)
```

## 2. Tous les scénarios, sur la machine Debian

```bash
make scenarios      # deploy/all-tests.sh : smoke, data, bootstrap + est + scep + acme + revocation, hierarchy
uv run pytest -m interop
```

Chaque scénario prend ses ports libres et ses propres noms (B63), avec des conteneurs en lecture seule. Une
hiérarchie d'exemple lancée par ailleurs n'est pas touchée. En cas d'échec, relancer le scénario seul pour avoir
ses journaux, par exemple `deploy/hierarchy-test.sh`.

## 3. Vérification des bogues externes

Suivre `docs/bugs/external/README.md` (« Regression check between releases ») :
1. relancer la reproduction minimale de chaque note ouverte avec la version verrouillée dans `uv.lock` ;
2. noter le résultat dans la note (« Versions checked ») et dans le tableau du `README` : toujours présent, ou
   corrigé en amont ;
3. corrigé en amont : le contournement peut être retiré plus tard, mais **les tests de garde restent** ;
4. dans tous les cas, `make check` (qui contient ces tests de garde) passe.

Même vérification après chaque mise à jour d'une dépendance citée dans une note.

## 4. `pip-audit` et Trivy

```bash
make audit                          # dépendances verrouillées, sans le groupe dev
make image && make scan             # image amd64 locale, CRITICAL et HIGH corrigeables
```

Une exception se justifie ligne par ligne : `.pip-audit-ignore` (`ID  # pourquoi`), `.trivyignore` (commentaire
au-dessus de l'ID). On la retire dès que le correctif est disponible.

## 5. `CHANGELOG.md`

- Section `## [X.Y.Z] - AAAA-MM-JJ` (date du jour du tag), au format Keep a Changelog : `Ajouté`, `Modifié`,
  `Déprécié`, `Retiré`, `Corrigé`, `Sécurité`. On résume par fonction, pas commit par commit.
- Mentionner toute migration de base (ADR-0023), tout nouveau réglage et toute dépréciation (`docs/api-stability.md`).
- La section `non publiée` de la prochaine version reçoit sa date seulement au moment de la release.

## 6. Version dans `pyproject.toml`

```bash
sed -i 's/^version = ".*"/version = "X.Y.Z"/' pyproject.toml
uv lock                                         # la version du projet est aussi dans uv.lock
python3 scripts/release_check.py --tag vX.Y.Z   # tag, version et CHANGELOG concordent
git commit -am "chore(release): X.Y.Z"
```

## 7. Tag, suivi du workflow, contrôle de l'image publiée

```bash
git push origin main
git tag -a vX.Y.Z -m "h42-pki X.Y.Z" && git push origin vX.Y.Z
```

- Suivre le workflow « Release » dans l'onglet Actions. Ses jobs sont `verify`, `check`, `scenarios`, `image`, puis
  `publish` et `release`.
- **Essai à blanc**, si le workflow a changé : pousser une branche `ci/release-dry-run` avant le tag. Elle lance les
  mêmes jobs, sans `publish` ni `release`.
- Contrôler l'image publiée :

  ```bash
  podman pull ghcr.io/gilles67/h42-pki:X.Y.Z
  podman image inspect ghcr.io/gilles67/h42-pki:X.Y.Z \
    --format '{{index .Labels "org.opencontainers.image.version"}} {{index .Labels "org.opencontainers.image.revision"}}'
  podman manifest inspect ghcr.io/gilles67/h42-pki:X.Y.Z | grep architecture   # amd64 et arm64
  podman run -d --name h42pki-check --read-only --tmpfs /tmp -e H42_PKI_CA_PASSPHRASE=check \
    -e H42_PKI_SERVER_HOSTNAME=pki.check.test ghcr.io/gilles67/h42-pki:X.Y.Z
  sleep 30 && podman exec h42pki-check h42pki healthcheck && podman rm -f h42pki-check
  ```
- Vérifier la release GitHub, dont les notes reprennent la section du `CHANGELOG` ; si le paquet ghcr.io est
  nouveau, le rendre public dans les réglages du paquet (une fois).
- `latest`, `X` et `X.Y` suivent la dernière version publiée. Pour un correctif d'une branche plus ancienne (une
  1.0.1 après une 1.1.0), retirer les tags `latest` et `X` de la commande `push` du workflow pour cette fois.

## 8. Si le workflow échoue après une publication partielle

- **Échec avant `publish`** (vérifications, scénarios, image, Trivy) : rien n'est publié. Corriger sur `main`, puis
  déplacer le tag :

  ```bash
  git tag -d vX.Y.Z && git push origin :refs/tags/vX.Y.Z
  git tag -a vX.Y.Z -m "h42-pki X.Y.Z" && git push origin vX.Y.Z
  ```
- **Échec pendant `publish`** (une partie des tags poussés) : les tags poussés désignent tous le même manifeste, déjà
  vérifié. Relancer le job (« Re-run failed jobs ») : il repousse le même manifeste. **Ne jamais pousser une autre
  image sous un `X.Y.Z` déjà publié.**
- **Échec de `release`** (image publiée, pas de release GitHub) : relancer le job, ou créer la release à la main
  avec les notes du `CHANGELOG` (`gh release create vX.Y.Z --verify-tag --notes-file …`).
- **Défaut découvert après publication** : on ne republie jamais un `X.Y.Z`. On publie un correctif `X.Y.Z+1`. Si
  l'image publiée est dangereuse, retirer le tag `latest` (ou le repointer sur la version précédente) dans les
  réglages du paquet, et le dire dans la release GitHub.
