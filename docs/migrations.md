# Écrire une migration de base (contributeurs)

Décision : ADR-0023. Outil : le système de migrations **intégré à Tortoise ORM 1.1** (pas Aerich). Les migrations
de l'application `models` sont dans `src/h42pki/migrations/` ; `0001_initial` est la référence de la première
release.

## Règle

**Tout changement de modèle s'accompagne d'une migration**, dans le même commit. `make check` le vérifie :
`test_models_have_no_change_without_migration` (`tests/integration/test_migrations.py`) échoue si l'autodétecteur
de Tortoise trouve quelque chose à générer.

Une migration publiée (dans une version taguée) ne se modifie plus : on en ajoute une nouvelle.

## Générer une migration de schéma

```bash
# 1. modifier les modèles (src/h42pki/models/)
uv run python -m tortoise -c h42pki.db.TORTOISE_ORM makemigrations -n add_x_to_y
# → src/h42pki/migrations/0002_add_x_to_y.py
# 2. relire le fichier : opérations, valeurs par défaut, contraintes
# 3. vérifier
uv run pytest tests/integration/test_migrations.py
uv run h42pki db status && uv run h42pki db upgrade   # sur une base de développement existante
```

`h42pki.db.TORTOISE_ORM` est une configuration de développement sur une base en mémoire : `makemigrations` compare
les modèles aux fichiers de migration, pas à une base.

Le fichier généré est exclu de ruff et de mypy (`pyproject.toml`) : on le relit sans le reformater.

## Migration de données

Une opération `RunPython` (ou `RunSQL`) dans une migration créée vide :

```bash
uv run python -m tortoise -c h42pki.db.TORTOISE_ORM makemigrations --empty -n fill_x
```

```python
from tortoise import migrations
from tortoise.migrations import operations as ops


async def fill_x(apps, schema_editor):
    # Les modèles de l'état de la migration, pas ceux du code courant : ils peuvent avoir changé depuis.
    Certificate = apps.get_model("models", "Certificate")
    await Certificate.filter(x__isnull=True).update(x="default")


class Migration(migrations.Migration):
    dependencies = [("models", "0002_add_x_to_y")]
    operations = [ops.RunPython(fill_x)]
```

- La migration s'exécute dans **une transaction**, avec sa ligne dans `tortoise_migrations` (`services/schema.py`) :
  une erreur annule tout et laisse la base à la migration précédente.
- Pas d'accès au keystore ni à la passphrase dans une migration : une donnée chiffrée se transforme par une
  commande dédiée (voir `passphrase change`), jamais au démarrage.
- Une migration doit fonctionner sur une base qui a des données : la tester sur une copie d'une base réelle
  (`h42pki backup`, puis `db upgrade` sur la copie).

## Pièges connus (Tortoise 1.1.7)

- **Pas de `;` dans une docstring de modèle ni dans un littéral `RunSQL`** (B65). Le schema editor SQLite découpe le
  script sur `;` sans tenir compte des commentaires ni des chaînes ; une docstring de modèle devient un commentaire
  de table. Le test « le schéma migré est celui des modèles » échoue alors sur une erreur de syntaxe SQL.
- **Pas de cycle de clés étrangères** entre tables (B27). `generate_schemas` le refuse, et `migrate` supprime **en
  silence** l'une des colonnes du cycle. `test_no_foreign_key_cycle_between_models` le refuse. Une auto-référence
  (`Authority.parent`) est admise.
- **Enums importées par les migrations** : une migration générée importe les enums et les fonctions par défaut des
  modèles (`from h42pki.models.request import RequestStatus`). Renommer ou déplacer l'une d'elles casse les
  anciennes migrations : garder un alias à l'ancien emplacement.
- **Changer les valeurs d'une enum** (`CharEnumField`) modifie la description de la colonne : c'est une migration
  (`AlterField`), même si le type SQL ne change pas.
- Les migrations n'ont **pas de retour arrière** dans h42-pki : `services/schema.py` n'applique que vers l'avant. On
  revient en arrière en restaurant la sauvegarde `pre-migration` (`docs/runbook.md` §2).

## Tests

- Les tests dans le processus créent leur base par `generate_schemas` (rapide) ; la CLI, le serveur et l'interop
  passent par les migrations. Deux tests garantissent l'équivalence : aucun changement de modèle sans migration, et
  le schéma migré (tables, colonnes, clés étrangères, index, SQL sans commentaires) identique à celui des modèles.
- Un test qui prépare une base pour la CLI la migre avec `apply_migrations()` (`h42pki.services.schema`), jamais
  `generate_schemas` : la CLI refuserait une base sans table `tortoise_migrations`.
- Une migration de données qui transforme des valeurs mérite son test : un paquet de migrations de test (voir la
  fixture `fake_migrations` de `test_migrations.py`) qui applique `0001_initial`, insère des lignes, puis applique la
  nouvelle migration.
