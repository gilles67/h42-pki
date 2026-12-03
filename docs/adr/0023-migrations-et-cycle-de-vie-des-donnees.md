# ADR-0023 — Migrations et cycle de vie des données

- **Statut** : accepté
- **Date** : 2026-12-03
- **Remplace** : ADR-0007 (pas de migration avant la première release)

## Contexte

La première release doit pouvoir être mise à jour sans perdre une AC. Jusqu'au lot 7b :
- le schéma était créé par `generate_schemas` (ADR-0007, B22) : aucune base existante ne pouvait suivre un
  changement de modèle ;
- il n'existait ni sauvegarde, ni restauration, ni changement de passphrase ;
- certaines tables grossissaient sans fin (commandes ACME, identifiants d'inscription, audit), et une demande jamais
  décidée restait `pending` pour toujours.

L'ADR-0011 posait déjà le principe : une AC = **un fichier de base + la passphrase**.

## Décision

### Migrations : le système intégré à Tortoise ORM
- Le paquet **`h42pki.migrations`** contient les migrations de l'application `models`, générées par
  `uv run python -m tortoise -c h42pki.db.TORTOISE_ORM makemigrations`. Aerich n'est pas utilisé.
- **`0001_initial`** est la référence. Les bases créées avant ce lot (par `generate_schemas`) ne sont pas reprises :
  elles sont refusées (« created before migrations ») et se recréent (pas de compatibilité, comme sous l'ADR-0007).
- **Application** : Tortoise calcule le plan ; `services/schema.py` l'applique lui-même, migration par migration.
  Chaque migration **et** sa ligne dans `tortoise_migrations` forment une transaction (Tortoise 1.1 enregistre la
  migration hors de la transaction de ses opérations). SQLite exécute le DDL dans une transaction : une migration qui
  échoue ne laisse rien à moitié appliqué. Cela passe par deux méthodes privées de `MigrationExecutor` : Tortoise est
  épinglé sous 1.2 et les tests couvrent ce chemin.
- **Version du schéma** = nom de la dernière migration appliquée (`0001_initial`). Elle est affichée par
  `GET /health` (`schema_version`), `h42pki healthcheck` et `h42pki db status`.
- **Base plus récente que le code** (une migration appliquée est inconnue du code) : refus, partout.

### Application automatique
- `h42pki serve` : une base vide est migrée ; des migrations en attente sont appliquées **après une sauvegarde**
  `backups/pre-migration-<horodatage>-<version>.sqlite3`, et auditées (`db.migrate`). Un échec arrête le serveur
  (code 2) avec le chemin de cette sauvegarde.
- `h42pki db upgrade` fait la même chose sans démarrer le serveur ; `h42pki db status` lit sans rien changer.
- **Les autres commandes de la CLI** ne migrent qu'une base **vide** (premier `authority init` avant le premier
  démarrage) ; une base en retard est refusée (« run `h42pki db upgrade` »). Une commande lancée par `podman exec`
  dans un conteneur à jour ne voit donc jamais de migration.
- Les **tests dans le processus** gardent `generate_schemas` (10 ms contre 150 à 280 ms par base migrée, avec
  environ 1 000 bases par exécution). Deux tests garantissent l'équivalence : « aucun changement de modèle sans
  migration » (l'autodétecteur de Tortoise ne trouve rien à générer) et « le schéma migré est celui des modèles »
  (tables, colonnes, clés étrangères, index, SQL). Tout le reste passe par les migrations : le serveur et la CLI, y
  compris dans les tests, les tests en sous-processus et l'interop.

### SQLite seule pour la v1
- `H42_PKI_DATABASE_URL` doit être `sqlite://…` : toute autre URL est refusée au démarrage. Le réglage
  `database.pool_size`, qui ne servait qu'à PostgreSQL et MySQL, est retiré. La décision ouverte n° 3 de la roadmap
  est tranchée ; PostgreSQL reste dans les évolutions futures.

### Verrou « serveur arrêté »
- `h42pki serve` tient un `flock` exclusif sur `<dossier de la base>/<nom>.lock` (`/data/h42pki.lock`) pendant toute
  sa vie. Un second serveur sur la même base sort avec le code 2.
- `restore`, `passphrase change` et `db upgrade` prennent le même verrou. S'il est tenu, ils s'arrêtent en expliquant
  comment les lancer dans un conteneur à part (`podman run --rm -v VOLUME:/data …`). Le verrou part avec le
  processus (rien à nettoyer après un plantage) et vaut entre deux conteneurs qui partagent le volume.

### Sauvegardes
- Copie par l'**API de sauvegarde de SQLite**, cohérente pendant que le serveur écrit. Le fichier est autonome (journal
  `delete`, pas de `-wal`) et en mode `0600`, dans `backups/` (`0700`). Il est vérifié par `PRAGMA integrity_check`
  avant de recevoir son nom. **La passphrase n'y est jamais** : les clés y restent chiffrées.
- Noms `<origine>-<horodatage UTC à la milliseconde>[-<version>].sqlite3` :

  | Origine | Faite par | Rotation |
  |---|---|---|
  | `h42pki` | `h42pki backup` | jamais |
  | `auto` | tâche `backup` | `backup.keep` (7) |
  | `pre-migration` | `serve` / `db upgrade` | `backup.pre_migration_keep` (5), à part |
  | `pre-restore` | `restore` (base remplacée) | jamais |
  | `pre-passphrase` | `passphrase change` | jamais |

- **Tâche `backup`** : toutes les 15 minutes, elle sauvegarde si la dernière `auto-*` a plus de
  `backup.interval_hours` (24). L'âge est lu sur les fichiers, ce qui résiste aux redémarrages. La rotation et les
  suppressions sont auditées (`db.backup`, `db.backup.delete`). `backup.enabled` (vrai) les coupe.
- `h42pki backup list` et `h42pki backup verify FICHIER` : intégrité, version de schéma, clés d'AC ouvertes par la
  passphrase courante, sans rien modifier.
- **Pas de route d'API** pour sauvegarder ou restaurer : une sauvegarde contient toutes les clés (chiffrées), et la CLI
  suffit.

### Restauration
`h42pki restore FICHIER`, verrou exigé :
1. intégrité ;
2. version connue du code. Plus ancienne : elle sera migrée au prochain démarrage. Plus récente ou sans version :
   refus ;
3. la passphrase courante ouvre les clés d'AC de la sauvegarde ;
4. copie de la base actuelle (`pre-restore-…`). Si elle est endommagée, elle est copiée telle quelle avec ses
   `-wal` / `-shm` ;
5. écriture de la sauvegarde à côté de la base (`0600`, `fsync`), suppression des `-wal` / `-shm` de l'ancienne base,
   puis renommage atomique ;
6. audit `db.restore` dans la base restaurée (si elle est à la version courante). Le message rappelle que les
   compteurs de débit repartent de zéro et que les certificats émis après la sauvegarde sont inconnus.

### Changement de passphrase
- `h42pki passphrase change`, verrou exigé. L'ancienne passphrase vient de l'environnement. La nouvelle est saisie
  deux fois sans écho, ou lue par `--new-passphrase-file`, débarrassée des espaces de début et de fin comme le sont
  les fichiers de secret. Elle ne peut être ni vide, ni entourée d'espaces, ni égale à l'ancienne.
- **Liste centrale** `services/encrypted_fields.py` des données protégées :
  - les clés privées logicielles de tout usage (AC, serveur HTTPS, RA SCEP, clés EST générées côté serveur) ;
  - les clés HMAC scellées des EAB ;
  - les CSR scellés des demandes SCEP (ils contiennent le challenge).
  Un test échoue si un champ binaire ou au nom de secret n'est classé ni là ni dans `NOT_ENCRYPTED`.
- Sauvegarde `pre-passphrase-…`, puis **une transaction** : tout est rechiffré, relu et ouvert avec la nouvelle
  passphrase avant le commit. Le moindre échec annule tout. Audit `keystore.passphrase_change`, avec les nombres
  seulement.
- Le message donne la suite : nouveau secret Podman, redémarrage. Il rappelle aussi que **les sauvegardes antérieures
  s'ouvrent avec l'ancienne passphrase** : si elle a fui, il faut les détruire.
- **Au démarrage**, `serve` ouvre la clé de l'AC locale (ou une clé logicielle s'il n'y a pas encore d'AC) avant de
  lancer quoi que ce soit. Une mauvaise passphrase donne le code 2 et un message clair, sans battement « healthy »
  (B66).

### Rétention et nettoyage
Une tâche quotidienne `cleanup`, et `h42pki maintenance run` (avec le statut `expired` des certificats et la purge
des clés internes) appliquent ces règles. Chaque passage écrit un résumé `maintenance.cleanup` (un nombre par
catégorie, jamais une entrée par objet).

| Objet | Traitement | Réglage `hot` (défaut) |
|---|---|---|
| Demandes `pending` | `expired` (nouvelle valeur de `RequestStatus`), décidées par `system`, **gardées** et listées | `issuance.pending_expiry_days` (30) |
| Nonces ACME / SCEP | supprimés une fois expirés / après 30 jours | — |
| Commandes ACME **sans certificat** | supprimées N jours après leur expiration, avec autorisations et défis (cascade) ; celles qui ont un certificat sont gardées (`replaces`, ARI, historique) | `acme.order_retention_days` (30) |
| Challenges SCEP et clés EAB expirés, épuisés ou désactivés | supprimés N jours après l'événement ; un compte ACME garde un lien nul | `enrollment.credential_retention_days` (90) |
| Audit | entrées de plus de N jours supprimées | `audit.retention_days` (`null` = illimité) |
| Certificats, CRL, comptes EST, clés EST stockées, transactions SCEP | jamais supprimés | — |

Une demande `expired` est traitée comme un refus par chaque protocole : EST `403`, SCEP `FAILURE / badRequest`,
commande ACME `invalid`, fédération `status: rejected` avec le motif (le protocole de la fille ne change pas). Son
approbation donne `409`.

## Alternatives considérées

- **Aerich** : outil de plus, à suivre en parallèle de Tortoise, alors que Tortoise 1.x intègre maintenant
  `makemigrations` et `migrate`.
- **`migrate` de Tortoise tel quel** : il enregistre la migration hors de la transaction de ses opérations ; une panne
  au mauvais moment laisserait une base migrée mais non enregistrée, que la migration suivante casserait.
- **Tous les tests par les migrations** : environ 2,5 à 4 minutes de plus par exécution, pour une garantie que les deux
  tests d'équivalence donnent déjà.
- **`VACUUM INTO`** pour les sauvegardes : il convient aussi, mais l'API de sauvegarde produit directement une copie
  page à page, que l'on passe ensuite en journal `delete`.
- **Route d'API de sauvegarde ou de restauration** : surface d'attaque en plus, sans besoin identifié.
- **Rotation commune à toutes les sauvegardes** : une sauvegarde manuelle ou `pre-migration` pourrait disparaître
  sous une série de sauvegardes automatiques.

## Conséquences

- Tout changement de modèle s'accompagne d'une migration (`docs/migrations.md`). Le test « aucun changement de modèle
  sans migration » le rappelle dans `make check`.
- **Résultats de l'essai sur Tortoise 1.1.7** :
  - le cycle de clés étrangères de B27 n'est pas mieux géré par les migrations que par `generate_schemas`, c'est
    même pire : `migrate` « réussit » en **supprimant silencieusement** l'une des colonnes du cycle. Le contournement
    du lot 3 (pas de cycle) reste en place, et un test refuse tout cycle entre modèles ;
  - le schema editor SQLite découpe le script sur `;` sans tenir compte des commentaires : une docstring de modèle
    (devenue commentaire de table) ou un littéral `RunSQL` contenant `;` casse la migration (B65). La docstring de
    `Crl` a été corrigée ; le test d'équivalence attrape toute récidive.
- Une sauvegarde `pre-passphrase` contient les clés sous l'ancienne passphrase : à détruire si celle-ci a fui
  (`docs/runbook.md`).
- Les compteurs de débit en mémoire (ADR-0021) ne sont pas sauvegardés ; les blocages EST et SCEP en base le sont.
- Une restauration fait perdre ce qui a été émis après la sauvegarde. Les numéros de série étant aléatoires (159 bits),
  ils ne sont pas réutilisés, mais l'OCSP répond `unknown` pour ces certificats.
