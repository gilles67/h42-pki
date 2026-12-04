# Runbook d'exploitation

Procédures pour faire tourner une AC h42-pki dans un conteneur Podman (moteur de référence, ADR-0016 ; Docker
fonctionne de la même façon). Décisions : ADR-0023 (données), ADR-0022 (jetons), ADR-0011 (configuration).

Conventions des exemples :
- conteneur `pki-int`, volume `pki-int-data` monté sur `/data`, image `ghcr.io/gilles67/h42-pki:VERSION` ;
- passphrase dans le secret Podman `h42_pki_ca_passphrase` (lu dans `/run/secrets/h42_pki_ca_passphrase`) ;
- `$RUN` désigne les options communes d'un conteneur ponctuel sur le même volume :

  ```bash
  RUN="--rm --read-only --tmpfs /tmp -v pki-int-data:/data --secret h42_pki_ca_passphrase"
  ```

**Deux choses font une AC** : le fichier `/data/h42pki.sqlite3` (clés chiffrées, certificats, réglages, audit) et la
**passphrase**. L'un sans l'autre ne sert à rien. Gardez-les **séparément**.

## 1. Installation et premier jeton

```bash
openssl rand -base64 33 | tr -d '\n' > passphrase.txt      # 44 caractères aléatoires
podman secret create h42_pki_ca_passphrase passphrase.txt
# Rangez passphrase.txt hors de la machine (coffre de mots de passe, papier au coffre), puis :
shred -u passphrase.txt

podman run -d --name pki-int --read-only --tmpfs /tmp --secret h42_pki_ca_passphrase \
  -e H42_PKI_SERVER_HOSTNAME=pki-int.home42.lan -e H42_PKI_SERVER_ALT_NAMES=pki-int \
  -v pki-int-data:/data -p 127.0.0.1:8080:8080 -p 127.0.0.1:8443:8443 ghcr.io/gilles67/h42-pki:VERSION
podman exec pki-int h42pki authority init --name home42-root --common-name "Home42 Root CA" \
  --crl --ocsp --public-base-url http://pki-int.home42.lan:8080
podman exec pki-int h42pki token create --name admin --role admin   # affiché une seule fois
```

- Au premier démarrage, la base vide est créée par les migrations (`h42pki db status` → `up to date`).
- Le premier jeton ne se crée que par la CLI, dans le conteneur. Pour un usage courant, donnez à chaque utilisateur
  le rôle le plus petit utile, avec une expiration (`--expires-in-days`).
- `loginctl enable-linger $USER` (une fois) pour que les conteneurs rootless survivent à la fin de la session.

## 2. Mise à jour d'une version

```bash
podman exec pki-int h42pki backup                # facultatif : le serveur en fait une de toute façon
podman pull ghcr.io/gilles67/h42-pki:NOUVELLE
podman run $RUN ghcr.io/gilles67/h42-pki:NOUVELLE h42pki db status   # ce qui va être appliqué (rien ne change)
podman stop pki-int && podman rm pki-int
podman run -d --name pki-int … ghcr.io/gilles67/h42-pki:NOUVELLE      # mêmes options qu'à l'installation
podman logs pki-int | grep -i migrat
```

- Au démarrage, le serveur voit les migrations en attente. Il copie d'abord la base dans
  `/data/backups/pre-migration-<horodatage>-<ancienne version>.sqlite3`, puis applique les migrations, chacune dans
  une transaction, et l'audit en garde la trace (`db.migrate`). Les `backup.pre_migration_keep` (5) dernières copies
  sont gardées.
- `GET /health` et `h42pki healthcheck` donnent la version du schéma (`schema_version`).
- **Retour arrière** à l'ancienne version : arrêtez le conteneur, restaurez la sauvegarde `pre-migration` avec
  l'**ancienne** image (§4), puis redémarrez l'ancienne image. Une base migrée ne redescend pas : l'ancienne image
  refuse une base plus récente qu'elle (« newer than this version »).
- Les commandes lancées par `podman exec` dans un conteneur à jour ne migrent jamais rien. Un conteneur ponctuel
  d'une version plus récente que la base refuse de travailler (« run `h42pki db upgrade` ») ; `h42pki db upgrade`
  (serveur arrêté) fait la migration sans démarrer le serveur.
- **Bases créées avant la phase 7b** (développement, sans table `tortoise_migrations`) : refusées (« created before
  migrations »). Elles se recréent, il n'y a pas de reprise.

## 3. Sauvegarde

```bash
podman exec pki-int h42pki backup              # pendant que le serveur tourne
podman exec pki-int h42pki backup list
podman exec pki-int h42pki backup verify /data/backups/h42pki-….sqlite3
```

- **Où** : `/data/backups/` dans le volume. Le dossier est en `0700` et les fichiers en `0600`. Chaque copie est
  cohérente (API de sauvegarde de SQLite), autonome (un seul fichier) et vérifiée par `PRAGMA integrity_check`.
- **Automatiques** : une par jour (`backup.interval_hours`, 24), les 7 dernières gardées (`backup.keep`) ;
  `backup.enabled` les coupe. Les copies manuelles (`h42pki-…`), `pre-restore-…` et `pre-passphrase-…` ne sont
  **jamais** supprimées automatiquement : faites-le à la main.
- **Les sortir du volume** (une copie dans le volume ne protège pas de la perte du disque) :

  ```bash
  podman cp pki-int:/data/backups/h42pki-….sqlite3 ./      # conteneur en marche
  # ou, conteneur arrêté :
  podman run --rm -v pki-int-data:/data:ro -v "$PWD:/out" ghcr.io/gilles67/h42-pki:VERSION \
    sh -c 'cp /data/backups/h42pki-*.sqlite3 /out/'
  ```

  Puis vers un stockage distant, chiffré par vos moyens si besoin : les clés y sont déjà chiffrées par la
  passphrase, mais une sauvegarde contient aussi les certificats, l'audit et les réglages.
- **La passphrase n'est pas dans la sauvegarde.** Conservez-la à part (coffre de mots de passe, copie papier au
  coffre). Vérifiez de temps en temps qu'une sauvegarde s'ouvre : `h42pki backup verify` contrôle l'intégrité, la
  version et les clés d'AC avec la passphrase courante, sans rien modifier.

## 4. Restauration

Serveur **arrêté** : `restore` prend le verrou du serveur (`/data/h42pki.lock`) et refuse de tourner à côté de lui,
même depuis un autre conteneur sur le même volume.

```bash
podman stop pki-int
podman run $RUN ghcr.io/gilles67/h42-pki:VERSION h42pki restore /data/backups/h42pki-….sqlite3
podman start pki-int
```

Une sauvegarde sortie du volume se remet d'abord dedans : `-v ./h42pki-….sqlite3:/restore.sqlite3:ro`, puis
`h42pki restore /restore.sqlite3`.

La commande vérifie, puis remplace :
1. intégrité de la sauvegarde ;
2. version du schéma : plus ancienne, elle sera migrée au prochain démarrage (avec sa sauvegarde `pre-migration`) ;
   plus récente, refus (restaurez avec la version qui l'a écrite) ;
3. la passphrase **courante** ouvre les clés d'AC de la sauvegarde. Pour restaurer une sauvegarde antérieure à un
   changement de passphrase, lancez `restore` avec l'ancienne passphrase, puis refaites le changement (§5) ;
4. copie de la base actuelle dans `/data/backups/pre-restore-<horodatage>.sqlite3` ;
5. remplacement atomique du fichier ; les `-wal` / `-shm` de l'ancienne base sont supprimés.

À savoir :
- les **certificats émis après la sauvegarde** sont inconnus de la base restaurée : l'OCSP répond `unknown`, ils ne
  sont dans aucune CRL et ne peuvent plus être révoqués par l'AC. Leurs numéros de série, aléatoires, ne seront pas
  réutilisés. Réémettez-les si besoin, et révoquez-les côté clients (retrait de la confiance) si c'est nécessaire ;
- les jetons d'admin, comptes, challenges et réglages sont ceux de la sauvegarde ;
- les compteurs de limitation de débit (en mémoire) repartent de zéro ;
- une AC fille restaurée garde le certificat de la sauvegarde : si sa mère l'a révoqué entre-temps, le contrôle
  quotidien le verra (`authority check-parent`).

## 5. Changement de passphrase

Serveur **arrêté**. L'ancienne passphrase vient du secret (comme d'habitude), la nouvelle d'un fichier ou de la
saisie (deux fois, sans écho).

```bash
openssl rand -base64 33 | tr -d '\n' > new-passphrase.txt
podman stop pki-int
podman run $RUN -v "$PWD/new-passphrase.txt:/run/new-passphrase:ro" ghcr.io/gilles67/h42-pki:VERSION \
  h42pki passphrase change --new-passphrase-file /run/new-passphrase
#   ou, interactif : podman run -it $RUN ghcr.io/gilles67/h42-pki:VERSION h42pki passphrase change
podman secret rm h42_pki_ca_passphrase
podman secret create h42_pki_ca_passphrase new-passphrase.txt
podman rm pki-int && podman run -d --name pki-int …     # le secret est lu à la création du conteneur
shred -u new-passphrase.txt                              # après l'avoir rangée hors de la machine
```

- La commande sauvegarde d'abord la base dans `pre-passphrase-<horodatage>-<version>.sqlite3`. Elle rechiffre ensuite,
  dans **une seule transaction**, tout ce que protège la passphrase : clés privées (AC, serveur HTTPS, RA SCEP, clés
  EST générées), clés HMAC des EAB, CSR des demandes SCEP. Tout est vérifié avec la nouvelle passphrase avant le
  commit : un échec ne change rien.
- Avec l'ancienne passphrase, le serveur ne démarre plus : code 2, « the passphrase does not open the CA key of this
  database ».
- **Les sauvegardes antérieures, `pre-passphrase-…` comprise, s'ouvrent toujours avec l'ancienne passphrase.** Gardez
  l'ancienne tant que vous gardez ces sauvegardes, ou détruisez-les (§7).

## 6. Perte de la passphrase

**Les clés sont irrécupérables.** Aucune porte dérobée n'existe : sans la passphrase, ni la base ni aucune
sauvegarde ne permet de signer. Le serveur ne démarre plus (code 2).

Ce qu'on peut encore faire :
- les certificats déjà émis restent valides jusqu'à leur expiration, mais l'AC ne peut plus rien signer : ni
  certificat, ni CRL (la dernière CRL publiée expire à son `next_update`), ni réponse OCSP ;
- **reconstruire sous cette AC** :
  - une **AC fille** : demandez à la mère de la révoquer (`h42pki federation revoke-child NOM --reason
    cessation_of_operation`), créez une nouvelle AC fille avec une nouvelle invitation, puis réémettez les
    certificats de ses clients ;
  - une **racine** : créez une nouvelle racine, redéployez sa confiance chez tous les clients, recréez les AC
    intermédiaires et émettrices sous elle, puis réémettez tout.

Prévention : passphrase rangée en au moins deux endroits indépendants, et un essai régulier de
`h42pki backup verify` sur une sauvegarde sortie du volume.

## 7. Fuite de la passphrase

Une passphrase seule ne suffit pas : il faut aussi la base ou une sauvegarde. Si les deux ont pu fuir, traitez comme
une compromission de clé (§8).

1. Changez la passphrase sans attendre (§5).
2. **Détruisez toutes les sauvegardes antérieures** : copies dans `/data/backups` (`auto-`, `h42pki-`,
   `pre-migration-`, `pre-restore-`, `pre-passphrase-`), et toutes les copies sorties du volume. Elles s'ouvrent avec
   l'ancienne passphrase.

   ```bash
   podman exec pki-int h42pki backup list
   podman exec pki-int sh -c 'rm /data/backups/*.sqlite3'   # après la première nouvelle sauvegarde, vérifiée
   podman exec pki-int h42pki backup && podman exec pki-int h42pki backup list
   ```
3. Mettez à jour le secret partout où il est déployé, et retirez l'ancien des gestionnaires de secrets.

## 8. Compromission d'une clé d'AC

Une clé d'AC est compromise si la base (ou une sauvegarde) **et** la passphrase ont pu fuir, ou si un certificat
inattendu apparaît dans `certificate list` ou dans l'audit.

1. **Une AC fille** : sa mère la révoque, avec le motif `ca_compromise` :

   ```bash
   podman exec pki-root h42pki federation revoke-child NOM --reason ca_compromise
   ```

   La révocation est publiée dans la CRL et l'OCSP de la mère. La fille la voit à son contrôle quotidien (immédiat
   par `h42pki authority check-parent`) et refuse alors toute émission.
2. **Une racine** : rien ne peut la révoquer. Retirez-la des magasins de confiance de tous les clients.
3. **Nouvelle AC** : nouveau volume, nouvelle passphrase, `authority init` (racine, ou fille avec une nouvelle
   invitation de la mère). Ne réutilisez ni la base ni la passphrase.
4. **Réémission** : réémettez les certificats des clients sous la nouvelle AC (EST `simplereenroll`, SCEP, ACME
   `replaces`, ou par l'API), puis révoquez ceux de l'ancienne si elle peut encore signer sa CRL.
5. Gardez l'ancienne base hors ligne pour l'enquête : l'audit dit qui a émis quoi.

## 9. Échec d'une migration

Au démarrage, une migration qui échoue est annulée : elle s'exécute dans une transaction, avec sa trace dans
`tortoise_migrations`. Le serveur s'arrête avec le code 2 et un message du type :

```
error: cannot start the server: a migration failed and was rolled back (…); the database stays at 0001_initial;
the database before the upgrade is saved in /data/backups/pre-migration-….sqlite3 (h42pki restore, server stopped)
```

1. Gardez les journaux (`podman logs pki-int`) et signalez le problème.
2. Revenez à l'ancienne image : la base est restée à l'ancienne version, elle démarre telle quelle.
3. Si la base a malgré tout un problème, restaurez la sauvegarde `pre-migration` nommée dans le message, avec
   l'ancienne image (§4).

`h42pki db status` dit à tout moment où en est la base : version, migrations en attente, migrations inconnues (base
plus récente que l'image).

## 10. Base corrompue

Symptômes : `database: unavailable` dans `/health`, erreurs `database disk image is malformed` dans les journaux,
conteneur `unhealthy`.

1. Arrêtez le conteneur ; copiez le volume tel quel pour l'enquête (`podman volume export pki-int-data >
   pki-int-data.tar`).
2. Restaurez la dernière sauvegarde saine, en la vérifiant d'abord (§3, `backup verify`) :

   ```bash
   podman run $RUN ghcr.io/gilles67/h42-pki:VERSION h42pki backup verify /data/backups/auto-….sqlite3
   podman run $RUN ghcr.io/gilles67/h42-pki:VERSION h42pki restore /data/backups/auto-….sqlite3
   ```

   La base endommagée est copiée telle quelle dans `pre-restore-…`, avec ses `-wal` / `-shm`.
3. Redémarrez, puis traitez les certificats émis depuis cette sauvegarde (§4).

## 11. Rétention et nettoyage

La tâche quotidienne `cleanup` (ou `h42pki maintenance run`, à la demande) :

| Objet | Traitement | Réglage |
|---|---|---|
| Demandes sans décision | `expired` après 30 jours, gardées (`request list --status expired`) | `issuance.pending_expiry_days` |
| Nonces ACME et SCEP | supprimés une fois périmés | — |
| Commandes ACME sans certificat | supprimées 30 jours après leur expiration | `acme.order_retention_days` |
| Challenges SCEP, clés EAB expirés, épuisés ou désactivés | supprimés après 90 jours | `enrollment.credential_retention_days` |
| Audit | **gardé indéfiniment** par défaut | `audit.retention_days` (`null` = illimité) |
| Certificats, CRL, comptes EST, clés EST stockées | jamais supprimés | — |

Chaque passage laisse un résumé `maintenance.cleanup` dans l'audit. Avant de limiter l'audit, sortez-le si vous devez
le conserver plus longtemps (une sauvegarde le contient).

## 12. Expiration du certificat de l'AC

En v1, une AC ne renouvelle pas son propre certificat : il n'y a pas de rollover de clé d'AC, qui est dans les
évolutions futures. À l'approche de la fin, on **remplace l'AC**.

### Ce que fait h42-pki

| Moment | Comportement |
|---|---|
| Plus de `authority.expiry_warning_days` (180) jours | rien |
| Moins de 180 jours | avertissement dans `GET /health` (`warnings`, `authority_expiry`), `h42pki healthcheck`, `h42pki authority status`, et une ligne par jour dans les journaux ; le statut reste `ok` |
| Tout le temps | un certificat émis se termine au plus tard avec celui de l'AC (`validity_truncated: true` dans la réponse de l'API, dates demandée et obtenue dans l'audit) |
| Moins de `issuance.min_validity_hours` (24 h) | plus aucune émission : `503`, ou l'équivalent du protocole |
| Certificat expiré | `/health` passe `degraded`, toute émission est refusée ; CRL et OCSP restent servis |

Le seuil d'alerte se règle à chaud (`h42pki config set authority.expiry_warning_days 365`).

### Que faire (6 mois avant, au plus tard)

1. **Une AC fille** (intermédiaire ou émettrice) :
   - sur la mère, une **nouvelle invitation** (`h42pki federation invite …`) ;
   - un **nouveau conteneur**, avec un nouveau volume et une nouvelle passphrase, qui s'inscrit avec elle
     (`authority init --parent-url …`) ; un nouveau nom d'AC, par exemple `issuing-2027` ;
   - le certificat d'une fille ne peut pas durer plus longtemps que sa mère : vérifier d'abord la mère.
2. **Une racine** : créer la nouvelle racine bien avant la fin de l'ancienne. Diffuser son certificat dans les
   magasins de confiance de tous les clients, puis recréer sous elle les AC intermédiaires et émettrices.
3. **Migrer les clients** vers la nouvelle AC, avant la fin de l'ancienne :
   - EST : `simpleenroll` auprès de la nouvelle AC (un nouveau compte), puis `simplereenroll` ;
   - SCEP : un nouveau challenge sur la nouvelle AC, puis un nouvel enrôlement ;
   - ACME : changer l'URL du répertoire du client. Chaque certificat obtenu auprès de l'ancienne se termine avec
     elle, et ARI propose son renouvellement dans la fenêtre calculée sur cette durée réelle ;
   - API : resoumettre les demandes à la nouvelle AC.
4. **Retirer l'ancienne AC** une fois ses derniers certificats expirés : la garder en service tant que ses CRL et
   son OCSP sont consultés, puis l'arrêter. Garder une sauvegarde et sa passphrase pour l'audit.
