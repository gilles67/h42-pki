# ADR-0022 — Authentification de l'API d'administration par jetons et rôles

- **Statut** : accepté (remplace ADR-0008)
- **Date** : 2026-12-03 (phase 7, lot 7a)

## Contexte

L'ADR-0008 laissait l'API d'administration (`/api/v1`) sans authentification jusqu'à la première release. Il en
faisait un prérequis bloquant de cette release (B24). Toute personne qui atteignait le port pouvait générer des
clés, émettre des certificats d'AC et inviter une AC fille.

## Décision

### Jetons
- **Format** : `h42adm_` suivi de 256 bits aléatoires en base64url. Le préfixe n'apparaît que dans
  `core/admin_tokens.py`, comme `h42fed_` dans `core/federation.py`.
- **Stockage** : seul le SHA-256 du jeton est stocké. C'est suffisant pour un secret généré de 256 bits ; un hachage
  lent ne sert que pour les secrets choisis par des humains.
- Le jeton est **montré une seule fois**, à la création.
- **Modèle `AdminToken`** :
  - `name` : unique, `[a-z0-9-]`, 64 caractères au plus ;
  - `role` ;
  - `prefix` : `h42adm_` et les 6 caractères suivants, pour reconnaître un jeton dans une liste ;
  - `token_hash` ;
  - `created_by` ;
  - `expires_at` : facultatif, sans expiration par défaut ;
  - `last_used_at` : mis à jour au plus une fois par minute, par une mise à jour conditionnelle ;
  - `revoked_at`.
- **Gestion par la CLI seulement** : `h42pki token create --name … --role … [--expires-in-days N]`, puis `list`,
  `show` et `revoke`.
  - Le jeton est écrit **seul** sur la sortie standard, et le reste sur la sortie d'erreur.
  - Il n'existe **aucune route** pour créer ou révoquer un jeton. Le premier jeton vient donc de la CLI, dans le
    conteneur.
  - La CLI reste sans authentification : elle demande déjà l'accès au conteneur et à sa base.
- **Révocation** : immédiate et définitive. La requête suivante reçoit `401`.
- **Audit** : `admin.token.create` et `admin.token.revoke`, avec le nom, le rôle et le préfixe, jamais le jeton.

### Contrôle
- **En-tête** : `Authorization: Bearer <jeton>`.
- **Vérification** : recherche par le hash du jeton, comparaison en temps constant, puis contrôle de l'expiration et
  de la révocation.
- **Refus** :
  - un jeton absent, mal formé, inconnu, expiré ou révoqué reçoit **le même `401`** (`problem+json`,
    `WWW-Authenticate: Bearer`), quel que soit le cas ;
  - un rôle insuffisant reçoit `403`.
- **Limite des échecs** : `server.auth_failures_per_minute`, par adresse (ADR-0021). Au-delà, la réponse est `429`
  au lieu de `401`.
  - Un jeton valide n'est jamais freiné par les échecs d'autres clients derrière la même adresse.
  - Les invitations de fédération refusées comptent dans le même compteur.
- **Toujours active** : aucun réglage ne désactive l'authentification. L'API reste servie en HTTPS seulement
  (ADR-0012).

### Rôles (cumulatifs)

| Rôle | Droits |
|---|---|
| `read` | toutes les lectures : certificats et exports, CRL, AC, `GET /api/v1/config`, profils, demandes, comptes EST, challenges SCEP, comptes et clés EAB ACME, invitations et AC filles, `GET /api/v1/rate-limits` |
| `operator` | `read`, plus : soumettre, approuver ou rejeter une demande ; révoquer un certificat ; supprimer une clé `serverkeygen` conservée ; gérer les comptes EST, les challenges SCEP, les clés EAB et les comptes ACME (déblocages compris) |
| `admin` | tout : clés privées (`/api/v1/private-keys`), gestion de la fédération (invitations, révocation d'une AC fille), et **tout ce qui touche un certificat d'AC** : soumettre ou approuver une demande `sub_ca`, révoquer le certificat d'une AC |

- Toute route d'administration déclare son rôle minimal par une dépendance (`api/admin/auth.py`) :
  - `ReadActor`, `OperatorActor`, `AdminActor`, `OperatorCaller` ;
  - ou `dependencies=[READ]` pour une lecture.
- Un **test d'inventaire** (`tests/integration/test_admin_auth.py`) parcourt `app.routes` et échoue sur toute route
  sous `/api` qui n'a pas de rôle déclaré. Il vérifie aussi que le rôle attendu est le bon.
- **Exemptions** : `POST /api/v1/federation/enroll` et `GET /api/v1/federation/enroll/{id}`, authentifiées par le
  jeton d'invitation (ADR-0015).
- **Contrôle du rôle `admin` pour les certificats d'AC** : il est fait par les services, qui lèvent `403`.
  - `IssuanceService.submit` et `approve` prennent un paramètre `allow_ca`.
  - `RevocationService.revoke` le prend aussi.
  - Un rejet n'émet rien : il reste au niveau `operator`.

### Audit
- L'acteur d'un appel à l'API est `token:<nom>`. La CLI garde `cli`.

### Routes publiques inchangées
- `/`, `/health`, `/favicon.ico`, `/ca/*`, `/crl/*`, `/ocsp`, `/scep`, `/.well-known/est`, `/acme`.
- `/docs` et `/openapi.json` restent publics : le schéma seul, qui déclare le schéma de sécurité `AdminToken`
  (HTTP Bearer, bouton « Authorize »).

## Alternatives considérées

- **mTLS pour l'administration** : hors périmètre de ce lot. Le lanceur le permet déjà (ADR-0012) ; il pourra
  s'ajouter aux jetons plus tard.
- **Route de gestion des jetons** : aucun besoin actuel. Une interface web pourra en ajouter une, réservée à
  `admin`.
- **Rôles par ressource ou par profil** : trop fin pour la v1. Les trois rôles cumulatifs couvrent l'exploitation
  courante.
- **Authentification désactivable pour le développement** : refusée. Les tests créent un jeton (fixture `client`),
  et les scripts de `deploy/` aussi.

## Conséquences

- B24 est fermé. L'ADR-0008 est **remplacée** par celle-ci.
- **L'API peut désormais être exposée.** On recommande toujours un réseau interne et HTTPS de bout en bout, avec des
  jetons au rôle le plus petit possible et, de préférence, une date d'expiration.
- Les scripts de `deploy/` créent leur jeton par la CLI, avec le plus petit rôle utile. Ils l'envoient par
  `curl -H @fichier` (jamais en argument de commande), vérifient qu'il n'apparaît ni dans les journaux ni dans
  l'audit, puis le révoquent.
- Les tests passent par un jeton `admin` par défaut (fixture `client`). Les fixtures `anon_client` et
  `client_with_role` servent aux tests d'autorisation.
- Toujours hors périmètre :
  - l'écriture de la configuration par l'API : `PUT /api/v1/config` reste en `405` (ADR-0011) ;
  - la relecture d'une clé `serverkeygen` conservée, qui reste interdite (ADR-0018).
