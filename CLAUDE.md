# CLAUDE.md — h42-pki (Home42 PKI)

Guide de travail pour Claude Code sur ce dépôt. À lire en entier avant toute modification.
La conception détaillée est dans `docs/` — ce fichier donne les règles et les repères.

## 1. Le projet en bref

h42-pki est un **serveur d'autorité de certification (AC) conteneurisé**. Un conteneur = **une AC = un niveau**
de hiérarchie. Plusieurs conteneurs identiques se connectent entre eux pour former une hiérarchie
(racine → intermédiaire(s) → AC émettrice(s)).

Chaque niveau fournit :

| Service | Rôle | RFC de référence | Doc |
|---|---|---|---|
| API d'administration | gestion clés, profils, certificats, révocation | — | `docs/ARCHITECTURE.md` §6 |
| Fédération inter-AC | inscription d'une AC fille auprès de son AC mère | — | `docs/protocols/federation.md` |
| AIA | publication du certificat de l'AC et de la chaîne | RFC 5280 §4.2.2.1 | `docs/protocols/crl.md` |
| CRL | liste de révocation complète, optionnelle par AC (ADR-0017) | RFC 5280 | `docs/protocols/crl.md` |
| OCSP | statut en ligne, signé par l'AC, optionnel par AC (ADR-0017) | RFC 6960, RFC 5019, RFC 8954 | `docs/protocols/ocsp.md` |
| EST | enrôlement sur TLS, désactivé par défaut (ADR-0018) | RFC 7030 | `docs/protocols/est.md` |
| SCEP | enrôlement équipements réseau / MDM | RFC 8894 | `docs/protocols/scep.md` |
| ACME | enrôlement automatisé (type Let's Encrypt) | RFC 8555 (+ RFC 8738, RFC 9773) | `docs/protocols/acme.md` |

Stack : **Python ≥ 3.13 (ADR-0014), FastAPI, Tortoise ORM (async), `cryptography`, Pydantic v2, Typer (CLI), uv**.
Serveur : **Uvicorn 0.54** (épinglé) piloté par un **lanceur maison** (HTTP + HTTPS intégrés, ADR-0012) ; plus de
Granian.

## 2. État actuel du code (important)

**Phases 1 à 6 terminées (1.1 comprise)** : outillage, sécurité, modèle de données, API `/api/v1`, AC racine par CLI,
profils, demandes, émission depuis un CSR, publication `/ca/*` et AIA caIssuers, liste des certificats (phase 1) ;
Python 3.13, configuration en base, profils désactivables, lanceur HTTP/HTTPS intégré, certificat HTTPS émis par l'AC
locale, santé (phase 1.1) ; fédération : invitations, inscription d'une AC fille, chaîne complète (phase 2) ;
révocation : CRL, OCSP, statut `expired` en base, purge, contrôle par une AC fille de son statut (phase 3) ; EST :
comptes, `cacerts`, `simpleenroll`, `simplereenroll`, `csrattrs`, `serverkeygen` (phase 4) ; SCEP : RA dédié,
challenges, `GetCACaps`, `GetCACert`, `PKCSReq`, `CertPoll`, renouvellement, `GetCert`, `GetCRL` (phase 5) ; ACME :
comptes, commandes, http-01, dns-01 et jokers, adresses IP, `finalize`, `revokeCert` (lot 6a), `keyChange`, EAB,
ARI et `replaces` (lot 6b) ; phase 7, lot 7a (protection) : limitation de débit, limites des entrées, politique
réseau des validations ACME, jetons et rôles de l'API d'administration ; lot 7b (données) : migrations Tortoise
appliquées au démarrage après une sauvegarde, verrou du serveur, sauvegarde et restauration, changement de
passphrase, rétention et nettoyage ; lot 7c (finitions) : une clé = une AC, SAN DNS en minuscules, une commande
ACME active par certificat remplacé (migration `0002`), fin des certificats ramenée à celle de l'AC avec un minimum,
alerte d'expiration du certificat de l'AC, scénario de bout en bout à trois niveaux, image en lecture seule pour
amd64 et arm64, CI (`pip-audit`, Trivy) et workflow de release. Le code suit la structure en couches cible ; ce qui
n'existe pas encore est marqué « à venir » au §3.
**Version 1.0.0 prête, en attente du tag** (le mainteneur suit `docs/release.md`) ; ensuite, les évolutions futures
de `docs/roadmap.md`. Rappel daté :
**15 mars 2029**, `tls_server` à 47 jours au maximum (SC-081v3), **à faire à la main** (`core/profiles.py`).

**Décisions du 2026-11-22, en place depuis la phase 1.1** — à respecter :
- **Configuration en base** (ADR-0011) : hors de la base, seulement une **liste fermée** de variables d'environnement
  (`H42_PKI_DATABASE_URL`, `H42_PKI_CA_PASSPHRASE`, `H42_PKI_SERVER_HOSTNAME`, `H42_PKI_SERVER_ALT_NAMES`,
  `H42_PKI_ENVIRONMENT`, `H42_PKI_BIND_ADDRESS`, `H42_PKI_HTTP_ENABLED|PORT`, `H42_PKI_HTTPS_ENABLED|PORT`,
  `H42_PKI_TRUSTED_PROXIES`), plus le mécanisme de livraison des secrets (`*_FILE`, `H42_PKI_SECRETS_DIR`). Le
  reste est dans la table `Setting` (schéma `RuntimeSettings`, `core/settings_schema.py`), écrite par la CLI
  seulement (`h42pki config …`), lue par `GET /api/v1/config`. Pas de fichier TOML.
- **HTTP et HTTPS intégrés** (ADR-0012, remplace ADR-0005) : `server/`, deux listeners Uvicorn dans un processus,
  mTLS facultatif, certificat client dans `scope["extensions"]["tls"]` (lu par `api/client_cert.py`), routes
  publiques seules en HTTP (`api/listener.py`), mode « à vide » admis, santé par `h42pki healthcheck` et
  `GET /health`.
- **Certificat HTTPS émis par l'AC locale** (ADR-0013) : profil interne `service_tls`, 47 jours, renouvelé quand il
  reste 15 jours (`tasks/tls_service.py`) ; toute AC, même racine ou intermédiaire, s'en émet un pour son propre
  serveur.
- **Profils désactivables** (`issuance.disabled_profiles`, complément de l'ADR-0009) : tous actifs par défaut, sur
  toute AC.
- **Python 3.13** (ADR-0014).
- **Fédération** (ADR-0015, 2026-11-25) : invitation à usage unique (jeton montré une fois, SHA-256 stocké, jamais
  journalisé ni stocké côté fille), approbation par invitation, épinglage de l'AC mère, inscription =
  `CertificateRequest` (`sub_ca`, canal `federation`). Le préfixe du jeton n'apparaît que dans `core/federation.py`.
- **Révocation** (ADR-0017, 2026-11-26) : CRL et OCSP **optionnels**, choisis par `h42pki authority init --crl --ocsp`
  (racine et subordonnée, désactivés par défaut) et **immuables** (`Authority.crl_enabled`, `ocsp_enabled`) ; ils
  décident du CDP et de l'AIA OCSP inscrits dans **tous** les certificats émis (avec `public_base_url`). Une AC avec
  révocation **refuse le mode « à vide »**. Une CRL complète par AC, pas de delta ; OCSP **signé par la clé de l'AC**
  (pas de répondeur délégué) avec cache des réponses sans nonce ; **pas de suspension** (`certificate_hold`,
  `remove_from_crl` refusés). Une AC fille contrôle chaque jour son statut auprès de l'OCSP de sa mère ; `revoked` →
  plus aucune émission (503), publication maintenue.
- **EST** (ADR-0018, 2026-11-27) : **désactivé par défaut** (`est.enabled`, 404 partout) ; comptes HTTP Basic
  `EnrollmentCredential` (scrypt, sans restriction de profil, API `/api/v1/est/accounts` et `h42pki est account …`) ;
  label = profil, `est.default_profile` sans label ; approbation du profil → `202` + `Retry-After`, relance de la même
  requête retrouvée par (identité, SHA-256 du CSR, opération) ; réenrôlement par certificat client seul, même sujet et
  mêmes SAN ; `serverkeygen` : clé générée à l'émission, **remise une fois**, copie chiffrée conservée et supprimable,
  jamais relue ; certificat client revérifié par l'application (B45) ; erreurs en texte brut.
- **SCEP** (ADR-0019, 2026-11-28) : **désactivé par défaut** (`scep.enabled`, 404 partout), label = profil,
  `scep.default_profile` sans label, servi en HTTP et HTTPS ; **RA toujours dédié** (profil interne `scep_ra`,
  RSA 3072, `PrivateKey.purpose = scep_ra`, émis par la tâche `scep_ra`, renouvelé 30 jours avant la fin, l'ancien
  déchiffre jusqu'à expiration) : **la clé de l'AC ne déchiffre ni ne signe jamais rien pour SCEP** ; challenges
  générés `<ID>-<SECRET>` (SHA-256, montrés une fois, usage limité ou réutilisables, tout profil, consommés à
  l'acceptation) ; approbation du profil → `PENDING` / `CertPoll` ; renouvellement sans challenge signé par un
  certificat valide de l'AC, même sujet (`RenewalReq`, ou `PKCSReq` sans challenge comme `sscep`) ; transaction liée à
  la clé du signataire ; CSR **scellé** par le keystore ; 3DES / SHA-1 derrière `scep.allow_legacy_crypto` ; pas de
  `GetNextCACert` (évolutions futures).
- **ACME** (ADR-0020, 2026-11-28) : **désactivé par défaut** (`acme.enabled`, 404 partout), HTTPS seulement ; un
  répertoire par profil (`/acme/{profil}/directory`, `acme.default_profile` = `tls_server`) ; URL absolues depuis
  `acme.base_url`, **jamais depuis `Host`** ; JWS sur `cryptography` (RS256, ES256, ES384, EdDSA), nonces à usage
  unique ; **comptes ouverts**, ou EAB exigée pour un nouveau compte (`acme.require_eab` ; clés `acme_eab` générées,
  HMAC 256 bits **scellée**, montrée une fois, usage limité ou réutilisable, tout profil ; comptes existants
  maintenus) ; `keyChange` ; ARI (fenêtre des 2/3 aux 5/6 de la vie, immédiate si révoqué) et `replaces` ;
  http-01 et dns-01 (jokers par dns-01 seul), adresses IP par http-01,
  pas de tls-alpn-01 ; **aucune restriction de domaines (risque accepté)** ; validation en tâche de fond reprise au
  démarrage ; mode lab `acme.insecure_skip_validation` **refusé en production** ; approbation du profil ou
  `acme.manual_approval` → `processing` + `Retry-After` ; chaîne `application/pem-certificate-chain` (B38) ;
  `revokeCert` par la clé du compte ou du certificat ; **`tls_server` à 47 jours, 100 au plus** (SC-081v3).
- **Protection** (ADR-0021, 2026-12-03) : compteurs **en mémoire** du processus (`services/rate_limit.py`, partie
  pure `core/rate_limit.py`), perdus au redémarrage, limites en réglages `hot` ; `429` + `Retry-After` (format du
  canal), audit `ratelimit.exceeded` **une fois par période et par clé** ; adresse du client = pair TCP, ou
  `X-Forwarded-For` (premier saut non fiable depuis la droite) seulement depuis `H42_PKI_TRUSTED_PROXIES`
  (`api/client_ip.py`) ; blocage EST et SCEP **en base** sur `EnrollmentCredential` (5 échecs → 15 min, même réponse
  qu'un échec, sans scrypt), noms inconnus bloqués en mémoire ; OCSP avec nonce au-delà de la limite → réponse du
  cache **sans nonce** ; `server.max_request_bytes` → `413` sans lire le corps (`api/body_limit.py`) ; validations
  ACME : tout permis par défaut, **boucle locale, réservés et adresses du conteneur toujours refusés**, connexion à
  l'adresse contrôlée (pas de DNS rebinding), refus définitif sans nouvel essai.
- **Données** (ADR-0023, remplace ADR-0007, 2026-12-03) : **SQLite seule** pour la v1 (toute autre URL refusée) ;
  migrations **intégrées à Tortoise** (`h42pki.migrations`, `0001_initial` = référence, bases antérieures refusées)
  appliquées par `services/schema.py` (migration et enregistrement dans **une** transaction) : `serve` et
  `db upgrade` migrent après une sauvegarde `pre-migration`, les autres commandes ne migrent qu'une base vide, une
  base plus récente est toujours refusée ; `serve` tient un **`flock`** sur `/data/h42pki.lock`, exigé aussi par
  `restore`, `passphrase change` et `db upgrade` ; sauvegardes par l'API de SQLite (`0600`, `integrity_check`,
  jamais la passphrase) dans `/data/backups`, automatiques chaque jour avec rotation (`backup.*`) ; `restore` vérifie
  intégrité, version et clés avant de remplacer la base (copie `pre-restore`) ; `passphrase change` rechiffre tout ce
  que liste `services/encrypted_fields.py` dans **une** transaction, vérifié avant le commit ; mauvaise passphrase au
  démarrage → code 2 ; tâche `cleanup` quotidienne (demandes `expired` après 30 jours, nonces, commandes ACME sans
  certificat, challenges et EAB usés, audit **illimité par défaut**).
- **Versionnement et publication** (ADR-0024, 2026-12-04) : SemVer à partir de **1.0.0** ; en 1.x, `/api/v1`, les
  données (migrées) et les réglages documentés sont stables (`docs/api-stability.md` : ajouts seulement, rupture =
  `/api/v2` et version majeure) ; le mainteneur met à jour `CHANGELOG.md` et la version, puis **pose le tag
  `vX.Y.Z` à la main** ; `.github/workflows/release.yml` vérifie, lance tous les scénarios, construit amd64 et arm64
  (Podman + QEMU), scanne (Trivy), publie sur `ghcr.io/gilles67/h42-pki` (`X.Y.Z`, `X.Y`, `X`, `latest`) et crée la
  release GitHub ; **Claude ne pose jamais de tag et ne publie rien**. Image en **lecture seule** (seuls `/data` et un
  tmpfs `/tmp` sont écrits). `pip-audit` et Trivy en CI, exceptions justifiées dans `.pip-audit-ignore` et
  `.trivyignore`. Pas de SBOM ni de signature en v1.
- **Authentification de l'API d'administration** (ADR-0022, remplace ADR-0008) : jetons `h42adm_…` (SHA-256,
  montrés une fois, expiration facultative, révocables), **créés par la CLI seulement** (`h42pki token …`, aucune
  route de gestion), rôles cumulatifs `read` / `operator` / `admin` ; **toute route `/api` déclare son rôle**
  (`api/admin/auth.py`) et un test d'inventaire le vérifie ; `sub_ca` et certificats d'AC réservés à `admin` ;
  même `401` pour tout jeton refusé, `403` rôle insuffisant ; acteur d'audit `token:<nom>` ; toujours actif, la CLI
  reste non authentifiée.

- **Socle** : `config.py` (`Settings`, variables `H42_PKI_*`, `H42_PKI_*_FILE`, secrets de conteneur (Podman ou Docker) dans `/run/secrets`
  ou `H42_PKI_SECRETS_DIR`, contrôle des permissions des fichiers de secrets), `db.py` (config Tortoise), `main.py`
  (`create_app()` + lifespan `RegisterTortoise` puis synchronisation des profils ; schéma par `generate_schemas` en
  `environment=test` seulement, par les migrations sinon, ADR-0023 ; `manage_database=False` pour le lanceur),
  `migrations/` (migrations générées par Tortoise, exclues de ruff et mypy), `errors.py` (erreurs métier typées, dont 503
  `NoActiveAuthority`), `logs.py` (format texte ou JSON, niveau à chaud), `heartbeat.py` (battement du lanceur).
- **`server/`** (lanceur, ADR-0012) : `launcher.py` (`Launcher` : listeners, démarrage différé du HTTPS, rechargement
  à chaud du certificat, redémarrage d'un seul listener, mode « à vide », battement), `protocol.py` (sous-classe de
  `H11Protocol` d'Uvicorn : extensions `h42pki.listener` et `tls`), `tls.py` (extension ASGI `tls`),
  `ssl_context.py` (`SSLContext`, clé chiffrée via un dossier temporaire privé), `run.py` (verrou, base migrée,
  contrôle de la passphrase, journaux, signaux), `lock.py` (`flock` exclusif du serveur, ADR-0023).
- **`tasks/`** : `tls_service.py` (renouvellement quotidien du certificat HTTPS, nouvelle tentative le lendemain),
  `periodic.py` (`PeriodicTask` : au démarrage puis à intervalle, état pour `/health`), `maintenance.py` (CRL toutes les
  15 min, validations ACME dues et nonces ACME expirés toutes les 30 s, statut `expired` toutes les heures, purge
  `service_tls` / `scep_ra` et des nonces SCEP, contrôle auprès de
  la mère et certificat RA SCEP (`scep_ra`) chaque jour, purge des compteurs de limitation (`ratelimit`) chaque minute,
  sauvegarde automatique due (`backup`) toutes les 15 min, rétention et nettoyage (`cleanup`) chaque jour).
- **`core/`** (pur, synchrone, testé par `tests/unit/core/test_purity.py`) : `keys.py` (`KeyAlgorithm` RSA/EC/Ed25519,
  génération, PKCS#8 DER chiffré, hachage de signature), `names.py` (`NameAttributes`, `Subject`, `rfc4514`),
  `passwords.py` (scrypt des comptes EST), `challenges.py` (challenges SCEP), `acme/` (`jws.py` JWS et empreintes,
  `identifiers.py` identifiants et CSR de `finalize`, `states.py` transitions, `ari.py` certID et fenêtre ARI,
  `errors.py` problèmes ACME), `cms.py` (CMS et attributs SCEP,
  `asn1crypto`), `est.py` (base64 tolérant, certs-only, `CsrAttrs`, `multipart/mixed`),
  `extensions.py` (`Extensions`, `validate_for_key`), `profiles.py` (`ProfileSpec`, `BUILTIN_PROFILES`, dont les profils
  internes `service_tls` et `scep_ra`), `csr.py` (`parse_csr`, `build_csr`), `issuance.py` (`build_self_signed` pour la racine, `plan_issuance` / `build_issued` pour le reste,
  AIA caIssuers), `publication.py` (`public_base_url`, noms d'AC, URL caIssuers), `inspection.py` (SAN et AIA relus
  depuis le DER), `hostnames.py` (FQDN, noms supplémentaires, CIDR), `settings_schema.py` (`RuntimeSettings`, niveaux
  d'application), `service_tls.py` (quand réémettre le certificat HTTPS), `federation.py` (jeton, contraintes d'une AC
  fille), `chain.py` (épinglage, chaîne, certificat d'AC reçu), `crl.py` (CRL, motifs de révocation), `ocsp.py`
  (requêtes, réponses signées par l'AC, vérification d'une réponse côté fille), `validity.py`, `serial.py`,
  `rate_limit.py` (seau à jetons, blocage), `client_ip.py` (adresse du client derrière un proxy de confiance),
  `networks.py` (politique réseau des validations ACME), `admin_tokens.py` (jetons d'admin et rôles),
  `backups.py` (noms et rotation des sauvegardes), `retention.py` (dates de rétention), `errors.py`. `issuance.py` pose aussi le CDP et l'AIA OCSP.
- **`keystore/`** : `KeyStore` (protocole : `generate`, `load`, `export_encrypted` pour la clé TLS,
  `export_for_enrollment` — **seul export en clair**, EST `serverkeygen` ; `decrypt` et `sign` RSA PKCS#1 v1.5 pour
  la clé du RA SCEP, `seal` / `open` pour le CSR SCEP et les clés EAB, erreurs `KeyOperationFailed`), `SoftwareKeyStore` (seul détenteur de la
  passphrase ; `rewrap` / `reseal` vers un autre `SoftwareKeyStore` pour le changement de passphrase),
  `get_keystore(settings)`, `optional_keystore(settings)`. Seul `keystore` appelle les fonctions de (dé)chiffrement de `core.keys`.
- **`services/`** : `AuthorityService` (`init_root`, AC locale), `IssuanceService` (`submit` → `auto_approve` ou
  `approve` / `reject` → `_issue`, **seul chemin d'émission**, y compris `issue_service_certificate`), `ProfileService`
  (synchronisation des profils intégrés, lecture, activation), `SettingsService` / `SettingsWatcher` (réglages en
  base, relecture par révision), `FederationService` (mère), `SubordinateService` et `federation_client` (fille), `TlsServiceManager` (certificat `service_tls`), `PublicationService` (certificats publiés, chaîne), `KeyService`, `CertificateService`
  (lecture, recherche paginée, chaîne, statut effectif), `RevocationService` (seul chemin de révocation), `CrlService`
  (génération, fraîcheur, publication), `OcspService` / `OcspCache` (répondeur), `MaintenanceService` (statut
  `expired`, purge), `ParentCheckService` (statut de l'AC fille auprès de sa mère), `EstAccountService` (comptes EST),
  `EstService` (EST), `client_auth` (vérification des certificats clients, B45), `ScepRaManager` (certificat RA),
`ScepChallengeService` (challenges), `ScepService` (SCEP), `services/acme/` (`context`, `nonces`, `auth`,
`accounts` (dont `keyChange`), `orders`, `validation` (`AcmeValidation`, `NetworkChecker`), `revocation`, `eab`
(`EabService`), `ari`, `limits` (limites ACME), `local_addresses` (adresses du conteneur)), `credentials` (usage
limité partagé par les challenges SCEP et les clés EAB, blocage après échecs), `rate_limit` (`RateLimiter`, sur
`app.state.rate_limiter`), `admin_tokens` (`AdminTokenService`), `schema` (état et application des migrations),
`database` (`prepare_schema` selon le contexte : serveur, `db upgrade`, autre commande), `backup` (copie, liste,
vérification, sauvegarde périodique et rotation), `restore`, `passphrase` (contrôle au démarrage, changement),
`encrypted_fields` (liste de ce que protège la passphrase), `cleanup` (rétention). Transactions, audit, crypto via `asyncio.to_thread` ; le
  keystore est passé explicitement et n'est construit que pour les opérations sur une clé (passphrase facultative
  ailleurs, B32).
- **Modèles** `models/` (un fichier par agrégat : `private_key` (`purpose` `ca|tls|serverkeygen|scep_ra`), `authority`, `profile`,
  `certificate`, `request` (canal `system`), `audit`, `setting` (`Setting`, `SettingsRevision`), `federation` (`FederationInvitation`), `crl` (`Crl`), `enrollment` (`EnrollmentCredential`), `scep` (`ScepTransaction`, `ScepNonce`), `acme` (`AcmeNonce`, `AcmeAccount`, `AcmeOrder`, `AcmeAuthorization`, `AcmeChallenge`), `admin_token` (`AdminToken`), base
  `TimestampedModel`) : FK sans cycle (B27), stockage DER, `AuditLog.record()`. Un certificat est
  toujours enregistré signé.
- **API** : `api/admin/` (`routes.py`, `schemas.py` écrits à la main, `extra="forbid"`, `deps.py` : keystore et
  services, `auth.py` : jeton Bearer et rôle de chaque route, ADR-0022 ; `GET /api/v1/rate-limits`),
  `api/client_ip.py` (adresse du client pour les limites), `api/body_limit.py` (`413`), `api/problems.py` (toutes les erreurs en
  `application/problem+json`, schéma `Problem` déclaré dans l'OpenAPI), `api/public/` (`/ca/{name}.crt|.pem`,
  `/ca/chain.pem` et `/crl/{name}.crl` en HTTP, cache `ETag` / 304 partagé dans `cache.py`, aucune clé touchée ;
  `/favicon.ico`, fichier de `static/` lu une fois par `assets.py`), `api/ocsp/` (`POST /ocsp`, `GET /ocsp/{requête}`,
  HTTP et HTTPS), `api/health.py` (`GET /`, `GET /health`, dont CRL, OCSP et contrôle auprès de la mère),
  `api/listener.py` (routes publiques seules en HTTP), `api/client_cert.py` (certificat client d'une requête),
  `api/federation/` (invitations, `enroll`, AC filles ; HTTPS seulement), `api/admin/est.py` (comptes EST),
  `api/est/` (`/.well-known/est`, HTTPS seulement, erreurs en texte brut, désactivé par défaut),
  `api/admin/scep.py` (challenges SCEP), `api/scep/` (`/scep`, HTTP et HTTPS, erreurs en texte brut, désactivé par
  défaut), `api/admin/acme.py` (comptes ACME), `api/acme/` (`/acme`, HTTPS seulement, problèmes ACME, désactivé par
  défaut).
- **CLI** `cli/` : `version`, `serve` (lanceur, `--reload`), `healthcheck`,
  `authority init|status|export|update|abandon|check-parent`, `request list|show|approve|reject`,
  `federation invite|invitations|revoke-invitation|children|revoke-child`, `profile list|show|enable|disable`,
  `certificate list|export|revoke|delete-key`, `crl show|generate`,
  `est account create|list|show|disable|enable|unlock|reset-password|delete`,
  `scep challenge create|list|show|disable|enable|unlock|delete`, `acme account list|show|deactivate`,
  `token create|list|show|revoke`,
  `acme eab create|list|show|disable|enable|delete`,
  `config show|get|set|unset`, `db status|upgrade`, `backup [--output]|list|verify`, `restore`,
  `passphrase change`, `maintenance run` ; `_runtime.py` ouvre la même base que le serveur (schéma vérifié,
  verrou pour les commandes qui exigent le serveur arrêté) et transforme les erreurs en message
  lisible (code de sortie non nul).
- **Règles métier** : le seul certificat auto-signé est celui de l'AC racine, créé par `h42pki authority init`
  (ADR-0010) ; tout le reste passe par un profil intégré (lecture seule, ADR-0009) via `IssuanceService`. AIA
  caIssuers, CDP (`--crl`) et AIA OCSP (`--ocsp`) seulement si l'AC a une `public_base_url`. Toute révocation passe
  par `RevocationService` ; la publication (`/crl/*`) ne signe jamais ; seule une AC `active` émet.
- mypy est `strict` sur tout `src/`, sans exemption.
- Les expérimentations précédentes (`certold.py`, `certdb.py`, `certapp.py`, `main.py`, `cli.py` : stockage en
  fichiers JSON + config TOML, routes `/api/pki/ca/*`) et `src/test.py` ont été **supprimées** le 2026-11-21. Ne pas
  les recréer ni s'en inspirer : la hiérarchie d'AC se fait via la fédération (`docs/protocols/federation.md`).

La liste des bogues connus et de la dette technique est dans `docs/etat-des-lieux.md`.
Le plan de travail par phases est dans `docs/roadmap.md` — **suivre l'ordre des phases**.

## 3. Structure cible

```
src/h42pki/
  main.py            # create_app() : factory FastAPI + lifespan (Tortoise, synchronisation des profils)
  config.py          # Settings (pydantic-settings) : variables H42_PKI_* (liste fermée, ADR-0011), *_FILE, secrets
  logs.py  heartbeat.py
  static/            # fichiers servis tels quels (favicon.ico), inclus dans le paquet, lus par importlib.resources
  server/            # lanceur maison : launcher, protocol, tls, ssl_context, run, lock — en place
  migrations/        # migrations Tortoise générées (0001_initial…), ADR-0023 — en place
  db.py              # configuration Tortoise (tortoise_config(settings))
  errors.py          # erreurs métier typées (NotFound, Conflict, Unprocessable, InvalidRequest)
  core/              # DOMAINE CRYPTO PUR : synchrone, sans I/O, sans ORM, sans FastAPI
    keys.py  names.py  extensions.py  profiles.py  csr.py  issuance.py  publication.py  inspection.py
    hostnames.py  settings_schema.py  service_tls.py  federation.py  chain.py  validity.py  serial.py
    crl.py  ocsp.py  passwords.py  est.py  challenges.py  cms.py  errors.py     — en place
    rate_limit.py  client_ip.py  networks.py  admin_tokens.py                  — en place
    backups.py  retention.py                                                   — en place
    acme/  (jws, identifiers, states, ari, errors)                              — en place
  keystore/          # base.py (KeyStore), software.py — en place ; pkcs11.py dans les évolutions futures
  models/            # private_key, authority, profile, certificate, request, audit, setting, federation, crl,
                     # enrollment, scep, acme, admin_token
  services/          # authority, issuance, profiles, publication, keys, certificates, settings, tls_service,
                     # federation, federation_client, subordinate, x509_fields, revocation, crl, ocsp,
                     # maintenance, parent_check, est_accounts, est, client_auth, scep_ra,
                     # scep_challenges, scep, acme/, credentials, rate_limit, admin_tokens, schema,
                     # database, backup, restore, passphrase, encrypted_fields, cleanup — en place
  api/
    problems.py      # handlers application/problem+json (RFC 9457)        — en place
    listener.py  client_cert.py  client_ip.py  body_limit.py  health.py     — en place
    admin/           # /api/v1/... (routes, schemas, deps, auth : jetons et rôles, ADR-0022) — en place
    public/          # /ca/* (AIA caIssuers, chaîne), /crl/*, /favicon.ico — en place
    federation/      # /api/v1/federation — en place
    ocsp/            # /ocsp — en place
    est/             # /.well-known/est — en place
    scep/            # /scep — en place
    acme/            # /acme — en place
  tasks/             # tls_service, periodic, maintenance (CRL, expired, purge, contrôle auprès de la mère,
                     # ratelimit)
  cli/               # Typer : authority, profile, certificate, crl, est, scep, acme, request, federation, config,
                     # token,
                     # healthcheck, serve
deploy/              # compose.yaml (3 niveaux, lecture seule), bootstrap.sh, est-test.sh, scep-test.sh (sscep/ :
                     # image de sscep), acme-test.sh, revocation-test.sh, smoke-test.sh, data-test.sh,
                     # hierarchy-test.sh, all-tests.sh, engine.sh (ports libres, jetons)
scripts/             # release_check.py, pip-audit.sh, trivy-scan.sh (ADR-0024)
.github/workflows/   # ci.yml (check, audit, image + Trivy), release.yml (tag vX.Y.Z)
tests/
  unit/  integration/  interop/  conftest.py
docs/
```

Règle de dépendance (stricte) : `server → api → services → (core, keystore, models)` ; `tasks` est lancé par
`server` et appelle `services`.
`core` n'importe **jamais** `models`, `services`, `api`, `fastapi` ni `tortoise`.

## 4. Commandes

Configuration des outils (ruff, mypy, pytest) dans `pyproject.toml`. Raccourcis équivalents dans le `Makefile`
(`make install|fmt|lint|typecheck|test|check|run|image`), utilisable depuis Git Bash.

```bash
uv sync --all-groups                      # installer (prod + dev)
uv run pytest                             # tous les tests sauf interop
uv run pytest tests/unit -q               # tests unitaires seuls (rapides)
uv run pytest -m interop                  # interopérabilité (openssl, sscep, client ACME…) — nécessite les outils
uv run pytest --cov=h42pki --cov-report=term-missing
uv run ruff check . && uv run ruff format --check .
uv run mypy src
H42_PKI_CA_PASSPHRASE=... H42_PKI_SERVER_HOSTNAME=pki.home42.test H42_PKI_SERVER_ALT_NAMES=localhost,127.0.0.1 \
  uv run h42pki serve --reload            # lanceur de dev : HTTP :8080, HTTPS :8443 dès que l'AC existe
uv run h42pki healthcheck                 # base + battement du lanceur (code 0 / 1), version du schéma
uv run h42pki db status                   # version du schéma, migrations en attente ; `db upgrade` (sauvegarde puis migrations)
uv run python -m tortoise -c h42pki.db.TORTOISE_ORM makemigrations   # après un changement de modèle (docs/migrations.md)
uv run h42pki backup                      # copie cohérente dans data/backups ; `backup list`, `backup verify FICHIER`
uv run h42pki restore FICHIER             # serveur arrêté ; `passphrase change [--new-passphrase-file F]` de même
uv run h42pki maintenance run             # statut expired, purge, rétention et nettoyage, maintenant
uv run h42pki config show                 # réglages en base ; `config set KEY VALUE`, `config unset KEY`
uv run h42pki --help                      # CLI
uv run h42pki authority init --name root --common-name "Test Root CA"   # AC racine locale (base data/)
#   --crl --ocsp --public-base-url http://… : révocation (ADR-0017), interdit en mode « à vide »
uv run h42pki certificate revoke ID --reason key_compromise           # puis `crl show`, `authority check-parent`
uv run h42pki config set est.enabled true   # EST désactivé par défaut ; `est account create NAME --password -`
uv run h42pki config set scep.enabled true  # SCEP désactivé par défaut ; `scep challenge create [--reusable]`
uv run h42pki config set acme.enabled true  # ACME désactivé par défaut ; `acme account list`, `acme eab create`
podman build --format docker -t h42-pki:dev .   # image (non-root, /data, `h42pki serve`, ports 8080 et 8443) ;
                                         # --format docker garde HEALTHCHECK (ADR-0016)
deploy/bootstrap.sh [--fresh]            # hiérarchie racine + intermédiaire + émettrice, --crl --ocsp (Podman)
deploy/est-test.sh                       # ensuite : EST (curl, openssl ; ESTCLIENT=… pour estclient)
deploy/scep-test.sh                      # puis : SCEP avec sscep (image construite depuis deploy/sscep/)
deploy/acme-test.sh                      # puis : ACME avec lego et certbot (http-01, dns-01, joker, IP, révocation)
deploy/revocation-test.sh                # puis : CRL et OCSP vérifiés par openssl, émettrice révoquée
deploy/data-test.sh                      # autonome : sauvegarde, restauration, changement de passphrase (Podman)
deploy/hierarchy-test.sh                 # autonome : trois niveaux de bout en bout (fédération, troncature, ACME, révocation)
make scenarios                           # deploy/all-tests.sh : tous les scénarios, ports libres, lecture seule
make audit && make image && make scan    # pip-audit des dépendances verrouillées, image, Trivy
```

Avant de déclarer une tâche terminée : `ruff check`, `ruff format --check`, `mypy src` et `pytest` passent.

**Release** : uniquement par le mainteneur, en suivant **`docs/release.md`** (make check, tous les scénarios,
vérification des bogues externes, pip-audit et Trivy, `CHANGELOG.md`, version, tag). **Après toute mise à jour d'une
dépendance** citée dans `docs/bugs/external/`, et avant chaque release, refaire la vérification décrite dans
`docs/bugs/external/README.md` (reproductions relancées avec la version verrouillée, notes et tableau mis à jour ;
les tests de garde restent même si l'amont corrige).

## 5. Conventions de code

- **Conteneurs** : **Podman rootless** est le moteur de référence (ADR-0016) : exemples, scripts de `deploy/` et
  tests d'interop l'utilisent par défaut, Docker reste compatible. Image construite avec `--format docker`
  (`HEALTHCHECK`), compose par `podman-compose` sans fonctionnalité propre à Docker Compose v2, ports ≥ 1024 publiés
  côté hôte dans les exemples.

- **Langue** : identifiants, docstrings, commentaires, messages de log et de commit en **anglais** ;
  documentation dans `docs/` en **français**.
- **Champs JSON** (API, base, réglages) en **snake_case**, noms alignés sur `cryptography`
  (`common_name`, `path_length`, `key_cert_sign`…). Seules exceptions : les formats imposés par une RFC
  (ACME en camelCase, via `Field(alias=...)`). Voir ADR-0006.
- **Commits** : Conventional Commits (`feat:`, `fix:`, `refactor:`, `test:`, `docs:`, `chore:`), comme l'historique.
- Typage complet (`mypy --strict` visé sur `core/` et `keystore/`). Pydantic v2 pour toutes les entrées/sorties d'API.
- **Ne pas** exposer directement les modèles Tortoise dans l'API : schémas Pydantic dédiés dans `api/*/schemas.py`.
- **Configuration** (ADR-0011) : ne pas ajouter de variable `H42_PKI_*` sans nouvel ADR ; tout nouveau réglage va
  dans `RuntimeSettings` (défaut dans le code, valeur modifiée en base) et déclare son niveau d'application
  (`hot`, `listener`, `process`).
- **Protocoles d'enrôlement désactivés par défaut** (ADR-0018) : EST, puis SCEP et ACME, s'activent explicitement sur
  chaque AC par un réglage `hot` faux par défaut (`est.enabled`, `scep.enabled`, `acme.enabled`) ; désactivé → `404`
  sur **toutes** les routes du protocole. Les scripts de `deploy/` et les tests l'activent eux-mêmes.
- **Schéma de base** (ADR-0023) : tout changement de modèle ⇒ une migration générée par
  `python -m tortoise -c h42pki.db.TORTOISE_ORM makemigrations`, relue et commitée (`docs/migrations.md`) ; le test
  « aucun changement de modèle sans migration » le vérifie. Jamais de `;` dans une docstring de modèle ni dans un
  littéral `RunSQL` (B65) ; ne jamais modifier une migration publiée.
- **Dates** : toujours `datetime.now(timezone.utc)` (aware). `datetime.utcnow()` est interdit.
- **Opérations crypto coûteuses** (génération RSA, signature en masse) : `await asyncio.to_thread(...)`
  depuis le code async, pour ne pas bloquer la boucle.
- Références entre tables : `ForeignKeyField` / `OneToOneField`, jamais de `UUIDField` "manuel" (B14, corrigé au lot 3).
  Pas de cycle de FK : `generate_schemas` de Tortoise le refuse et ses migrations perdent une colonne en silence
  (B27) ; un test refuse tout cycle entre modèles.
- Erreurs métier : exceptions typées dans `h42pki/errors.py`, traduites en HTTP par des handlers
  (format `application/problem+json`, RFC 9457 ; ACME impose son propre format de problème).
- Pas de logique dans les routes : une route valide l'entrée, appelle un service, formate la sortie.
- Encodages : stocker les certificats/CSR/CRL en **DER** (`BinaryField`) ; convertir en PEM à la sortie.
- Numéros de série : 159 bits aléatoires (`x509.random_serial_number()`), stockés en **hex minuscule**
  (`CharField(max_length=40)`) — un entier SQLite 64 bits déborde. Unicité par AC émettrice.

## 6. Règles de sécurité (non négociables)

> **API d'administration authentifiée** (ADR-0022, remplace ADR-0008) : jeton Bearer `h42adm_…` et rôle minimal
> sur **toute** route `/api` (`api/admin/auth.py`) ; une nouvelle route sans rôle fait échouer le test d'inventaire
> (`tests/integration/test_admin_auth.py`). Jamais de route de gestion des jetons, jamais d'option qui désactive
> l'authentification. Le service peut être exposé ; on recommande un réseau interne et HTTPS. Les mécanismes propres
> aux protocoles (JWS ACME, challenge SCEP, invitation de fédération, auth EST) restent ceux de leur protocole.

1. **Jamais** de clé privée, passphrase, mot de passe de challenge, secret EAB ou jeton dans les logs,
   les exceptions, les réponses d'API ou les tests imprimés.
2. Les clés privées ne sortent du `keystore` que chiffrées (PKCS#8 + `BestAvailableEncryption`). Seule exception :
   `KeyStore.export_for_enrollment`, PKCS#8 **non chiffré**, appelé par le seul service EST pour remettre **une fois**
   au client, dans sa session TLS, la clé générée par `serverkeygen` (RFC 7030 §4.4.2, ADR-0018) ; aucune route ne
   relit une clé conservée. Le format `TraditionalOpenSSL` n'est plus utilisé.
3. **Ne jamais recopier aveuglément les extensions d'un CSR.** Le profil décide de BasicConstraints,
   KeyUsage, EKU, NameConstraints, validité. Le CSR ne fournit que la clé publique, le sujet et les SAN,
   eux-mêmes filtrés par le profil (règle B2, appliquée par `core/csr.py` et `core/issuance.py`).
4. Toujours vérifier la signature du CSR (`csr.is_signature_valid`) et les contraintes de la clé
   (algorithme, taille minimale) avant émission.
5. Une AC fille ne peut pas recevoir un `pathLen` ≥ à celui de son AC mère ; validité d'un certificat
   émis ≤ validité restante de l'AC émettrice.
6. Toute émission, révocation, changement de profil, inscription d'AC fille → entrée `AuditLog`.
7. Secrets fournis par fichier (`*_FILE`, compatible secrets Podman / Docker) ou variable d'environnement,
   jamais en dur ni dans le dépôt. `config/pki.json`, `*.sqlite3`, `*.pem`, `*.key` sont ignorés par git.
8. Comparaisons de secrets en temps constant (`hmac.compare_digest`). Secrets **choisis par des humains** (mots de
   passe EST) hachés par scrypt (`core/passwords.py`), même coût pour un compte inconnu ; secrets **générés** par le
   serveur avec ≥ 128 bits d'entropie (jetons de fédération et d'admin, challenges SCEP) en SHA-256, montrés une
   fois.
9. CRL et AIA servis en **HTTP simple** (pas de redirection HTTPS) pour éviter les boucles de validation ;
   SCEP en HTTP et HTTPS (sécurité CMS) ; EST, ACME, la fédération et l'API d'admin uniquement en **HTTPS** (depuis la phase 1.1 : le listener HTTP ne sert
   que les routes publiques, ADR-0012).
10. Le certificat client se lit **uniquement** dans `scope["extensions"]["tls"]` (lanceur, ADR-0012) ; l'en-tête
    `Client-Cert` d'un reverse-proxy n'est pris en compte que si la requête vient de `H42_PKI_TRUSTED_PROXIES`, et
    `X-Forwarded-For` de même (adresse du client pour les limites, `api/client_ip.py`, ADR-0021).
11. La clé de l'AC ne sert jamais à TLS : le serveur HTTPS a sa propre clé (`purpose = tls`, ADR-0013). Elle ne
    sert jamais non plus à SCEP (ni déchiffrement, ni signature) : seule la clé du RA (`purpose = scep_ra`, ADR-0019)
    est passée à `KeyStore.decrypt` / `sign`.
12. Un secret à relire (CSR SCEP qui contient le challenge, clé HMAC d'une EAB ACME) est stocké **scellé** par
    `KeyStore.seal`, jamais en clair.
13. ACME : une URL absolue se construit depuis `acme.base_url`, jamais depuis l'en-tête `Host` ; un nonce sert une
    seule fois ; le mode lab `acme.insecure_skip_validation` est refusé en production (écriture et démarrage) et
    toujours signalé (journal, `/health`, audit) ; ni jeton de défi, ni nonce, ni clé HMAC dans les journaux ou
    l'audit ; un `alg` MAC n'est accepté que dans le JWS interne d'une EAB.
14. Tout point d'entrée qui coûte (scrypt, déchiffrement RSA, signature par la clé de l'AC, requête sortante) est
    borné par une limite en réglage `hot` (ADR-0021) ; un dépassement s'audite une fois par période et par clé, jamais
    avec un secret dans la clé. Une validation ACME ne joint jamais la boucle locale, une adresse réservée ni le
    conteneur lui-même, et se connecte à l'adresse qu'elle a contrôlée.
15. Une route `/api` déclare son rôle (`read`, `operator`, `admin`) ; ce qui touche un certificat d'AC exige
    `admin` (ADR-0022).
16. Toute donnée chiffrée ou scellée par la passphrase est listée dans `services/encrypted_fields.py` (sinon le
    changement de passphrase l'oublierait ; un test le vérifie). Une sauvegarde ne contient jamais la passphrase ;
    `restore` et `passphrase change` exigent le serveur arrêté (verrou, ADR-0023).
17. L'image tourne en lecture seule : rien n'écrit hors de `/data` et de `/tmp` (tmpfs). Une émission ne dépasse
    jamais la fin du certificat de l'AC (`validity_truncated`) et s'arrête sous `issuance.min_validity_hours`.

## 7. Tests

Stratégie complète : `docs/testing.md`. L'essentiel :

- `pytest` + `pytest-asyncio` (mode `auto`), `httpx.AsyncClient` + `ASGITransport` pour l'API.
- Base Tortoise **en mémoire** (`sqlite://:memory:`) réinitialisée par test via fixture dans `tests/conftest.py`,
  schéma par `generate_schemas` (rapide) ; la CLI, le serveur en sous-processus et l'interop passent par les
  migrations, et `tests/integration/test_migrations.py` garantit que les deux donnent le même schéma (ADR-0023).
  Une base de CLI préparée par un test se migre avec `apply_migrations()`, jamais `generate_schemas`.
- API d'admin : la fixture `client` porte un jeton `admin` (acteur d'audit `TEST_ACTOR` = `token:test-admin`) ;
  `anon_client` n'en a pas ; `client_with_role(Role.READ)` crée un client d'un autre rôle (ADR-0022).
- Clés de test : générées **une fois par session** (fixtures `scope="session"`), RSA 2048 / EC P-256.
  Ne jamais générer de RSA 4096 dans un test unitaire.
- Temps : `time-machine` pour expiration, `nextUpdate` CRL, cache OCSP, nonces ACME.
- Chaque bug corrigé ⇒ un test de non-régression. Chaque endpoint de protocole ⇒ au moins un test
  qui vérifie la sortie avec `cryptography` (parsing DER) **et** un test d'interop marqué `@pytest.mark.interop`.
- Lanceur : les scénarios U1 à U14 de `docs/spikes/2026-11-tls-launcher.md` sont repris comme tests de
  non-régression (vrais sockets, ports libres, PKI de test), car le protocole TLS hérite d'une classe interne
  d'Uvicorn (version épinglée).
- Couverture visée : `core/` ≥ 90 %, global ≥ 80 %.

## 8. Façon de travailler sur ce dépôt

- Lire la doc du protocole concerné dans `docs/protocols/` **avant** de coder un endpoint ; elle liste
  les endpoints, content-types, cas d'erreur et pièges connus.
- Travailler par petites étapes testées, une phase de `docs/roadmap.md` à la fois.
- Toute décision d'architecture nouvelle ou contraire à la doc ⇒ nouvel ADR dans `docs/adr/`
  (copier `docs/adr/0000-template.md`) et mise à jour de `docs/ARCHITECTURE.md`.
- Les points marqués **« À vérifier »** dans la doc (versions de bibliothèques, support d'une fonction
  par `cryptography`) doivent être confirmés par un petit spike/test avant d'en dépendre.
- Ne pas ajouter de dépendance sans la justifier dans le message de commit ; préférer `cryptography`
  à toute autre lib crypto, et n'ajouter `asn1crypto` que là où `cryptography` ne suffit pas (CMS/SCEP).

## 9. Index de la documentation

- `docs/ARCHITECTURE.md` — vue d'ensemble, composants, modèle de données, flux, déploiement
- `docs/etat-des-lieux.md` — analyse du code existant, bogues connus
- `docs/roadmap.md` — phases de développement et critères d'acceptation
- `docs/testing.md` — stratégie de test
- `docs/runbook.md` — exploitation : installation, mise à jour, sauvegarde, restauration, passphrase, incidents
- `docs/migrations.md` — écrire une migration (contributeurs)
- `docs/release.md` — checklist de release ; `docs/api-stability.md` — ce que promet la 1.x ; `CHANGELOG.md`
- `docs/bugs/external/` — bogues des dépendances (en anglais), vérification à refaire avant chaque release
- `docs/protocols/` — `federation.md`, `crl.md`, `ocsp.md`, `est.md`, `scep.md`, `acme.md`
- `docs/adr/` — décisions d'architecture
- `docs/spikes/` — comptes rendus d'expériences (ex. lanceur HTTP/HTTPS et certificat client)
- `docs/charte-graphique.md` — logo, couleurs et typographie ; fichiers du logo dans `docs/assets/brand/`
