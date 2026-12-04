# Architecture — h42-pki

> Statut : **v1.4** (2026-11-27). Les phases 0 à 4 sont réalisées ; le document décrit l'existant et les décisions
> prises pour la suite (configuration en base, HTTP et HTTPS intégrés : ADR-0011 à 0014 ; fédération : ADR-0015 ;
> révocation : ADR-0017 ; EST : ADR-0018). Les décisions
> structurantes sont tracées dans `docs/adr/`. Les points marqués **« À vérifier »** doivent être confirmés par un
> spike avant implémentation.

## 1. Objectifs

1. Fournir, dans **un conteneur**, une autorité de certification complète correspondant à **un niveau** de hiérarchie.
2. Permettre à plusieurs conteneurs identiques de **se chaîner** : un conteneur démarré en mode « fille » obtient
   son certificat d'AC auprès d'un conteneur « mère ».
3. Offrir à chaque niveau les services de **révocation** (CRL, OCSP) et d'**enrôlement** (API, EST, SCEP, ACME).
4. Rester exploitable en homelab (SQLite, un seul processus) tout en permettant un durcissement
   (PostgreSQL, clé sur carte à puce / HSM via PKCS#11).
5. **Fonctionner seul** : HTTP et HTTPS servis par le conteneur lui-même, sans reverse-proxy obligatoire, avec un
   certificat HTTPS émis et renouvelé par sa propre AC (ADR-0012, ADR-0013).
6. **Un seul fichier de données** : configuration et données dans la base ; sauvegarder une AC = sauvegarder la base
   et la passphrase (ADR-0011).

### Non-objectifs (v1)

- Haute disponibilité multi-instance d'une même AC (une AC = un conteneur actif).
- Interface web graphique (l'API et la CLI suffisent ; une UI pourra venir plus tard).
- Certificats qualifiés eIDAS, Certificate Transparency, horodatage RFC 3161.

## 2. Vue d'ensemble

### 2.1 Hiérarchie type

```mermaid
flowchart TD
    R["Conteneur h42-pki<br/><b>AC Racine</b><br/>mode: root<br/>(peut être arrêté hors signature)"]
    I["Conteneur h42-pki<br/><b>AC Intermédiaire</b><br/>mode: subordinate<br/>pathLen=1"]
    E1["Conteneur h42-pki<br/><b>AC Émettrice Serveurs</b><br/>pathLen=0<br/>ACME · EST · OCSP · CRL"]
    E2["Conteneur h42-pki<br/><b>AC Émettrice Équipements</b><br/>pathLen=0<br/>SCEP · EST · OCSP · CRL"]
    R -- "fédération (signe le cert d'AC)" --> I
    I -- fédération --> E1
    I -- fédération --> E2
    E1 -- ACME --> S1[(Serveurs web<br/>certbot, Traefik, Caddy)]
    E2 -- SCEP / EST --> S2[(Routeurs, Wi-Fi,<br/>MDM, IoT)]
```

Tous les conteneurs exécutent **la même image**. Ce qui les distingue : la façon dont leur AC a été initialisée
(`h42pki authority init`, cf. §3), la configuration en base et quelques variables d'environnement (nom d'hôte,
ports ; cf. §7). Chaque conteneur ne gère **qu'une seule AC active** à la fois (plus ses générations précédentes après
un renouvellement de clé — voir §8.3).

Une PKI de homelab n'a pas forcément trois niveaux : une racine seule peut émettre tous les profils. Rien n'est
réservé à un rang d'AC ; un profil se désactive au besoin sur une AC donnée (§4.2, ADR-0009).

### 2.2 Composants d'un conteneur

```mermaid
flowchart LR
    subgraph Conteneur h42-pki
      direction LR
      subgraph LCH["Lanceur (h42pki serve) — un processus"]
        LHTTP["Listener HTTP<br/>Uvicorn :8080"]
        LHTTPS["Listener HTTPS<br/>Uvicorn :8443<br/>mTLS facultatif"]
      end
      subgraph API["Couche API (FastAPI)"]
        ADM["/api/v1<br/>admin"]
        FED["/api/v1/federation"]
        PUB["/ca, /crl<br/>(publics, HTTP et HTTPS)"]
        OCSP["/ocsp"]
        EST["/.well-known/est"]
        SCEP["/scep"]
        ACME["/acme"]
      end
      subgraph SVC["Services (async)"]
        AS[AuthorityService]
        IS[IssuanceService]
        RS[RevocationService]
        CS[CrlService]
        OS[OcspService]
        FS[FederationService]
        PS[ProtocolServices<br/>EST / SCEP / ACME]
      end
      subgraph CORE["Core crypto (pur, synchrone)"]
        PROF[profiles]
        ISS[issuance builder]
        CRLB[crl builder]
        OCB[ocsp builder]
        CMS[cms / pkcs7]
      end
      KS["Keystore<br/>(software / pkcs11)"]
      DB[("Tortoise ORM<br/>SQLite (v1)<br/>données + configuration")]
      TSK["Tâches périodiques<br/>certificat HTTPS, CRL, purge, expirations"]
    end
    LHTTP --> API
    LHTTPS --> API
    TSK -. "certificat renouvelé (rechargement à chaud)" .-> LHTTPS
    API --> SVC
    SVC --> CORE
    SVC --> KS
    SVC --> DB
    TSK --> SVC
```

| Couche | Responsabilité | Règles |
|---|---|---|
| `server/` | Lanceur : listeners HTTP et HTTPS Uvicorn (`launcher.py`), `SSLContext` (`ssl_context.py`), protocole qui pose `h42pki.listener` et l'extension ASGI `tls` (`protocol.py`, `tls.py`), démarrage différé et rechargement à chaud du HTTPS, redémarrage d'un seul listener, battement de santé, signaux (`run.py`) | Aucune logique métier ; lit le certificat du serveur via les services (ADR-0012) |
| `api/` | HTTP : parsing, content-types, authentification, codes d'erreur, choix des routes selon le listener (`api/listener.py`), certificat client d'une requête (`api/client_cert.py`) | Aucune logique métier, aucun accès direct au keystore |
| `services/` | Orchestration : transactions DB, application des profils, audit | Async ; appelle `core` via `asyncio.to_thread` si coûteux |
| `core/` | Construction/vérification d'objets X.509, CRL, OCSP, CMS | Pur, synchrone, testable sans DB ni réseau (vérifié par `tests/unit/core/test_purity.py`) ; ses fonctions de clés (`core/keys.py`) ne sont appelées que par `keystore` |
| `keystore/` | Détention des clés privées, opérations de signature/déchiffrement | Seul composant qui détient la passphrase et (dé)chiffre une clé ; en v1 il remet l'objet `cryptography` au service, qui le passe aux builders de `core` (ADR-0004, cf. §8.1) |
| `models/` | Persistance Tortoise | Aucun import de `api` |
| `tasks/` | Tâches planifiées, lancées par le lanceur : renouvellement du certificat HTTPS (`tls_service.py`, ADR-0013) ; `periodic.py` et `maintenance.py` (ADR-0017) : CRL (15 min), statut `expired` (1 h), purge des clés `service_tls` remplacées (1 jour), contrôle du statut auprès de la mère (1 jour) ; depuis le lot 7b (ADR-0023) sauvegarde automatique due (vérifiée toutes les 15 min) et rotation, rétention et nettoyage `cleanup` (1 jour) | Idempotentes ; continuent en mode « à vide » (aucun listener) ; état exposé par `/health` |

## 3. Modes de fonctionnement d'un conteneur

| Mode | Initialisation | Peut signer des AC filles | Profils émis |
|---|---|---|---|
| `root` | Génère sa clé + certificat auto-signé | Oui (si `pathLen` > 0) | Tous, chacun désactivable (`issuance.disabled_profiles`) |
| `subordinate` | Génère sa clé + CSR, s'inscrit auprès de la mère (fédération) | Oui si `pathLen` > 0 | Tous, chacun désactivable |
| `external` | Importe un certificat d'AC signé par une AC tierce (CSR exporté manuellement) | Selon `pathLen` | Tous, chacun désactivable |

> **Notice : certificat du serveur HTTPS.** Par souci de simplicité, **toute AC, même racine ou intermédiaire, et
> donc même sans le rôle de fournir des certificats serveur, s'émet un certificat serveur** : uniquement pour son
> propre serveur HTTPS, avec le profil interne `service_tls` (47 jours, renouvelé quand il reste 15 jours).
> C'est un écart volontaire et limité au principe « une racine ne signe que des AC » (ADR-0013).

Le mode `external` permet de rattacher h42-pki à une racine existante (AD CS, racine hors ligne sur clé USB, etc.).

**Révocation (phase 3, ADR-0017).** `h42pki authority init` accepte `--crl` et `--ocsp`, quel que soit le mode,
désactivés par défaut et **immuables** : ils décident des URL (CDP, AIA OCSP) inscrites dans tous les certificats
émis par l'AC. Une AC avec l'un ou l'autre **refuse le mode « à vide »** ; une racine destinée à rester hors ligne se
crée donc sans révocation. Une AC subordonnée vérifie chaque jour son propre statut auprès de l'OCSP de sa mère
(`h42pki authority check-parent` pour le faire tout de suite) : si la mère la dit `revoked`, elle passe `revoked`,
refuse toute émission (503, y compris son certificat HTTPS) mais continue de publier sa CRL et de répondre en OCSP.
Mère injoignable ou sans OCSP : simple avertissement.

Cycle de vie d'une AC locale (`Authority.status`) :

```mermaid
stateDiagram-v2
    [*] --> uninitialized
    uninitialized --> pending_signature: init subordinate ou external (clé + CSR)
    uninitialized --> active: init (root)
    pending_signature --> active: certificat reçu et validé
    pending_signature --> uninitialized: rejet par la mère
    active --> rolling_over: renouvellement de clé
    rolling_over --> retired: nouvelle AC active
    active --> revoked: contrôle quotidien auprès de l'OCSP de la mère
    retired --> [*]
```

**Initialisation (lot 5a).** Le mode est choisi une fois pour toutes par la commande `h42pki authority init`, et non
par un réglage (précision apportée à l'ADR-0001). Mode `root` : nouvelle clé, certificat de la racine
(`--validity-days`, 3650 jours par défaut, de 1 à 10950 ; `--path-length` optionnel), `Authority(kind=local,
status=active)` (ADR-0010). Une seule AC locale non `retired` par conteneur. Mode `subordinate` (phase 2) : URL de la mère, jeton et empreinte sont passés à la commande
(`--parent-url`, `--token -`, `--parent-fingerprint`) ; le jeton n'est jamais stocké (ADR-0011, ADR-0015). Le mode
`external` n'est pas implémenté.

**Avant l'activation** : l'AC n'a pas encore de certificat HTTPS, donc le listener HTTPS n'est pas démarré. Seuls
le listener HTTP (`/`, `/health`, publication) et la CLI sont disponibles ; `GET /health` indique `"https": "waiting"`.
Le lanceur regarde toutes les 5 secondes si une AC est active : dès qu'elle l'est (par exemple après `h42pki
authority init`, lancée par `podman exec` dans un autre processus), elle s'émet son certificat `service_tls` et le
lanceur ouvre le HTTPS sans redémarrage (ADR-0012, ADR-0013).

## 4. Modèle de données

### 4.1 Diagramme

```mermaid
erDiagram
    PrivateKey ||--o| Authority : "clé de l'AC"
    Authority ||--o{ Certificate : émet
    Authority |o--o{ Authority : "parent de"
    Certificate ||--o| Authority : "certificat de l'AC"
    Profile ||--o{ Certificate : "appliqué à"
    CertificateRequest ||--o| Certificate : produit
    Profile ||--o{ CertificateRequest : ""
    FederationInvitation |o--o| CertificateRequest : "donne droit à"
    Authority ||--o{ Crl : publie
    Certificate ||--o| PrivateKey : "clé détenue (OCSP, RA, serverkeygen)"
    ScepTransaction ||--|| CertificateRequest : ""
    AcmeAccount ||--o{ AcmeOrder : ""
    AcmeOrder ||--o{ AcmeAuthorization : ""
    AcmeAuthorization ||--o{ AcmeChallenge : ""
    AcmeOrder ||--o| Certificate : ""
    Setting {
        string key
        json value
    }
```

`Setting` n'a pas de relation : c'est la configuration de l'instance (ADR-0011).

### 4.2 Tables principales

Toutes les tables ont `id` (UUID), `created_at`, `updated_at` (UTC aware).

> **État d'implémentation (phase 7, lot 7b).** Les tables `PrivateKey`, `Authority`, `Profile`, `Certificate`,
> `CertificateRequest`, `FederationInvitation`, `Crl`, `EnrollmentCredential`, `ScepTransaction`, `ScepNonce`,
> `AcmeNonce`, `AcmeAccount`, `AcmeOrder`, `AcmeAuthorization`, `AcmeChallenge`, `AdminToken`, `AuditLog`, `Setting`
> et `SettingsRevision` existent (`src/h42pki/models/`), créées et mises à jour par les migrations
> (`src/h42pki/migrations/`, table `tortoise_migrations`, ADR-0023). Les champs marqués *(plus tard)* ne sont pas
> encore implémentés.
> Les clés étrangères pointent toujours « vers le bas » (Certificate → Authority / PrivateKey / Profile,
> CertificateRequest → Profile / Certificate) : pas de cycle (B27).

**`PrivateKey`** — clé détenue par ce conteneur.
Implémenté : `algorithm` (`core.keys.KeyAlgorithm` : `rsa2048|rsa3072|rsa4096|ec_p256|ec_p384|ed25519`),
`backend` (`software` ; `pkcs11` prévu dans l'enum), `encrypted_key` (forme protégée de la clé produite par le
keystore : pour le backend logiciel, **PKCS#8 DER chiffré** par la passphrase de l'AC avec `BestAvailableEncryption`),
`public_key_der`. Le nom `encrypted_key` est conservé (et non `encrypted_pkcs8`) parce que la colonne décrit la forme
propre au backend, pas un format.
Implémenté en phase 1.1 : `purpose` (`ca|tls` ; `tls` = clé du serveur HTTPS intégré, EC P-256, ADR-0013 ; `ca`
par défaut, y compris pour les clés créées par `POST /api/v1/private-keys`).
Phase 4 : `purpose = serverkeygen` (clé générée pour un client EST, copie chiffrée liée à son certificat,
supprimable, jamais relue, ADR-0018).
Phase 5 : `purpose = scep_ra` (clé RSA 3072 du certificat RA SCEP, seule clé que SCEP déchiffre ou signe,
ADR-0019).
*(plus tard)* : `pkcs11_uri` (backend pkcs11), `status`.

**`Authority`** — une AC connue de ce conteneur. L'AC locale est créée par `h42pki authority init` et lue par
`GET /api/v1/authority`.
Implémenté : `kind` (`local|parent|child`), `name` (unique ; `[a-z0-9-]`, 64 caractères, `chain` réservé : il entre
dans les URL `/ca/{name}.crt`), `status` (cf. §3 : `uninitialized|pending_signature|
active|rolling_over|retired|revoked`), `private_key` → `PrivateKey` (local uniquement, `RESTRICT`),
`parent` → `Authority` (FK sur soi, `RESTRICT`), `path_length`, `public_base_url` (préfixe des URLs AIA/CDP/OCSP
inscrites dans les certificats). Le **certificat de l'AC** est l'inverse de `Certificate.authority`
(`authority.certificate`) : une FK `Authority.certificate` formerait un cycle avec `Certificate.issuer`, que Tortoise
1.1.7 ne sait pas créer (B27). Un renouvellement de certificat d'AC passe donc par une nouvelle `Authority`, avec une
nouvelle clé et un nouveau nom (cf. §8.3).
Fédération (ADR-0015) : `federation_url` et `pinned_fingerprint` sur la mère directe (`kind=parent`) ;
`pending_enrollment_id` et `pending_csr_der` sur l'AC locale `pending_signature`, vidés à l'activation. La règle de
nommage est contrôlée par `Authority.save()`, donc à toute création (B37). Les ascendants, dont le certificat ne porte
pas de nom h42-pki, sont nommés `<slug du CN>-<12 hex de l'empreinte>`.
Révocation (phase 3, ADR-0017) : `crl_enabled`, `ocsp_enabled` (AC locale, posés par `authority init`, jamais
modifiés) ; `parent_check_at`, `parent_check_result` (dernier contrôle par une AC subordonnée de son statut auprès de
sa mère : `good|revoked|unknown|unreachable|no_ocsp|invalid_response`). L'« AC locale courante » est l'AC locale
`active` ou `revoked` ; seule une AC `active` émet.
*(plus tard)* : `name_constraints` (JSON).

**`Profile`** — gabarit d'émission. Les profils **intégrés** sont définis dans `core/profiles.py`, écrits en base au
démarrage et réalignés sur le code, en **lecture seule** (ADR-0009).
Implémenté : `name` (unique), `kind` (`sub_ca|tls_server|tls_client|ocsp_signer|device`), `description`, `builtin`,
`auto_approve` (émission immédiate ou approbation manuelle), `validity_days`, `max_validity_days`,
`basic_constraints`, `key_usage` (mêmes schémas que `core.extensions` ; `key_encipherment` n'est appliqué qu'aux clés
RSA), `extended_key_usage` (liste de **noms**, ADR-0006), `allowed_key_algorithms`, `subject_policy` (JSON :
attributs `required` / `allowed`, `cn_must_match_san`), `san_policy` (JSON : `types` parmi `dns|ip|email|uri`,
`required`), `ocsp_no_check`, `include_aia` (AIA caIssuers quand l'AC publie son certificat).
`internal` (vrai pour `service_tls` seulement : ni soumissible ni désactivable).
**Activation** : tous les profils sont utilisables par défaut, sur toute AC ; un profil se désactive par le réglage
`issuance.disabled_profiles` (ou `h42pki profile disable|enable NAME`), lu en base à chaque soumission. Un profil
désactivé est refusé à la soumission (422, audité `request.refuse`), et ses demandes `pending` ne peuvent plus
qu'être rejetées (l'approbation renvoie 409). L'API et `h42pki profile list` affichent `enabled`. Le réglage est
séparé de la table parce que les profils intégrés sont réalignés sur le code à chaque démarrage (ADR-0009).
*(plus tard)* : kinds `email|code_signing|custom`, motifs de domaines dans `san_policy`, valeurs fixées dans
`subject_policy`, `include_cdp`, `include_ocsp`, `must_staple`, `enabled_channels`, profils non intégrés et
édition.

| Profil | KU | EKU | Validité (défaut / max, jours) | SAN | Approbation |
|---|---|---|---|---|---|
| `sub_ca` | keyCertSign, cRLSign, digitalSignature | — | 1825 / 3650 | aucun | manuelle |
| `tls_server` | digitalSignature (+ keyEncipherment si RSA) | serverAuth | 47 / 100 (SC-081v3, ADR-0020 ; 47 au plus le 15 mars 2029) | requis, dns/ip | auto |
| `tls_client` | digitalSignature | clientAuth | 365 / 825 | optionnel, dns/email/uri | auto |
| `ocsp_signer` | digitalSignature | OCSPSigning (+ OCSPNoCheck) | 30 / 90 | aucun | manuelle |
| `device` | digitalSignature (+ keyEncipherment si RSA) | clientAuth | 730 / 1095 | optionnel, dns/ip/uri | auto |
| `service_tls` *(interne)* | digitalSignature (+ keyEncipherment si RSA) | serverAuth | 47 (renouvelé à J-15) / 200 | `H42_PKI_SERVER_HOSTNAME` + `H42_PKI_SERVER_ALT_NAMES` (dns/ip, CN = premier nom) | sans objet : émis par l'AC pour son propre serveur, jamais via `/requests` (422, ADR-0013) |

**`Certificate`** — toujours enregistré **déjà signé** (le DER est la source de vérité).
Implémenté : `issuer` → `Authority` (null pour le certificat de la racine, émis par sa propre clé ; `RESTRICT`),
`authority` → `Authority` (OneToOne, renseigné quand le certificat est celui d'une AC), `profile` → `Profile` (null
pour la racine), `channel` (`cli|api`), `serial_hex` (unique par émetteur), `subject_dn` (texte RFC 4514),
`private_key` → `PrivateKey` (seulement pour les certificats dont la clé est détenue ici, comme celui de l'AC ;
`RESTRICT`), `public_key_der`, `der`, `sha256_fingerprint` (unique), `status` (`valid|revoked|expired`),
`not_before`, `not_after`, `revoked_at`, `revocation_reason` (enum RFC 5280), `invalidity_date`.
Le sujet structuré (JSON) et les extensions demandées ne sont plus stockés : ils se déduisent du DER, et les
extensions viennent du profil.
Le statut `expired` est écrit en base par la tâche `expiry` (toutes les heures et au démarrage, B34, phase 3) ; le
calcul à la lecture (lot 5b) reste comme filet. `revoked_at`, `revocation_reason` (`x509.ReasonFlags`, sans
`certificate_hold` ni `remove_from_crl`) et `invalidity_date` sont posés par `RevocationService` (ADR-0017).
Canal `federation` : certificat d'une AC fille, certificat reçu de la mère et certificats des ascendants (ADR-0015).
Canal `system` depuis la phase 1.1 : certificat du serveur HTTPS intégré, avec sa demande (`requester = system`) et
sa clé (`private_key`, `purpose = tls`).
Canal `est` depuis la phase 4 (requester `est:<compte>` ou `est-cert:<empreinte>`), canal `scep` depuis la phase 5
(requester `scep:<ID du challenge>` ou `scep-cert:<empreinte>`), canal `acme` depuis la phase 6 (requester
`acme:<id du compte>`).
*(plus tard)* : `sans` (colonne de recherche), `ski`, `aki`. Pas de statut `on_hold` : pas de
suspension (ADR-0017).

**`CertificateRequest`**
Implémenté : `csr_der`, `profile` → `Profile`, `status` (`pending|issued|rejected|failed|expired` : l'approbation
émet aussitôt, il n'y a donc pas d'état `approved` ; `failed` = émission impossible au moment de l'approbation ;
`expired` = sans décision après `issuance.pending_expiry_days`, posé par la tâche `cleanup`, gardée, ADR-0023),
`requested_validity_days`, `requester`, `channel`, `certificate` → `Certificate` (OneToOne), `subject_dn` (sujet
demandé), `rejection_reason`, `decided_by` (`auto-approve` ou l'acteur), `decided_at`, `metadata` (JSON :
`ignored_extensions`, `validity_truncated`, `failure` ; `csr_sealed` et `csr_sha256` pour SCEP).
Le CSR d'une demande SCEP (qui contient le challenge en clair) est **scellé par le keystore** dans `csr_der`
(`KeyStore.seal`, AES-256-GCM) ; `IssuanceService.csr_of` l'ouvre à l'approbation (ADR-0019).
Une demande qui ne respecte pas son profil est refusée (422) **sans être enregistrée** comme demande ; le refus est
toutefois audité (`request.refuse`, avec le profil, la raison et l'empreinte SHA-256 du CSR, B35).

**`Crl`** (phase 3, ADR-0017) — une CRL complète signée, en DER. Implémenté : `authority` → `Authority`
(`RESTRICT`), `crl_number` (monotone par AC, unique avec `authority`, jamais réutilisé), `this_update`, `next_update`,
`entries_as_of` (moment de la lecture des certificats révoqués : une révocation postérieure n'y est pas),
`entries`, `der`. La CRL courante = le plus grand numéro ; les anciennes sont conservées pour audit. Pas de CRL
delta.

**`FederationInvitation`** — invitation à usage unique d'une AC fille (ADR-0015). Implémenté : `label`, `secret_hash`
(SHA-256 d'un secret de 256 bits), `path_length`, `validity_days`, `auto_approve`, `expires_at`, `status`
(`active|used|revoked` ; `expired` calculé à la lecture), `created_by`, `used_at`, `request` → `CertificateRequest`
(OneToOne, `RESTRICT`). Les contraintes et le nom de la fille sont recopiés dans `CertificateRequest.metadata`.

**`EnrollmentCredential`** — secrets d'enrôlement des protocoles (ADR-0018). Implémenté (phase 4) : `kind`
(`est_basic`, `scep_challenge` depuis la phase 5, `acme_eab` depuis le lot 6b), `identifier` (nom d'utilisateur
EST, unique par `kind`, `[A-Za-z0-9._-]{1,64}` ; ID de 8 caractères d'un challenge SCEP ; `kid` EAB de 22
caractères base64url), `secret_hash` (EST : scrypt N 2^15 r 8 p 3, sel par compte, format
`scrypt$N$r$p$sel$hachage` ; SCEP et EAB : `sha256$…` d'un secret généré, ADR-0019 / ADR-0020), `sealed_secret`
(EAB seulement : clé HMAC de 256 bits **scellée par le keystore**, relue pour vérifier un MAC), `status`
(`active|disabled`), `expires_at`, `description`, `created_by`, `last_used_at`, `max_uses` (SCEP et EAB : 1 par
défaut, `null` = réutilisable) et `use_count`. **Pas de restriction de profil** : tout profil non désactivé.
Depuis le lot 7a (ADR-0021), le blocage temporaire d'un compte EST ou d'un challenge SCEP est stocké sur la ligne :
`failed_attempts`, `last_failure_at` et `locked_until`.
`AcmeAccount.eab_credential` (FK, `SET_NULL`) garde la clé EAB d'un compte ; `AcmeOrder.replaces` (FK →
`Certificate`, `SET_NULL`) le certificat qu'une commande remplace (ARI).

**`AdminToken`** — jetons de l'API d'administration (ADR-0022, lot 7a) : `name` (unique, `[a-z0-9-]`, 64 au
plus), `role` (`read|operator|admin`), `prefix` (`h42adm_` + 6 caractères, pour reconnaître un jeton),
`token_hash` (SHA-256, unique, jamais renvoyé), `created_by`, `expires_at` (facultatif), `last_used_at` (au plus
une écriture par minute), `revoked_at`. Le jeton lui-même n'est stocké nulle part.

**`AuditLog`** — `timestamp`, `actor`, `action`, `object_type`, `object_id`, `details` (JSON, sans secret) ;
`source_ip` *(plus tard)*. Actions enregistrées : `private_key.generate`, `private_key.delete`, `authority.init`,
`authority.update`, `request.submit`, `request.refuse`, `request.approve`, `request.reject`, `request.fail`,
`authority.activate`, `authority.abandon`, `certificate.issue` (avec le canal), `federation.invite`,
`federation.invitation_revoke`, `federation.enroll`, `federation.child_revoke`, `profile.create`, `profile.realign`,
`config.set` et `config.unset`, depuis la phase 3 `certificate.revoke`, `crl.generate`, `certificate.expire`
(une entrée par passage de la tâche), `certificate.purge`, `private_key.delete` (purge, ou copie `serverkeygen`) et
`authority.revoked_by_parent`, depuis la phase 4 `est.account.create|disable|enable|password|delete`, `est.enroll`,
`est.reenroll`, `est.serverkeygen`, `est.serverkeygen.deliver`, depuis la phase 5
`scep.challenge.create|disable|enable|delete|use`, `scep.enroll`, `scep.renew`, depuis la phase 6
`acme.account.create|update|deactivate|key_change`, `acme.eab.create|disable|enable|delete|use`,
`acme.order.create` (avec `replaces`), `acme.challenge.respond|validate`,
`acme.order.finalize` (avec `insecure_skip_validation`, aussi dans `certificate.issue` en mode lab), depuis le
lot 7a `admin.token.create|revoke`, `est.account.locked|unlock`, `scep.challenge.locked|unlock` et
`ratelimit.exceeded` (une fois par période et par clé, ADR-0021), depuis le lot 7b `db.migrate`, `db.backup`,
`db.backup.delete`, `db.restore`, `keystore.passphrase_change` (nombres seulement) et `maintenance.cleanup` (un
résumé par passage, ADR-0023), dans la même transaction que l'opération.
Acteur : `token:<nom>` pour l'API (ADR-0022), `cli` pour la ligne de commande, `system` pour la synchronisation des
profils, les tâches planifiées et les blocages.

**`Setting`** — configuration de l'instance (ADR-0011). Une ligne par réglage **modifié** : `key` (`section.nom`),
`value` (texte JSON : un réglage peut être une simple chaîne, un nombre ou `null`), `updated_at`, `updated_by`. Les
défauts restent dans le code ; chaque écriture est validée par le schéma `RuntimeSettings`
(`core/settings_schema.py`), qui déclare aussi le niveau d'application du réglage (`hot`, `listener`, `process`).
Une valeur stockée qui ne passe plus la validation (réglage retiré ou resserré) est ignorée avec un avertissement. Liste des réglages : §7.
**`SettingsRevision`** — une seule ligne, compteur incrémenté dans la même transaction que chaque écriture ; le
serveur le relit toutes les 5 secondes pour prendre en compte une écriture de la CLI (un `max(updated_at)` ne
verrait pas un `unset`, qui supprime sa ligne).

Tables spécifiques aux protocoles (détails dans `docs/protocols/`) :
`ScepTransaction` et `ScepNonce` (phase 5, `docs/protocols/scep.md` §4) ; `AcmeNonce`, `AcmeAccount`, `AcmeOrder`,
`AcmeAuthorization`, `AcmeChallenge` (phase 6, `docs/protocols/acme.md` §7).

### 4.3 Choix de persistance

- **Tortoise ORM**. **SQLite seule** pour la première release (`/data/h42pki.sqlite3`) : toute autre URL est refusée
  au démarrage ; PostgreSQL reste dans les évolutions futures (ADR-0023).
- **Migrations** intégrées à Tortoise 1.1 (`h42pki.migrations`, `0001_initial` = référence) : appliquées au démarrage
  de `h42pki serve` après une sauvegarde `pre-migration`, ou par `h42pki db upgrade`, chacune dans une transaction
  avec son enregistrement ; base plus récente que le code refusée ; `generate_schemas` réservé aux tests dans le
  processus (ADR-0023, `docs/migrations.md`).
- **Données protégées par la passphrase** : listées dans `services/encrypted_fields.py` (clés privées logicielles,
  clés HMAC des EAB, CSR SCEP scellés), rechiffrées ensemble par `h42pki passphrase change`.
- Les objets cryptographiques sont stockés en **DER** ; le PEM n'est produit qu'en sortie.
- Toute émission se fait dans une **transaction** (`in_transaction()`) : réservation du numéro de série, insertion,
  audit. Le numéro de CRL est incrémenté sous verrou (`select_for_update` en PostgreSQL ; processus unique en SQLite).

## 5. Flux principaux

### 5.1 Émission d'un certificat (tous canaux)

Il n'existe que deux producteurs de certificats (ADR-0010) : `AuthorityService.init_root` pour le certificat de
l'AC racine, et **`IssuanceService`** pour tout certificat signé par l'AC. Dans `IssuanceService`, tous les canaux
passent par `submit` puis, selon le profil, par l'émission immédiate ou par `approve` / `reject` ; la méthode privée
`_issue` est le **seul chemin d'émission** (appelée `issue()` dans les versions précédentes de ce document ; elle est
privée pour qu'aucun appelant ne contourne l'approbation).

```mermaid
sequenceDiagram
    participant C as Canal (API, fédération, EST, SCEP, ACME)
    participant IS as IssuanceService
    participant CSR as core.csr
    participant B as core.issuance
    participant K as Keystore
    participant DB as Base
    C->>IS: submit(csr, profile, validity_days?, actor)
    IS->>CSR: parse_csr : signature, algorithme, sujet, SAN, extensions ignorées
    IS->>B: plan_issuance(csr, profil, certificat de l'AC) : règles du profil, sans clé
    B-->>IS: plan ou 422 (rien n'est enregistré)
    IS->>DB: CertificateRequest pending + AuditLog
    alt profil auto_approve
        IS->>IS: _issue
    else approbation manuelle
        C->>IS: approve(id) ou reject(id, reason)
    end
    IS->>K: clé de l'AC (AC active et non expirée, sinon 503)
    IS->>B: build_issued(csr, profil, certificat et clé de l'AC) [to_thread]
    B-->>IS: certificat signé et vérifié
    IS->>DB: Certificate + demande issued + AuditLog (transaction)
    IS-->>C: demande (certificate_id)
```

Extensions posées par `core.issuance.build_issued` (indépendamment du CSR, dont les extensions ne sont jamais
recopiées) : `BasicConstraints` et `KeyUsage` critiques, `ExtendedKeyUsage` non critique, `SubjectKeyIdentifier`,
`AuthorityKeyIdentifier` (dérivé du SKI de l'émetteur), `SubjectAlternativeName` (critique si le sujet est vide),
`OCSPNoCheck` pour `ocsp_signer`. La validité est plafonnée par le profil et **ramenée au `not_after` de
l'émetteur** (`validity_truncated`) ; une AC fille reçoit un `pathLen` strictement inférieur à celui de l'émetteur.
**AIA (lot 5b)** : `AuthorityInformationAccess` caIssuers `{public_base_url}/ca/{authority}.crt`, non critique,
quand l'AC a une `public_base_url` (validée et normalisée : http ou https avec avertissement, hôte requis, ni requête
ni fragment, pas de barre finale) et que le profil a `include_aia` ; jamais sur le certificat de la racine. Changer
l'URL (`h42pki authority update`) ne touche pas les certificats déjà émis.
**EST (phase 4, ADR-0018)** : canal `est`, même `submit` ; une demande `server_keygen` reçoit sa clé dans `_issue`
(générée par le keystore, CSR reconstruit avec le seul sujet et les SAN, clé `purpose = serverkeygen` enregistrée dans
la transaction du certificat), donc à l'émission immédiate comme à l'approbation.
**CDP et AIA OCSP (phase 3, ADR-0017)** : `CRLDistributionPoints` `{public_base_url}/crl/{authority}.crl` si l'AC a
été créée avec `--crl`, AIA OCSP `{public_base_url}/ocsp` si elle a été créée avec `--ocsp`, non critiques, dans tous
les certificats qu'elle émet (AC filles et `service_tls` compris, indépendamment de `include_aia`), seulement avec
une `public_base_url` ; jamais sur le certificat de la racine. Une AC `revoked` n'émet plus (503).

### 5.2 Révocation

Implémenté en phase 3 (ADR-0017, `docs/protocols/crl.md` §4, `ocsp.md`) :
`RevocationService.revoke(cert, reason, invalidity_date, actor)` → refuse la suspension (422) et ce qui ne se révoque
pas ici (409 : déjà révoqué, certificat d'une AC locale, `service_tls`, certificat non émis par une AC locale), met
à jour `Certificate` (et l'`Authority` d'une AC fille), journalise `certificate.revoke`, puis **régénère
immédiatement la CRL** de l'émetteur et invalide le cache OCSP du processus. Accessible par l'API d'admin
(`POST /api/v1/certificates/{id}/revoke`), la CLI (`h42pki certificate revoke`), la fédération (révocation d'une AC
fille par sa mère) et ACME `revokeCert` (phase 6, motifs 0, 1, 3, 4, 5, 9). Une révocation est définitive.

```mermaid
sequenceDiagram
    participant A as API / CLI / fédération
    participant RS as RevocationService
    participant DB as Base
    participant CS as CrlService
    participant K as Keystore
    participant OC as Cache OCSP
    A->>RS: revoke(id, motif, invalidity_date?)
    RS->>DB: Certificate revoked (+ AC fille) + AuditLog (transaction)
    RS->>OC: invalider (émetteur, numéro de série)
    RS->>CS: ensure_fresh(émetteur, force) si CRL activée
    CS->>K: clé de l'AC
    CS->>DB: Crl n+1 (DER) + AuditLog crl.generate
    Note over DB: /crl/{name}.crl sert la dernière CRL stockée ;<br/>/ocsp relit le statut à chaque requête
```

### 5.3 Inscription d'une AC fille

Implémenté en phase 2 : `docs/protocols/federation.md` et ADR-0015. Résumé : invitation à usage unique créée sur la mère →
la fille épingle l'empreinte de l'AC mère, génère clé et CSR et appelle `POST /api/v1/federation/enroll` → la mère
enregistre une `CertificateRequest` (`sub_ca`, canal `federation`) avec les contraintes de l'invitation (`pathLen`,
validité) → approbation automatique ou manuelle, choisie par invitation → la fille contrôle le certificat reçu et devient
`active`. HTTPS intégré de la mère, validé par la seule AC épinglée ; pas de mTLS entre conteneurs (ADR-0003).

### 5.4 Certificat du serveur HTTPS intégré

```mermaid
sequenceDiagram
    participant L as Lanceur
    participant T as Tâche tls_service
    participant IS as Émission (service_tls)
    participant DB as Base
    L->>L: listener HTTP démarré (si activé)
    L->>DB: AC active ? certificat service_tls valide et SAN identiques aux variables ?
    alt non
        L->>IS: émettre (CN = H42_PKI_SERVER_HOSTNAME, SAN = nom + H42_PKI_SERVER_ALT_NAMES, 47 jours)
        IS->>DB: PrivateKey(purpose=tls) + Certificate(channel=system) + AuditLog
    end
    L->>L: listener HTTPS démarré avec ce certificat (si activé)
    loop chaque jour
        T->>DB: reste-t-il 15 jours ou moins ?
        alt oui
            T->>IS: réémettre
            T->>L: recharger le certificat dans le même SSLContext (à chaud)
        end
    end
```

Si l'AC n'est pas encore active, le lanceur attend et ouvre le HTTPS dès qu'elle le devient. En cas d'échec du
renouvellement, une nouvelle tentative a lieu le lendemain, avec un avertissement dans le journal et dans
`/health` (ADR-0013).

Mise en œuvre :
- émission par `IssuanceService.issue_service_certificate` (interne, absente de l'API) : nouvelle clé EC P-256
  (`purpose = tls`), CSR construit sur place (`core/csr.build_csr`), demande enregistrée sur le canal `system`, puis le
  même `_issue` que tout autre certificat ;
- décision d'émettre dans `core/service_tls.issue_reason` : aucun certificat, expiré, noms différents de
  `H42_PKI_SERVER_HOSTNAME` + `H42_PKI_SERVER_ALT_NAMES` (CN et ensemble des SAN), ou `tls_service.renew_before_days`
  jours ou moins avant l'expiration ;
- un changement des réglages `tls_service.*` (niveau `hot`) déclenche une vérification immédiate : c'est ainsi qu'on
  force un renouvellement (par exemple `validity_days` 90 puis `renew_before_days` 60) ;
- chargement dans l'`SSLContext` : la clé sort du keystore en **PKCS#8 chiffré** par un mot de passe à usage unique
  gardé en mémoire (`KeyStore.export_encrypted`), passe par un dossier temporaire `0700` (fichiers `0600`) supprimé
  aussitôt, et `load_cert_chain(..., password=…)` la déchiffre en mémoire (CLAUDE.md §6.2) ;
- pas d'émission quand `H42_PKI_HTTPS_ENABLED=false` : sans listener HTTPS, le certificat ne servirait à rien.

## 6. Surface HTTP

> **Stabilité (ADR-0024)** : en 1.x, `/api/v1`, la fédération, les protocoles et `/health` ne reçoivent que des
> ajouts ; une rupture impose `/api/v2` et une version majeure. Règles et dépréciation : `docs/api-stability.md`.

Deux listeners, servis par le lanceur (ADR-0012) : **HTTP** (`H42_PKI_HTTP_PORT`, 8080 par défaut) et **HTTPS**
(`H42_PKI_HTTPS_PORT`, 8443 par défaut), chacun désactivable. L'application choisit les routes selon le listener :
les routes publiques sont servies sur les deux, tout le reste **uniquement en HTTPS**.

Mise en œuvre : le protocole du lanceur pose `scope["extensions"]["h42pki.listener"]` (`"http"` ou `"https"`) sur
chaque requête ; un middleware ASGI (`api/listener.py`) laisse passer en HTTP `/`, `/health`, `/favicon.ico`, `/ca/*`,
`/crl/*`, `/ocsp` et `/scep` seulement et renvoie pour tout le reste un `404`
`application/problem+json` (« this route is only served over HTTPS »), sans redirection. `/docs` et
`/openapi.json` sont donc HTTPS uniquement. Sans l'extension (application appelée directement, comme
`httpx.ASGITransport` dans les tests), toutes les routes répondent : ce mode est réservé aux tests.

| Préfixe | HTTP | HTTPS | Auth | Contenu |
|---|---|---|---|---|
| `/`, `/health` | oui | oui | aucune | `{"name", "version"}` ; santé : `status` (`ok`, `degraded`, `unavailable` → 503), `database`, `heartbeat_age_seconds`, `authority` (statut de l'AC locale), `listeners`, `https` (`serving`, `waiting`, `disabled`), `https_certificate` (`not_after`, `renewal` `ok`/`failing`), `crl` (`enabled`, `crl_number`, `this_update`, `next_update`, `age_seconds`, `refresh`), `ocsp` (`enabled`/`disabled`), `parent_check` (`result`, `checked_at`), `warnings` — statuts seulement, jamais de secret |
| `/favicon.ico` | oui | oui | aucune | favicon du projet (`image/x-icon`, ICO 16/32/48 px, `src/h42pki/static/`, charte graphique), lu une fois au démarrage ; cache `ETag` / 304, `Cache-Control: public, max-age=86400` ; absent de l'OpenAPI |
| `/ca/{name}.crt`, `/ca/{name}.pem`, `/ca/chain.pem` | oui | oui | aucune | AIA caIssuers (DER), PEM, chaîne avec la racine — **implémenté (lot 5b)**, cache `ETag` / 304 |
| `/crl/{name}.crl` | oui | oui | aucune | CRL DER (`application/pkix-crl`), dernière CRL stockée, cache `ETag` / 304 — **implémenté (phase 3)**, `docs/protocols/crl.md` |
| `/ocsp` (POST), `/ocsp/{b64}` (GET) | oui | oui | aucune | `application/ocsp-request` / `-response`, signé par l'AC, cache — **implémenté (phase 3)**, `docs/protocols/ocsp.md` |
| `/scep[/{profil}]` (`pkiclient.exe` accepté) | oui | oui | challenge SCEP dans le CSR, ou certificat signataire émis par l'AC (renouvellement, `GetCert`, `GetCRL`) | CMS (`application/x-pki-message`, `application/x-x509-ca-ra-cert`), erreurs HTTP en texte brut ; **désactivé par défaut** (`scep.enabled`, 404) — **implémenté (phase 5)**, `docs/protocols/scep.md` |
| `/.well-known/est/[{profil}/]...` | **non** | oui | certificat client (mTLS facultatif, revérifié) ou Basic ; aucune pour `cacerts`, `csrattrs` | PKCS#10 / PKCS#7 base64, erreurs en texte brut ; **désactivé par défaut** (`est.enabled`, 404) — **implémenté (phase 4)**, `docs/protocols/est.md` |
| `/acme/[{profil}/]...` | **non** | oui | JWS (RFC 8555) : compte ouvert à tous ou avec EAB (`acme.require_eab`), défis http-01 / dns-01 ; `keyChange` ; `renewal-info/{certID}` sans JWS (ARI, RFC 9773) | `application/jose+json`, problèmes ACME, chaîne `application/pem-certificate-chain` ; **désactivé par défaut** (`acme.enabled`, 404) — **implémenté (phase 6)**, `docs/protocols/acme.md` |
| `/api/v1/federation/...` | **non** | oui | `enroll` : jeton d'invitation ; le reste : jeton d'admin, rôle `read` (lecture) ou `admin` (ADR-0022) | JSON — **implémenté (phase 2)**, `docs/protocols/federation.md` §3 |
| `/api/v1/...` | **non** | oui | jeton d'admin (`Authorization: Bearer h42adm_…`) et rôle minimal par route (ADR-0022) | JSON |
| `/docs`, `/openapi.json` | **non** | oui | aucune (schéma seul, schéma de sécurité `AdminToken` déclaré) | HTML, JSON |
| `/metrics` | à définir | à définir | réseau privé | Prometheus — évolutions futures |

**Authentification (ADR-0022, lot 7a).** Toute route `/api/v1` exige un jeton créé par `h42pki token create` :
même `401` (`WWW-Authenticate: Bearer`) pour un jeton absent, inconnu, expiré ou révoqué ; `403` pour un rôle
insuffisant ; `429` au-delà de `server.auth_failures_per_minute` échecs par adresse. Rôles cumulatifs : `read` pour
tout `GET` ; `operator` pour les écritures du tableau ci-dessous ; `admin` pour `/api/v1/private-keys` (`POST`,
`DELETE`), la gestion de la fédération, et tout ce qui touche un certificat d'AC (demande ou approbation `sub_ca`,
révocation du certificat d'une AC). Un test d'inventaire refuse toute route sans rôle déclaré.

**Taille des requêtes (ADR-0021).** Un corps plus grand que `server.max_request_bytes` reçoit un `413`
`problem+json` sur toutes les routes, sans être lu (`Content-Length`), ou dès le dépassement (corps par morceaux).

**API d'administration implémentée (phase 1.1).** Schémas écrits à la main (`extra="forbid"`, snake_case), aucune
réponse ne contient de clé privée ; toutes les erreurs en `application/problem+json` (RFC 9457) : 404 objet inconnu,
401 sans jeton valide, 403 rôle insuffisant, 409 conflit, 422 requête invalide (les erreurs de validation ajoutent une extension `errors` : `loc`, `msg`, `type`,
jamais la valeur soumise), 503 sans AC active, 500 si une clé stockée ne peut pas être déchiffrée. Les erreurs de
routage (404 route inconnue, 405 méthode non permise, avec l'en-tête `Allow`) sont aussi en `problem+json` (B46). Le schéma
`Problem` est déclaré dans l'OpenAPI pour 404, 409, 422 et 503 (`/openapi.json` ne contient plus
`HTTPValidationError`, B30).

| Méthode | Chemin | Réponse |
|---|---|---|
| POST | `/api/v1/private-keys` `{algorithm}` | 201 `{id, algorithm, backend, public_key_pem, created_at}` |
| GET | `/api/v1/private-keys/{id}` | 200, 404 |
| DELETE | `/api/v1/private-keys/{id}` | 204, 404, 409 (clé utilisée par un certificat ou une AC) |
| GET | `/api/v1/authority` | AC locale courante : `name`, `status`, `mode` (`root` / `subordinate`), `parent` (nom, sujet, empreinte, URL), `certificate_id`, `subject_dn`, `sha256_fingerprint`, dates, `path_length`, `key_algorithm`, `public_base_url`, `crl_enabled`, `ocsp_enabled` ; 404 si aucune |
| GET | `/api/v1/profiles` · `/api/v1/profiles/{name}` | profils (lecture seule ; 405 en écriture), avec `enabled` et `internal` |
| GET | `/api/v1/config` | `{items: [{key, value, default, origin, level, listeners, description, updated_at, updated_by}]}` : réglages effectifs ; 405 en écriture, qui se fait par la CLI (ADR-0011) |
| POST | `/api/v1/requests` `{csr_pem, profile, validity_days?}` | 201, `status` = `issued` (avec `certificate_id`) ou `pending` ; 422 si le profil refuse la demande, est désactivé ou interne ; 503 sans AC active |
| GET | `/api/v1/requests` (`?status=`) · `/api/v1/requests/{id}` | demandes, avec `validity_truncated` et `ignored_extensions` |
| POST | `/api/v1/requests/{id}/approve` · `/api/v1/requests/{id}/reject` `{reason}` | décision manuelle ; 409 si déjà décidée, ou approbation d'un profil désactivé |
| GET | `/api/v1/certificates` (`status`, `profile`, `channel`, `q`, `limit` ≤ 500, `offset`) | `{items, total, limit, offset}`, plus récents d'abord ; `status` effectif (un `valid` échu est `expired`, B34) |
| GET | `/api/v1/certificates/{id}` | 200 `{id, serial_hex, subject_dn, status, not_before, not_after, sha256_fingerprint, profile, channel, issuer, issuer_id, sans, ca_issuers_url, ocsp_url, crl_url, revoked_at, revocation_reason, invalidity_date}` |
| POST | `/api/v1/certificates/{id}/revoke` `{reason, invalidity_date?}` | 200 certificat révoqué ; 404 ; 409 (déjà révoqué, AC locale, `service_tls`, non émis ici) ; 422 (motif inconnu ou de suspension, date future ou sans fuseau) ; 503 sans passphrase si la CRL doit être signée |
| DELETE | `/api/v1/certificates/{id}/private-key` | 204 copie d'une clé `serverkeygen` supprimée ; 404 sans clé ; 409 pour une clé d'AC ou `service_tls` (aucune route ne renvoie une clé) |
| POST | `/api/v1/est/accounts` `{username, password?, expires_at?, description?}` | 201 `{account, password}` (`password` seulement s'il a été généré, montré une fois) ; 409 nom pris ; 422 |
| GET | `/api/v1/est/accounts` · `/api/v1/est/accounts/{username}` | comptes EST, jamais de secret |
| POST | `/api/v1/est/accounts/{username}/disable` · `/enable` · `/password` `{password?}` | compte ; nouveau mot de passe renvoyé seulement s'il est généré |
| POST | `/api/v1/est/accounts/{username}/unlock` | compte débloqué (blocage après échecs, ADR-0021) ; `locked_until` figure dans chaque compte |
| DELETE | `/api/v1/est/accounts/{username}` | 204 |
| POST | `/api/v1/scep/challenges` `{max_uses?, expires_in_hours?, description?}` | 201 `{challenge, details}` (challenge montré une fois ; `max_uses` absent = 1, `null` = réutilisable) |
| GET | `/api/v1/scep/challenges` · `/api/v1/scep/challenges/{id}` | challenges SCEP, jamais de secret |
| POST | `/api/v1/scep/challenges/{id}/disable` · `/enable` · `/unlock` | challenge (`unlock` : blocage après échecs, ADR-0021) |
| DELETE | `/api/v1/scep/challenges/{id}` | 204 |
| GET | `/api/v1/acme/accounts` · `/api/v1/acme/accounts/{id}` | comptes ACME `{id, status, contact, jwk_thumbprint, key_type, orders, tos_agreed_at, created_at, updated_at}` |
| POST | `/api/v1/acme/accounts/{id}/deactivate` | compte désactivé (définitif) ; les comptes indiquent `eab_kid` |
| POST | `/api/v1/acme/eab` `{max_uses?, expires_in_hours?, description?}` | 201 `{kid, hmac_key, details}` (clé base64url montrée une fois ; `max_uses` absent = 1, `null` = réutilisable) |
| GET | `/api/v1/acme/eab` · `/api/v1/acme/eab/{kid}` | clés EAB, jamais la clé HMAC |
| POST | `/api/v1/acme/eab/{kid}/disable` · `/enable` | clé EAB |
| DELETE | `/api/v1/acme/eab/{kid}` | 204 (les comptes ouverts avec elle continuent) |
| GET | `/api/v1/crl` | métadonnées de la CRL de l'AC locale `{authority, crl_number, this_update, next_update, entries, url}` ; 404 sans CRL |
| GET | `/api/v1/certificates/{id}/chain.pem` | certificat puis émetteurs jusqu'à la racine incluse (`application/x-pem-file`) |
| GET | `/api/v1/certificates/{id}.pem` | `application/x-pem-file` |
| GET | `/api/v1/certificates/{id}.crt` | `application/pkix-cert` (DER) |
| GET | `/api/v1/rate-limits` | `{entries: [{category, key, capacity, period_seconds, remaining, retry_after, locked_until}], locked_credentials: [{kind, identifier, failed_attempts, locked_until}]}` : compteurs en mémoire du processus et blocages en base (ADR-0021) |

**Supprimés au lot 5a** (ADR-0010) : `POST /api/v1/certificates` et `POST /api/v1/certificates/{id}/self-sign`
(404/405). Une AC racine se crée par `h42pki authority init`.

Les jetons ne se gèrent pas par l'API : `h42pki token create|list|show|revoke` seulement (ADR-0022).

**TLS et mTLS (ADR-0012, validé par l'expérience `docs/spikes/2026-11-tls-launcher.md`).**
- Le listener HTTPS termine TLS lui-même (TLS 1.2 minimum) avec le certificat `service_tls` de l'AC (ADR-0013).
- **mTLS facultatif** (`CERT_OPTIONAL`) : un client peut se connecter avec ou sans certificat ; un certificat qui ne
  remonte pas à une ancre de confiance (par défaut la chaîne de l'AC locale) fait échouer la poignée de main.
- Le certificat client et sa chaîne vérifiée arrivent dans `scope["extensions"]["tls"]` (extension ASGI standard),
  grâce à un protocole Uvicorn personnalisé. Le code métier les lit par une seule fonction,
  `api/client_cert.client_certificate()` (utilisée par EST), puis les **revérifie**
  (`services/client_auth.py`, B45) : émis directement par une AC locale et non révoqué, ou par une ancre de
  `server.client_trust_anchors`, EKU compatible avec `clientAuth`.
- Uvicorn tourne **sans** en-têtes de proxy (`proxy_headers=False`) : l'adresse du client est celle du pair TCP, ce
  qui empêche un client de se faire passer pour un proxy de confiance avec `X-Forwarded-For`.
- **Adresse du client pour les limites** (`api/client_ip.py`, ADR-0021) : le pair TCP ; si ce pair est dans
  `H42_PKI_TRUSTED_PROXIES`, le premier saut non fiable de `X-Forwarded-For` lu de droite à gauche (même règle de
  confiance que `Client-Cert`). Pour tout autre client, l'en-tête est ignoré. En IPv6, la clé est le `/64`.
- **Reverse-proxy facultatif** : si `H42_PKI_TRUSTED_PROXIES` est renseigné, un certificat client transmis par un
  proxy dans l'en-tête `Client-Cert` (RFC 9440) est accepté depuis ces réseaux seulement ; le proxy doit supprimer
  tout en-tête entrant du même nom. Vide (par défaut) : l'en-tête est ignoré. Un certificat reçu ainsi est vérifié
  par l'application comme celui de TLS (B45, phase 4).
- Ports : 8080 et 8443 dans le conteneur (l'image tourne en non-root), publiés par le moteur de conteneurs (Podman, moteur de référence, ADR-0016), par exemple sur 8080 et 8443 côté hôte en rootless.

## 7. Configuration

> **Décision (ADR-0011)** : un seul fichier de données. Hors de la base, il n'y a que des **variables
> d'environnement lues au démarrage** ; tout le reste de la configuration est **en base**. Le fichier TOML et
> `H42_PKI_CONFIG` envisagés dans la v1 de ce document sont abandonnés. Mis en œuvre en phase 1.1.

### 7.1 Variables d'environnement

Liste fermée (`Settings`, `config.py`). Les changer impose de redémarrer le conteneur. Tout secret accepte une
variante `*_FILE` ou un secret de conteneur, Podman ou Docker (`/run/secrets/h42_pki_<nom>`, dossier modifiable par `H42_PKI_SECRETS_DIR`) :
ces variables-là appartiennent au mécanisme de livraison des secrets, pas à la configuration.

| Variable | Défaut | Obligatoire | Rôle |
|---|---|---|---|
| `H42_PKI_DATABASE_URL` | `sqlite:///data/h42pki.sqlite3` dans l'image ; `sqlite://data/h42pki.sqlite3` (relatif) hors image | non | Base SQLite (seule base de la première release, ADR-0023 : toute autre URL est refusée) |
| `H42_PKI_CA_PASSPHRASE` | — | **oui** (serveur, et commandes qui utilisent une clé) | Chiffrement des clés privées |
| `H42_PKI_SERVER_HOSTNAME` | — | **oui** (serveur) | FQDN du service : CN et premier SAN du certificat HTTPS |
| `H42_PKI_SERVER_ALT_NAMES` | vide | non | Noms supplémentaires du certificat HTTPS (DNS, noms courts admis, et IP), séparés par des virgules |
| `H42_PKI_ENVIRONMENT` | `production` | non | `dev`, `test` ou `production` |
| `H42_PKI_BIND_ADDRESS` | `0.0.0.0` dans l'image ; `127.0.0.1` hors image | non | Adresse IP d'écoute des listeners |
| `H42_PKI_HTTP_ENABLED` / `H42_PKI_HTTP_PORT` | `true` / `8080` | non | Listener HTTP |
| `H42_PKI_HTTPS_ENABLED` / `H42_PKI_HTTPS_PORT` | `true` / `8443` | non | Listener HTTPS |
| `H42_PKI_TRUSTED_PROXIES` | vide | non | Réseaux (CIDR) des reverse-proxys de confiance ; vide = aucun |

Contrôles au démarrage (arrêt avec un message clair) : variables obligatoires présentes ; `H42_PKI_SERVER_HOSTNAME`
est un vrai FQDN (au moins deux étiquettes `a-z0-9-` de 1 à 63 caractères, 253 au total, dernière étiquette non
numérique, ni IP ni joker ; mis en minuscules, point final retiré) ; noms supplémentaires valides et sans joker ;
ports distincts si les deux listeners sont actifs ; CIDR valides. Les deux listeners désactivés sont admis (mode
« à vide », §9). Mise en œuvre : règles de noms et de réseaux dans `core/hostnames.py`, cohérence des ports dans
`Settings` ; `H42_PKI_SERVER_HOSTNAME` et la passphrase ne sont exigés que par `h42pki serve` (code de sortie 2), pas
par les commandes qui n'en ont pas besoin.

### 7.2 Réglages en base

Table `Setting` (§4.2) ; seules les valeurs modifiées y sont écrites, les défauts restent dans le code. Écriture par
la CLI seulement (`h42pki config show|get|set|unset` ; la valeur est lue en
JSON, ou prise comme texte si ce n'est pas du JSON), lecture par `GET /api/v1/config`. Les services relisent la base
à chaque usage (pas de cache) ; le lanceur relit le compteur `SettingsRevision` toutes les 5 secondes pour appliquer
ce qui le concerne. Seule exception à la relecture : `server.max_request_bytes` est lu dans ce cache du lanceur,
pour ne pas interroger la base à chaque requête HTTP (ADR-0021). Chaque réglage déclare son niveau d'application :

- `hot` : immédiat, sans coupure ;
- `listener` : le lanceur redémarre seulement le listener concerné (coupure brève de ce port) ;
- `process` : au prochain redémarrage du conteneur.

| Réglage | Défaut | Niveau | Phase |
|---|---|---|---|
| `tls_service.validity_days` | 47 | hot | 1.1 |
| `tls_service.renew_before_days` | 15 | hot | 1.1 |
| `issuance.disabled_profiles` | `[]` | hot | 1.1 |
| `server.tls_min_version` | `tls1.2` | listener | 1.1 |
| `server.tls_ciphers` | défaut OpenSSL (TLS 1.2 seulement ; validé par OpenSSL à l'écriture) | listener | 1.1 |
| `server.client_trust_anchors` | `[]` : ancres ajoutées à la chaîne de l'AC locale (PEM d'AC) | listener (ajout comme retrait) | 1.1 |
| `server.keep_alive_timeout`, `server.limit_concurrency`, `server.backlog`, `server.max_header_size` | défauts Uvicorn | listener | 1.1 |
| `logging.level` | `info` | hot | 1.1 |
| `logging.format` | `text` | process | 1.1 |
| `keystore.backend` | `software` | process | évolutions futures (PKCS#11) |
| `crl.validity_hours` / `crl.regenerate_before_hours` | 168 (≤ 8784) / 48 (< validité) | hot | 3 |
| `ocsp.response_validity_hours` | 24 (≤ 168), jamais au-delà du `next_update` de la CRL | hot | 3 |
| `est.enabled` / `est.default_profile` / `est.retry_after_seconds` | `false` (404 partout) / `""` (label requis) / 60 | hot | 4 |
| `scep.enabled` / `scep.default_profile` / `scep.allow_legacy_crypto` | `false` (404 partout) / `""` (label requis) / `false` (3DES et SHA-1 refusés) | hot | 5 |
| `scep.ra_validity_days` / `scep.ra_renew_before_days` | 365 (2 à 825) / 30 (< validité) | hot | 5 |
| `acme.enabled` / `acme.default_profile` / `acme.base_url` / `acme.terms_of_service_url` | `false` (404 partout) / `tls_server` / `""` (= `https://H42_PKI_SERVER_HOSTNAME:H42_PKI_HTTPS_PORT`) / `""` | hot | 6 |
| `acme.insecure_skip_validation` / `acme.manual_approval` | `false` (mode lab, **refusé en production**) / `false` (toute commande attend une décision) | hot | 6 |
| `acme.retry_after_seconds` / `acme.nonce_lifetime_minutes` / `acme.authorization_lifetime_hours` / `acme.order_lifetime_hours` | 60 / 60 / 168 / 168 | hot | 6 |
| `acme.dns_resolvers` | `[]` (résolveurs du système ; `IP[:port]`) | hot | 6 |
| `acme.require_eab` / `acme.ari_retry_after_hours` | `false` (un nouveau compte exige une EAB ; les comptes existants continuent) / 6 | hot | 6b |
| `server.max_request_bytes` / `server.auth_failures_per_minute` | 131072 (1 Kio à 16 Mio ; `413` au-delà) / 10 (par adresse ; `429` au-delà) | hot | 7a |
| `est.auth_attempts_per_minute` / `est.lockout_threshold` / `est.lockout_minutes` | 30 (par adresse) / 5 / 15 | hot | 7a |
| `scep.pki_operations_per_minute` / `scep.challenge_lockout_threshold` / `scep.challenge_lockout_minutes` | 60 (par adresse) / 5 / 15 | hot | 7a |
| `acme.new_accounts_per_hour` / `acme.new_orders_per_hour` / `acme.max_pending_authorizations` / `acme.failed_validations_per_hour` / `acme.max_concurrent_validations` | 20 (par adresse) / 100 (par compte) / 100 (par compte, en base) / 30 (par compte) / 10 (global, attente) | hot | 7a |
| `acme.validation_allowed_networks` / `acme.validation_denied_networks` | `[]` (tout) / `[]` ; CIDR validés à l'écriture | hot | 7a |
| `acme.http01_connect_timeout_seconds` / `acme.http01_timeout_seconds` / `acme.dns01_timeout_seconds` | 5 / 10 / 10 | hot | 7a |
| `ocsp.nonce_requests_per_minute` | 60 (par adresse ; au-delà, réponse du cache sans nonce) | hot | 7a |
| `backup.enabled` / `backup.interval_hours` / `backup.keep` / `backup.pre_migration_keep` | `true` / 24 (1 à 720) / 7 (1 à 365) / 5 (1 à 100) : sauvegardes automatiques et rotation (ADR-0023) | hot | 7b |
| `issuance.pending_expiry_days` | 30 (1 à 3650) : une demande sans décision devient `expired` | hot | 7b |
| `acme.order_retention_days` | 30 (1 à 3650) : commandes sans certificat supprimées N jours après leur expiration | hot | 7b |
| `enrollment.credential_retention_days` | 90 (1 à 3650) : challenges SCEP et EAB expirés, épuisés ou désactivés supprimés | hot | 7b |
| `audit.retention_days` | `null` (illimité ; sinon 1 à 36500 jours) | hot | 7b |
| `issuance.min_validity_hours` | 24 (1 à 8760) : sous ce temps restant sur le certificat de l'AC, plus aucune émission (503) ; au-dessus, un certificat se termine au plus tard avec l'AC (`validity_truncated`) | hot | 7c |
| `authority.expiry_warning_days` | 180 (1 à 3650) : avertissement dans `/health`, `healthcheck`, `authority status` et les journaux ; le statut reste `ok` jusqu'à l'expiration | hot | 7c |

Les ancres des certificats clients EST sont celles de `server.client_trust_anchors` (plus les AC locales) : il n'y a
pas de réglage `est.client_trust_anchors`.

Les réglages `listener` HTTPS (`tls_*`, `client_trust_anchors`) ne redémarrent que le listener HTTPS ; les limites
Uvicorn (`keep_alive_timeout`, `limit_concurrency`, `backlog`, `max_header_size`) redémarrent les deux. Le nouveau
contexte TLS est construit **avant** l'arrêt de l'ancien listener : s'il échoue, l'ancien reste en service.

`Authority.public_base_url` n'est pas un réglage : il appartient à l'AC et se modifie par
`h42pki authority update`. `crl_enabled` et `ocsp_enabled` non plus : ils sont choisis par `authority init` et ne
changent plus (ADR-0017) ; il n'y a donc ni CRL delta, ni réglage `ocsp.enabled` / `ocsp.responder`.

## 8. Sécurité

### 8.1 Clés privées

- **Interface implémentée** (`keystore/base.py`, lot 4) : protocole `KeyStore` avec `async generate(algorithm) ->
  StoredKey` (`encrypted_key`, `public_key_der`) et `async load(encrypted_key)` qui renvoie l'objet clé `cryptography`.
  Obtenue par `keystore.get_keystore(settings)` et passée explicitement aux services (dépendance FastAPI, pas de
  singleton). Le nom `KeyStore` évite la confusion avec l'enum `KeyBackend` (`software|pkcs11`) de `PrivateKey`.
- **Phase 5** (SCEP, ADR-0019) : `decrypt(stored, ciphertext)` (RSA PKCS#1 v1.5) et `sign(stored,
  data, algorithm)` (RSA PKCS#1 v1.5), utilisés avec la seule clé du RA, toute erreur ramenée à `KeyOperationFailed` sans
  détail ; `seal(data)` / `open(sealed)` (AES-256-GCM, clé dérivée de la passphrase par scrypt, sel et nonce par
  message, préfixe `h42seal1`) pour les données à relire (CSR SCEP).
- **À venir** (ADR-0004, évolutions futures) : `generate(algorithm, purpose)`, signature des certificats et CRL par
  `sign(key_ref, …)`, `public_key(key_ref)`. `load()` n'aura pas d'équivalent PKCS#11.
- **Backend logiciel (v1)** : `SoftwareKeyStore`, PKCS#8 DER chiffré (`BestAvailableEncryption`) avec la passphrase
  du conteneur, stocké en base ; génération, chiffrement et déchiffrement dans des threads (`asyncio.to_thread`).
  La passphrase ne réside qu'en mémoire, n'apparaît ni dans les `repr` ni dans les messages d'erreur.
- **Backend PKCS#11 (évolutions futures)** : OpenSC et `PyKCS11` iront dans une variante `-pkcs11` de l'image (§9) et dans l'extra `pkcs11` du paquet. **Risque identifié** : `cryptography`
  n'accepte pas d'objet clé externe pour `CertificateBuilder.sign()` / `CertificateRevocationListBuilder.sign()` /
  `OCSPResponseBuilder.sign()`. Il faudra soit construire le TBS avec `asn1crypto`/`pyasn1` et y injecter la signature
  produite par le jeton, soit utiliser une bibliothèque tierce. **Spike obligatoire avant ce backend**
  (cf. ADR-0004). C'est la raison pour laquelle toute signature passe par `keystore` dès la v1.

### 8.2 Clés de service

Pour limiter l'usage de la clé de l'AC :

- **OCSP** : **pas de répondeur délégué** (ADR-0017). Les réponses sont signées par la clé de l'AC ; pour limiter
  son usage, les réponses sans nonce sont mises en cache (mi-validité, statut inchangé). Une requête avec nonce
  provoque une signature, dans la limite de `ocsp.nonce_requests_per_minute` par adresse ; au-delà, le nonce est
  ignoré et la réponse vient du cache (ADR-0021, B54 fermé). Avec PKCS#11 (évolutions futures), un répondeur délégué pourra revenir (ADR-0004).
- **Clés `serverkeygen`** (EST, ADR-0018) : générées par le keystore à l'émission, remises une fois au client,
  copie chiffrée conservée et supprimable (`DELETE /api/v1/certificates/{id}/private-key`), jamais relue.
  `KeyStore.export_for_enrollment` est le seul export en clair du keystore. Risque : la base et la passphrase donnent
  aussi ces clés tant qu'elles ne sont pas supprimées.
- **Certificat RA SCEP** (ADR-0019) : clé RSA 3072 dédiée (`purpose = scep_ra`, le chiffrement CMS exige RSA +
  `keyEncipherment`), profil interne `scep_ra`, émis par la tâche `scep_ra` quand SCEP est actif, 365 jours,
  renouvelé 30 jours avant la fin ; les anciens RA non expirés déchiffrent encore, les RA expirés sont purgés. **La
  clé de l'AC ne déchiffre ni ne signe jamais rien pour SCEP** : un déchiffrement RSA PKCS#1 v1.5 offert à des
  requêtes anonymes est un oracle de padding potentiel (Bleichenbacher, Marvin).
- **Certificat du serveur HTTPS** : clé dédiée (`purpose = tls`), certificat `service_tls` de 47 jours
  renouvelé automatiquement (ADR-0013) ; les clés et certificats remplacés et expirés sont purgés chaque jour (B44).
  La clé de l'AC n'est jamais utilisée pour TLS.

### 8.3 Renouvellement de l'AC

En v1, le seul renouvellement prévu est le **rollover avec nouvelle clé**, qui crée une **nouvelle `Authority`**
(nouvelle clé, nouveau certificat, **nouveau nom**, par exemple `home42-root-2036`) :
- deux contraintes l'imposent : une clé = une AC (B31) et le certificat d'une AC est l'inverse de
  `Certificate.authority`, sans clé étrangère depuis `Authority` (B27, §4.2) ;
- l'ancienne AC passe `rolling_over` puis `retired`. Elle reste publiée (`/ca/{ancien-nom}.crt`) et continuera à
  publier sa CRL et à répondre en OCSP (phase 3) pour ses certificats jusqu'à expiration du dernier ;
- les URL incluent le nom de l'AC (`/ca/{name}.crt`, `/crl/{name}.crl`), précisément pour que plusieurs générations
  coexistent.

Le renouvellement d'un certificat d'AC **avec la même clé** n'est pas prévu en v1.
Règle : une AC n'émet pas de certificat dont `not_after` dépasse le sien (la validité demandée est ramenée).

### 8.4 Authentification

| Canal | Mécanisme |
|---|---|
| API admin | jetons Bearer `h42adm_…` (SHA-256 en base, montrés une fois, expiration facultative, révocables), rôle `read` / `operator` / `admin` (cumulatifs), créés par la CLI seulement (ADR-0022) ; échecs limités par adresse (ADR-0021). HTTPS seulement (ADR-0012). Configuration en écriture par la CLI seulement (ADR-0011). La CLI n'est pas authentifiée : elle suppose l'accès au conteneur |
| Fédération | invitation à usage unique créée sur la mère, sans secret long terme ; la fille vérifie la mère par la chaîne de la hiérarchie et par l'empreinte épinglée ; pas de mTLS entre conteneurs en v1 (ADR-0003) |
| EST | **désactivé par défaut** (`est.enabled`) ; certificat client lu dans la connexion TLS (mTLS facultatif, ADR-0012) ou via un proxy de confiance (`Client-Cert`), revérifié par l'application (B45) ; sinon HTTP Basic sur un compte `EnrollmentCredential` (scrypt, sans restriction de profil) ; réenrôlement par certificat seulement (ADR-0018) |
| SCEP | **désactivé par défaut** (`scep.enabled`) ; challenge généré par le serveur (`<ID>-<SECRET>`, SHA-256, à usage limité ou réutilisable, expiration facultative, tout profil) dans le `challengePassword` du CSR ; renouvellement (`RenewalReq`, ou `PKCSReq` sans challenge) signé par un certificat valide de l'AC, même sujet (ADR-0019) |
| ACME | **désactivé par défaut** (`acme.enabled`) ; JWS de compte (RS256, ES256, ES384, EdDSA), nonces à usage unique ; comptes ouverts à tous, ou EAB obligatoire pour un nouveau compte (`acme.require_eab`, clés HMAC générées, scellées, à usage limité ou réutilisables) ; `keyChange` ; émission sur preuve http-01 ou dns-01, **sans restriction de domaines** (risque accepté, ADR-0020) ; mode lab sans validation refusé en production |

## 9. Déploiement

État en place depuis la phase 1.1, **validé le 2026-11-25 sur Debian 13 avec Podman 5.4.2 rootless** et
podman-compose 1.3.0 (`deploy/smoke-test.sh`, `deploy/bootstrap.sh`). **Podman est le moteur de référence**,
Docker reste compatible (ADR-0016).

- **Image** : `python:3.13-slim` (ADR-0014), installation via `uv`, utilisateur non-root, un seul volume `/data`
  (la base, qui contient aussi la configuration). OpenSC/pcscd seulement dans une variante `-pkcs11` de l'image
  (évolutions futures).
- **Publication** (ADR-0024) : `ghcr.io/gilles67/h42-pki`, amd64 et arm64, tags `X.Y.Z`, `X.Y`, `X` et `latest`,
  labels OCI ; publiée par le workflow de release sur un tag `vX.Y.Z` posé à la main (`docs/release.md`), après
  tous les scénarios, `pip-audit` et Trivy.
- **Lecture seule** : le système de fichiers racine est monté en lecture seule (`--read-only --tmpfs /tmp`,
  `read_only: true` dans `compose.yaml`). Seuls `/data` (base, sauvegardes, verrou) et un tmpfs `/tmp` (battement,
  fichiers transitoires de la clé TLS) sont écrits ; le bytecode est compilé à la construction. Tous les scénarios
  de `deploy/` tournent ainsi.
- **Processus** : `h42pki serve`, le lanceur maison (ADR-0012), un seul processus. Il démarre le listener HTTP,
  puis le listener HTTPS dès que l'AC a son certificat `service_tls`, et les tâches planifiées. Granian n'est plus
  utilisé.
- **Ports** : 8080 (HTTP) et 8443 (HTTPS) dans le conteneur, publiés par exemple par
  `-p 127.0.0.1:8080:8080 -p 127.0.0.1:8443:8443`. Chacun peut être désactivé. En rootless, les ports hôte < 1024
  demandent d'abaisser `net.ipv4.ip_unprivileged_port_start` (ou un redirecteur devant).
- **Exposition** : depuis le lot 7a, l'API d'administration exige un jeton (ADR-0022) et les points d'entrée
  publics sont limités (ADR-0021). Le service **peut donc être exposé** au-delà de `127.0.0.1`. On recommande
  toujours un réseau interne, HTTPS de bout en bout, et des jetons au rôle le plus petit utile, avec une expiration.
  Le premier jeton se crée dans le conteneur : `podman exec pki-int h42pki token create --name admin --role admin`.
- **Moteur** : Podman rootless (ADR-0016). Image construite avec `podman build --format docker` (sinon `HEALTHCHECK`
  est perdu), `loginctl enable-linger` pour l'utilisateur qui fait tourner les conteneurs. Déploiement durable :
  unités systemd Quadlet, dans les évolutions futures.
- **Mode « à vide »** : avec HTTP et HTTPS désactivés, le conteneur ne sert rien sur le réseau ; les tâches
  continuent et la CLI s'utilise par `podman exec`. Utile pour une racine hors ligne, **créée sans `--crl` ni
  `--ocsp`** : une AC avec révocation refuse ce mode (`h42pki serve` sort avec le code 2, ADR-0017).
- **Santé** : `HEALTHCHECK` de l'image (format docker) par `h42pki healthcheck` (indépendant des ports : la base répond et le battement
  du lanceur a moins de 60 s) ; `GET /health` sur chaque listener actif pour la supervision et la future interface
  web. Depuis le lot 7c, l'expiration du certificat de l'AC (`authority_expiry`) y est signalée : avertissement
  sous `authority.expiry_warning_days` sans dégrader le statut, statut `degraded` une fois le certificat expiré
  (runbook §12). Le battement est un petit fichier du dossier temporaire (`h42pki-<empreinte de l'URL de la base>.heartbeat`),
  écrit toutes les 10 s et supprimé à l'arrêt : pas d'écriture en base toutes les 10 s, et `podman exec … h42pki
  healthcheck` retrouve le même fichier parce qu'il lit les mêmes variables.
- **Arrêt** : SIGTERM / SIGINT arrêtent proprement les deux listeners (chaque connexion ouverte a 5 s pour se
  terminer) et les tâches.
- **Développement** : `h42pki serve --reload` relance tout le processus lanceur (`watchfiles.run_process`) à chaque
  modification du paquet.
- **Exemple** :
  ```bash
  podman secret create h42_pki_ca_passphrase ./passphrase.txt
  podman run -d --name pki-int --read-only --tmpfs /tmp --secret h42_pki_ca_passphrase \
    -e H42_PKI_SERVER_HOSTNAME=pki-int.home42.lan \
    -e H42_PKI_SERVER_ALT_NAMES=pki-int \
    -v pki-int-data:/data -p 127.0.0.1:8080:8080 -p 127.0.0.1:8443:8443 ghcr.io/gilles67/h42-pki
  ```
- **`deploy/compose.yaml`** (phase 2, avec `bootstrap.sh`, `podman-compose` par défaut) : racine + intermédiaire + émettrice, chacune avec le nom de son service
  dans `H42_PKI_SERVER_ALT_NAMES` pour que les conteneurs se joignent en HTTPS. Plus de reverse-proxy obligatoire ;
  un exemple avec proxy (`H42_PKI_TRUSTED_PROXIES`) pourra être fourni.
- **Données** (ADR-0023, procédures dans [`docs/runbook.md`](runbook.md)) :
  - une AC = la base SQLite **et** la passphrase, gardées séparément ; la perte de la passphrase rend les clés
    irrécupérables ;
  - **verrou** : `h42pki serve` tient un `flock` exclusif sur `/data/h42pki.lock` ; `restore`, `passphrase change`
    et `db upgrade` l'exigent et se lancent donc serveur arrêté, dans un conteneur ponctuel sur le même volume
    (`podman run --rm -v VOLUME:/data …`) ;
  - **sauvegardes** dans `/data/backups` : `h42pki backup` pendant que le serveur tourne, une automatique par jour
    (7 gardées), une `pre-migration` avant toute migration au démarrage, `pre-restore` et `pre-passphrase` avant
    les opérations correspondantes ; jamais la passphrase dedans ;
  - **mise à jour** : la nouvelle image migre la base au démarrage après une sauvegarde ; retour arrière par
    `h42pki restore` de cette sauvegarde avec l'ancienne image ;
  - **nettoyage** quotidien (tâche `cleanup`) : demandes `expired`, nonces, commandes ACME sans certificat,
    challenges et EAB usés ; audit illimité par défaut.

## 10. Choix techniques

| Besoin | Choix | Remarque |
|---|---|---|
| X.509, CSR, CRL, OCSP | `cryptography` ≥ 48 | `x509.ocsp` couvre requêtes et réponses |
| PKCS#7 certs-only (EST, SCEP GetCACert) | `cryptography.hazmat.primitives.serialization.pkcs7` | `serialize_certificates` |
| CMS SignedData/EnvelopedData (SCEP) | `asn1crypto` pour la structure + `cryptography` pour la crypto | Vérifié en phase 5 : `PKCS7SignatureBuilder` de `cryptography` 48 ne pose pas d'attributs authentifiés arbitraires et `pkcs7_decrypt_der` exige l'objet clé (pas de keystore) : `core/cms.py` utilise `asn1crypto` pour la structure |
| JWS/JWK (ACME) | implémentation minimale sur `cryptography` (`core/acme/jws.py`) | ADR-0020 : `josepy` sans EdDSA, `joserfc` refuse EdDSA par défaut ; vecteurs RFC 7638 / 7515 / 8037 |
| Validation ACME | `httpx` (http-01), `dnspython` (dns-01, dépendance directe depuis la phase 6) | pas de tls-alpn-01 |
| Config | `pydantic-settings` pour les variables d'environnement ; table `Setting` validée par Pydantic pour le reste | ADR-0011 |
| Hachage de secrets | `argon2-cffi` (ou `hashlib.scrypt`) | |
| CLI | Typer | existant |
| Serveur HTTP/HTTPS | Uvicorn (version épinglée) + lanceur maison, protocole `h11` | ADR-0012 : Granian écarté (pas de certificat client transmis, pas de mTLS facultatif) |
| Python | 3.13 (CI 3.13 et 3.14) | ADR-0014 : chaîne vérifiée du certificat client |
| Tests | pytest, pytest-asyncio, httpx, time-machine, pytest-cov | voir `docs/testing.md` |
| Qualité | ruff, mypy | |
