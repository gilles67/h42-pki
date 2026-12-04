# Changelog

Toutes les évolutions notables de h42-pki. Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) ;
versions : [Semantic Versioning](https://semver.org/lang/fr/) (ADR-0024). Ce que promet la 1.x :
`docs/api-stability.md`.

## [1.0.0] - non publiée

Première version publiée : une autorité de certification par conteneur, des conteneurs identiques reliés en
hiérarchie. Cette section résume le projet par grandes fonctions.

### Ajouté

#### Autorité de certification et hiérarchie
- Une AC par conteneur : racine créée par `h42pki authority init` (seul certificat auto-signé, ADR-0010), clés RSA
  2048 à 4096, EC P-256 et P-384, Ed25519.
- Fédération entre conteneurs (ADR-0003, ADR-0015) :
  - une AC fille s'inscrit auprès de sa mère avec une invitation à usage unique, en épinglant l'empreinte de la
    mère ;
  - l'approbation est automatique ou manuelle, au choix de l'invitation ;
  - `pathLen` et durée sont imposés par la mère ;
  - une clé ne sert qu'à une seule AC.
- Chaque AC s'émet le certificat de son propre serveur HTTPS (profil interne `service_tls`, 47 jours, renouvelé seul,
  ADR-0013).
- Profils intégrés en lecture seule (`tls_server`, `tls_client`, `device`, `ocsp_signer`, `sub_ca`…), désactivables
  par AC (ADR-0009). `tls_server` dure 47 jours au plus par défaut, 100 au maximum (SC-081v3).
- Un chemin d'émission unique, quel que soit le canal. Le profil décide des extensions ; le CSR ne fournit que la
  clé, le sujet et les SAN. Les noms DNS sont écrits en minuscules. La fin d'un certificat est ramenée à celle du
  certificat de l'AC, ce que signale `validity_truncated`, et l'émission s'arrête sous
  `issuance.min_validity_hours`.
- Demandes en attente d'approbation : approbation et rejet par l'API ou la CLI, expiration après
  `issuance.pending_expiry_days`.
- Alerte d'expiration du certificat de l'AC (`authority.expiry_warning_days`, 180 jours) dans `/health`,
  `h42pki healthcheck`, `h42pki authority status` et les journaux.

#### Révocation
- CRL complète et OCSP (RFC 6960, RFC 5019, nonce RFC 8954) au choix de chaque AC, à sa création (ADR-0017). L'OCSP
  est signé par la clé de l'AC, avec un cache.
- Une AC fille contrôle chaque jour son statut auprès de l'OCSP de sa mère ; révoquée, elle n'émet plus rien.

#### Protocoles d'enrôlement (désactivés par défaut, ADR-0018)
- **EST** (RFC 7030) : `cacerts`, `simpleenroll`, `simplereenroll` par certificat client, `csrattrs`,
  `serverkeygen` ; comptes HTTP Basic (scrypt).
- **SCEP** (RFC 8894) : RA dédié (la clé de l'AC n'est jamais exposée), challenges générés, `PENDING` et `CertPoll`,
  renouvellement, `GetCert`, `GetCRL` (ADR-0019).
- **ACME** (RFC 8555) : http-01, dns-01 et jokers, adresses IP (RFC 8738), `keyChange`, External Account Binding,
  renewal information et `replaces` (RFC 9773), un répertoire par profil (ADR-0020).

#### API, CLI et exploitation
- API d'administration `/api/v1` (JSON snake_case, erreurs `application/problem+json`). Jetons Bearer avec rôles
  cumulatifs `read`, `operator` et `admin`, créés par la CLI (ADR-0022).
- CLI `h42pki` : AC, demandes, certificats, CRL, fédération, protocoles, jetons, réglages, base, sauvegardes.
- HTTP et HTTPS servis par le conteneur lui-même, mTLS facultatif, reverse-proxy facultatif (ADR-0012).
- Configuration en base, modifiable à chaud. Hors de la base, une liste fermée de variables d'environnement
  (ADR-0011).
- `GET /health` et `h42pki healthcheck` (`HEALTHCHECK` de l'image).

#### Données
- Base SQLite unique, avec migrations appliquées au démarrage après une sauvegarde automatique ; une base plus
  récente que le code est refusée (ADR-0023).
- Sauvegardes à la demande et quotidiennes (`h42pki backup`), restauration vérifiée (`h42pki restore`), changement
  de passphrase en une transaction (`h42pki passphrase change`). Ces commandes exigent le serveur arrêté (verrou).
- Rétention et nettoyage quotidiens ; l'audit est conservé sans limite par défaut.
- Runbook d'exploitation : `docs/runbook.md`.

#### Sécurité
- Clés privées chiffrées par la passphrase (PKCS#8). Secrets générés stockés en SHA-256, mots de passe en scrypt,
  secrets à relire scellés. Aucun secret dans les journaux ni dans l'audit.
- Limitation de débit et blocages temporaires (EST, SCEP, ACME, OCSP, échecs d'authentification), taille des
  requêtes bornée, validations ACME sortantes encadrées par une politique réseau (ADR-0021).
- Audit de toute émission, révocation, décision et modification de configuration.

#### Image et publication
- Image `ghcr.io/gilles67/h42-pki` pour amd64 et arm64 : non-root, système de fichiers racine en lecture seule
  (`/data` et un tmpfs `/tmp`), labels OCI (ADR-0024).
- Chaque push : `make check`, `pip-audit` et Trivy en CI. Chaque tag : en plus, tous les scénarios Podman de
  bout en bout, publication et release.

### Corrigé (lot 7c, avant publication)
- Une seule AC par clé, y compris pour une AC fille (B49).
- Noms DNS des SAN en minuscules (B59).
- Une seule commande ACME active par certificat remplacé, garantie par la base (B61).
- Après le rétablissement d'une limite de débit, un compteur épuisé n'attend plus un jeton au nouveau débit (B64).
- Noms de fichiers de sauvegarde trop longs pour l'audit (B69).
- Identifiants de clé EAB qui commençaient par « - » (B70).

[1.0.0]: https://github.com/gilles67/h42-pki/releases/tag/v1.0.0
