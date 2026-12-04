# ACME — Automatic Certificate Management Environment

Références : RFC 8555 (ACME), RFC 8738 (identifiants IP), RFC 9773 (ARI), RFC 7638 (empreinte JWK), RFC 7515
(JWS), RFC 8037 (EdDSA). Cible : certbot, lego, acme.sh, Traefik, Caddy, cert-manager.
Décisions : ADR-0020 (et ADR-0018 pour « désactivé par défaut »). En place depuis la phase 6 (lots 6a et 6b).

## 1. Activation, ressources et URL

```bash
h42pki config set acme.enabled true                 # à chaud ; 404 partout tant que c'est faux
h42pki config set acme.base_url https://pki.example.test     # facultatif (défaut : hostname:port HTTPS)
```

HTTPS seulement. Un répertoire par profil ; `/acme/directory` = `acme.default_profile` (`tls_server`).

| Ressource | Méthode | Chemin |
|---|---|---|
| directory | GET | `/acme/directory`, `/acme/{profil}/directory` |
| newNonce | HEAD (200) / GET (204) | `/acme/new-nonce` |
| newAccount | POST (`jwk`) | `/acme/new-account` |
| account | POST (`kid`) : lecture, `contact`, `status: deactivated` | `/acme/acct/{id}` |
| orders | POST-as-GET | `/acme/acct/{id}/orders` |
| newOrder | POST | `/acme/new-order`, `/acme/{profil}/new-order` |
| order | POST-as-GET | `/acme/order/{id}` |
| authorization | POST-as-GET / POST `status: deactivated` | `/acme/authz/{id}` |
| challenge | POST `{}` (validation) / POST-as-GET | `/acme/chall/{id}` |
| finalize | POST `{csr}` | `/acme/order/{id}/finalize` |
| certificate | POST-as-GET | `/acme/cert/{id}` → `application/pem-certificate-chain` |
| revokeCert | POST (`kid` ou `jwk` du certificat) | `/acme/revoke-cert` |
| keyChange | POST (`kid` de l'ancienne clé, JWS interne de la nouvelle) | `/acme/key-change` |
| renewalInfo (ARI) | GET, sans JWS | `/acme/renewal-info/{certID}` |

`directory.meta` : `externalAccountRequired` (= `acme.require_eab`), `profile` (profil du répertoire), `termsOfService` si
`acme.terms_of_service_url`. Toutes les URL absolues viennent de `acme.base_url`, jamais de l'en-tête `Host`.
Profil inconnu, interne ou désactivé → `404`.

## 2. Couche JWS (`core/acme/jws.py`, `services/acme/auth.py`)

Toute requête POST est un JWS *flattened JSON* (`application/jose+json`, sinon `415 malformed`). Vérifications, dans
cet ordre :

1. Structure : exactement `protected`, `payload`, `signature`, base64url strict sans remplissage.
2. En-tête protégé : `alg` ∈ {`RS256`, `ES256`, `ES384`, `EdDSA`} (sinon `badSignatureAlgorithm`) ; exactement un de
   `jwk` (seulement `newAccount` et `revokeCert`) ou `kid` (URL d'un compte `valid`) ; `url`, `nonce` ; pas de `crit`.
3. `url` == URL exacte de la requête (sinon `unauthorized`).
4. Nonce : existe et n'a pas expiré → **supprimé** (usage unique) ; sinon `badNonce` (la réponse porte un nouveau
   nonce, le client réessaie).
5. Clé : RSA ≥ 2048, EC P-256 / P-384, Ed25519 (`badPublicKey` sinon) ; signature (`malformed` si fausse).
6. Payload : `""` pour POST-as-GET, sinon objet JSON validé (champs inconnus ignorés, valeurs jamais recopiées dans
   l'erreur).

Chaque réponse porte `Replay-Nonce`, `Link: <…/directory>;rel="index"`, `Cache-Control: no-store`. Erreurs
`application/problem+json`, `type = urn:ietf:params:acme:error:<code>` : `accountDoesNotExist`, `alreadyRevoked`,
`badCSR`, `badNonce`, `badPublicKey`, `badRevocationReason`, `badSignatureAlgorithm` (avec `algorithms`),
`connection`, `dns`, `incorrectResponse`, `invalidContact`, `malformed`, `orderNotReady` (403),
`rejectedIdentifier`, `serverInternal`, `unauthorized` (403, ou 404 pour la ressource d'un autre compte),
`unsupportedContact`, `unsupportedIdentifier`.

Pas de bibliothèque JWS : implémentation sur `cryptography` (ADR-0020).

## 3. Machine à états (`core/acme/states.py`)

```mermaid
stateDiagram-v2
    state Order {
        [*] --> pending
        pending --> ready: toutes les authz valid
        pending --> invalid: une authz invalid / expiration
        ready --> processing: finalize
        processing --> valid: certificat émis
        processing --> invalid: demande rejetée, en échec ou expirée (ADR-0023)
    }
```

Authorization : `pending → valid` (un défi valide) `| invalid` (un défi échoué) `| expired | deactivated`.
Challenge : `pending → processing → valid | invalid`. Les statuts sont recalculés à chaque lecture ; après
`finalize`, la commande suit sa demande (`CertificateRequest`).

## 4. Défis (`services/acme/validation.py`)

`keyAuthorization = token + "." + base64url(empreinte_SHA256_RFC7638(jwk_compte))`.

| Type | Vérification | Identifiants |
|---|---|---|
| `http-01` | `GET http://{id}/.well-known/acme-challenge/{token}` (port 80, `[v6]`), corps == `keyAuthorization` (espaces de fin tolérés) ; ≤ 10 redirections vers 80/443 ; connexion `acme.http01_connect_timeout_seconds` (5 s) par saut, total `acme.http01_timeout_seconds` (10 s) ; 8 Kio ; politique réseau ci-dessous | noms DNS, adresses IP |
| `dns-01` | TXT `_acme-challenge.{nom}` contient `base64url(SHA256(keyAuthorization))`, résolveurs `acme.dns_resolvers`, délai `acme.dns01_timeout_seconds` (10 s) | noms DNS, jokers (seul défi) |

Pas de tls-alpn-01. Un joker `*.x` → autorisation sur `x` avec `wildcard: true`. Une adresse IP est refusée
(`rejectedIdentifier`) si le profil n'admet pas les SAN `ip` (`tls_server` les admet).

- Validation en **tâche de fond** après le POST `{}` sur le défi (`Retry-After: 2`) : 3 essais (immédiat, +5 s,
  +15 s), réservés par mise à jour conditionnelle (`attempts`, bail de 60 s dans `next_attempt_at`) ; la tâche `acme`
  du lanceur reprend toutes les 30 s (et au démarrage) les défis `processing` dont l'essai est dû.
- **Mode lab** `acme.insecure_skip_validation` : aucun contrôle, défi `valid` et `lab_validated` ; refusé en
  production à l'écriture et au démarrage ; avertissement (journal, `/health`) et mention dans l'audit de l'émission.
- Aucune restriction de domaines : risque accepté (ADR-0020).

### Politique réseau des validations sortantes (ADR-0021)
- **Tout est permis par défaut**, sauf ce qui est **toujours refusé** : boucle locale, adresses non spécifiées
  (`0.0.0.0/8`, `::`), link-local (`169.254.0.0/16`, `fe80::/10`), multicast, diffusion, et **les adresses du
  serveur lui-même** (lues dans `/proc/net/fib_trie` et `/proc/net/if_inet6`, plus `getaddrinfo(gethostname())`,
  cache de 5 minutes). Une IPv4 mappée est jugée comme l'IPv4 qu'elle porte.
- Réglages `hot` : `acme.validation_allowed_networks` (vide = tout) et `acme.validation_denied_networks`, en CIDR
  validés à l'écriture (`h42pki config set acme.validation_denied_networks '["10.89.0.0/24"]'`).
- **Pas de DNS rebinding** : à chaque saut, le nom est résolu une fois, les adresses refusées sont écartées, et la
  connexion se fait à l'**adresse contrôlée** (IP littérale dans l'URL ; `Host` et SNI gardent le nom). Si la
  première adresse ne répond pas, la suivante est essayée.
- **Un refus est définitif** : défi `invalid` à la première tentative, sans nouvel essai ; `rejectedIdentifier` pour
  un identifiant IP refusé, `connection` pour un nom qui ne résout que vers des adresses refusées ou une redirection
  vers une adresse refusée. Le message ne cite jamais l'adresse interne. Un nom qui ne se résout pas donne `dns`.
- Le **mode lab** ne fait aucune requête sortante : la politique ne le concerne pas, aucun réglage à ajuster.
- La politique ne s'applique pas aux résolveurs de dns-01, choisis par l'exploitant.

### Limites (ADR-0021, B60 fermé)
Toutes en réglages `hot` ; au-delà, `429` `urn:ietf:params:acme:error:rateLimited` avec `Retry-After` :

| Réglage | Défaut | Clé | Contrôle |
|---|---|---|---|
| `acme.new_accounts_per_hour` | 20 | adresse | à la **création** d'un compte seulement (retrouver un compte existant ne compte pas) |
| `acme.new_orders_per_hour` | 100 | compte | `newOrder` |
| `acme.max_pending_authorizations` | 100 | compte | `newOrder` : autorisations `pending` non expirées comptées en base, nouvelles comprises ; `Retry-After` 300 s |
| `acme.failed_validations_per_hour` | 30 | compte | `newOrder` refusé tant que le compteur des défis devenus `invalid` est épuisé |
| `acme.max_concurrent_validations` | 10 | global | au-delà, les validations **attendent** (le défi reste `processing`), rien n'est refusé |

Un dépassement est audité une fois par période et par clé (`ratelimit.exceeded`). Les compteurs sont en mémoire
(perdus au redémarrage) et visibles par `GET /api/v1/rate-limits`. Un client ACME bien écrit (lego, certbot)
attend le `Retry-After` puis réessaie.

## 5. Finalisation, certificat, révocation

- CSR (`base64url` DER) : signature valide, clé ≠ clé du compte, ensemble des SAN **strictement égal** aux
  identifiants, sujet vide ou CN parmi eux, sinon `badCSR` (la commande reste `ready`).
- Émission via `IssuanceService.submit(channel="acme", force_manual=acme.manual_approval)`, demandeur
  `acme:<id du compte>` ; le profil fixe EKU et validité (`tls_server` : 47 jours, 100 au plus). `notBefore` /
  `notAfter` de `newOrder` : refusés (`malformed`).
- Fin de l'AC (lot 7c) : le certificat se termine au plus tard avec celui de l'AC émettrice (ARI calcule sa fenêtre
  sur cette durée réelle). Sous `issuance.min_validity_hours` restantes sur le certificat de l'AC, `finalize` met la
  commande `invalid` et répond `serverInternal` (503) : la RFC 8555 n'a pas de type `rejectedOrder`.
- `replaces` : une seule commande non `invalid` par certificat remplacé, garanti par la base (colonne unique
  `AcmeOrder.replacing`, B61) ; la seconde reçoit `alreadyReplaced`.
- Approbation (profil manuel ou `acme.manual_approval`) : commande `processing` + `Retry-After`
  (`acme.retry_after_seconds`, 60) ; `h42pki request approve` → `valid` ; `reject` → `invalid` avec le motif.
- Téléchargement : `application/pem-certificate-chain`, feuille puis intermédiaires, sans la racine.
- `revokeCert` : `kid` du compte qui a obtenu le certificat ou `jwk` du certificat ; `reason` 0, 1, 3, 4, 5, 9
  (sinon `badRevocationReason`) ; `RevocationService` (CRL, cache OCSP) ; déjà révoqué → `alreadyRevoked`.

## 6. Comptes

- `AcmeAccount` : `jwk` (JSON public, membres RFC 7638), `jwk_thumbprint` (unique), `status`
  (`valid|deactivated|revoked`), `contact` (`mailto:` seulement, 10 au plus), `tos_agreed_at`.
- Ouverts à tous sauf si `acme.require_eab`. `onlyReturnExisting` ; compte existant → `200` + `Location` (même
  quand `acme.require_eab` est vrai : les comptes existants continuent).
- Administration (jeton d'admin : `read` pour lire, `operator` pour désactiver, ADR-0022) :
  `GET /api/v1/acme/accounts[/{id}]` (avec `eab_kid`), `POST /api/v1/acme/accounts/{id}/deactivate` ;
  `h42pki acme account list|show|deactivate`. Audit `acme.account.create|update|deactivate|key_change`,
  `acme.order.create`, `acme.challenge.respond|validate`, `acme.order.finalize`, `acme.eab.*` (jamais de jeton, de
  nonce ni de clé HMAC).

### `keyChange` (RFC 8555 §7.3.5)

JWS externe : `kid` du compte (ancienne clé), nonce, `url` = `/acme/key-change`. Payload = JWS interne *flattened*
signé par la **nouvelle** clé : `jwk`, même `url`, **pas de `nonce`** ; payload `{"account": <kid>, "oldKey":
<jwk actuelle>}`. Refus : `account` ≠ `kid`, `oldKey` ≠ clé actuelle (`unauthorized`) ; `url` interne différente,
`nonce` interne, même clé (`malformed`) ; clé d'un autre compte → `409` + `Location` de ce compte. Succès : `200`,
document du compte, `Location`. L'ancienne clé ne signe plus rien.

### External Account Binding (RFC 8555 §7.3.4)

```bash
h42pki acme eab create [--reusable | --max-uses N] [--expires-in-hours H] [--description …]   # kid + clé, une fois
h42pki acme eab list | show KID | disable KID | enable KID | delete KID
h42pki config set acme.require_eab true            # nouveau compte sans EAB → externalAccountRequired
lego run --server https://pki.example:8443/acme/directory --eab --eab.kid KID --eab.hmac KEY …
certbot certonly --server https://pki.example:8443/acme/directory --eab-kid KID --eab-hmac-key KEY …
```

API : `POST /api/v1/acme/eab` `{max_uses?, expires_in_hours?, description?}` → `201 {kid, hmac_key, details}` (clé
base64url, montrée une fois ; `max_uses` absent = 1, `null` = réutilisable) ; `GET`, `GET /{kid}`,
`POST /{kid}/disable|enable`, `DELETE /{kid}`.

`newAccount.externalAccountBinding` : JWS *flattened* `HS256` / `HS384` / `HS512`, `kid` = identifiant EAB, `url` =
URL de `newAccount`, sans `nonce` ni `jwk`, payload = **exactement** la `jwk` du JWS externe (sinon `malformed`). MAC
vérifié en temps constant avec la clé scellée ; clé inconnue, désactivée, expirée, épuisée ou MAC faux → le **même**
`unauthorized`. Une utilisation consommée à la création du compte ; lien `AcmeAccount.eab_credential`. Aucune
restriction de profil. Une EAB fournie quand `acme.require_eab` est faux est vérifiée et liée quand même.

## 6b. Renouvellement (ARI, RFC 9773)

- `GET /acme/renewal-info/{certID}` (sans JWS) : `certID` = `base64url(keyIdentifier de l'AKI)` `.`
  `base64url(octets DER du numéro de série)` (exemple de la RFC : `aYhba4dGQEHhs3uEe6CuLN4ByNQ.AIdlQyE`).
- Réponse `{"suggestedWindow": {"start", "end"}}` : des **2/3 aux 5/6** de la durée de vie ; certificat **révoqué** →
  fenêtre dans le passé (renouvellement immédiat). `Retry-After` = `acme.ari_retry_after_hours` × 3600 (6 h).
  Tout certificat émis par une AC locale ; inconnu → `404`, `certID` illisible → `400`.
- `newOrder.replaces` (`certID`) : certificat obtenu par **ce compte** par ACME (`unauthorized` sinon), pas déjà
  remplacé par une commande non `invalid` (`alreadyReplaced`, 409). Lien `AcmeOrder.replaces`, recopié dans le
  document de la commande ; défis habituels.

## 7. Tables

`AcmeNonce(value, expires_at)` ; `AcmeAccount(…, eab_credential)` ; `AcmeOrder(account, profile, status,
expires_at, identifiers JSON, error JSON, request, certificate, replaces)` ; `AcmeAuthorization(order, identifier_type, identifier_value, wildcard, status,
expires_at)` ; `AcmeChallenge(authorization, type, token, status, validated_at, error JSON, attempts,
next_attempt_at, lab_validated)`. Pas de réutilisation d'autorisations (une autorisation par commande).

Réglages (`hot`) : `acme.enabled`, `default_profile`, `base_url`, `terms_of_service_url`, `insecure_skip_validation`,
`manual_approval`, `retry_after_seconds` (60), `nonce_lifetime_minutes` (60), `authorization_lifetime_hours` (168),
`order_lifetime_hours` (168), `dns_resolvers`, `require_eab` (faux), `ari_retry_after_hours` (6).
Clés EAB : `EnrollmentCredential(kind = acme_eab)`, clé HMAC scellée dans `sealed_secret`.

## 8. Tests

- Unitaires : JWS (vecteurs RFC 7638, 7515, 8037 ; `alg` interdit, `jwk` et `kid`, base64 non canonique, signature
  fausse, clés refusées), JWS imbriqués (`keyChange`, EAB HS256/384/512, MAC refusé ailleurs), `keyAuthorization`,
  identifiants (jokers, IP), contrôle du CSR, transitions, `certID` (vecteur RFC 9773) et fenêtre ARI.
- Intégration : client minimal `tests/acme_client.py` (signature `tests/acme_jws.py`), validateur remplacé
  (`app.state.acme_validation.checker`) : désactivé → 404, répertoires, comptes, nonces, commande → défi → finalize →
  chaîne, jokers et dns-01, IP, mode lab, approbation manuelle, `revokeCert` (CRL et OCSP), administration,
  `keyChange`, EAB et `acme.require_eab`, ARI et `replaces` (`tests/integration/test_acme_6b.py`) ;
  http-01 réel contre un serveur HTTP local, dns-01 réel contre un serveur DNS local (`dnspython`) ; limites
  (`tests/integration/test_acme_limits.py`) et politique réseau : boucle locale, réseaux réservés, listes autorisée
  et refusée, redirection vers une adresse refusée, `Host` conservé et une seule résolution par saut, défi refusé
  sans nouvel essai (`tests/integration/test_acme_validation_policy.py`, `tests/unit/core/test_networks.py`).
- Interop : `deploy/acme-test.sh` (lego 5.8.1, certbot 5.10.0, pebble-challtestsrv 2.8.0), dont ARI (`lego run`),
  `lego accounts keyrollover`, EAB avec lego et certbot ; depuis le lot 7a, un défi refusé par
  `acme.validation_denied_networks` (`rejectedIdentifier`, une seule tentative) et une deuxième commande refusée
  par `acme.new_orders_per_hour` = 1 (`rateLimited`, lego attend le `Retry-After` : le script l'arrête une fois le
  refus constaté).
