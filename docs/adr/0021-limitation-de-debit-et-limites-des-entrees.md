# ADR-0021 — Limitation de débit, limites des entrées et validations ACME sortantes

- **Statut** : accepté
- **Date** : 2026-12-03 (phase 7, lot 7a)

## Contexte

Avant la première release, plusieurs points d'entrée n'avaient aucune limite :
- **EST** : les essais de mot de passe ne sont pas comptés (B56), et chaque essai coûte un scrypt.
- **SCEP** : les essais de challenge ne sont pas comptés (B58), et chaque `PKIOperation` coûte un déchiffrement
  RSA 3072.
- **OCSP** : chaque requête avec nonce coûte une signature par la clé de l'AC (B54).
- **ACME** : rien ne limite la création de comptes, les commandes, les autorisations en attente ni les validations
  (B60).
- **Corps de requête** : il n'y a pas de limite commune. Les plafonds internes de 64 Kio (EST, SCEP, OCSP, ACME)
  ne s'appliquent qu'après la lecture complète du corps, et l'API JSON n'en a aucun.
- **Validation http-01** : elle peut joindre n'importe quelle adresse, boucle locale comprise (SSRF), et le nom
  est résolu deux fois (DNS rebinding).

Contraintes du lot : aucune nouvelle variable d'environnement (ADR-0011). Une seule instance par AC : on ne partage
pas de compteurs entre instances.

## Décision

### Compteurs
- **En mémoire, dans le processus du serveur** (`services/rate_limit.py`, avec la partie pure dans
  `core/rate_limit.py`) :
  - des seaux à jetons par `(catégorie, clé)`, perdus au redémarrage (risque accepté) ;
  - la mémoire est bornée : 50 000 clés au plus, les seaux pleins sont purgés chaque minute (tâche `ratelimit`),
    puis les plus anciens sont évincés.
- **Toutes les limites sont des réglages `hot`**, relues à chaque usage.
- **Un dépassement est audité une fois par période et par clé** (`ratelimit.exceeded` : catégorie, clé, limite).
  Il ne l'est jamais une fois par requête refusée. Une clé est une adresse, un nom de compte ou un identifiant,
  jamais un secret.
- **Réponse au-delà de la limite** : `429` avec `Retry-After`. Le format suit le canal :
  - `problem+json` pour l'API ;
  - texte brut pour EST et SCEP ;
  - `urn:ietf:params:acme:error:rateLimited` pour ACME.
- **Lecture de l'état** : `GET /api/v1/rate-limits` (rôle `read`) renvoie les compteurs en mémoire, ainsi que les
  comptes EST et les challenges SCEP bloqués en base. La CLI tourne dans un autre processus et ne voit pas la
  mémoire du serveur.

### Adresse du client
- C'est le pair TCP. Si ce pair appartient à `H42_PKI_TRUSTED_PROXIES`, on lit `X-Forwarded-For` de droite à
  gauche et on prend le premier saut qui n'est pas de confiance.
- La règle de confiance est celle de `Client-Cert` (`api/client_ip.py`). Pour tout autre client, l'en-tête est
  ignoré.
- En IPv6, la clé de limitation est le `/64`.

### Blocage temporaire (EST et SCEP)
- **EST** : 5 échecs en 15 minutes bloquent le compte pendant 15 minutes (`est.lockout_threshold`,
  `est.lockout_minutes`).
  - Le blocage est **stocké en base**, sur `EnrollmentCredential` (`failed_attempts`, `last_failure_at`,
    `locked_until`) : il survit au redémarrage, et la CLI peut le lever.
  - Pendant le blocage, la réponse est **le même `401`**, sans calcul scrypt.
  - Le blocage se lève tout seul. Un succès remet le compteur à zéro.
  - Audit : `est.account.locked`, puis `est.account.unlock`.
  - Déblocage manuel : `h42pki est account unlock`, ou `POST /api/v1/est/accounts/{nom}/unlock` (rôle `operator`).
- **SCEP** : même mécanisme par identifiant de challenge (`scep.challenge_lockout_threshold`,
  `scep.challenge_lockout_minutes`).
  - Un identifiant bloqué est refusé comme un challenge faux : `badRequest`, comme le reste du code SCEP.
  - Ce contrôle a lieu après le déchiffrement, parce que le challenge est dans le CSR chiffré pour le RA. Il a lieu
    avant toute comparaison et toute émission.
  - Déblocage : `h42pki scep challenge unlock`, ou `POST .../unlock`.
- **Un nom inconnu est bloqué lui aussi, en mémoire** : le comportement ne révèle donc pas si un compte existe.
- **Limites par adresse**, contrôlées avant le travail coûteux :
  - `est.auth_attempts_per_minute`, avant le scrypt ;
  - `scep.pki_operations_per_minute`, avant le déchiffrement RSA.

### ACME
- **`newAccount`** : une limite par adresse, contrôlée seulement quand un compte est créé. Retrouver un compte
  existant ne compte pas.
- **`newOrder`**, par compte, dans cet ordre :
  1. si les validations échouées de l'heure dépassent la limite, la commande est refusée ;
  2. les autorisations en attente non expirées sont **comptées en base** (c'est un état, pas un débit) ;
  3. le débit de commandes est contrôlé.
- **`acme.max_concurrent_validations`** : au-delà, les validations attendent leur tour, elles ne sont pas refusées.
  Le défi reste `processing`.

### OCSP
- `ocsp.nonce_requests_per_minute`, par adresse, compte les seules requêtes avec nonce.
- Au-delà, **le nonce est ignoré**. La requête est traitée comme une requête sans nonce : la réponse vient du cache
  si elle est réutilisable, sinon elle est signée une fois puis mise en cache.
- Rien n'est refusé. La RFC 8954 (§4) laisse au client le choix d'accepter ou non une réponse sans nonce.
- La clé de l'AC ne signe donc pas plus de `n` réponses par minute et par adresse, plus une par certificat et par
  demi-validité.

### Taille des requêtes
- Le middleware ASGI `api/body_limit.py`, le plus externe, applique `server.max_request_bytes` :
  - un `Content-Length` trop grand donne un `413` `problem+json` **sans lire le corps** ;
  - pour un corps par morceaux, la lecture s'arrête au dépassement et la réponse est remplacée par le `413`.
- Le réglage est lu dans le cache du `SettingsWatcher` du lanceur : un changement est appliqué en 5 secondes au plus,
  sans requête en base à chaque requête HTTP.
- Le refus a lieu avant toute logique de protocole : même EST et SCEP reçoivent ce `413` en `problem+json`.
- Les plafonds internes de 64 Kio restent comme seconde barrière. Ils sont plus petits que la limite globale,
  qui n'a donc pas besoin d'être réglée par protocole.

### Validations ACME sortantes (`core/networks.py`, `NetworkChecker`)
- **Tout est permis par défaut** : les cibles d'un laboratoire sont souvent des adresses privées.
- **Toujours refusées**, quels que soient les réglages :
  - la boucle locale ;
  - les adresses non spécifiées (`0.0.0.0/8`, `::`) ;
  - le link-local (`169.254.0.0/16`, `fe80::/10`) ;
  - le multicast et la diffusion ;
  - **les adresses du serveur lui-même**, lues dans `/proc/net/fib_trie` (`LOCAL`) et `/proc/net/if_inet6`. Ce
    point a été vérifié dans un conteneur Podman rootless. On y ajoute `getaddrinfo(gethostname())`, seule
    source hors Linux. La liste est gardée en cache 5 minutes.
  - Une IPv4 mappée (`::ffff:a.b.c.d`) est jugée comme l'IPv4 qu'elle contient.
- **Réglages** : `acme.validation_allowed_networks` (vide = tout) et `acme.validation_denied_networks`. Ce sont des
  CIDR, validés à l'écriture.
- **http-01** :
  - à chaque saut, le nom est résolu **une fois**, puis on écarte les adresses refusées ;
  - la connexion se fait **à l'adresse contrôlée** (URL avec l'IP littérale) ; l'en-tête `Host` et le SNI TLS
    gardent le nom. Aucune seconde résolution n'est faite, donc pas de DNS rebinding ;
  - un délai de connexion et un délai total s'appliquent (`acme.http01_connect_timeout_seconds`,
    `acme.http01_timeout_seconds`) ;
  - restent en constantes : 8 Kio au plus et 10 redirections au plus, vers les ports 80 et 443.
- **dns-01** : délai `acme.dns01_timeout_seconds`. La politique ne s'applique pas aux résolveurs, qui sont choisis
  par l'exploitant.
- **Un refus est définitif** : le défi passe `invalid` à la première tentative, sans nouvel essai.
  - Pour un identifiant IP refusé, l'erreur est `rejectedIdentifier`.
  - Pour un nom ou une redirection, l'erreur est `connection`.
  - Le message ne cite jamais l'adresse interne.
- **Mode lab** (`acme.insecure_skip_validation`) : il ne fait aucune requête sortante, la politique ne le concerne
  pas.

### Valeurs par défaut

| Réglage | Défaut | Raison |
|---|---|---|
| `server.max_request_bytes` | 131072 | Le double des plafonds internes ; un CSR PEM fait quelques Kio |
| `server.auth_failures_per_minute` | 10 | Par adresse : jetons d'admin et invitations de fédération (ADR-0022) |
| `est.auth_attempts_per_minute` | 30 | Environ 5 s de scrypt par minute au plus |
| `est.lockout_threshold` / `est.lockout_minutes` | 5 / 15 | Proche de l'usage OWASP |
| `scep.pki_operations_per_minute` | 60 | Un renouvellement de parc derrière un NAT reste possible |
| `scep.challenge_lockout_threshold` / `scep.challenge_lockout_minutes` | 5 / 15 | Comme pour EST |
| `acme.new_accounts_per_hour` | 20 | Un client crée un compte une fois |
| `acme.new_orders_per_hour` | 100 | En dessous de Let's Encrypt, assez pour un laboratoire |
| `acme.max_pending_authorizations` | 100 | Un état, compté en base |
| `acme.failed_validations_per_hour` | 30 | Au-delà, `newOrder` répond `rateLimited` |
| `acme.max_concurrent_validations` | 10 | Les validations en trop attendent leur tour |
| `acme.validation_allowed_networks` / `..._denied_networks` | `[]` / `[]` | Tout est permis, sauf ce qui est toujours refusé |
| `acme.http01_connect_timeout_seconds` / `acme.http01_timeout_seconds` | 5 / 10 | Le délai total de 10 s est conservé |
| `acme.dns01_timeout_seconds` | 10 | L'ancienne constante |
| `ocsp.nonce_requests_per_minute` | 60 | Au-delà, réponse du cache sans nonce |

## Alternatives considérées

- **Compteurs en base partagés entre instances** : hors périmètre. Il n'y a qu'une instance par AC, et une écriture
  en base à chaque requête coûterait plus que ce qu'elle protège.
- **Blocage EST en mémoire seulement** : la CLI ne pourrait ni le voir ni le lever. Retenu pour les seuls noms
  inconnus.
- **Refuser les requêtes OCSP avec nonce au-delà de la limite** : un client strict échouerait. Servir la réponse
  sans nonce reste conforme et ne coûte aucune signature.
- **Refuser les réseaux privés par défaut, comme une AC publique** : cela casserait l'usage visé (laboratoire,
  réseau interne). L'exploitant peut restreindre par `acme.validation_allowed_networks`.
- **`badMessageCheck` pour un challenge SCEP bloqué** : ce n'est pas le sens de ce code. On garde `badRequest`,
  identique au challenge faux.

## Conséquences

- B54, B56, B58 et B60 sont fermés.
- Un redémarrage remet les compteurs en mémoire à zéro, mais pas les blocages EST et SCEP stockés en base.
- Derrière un NAT, des clients partagent les limites par adresse : les réglages permettent de les relever.
- Un client OCSP qui exige le nonce peut échouer au-delà de la limite : c'est un choix documenté.
- Le refus d'une validation sortante ne dit pas pourquoi au client ACME ; l'exploitant le voit dans les journaux,
  sans l'adresse dans la réponse.
