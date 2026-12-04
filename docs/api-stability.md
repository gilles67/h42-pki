# Politique de stabilité (1.x)

Décision : ADR-0024. Ce document dit ce que la 1.x promet aux clients de h42-pki : scripts, supervision, future
interface web, autres AC de la hiérarchie.

## 1. Ce qui est stable

| Surface | Stable en 1.x |
|---|---|
| **API d'administration `/api/v1`** | chemins, méthodes, paramètres, noms et types des champs, codes HTTP, format des erreurs (`application/problem+json`, RFC 9457), rôle exigé par route (ADR-0022) |
| **Fédération** (`/api/v1/federation`) | invitations, `enroll` et sa relance, champs et statuts ; une fille 1.x s'inscrit auprès d'une mère 1.x, quelles que soient leurs versions |
| **Protocoles** | EST, SCEP, ACME, OCSP, CRL, `/ca/*` : tels que décrits dans `docs/protocols/` ; une correction de conformité à la RFC n'est pas une rupture |
| **`GET /health`** et `h42pki healthcheck` | champs existants et sens de `status` ; codes de sortie de `healthcheck` |
| **Configuration** | variables `H42_PKI_*` (liste fermée, ADR-0011) et réglages en base documentés : nom, type, sens, niveau d'application |
| **Données** | une base d'une version 1.x antérieure s'ouvre, par les migrations (ADR-0023) |
| **CLI** | noms des commandes et options documentées ; sorties destinées aux scripts : le jeton seul sur stdout (`token create`, `federation invite`), codes de sortie |

Ne sont **pas** des engagements :
- les textes des messages d'erreur (`detail`) et des journaux ;
- l'ordre des champs d'un objet JSON ;
- l'ordre des éléments d'une liste quand la doc ne le précise pas ;
- l'affichage en tableau de la CLI ;
- le schéma interne de la base (seules les migrations en sont responsables) ;
- `/docs` et `/openapi.json`, qui décrivent l'API sans en faire partie.

## 2. Ce qui peut être ajouté (version mineure)

- une route, une méthode sur une route existante ;
- un champ dans une réponse : un client doit ignorer les champs qu'il ne connaît pas ;
- un champ **facultatif** dans une requête, dont l'absence garde le comportement d'avant ;
- une valeur d'énumération dans une réponse (un statut, un motif), quand le sens des valeurs existantes ne change
  pas. Les clients doivent tolérer une valeur inconnue ;
- un réglage en base, une commande ou une option de la CLI ;
- un avertissement dans `GET /health` (`warnings`).

N'est jamais permis en 1.x :
- retirer ou renommer une route, un champ, un réglage ou une variable ;
- changer le type d'un champ ou rendre obligatoire un champ facultatif ;
- changer le sens d'un statut ou d'un code HTTP ;
- durcir le rôle exigé par une route existante, sauf pour corriger une faille, alors annoncée sous « Sécurité » dans
  le `CHANGELOG`.

## 3. Dépréciation

1. Une route ou un champ déprécié continue de fonctionner jusqu'à la version majeure suivante (2.0). Il n'est
   jamais retiré en 1.x.
2. La réponse d'une route dépréciée porte les en-têtes `Deprecation` (RFC 9745) et, si une date de retrait est
   connue, `Sunset` (RFC 8594), avec un `Link: <…>; rel="deprecation"` vers la note de dépréciation.
3. La dépréciation est annoncée dans le `CHANGELOG` (section « Déprécié »), dans `docs/` et dans l'OpenAPI
   (`deprecated: true`).
4. Un réglage déprécié reste lu ; `h42pki config show` le signale.
5. La 2.0 retire ce qui a été déprécié et ouvre `/api/v2`. `/api/v1` peut alors cohabiter pendant une version
   mineure au moins.

## 4. Données

- Toute version 1.x migre la base d'une version 1.x antérieure au démarrage, après une sauvegarde `pre-migration`.
  Une base plus récente que le code est refusée (ADR-0023).
- Revenir à une version antérieure, c'est restaurer la sauvegarde `pre-migration` avec l'ancienne image
  (`docs/runbook.md` §2). Les migrations n'ont pas de retour arrière.
