# Plan MVP — gqlstrike-authz

Date : 4 décembre 2026 (Europe/Paris)
Dépôt local : `/workspace/projets/gqlstrike` (clone de `https://github.com/aitkhouya/gqlstrike`, `main` @ `08182f5`, 25 mars 2026)
Règle : aucun push, aucun antidatage, aucune réécriture d’historique. Travail sur une branche, commits à leur vraie date.

Objectif du MVP : un mode `authz` multi-identités qui teste l’autorisation GraphQL **champ par champ** (y compris une sélection imbriquée), avec une **preuve en 3 phases de lecture** (A, B, croisée) et un rapport qui montre les requêtes et les réponses. Usage : tests autorisés uniquement. Pas de labo vitrine ; un jeu de fixtures pytest (réponses enregistrées, sans réseau) suffit.

---

## Ce qui existe déjà

- CLI Click + Rich, une seule commande `gqlstrike scan` : un jeu d’en-têtes, introspection (ou enum « Did you mean »), fuzz, rapport MD/JSON, `--proxy`, `--delay`, `--no-ai` (`gqlstrike/cli.py`).
- Fuzz IDOR/BOLA par substitution d’identifiants génériques **sur les mutations seulement**, comparé à une baseline `query { __typename }` — heuristique taille/structure, un seul contexte d’auth (`gqlstrike/core/fuzzer.py`, `payloads/idor.json`).
- « Auth bypass » = sonde d’en-têtes (Bearer vide, `X-Forwarded-User`, etc.), pas une matrice de deux comptes réels (`payloads/auth_bypass.json`).
- Findings typés + score heuristique + export MD/JSON, mais `evidence` est une chaîne unique, pas une preuve structurée requête/réponse par phase (`gqlstrike/types.py`, `core/analyzer.py`, `output/reporter.py`).
- Pas de dossier `tests/`, pas de CI, `docs/` vide (placeholder demo.gif), le résumé de schéma n’extrait que les champs **Mutation** (`summarize_schema_for_fuzzer`).

---

## Ce qu’on ajoute pour le MVP

**Commande**

```bash
gqlstrike authz --url http://127.0.0.1:PORT/graphql \
  --auth-a "Authorization: Bearer TOKEN_A" \
  --auth-b "Authorization: Bearer TOKEN_B" \
  --output authz-report.md --json-out authz-findings.json \
  --no-ai
```

Options reprises de `scan` : `--headers` (en-têtes communs), `--proxy`, `--delay`, `--schema` (SDL ou JSON d’introspection, optionnel si l’introspection marche), `--sensitive-fields` (liste ou fichier, avec une liste par défaut : `email`, `role`, `token`, `password`, `iban`, `phone`, …).

**Comportement**

1. Charger deux identités A et B (en-têtes distincts). Découvrir le schéma (réutiliser `run_introspection`, ou `--schema`).
2. Construire des requêtes de **lecture** : champs Query avec argument de type id, sélection des scalaires + **un niveau d’imbrication**, en priorisant les champs sensibles.
3. Preuve en 3 phases :
   - **Lecture A** : exécuter les lectures en A, garder le JSON et les identifiants d’objets vus.
   - **Lecture B** : mêmes formes de requêtes en B (objets de B).
   - **Lecture croisée** : rejouer les identifiants de A avec la session B, et ceux de B avec la session A.
4. Diff JSON **par chemin de champ** (pas seulement la taille). Classes : refus attendu (OK), données du compte courant (OK), données de l’autre compte ou champ sensible exposé (finding BOLA / BFLA).
5. Rapport MD + JSON : pour chaque finding, les 3 phases avec requête, en-têtes d’auth masqués, statut HTTP, corps (tronqué si besoin), et le chemin du champ en écart.

**Fichiers nouveaux ou touchés**

| Fichier | Rôle |
| --- | --- |
| `gqlstrike/core/authz.py` | Orchestrateur 3 phases, classification |
| `gqlstrike/core/query_builder.py` | Schéma → requêtes de lecture champ / imbriquées |
| `gqlstrike/core/jsondiff.py` | Diff par chemin de champ |
| `gqlstrike/types.py` | Types `Identity`, `AuthzEvidence`, `AuthzFinding` |
| `gqlstrike/cli.py` | Nouvelle commande `authz` (on ne casse pas `scan`) |
| `gqlstrike/output/reporter.py` | Gabarit de rapport authz (preuves 3 phases) |
| `gqlstrike/core/introspection.py` | Étendre le résumé de schéma aux champs **Query** |
| `tests/test_authz_*.py` + `tests/fixtures/` | Pytest sans réseau (réponses enregistrées) |
| `README.md` | Section `authz`, exemples uniquement en `127.0.0.1` |

Réutilisation : `_parse_headers`, client httpx / `--proxy` / `--delay`, `run_introspection`, `build_finding` / `aggregate_findings`, `export_json` / `export_markdown`.

---

## Découpage en 4 étapes (chaque étape = livrable testable)

**Étape 1 — Identités et transport.** Types `Identity`, envoi de la même requête sous A ou sous B, masquage des tokens dans les traces. Livrable : `gqlstrike authz --help` + tests pytest qui mockent httpx et vérifient le basculement d’en-têtes.

**Étape 2 — Requêtes + 3 phases + diff.** Builder de lectures (champs Query, sélection imbriquée, champs sensibles) ; moteur lecture A → lecture B → lecture croisée ; diff par chemin. Livrable : tests sur fixtures (un cas BOLA sur un champ / un id croisé, un cas propre où B est refusé, un cas de champ imbriqué `user { email }`).

**Étape 3 — CLI et rapport.** Brancher la commande, sortie table Rich, MD/JSON avec les 3 phases (requête + réponse). Livrable : un run `gqlstrike authz` contre un serveur httpx mocké en process, fichiers de rapport relus par un test.

**Étape 4 — Docs et filet de tests.** README (install Linux/macOS, disclaimer « labo / cible autorisée uniquement », plus d’exemple `target.com` sur la nouvelle commande). Workflow GitHub Actions `pytest` uniquement (pas un labo Docker). Bump de version vers `0.2.0` dans le même flux, quand le code est prêt. Livrable : `pytest` vert en local.

---

## Ce qu’on ne fait PAS dans le MVP

- Pas de labo vitrine (pas de `docker compose` DVGA, pas de GIF obligatoire).
- Pas de cycle d’écriture Hadrian (créer en A, modifier/supprimer en B, revérifier en A) : prévu après le MVP, une fois les lectures stables.
- Pas de 3e identité, pas d’import HAR/Burp (ça sera `sessiondiff`), pas de serveur MCP, pas de rapport Ollama obligatoire pour `authz` (gabarit déterministe).
- On ne touche pas à la logique actuelle de `scan` au-delà de l’extraction des champs Query, et on n’élargit pas le fuzz injection/batching.
- Aucun push GitHub, aucun amend, reset, rebase destructif, ni date de commit forcée.

---

## Comment on réutilise le dépôt

1. Partir de `main` (`08182f5`) et créer la branche `feature/authz`. Ne pas réécrire ce commit.
2. Un commit par étape ci-dessus, message clair (`feat(authz): …`), **date réelle** du moment du commit.
3. Tout reste local sur la box jusqu’à un OK explicite de Noureddine pour pousser la branche (puis une PR vers `main`).
4. Le paquet et le point d’entrée restent `gqlstrike` : c’est une évolution du même outil, pas un nouveau dépôt.
