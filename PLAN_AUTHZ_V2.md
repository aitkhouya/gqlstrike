# Plan V2 — gqlstrike-authz : outil de mission pour l'autorisation GraphQL

Date : 4 décembre 2026 (Europe/Paris)
Dépôt local : `/workspace/projets/gqlstrike` (clone de `https://github.com/aitkhouya/gqlstrike`, `main` @ `08182f5`, 25 mars 2026)
Plan précédent : `PLAN_AUTHZ.md` (MVP, mode `authz` multi-identités, 3 phases de lecture, diff champ par champ)
Règles : aucun push GitHub, aucun antidatage, aucun code Python modifié pour l'instant. **Usage uniquement sur des cibles autorisées** (autorisation écrite, périmètre, comptes de test).

---

## 1. Vision

**gqlstrike-authz répond à une question que les outils actuels ne traitent pas bien : « un même objet, ou un même champ sensible, est-il atteignable par un autre compte en passant par un autre chemin du graphe ? »**

En GraphQL, un objet n'a pas une seule porte d'entrée comme une route REST. Il peut être lu par :
- la requête nommée (`invoice(id: …)`) ;
- le résolveur global Relay `node(id: …)` / `nodes(ids: …)` ;
- une liste ou une recherche (`invoices`, `search(…)`) ;
- un champ imbriqué depuis un autre objet (`organization { invoices { … } }`, `me { colleagues { email } }`) ;
- un fragment nommé ou inline.

Quand le contrôle d'accès est écrit dans un résolveur et pas dans la couche métier, les copies divergent d'un chemin à l'autre. La doc officielle GraphQL le dit explicitement : il faudrait dupliquer le contrôle pour chaque point d'entrée, et « si la logique d'autorisation n'est pas parfaitement synchronisée, les utilisateurs peuvent voir des données différentes selon le chemin utilisé » [S1]. C'est le mécanisme derrière l'avis API Platform sur `node(id:)` (CVE-2025-31481) [S2] et derrière les guides « un objet, plusieurs chemins » [S3][S4]. Des pentesteurs le rappellent encore en novembre 2026 sur X [S5][S6].

Le MVP V1 comparait **une forme de requête** sous deux identités. La V2 compare **plusieurs chemins vers le même objet**, pour **plusieurs identités**, **champ par champ et chemin par chemin**, avec des **contrôles** qui écartent les objets publics ou partagés, et sort un **dossier de preuve rejouable** (curl / Burp) pour le rapport de mission.

Positionnement : **GraphQL-natif, orienté mission, sans YAML de rôles**. On ne refait pas Hadrian (REST + GraphQL + gRPC, templates YAML, rôles) [S7][S8], ni Vespasian (découverte de spec) [S9]. On fait ce qu'ils ne font pas en profondeur : l'analyse multi-chemins et champ par champ propre au graphe.

---

## 2. Ce que font les outils récents (juin–décembre 2026) et ce qui manque

| Outil | Ce qu'il fait | Ce qui manque pour l'autorisation GraphQL en mission |
| --- | --- | --- |
| **Hadrian** (Praetorian, Go) [S7][S8][S10] | REST + GraphQL + gRPC ; rôles et permissions en YAML ; paires attaquant/victime ; **mutation testing en 3 phases** (setup → attaque → vérification) ; templates GraphQL BOLA / auth / exposition de données ; DoS alias/batch/profondeur ; sorties terminal/JSON/MD/SARIF | Démarre d'une spec/SDL + config de rôles. Ses templates GraphQL raisonnent au niveau de l'opération (`data.user` existe, champs sensibles présents), pas **chemin par chemin** dans le graphe ni **champ par champ imbriqué** [S10]. |
| **Vespasian** (Praetorian) [S9] | Reconstruit OpenAPI / SDL GraphQL / WSDL depuis crawl ou import Burp/HAR | Découverte, pas de test d'autorisation. |
| **Escape** (commercial) [S11] | Met en avant l'authz **au niveau des champs**, les **BOLA/IDOR imbriqués**, la fuite de schéma, le scan **multi-rôles en un run** ; classe graphql-cop, graphw00f, Clairvoyance, BatchQL comme scripts de recon / abus | Commercial. Confirme que la profondeur « champ / imbriqué / multi-rôles » est le différenciateur recherché. |
| **Autorize / Autorize-NG / AuthMatrix-Reloaded** (Burp) [S12][S13][S14] | Rejouent le trafic cliqué sous d'autres sessions ; Autorize-NG annonce un diff JSON structurel, du multi-rôles et la lecture du tableau `errors` GraphQL | Liés à Burp, limités à ce qui a été cliqué ; ne **génèrent pas** d'autres chemins du graphe. |
| **Cloak Proxy / Subcloak** [S15] | Matrice d'autorisation depuis trafic capturé / HAR, rejoué en 2e utilisateur, admin, anonyme ; écritures ignorées par défaut | Orienté endpoints capturés, pas les chemins alternatifs GraphQL. |
| **Schemathesis** (OLA) [S16] | BOLA en lecture avec **règles anti-faux-positifs** : écarte l'objet si une requête anonyme renvoie le même corps, ou si le pair le voit dans une liste qu'il peut demander | OpenAPI / REST. Les règles de contrôle sont réutilisables en GraphQL. |
| **Cerberus** (Python) [S17] | Différentiel entre identités REST + GraphQL ; « contre-test anonyme », « oracle de propriété », « oracle d'effet » (lecture avant/après) | Petit projet (2 étoiles) ; pas d'analyse multi-chemins. |
| **AuthProbe** [S18] | BOLA/IDOR multi-identités piloté par OpenAPI, CI, `--i-have-authorization` | REST. |
| **graphql-cop, BatchQL, GraphQLmap, InQL, Clairvoyance** [S19][S20][S21][S22][S23] | Recon, introspection / suggestions, **abus alias et batching (DoS)**, génération de requêtes | Pas d'autorisation métier multi-comptes. InQL sait reconstruire un schéma depuis l'historique Burp [S22]. |
| **Argus** (agent local, X 29/11/2026) [S24] | Agent LLM local orienté contrôle d'accès | Non déterministe ; mémoire/contexte ; pas de preuve structurée par chemin. |

**Techniques GraphQL récentes à intégrer (pentesteurs, OWASP, docs)**
- **`node(id:)` Relay** comme porte dérobée quand la requête nommée est protégée [S2][S3][S4][S5].
- **Champs imbriqués** : le haut de la requête est protégé, les feuilles (`members { email }`, `auditLog`) ne le sont pas [S3][S25].
- **Alias** : une seule requête HTTP, plusieurs objets ou plusieurs chemins, un verdict par alias ; le `path` d'une erreur GraphQL reprend l'**alias** (clé de réponse), ce qui permet d'attribuer chaque erreur à son chemin [S3][S26][S27].
- **Batch / alias pour l'énumération** et contournement de limites par requête [S26][S28].
- **Mutations avec liste d'IDs** : le contrôle peut ne porter que sur le premier ID [S29].
- **HTTP 200 ne veut rien dire** : GraphQL renvoie des résultats partiels (`data` + `errors`) [S3].

---

## 3. Idées concrètes pour dépasser « un diff A/B »

1. **Moteur multi-chemins (path graph).** Construire, à partir du schéma, tous les chemins qui mènent à un type d'objet : requêtes racine avec argument ID, `node`/`nodes`, listes/recherches, champs imbriqués depuis d'autres types (profondeur bornée, cycles détectés). Pour un objet cible de A, générer **une requête aliasée** qui demande cet objet par chaque chemin, plus un **alias de contrôle** (B demande son propre objet). Verdict par alias via `data.<alias>` et `errors[].path[0]`. → Le cœur différenciant.
2. **Diff par chemin de champ dans le graphe + BOPLA.** Aplatir les réponses en chemins (`organization.members[].email`) et comparer identité par identité : champ présent / nul / masqué / refusé. Détecter qu'un champ sensible fuit seulement quand il est atteint par un chemin imbriqué.
3. **Contrôles anti-faux-positifs (identité anonyme + contrôle « propre »).** Identité `anon` optionnelle : si `anon` obtient le même objet, c'est public → pas de finding. Alias de contrôle : si B ne lit même pas son propre objet, le test est **inconclusif** (token/ID faux), pas « protégé ». Inspiré de Schemathesis et Cerberus [S16][S17].
4. **Récolte d'IDs et IDs globaux Relay.** Extraire des réponses de chaque identité les IDs d'objets (champs `id`, arguments de type `ID`) ; décoder/ré-encoder les IDs globaux base64 `Type:123` pour les rejouer via `node(id:)`.
5. **Opérations réelles depuis le trafic (HAR / export Burp).** Importer les opérations GraphQL réellement envoyées par le client (y compris hors introspection), les rejouer sous chaque identité et les utiliser comme chemins. Inspiré d'InQL (schéma depuis l'historique Burp), Vespasian, Subcloak [S9][S15][S22].
6. **Écritures prouvées en 3 phases (opt-in strict).** Lecture avant (victime) → mutation en attaquant → lecture après (victime) pour prouver l'effet réel, pas un 200. Désactivé par défaut, confirmation explicite, liste blanche de mutations. Modèle Hadrian / Cerberus [S7][S17]. Variante : mutation avec tableau d'IDs `[propre, victime]` [S29].
7. **Dossier de preuve rejouable.** Pour chaque finding : requête + variables par phase, en-têtes d'auth masqués, statut, corps, verdict par alias/chemin, **curl** et **requête HTTP brute importable dans Burp**. Rapport MD + JSON + SARIF.
8. **Couverture honnête.** Lister ce qui a été testé et ce qui ne l'a pas été (chemins non atteints faute d'ID, arguments obligatoires non fournis, introspection partielle), pour ne pas laisser croire qu'un rapport vide = pas de faille [S15][S16].

---

## 4. Comparaison avec `PLAN_AUTHZ.md` (V1)

| Élément V1 | Décision V2 | Pourquoi |
| --- | --- | --- |
| Commande `gqlstrike authz`, deux identités `--auth-a` / `--auth-b` | **Gardé**, + `--identity nom=…` répétable, + `--anon` | Matrice N identités sans YAML ; anon pour le contrôle public. |
| 3 phases lecture A → B → croisée | **Gardé** comme squelette, **étendu** : chaque phase teste tous les chemins vers l'objet | Le croisé A↔B reste la preuve ; les chemins multiplient les cas testés. |
| Diff JSON par chemin de champ, 1 niveau d'imbrication | **Étendu** : profondeur configurable, chemins dans le graphe (pas seulement la sélection), verdict par alias | Les fuites imbriquées sont le cas GraphQL typique [S3][S25]. |
| Rapport MD/JSON avec 3 phases | **Étendu** : + curl/HTTP brut, + matrice chemins × identités, + SARIF, + couverture | Livrable de mission rejouable. |
| Fixtures pytest sans réseau | **Gardé** | Tests déterministes. |
| Pas de cycle d'écriture | **Devient Should** (opt-in) | Hadrian en fait un argument central ; on le fait prudemment. |
| Pas d'import HAR/Burp (« ce sera sessiondiff ») | **Devient Should** dans gqlstrike-authz, limité aux opérations GraphQL | Les opérations réelles du client donnent des chemins que le schéma seul ne montre pas. |
| Pas de 3e identité | **Changé** : N identités + anon | Le contrôle anonyme réduit les faux positifs. |
| Résumé de schéma limité aux mutations | **Gardé** à corriger : modèle de schéma complet (Query, types, interfaces, unions, arguments) | Nécessaire au graphe de chemins. |

**Coupé / reporté :** serveur MCP, rapport LLM obligatoire, labo Docker vitrine, fuzz injection, tests DoS alias/batch (déjà couverts par graphql-cop / BatchQL).

---

## 5. Features classées

### Must (cœur puissant, ~1 semaine)
- **M1 — Identités multiples + anonyme.** `--identity victim="Authorization: Bearer …"`, `--identity attacker=…`, `--anon`. Masquage des secrets dans toutes les traces. Reprise de `--proxy`, `--delay`, `--headers`.
- **M2 — Modèle de schéma complet.** Introspection (réutilisée), `--schema` SDL/JSON, ou énumération « Did you mean » déjà présente. Extraction des champs Query, types objet, interfaces, unions, arguments obligatoires, champs `id`.
- **M3 — Graphe de chemins.** Pour chaque type d'objet : chemins directs (racine + arg ID), `node`/`nodes`, listes, chemins imbriqués jusqu'à profondeur N (défaut 3), cycles évités. IDs récoltés dans les réponses de chaque identité ; IDs globaux Relay décodés/ré-encodés.
- **M4 — Sonde aliasée multi-chemins avec contrôle.** Une requête par (objet cible, identité attaquante) : alias `control` (objet propre de l'attaquant), un alias par chemin vers l'objet de la victime. Attribution des erreurs par `errors[].path[0]` = alias.
- **M5 — Classification par champ et par chemin.** États : `ALLOWED_OWN`, `DENIED`, `LEAK_OBJECT` (BOLA), `LEAK_FIELD` (BOPLA / champ sensible imbriqué), `PUBLIC` (anon identique), `INCONCLUSIVE` (contrôle échoué). Liste de champs sensibles par défaut + `--sensitive-fields`.
- **M6 — Dossier de preuve + rapports.** MD (format mission : résumé, périmètre, matrice, preuves, impact, remédiation), JSON, SARIF ; pour chaque finding : requête, variables, en-têtes masqués, réponse, verdict par alias, curl + HTTP brut.

### Should (semaine 2)
- **S1 — Import d'opérations depuis HAR / export Burp XML (base64 géré).** Extraction des opérations GraphQL, normalisation, rejeu sous chaque identité, ajout au graphe de chemins.
- **S2 — Écritures 3 phases opt-in.** `--allow-writes` + `--mutation-allowlist` + confirmation ; lecture avant/après côté victime ; variante tableau d'IDs.
- **S3 — BFLA sur les champs racine.** Champs Query/Mutation réservés (noms `admin*`, `internal*`, …) appelés par l'identité basse, avec contrôle anon.
- **S4 — Alias pour contourner une liste de refus naïve.** Si un champ est refusé, le retenter sous alias (technique WSTG) [S26].
- **S5 — Rejeu / régression.** `--save-plan` (plan de test JSON) et `--replay` pour retester après correctif.

### Later
- Subscriptions (`graphql-transport-ws`) cross-tenant [S30].
- Fragments `@defer` / livraison incrémentale.
- Serveur MCP étroit (idée gqlstrike-mcp), pont vers sessiondiff.
- Inférence de propriété automatique (qui possède quel objet) à partir de `me`.

---

## 6. Stack

- **Python ≥ 3.10**, existant : `httpx`, `click`, `rich`, `typing_extensions`.
- **Ajout proposé : `graphql-core`** (implémentation de référence Python) pour parser le SDL, construire un AST, générer des requêtes aliasées valides, gérer fragments, interfaces/unions (`... on Type`). Évite un générateur de requêtes maison fragile.
- Transport : `httpx.AsyncClient` existant (`proxy`, délais).
- Tests : `pytest` + `respx` (mock httpx) + fixtures de réponses enregistrées ; serveur GraphQL factice **en process** via `graphql-core` (pas de Docker, pas de labo vitrine) avec des politiques d'accès configurables : protégé partout, protégé sauf `node`, protégé sauf chemin imbriqué, public.
- Rapports : MD / JSON (existants) + SARIF 2.1.0 (écriture JSON simple, sans dépendance lourde).

---

## 7. Découpage en étapes de code (chaque étape = un commit, vraie date, branche `feature/authz`)

| # | Étape | Livrable testable |
| --- | --- | --- |
| 1 | **Identités + transport** : type `Identity`, envoi sous une identité donnée, masquage, `--anon` | `gqlstrike authz --help` ; tests mock httpx sur le basculement d'en-têtes et le masquage |
| 2 | **Modèle de schéma** : Query + types + interfaces/unions + arguments ; chargement introspection / SDL / suggestions | Tests sur fixtures d'introspection (schéma Relay avec `node`, schéma sans `node`) |
| 3 | **Récolte d'IDs + IDs globaux** : extraction depuis réponses, base64 `Type:id` | Tests unitaires décodage/encodage, dédoublonnage |
| 4 | **Graphe de chemins** : chemins directs, `node`, listes, imbriqués bornés | Tests : liste des chemins attendus pour un type donné |
| 5 | **Sonde aliasée + attribution par alias** : génération avec `graphql-core`, lecture `data`/`errors[].path` | Tests sur serveur factice en process : contrôle OK, direct refusé, `node` fuit |
| 6 | **Classification champ/chemin + contrôles** : BOLA, BOPLA, PUBLIC, INCONCLUSIVE | Tests : objet public non signalé, contrôle échoué = inconclusif, champ imbriqué sensible signalé |
| 7 | **Rapports + preuves** : matrice chemins × identités, MD/JSON/SARIF, curl + HTTP brut, couverture | Test qui relit les fichiers produits et vérifie la présence des preuves |
| 8 | **Should** : import HAR/Burp, écritures 3 phases opt-in, BFLA, alias anti-denylist, replay | Un commit par sous-feature |
| 9 | **Docs** : README (install Linux/macOS, exemples `127.0.0.1` uniquement, « cibles autorisées uniquement »), CI pytest | `pytest` vert en local |

Estimation : étapes 1–7 ≈ 1 semaine ; étape 8 ≈ 3–5 jours.

---

## 8. Trois différenciateurs pour le README

1. **« One object, every path. »** gqlstrike-authz énumère tous les chemins du graphe vers un objet (requête nommée, `node(id:)` Relay, listes, champs imbriqués) et les teste dans **une seule requête aliasée**, avec un alias de contrôle, pour montrer exactement quel chemin contourne le contrôle d'accès.
2. **Preuves champ par champ, pas des codes HTTP.** Verdict par alias et par chemin de champ (`organization.members[].email`), en lisant `data` et `errors` séparément ; contrôles **anonyme** et **objet propre** pour écarter les objets publics et les tests ratés.
3. **Dossier de preuve de mission.** Chaque finding sort avec la requête, les variables, les en-têtes masqués, la réponse, et un **curl / HTTP brut** rejouable dans Burp ; rapports MD, JSON et SARIF, plus la liste de ce qui n'a pas pu être testé.

(Rédaction README : vocabulaire neutre « tests autorisés / mission », exemples uniquement sur `127.0.0.1`.)

---

## 9. Sources

Toutes consultées le 4 décembre 2026. X en lecture publique (`search_posts_all`, posts depuis le 01/06/2026). Chiffres GitHub via l'API publique le 04/12/2026.

- [S1] GraphQL Foundation, *Authorization* — https://graphql.org/learn/authorization/
- [S2] Advisory API Platform, *GraphQL query operations security can be bypassed* (03/04/2025, CVE-2025-31481) — https://github.com/api-platform/core/security/advisories/GHSA-cg3c-245w-728m ; https://security.snyk.io/vuln/SNYK-PHP-APIPLATFORMGRAPHQL-9653021
- [S3] DEV Community, *GraphQL BOLA: One Object, Many Paths, and How to Prove the Gap* — https://dev.to/krishna_kumar_75bdf350b26/graphql-bola-one-object-many-paths-and-how-to-prove-the-gap-40n7
- [S4] Field Guides, *GraphQL IDOR* (champs imbriqués, `node()`, alias) — https://nrshafi.github.io/field-guides/idor/graphql/ ; HackTricks, *GraphQL API Security Testing* — https://hacktricks.wiki/en/pentesting-web/graphql.html
- [S5] X, @yogsec, 13/11/2026 et 14/11/2026, contournement via le résolveur `node(id:)` — https://x.com/yogsec/status/2121232918354051454 ; https://x.com/yogsec/status/2121635031735296189
- [S6] X, @suvendu__dash, 18/11/2026, « auth on every field, not just the top query » — https://x.com/suvendu__dash/status/2123050844417364452
- [S7] Praetorian, *Your API Has Authorization Bugs. Hadrian Finds Them.* (27/03/2026) — https://www.praetorian.com/blog/hadrian-api-authorization-testing/
- [S8] GitHub praetorian-inc/hadrian — 85 étoiles, créé 25/01/2026, push 03/12/2026 — https://github.com/praetorian-inc/hadrian
- [S9] Praetorian, *Vespasian* (03/04/2026) — https://www.praetorian.com/blog/vespasian-api-endpoint-discovery-tool ; https://github.com/praetorian-inc/vespasian (146 étoiles)
- [S10] DeepWiki, templates GraphQL de Hadrian — https://deepwiki.com/praetorian-inc/hadrian/5.2-graphql-templates ; runner GraphQL — https://deepwiki.com/praetorian-inc/hadrian/3.2-graphql-api-testing
- [S11] Escape, *Best GraphQL security tools in 2026* (16/07/2026, article commercial) — https://escape.tech/blog/best-graphql-security-tools/
- [S12] X, @keraattin, 26/10/2026, extensions Burp dont Autorize et InQL — https://x.com/keraattin/status/2114683170046034174
- [S13] GitHub D4mianWayne/autorize-ng — créé 22/10/2026 — https://github.com/D4mianWayne/autorize-ng
- [S14] GitHub JoyGhoshs/AuthMatrix-Reloaded — créé 25/08/2026 — https://github.com/JoyGhoshs/AuthMatrix-Reloaded
- [S15] Subcloak, *Find IDOR bugs from captured API traffic* (20/10/2026) — https://subcloak.com/blog/find-idor-bugs-from-captured-traffic
- [S16] Schemathesis, *Testing Object-Level Authorization* — https://schemathesis.readthedocs.io/en/stable/guides/object-level-authorization/
- [S17] GitHub Zakaria-Bigane/Cerberus — https://github.com/Zakaria-Bigane/Cerberus
- [S18] GitHub jbarach2012/AuthProbe — 183 étoiles, créé 14/07/2026 — https://github.com/jbarach2012/AuthProbe
- [S19] GitHub dolevf/graphql-cop — 703 étoiles — https://github.com/dolevf/graphql-cop
- [S20] GitHub assetnote/batchql — 424 étoiles — https://github.com/assetnote/batchql
- [S21] GitHub swisskyrepo/GraphQLmap — https://github.com/swisskyrepo/GraphQLmap
- [S22] GitHub doyensec/inql (schéma reconstruit depuis l'historique Burp) — https://github.com/doyensec/inql
- [S23] GitHub nikitastupin/clairvoyance — 1 563 étoiles — https://github.com/nikitastupin/clairvoyance
- [S24] X, @thehacktivator, 29/11/2026, Argus — https://x.com/thehacktivator/status/2126934726602571793 ; https://github.com/rootfaiyaz/argus
- [S25] Safeguard, *GraphQL Authorization: Resolver-Level Checks and Query Cost* — https://safeguard.sh/resources/blog/graphql-moves-authorization-into-every-resolver
- [S26] OWASP WSTG, *Testing GraphQL* (batching, alias) — https://wstg.owasp.org/latest/16-API_Testing/99-GraphQL/
- [S27] Spécification GraphQL, section *Response* (`path` d'erreur = clés de réponse / alias) — https://github.com/graphql/graphql-spec/blob/main/spec/Section%207%20--%20Response.md
- [S28] GraphQL Foundation, *Security* (breadth, alias, batch) — https://www.graphql.org/learn/security/
- [S29] X, @whotfbunny, 18/07/2026, mutations GraphQL avec plusieurs IDs — https://x.com/whotfbunny/status/2078412373829054706 ; X, @NinadMishra5, 15/07/2026 — https://x.com/NinadMishra5/status/2077323917954531370
- [S30] X, @XQOPTRX, 30/08/2026, CVE-2026-80223 ash_graphql, fuite cross-tenant via subscriptions — https://x.com/XQOPTRX/status/2094186434835992760
- X, @yogsec, 27/11/2026, BOLA via alias et fragments — https://x.com/yogsec/status/2126376416052977891
- X, @SiparSecurity, 29/08/2026, GQLRecon (field level authorization testing) — https://x.com/SiparSecurity/status/2093523709508390982
