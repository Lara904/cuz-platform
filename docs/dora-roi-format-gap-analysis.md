# Gap analysis — Export DORA vs format officiel ESA (Register of Information)

**Phase** : Phase 2, P2.17. **Statut** : scope étendu à un objectif de complétude pour la
structure réelle d'AcmeCorp (entité unique, sans groupe, sans succursale) — décision explicite de
Lara de construire le modèle de données manquant (LEI, contrats) plutôt que de garder le scope
réduit à 2 templates. Voir **DEC-018** dans DECISIONS.md (supersède le cadrage « scope réduit » de
DEC-017, conservé ci-dessous à titre d'historique §4.1).

Ce document répond aux étapes de P2.17 du guide (`CUz_Phase2_Guide_V3_Suite.docx`) : récupérer les
templates officiels ESA, comparer au schéma actuel, documenter le scope réel, et (§4) ce qui a été
construit pour viser la complétude.

**⚠️ Ce que « scope complet » veut dire ici, précisément** (cf. l'instruction de Lara : *« si on
dit qu'on couvre un scope complet il se doit d'être complet »*) : les **15 templates officiels
niveau entité sont tous produits**, aucun n'est silencieusement omis. Pour chacun, soit une donnée
CUz réelle le peuple, soit il est marqué vide avec une raison explicite et vérifiée :
`#NOT_APPLICABLE` (la structure réelle d'AcmeCorp — pas de groupe, pas de succursale, aucun code
personnalisé — rend le template sans objet, ce n'est pas un manque), ou `#NOT_COLLECTED` (le champ
est réglementairement pertinent mais aucune source CUz ne l'alimente aujourd'hui). Ce qui reste
hors de portée **du code** (taxonomie XBRL réelle, LEI réellement enregistrés, validation DPM,
retour client) est inchangé et documenté §5 — « scope complet » porte sur la couverture des
templates et des champs que le modèle de données CUz peut honnêtement renseigner, pas sur la
soumissibilité réelle du paquet.

---

## 1. Sources officielles utilisées

Récupérées par recherche web (pas d'accès direct EBA/ESMA/EIOPA depuis le sandbox d'exécution —
voir §5) le 2026-12-10 :

- **ITS adopté**, publié au Journal Officiel de l'UE : Règlement d'exécution CELEX:32024R2956.
- **Final Report JC 2023 85** (10/01/2024) — rapport final sur le projet d'ITS, inclut le gabarit
  Excel illustratif des templates.
- **Data Model for DORA RoI** (PDF, EBA, mise à jour avril 2025) — dictionnaire de champs par
  template (code colonne, nom, type, PK/FK/nullable).
- **EBA Filing Rules v5.5** (14/01/2025) — règles de structure du paquet xBRL-CSV.
- **Taxonomy package v2.0** (`taxo_package_4.0_errata5.zip`, mis à jour 21/03/2025) et **DPM
  Dictionary** (`dpm2_4_0_glossary_20250129.xlsx`) — Data Point Model v4.0.
- **Annex I — JC 2024 79** (modifications ultérieures de l'annexe de l'ITS) — liste des templates
  (`RT.B_01.01`, `RT.B_01.02`, ... préfixe `B_` = niveau entité, probablement `C_` = niveau
  (sous-)consolidé, non confirmé ici, cf. §5).
- **Guide CSSF (Luxembourg)** pour la soumission du RoI (23/04/2025) — structure concrète du zip
  xBRL-CSV (`META-INF/reportPackage.json`, `reports/b_xx.xx.csv`, `FilingIndicators.csv`,
  `parameters.csv`, `report.json`), catégories d'erreurs de validation les plus fréquentes.
- **BDO — "Demystifying the Legal Acts"** — résumé lisible de la liste des templates niveau
  entité (nommage `RT.01.01` sans préfixe `B_`, probablement une version de rédaction antérieure
  à l'Annex I final ; cf. §5 sur l'incertitude de versionnage).

**⚠️ Important** : ces documents ont évolué par itérations successives (consultation 2023 → final
report 2024 → changements d'annexe fin 2024 → DPM 4.0 2025) et le nommage exact des templates a
changé entre versions (`RT.01.01` en 2023 → `RT.B_01.01` fin 2024). Le `templateID` réel dans un
paquet xBRL-CSV utilise la forme **`B_xx.xx`** (sans préfixe `RT`), confirmé par une diapositive de
présentation officielle EBA : *« templateID start by "B_xx.xx" in accordance with the draft DPM
and not "RT_xx.xx" (contrary to the Final Report), but are the same »*. Convention reprise ici
pour le nommage des fichiers (`b_xx_xx.csv`).

**Mise à jour (DEC-018)** : la liste complète et confirmée des 15 templates niveau entité (table
« List of the templates » de l'Annexe I, source secondaire fiable springlex.eu qui reproduit le
texte officiel) est maintenant disponible — elle corrige et complète la liste partielle de la
version précédente de ce document (qui n'en détaillait que 6 sur une dizaine supposée) :

| Code | Nom | Portée pour AcmeCorp |
|---|---|---|
| B_01.01 | Entité maintenant le registre | Peuplé — entité elle-même |
| B_01.02 | Entités du périmètre de consolidation | Peuplé — 1 ligne (l'entité elle-même, pas de groupe) |
| B_01.03 | Liste des succursales | **`#NOT_APPLICABLE`** — pas de succursale |
| B_02.01 | Contrats — information générale | Peuplé — depuis les nœuds CONTRACT |
| B_02.02 | Contrats — information spécifique | Peuplé (partiellement — certains champs officiels restent `#NOT_COLLECTED`) |
| B_02.03 | Contrats intra-groupe | **`#NOT_APPLICABLE`** — pas de groupe |
| B_03.01 | Entités signataires côté entité financière | Peuplé — l'entité elle-même signe (pas de groupe) |
| B_03.02 | Prestataires TIC signataires | Peuplé |
| B_03.03 | Entités signataires pour fournir des services à d'autres entités du groupe | **`#NOT_APPLICABLE`** — pas de groupe |
| B_04.01 | Entités utilisatrices des services ICT | Peuplé (champ succursale `#NOT_APPLICABLE`) |
| B_05.01 | Prestataires TIC tiers | Peuplé — LEI réel si connu (`acmecorp_third_party_lei.csv`), sinon id interne |
| B_05.02 | Chaîne d'approvisionnement des services ICT | Peuplé — rang 1 uniquement (pas de sous-traitance modélisée) |
| B_06.01 | Identification des fonctions | Peuplé — LEI entité désormais réel (plus `#NOT_COLLECTED`) |
| B_07.01 | Évaluation des services ICT | Peuplé (partiellement — substituabilité/audit/alternative restent `#NOT_COLLECTED`, jamais déduits) |
| B_99.01 | Définitions des codes personnalisés | **`#NOT_APPLICABLE`** — aucun code "autre" utilisé dans cet extrait |

Détail des champs officiels confirmés par template (via le PDF *Data Model for DORA RoI* et les
Q&A EBA/EIOPA citées dans les recherches de ce ticket) :

| Code | Champs clés confirmés (PK en gras) |
|---|---|
| B_01.01 | **LEI (char20)**, nom, pays, type d'entité, autorité compétente, date de reporting |
| B_01.02 | **LEI**, type d'entité (c0040), hiérarchie au sein du groupe (c0050, obligatoire même hors groupe), LEI du parent direct (c0060) |
| B_01.03 | branche, pays, LEI de l'entité — confirmé légitimement vide si pas de succursale (Q&A EIOPA) |
| B_02.01 | **N° de référence du contrat**, type de contrat, contrat englobant, devise, coût annuel |
| B_02.02 | **(réf. contrat, LEI entité, code TPP, identifiant fonction, type de service, pays de prestation)** composite, + dates début/fin, préavis, loi applicable, localisation des données, sensibilité des données, niveau de dépendance |
| B_03.01 | LEI de l'entité signataire, réf. contrat ; une colonne supplémentaire dont l'usage exact reste incertain (une Q&A EBA elle-même demande « What is the extra column used for? », non résolue publiquement) |
| B_03.02 | réf. contrat, code d'identification du TPP ; colonne supplémentaire également incertaine (même type de Q&A non résolue) |
| B_04.01 | lien entité/succursale ↔ contrat ; une colonne n'est obligatoire que si l'entité est une succursale (Q&A EBA) |
| B_05.01 | **code d'identification du TPP (LEI/EUID/autre)**, nom légal, pays du siège, coût annuel, identifiant du parent ultime ; Q&A EBA confirme que les colonnes nom en alphabet latin ne sont obligatoires que pour une personne morale |
| B_05.02 | lien prestataire ↔ chaîne, rang (tier) ; Q&A EBA confirme que deux colonnes ne sont pas applicables au rang 1 |
| B_06.01 | **identifiant de fonction**, activité licenciée, nom de la fonction, **LEI entité**, évaluation de criticité, RTO, RPO, impact d'interruption |
| B_07.01 | **(réf. contrat, code TPP, type de service)** composite, substituabilité, date du dernier audit, existence d'un plan de sortie, alternative identifiée |

**Important sur les codes de colonnes `cNNNN`** : seuls B_05.01 et B_06.01 ont des codes `cNNNN`
vérifiés contre le PDF officiel et utilisés tels quels dans l'export (`packages/compliance/
dora_roi.py`). Pour tous les autres templates, l'export utilise des noms de colonnes descriptifs
(`snake_case`), **pas** un code `cNNNN` inventé — le mappage exact vers le DPM reste à confirmer
contre les gabarits Excel annotés officiels (§5, point 1), que ce sandbox ne peut toujours pas
télécharger. Présenter un code non vérifié comme officiel serait fabriquer un résultat.

---

## 2. État actuel du code (`dora_compliance.py` / `exports.py`)

Deux endpoints produisent aujourd'hui un **unique CSV plat**, une ligne par (prestataire ×
fonction supportée) :

```
GET /api/v1/tenants/{tenant_id}/exports/dora/ict-register         (P1.15)
GET /api/v1/tenants/{tenant_id}/compliance/dora/export/esa        (P2.13, réutilise le même CSV)
```

Colonnes (`exports.py::FIELDNAMES`) : `provider_name, provider_type, country, criticality,
exit_plan_status, supported_function, contract_end_date, substitutability, concentration_risk`.

**Vérification faite sur le code réel (grep complet de `packages/connectors/` et
`packages/loaders/`)** : parmi ces 9 colonnes, **5 ne sont alimentées par aucun mapper ni loader du
dépôt** — elles sont systématiquement vides (`attrs.get(key, "")` sur une clé jamais écrite) :

- `provider_type`, `country`, `contract_end_date`, `substitutability`, `concentration_risk`.

Seules `provider_name` (tp.name), `exit_plan_status` (propriété native, ServiceNowMapper) et
`supported_function` (arêtes SUPPORTS/DEPENDS_ON) sont réellement peuplées. `criticality` n'est
peuplé que sur le nœud `BUSINESS_FUNCTION`/`BUSINESS_PROCESS` lié (`criticality_raw`), jamais sur le
prestataire lui-même — la colonne `criticality` de ce CSV (lue sur le prestataire) est donc elle
aussi systématiquement vide.

**Conclusion n°1 (déjà plus grave que le format)** : même le CSV "métier" actuel contenait des
colonnes mortes avant ce travail. Ce n'est pas un problème nouveau introduit par P2.17, mais il
rendait la comparaison "champ par champ" avec le format officiel trompeuse si on l'avait faite sur
la seule lecture du code sans vérifier quelles colonnes sont réellement non vides en pratique.

---

## 3. Écarts avec le format officiel

### 3.1 Écart de structure (le plus important, avant même les champs)

| | Export actuel | Format officiel ESA |
|---|---|---|
| Forme | 1 CSV plat, 1 ligne par (prestataire × fonction) | Jusqu'à ~17 tables liées par clés étrangères (LEI, n° de contrat, identifiant TPP, identifiant fonction) |
| Paquet de soumission | Fichier unique téléchargé | Zip `LEI.IND_Pays_Version_DateRéférence_Horodatage.zip` avec `META-INF/reportPackage.json` + `reports/{b_xx.xx.csv, FilingIndicators.csv, parameters.csv, report.json}` |
| En-têtes de colonnes | Noms métier lisibles (`provider_name`...) | Codes `cNNNN` (ex. `c0010`) définis par le Data Point Model |
| Vocabulaire contrôlé | Chaînes libres | Valeurs d'énumération préfixées `eba_...` (listes déroulantes officielles) |
| Identifiants | Nom du prestataire en texte libre | LEI (ISO 17442, avec clé de contrôle) ou EUID obligatoires |
| Validation | Aucune | Règles de clé étrangère, règles DPM, vérification LEI/EUID contre GLEIF/BRIS |

Un export conforme n'est donc **pas un renommage de colonnes** du CSV actuel : c'est un artefact
d'une autre nature (paquet multi-tables xBRL-CSV avec un identifiant légal vérifiable), ce que le
guide anticipait déjà explicitement.

### 3.2 Écart de données (statut au moment de DEC-017) — depuis comblé, voir §4

Aucun concept de **contrat** n'existait dans le modèle de graphe CUz (`NodeType`/`EdgeType`,
`packages/core/models/enums.py`) : pas de nœud "contractual arrangement", pas de dates de
début/fin, pas de préavis, pas de loi applicable, pas de localisation des données. Les templates
B_02.01, B_02.02, B_02.03 étaient donc intégralement hors de portée.

Aucun **registre LEI** n'existait non plus (ni pour le tenant/l'entité financière elle-même, ni
pour les prestataires tiers) : `services/api/models/tenant.py` n'a toujours ni `lei`, ni `country`,
ni `entity_type` (ce choix de ne **pas** migrer le schéma Postgres du tenant est volontaire, voir
§4.2). Les templates B_01.01, B_01.02, B_01.03 étaient donc hors de portée.

**Ces deux lacunes sont comblées en DEC-018** (§4.2) par : (a) `NodeType.CONTRACT` (déjà réservé
dans `enums.py` depuis avant ce ticket, "Contract legacy", jamais utilisé — même pattern que
`CRYPTO_ASSET` réservé avant P2.16) + les edges `GOVERNED_BY`/`COVERS` (eux aussi réservés, jamais
utilisés) ; (b) une configuration d'entité (`tests/fixtures/acmecorp_roi_entity.json`) **plutôt
qu'une migration Postgres du tenant**, et un attribut `lei` ajouté aux nœuds THIRD_PARTY existants
via un loader dédié qui préserve les attributs déjà posés (`packages/loaders/
third_party_lei_loader.py`).

### 3.3 Champs mappables aujourd'hui, avec leurs limites

**Mise à jour DEC-020 (10/12/2026)** : les deux tableaux ci-dessous (B_05.01, B_06.01) utilisent
désormais les codes `cNNNN` réels pour **les 15 templates**, confirmés contre le gabarit officiel
annoté de l'EBA (*"20241217 Annotated Table Layout DORADORA 4.0.xlsx"*, fourni par Lara) et contre
le fichier officiel des valeurs de liste déroulante (*"List of possible values for all data fields
with drop downs"*). Le détail exhaustif, champ par champ, pour les 15 templates est désormais dans
les docstrings de chaque `build_b_xx_xx_rows()` de `packages/compliance/dora_roi.py` — ce qui suit
reste une vue d'ensemble, pas la liste complète.

Seuls deux templates ont un champ-clé qui correspond à une donnée réellement présente dans le
graphe aujourd'hui :

**B_05.01 (prestataires TIC tiers)**

| Champ officiel (code) | Donnée CUz | Fiabilité |
|---|---|---|
| `c0010` Identification code | `tp.id` (UUID interne CUz) | ⚠️ Ce n'est **ni un LEI ni un EUID** — le champ officiel attend un identifiant légal vérifiable. Marqué explicitement `type=INTERNAL_ID` dans l'export, jamais présenté comme LEI. |
| `c0050` Legal name | `tp.name` | Correct si le nom ServiceNow/CMDB correspond à la raison sociale légale — non garanti, jamais vérifié contre un registre externe. |
| `c0080` Country of HQ | `tp.attributes["country"]` | Jamais peuplé aujourd'hui (§2) → `#NOT_COLLECTED`. |
| Tous les autres champs (type de personne, coût annuel, parent ultime...) | — | `#NOT_COLLECTED` |

**B_06.01 (identification des fonctions)**

| Champ officiel (code) | Donnée CUz | Fiabilité |
|---|---|---|
| `c0010` Function identifier | `bf.id` (UUID interne) | Identifiant interne stable, pas un identifiant réglementaire officiel (il n'y en a pas de prescrit au-delà de "unique") — acceptable comme identifiant de ligne. |
| `c0030` Function name | `bf.name` | Correct. |
| `c0050` Criticality or importance assessment | dérivé de `bf.criticality_raw` | ⚠️ **Écart sémantique, pas seulement un renommage** : le vocabulaire interne CUz (`critical/high/medium/low`, hérité du champ ServiceNow `business_criticality`, 4 niveaux) ne correspond pas à la classification réglementaire DORA, qui est binaire ("fonction critique ou importante" au sens de l'Art. 3(29) DORA, évaluée selon des critères RTS spécifiques — continuité, impact, substituabilité, etc., pas une échelle de criticité IT générique). La conversion `high→probablement critique` est **une hypothèse de travail, jamais une classification réglementaire fiable** : exportée avec un suffixe `(non vérifié)` explicite, jamais comme une valeur d'énumération officielle `eba_...`. |
| `c0040` LEI of the financial entity | — | Hors de portée (§3.2) → `#NOT_COLLECTED` |
| Reste (activité licenciée, raisons, date d'évaluation, RTO, RPO, impact) | — | `#NOT_COLLECTED` |

**B_07.01 (évaluation des services TIC)** : la clé primaire de ce template est composite et inclut
un **numéro de référence de contrat**. Avec le concept CONTRACT désormais modélisé (§4.2), ce
template **est peuplé** (réf. contrat réel, code TPP réel/LEI si connu, type de service) — mais
les champs de jugement humain (substituabilité, date du dernier audit, alternative identifiée)
restent `#NOT_COLLECTED`, jamais déduits automatiquement : ce dépôt refuse par principe de
"fabriquer un résultat" (cf. DECISIONS.md).

---

## 4. Décision de scope (critère de sortie P2.17, point 3)

### 4.1 Historique — scope initial (DEC-017, superseded)

La première version de ce travail retenait un **scope partiel, explicitement non soumissible** :
seuls `b_05_01.csv` et `b_06_01.csv` étaient produits, faute de concept LEI/contrat dans le graphe.
Lara a explicitement demandé d'aller plus loin : *« le retour client on oublie car impossible pour
l'instant, mais si on dit qu'on couvre un scope complet il se doit d'être complet »*, et a choisi,
face au choix donné, de **construire le modèle de données manquant (LEI, contrats) pour viser un
scope complet** plutôt que de garder ce scope réduit. Cette section historique est conservée pour
traçabilité ; §4.2 décrit ce qui a réellement été construit.

### 4.2 Scope retenu (DEC-018) : les 15 templates, pour la structure réelle d'AcmeCorp

**Modèle de données ajouté** (packages et fixtures nouveaux pour ce ticket) :

- `NodeType.CONTRACT` (déjà réservé dans `enums.py`, jamais utilisé avant ce ticket) + les edges
  `GOVERNED_BY` (CONTRACT → THIRD_PARTY, le prestataire) et `COVERS` (CONTRACT → BUSINESS_FUNCTION/
  BUSINESS_PROCESS, la fonction couverte, optionnelle) — également déjà réservés, jamais utilisés.
- `packages/loaders/contract_loader.py` : charge `tests/fixtures/acmecorp_contracts.csv` (2
  contrats de démonstration : Acme-Payment-SaaS ↔ Paiement client, Acme-HR-SaaS ↔ Onboarding
  fournisseur), avec les mêmes garde-fous que `business_process_loader.py` (P1.16) — alimentation
  manuelle assumée, résolution par le graphe existant, jamais un lien fabriqué.
- `packages/loaders/third_party_lei_loader.py` : pose un LEI connu sur un nœud THIRD_PARTY
  existant, depuis `tests/fixtures/acmecorp_third_party_lei.csv`. **Point d'attention documenté
  dans le code** : `UPSERT_NODE_CYPHER` (`packages/graph/writer.py`) écrase `attributes` en entier
  à chaque mise à jour (`ON MATCH SET n.attributes = $attributes_json`) — ce loader lit donc
  d'abord l'état complet du nœud et republie tous ses attributs existants, LEI ajouté en plus,
  jamais un remplacement partiel qui effacerait silencieusement `vendor`/`criticality_raw`/etc.
- `tests/fixtures/acmecorp_roi_entity.json` : métadonnées de l'entité financière elle-même (LEI,
  nom, pays, type, autorité compétente). **Choix volontaire** : une configuration humaine
  maintenue par l'équipe conformité (même pattern que `acmecorp_crypto_endpoints.json`, P2.16),
  **pas** une migration du schéma Postgres `tenants` — éviter de coupler ce ticket à un changement
  de schéma d'un service différent (`services/api/routers/tenants.py`), hors périmètre immédiat et
  risqué sans tests d'intégration Postgres déjà en place pour ce routeur.
- Les LEI de ces deux fixtures (`TESTACMECORP00000157`, `TESTACMEPAYSAAS00010`,
  `TESTACMEHRSAAS000089`) sont des **valeurs de test** : structurellement valides (passent le
  checksum ISO 17442, `is_valid_lei`), mais **ne sont pas enregistrées auprès d'un LOU GLEIF réel**
  — marqué explicitement dans chaque fichier et dans le README du zip exporté.

**Export** (`packages/compliance/dora_roi.py`, réécrit) : un fichier CSV pour **chacun des 15
templates confirmés §1**, systématiquement — jamais un template omis silencieusement :

- 10 templates peuplés depuis une donnée CUz réelle (graphe + configuration d'entité) :
  B_01.01, B_01.02, B_02.01, B_02.02, B_03.01, B_03.02, B_04.01, B_05.01, B_05.02, B_06.01, B_07.01
  (11, en comptant B_07.01 désormais atteignable).
- 4 templates légitimement vides (`#NOT_APPLICABLE`) car sans objet pour la structure réelle
  d'AcmeCorp : B_01.03 (pas de succursale), B_02.03 (pas de groupe), B_03.03 (pas de groupe),
  B_99.01 (aucun code personnalisé utilisé).

**Toujours explicitement hors scope, et pourquoi** (inchangé par rapport à DEC-017) :

- Le paquet xBRL-CSV réel (zip, `META-INF/reportPackage.json`, `FilingIndicators.csv`,
  `parameters.csv`, `report.json`, taxonomie XBRL v2.0) : nécessite un processeur XBRL réel (ex.
  Arelle) et la décision, par un humain compétent DORA, des « filing indicators » (quels templates
  s'appliquent) — ce n'est pas quelque chose que le graphe peut décider seul.
- Validation LEI/EUID réelle contre GLEIF/BRIS : les LEI de ce dépôt sont des valeurs de test
  (ci-dessus) ; `is_valid_lei` valide le **format** (clé de contrôle ISO 17442), pas
  l'enregistrement réel — cela nécessiterait un appel réseau à l'API GLEIF, hors de portée ici.
- Plusieurs champs officiels par template restent `#NOT_COLLECTED` faute de source CUz (ex. type
  d'arrangement B_02.01, stockage des données B_02.02, substituabilité/date d'audit B_07.01, valeur
  de dropdown "hiérarchie dans le groupe" B_01.02) — jamais déduits ou fabriqués.
- ~~Les codes `cNNNN` exacts des templates autres que B_05.01/B_06.01 restent à confirmer contre les
  gabarits Excel annotés officiels~~ **Résolu en DEC-020** : les 15 templates utilisent désormais
  leurs codes `cNNNN` réels et libellés officiels exacts, confirmés contre le gabarit annoté EBA
  fourni par Lara (§5, point 1 mis à jour).

Ce choix est documenté ici et dans DEC-018 (DECISIONS.md), qui supersède DEC-017. L'ancien
endpoint `/export/esa` (P2.13) est conservé tel quel pour compatibilité (frontend, tests
existants) mais sa docstring reste corrigée : il ne prétend pas être un « format ESA ».

---

## 5. Ce qui n'a pas pu être fait ici — et comment le faire

Plusieurs limites techniques de cet environnement d'exécution empêchent d'aller plus loin
moi-même. Pour chacune, voici comment Lara peut la lever :

1. **Lire le texte intégral de l'Annexe I officielle (`.docx`)** : l'outil de récupération web de
   ce sandbox ne sait extraire que du texte HTML/PDF, pas le contenu d'un `.docx` Office (il renvoie
   des données binaires illisibles). « Annexe I », concrètement, est le document *« JC 2024 79 —
   ESAs' proposals for further changes to the Annex of the ITS on Register of Information »*
   (ESAs = EBA/ESMA/EIOPA), qui contient la liste officielle des templates et leurs instructions
   détaillées — c'est le texte dont ce rapport ne cite que des extraits secondaires (springlex.eu,
   Q&A EBA/EIOPA, PDF *Data Model*). → Télécharger
   `https://www.eba.europa.eu/sites/default/files/2024-10/a8c12add-070e-4e65-a898-ae612e842e63/JC%202024%2079%20-%20ESAs%20proposals%20for%20further%20changes%20to%20the%20Annex%20of%20the%20ITS%20on%20RoI.docx`
   et **l'envoyer directement dans cette conversation** (pièce jointe, pas un lien) : un fichier
   uploadé est lu avec de vrais outils de lecture de document (`.docx`/`.xlsx` compris), ce qu'une
   simple récupération d'URL ne permet pas — je pourrai alors vérifier précisément les codes de
   colonnes `cNNNN` qui restent non confirmés dans ce document (§1). Idem pour le PDF intégral
   *Final Report JC 2023 85* si une lecture exhaustive est utile.
   **Mise à jour DEC-019 (10/12/2026)** : Lara a envoyé l'**Annexe 2** de l'ITS (*"list of
   licenced activities ... mapped to financial entity types"*, `.xlsx`) — un document réel et
   officiel, mais **différent** de l'Annexe I demandée ci-dessus (l'Annexe 2 ne couvre que la
   liste déroulante des types d'entité/activités licenciées, pas les 15 templates eux-mêmes).
   Elle a aussi envoyé un PDF *"EBA Roadmap on strengthening the prudential framework"* qui s'est
   avéré sans rapport avec DORA (document CRD/CRR pour établissements de crédit, probablement une
   confusion de page sur le site EBA). Ce que l'Annexe 2 a permis de corriger concrètement : (a)
   les codes officiels `eba_CT:xNNN` du champ "type d'entité financière", désormais utilisés dans
   B_01.01/B_01.02 (`ENTITY_TYPE_TO_EBA_CODE` dans `dora_roi.py`) ; (b) la colonne `c0020` de
   B_06.01 ("Type of licenced activity"), omise jusqu'ici, maintenant présente (NOT_COLLECTED,
   faute de donnée CUz au niveau fonction).
   **Mise à jour DEC-020 (10/12/2026)** : Lara a fourni exactement le document qui manquait — le
   "Reporting technical package" annoté officiel (*"20241217 Annotated Table Layout DORADORA
   4.0.xlsx"*, un fichier par famille de reporting EBA, celui-ci spécifique à DORA), plus le
   fichier officiel des valeurs de liste déroulante (*"List of possible values for all data fields
   with drop downs"*). Les deux ont permis de confirmer, pour **les 15 templates**, les codes
   `cNNNN` réels et leur ordre officiel (remplaçant les noms de colonnes descriptifs devinés), et
   d'appliquer des transformations déterministes vérifiées (code pays `eba_GA:`+ISO2, devise
   `eba_CU:`+ISO4217, type de service TIC SaaS→`eba_TA:S19`, type d'arrangement
   standalone→`eba_CO:x1`, nature d'entité "pas une succursale"→`eba_ZZ:x839`, colonne "Link" de
   B_03.01→`"true"`) là où un mappage honnête existe, et `#NOT_COLLECTED` partout où la
   correspondance serait un jugement de fond plutôt qu'un renommage (sensibilité des données,
   niveau de dépendance, évaluation de criticité officielle B_06.01 `c0050`, type de service
   `cloud_computing_services` ambigu). Détail complet par champ : docstrings de
   `packages/compliance/dora_roi.py`. Le besoin d'un document source supplémentaire pour ce point
   précis est donc levé ; les points 2 à 5 ci-dessous restent entiers.
2. **Récupérer et installer le paquet de taxonomie XBRL v2.0**
   (`taxo_package_4.0_errata5.zip`, lien sur la page EBA « Preparations for reporting of DORA
   registers of information ») et un processeur capable de la charger (ex. **Arelle**, outil open
   source) pour valider un export contre les règles DPM réelles. Le sandbox n'a pas d'accès réseau
   sortant vers `eba.europa.eu` depuis le shell (liste blanche limitée à PyPI/npm/GitHub) ; **ce
   télécharger directement et me l'envoyer en pièce jointe ne suffirait pas non plus** à résoudre
   ce point complètement : un paquet de taxonomie XBRL n'est pas un simple document texte, c'est un
   ensemble de schémas/linkbases destiné à être chargé par un moteur comme Arelle — même en le
   recevant, construire ou intégrer un tel moteur de validation réelle serait un chantier
   d'ingénierie supplémentaire distinct de ce ticket, pas quelque chose qu'une lecture de fichier
   résout à elle seule.
3. **Obtenir un LEI réel** pour l'entité AcmeCorp et pour chaque prestataire tiers — démarche
   administrative, à faire par Lara (pas par du code) :
   a. Choisir un **Local Operating Unit (LOU)** accrédité GLEIF — liste officielle sur
      `https://www.gleif.org/en/about-lei/get-an-lei-find-lei-issuing-organizations` (ex. London
      Stock Exchange/UnaVista, Bloomberg, Insee/SIREN en France via un partenaire local, etc.).
   b. Soumettre une demande en ligne sur le site du LOU choisi : raison sociale légale, adresse du
      siège, forme juridique, et généralement un justificatif de l'identité du signataire autorisé
      à agir pour l'entité (type extrait Kbis en France, ou équivalent).
   c. Payer les frais d'enregistrement (variable selon le LOU, de l'ordre de 50 à 100 € la première
      année, puis une redevance annuelle de renouvellement similaire) — le LEI n'est valide que si
      renouvelé chaque année.
   d. Délai habituel : de quelques heures (LOU automatisés avec vérification par registre national)
      à quelques jours ouvrés (vérification manuelle).
   e. Une fois reçu, le LEI est un code de 20 caractères conforme ISO 17442 — il peut remplacer
      directement la valeur de test dans `tests/fixtures/acmecorp_roi_entity.json` (`lei`) et dans
      `tests/fixtures/acmecorp_third_party_lei.csv` (par prestataire). `is_valid_lei()` dans
      `packages/compliance/dora_roi.py` vérifie que le format/la clé de contrôle sont corrects,
      mais ne vérifie pas (et ne peut pas vérifier sans accès réseau à l'API GLEIF) qu'il est
      réellement enregistré.
4. **Valider réellement un export contre les règles de qualité ESA** — deux options concrètes,
   sans écrire soi-même un moteur de validation DPM complet (hors de portée raisonnable ici) :
   a. **Passer par un consultant ou un prestataire spécialisé DORA/RoI** qui dispose déjà d'un
      outil de validation DPM/XBRL (plusieurs cabinets d'audit et éditeurs logiciels proposent ce
      service clé en main — c'est l'option la plus rapide et la plus fiable).
   b. **Utiliser le fichier *« Overview of technical checks, validation rules and business
      checks »*** (xlsx, EBA, mis à jour 28/04/2025, disponible sur la page EBA dédiée au RoI) avec
      un outil comme **Arelle** (open source, lit les taxonomies XBRL et applique les règles de
      validation) — nécessite de télécharger ce fichier et la taxonomie (point 2 ci-dessus) sur un
      poste avec accès internet, puis d'installer et configurer Arelle localement ; je peux aider à
      écrire le script d'automatisation une fois ces fichiers disponibles en pièce jointe, mais
      l'exécution de la validation elle-même devra se faire hors de ce sandbox (pas d'accès réseau
      sortant vers l'EBA, et Arelle n'est pas installé ici aujourd'hui).
5. **Retour d'un vrai client pilote ou consultant DORA** (critère de sortie P2.17, point 5, et
   dernier point du critère de sortie d'origine P2.13) : par construction, ceci ne peut venir que
   d'une démarche humaine de Lara — contacter un cabinet de conseil DORA, ou un client pilote
   disposant déjà d'un programme de conformité DORA, et leur soumettre cet extrait (ou le CSV
   existant) pour retour. **Non obtenu à ce jour** — aucune réponse ou contact noté dans ce
   dépôt/ces décisions à la date de rédaction (2026-12-10).

---

## 6. Critères de sortie P2.17 — statut

| Critère | Statut |
|---|---|
| Export comparé champ par champ aux templates officiels et au DPM | ✅ Les 15 templates niveau entité sont identifiés et comparés (§1) ; **DEC-020** : les codes `cNNNN` exacts et libellés officiels sont désormais confirmés pour les **15 templates** (gabarit annoté EBA + fichier des valeurs de liste déroulante fournis par Lara), remplaçant les noms descriptifs devinés utilisés jusqu'ici pour 13 d'entre eux |
| Export restructuré pour le format officiel (ou scope réduit motivé) | ✅ Restructuré en 15 tables distinctes (une par template), avec distinction explicite `#NOT_APPLICABLE` (structure réelle d'AcmeCorp) vs `#NOT_COLLECTED` (donnée réglementaire non alimentée) — DEC-018 supersède le scope réduit de DEC-017 |
| Export passé avec succès dans les règles de validation publiques ESA | ❌ Non fait — nécessite le moteur de validation DPM réel et/ou un processeur XBRL (§5.2/5.4), absents de ce sandbox. Seule une validation **structurelle** interne (codes de colonnes, non-fabrication de clés, cohérence des types, 15/15 templates présents) est faite ici (`test_dora_roi.py`, `test_dora_roi_export.py`) |
| Retour client/consultant DORA obtenu — ou noté comme non obtenu et pourquoi | ❌ Non obtenu — action humaine requise, voir §5 point 5 (inchangé, Lara a explicitement demandé de laisser ce point de côté pour l'instant) |
