# Gap analysis — Export DORA vs format officiel ESA (Register of Information)

**Phase** : Phase 2, P2.17. **Statut** : Gap analysis actée, scope réduit implémenté (pas de filing xBRL-CSV soumissible). Voir DEC-017 dans DECISIONS.md.

Ce document répond aux 2 premières étapes de P2.17 du guide (`CUz_Phase2_Guide_V3_Suite.docx`) :
récupérer les templates officiels ESA, comparer au schéma actuel, et documenter le scope réel.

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
changé entre versions (`RT.01.01` en 2023 → `RT.B_01.01` fin 2024). Avant toute soumission réelle,
Lara doit re-télécharger et relire elle-même l'Annexe I et le Data Model les plus récents
(liens dans `docs/known-limits.md`, section ajoutée) : je n'ai pas pu lire le `.docx` officiel de
l'Annexe de façon exhaustive (l'outil de lecture web de ce sandbox ne sait pas extraire le texte
d'un `.docx`, seulement le `.pdf`/HTML — voir §5), donc la liste ci-dessous n'est certainement
**pas complète** (10 templates niveau entité annoncés par plusieurs sources secondaires, seuls 6
ont pu être lus avec leur détail de champs).

Templates dont le détail de champs a pu être lu (via le PDF *Data Model for DORA RoI*) :

| Code | Nom | Champs clés (PK en gras) |
|---|---|---|
| B_01.01 | Entité maintenant le registre | **LEI (char20)**, nom, pays, type d'entité, autorité compétente, date de reporting |
| B_02.01 | Contrats — information générale | **N° de référence du contrat**, type de contrat, contrat englobant, devise, coût annuel |
| B_02.02 | Contrats — information spécifique | **(réf. contrat, LEI entité, code TPP, identifiant fonction, type de service, pays de prestation)** composite, + dates début/fin, préavis, loi applicable, localisation des données, sensibilité des données, niveau de dépendance |
| B_05.01 | Prestataires TIC tiers | **code d'identification du TPP (LEI/EUID/autre)**, nom légal, pays du siège, coût annuel, identifiant du parent ultime |
| B_06.01 | Identification des fonctions | **identifiant de fonction**, activité licenciée, nom de la fonction, **LEI entité**, évaluation de criticité, RTO, RPO, impact d'interruption |
| B_07.01 | Évaluation des services TIC | **(réf. contrat, code TPP, type de service)** composite, substituabilité, date du dernier audit, existence d'un plan de sortie, alternative identifiée |

Templates mentionnés mais non détaillés dans les sources trouvées : B_01.02/01.03 (périmètre de
consolidation, succursales), B_02.03 (contrats intra-groupe), B_03.xx/B_04.xx (non identifiés avec
certitude), B_08.01, B_99.01 (définitions des indicateurs propres à l'entité).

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

### 3.2 Écart de données : ce que le graphe CUz ne modélise pas du tout

Aucun concept de **contrat** n'existe dans le modèle de graphe CUz (`NodeType`/`EdgeType`,
`packages/core/models/enums.py`) : pas de nœud "contractual arrangement", pas de dates de
début/fin, pas de préavis, pas de loi applicable, pas de localisation des données. **Templates
B_02.01, B_02.02, B_02.03 sont donc intégralement hors de portée** sans un nouveau concept de
données (hors périmètre de ce ticket, cf. §4).

Aucun **registre LEI** n'existe non plus (ni pour le tenant/l'entité financière elle-même, ni pour
les prestataires tiers) : `services/api/models/tenant.py` n'a ni `lei`, ni `country`, ni
`entity_type`. **Templates B_01.01, B_01.02, B_01.03 sont hors de portée** (ils s'ouvrent tous sur
le LEI de l'entité qui maintient le registre).

### 3.3 Champs mappables aujourd'hui, avec leurs limites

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
un **numéro de référence de contrat** — qui n'existe pas (§3.2). Fabriquer une valeur à la place
(ex. réutiliser l'id du prestataire) créerait une fausse clé de contrat, ce que ce dépôt refuse par
principe (cf. DECISIONS.md, plusieurs décisions antérieures refusant de "fabriquer un résultat").
**B_07.01 est donc explicitement exclu du scope**, pas seulement incomplet.

---

## 4. Décision de scope (critère de sortie P2.17, point 3)

**Scope retenu : partiel, explicitement non soumissible.** Un nouveau module
`packages/compliance/dora_roi.py` et un nouvel endpoint `GET
.../compliance/dora/export/roi` produisent un **extrait CSV par table**, au format texte proche du
« plain CSV » officiel (en-têtes `cNNNN`, un fichier par template), couvrant uniquement :

- `b_05_01.csv` (prestataires tiers) — champs `c0010`/`c0020`/`c0050`/`c0080` ci-dessus.
- `b_06_01.csv` (fonctions) — champs `c0010`/`c0030`/`c0040`/`c0050` ci-dessus.

**Explicitement hors scope, et pourquoi** :

- B_01.xx, B_02.xx, B_07.01 : pas de concept LEI ni de concept contrat dans le graphe (§3.2/3.3) —
  nécessite un nouveau modèle de données, hors périmètre de ce ticket.
- Le paquet xBRL-CSV réel (zip, `META-INF/reportPackage.json`, `FilingIndicators.csv`,
  `parameters.csv`, `report.json`, taxonomie XBRL v2.0) : nécessite un processeur XBRL réel (ex.
  Arelle) et la décision, par un humain compétent DORA, des « filing indicators » (quels templates
  s'appliquent) — ce n'est pas quelque chose que le graphe peut décider seul.
- Validation LEI/EUID réelle contre GLEIF/BRIS : aucune donnée LEI n'existe à valider aujourd'hui ;
  une fonction de validation du **format** LEI (clé de contrôle ISO 17442, algorithme mod-97) est
  néanmoins ajoutée (`packages/compliance/dora_roi.py::is_valid_lei`), prête à être exercée une
  fois un vrai registre LEI alimenté — mais non connectée à GLEIF (accès réseau externe hors
  périmètre du sandbox, et aucune donnée réelle à vérifier aujourd'hui).
- Les ~4 autres templates niveau entité jamais lus en détail (§1) : non traités, faute d'avoir pu
  lire le texte exhaustif de l'Annexe I (§5).

Ce choix est documenté ici et dans DEC-017 (DECISIONS.md), conformément au critère de sortie :
*« scope réduit... avec raison consignée dans DECISIONS.md »*. L'ancien endpoint `/export/esa`
(P2.13) est conservé tel quel pour compatibilité (frontend, tests existants) mais sa docstring est
corrigée : il ne prétend plus être un « format ESA », ce qu'il n'a jamais été.

---

## 5. Ce qui n'a pas pu être fait ici — et comment le faire

Plusieurs limites techniques de cet environnement d'exécution empêchent d'aller plus loin
moi-même. Pour chacune, voici comment Lara peut la lever :

1. **Lire le texte intégral de l'Annexe I officielle (`.docx`)** : l'outil de récupération web de
   ce sandbox ne sait extraire que du texte HTML/PDF, pas le contenu d'un `.docx` Office (il renvoie
   des données binaires illisibles). → Télécharger
   `https://www.eba.europa.eu/sites/default/files/2024-10/a8c12add-070e-4e65-a898-ae612e842e63/JC%202024%2079%20-%20ESAs%20proposals%20for%20further%20changes%20to%20the%20Annex%20of%20the%20ITS%20on%20RoI.docx`
   et l'ouvrir dans Word/LibreOffice, ou le convertir en PDF puis le re-soumettre ; idem pour le
   PDF intégral *Final Report JC 2023 85* (2.92 Mo) si une lecture exhaustive page par page est
   nécessaire.
2. **Récupérer et installer le paquet de taxonomie XBRL v2.0**
   (`taxo_package_4.0_errata5.zip`, lien sur la page EBA « Preparations for reporting of DORA
   registers of information ») et un processeur capable de la charger (ex. **Arelle**, outil open
   source) pour valider un export contre les règles DPM réelles. Le sandbox n'a pas d'accès réseau
   sortant vers `eba.europa.eu` depuis le shell (liste blanche limitée à PyPI/npm/GitHub) ; ce
   téléchargement doit se faire depuis un poste avec accès internet normal.
3. **Obtenir un LEI** pour l'entité AcmeCorp (démonstration) et pour chaque prestataire tiers testé,
   via un **Local Operating Unit (LOU)** accrédité GLEIF (liste sur gleif.org) — démarche
   administrative et payante, à faire par Lara, pas par du code.
4. **Valider réellement un export contre les règles de qualité ESA** : nécessite soit de soumettre
   un fichier à l'infrastructure de reporting réelle des autorités compétentes (processus officiel,
   hors d'un sandbox de développement), soit d'utiliser le fichier *« Overview of technical checks,
   validation rules and business checks »* (xlsx, EBA, mis à jour 28/04/2025) avec un moteur de
   règles DPM — non fait ici, faute de ce fichier et d'un moteur de validation DPM dans ce dépôt.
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
| Export comparé champ par champ aux templates officiels et au DPM | ✅ Fait pour les 6 templates dont le détail de champs a pu être lu (§1, §3.3) ; 4 templates niveau entité non détaillés faute de lecture exhaustive du `.docx` source (§5.1) |
| Export passé avec succès dans les règles de validation publiques ESA | ❌ Non fait — nécessite le moteur de validation DPM réel et/ou un processeur XBRL (§5.2/5.4), absents de ce sandbox. Seule une validation **structurelle** interne (codes de colonnes, non-fabrication de clés, cohérence des types) est faite ici (tests `test_dora_roi_export.py`) |
| Écart documenté : export restructuré ou scope réduit motivé | ✅ Scope réduit implémenté et documenté ci-dessus (§4) + DEC-017 |
| Retour client/consultant DORA obtenu — ou noté comme non obtenu et pourquoi | ❌ Non obtenu — action humaine requise, voir §5 point 5 |
