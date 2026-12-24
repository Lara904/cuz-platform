# Limites connues

Limites assumées, à traiter plus tard. Ce ne sont pas des défauts de code mais des choix de périmètre
ou des contraintes de l'environnement de test.

## Entity Resolution (P2.5 / P2.6)

### Fusion réelle dans Neo4j : non implémentée
La décision « Fusionner » de l'interface de validation (`/graph/entity-resolution`) est **enregistrée**
(table PostgreSQL `er_decisions`, append-only, règle 4) mais **n'applique aucune fusion dans le graphe**.
L'API le signale : `graph_merge_applied: false`. Seul le GraphWriter écrit dans Neo4j (règle 1) et il n'a
ni type d'événement de fusion ni opération associée.

C'est un sujet d'architecture à part, à traiter plus tard, qui doit décider au minimum :
- la **fusion d'arêtes** : redirection des arêtes du nœud absorbé, déduplication, conflit de scores ;
- l'**historique des sources** : conserver la provenance de chaque nœud d'origine (sources,
  external_ids, scores) après fusion ;
- l'**annulation** : pouvoir défaire une fusion (donc ne pas supprimer le nœud absorbé sans trace).

### Taux de doublons < 2 % non démontrable à l'échelle actuelle
AcmeCorp compte 284 nœuds (le guide en suppose plus de 1000) et aucune paire de vérité terrain
(rien n'a été fusionné par P1.6). Le taux affiché (`duplicate_rate_basis: estimated_from_model`) est
estimé par le modèle, pas confirmé par un humain. Le graphe n'est pas gonflé de données fictives.

### Modèle partiellement entraîné
Seuls les u sont estimés sur les données réelles. Le prior (10 % de doublons, chiffre du guide pour P1.6)
et les m sont spécifiés : l'EM non supervisé est dégénéré sur si peu de doublons. Les m se recalibrent
avec `python -m packages.entity_resolution.probabilistic_resolver --tenant <t> --retrain-from-decisions`
dès que 20 paires au moins sont validées « merge ».

### Recall limité
Un doublon n'ayant qu'une seule preuve (IP seule, ou nom seul) n'est jamais fusionné automatiquement et
reste sous le seuil de revue (0,60) avec les priors actuels. Les noms d'une autre convention (suffixe
de domaine, schéma uniforme) ne sont pas vus.

### Critère « 100 paires traitées » (P2.6)
La file de revue d'AcmeCorp est vide (0 paire en zone grise). Des paires synthétiques ne sont pas
injectées : elles entreraient dans une table immuable et fausseraient le recalibrage.

## Pipeline événementiel (P2.7)

### Webhook Gitea : refuse tout tant qu'il n'est pas configuré (échec fermé)
`POST /api/v1/webhooks/gitea` répond 503 sans `GITEA_WEBHOOK_SECRET` : accepter des événements non signés
laisserait n'importe qui écrire dans le pipeline. Pour l'activer : définir `GITEA_WEBHOOK_SECRET` (et
`GITEA_URL`, `GITEA_ADMIN_TOKEN`) dans le secret `cuz-acmecorp-secrets`, puis relancer un scan Gitea, qui
met à jour les webhooks existants avec le secret. `CUZ_WEBHOOK_URL` doit être joignable DEPUIS Gitea
(`localhost:8000` par défaut ne l'est pas depuis le conteneur Gitea). Tenant fixé par
`CUZ_WEBHOOK_TENANT` (défaut acmecorp) ; résolution par org/dépôt prévue en P2.14.
Seul un push sur la branche par défaut rafraîchit le graphe ; create/delete/pull_request sont ignorés.
**Non vérifié en réel** : le chemin Gitea -> webhook -> graphe n'a été testé qu'avec des signatures et un
connecteur simulés, faute de secret et d'URL joignable dans l'environnement.

### Le pipeline événementiel n'est pas déployé sur le cluster
`python -m packages.ingestion.event_pipeline --tenant acmecorp` (watch Kubernetes + détection cloud)
tourne comme processus local. En faire un Deployment demande l'authentification in-cluster du connecteur
Kubernetes (il lit aujourd'hui un kubeconfig), non traitée ici.

### Ce que la latence mesurée recouvre
- `scripts/measure_ingest_latency.py` : publication du RawEvent -> nœud visible dans Neo4j, sur 100
  événements consécutifs et un tenant jetable (supprimé ensuite), précision ±50 ms. Ne couvre pas le délai
  source -> connecteur ni la latence réseau d'un vrai webhook.
- `EventPipeline.measure_p95_latency()` : délai connecteur -> bus seulement, pas le bout en bout.
- Cloud : le poll est à 30 s (`CLOUD_DETECTION_POLL_SECONDS`), donc la pire latence cloud est ≈ 30 s + le
  pipeline ; le critère (< 2 min) tient par construction, il n'a pas été mesuré sur 100 alertes réelles.

### Suppressions non propagées
Le watch Kubernetes ignore DELETED : le graphe ne supprime jamais de nœud, la fraîcheur décroît
(stale-detection P1.14). Un pod supprimé reste donc dans le graphe jusqu'à ce que sa fraîcheur le signale.

## Détection réactive (P2.8)

### Une règle déclenchée s'évalue sur tout le tenant
`MutationRouter` choisit *quelles* règles relancer, pas *sur quels nœuds*. Les règles Cypher prennent
`(session, tenant_id)` : une mutation USER relance IAM-001 sur tous les utilisateurs du tenant. Le gain
est sur le nombre de règles (21 → 1 à 5), pas sur le volume de données lues par règle.

### Seules les règles Cypher sont routées
OPA et les alertes cloud restent dans `DetectionRunner.run_all()`. Une mutation qui devrait violer une
policy OPA n'est donc vue qu'au prochain scan complet.

### Pas de clôture de finding sur mutation
Le routeur ne remonte que des findings ouverts, comme `run_all()`. Quand un utilisateur retrouve son MFA,
rien ne ferme le finding IAM-001 : il disparaît au recalcul, avec la conservation d'état de `findings.py`.

### CIS-004 (fraîcheur) est exclue du routage
`freshness_score < 0.2` dépend du temps, pas d'une mutation : elle reste au scan périodique
(`stale_detection`).

### Règles dormantes : NET-001 et plusieurs CIS
Elles lisent des propriétés (`port_22_exposed`, `tls_cert_expired`, …) que le writer ne promeut pas
(`NATIVE_PROMOTED_KEYS`) : elles ne matchent rien dans Neo4j, routées ou non. Leur entrée dans
`RULE_TRIGGERS` est prête pour le jour où la propriété sera produite, mais **NET-001 n'a pas pu être
validée sur un finding réel** : seul son routage (mutation SERVER) l'est.

**Mise à jour DEC-044** : les propriétés CIS sont désormais produites par un connecteur et promues
(source de chacune en commentaire dans `packages/detection/rules/cis.py`), et
`packages/detection/tests/test_cis_coverage.py` échoue si une règle CIS lit une propriété non promue.
Restent volontairement sans source :
- **CIS-009** (`image_signed`) : pas de politique de signature (clé/identité cosign de confiance)
  définie, donc aucun moyen honnête de dire qu'une image est « non signée ».
- **CIS-005** si l'app registration Entra n'a pas `GroupMember.Read.All` : le connecteur journalise
  un avertissement et n'émet aucun groupe.
- **CIS-008 / CIS-012** ne couvrent que l'authentification et le rate limiting **au niveau Ingress**
  (annotations nginx, Middlewares Traefik). Une authentification faite par l'application n'est pas
  observable. Un Middleware illisible rend la valeur inconnue (non promue), jamais `false`.
- Les Ingress ne sont collectés qu'au `pull_full` (réconciliation), pas par le watch temps réel.
- `crypto_scan` en mode scan réel (sslyze) : le mapper ne lit que le format simplifié des fixtures
  (`accepted_protocols`, `certificate.not_valid_after`…), pas la sortie JSON brute de sslyze. Écart
  antérieur à DEC-044, non corrigé ici.

### Table de correspondance maintenue à la main
`RULE_TRIGGERS` doit suivre les requêtes Cypher. Le test `test_triggers_cover_every_type_cited_in_rule_cypher`
échoue si une requête cite un `node_type`/`edge_type` absent de la table, mais ne voit pas une règle qui
dépend d'une propriété seule (ex. CIS-001) : ces entrées restent à relire.

### Ce que couvrent les mesures
- Réduction : 91,9 % sur 38 939 mutations du topic `cuz.graph.mutations.acmecorp` (21 requêtes par scan
  complet). Le topic ne contient que des NODE_UPDATED (rescans) : sur une création, SHADOW-IT-001 s'ajoute
  (CONTAINER ou STORAGE créé : 5 règles sur 21, soit 76 %, sous le critère de 80 %). Le critère tient sur
  le trafic réel observé, pas sur le pire cas.
- Délai : `scripts/measure_detection_latency.py`, 10 pertes de MFA sur un tenant jetable, chaîne complète
  bus → normalizer → writer → Neo4j → topic de mutations → `MutationConsumer` → `cuz.findings.{tenant}` :
  0,18 à 0,24 s, dont 0,2 s de fenêtre de regroupement du consumer. Mesure locale (Redpanda et Neo4j sur la
  même machine), sans latence source → connecteur.

### Consumer de production (`packages/detection/mutation_consumer.py`)
Lit `cuz.graph.mutations.{tenant}` en continu, évalue chaque lot de mutations (une fois par règle routée
et par lot, pas par mutation) et publie les nouveaux findings sur `cuz.findings.{tenant}`.
`python -m packages.detection.mutation_consumer --tenant acmecorp`, une réplica par tenant.
- Non déployé sur le cluster : aucun manifeste pour ce consumer, comme pour le writer et l'ingestion
  (processus local).
- Déduplication des findings déjà publiés en mémoire : un redémarrage republie une fois les findings encore
  ouverts. Un finding dont le contenu change sans changer (rule_id, nœuds) n'est pas republié.
- Un lot dont une règle échoue (Neo4j indisponible) est réessayé 3 fois (backoff 2 s, 4 s), puis ses
  événements vont en DLQ `cuz.graph.mutations.{tenant}.dlq` (reason `detection_failed:`) et l'offset
  avance. Aucun outil de rejeu de la DLQ n'existe : la DLQ est partagée avec le writer et l'ingestion.
- Si la livraison d'un finding échoue (broker injoignable), le process s'arrête sans commiter : il lui faut
  un superviseur qui le relance.
- Non lancé sur le tenant `acmecorp` réel : la validation live utilise un tenant jetable. Le comportement sous
  une rafale de dizaines de milliers de mutations n'est couvert que par les tests unitaires (lots de 40).

### Lien API ← `cuz.findings.{tenant}` (`services/api/findings_feed.py`)
L'API lit `cuz.findings.*` (abonnement par motif, tous les tenants) et ajoute chaque finding à son store via
`findings.ingest_reactive()`, sans attendre un recalcul. Validé avec un vrai uvicorn : perte de MFA →
visible dans `GET /findings` en 0,22 s (5 essais, un seul calcul complet, aucun `/refresh`) ; avec
`CUZ_FINDINGS_FEED=false`, le finding n'apparaît jamais (témoin négatif). Mesure locale.
- **Store en mémoire, par réplica** : chaque réplica de l'API a son propre store et son propre groupe
  Kafka (offset `latest`, sans commit) : il voit tous les messages mais ne rejoue pas l'historique. Un
  redémarrage vide le store ; le premier GET refait un calcul complet.
- **Un tenant jamais chargé n'est pas alimenté** : son premier calcul complet relit le graphe. Les findings
  arrivés *pendant* un calcul sont fusionnés dans le résultat.
- **`run_all()` reste la référence** : un recalcul (premier GET ou `/refresh`) remplace le store, donc un
  finding réactif que `run_all()` ne produit pas (OPA, alertes cloud, règle non routée) disparaît à ce moment.
  Rien ne ferme un finding réactif entre deux recalculs (cf. « pas de clôture de finding sur mutation »).
- **Aucune persistance** : l'état d'un finding (acquitté, faux positif) vit dans le store en mémoire ; seul
  l'audit trail PostgreSQL survit à un redémarrage. Une table des findings reste à faire, et rendrait le
  flux réactif durable et partagé entre réplicas.
- **Broker coupé** : l'API démarre et répond quand même (le flux journalise au plus une fois par minute) ;
  elle retombe sur le recalcul complet. Un finding publié pendant la coupure est perdu pour le store
  (pas de rejeu) jusqu'au prochain recalcul.
- Nouveaux topics (nouveau tenant) découverts en 10 s au plus (`topic.metadata.refresh.interval.ms`).
- `CUZ_FINDINGS_FEED=false` désactive le flux.

## Policies OPA : chargement garanti, échecs jamais silencieux

Avant : `load_policies()` n'était appelée par aucun code de production, et OPA répond HTTP 200 avec `{}` quand
une policy n'est pas chargée (par exemple après le redémarrage de son conteneur, qui les garde en mémoire).
Le client y lisait « aucune violation » : zéro finding OPA, zéro erreur.

Désormais (`packages/detection/opa_client.py`) :
- `ensure_policies()` compare les policies d'OPA au dépôt (texte exact) et recharge celles qui manquent ou
  diffèrent, avant chaque évaluation et au démarrage de l'API. La réparation est journalisée (WARNING).
- `evaluate_nodes()` lève `OPAError` (avec `partial_findings`) si OPA est injoignable, refuse une policy,
  répond sans champ `result` (package indéfini) ou répond en erreur. « Évalué, aucune violation »
  (`{"result": {}}`) reste distinct de « policy absente » (`{}`).
- `DetectionRunner.run_all_with_status()` renvoie `(findings, erreurs)` : l'échec d'OPA ou d'une règle Cypher
  ne fait pas tomber le calcul mais est dit. L'API l'expose dans `detection_errors` (`/findings/stats` et
  `/dashboard/stats`) et le dashboard affiche une bannière « Détection dégradée ».

Validé sur le conteneur OPA réel : sans aucune policy → 74 findings OPA après auto-réparation (0 avant) ;
policy périmée → rechargée seule ; OPA injoignable → findings Cypher conservés, erreur signalée, réponse
immédiate ; `test_opa_iam_policy_on_live_graph`, qui échouait, passe depuis un OPA remis à zéro.

Limites :
- **`GET /findings/` et l'export CSV ne portent pas le drapeau** : seuls les endpoints de stats et la bannière du
  dashboard le disent. Un client qui ne lit que la liste ne verrait pas la dégradation.
- **Les erreurs vivent en mémoire, par tenant, pour le dernier calcul complet** : elles ne disparaissent qu'au
  calcul complet suivant (premier GET après redémarrage ou `/refresh`), pas dès qu'OPA revient. Les findings
  réactifs (P2.8) ne les mettent pas à jour.
- **La détection réactive n'évalue toujours pas OPA** (cf. P2.8) : OPA n'est interrogé qu'à chaque calcul
  complet. Un OPA coupé entre deux calculs complets n'est vu qu'au suivant.
- **Un OPA injoignable arrête l'évaluation OPA au premier échec réseau** (inutile d'insister nœud par nœud) ;
  les erreurs HTTP isolées d'un package n'arrêtent pas les autres. Dans les deux cas l'erreur est remontée.
- **La comparaison est textuelle** : reformater un `.rego` sans en changer le sens provoque un rechargement.
  Elle ne détecte pas une policy dont la *logique* est fausse, seulement absente, refusée ou indéfinie.
- **Aucune persistance côté OPA** : le conteneur garde ses policies en mémoire, l'auto-réparation les remet.
  Les monter depuis le dépôt (`opa run --server /policies`) serait une protection en profondeur, non faite ici
  (changement d'infra).
- Le contrôle ajoute une requête `GET /v1/policies` par calcul complet.

## Inventaire cryptographique / CBOM (P2.16)

### Périmètre honnête : ce que `crypto_scan` scanne réellement, et ce qu'il ne scanne pas

**Scannable** (observé réellement, via sslyze/X.509, ou déjà lu par le connecteur Gitea) :
- versions TLS et suites de chiffrement effectivement acceptées par un endpoint réseau ;
- algorithme et taille de clé du certificat X.509 présenté par cet endpoint ;
- bibliothèques crypto déclarées dans les dépendances d'un dépôt (allowlist explicite dans
  `cbom_cli.CRYPTO_LIBRARY_NAMES`, pas une détection sémantique du code — une dépendance qui
  utilise la crypto sans porter un nom de la liste n'est pas vue, et la liste doit être enrichie
  manuellement au cas par cas).

**Non scannable** (jamais vérifié, toujours déclaratif) :
- le **chiffrement au repos** réellement appliqué par une base de données ou un provider cloud
  (chiffrement de disque, de volume, côté serveur). CUz ne l'interroge jamais et ne doit jamais le
  présenter comme couvert dans le CBOM ou ailleurs — un `retention_years` élevé sans chiffrement au
  repos vérifié reste un risque non mesuré par ce connecteur, seulement priorisé (inégalité de
  Mosca) sur l'axe rétention/migration.

### `retention_years` : posé manuellement, pas lu depuis une API MinIO native

MinIO n'expose aucune notion native de « durée de rétention métier » utilisable ici (l'Object Lock
MinIO régit l'immutabilité des objets, pas une politique de rétention documentaire). `MinIOMapper`
lit donc `attributes["retention_years"]` depuis un **tag de bucket** (`retention_years`), qui doit
être posé explicitement :

```
mc tag set local/acmecorp-archive "retention_years=10"
```

Tant que ce tag n'est pas posé sur `acmecorp-archive`, `attributes["retention_years"]` est absent et
`prioritize_storage_nodes()` ignore le bucket (aucune valeur par défaut inventée, même principe que
le reste du projet — cf. convention DICT ci-dessus).

### Endpoints scannés : catalogue de configuration, jamais une découverte réseau

`CryptoScanConnector` ne fait pas de network discovery et ne lit jamais Neo4j directement (RÈGLE 1,
docs/connector-interface.md) : il reçoit un catalogue d'endpoints déjà connus
(`tests/fixtures/acmecorp_crypto_endpoints.json` en local), chacun avec le `protected_node_id` du
nœud existant qu'il sécurise. Ce catalogue est un fait de configuration (quel domaine sert quel
actif), pas une lecture du graphe — contrairement au brouillon initial du guide Phase 2, qui faisait
lire les endpoints connus directement depuis Neo4j dans le connecteur, ce qui violait la RÈGLE 1.
Un endpoint réel non encore déclaré dans ce catalogue n'est simplement jamais scanné.

### CBOM : export à la demande, pas un flux continu

`python -m packages.connectors.crypto_scan.cbom_cli --tenant acmecorp` lit le graphe à l'instant T et
écrit `docs/cbom-export.json`. Il n'y a pas de republication automatique à chaque scan `crypto_scan` :
un changement de suite de chiffrement n'apparaît dans le CBOM qu'au prochain export manuel.

### Priorisation Mosca : aucun endpoint/affichage en continu, un script à la demande

`python -m packages.connectors.crypto_scan.mosca_cli --tenant acmecorp` lit les nœuds STORAGE réels
(`retention_years` doit être posé, cf. ci-dessus) et affiche le classement. Comme pour le CBOM,
rien ne republie ou n'affiche ce classement automatiquement ailleurs (API, dashboard) : c'est un
calcul à la demande, pas un flux.

## Accès IAM MinIO et OAUTH-LATERAL-001 (DEC-049)

Le connecteur MinIO lit, en plus des buckets, les utilisateurs IAM et leurs policies
(directes et via groupe) : `SERVICE_ACCOUNT -HAS_ROLE-> ROLE -ALLOWS-> STORAGE`, la chaîne
que lit OAUTH-LATERAL-001. Droits d'administration MinIO requis ; `MINIO_SCAN_IAM=false`
pour ne lire que les buckets (choix explicite). Une lecture IAM en échec fait échouer le
scan MinIO : jamais un inventaire IAM vide présenté comme complet.

Évaluation des policies, et ses limites :
- `Allow` avec une action `s3:*` sur un ARN de bucket (motifs `*` / `?` évalués contre les
  buckets réels) ; un `Deny` retire les actions qu'il couvre ;
- une instruction avec `Condition` (IP source, date...) est retenue et marquée
  `conditional` sur l'arête `ALLOWS` : non évaluable statiquement ; un `Deny`
  conditionnel ne retire rien ;
- non couverts : comptes de service (clés d'accès rattachées à un utilisateur, qui
  héritent de ses policies ou d'une policy en ligne), policies de bucket nominatives
  (seule la policy anonyme est lue, `is_public`), utilisateurs LDAP/OpenID.

Scénario AcmeCorp : `python tests/fixtures/setup_minio_iam.py` (compte svc-pipeline,
lecture seule sur acmecorp-public). Le jeton Gitea de `setup_gitea.py` ne donne aucun
accès à MinIO et n'alimente pas cette règle.

## Périmètre CMDB : SHADOW-IT-001 et /coverage (DEC-049)

Les deux ne portent que sur les éléments qu'une CMDB est censée déclarer
(`packages/detection/cmdb_scope.py`). Hors périmètre : identités (référentiel =
annuaire), composition logicielle (SBOM), inventaire cryptographique (CBOM), contrats,
et nœuds vus uniquement par une source déclarative (`manual`). `/coverage` renvoie
leur nombre à part (`out_of_cmdb_scope`). Un NodeType nouveau est dans le périmètre par
défaut : un oubli produit des alertes en trop, jamais un actif masqué.

## Droits des identités : rôles Entra, RBAC Kubernetes, IAM-PRIV-NO-MFA-001 (DEC-052)

**Entra ID.** Les rôles d'administration ACTIFS et leurs titulaires (utilisateurs, comptes
applicatifs, groupes « role-assignable ») sont lus (`/directoryRoles`, Directory.Read.All).
`is_admin` = rôle de la liste `PRIVILEGED_DIRECTORY_ROLES` (Global Administrator, Privileged
Role Administrator, Security / User / Application Administrator...), reconnu par identifiant
de modèle OU par nom. Non couverts : attributions « éligibles » PIM (licence Entra P2),
attributions limitées à une unité administrative, rôles personnalisés, rôles d'application
(appRoleAssignments). `permanent` n'est jamais posé : sans PIM, on ne sait pas si une
attribution active est limitée dans le temps (CIS-011 ne se déclenche donc pas sur Entra).
`ENTRA_SCAN_ROLES=false` pour ne pas lire les rôles ; un échec de lecture fait échouer le scan
Entra (jamais « aucun administrateur » par défaut).

**Kubernetes.** Les Role / ClusterRole et leurs bindings sont lus (ClusterRole `cuz-reader`
étendu, lecture seule). Une attribution = un nœud ROLE (rôle, portée) : le même ClusterRole
accordé sur tout le cluster à un compte et sur un namespace à un autre donne deux nœuds,
jamais un chemin qui élargirait la portée. Permissions évaluées : wildcard, rbac_escalation,
impersonate (=> `is_admin`), read_secrets, exec_pods, create_workloads, node_proxy
(`dangerous_permissions`). Écartés : bindings d'amorçage recréés par l'API server
(annotation `rbac.authorization.kubernetes.io/autoupdate: "true"`, ex. system:masters ->
cluster-admin). Non couverts : `resourceNames` (un droit limité à un objet nommé est compté
comme un droit sur la ressource : sur-estimation, jamais sous-estimation), utilisateurs
Kubernetes reliés à Entra (aucun identifiant commun : jamais de fusion par nom), appartenance
implicite des comptes de service aux groupes `system:serviceaccounts*`.

**Pod -> compte de service (`RUNS_AS`).** Posée seulement si le jeton du compte est monté
dans le pod (`automountServiceAccountToken` du pod différent de `false`). Le réglage du même
nom porté par le compte de service lui-même n'est pas lu : un jeton désactivé à ce niveau
est compté comme monté (sur-estimation assumée). Règle **K8S-POD-ADMIN-SA-001** (HIGH,
Tier 2) : pod qui peut utiliser le jeton d'un compte détenant un rôle `is_admin`. `K8S_SCAN_RBAC=false` pour ne pas lire le RBAC ; un échec
de lecture fait échouer le scan Kubernetes.

**IAM-PRIV-NO-MFA-001** (CRITICAL, Tier 4) : utilisateur actif dont `has_mfa` vaut
explicitement `false`, qui détient (directement ou via un groupe) un rôle `is_admin` ou un rôle
ouvrant une ressource `contains_pii`. Une identité dont le MFA est inconnu (utilisateur
Kubernetes) n'est jamais supposée sans MFA.

## Exhaustivité des sources : P2.18 à P2.24 (DEC-053)

Ces sous-phases prouvent que l'architecture absorbe chaque FAMILLE de source de la vision
produit, sur un outil représentatif et un périmètre de test (plan, encadré P2.20-24). Ce n'est
pas une couverture commerciale de tous les éditeurs.

**Enrichissement et arêtes par correspondance (socle commun).**
- Un nœud existant n'est enrichi, ou relié, que si EXACTEMENT un nœud correspond (nom, type,
  éventuellement UPN ou source). Zéro ou plusieurs : rien n'est écrit, c'est compté dans le
  bilan de `run_scan.py` (« Correspondances — … non résolu(s) »).
- Les enrichissements vivent dans `n.enrichments` (JSON par clé) et quelques propriétés natives
  en liste blanche (`ENRICHMENT_NATIVE_KEYS`) : un rescan de la source propriétaire ne les
  efface pas, mais ils ne sont pas non plus retirés si la source d'enrichissement disparaît
  (horodatage `enriched_at` dans chaque entrée).
- Au premier scan d'un graphe vide, une correspondance peut viser un nœud pas encore écrit
  (ordre des partitions Kafka) : non résolue à ce scan, résolue au suivant.
- Le GNN ne voit pas les enrichissements (il lit `attributes`) : choix assumé, les signaux
  d'enrichissement passent par les règles.

**P2.18 snapshot / mode dégradé.** Une source en panne ne fait rien disparaître du graphe
(DEC-048) : le mode dégradé rend visible que ses données datent du dernier scan réussi et
pointe le dernier snapshot. `run_scan.py` n'alimente `connector_status` que si `DATABASE_URL`
est défini. Snapshot = JSON gzip, pas Parquet.

**P2.19 shadow IT réseau / finance.** Détection limitée aux éditeurs du catalogue
`config/saas_catalog.json` (pas de threat intel tiers) ; applications installées localement
non vues (il faudrait un agent poste). Un paiement prouve un abonnement, pas un usage.

**P2.20 cloud public.** Azure en profondeur (Resource Graph : ressources + attributions RBAC) ;
AWS (Config) et GCP (Asset Inventory) en stubs sur fixtures, sans IAM. Exposition d'un compte
de stockage Azure : on lit `allowBlobPublicAccess`, pas l'ACL de chaque conteneur (plan de
données) -- `is_public` n'est jamais supposé. Groupes de ressources rattachés au compte.

**P2.21 observabilité.** Rattachement par labels Prometheus (`node`, `pod`) ou nom d'hôte de
`instance` ; une cible désignée par une IP seule n'est pas rattachée. Les ~80 serveurs CMDB
d'AcmeCorp sont fictifs : le périmètre de test est le cluster k3d.

**P2.22 réseau physique.** SNMP v2c (OID standard, LLDP) via `snmpbulkwalk`, ou export
fabricant (CSV). Pas de SNMPv3 ni de MIB propriétaire. AcmeCorp n'a pas d'équipement réel :
export fictif.

**P2.23 outil EA.** Rapprochement par nom normalisé (casse, espaces, tirets, points). Une
application EA inconnue devient un nœud `ea_tool` (déclaratif, hors SHADOW-IT) ; si elle
apparaît plus tard dans la CMDB sous un autre nom, c'est la résolution probabiliste (P2.5) qui
propose la paire à la validation humaine (P2.6).

**P2.24 gestionnaire de secrets.** Vault KV v2, métadonnées seulement (jamais `secret/data`,
vérifié par test). Rattachement par convention de chemin `secret/<application>/...`. Âge =
date de la version courante. Pas de lecture des moteurs dynamiques (database, PKI).
