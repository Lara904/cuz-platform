# Exhaustivité des sources : P2.18 à P2.24 (DEC-053)

Mise en place et vérification sur AcmeCorp. Tout se fait sans premier client : les sources
vivantes (Azure, Prometheus, Vault) tournent sur ton tenant Azure Free, ton cluster k3d et un
Vault local ; les sources « fichier » (logs sortants, notes de frais, export réseau, export
EA) utilisent des fixtures AcmeCorp, exactement comme le plan le prévoit.

| Sous-phase | Source | AcmeCorp | Activation |
| --- | --- | --- | --- |
| P2.18 | snapshot du graphe | Neo4j + cuz-model-store | `python -m packages.snapshots.cli export --tenant acmecorp` |
| P2.19 | logs sortants + notes de frais | fixtures | actif par défaut |
| P2.20 | cloud public | **abonnement Azure réel** (AWS/GCP : fixtures) | `CLOUD_GENERIC_PROVIDER=azure` |
| P2.21 | observabilité | **Prometheus dans k3d** | `PROMETHEUS_URL` |
| P2.22 | réseau physique | export fabricant (fixture) | actif par défaut |
| P2.23 | outil EA | export LeanIX/Ardoq (fixture) | actif par défaut |
| P2.24 | gestionnaire de secrets | **acme-vault local** | `ACME_VAULT_ADDR` + `ACME_VAULT_SCAN_TOKEN` |

## 1. Pré-requis

```bash
git checkout feat/p2.18-p2.24-exhaustivity && git pull
uv pip install -r requirements-dev.txt
```
Copier les nouvelles variables de `.env.example` (bloc « EXHAUSTIVITÉ DES SOURCES ») dans `.env`.

## 2. P2.20 : abonnement Azure (lecture seule)

1. Portail Azure → **Abonnements** → ton abonnement → **Contrôle d'accès (IAM)** → Ajouter une
   attribution de rôle → **Lecteur** (Reader) → membre : l'application **CUz Connector**.
2. Facultatif, pour avoir quelque chose à voir : un groupe de ressources `rg-acmecorp-prod`
   et un **groupe de sécurité réseau** (gratuit) avec une règle entrante `22` depuis `Any`.
3. `.env` : `CLOUD_GENERIC_PROVIDER=azure` (et `AZURE_SUBSCRIPTION_IDS` si plusieurs
   abonnements). Le connecteur réutilise `ENTRA_TENANT_ID / ENTRA_CLIENT_ID / ENTRA_CLIENT_SECRET`.

Attendu au scan : ligne `[cloud_generic/azure] N ressource(s), N mappée(s) (… %)`. Ton
attribution « Propriétaire » de l'abonnement remonte comme rôle admin : si le compte n'a pas
de MFA, IAM-PRIV-NO-MFA-001 le signale (aucune règle nouvelle).

## 3. P2.21 : Prometheus dans k3d

```bash
kubectl apply -f k8s/observability/prometheus.yaml
kubectl -n monitoring rollout status deploy/prometheus
kubectl -n monitoring port-forward svc/prometheus 9090:9090   # dans un autre terminal
```
`.env` : `PROMETHEUS_URL=http://localhost:9090`. Attendu : les 3 nœuds k3d (SERVER) et le
pod Prometheus (CONTAINER) enrichis (`scrape_healthy`).

## 4. P2.24 : Vault d'AcmeCorp

```bash
docker compose -f infra/docker/docker-compose.yml up -d acme-vault
# .env : ACME_VAULT_SCAN_TOKEN=$(openssl rand -hex 24)
python tests/fixtures/setup_acme_vault.py
```
Mode dev : à relancer après un redémarrage du conteneur. Attendu : backend, billing-api,
auth-gateway, crm-core, data-pipeline enrichis ; `legacy-fax` non rattaché (volontaire).
Les secrets viennent d'être créés : pour voir SECRET-STALE-001 sans attendre 180 jours,
lancer un scan avec `SECRET_STALE_DAYS=0` (puis revenir à 180).

## 5. Scan et vérifications

```bash
python scripts/run_scan.py
python -m packages.snapshots.cli export --tenant acmecorp
python -m packages.snapshots.cli status --tenant acmecorp
```
Dans les logs du scan, le bilan « Correspondances — » donne pour chaque source le nombre
d'enrichissements appliqués, de nœuds de repli créés et de cas non résolus.

Requêtes de contrôle (token admin, cf. DEC-013) :
```bash
TOKEN=$(curl -s -X POST http://localhost:8000/auth/token -d "username=admin&password=dev" | jq -r .access_token)
H="Authorization: Bearer $TOKEN"; T=http://localhost:8000/api/v1/tenants/acmecorp
curl -s -H "$H" $T/coverage | jq '{cmdb_coverage_pct, shadow_it}'
curl -s -H "$H" "$T/findings/?rule_id=SHADOW-IT-001" | jq -c '.[] | {affected_node_names, level: .metadata.shadow_level}'
curl -s -H "$H" "$T/findings/?rule_id=SECRET-STALE-001" | jq -c '.[] | {affected_node_names, metadata}'
curl -s -H "$H" $T/data-sources/status | jq
curl -s -H "$H" $T/snapshots | jq '.snapshots[0] | {snapshot_id, node_count, edge_count}'
```

## 6. Critères de sortie du plan

| Sous-phase | Critère | Comment le constater |
| --- | --- | --- |
| P2.18 | snapshot daté, manuel ou hebdomadaire ; source en échec -> dernier snapshot + date | `cli export`, beat Celery `cuz-graph-snapshot-weekly`, bandeau du dashboard (couper ServiceNow : mauvais secret dans `.env`, 2 scans, `CUZ_DEGRADED_AFTER_HOURS=0`) |
| P2.19 | SaaS non déclaré détecté par réseau ET paiements sur un seul nœud ; 2 niveaux | nœud `saas:notion` sources `network_egress` + `expense`, `shadow_level` |
| P2.20 | > 95 % de couverture ; stubs AWS/GCP sans erreur | log `cloud_generic/azure` ; `pytest packages/connectors/cloud_generic` |
| P2.21 | ≥ 80 % des SERVER du périmètre enrichis, aucun doublon | 3/3 nœuds k3d `scrape_healthy` ; aucun nouveau nœud SERVER |
| P2.22 | ≥ 1 switch, ≥ 1 pare-feu, liens visibles | 5 équipements NETWORK, arêtes `CONNECTS_TO` |
| P2.23 | ≥ 90 % de correspondance automatique ; écarts listés | bilan `ea_tool : 10 appliqué(s), 1 nœud(s) créé(s)` |
| P2.24 | ≥ 80 % des applis consommatrices corrélées ; aucune valeur stockée | bilan `secrets : 5 appliqué(s), …` ; test « never_requests_secret_values » |
