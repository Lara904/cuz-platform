# Index vectoriel des embeddings GNN (P3.6, Qdrant)

## Ce qui est stocké

L'embedding **latent** de chaque nœud réel, en sortie de l'encodeur DOMINANT (`hid_dim`, 64 par
défaut). Ce n'est pas `CuzNode.embedding` (embedding texte 384-dim, entrée du modèle), qui reste
dans Neo4j. Aucun nœud synthétique n'est jamais indexé.

## Organisation

| Objet Qdrant | Rôle |
|---|---|
| `cuz_gnn_{tenant}__v{version_id}` | une collection par version de modèle, jamais modifiée après coup |
| `cuz_gnn_embeddings_{tenant}` | **alias** = « la collection du tenant », pointe vers la version servie |

- Le **registre P3.4 reste la source de vérité** : chaque version y stocke aussi
  `embeddings.npy` + `embedding_ids.json`. Qdrant est un index reconstructible.
- Bascule v1 → v2 : la v2 est indexée pendant que l'alias sert la v1, puis l'alias est re-pointé
  en un seul appel atomique, **après** la promotion dans le registre.
- Une version non promue (seuil AUC) est indexée, jamais servie.
- Qdrant garde la version servie + les 2 dernières versions non servies (rollback immédiat). Les
  plus anciennes sont retirées de Qdrant, jamais du registre.
- Distance cosinus : score Qdrant = similarité cosinus, comme `neighbors.json` (P3.5).

## Mise à jour automatique

1. `retrain_job.run_retrain` : embeddings → registre → collection de la version → promotion →
   bascule de l'alias. Une panne Qdrant ne bloque jamais la promotion (consignée dans
   `vector_index_error`).
2. Tâche Celery horaire (`retrain_tenant`) : après chaque passage, `sync_served_version` réaligne
   l'alias sur la version servie (Qdrant redémarré à vide, panne pendant un réentraînement,
   rollback). Un écart se résorbe en moins d'une heure.
3. `cli promote` (rollback) : l'alias suit, avec réindexation depuis le registre si besoin.

## Utilisation

- **Détection (findings GNN)** : les voisins des seuls nœuds signalés sont lus dans Qdrant (une
  requête groupée). Si l'index est désynchronisé ou injoignable, repli sur `neighbors.json` de la
  même version, signalé dans `detection_errors`. Source visible dans
  `metadata.nearest_neighbors_source`.
- **API** (Role.VIEWER, isolation tenant) :
  - `GET /api/v1/tenants/{tenant}/ml/embeddings/status`
  - `GET /api/v1/tenants/{tenant}/ml/embeddings/neighbors/{node_id}?k=5`
- **CLI** :
  ```bash
  python -m packages.ml.retraining.cli vector-status --tenant acmecorp
  python -m packages.ml.retraining.cli vector-sync   --tenant acmecorp
  python -m packages.ml.retraining.cli neighbors     --tenant acmecorp --node <node_id> -k 5
  python -m packages.ml.retraining.cli vector-bench  --tenant acmecorp --queries 200
  ```

## Configuration

| Variable | Défaut | Rôle |
|---|---|---|
| `QDRANT_URL` | (vide = désactivé) | ex. `http://localhost:6333` |
| `QDRANT_API_KEY` | — | instance avec authentification |
| `CUZ_QDRANT_TIMEOUT` | 10 | secondes |

Serveur **≥ 1.10** requis (Query API). `docker-compose` épingle `qdrant/qdrant:v1.21.0`, aligné sur
`qdrant-client==1.21.0`. Un serveur trop ancien est refusé avec un message explicite.

### Passage depuis l'image 1.8.4

Jusqu'à P3.6, aucun module n'écrivait dans Qdrant : le volume `qdrant_data` ne contient aucune
collection. Qdrant ne garantit la reprise du stockage qu'entre versions mineures consécutives ;
si le conteneur 1.21 refuse de démarrer sur l'ancien volume, le supprimer est sans perte :

```bash
docker compose -f infra/docker/docker-compose.yml stop qdrant
docker compose -f infra/docker/docker-compose.yml rm -f qdrant
docker volume rm docker_qdrant_data   # nom exact : docker volume ls | grep qdrant
docker compose -f infra/docker/docker-compose.yml up -d qdrant
```

## Limites

- Latence mesurée sur le serveur 1.21 local (10 000 points, 64 dims) : p95 ≈ 7 ms pour un top-5.
  Non mesurée sur un SI de taille réelle, ni sur un Qdrant distant.
- Les nœuds ajoutés au graphe après l'entraînement ne sont pas dans l'index avant le
  réentraînement suivant (404 sur l'API, absent des voisins).
- P3.12 (onboarding) ne doit pas créer de collection nommée `cuz_gnn_embeddings_{tenant}` : ce nom
  est l'alias. Rien n'est à provisionner avant le premier entraînement.
