"""P3.6 : synchronisation registre de modèles (P3.4) -> index Qdrant.

Le registre est la source de vérité (poids, scores, voisins, embeddings) ;
Qdrant est un index reconstructible. Trois opérations :

- `index_version` : indexe les embeddings d'une version (collection dédiée), sans
  la servir -- appelé par le job de réentraînement AVANT la promotion ;
- `activate_version` : re-pointe l'alias du tenant -- appelé APRÈS la promotion
  dans le registre (et par `cli promote`, pour un rollback) ;
- `sync_served_version` : aligne Qdrant sur la version servie par le registre,
  quelle que soit la cause d'un écart (Qdrant redémarré à vide, panne pendant un
  réentraînement, rollback, version purgée de l'index). Idempotent : appelé par
  la vérification horaire Celery, un écart se résorbe tout seul en moins d'une heure.

Configuration (.env) :
    QDRANT_URL          ex. http://localhost:6333 ; absent ou vide = index désactivé
                        (choix de déploiement, comme CUZ_MODEL_STORE : jamais une panne)
    QDRANT_API_KEY      optionnel (instance Qdrant avec authentification)
    CUZ_QDRANT_TIMEOUT  secondes, défaut 10
"""

from __future__ import annotations

import logging
import os
from dataclasses import dataclass
from typing import Any

from qdrant_client import QdrantClient

from packages.ml.retraining.model_registry import ModelRegistry
from packages.ml.vectorstore.qdrant_store import QdrantNodeStore, VectorIndexError

logger = logging.getLogger(__name__)

# La Query API (query_points / query_batch_points) n'existe qu'à partir de Qdrant 1.10.
MIN_SERVER_VERSION = (1, 10)


def qdrant_client_from_env() -> QdrantClient | None:
    from dotenv import load_dotenv

    load_dotenv()
    url = os.getenv("QDRANT_URL", "").strip()
    if not url:
        return None
    return QdrantClient(
        url=url,
        api_key=os.getenv("QDRANT_API_KEY") or None,
        timeout=int(os.getenv("CUZ_QDRANT_TIMEOUT", "10")),
        # Vérifiée explicitement par require_compatible_server (message actionnable),
        # pas par l'avertissement générique du client à chaque instanciation.
        check_compatibility=False,
    )


def vector_store_from_env(tenant_id: str) -> QdrantNodeStore | None:
    client = qdrant_client_from_env()
    return None if client is None else QdrantNodeStore(client, tenant_id)


def server_version(client: QdrantClient) -> str:
    return str(client.info().version)


def require_compatible_server(client: QdrantClient) -> str:
    """Version du serveur, ou VectorIndexError si elle précède la Query API."""
    version = server_version(client)
    parts = version.split(".")
    try:
        major_minor = (int(parts[0]), int(parts[1]))
    except (IndexError, ValueError):
        return version  # format inattendu : on laisse la première requête trancher
    if major_minor < MIN_SERVER_VERSION:
        raise VectorIndexError(
            f"Qdrant {version} trop ancien : P3.6 exige >= "
            f"{MIN_SERVER_VERSION[0]}.{MIN_SERVER_VERSION[1]} (Query API). "
            "Mettre à jour l'image dans infra/docker/docker-compose.yml."
        )
    return version


def index_registry_version(registry: ModelRegistry, store: QdrantNodeStore, version_id: str) -> int:
    """Indexe dans Qdrant les embeddings enregistrés d'une version du registre."""
    loaded = registry.load_embeddings(store.tenant_id, version_id)
    if loaded is None:
        raise VectorIndexError(
            f"{store.tenant_id}/{version_id} : aucun embedding dans le registre (version "
            "antérieure à P3.6) -- réentraîner (`cli retrain --force`) pour l'indexer"
        )
    node_ids, matrix = loaded
    node_types = registry.load_embedding_node_types(store.tenant_id, version_id)
    return store.index_version(version_id, node_ids, matrix, node_types)


@dataclass
class SyncResult:
    tenant_id: str
    served_version_id: str | None
    active_before: str | None
    action: str  # no_served_version | in_sync | activated | indexed_and_activated

    def as_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "served_version_id": self.served_version_id,
            "active_before": self.active_before,
            "action": self.action,
        }


def sync_served_version(registry: ModelRegistry, store: QdrantNodeStore) -> SyncResult:
    served = registry.current_version_id(store.tenant_id)
    active = store.active_version_id()
    if served is None:
        return SyncResult(store.tenant_id, None, active, "no_served_version")
    if active == served:
        return SyncResult(store.tenant_id, served, active, "in_sync")
    action = "activated" if served in store.indexed_versions() else "indexed_and_activated"
    # Collection déjà présente : index_version vérifie seulement qu'elle est complète
    # (et la refait sinon) ; absente (purgée, Qdrant vidé) : reconstruite depuis le registre.
    index_registry_version(registry, store, served)
    store.activate_version(served)
    logger.info(
        "Qdrant %s : version servie alignée sur le registre (%s -> %s, %s)",
        store.tenant_id,
        active,
        served,
        action,
    )
    return SyncResult(store.tenant_id, served, active, action)
