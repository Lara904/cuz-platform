# services/api/routers/ml_embeddings.py
"""
Index vectoriel des embeddings latents GNN d'un tenant (P3.6, Qdrant).

  GET /api/v1/tenants/{tenant_id}/ml/embeddings/status
      → version indexée (alias Qdrant) vs version servie (registre P3.4), nombre de points
  GET /api/v1/tenants/{tenant_id}/ml/embeddings/neighbors/{node_id}?k=5
      → les k nœuds les plus proches dans l'espace latent (recherche ANN), durée en ms

Lecture seule, même garde-fou que ml_models.py : isolation tenant au niveau du
router, Role.VIEWER par endpoint. Le tenant de l'URL est validé avant de composer
un nom de collection (jamais de collection d'un autre tenant). Destiné à l'analyse
manuelle (« à quoi ressemble ce nœud ? ») et à la future planification (P3.7+).
"""

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, status
from fastapi.concurrency import run_in_threadpool

from packages.ml.vectorstore.qdrant_store import MAX_K, QdrantNodeStore, VectorIndexError
from services.api.middleware.auth import Role, TokenData, require_role, require_tenant_scope
from services.api.routers import ml_models

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/ml/embeddings",
    tags=["ml-embeddings"],
    dependencies=[Depends(require_tenant_scope())],
)


def get_store(tenant_id: str) -> QdrantNodeStore | None:
    from packages.ml.vectorstore.sync import vector_store_from_env

    return vector_store_from_env(tenant_id)


def node_names(tenant_id: str, node_ids: list[str]) -> dict[str, str]:
    """Noms actuels des nœuds (Neo4j). Un nœud supprimé du graphe depuis
    l'entraînement n'a plus de nom : il est renvoyé avec `name: null`."""
    from packages.graph.client import Neo4jClient

    with Neo4jClient.get_driver().session() as session:
        rows = session.run(
            "MATCH (n:CuzNode {tenant_id: $t}) WHERE n.id IN $ids RETURN n.id AS id, n.name AS name",
            t=tenant_id,
            ids=node_ids,
        ).data()
    return {r["id"]: r["name"] for r in rows}


def _store_or_error(tenant_id: str) -> QdrantNodeStore:
    try:
        store = get_store(tenant_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    if store is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Index vectoriel non configuré (QDRANT_URL)",
        )
    return store


def _unavailable(e: Exception) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Index vectoriel indisponible"
    )


@router.get("/status")
async def index_status(
    tenant_id: str,
    _user: TokenData = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    store = _store_or_error(tenant_id)
    try:
        st = await run_in_threadpool(store.status)
    except Exception as e:
        raise _unavailable(e) from e
    served: str | None = None
    try:
        served = await run_in_threadpool(ml_models.get_registry().current_version_id, tenant_id)
    except Exception:  # noqa: BLE001 -- registre indisponible : on le dit, sans détail interne
        served = None
    return {
        "tenant_id": tenant_id,
        "collection": st.alias,
        "indexed_version_id": st.active_version_id,
        "served_version_id": served,
        "in_sync": served is not None and served == st.active_version_id,
        "points_count": st.points_count,
        "vector_size": st.vector_size,
        "available_versions": st.indexed_versions,
    }


@router.get("/neighbors/{node_id}")
async def nearest_neighbors(
    tenant_id: str,
    node_id: str,
    k: int = Query(default=5, ge=1, le=MAX_K),
    _user: TokenData = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    store = _store_or_error(tenant_id)
    try:
        version = await run_in_threadpool(store.active_version_id)
        neighbors, elapsed_ms = await run_in_threadpool(store.timed_nearest, node_id, k)
    except KeyError as e:
        raise HTTPException(
            status_code=404,
            detail="Nœud absent de l'index (non réel, ou ajouté après l'entraînement)",
        ) from e
    except VectorIndexError as e:
        raise HTTPException(status_code=404, detail="Aucune version indexée pour ce tenant") from e
    except Exception as e:
        raise _unavailable(e) from e
    names: dict[str, str] = {}
    try:
        names = await run_in_threadpool(node_names, tenant_id, [n.node_id for n in neighbors])
    except Exception:  # noqa: BLE001 -- noms = confort d'affichage, pas le résultat
        names = {}
    return {
        "tenant_id": tenant_id,
        "node_id": node_id,
        "model_version_id": version,
        "k": k,
        "search_ms": round(elapsed_ms, 2),
        "neighbors": [
            {
                "node_id": n.node_id,
                "name": names.get(n.node_id),
                "node_type": n.node_type,
                "similarity": round(n.similarity, 4),
            }
            for n in neighbors
        ],
    }
