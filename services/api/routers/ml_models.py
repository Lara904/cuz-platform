# services/api/routers/ml_models.py
"""
Versions des modèles GNN d'un tenant (P3.4 -- critère « Versions listables via API »).

  GET /api/v1/tenants/{tenant_id}/ml/models/versions  → toutes les versions complètes (récentes d'abord)
  GET /api/v1/tenants/{tenant_id}/ml/models/current   → version actuellement servie (404 si aucune)

Lecture seule. Même garde-fou que dashboard.py/audit.py : isolation tenant au
niveau du router, Role.VIEWER par endpoint. La promotion/rollback n'est pas
exposée ici (action d'écriture -> CLI packages.ml.retraining.cli, hors API
tant qu'elle n'a pas sa propre trace d'audit RÈGLE 4).
"""

from functools import lru_cache
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.concurrency import run_in_threadpool

from packages.ml.retraining.model_registry import ModelRegistry, ModelVersion
from packages.ml.retraining.object_store import object_store_from_env
from services.api.middleware.auth import Role, TokenData, require_role, require_tenant_scope

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/ml/models",
    tags=["ml-models"],
    dependencies=[Depends(require_tenant_scope())],
)


@lru_cache(maxsize=1)
def get_registry() -> ModelRegistry:
    return ModelRegistry(object_store_from_env())


def _serialize(v: ModelVersion, current_id: str | None) -> dict[str, Any]:
    data: dict[str, Any] = v.model_dump(mode="json")
    data["is_current"] = v.version_id == current_id
    return data


def _registry_or_503() -> ModelRegistry:
    try:
        return get_registry()
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Stockage des modèles indisponible",
        ) from e


@router.get("/versions")
async def list_versions(
    tenant_id: str,
    _user: TokenData = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    registry = _registry_or_503()
    try:
        versions = await run_in_threadpool(registry.list_versions, tenant_id)
        current_id = await run_in_threadpool(registry.current_version_id, tenant_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    return {
        "tenant_id": tenant_id,
        "current_version_id": current_id,
        "versions": [_serialize(v, current_id) for v in versions],
    }


@router.get("/current")
async def current_version(
    tenant_id: str,
    _user: TokenData = Depends(require_role(Role.VIEWER)),
) -> dict[str, Any]:
    registry = _registry_or_503()
    try:
        version = await run_in_threadpool(registry.current, tenant_id)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e)) from e
    if version is None:
        raise HTTPException(
            status_code=404, detail="Aucune version de modèle servie pour ce tenant"
        )
    return _serialize(version, version.version_id)
