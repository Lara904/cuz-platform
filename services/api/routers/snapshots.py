# services/api/routers/snapshots.py
"""
Snapshots datés du graphe et mode dégradé (P2.18, DEC-053).

  GET  /api/v1/tenants/{tenant_id}/snapshots                               liste (récent d'abord)
  POST /api/v1/tenants/{tenant_id}/snapshots                               snapshot immédiat (ADMIN)
  GET  /api/v1/tenants/{tenant_id}/snapshots/{snapshot_id}/sources/{source} nœuds d'une source
  GET  /api/v1/tenants/{tenant_id}/data-sources/status                    état par source + repli

`data-sources/status` dit, pour chaque source, si elle est DÉGRADÉE (en échec depuis plus
de CUZ_DEGRADED_AFTER_HOURS) et, si oui, quel snapshot sert de dernier état connu. Le
dashboard l'affiche avec la date : jamais des données périmées présentées comme fraîches.
"""

from __future__ import annotations

import re

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.concurrency import run_in_threadpool

from services.api.middleware.auth import Role, TokenData, require_role, require_tenant_scope

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}",
    tags=["snapshots"],
    dependencies=[Depends(require_tenant_scope())],
)

_SNAPSHOT_ID = re.compile(r"^\d{8}T\d{6}Z$")


def _list(tenant_id: str) -> list[dict]:
    from packages.snapshots.snapshot import list_manifests, snapshot_store_from_env

    return list_manifests(snapshot_store_from_env(), tenant_id)


def _export(tenant_id: str) -> dict:
    from packages.snapshots.cli import export_tenant

    return export_tenant(tenant_id)


def _source_nodes(tenant_id: str, snapshot_id: str, source: str) -> dict | None:
    from packages.snapshots.snapshot import load_snapshot, nodes_of_source, snapshot_store_from_env

    snap = load_snapshot(snapshot_store_from_env(), tenant_id, snapshot_id)
    if snap is None:
        return None
    return {
        "snapshot_id": snapshot_id,
        "taken_at": snap["taken_at"],
        "nodes": nodes_of_source(snap, source),
    }


def _status(tenant_id: str) -> list[dict]:
    from packages.snapshots.cli import source_status

    return source_status(tenant_id)


@router.get("/snapshots")
async def list_snapshots(tenant_id: str, _: TokenData = Depends(require_role(Role.VIEWER))):
    return {"snapshots": await run_in_threadpool(_list, tenant_id)}


@router.post("/snapshots", status_code=201)
async def create_snapshot(tenant_id: str, _: TokenData = Depends(require_role(Role.ADMIN))):
    manifest = await run_in_threadpool(_export, tenant_id)
    return {k: v for k, v in manifest.items() if k != "connector_status"}


@router.get("/snapshots/{snapshot_id}/sources/{source}")
async def snapshot_source_nodes(
    tenant_id: str,
    snapshot_id: str,
    source: str,
    size: int = Query(200, ge=1, le=2000),
    _: TokenData = Depends(require_role(Role.VIEWER)),
):
    if not _SNAPSHOT_ID.match(snapshot_id):
        raise HTTPException(status_code=400, detail="Identifiant de snapshot invalide")
    result = await run_in_threadpool(_source_nodes, tenant_id, snapshot_id, source)
    if result is None:
        raise HTTPException(status_code=404, detail="Snapshot introuvable")
    total = len(result["nodes"])
    return {**result, "total": total, "nodes": result["nodes"][:size]}


@router.get("/data-sources/status")
async def data_sources_status(tenant_id: str, _: TokenData = Depends(require_role(Role.VIEWER))):
    sources = await run_in_threadpool(_status, tenant_id)
    return {"sources": sources, "degraded": [s["source"] for s in sources if s["degraded"]]}
