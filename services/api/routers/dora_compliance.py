# services/api/routers/dora_compliance.py
"""
Module DORA complet (P2.13) : page /compliance/dora --- registre des tiers enrichi des
fonctions supportées, détection du risque de concentration (DORA-CONCENTRATION-001, P2.13
DEC-008), export réglementaire.

  GET /api/v1/tenants/{tenant_id}/compliance/dora/register           → registre JSON complet
  GET /api/v1/tenants/{tenant_id}/compliance/dora/concentration-risk → findings DORA-CONCENTRATION-001
  GET /api/v1/tenants/{tenant_id}/compliance/dora/export/esa         → même export CSV que
      /exports/dora/ict-register (P1.15) --- source unique de vérité, jamais un second schéma
      CSV concurrent (voir DEC-008 : le guide en proposait un différent, divergent du format déjà
      en place).

Mise à jour (DEC-011/012) : l'instance ServiceNow a été recréée et le mapping cmdb_rel_ci est
écrit (packages/connectors/servicenow/mapper.py::map_relationship) --- vérifié en conditions
réelles sur le PDI de Lara (dev421064). Les relations CMDB réelles arrivent en EdgeType.DEPENDS_ON
(pas SUPPORTS : aucun type cmdb_rel_ci réel ne s'appelle "Supports", cf. DEC-011), donc le registre
et la détection de concentration acceptent les deux edge_type. Les fonctions supportées listées
ici reflètent soit les BUSINESS_PROCESS manuels de P1.16 (SUPPORTS), soit les relations CMDB
réelles synchronisées depuis ServiceNow (DEPENDS_ON) --- leur complétude dépend toujours de ce qui
a été effectivement synchronisé ou saisi, hors périmètre de ce fichier.
"""

import json

from fastapi import APIRouter, Depends
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import StreamingResponse

from packages.detection.rules import make_rule
from packages.detection.rules.dora import DORA_CONCENTRATION_001
from packages.graph.client import Neo4jClient
from services.api.middleware.auth import Role, TokenData, require_role, require_tenant_scope
from services.api.routers.exports import _csv as _ict_csv
from services.api.routers.exports import _rows as _ict_rows

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}/compliance/dora",
    tags=["dora-compliance"],
    dependencies=[Depends(require_tenant_scope())],
)

_rule_dora_concentration_001 = make_rule(DORA_CONCENTRATION_001)

REGISTER_CYPHER = """
MATCH (tp:CuzNode {tenant_id: $tenant_id, node_type: 'THIRD_PARTY'})
OPTIONAL MATCH (tp)-[r:CUZ_EDGE]->(bf:CuzNode {tenant_id: $tenant_id})
WHERE r.edge_type IN ['SUPPORTS', 'DEPENDS_ON']
  AND bf.node_type IN ['BUSINESS_FUNCTION', 'BUSINESS_PROCESS']
RETURN tp.name AS provider_name,
       tp.attributes AS provider_attrs,
       tp.exit_plan_status AS exit_plan_status,
       collect(DISTINCT bf.name) AS supported_functions
ORDER BY provider_name
"""


def _load_json(raw: str | None) -> dict:
    try:
        value = json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def _register_rows(tenant_id: str) -> list[dict]:
    """Une ligne par prestataire (pas une par fonction, contrairement à l'export CSV ESA
    de exports.py qui doit rester tabulaire) : adapté à l'affichage de la page /compliance/dora,
    pas à un export plat."""
    with Neo4jClient.get_driver().session() as session:
        records = session.run(REGISTER_CYPHER, tenant_id=tenant_id).data()
    rows: list[dict] = []
    for rec in records:
        attrs = _load_json(rec["provider_attrs"])
        rows.append(
            {
                "provider_name": rec["provider_name"],
                "provider_type": attrs.get("provider_type", ""),
                "exit_plan_status": rec["exit_plan_status"] or "NOT_SET",
                "last_review_date": attrs.get("last_review_date", ""),
                "supported_functions": [f for f in rec["supported_functions"] if f],
            }
        )
    return rows


def _concentration_findings(tenant_id: str) -> list[dict]:
    with Neo4jClient.get_driver().session() as session:
        findings = _rule_dora_concentration_001(session, tenant_id)
    return [f.model_dump() for f in findings]


@router.get("/register")
async def dora_register(tenant_id: str, _: TokenData = Depends(require_role(Role.VIEWER))):
    rows = await run_in_threadpool(_register_rows, tenant_id)
    return {"register": rows}


@router.get("/concentration-risk")
async def concentration_risk(tenant_id: str, _: TokenData = Depends(require_role(Role.VIEWER))):
    findings = await run_in_threadpool(_concentration_findings, tenant_id)
    return {"findings": findings}


@router.get("/export/esa")
async def export_esa_format(tenant_id: str, _: TokenData = Depends(require_role(Role.VIEWER))):
    """Réutilise le même export que GET /exports/dora/ict-register (P1.15) : un seul schéma
    CSV « format ESA » dans tout le projet, jamais deux implémentations divergentes."""
    rows = await run_in_threadpool(_ict_rows, tenant_id)
    return StreamingResponse(
        iter([_ict_csv(rows)]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=dora_esa_{tenant_id}.csv"},
    )
