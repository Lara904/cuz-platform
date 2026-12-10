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
      en place). Conservé pour compatibilité (frontend + tests existants) --- voir ci-dessous
      pour ce qu'il ne faut pas en déduire.
  GET /api/v1/tenants/{tenant_id}/compliance/dora/export/roi         → extrait partiel au format
      officiel ESA (P2.17, docs/dora-roi-format-gap-analysis.md). PAS un remplacement du CSV
      ci-dessus : un artefact différent (zip de tables cNNNN), à scope volontairement réduit.

Mise à jour (DEC-011/012) : l'instance ServiceNow a été recréée et le mapping cmdb_rel_ci est
écrit (packages/connectors/servicenow/mapper.py::map_relationship) --- vérifié en conditions
réelles sur le PDI de Lara (dev421064). Les relations CMDB réelles arrivent en EdgeType.DEPENDS_ON
(pas SUPPORTS : aucun type cmdb_rel_ci réel ne s'appelle "Supports", cf. DEC-011), donc le registre
et la détection de concentration acceptent les deux edge_type. Les fonctions supportées listées
ici reflètent soit les BUSINESS_PROCESS manuels de P1.16 (SUPPORTS), soit les relations CMDB
réelles synchronisées depuis ServiceNow (DEPENDS_ON) --- leur complétude dépend toujours de ce qui
a été effectivement synchronisé ou saisi, hors périmètre de ce fichier.

Mise à jour (P2.17, DEC-017) : /export/esa n'a *jamais* été un export conforme au format officiel
ESA/EBA du Register of Information (ITS, règlement CELEX:32024R2956) --- seulement un CSV métier
dont le nom historique (hérité de P1.15) prête à confusion. Corrigé ici dans la docstring et la
réponse ; le format réellement conforme (partiel) est /export/roi, cf.
docs/dora-roi-format-gap-analysis.md.
"""

import json

from fastapi import APIRouter, Depends
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import Response, StreamingResponse

from packages.compliance.dora_roi import (
    RoiExtract,
    build_b_05_01_rows,
    build_b_06_01_rows,
    build_roi_zip,
)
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


# ── /export/roi (P2.17) ──────────────────────────────────────────────────────

ROI_THIRD_PARTY_CYPHER = """
MATCH (tp:CuzNode {tenant_id: $tenant_id, node_type: 'THIRD_PARTY'})
RETURN tp.id AS node_id, tp.name AS name, tp.attributes AS attributes
ORDER BY name
"""

ROI_FUNCTION_CYPHER = """
MATCH (bf:CuzNode {tenant_id: $tenant_id})
WHERE bf.node_type IN ['BUSINESS_FUNCTION', 'BUSINESS_PROCESS']
RETURN bf.id AS node_id, bf.name AS name, bf.criticality_raw AS criticality_raw
ORDER BY name
"""


def _roi_third_parties(tenant_id: str) -> list[dict]:
    """Une entrée par THIRD_PARTY, attributes désérialisé --- voir
    packages/compliance/dora_roi.py::build_b_05_01_rows pour le mapping vers B_05.01."""
    with Neo4jClient.get_driver().session() as session:
        records = session.run(ROI_THIRD_PARTY_CYPHER, tenant_id=tenant_id).data()
    return [
        {
            "node_id": rec["node_id"],
            "name": rec["name"],
            "attributes": _load_json(rec["attributes"]),
        }
        for rec in records
    ]


def _roi_functions(tenant_id: str) -> list[dict]:
    """Une entrée par BUSINESS_FUNCTION/BUSINESS_PROCESS --- voir
    packages/compliance/dora_roi.py::build_b_06_01_rows pour le mapping vers B_06.01."""
    with Neo4jClient.get_driver().session() as session:
        records = session.run(ROI_FUNCTION_CYPHER, tenant_id=tenant_id).data()
    return [
        {"node_id": rec["node_id"], "name": rec["name"], "criticality_raw": rec["criticality_raw"]}
        for rec in records
    ]


def _build_roi_zip_bytes(tenant_id: str) -> bytes:
    third_parties = _roi_third_parties(tenant_id)
    functions = _roi_functions(tenant_id)
    extract = RoiExtract(
        b_05_01_rows=build_b_05_01_rows(third_parties),
        b_06_01_rows=build_b_06_01_rows(functions),
    )
    return build_roi_zip(extract)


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
    CSV « métier » dans tout le projet, jamais deux implémentations divergentes.

    ATTENTION (P2.17, DEC-017) : malgré son chemin historique "/export/esa", ce CSV n'est PAS
    conforme au format officiel ESA/EBA du Register of Information (ITS, CELEX:32024R2956) ---
    ce n'est qu'un CSV plat lisible par un humain. Voir /export/roi pour un extrait réellement
    aligné sur le Data Point Model officiel (partiel), et
    docs/dora-roi-format-gap-analysis.md pour le détail des écarts."""
    rows = await run_in_threadpool(_ict_rows, tenant_id)
    return StreamingResponse(
        iter([_ict_csv(rows)]),
        media_type="text/csv",
        headers={"Content-Disposition": f"attachment; filename=dora_esa_{tenant_id}.csv"},
    )


@router.get("/export/roi")
async def export_roi_format(tenant_id: str, _: TokenData = Depends(require_role(Role.VIEWER))):
    """Extrait partiel du Register of Information DORA au format officiel ESA (P2.17).

    PAS un paquet xBRL-CSV soumissible : seulement les deux tables (B_05.01, B_06.01) où une
    donnée CUz réelle existe, avec en-têtes officiels (codes cNNNN) et un marqueur explicite
    #NOT_COLLECTED pour tout champ officiel non alimenté. Scope documenté et justifié dans
    docs/dora-roi-format-gap-analysis.md et DEC-017 (DECISIONS.md)."""
    zip_bytes = await run_in_threadpool(_build_roi_zip_bytes, tenant_id)
    return Response(
        content=zip_bytes,
        media_type="application/zip",
        headers={"Content-Disposition": f"attachment; filename=dora_roi_{tenant_id}.zip"},
    )
