# services/api/routers/coverage.py
"""
Couverture CMDB (P1.18).

  GET /api/v1/tenants/{tenant_id}/coverage

cmdb_coverage_pct = part des nœuds vus par une source ET déclarés en CMDB (ServiceNow).
Ce n'est PAS un taux d'inconnu total : l'inconnu n'est pas mesurable.

DEC-049 : calculé sur le périmètre CMDB seulement (packages/detection/cmdb_scope.py,
même définition que SHADOW-IT-001). Avant, identités, dépendances logicielles et
processus saisis à la main entraient au dénominateur et faussaient le pourcentage ;
ils sont comptés à part (`out_of_cmdb_scope`).

DEC-053 (P2.19) : `shadow_it` sépare les deux niveaux du plan -- vu par une source technique
interne mais non déclaré (`not_in_cmdb`), ou vu UNIQUEMENT par les logs réseau sortants /
notes de frais (`external_only`, angle mort total). Le filtre « éditeur déjà déclaré » de
SHADOW-IT-001 n'est pas appliqué ici : c'est un comptage de couverture, pas un finding.
"""

from fastapi import APIRouter, Depends
from fastapi.concurrency import run_in_threadpool

from packages.detection.cmdb_scope import (
    EXTERNAL_DISCOVERY_SOURCES,
    NON_CMDB_NODE_TYPES,
    cmdb_scope_condition,
    cypher_list,
)
from packages.graph.client import Neo4jClient
from services.api.middleware.auth import Role, TokenData, require_role, require_tenant_scope

router = APIRouter(
    prefix="/api/v1/tenants/{tenant_id}",
    tags=["coverage"],
    dependencies=[Depends(require_tenant_scope())],
)


_COUNTS_CYPHER = f"""
MATCH (n:CuzNode {{tenant_id: $t}})
WITH n, ({cmdb_scope_condition("n")}) AS in_scope
RETURN sum(CASE WHEN in_scope THEN 1 ELSE 0 END) AS total,
       sum(CASE WHEN in_scope AND 'servicenow' IN n.sources THEN 1 ELSE 0 END) AS in_cmdb,
       sum(CASE WHEN in_scope THEN 0 ELSE 1 END) AS out_of_scope,
       sum(CASE WHEN in_scope AND NOT 'servicenow' IN n.sources
                 AND size([s IN n.sources WHERE NOT s IN {cypher_list(EXTERNAL_DISCOVERY_SOURCES)}]) = 0
                THEN 1 ELSE 0 END) AS external_only
"""


def _counts(tenant_id: str) -> tuple[int, int, int, int]:
    """(actifs du périmètre CMDB, dont déclarés en CMDB, nœuds hors périmètre,
    actifs vus uniquement par une découverte externe -- DEC-053)."""
    with Neo4jClient.get_driver().session() as session:
        record = session.run(_COUNTS_CYPHER, t=tenant_id).single()
    if record is None:
        return 0, 0, 0, 0
    return (
        int(record["total"] or 0),
        int(record["in_cmdb"] or 0),
        int(record["out_of_scope"] or 0),
        int(record["external_only"] or 0),
    )


@router.get("/coverage")
async def coverage(tenant_id: str, _: TokenData = Depends(require_role(Role.VIEWER))):
    total, in_cmdb, out_of_scope, external_only = await run_in_threadpool(_counts, tenant_id)
    not_declared = total - in_cmdb
    return {
        "total_nodes": total,  # actifs du périmètre CMDB vus par une source technique
        "declared_in_cmdb": in_cmdb,
        "not_declared": not_declared,
        # DEC-053 (P2.19) : deux niveaux de shadow IT, à ne pas confondre (cf. plan, P2.19)
        "shadow_it": {
            "not_in_cmdb": not_declared - external_only,  # connu techniquement, non déclaré
            "external_only": external_only,  # vu seulement par trafic sortant / paiements
        },
        "cmdb_coverage_pct": round(100.0 * in_cmdb / total, 1) if total else None,
        "out_of_cmdb_scope": out_of_scope,
        "out_of_scope_node_types": list(NON_CMDB_NODE_TYPES),
    }
