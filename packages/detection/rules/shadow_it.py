# packages/detection/rules/shadow_it.py
"""SHADOW-IT-001 : tout nœud vu par une source technique mais absent de la CMDB
déclarée (ServiceNow). C'est un indicateur de couverture CMDB, pas une mesure de
complétude du SI réel : l'inconnu total est par définition non mesurable.

DEC-049 : limité au périmètre CMDB (packages/detection/cmdb_scope.py) -- ni les
identités (référentiel = annuaire), ni la composition logicielle, ni les nœuds
uniquement déclaratifs. Même périmètre que l'indicateur /coverage.

DEC-053 (P2.19) : deux niveaux, distingués par `metadata.shadow_level` (même règle, un
filtre de plus sur `sources`, comme le demande le plan) :
- `not_in_cmdb` : vu par une source technique INTERNE (MinIO, Gitea, Kubernetes...) mais
  pas déclaré -- l'actif est connu, juste pas déclaré ;
- `external_only` : vu UNIQUEMENT par les logs réseau sortants ou les notes de frais --
  aucune source interne ne le connaît, angle mort total.
Un SaaS dont l'éditeur (`vendor`) est déjà déclaré en CMDB sous un autre nom (ex.
Acme-HR-SaaS / HRCloud) n'est pas du shadow IT : exclu."""

from packages.detection.cmdb_scope import (
    EXTERNAL_DISCOVERY_SOURCES,
    cmdb_scope_condition,
    cypher_list,
)
from packages.detection.rules import RuleSpec, make_rule

_EXTERNAL = cypher_list(EXTERNAL_DISCOVERY_SOURCES)

SHADOW_IT_001 = RuleSpec(
    rule_id="SHADOW-IT-001",
    severity="MEDIUM",
    title="Actif absent de la CMDB déclarée",
    description="Cet actif est vu par une source technique mais n'apparaît pas dans ServiceNow.",
    remediation_hint=(
        "Vérifier si cet actif doit être déclaré en CMDB, ou s'il s'agit d'un composant "
        "technique interne (ex: dépendance logicielle) hors périmètre CMDB."
    ),
    cypher=f"""
MATCH (n:CuzNode {{tenant_id: $tenant_id}})
WHERE NOT 'servicenow' IN n.sources AND size(n.sources) > 0
  AND {cmdb_scope_condition("n")}
WITH n, size([s IN n.sources WHERE NOT s IN {_EXTERNAL}]) = 0 AS external_only
WHERE NOT (external_only AND n.vendor IS NOT NULL AND EXISTS {{
  MATCH (d:CuzNode {{tenant_id: $tenant_id}})
  WHERE 'servicenow' IN d.sources AND d.vendor IS NOT NULL
    AND toLower(d.vendor) = toLower(n.vendor)
}})
RETURN [n.id] AS node_ids, [n.name] AS node_names,
       CASE WHEN external_only THEN 'external_only' ELSE 'not_in_cmdb' END AS shadow_level,
       [s IN n.sources WHERE s IN {_EXTERNAL}] AS external_evidence
""",
)

RULES = [make_rule(SHADOW_IT_001)]
