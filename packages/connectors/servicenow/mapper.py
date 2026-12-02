# packages/connectors/servicenow/mapper.py
from datetime import UTC, datetime
from typing import Any

from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.node import CuzNode
from packages.core.scoring import compute_confidence, compute_freshness

TABLE_TO_NODE_TYPE = {
    "cmdb_ci_server": NodeType.SERVER,
    "cmdb_ci_appl": NodeType.APPLICATION,
    "cmdb_ci_database": NodeType.DATABASE,
    "cmdb_ci_ip_network": NodeType.NETWORK,
    "cmdb_ci_service": NodeType.APPLICATION,
    "cmdb_rel_ci": None,  # arête — traité séparément
}

# Vérifié par Lara sur son PDI réel (dev421064), dump complet des champs d'un
# cmdb_ci_service (sysparm_display_value=all) -- deux surprises par rapport à ce qui était
# supposé au premier jet :
#
# 1. Le champ s'appelle `busines_criticality` (une seule "s") sur cette instance, pas
#    `business_criticality` -- une coquille réelle dans la donnée de démo OOB ServiceNow
#    elle-même (confirmée par dump brut des champs, pas une supposition). On garde quand
#    même `business_criticality` en premier essai : c'est le nom standard documenté par
#    ServiceNow pour ce champ CSDM, qui peut être le bon sur une autre instance/version.
# 2. Avec sysparm_display_value=false (déjà le réglage de connector.py), ce champ ne
#    renvoie pas un code brut ("1".."4") comme pour un choice list classique, mais
#    directement le libellé entier ("1 - most critical") -- `value` et `display_value`
#    sont identiques dans le dump. _parse_criticality() ne retient que le premier
#    caractère, ce qui couvre les deux formats (code brut ou libellé complet) sans
#    deviner de sémantique au-delà de ce chiffre 1-4 déjà documenté par ServiceNow.
#
# Mapping vers le même vocabulaire que business_process_loader.py (criticality_raw:
# "critical"/"high"/...), seul vocabulaire que DORA-CONCENTRATION-001 sait filtrer (cf.
# packages/detection/rules/dora.py). Valeur non reconnue ou absente : aucune promotion en
# BUSINESS_FUNCTION, le CI reste APPLICATION/THIRD_PARTY comme avant -- jamais de
# criticité devinée.
SERVICENOW_BUSINESS_CRITICALITY_MAP = {
    "1": "critical",  # "1 - most critical"
    "2": "high",  # "2 - somewhat critical"
    "3": "medium",  # "3 - less critical"
    "4": "low",  # "4 - not critical"
}


def _parse_criticality(rec: dict[str, Any]) -> str | None:
    raw = rec.get("business_criticality") or rec.get("busines_criticality")
    if not raw:
        return None
    return SERVICENOW_BUSINESS_CRITICALITY_MAP.get(str(raw).strip()[:1])


def _ref_value(raw: Any) -> str | None:
    """Dés-hydrate un champ de référence ServiceNow (DEC-012, point 4).

    sysparm_display_value=false (seul réglage posé par connector.py) ne
    supprime PAS l'enveloppe des champs de type référence : contrairement à un
    champ string/choice classique (ex: busines_criticality, cf. DEC-011, qui
    revient en chaîne simple), un champ référence (parent/child sur
    cmdb_rel_ci, vers cmdb_ci ; type, vers cmdb_rel_type) revient en objet
    `{"link": "...", "value": "<sys_id>"}`. Seul sysparm_exclude_reference_link
    (non posé ici) supprimerait "link", et resterait de toute façon un objet
    `{"value": ...}`, pas une chaîne. Sans cette dés-hydratation,
    map_relationship() construisait un id du type
    "servicenow:{'link': ..., 'value': ...}" qui ne matchait jamais l'id réel
    du nœud (`servicenow:<sys_id>`, posé par Normalizer._stamp()) -- d'où les
    arêtes DEPENDS_ON jamais créées (UPSERT_EDGE_CYPHER ne crée l'arête que si
    les deux nœuds MATCH, sinon silencieux).

    Accepte aussi une chaîne simple (PDI/version où le champ ne serait pas
    dés-hydraté de cette façon, ou jeux de test), pour ne rien casser côté
    tests existants."""
    if isinstance(raw, dict):
        value = raw.get("value")
        return str(value) if value else None
    if raw:
        return str(raw)
    return None


class ServiceNowMapper:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id

    def map_ci(self, table: str, rec: dict[str, Any]) -> CuzNode | None:
        node_type = TABLE_TO_NODE_TYPE.get(table)
        if not node_type:
            return None

        # FIX-1 : distinguer un prestataire tiers d'une application interne
        # (toute table mappée en APPLICATION), selon u_vendor_type du CI.
        if node_type == NodeType.APPLICATION and rec.get("u_vendor_type") == "third_party":
            node_type = NodeType.THIRD_PARTY

        # P2.13bis (suite) : un cmdb_ci_service interne (pas un prestataire tiers, déjà
        # écarté ci-dessus) dont business_criticality indique une criticité métier réelle
        # EST la fonction métier critique que DORA-CONCENTRATION-001 cherche -- pas une
        # simple APPLICATION. Avant ce changement, business_criticality était ignoré et
        # aucun cmdb_ci_service ne pouvait jamais satisfaire ce Finding (cf. DEC-009,
        # DEC-011) : le seul moyen de peupler un BUSINESS_FUNCTION restait le CSV manuel
        # de business_process_loader.py (P1.16).
        criticality_raw = None
        if table == "cmdb_ci_service" and node_type == NodeType.APPLICATION:
            criticality_raw = _parse_criticality(rec)
            if criticality_raw in ("critical", "high"):
                node_type = NodeType.BUSINESS_FUNCTION

        name = rec.get("name") or rec.get("sys_id", "unknown")
        last_seen = datetime.now(UTC)
        return CuzNode(
            tenant_id=self.tenant_id,
            node_type=node_type,
            name=name,
            external_id=rec.get("sys_id"),
            external_ids={"servicenow": rec.get("sys_id", "")},
            confidence_score=compute_confidence(["servicenow"]),
            freshness_score=compute_freshness(node_type, last_seen),
            sources=["servicenow"],
            last_seen=last_seen,
            attributes={
                "operational_status": rec.get("operational_status"),
                "environment": rec.get("environment"),
                "sys_class_name": rec.get("sys_class_name"),
                "ip_address": rec.get("ip_address"),
                "os": rec.get("os"),
                "exit_plan_status": rec.get(
                    "u_exit_plan_status", rec.get("exit_plan_status")
                ),  # champ custom ServiceNow : préfixe u_ obligatoire
                "vendor": rec.get("vendor"),
                "support_group": rec.get("support_group"),
                "u_vendor_type": rec.get("u_vendor_type"),
                # Même clé que business_process_loader.py (P1.16) : un seul vocabulaire
                # de criticité, qu'il vienne du CSV manuel ou du CMDB ServiceNow --
                # promu en propriété Neo4j native par NATIVE_PROMOTED_KEYS
                # (packages/graph/writer.py), seule façon d'être filtrable en Cypher.
                "criticality_raw": criticality_raw,
                "business_criticality_raw": rec.get("business_criticality"),
            },
            tags={
                "source": "servicenow",
                "cmdb_table": table,
            },
        )

    def map_relationship(self, rec: dict[str, Any]) -> CuzEdge | None:
        """cmdb_rel_ci -> CuzEdge (P2.13bis, FIX-1/P1.16).

        Jusqu'ici ces enregistrements étaient silencieusement perdus : map_ci()
        renvoie None pour cette table (arête, pas nœud) et rien d'autre ne les
        traitait -- aucune relation CMDB réelle (une appli qui dépend d'une
        base, un prestataire tiers qui dépend d'une appli interne, etc.)
        n'atteignait jamais le graphe.

        Construction de l'id : le connecteur (connector.py, CMDB_TABLES) place
        cmdb_rel_ci en dernier, après les tables de CI -- les nœuds parent/
        child existent donc déjà côté graphe au moment où cette arête est
        traitée, dans le cas nominal d'un pull_full() séquentiel. Comme pour
        toute arête de ce repo, UPSERT_EDGE_CYPHER (packages/graph/writer.py)
        matche par id et ne lève aucune erreur si un nœud référencé n'existe
        pas encore : l'arête est alors silencieusement non créée (même
        comportement que les autres connecteurs, pas une limite introduite
        ici). L'id est reconstruit sans aller chercher le nœud en base, selon
        la même convention que Normalizer._stamp() : `{source}:{external_id}`,
        et external_id = sys_id pour tout nœud ServiceNow (map_ci ci-dessus).

        BUG CORRIGÉ (DEC-012, point 4) : parent/child (et type) sont des champs
        de référence ServiceNow -- voir _ref_value() ci-dessus pour le détail --
        et arrivaient donc non dés-hydratés dans l'id reconstruit, cassant tout
        MATCH côté UPSERT_EDGE_CYPHER. _ref_value() les ramène au sys_id brut
        avant de construire l'id, qu'il s'agisse du format objet réel du PDI ou
        d'une chaîne simple (compat tests existants / autres instances).

        Limite partiellement levée (DEC-011) : vérifié sur le PDI réel de Lara (dev421064),
        aucun des 10 types cmdb_rel_type réels ne s'appelle "Supports" -- le plus proche est
        "Depends on::Used by", déjà la sémantique par défaut utilisée ici. Toute relation
        continue d'être mappée en EdgeType.DEPENDS_ON sans résoudre individuellement le sys_id
        de `type`, non plus faute d'accès au PDI, mais parce que la résolution fine n'apporterait
        rien de plus pour l'instant -- les deux expriment la même réalité de risque (cf.
        packages/detection/rules/dora.py). Le sys_id du type reste conservé dans attributes en
        vue d'un futur raffinement si une distinction plus fine s'avère nécessaire."""
        parent_id = _ref_value(rec.get("parent"))
        child_id = _ref_value(rec.get("child"))
        if not parent_id or not child_id:
            return None
        last_seen = datetime.now(UTC)
        return CuzEdge(
            tenant_id=self.tenant_id,
            edge_type=EdgeType.DEPENDS_ON,
            source_id=f"servicenow:{parent_id}",
            target_id=f"servicenow:{child_id}",
            confidence_score=compute_confidence(["servicenow"]),
            freshness_score=compute_freshness(NodeType.APPLICATION, last_seen),
            sources=["servicenow"],
            last_seen=last_seen,
            attributes={"cmdb_rel_type_sys_id": _ref_value(rec.get("type"))},
        )
