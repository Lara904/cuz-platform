# packages/connectors/ea_tool/mapper.py
from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.events import MatchedEdge, NodeEnrichment, NodeMatch, NodeRef
from packages.core.models.node import CuzNode
from packages.core.scoring import compute_confidence, compute_freshness

SOURCE = "ea_tool"
ENRICHMENT_KEY = "ea_tool"
APP_TYPES = [NodeType.APPLICATION.value, NodeType.BUSINESS_FUNCTION.value]


def _app_match(name: str, *, exclude_self: bool) -> NodeMatch:
    return NodeMatch(
        node_types=APP_TYPES,
        name=name,
        normalize_name=True,
        exclude_only_source=SOURCE if exclude_self else None,
    )


class EAToolMapper:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id

    def map_application(self, app: dict[str, Any]) -> NodeEnrichment:
        data = {
            k: app.get(k)
            for k in ("id", "criticality", "lifecycle", "owner", "description")
            if app.get(k) not in (None, "")
        }
        native: dict[str, bool | int | float | str] = {}
        if app.get("criticality"):
            native["ea_criticality"] = str(app["criticality"])
        if app.get("lifecycle"):
            native["ea_lifecycle"] = str(app["lifecycle"])
        last_seen = datetime.now(UTC)
        fallback = CuzNode(
            id=f"{SOURCE}:ea/{app['id']}",
            tenant_id=self.tenant_id,
            node_type=NodeType.APPLICATION,
            name=app["name"],
            external_id=f"ea/{app['id']}",
            external_ids={SOURCE: str(app["id"])},
            confidence_score=compute_confidence([SOURCE]),
            freshness_score=compute_freshness(NodeType.APPLICATION, last_seen),
            sources=[SOURCE],
            last_seen=last_seen,
            attributes={f"ea_{k}": v for k, v in data.items()},
            tags={"source": SOURCE},
        )
        return NodeEnrichment(
            key=ENRICHMENT_KEY,
            # Le nœud de repli créé à un scan précédent ne doit pas rendre la cible ambiguë
            target=_app_match(app["name"], exclude_self=True),
            data=data,
            native=native,
            fallback_node=fallback,
        )

    @staticmethod
    def map_interface(raw: dict[str, Any]) -> MatchedEdge:
        itf = raw["interface"]
        return MatchedEdge(
            edge_type=EdgeType.TRANSFERS_TO.value,
            source=NodeRef(match=_app_match(raw["from_name"], exclude_self=False)),
            target=NodeRef(match=_app_match(raw["to_name"], exclude_self=False)),
            sources=[SOURCE],
            attributes={
                k: itf.get(k) for k in ("data_object", "frequency", "protocol") if itf.get(k)
            },
        )

    @staticmethod
    def map_process_link(raw: dict[str, Any]) -> MatchedEdge:
        return MatchedEdge(
            edge_type=EdgeType.SUPPORTS.value,
            source=NodeRef(match=_app_match(raw["application_name"], exclude_self=False)),
            target=NodeRef(
                match=NodeMatch(
                    node_types=[NodeType.BUSINESS_PROCESS.value],
                    name=raw["link"]["process"],
                    normalize_name=True,
                )
            ),
            sources=[SOURCE],
            attributes={"declared_in": "ea_tool"},
        )
