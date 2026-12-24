# packages/connectors/expense/mapper.py
from __future__ import annotations

from typing import Any

from packages.connectors.saas_catalog.catalog import SaaSCatalog, build_saas_node
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.events import MatchedEdge, NodeMatch, NodeRef
from packages.core.models.node import CuzNode

SOURCE = "expense"


class ExpenseMapper:
    def __init__(self, tenant_id: str, catalog: SaaSCatalog | None = None) -> None:
        self.tenant_id = tenant_id
        self.catalog = catalog or SaaSCatalog.load()
        self._by_id = {v.id: v for v in self.catalog.vendors}

    def map_subscription(self, sub: dict[str, Any]) -> CuzNode | None:
        vendor = self._by_id.get(sub["vendor_id"])
        if vendor is None:
            return None
        return build_saas_node(
            self.tenant_id,
            SOURCE,
            vendor,
            {
                "expense_transactions": sub["transactions"],
                "expense_months": sub["months"],
                "expense_total_amount": sub["total_amount"],
                "expense_currencies": sub["currencies"],
                "expense_payer_count": len(sub["payers"]),
            },
        )

    @staticmethod
    def map_owned_by_edges(app: CuzNode, sub: dict[str, Any]) -> list[MatchedEdge]:
        """APPLICATION -OWNED_BY-> USER pour chaque payeur, résolu par la partie locale de
        l'UPN (même convention que owner_linker, P1.6). Payeur introuvable ou ambigu : pas
        d'arête, signalé par le GraphWriter -- jamais un propriétaire deviné."""
        edges = []
        for payer in sub.get("payers", []):
            local = payer.split("@")[0]
            if not local:
                continue
            edges.append(
                MatchedEdge(
                    edge_type=EdgeType.OWNED_BY.value,
                    source=NodeRef(id=app.id),
                    target=NodeRef(
                        match=NodeMatch(node_types=[NodeType.USER.value], upn_local_part=local)
                    ),
                    sources=[SOURCE, "entra_id"],
                    attributes={"resolution_method": "expense_payer_upn_local_part"},
                )
            )
        return edges
