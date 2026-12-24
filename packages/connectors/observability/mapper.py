# packages/connectors/observability/mapper.py
from __future__ import annotations

from typing import Any

from packages.core.models.enums import NodeType
from packages.core.models.events import NodeEnrichment, NodeMatch

SOURCE = "observability"
ENRICHMENT_KEY = "observability"

_STRATEGY_TARGETS: dict[str, tuple[list[str], str | None]] = {
    "k8s_node": ([NodeType.SERVER.value], "kubernetes"),
    "k8s_pod": ([NodeType.CONTAINER.value], "kubernetes"),
    "hostname": (
        [
            NodeType.SERVER.value,
            NodeType.VIRTUAL_MACHINE.value,
            NodeType.APPLICATION.value,
            NodeType.DATABASE.value,
        ],
        None,
    ),
}


class ObservabilityMapper:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id

    def map_scrape_status(self, group: dict[str, Any]) -> NodeEnrichment:
        node_types, source = _STRATEGY_TARGETS[group["strategy"]]
        return NodeEnrichment(
            key=ENRICHMENT_KEY,
            target=NodeMatch(node_types=node_types, name=group["name"], source=source),
            data={
                "last_seen": group.get("last_scrape"),
                "scrape_healthy": group["scrape_healthy"],
                "targets": group["targets"],
                "healthy_targets": group["healthy"],
                "jobs": group["jobs"],
                "last_errors": group["last_errors"],
            },
            native={"scrape_healthy": bool(group["scrape_healthy"])},
        )
