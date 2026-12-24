# packages/connectors/network_egress/mapper.py
from __future__ import annotations

from typing import Any

from packages.connectors.saas_catalog.catalog import SaaSCatalog, build_saas_node
from packages.core.models.node import CuzNode

SOURCE = "network_egress"


class NetworkEgressMapper:
    def __init__(self, tenant_id: str, catalog: SaaSCatalog | None = None) -> None:
        self.tenant_id = tenant_id
        self.catalog = catalog or SaaSCatalog.load()
        self._by_id = {v.id: v for v in self.catalog.vendors}

    def map_usage(self, usage: dict[str, Any]) -> CuzNode | None:
        vendor = self._by_id.get(usage["vendor_id"])
        if vendor is None:  # catalogue modifié entre le scan et la normalisation
            return None
        return build_saas_node(
            self.tenant_id,
            SOURCE,
            vendor,
            {
                "egress_hits": usage["hits"],
                "egress_domains": usage["domains"],
                "egress_source_ip_count": usage["source_ip_count"],
                "egress_first_seen": usage["first_seen"],
                "egress_last_seen": usage["last_seen"],
            },
        )
