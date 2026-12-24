# packages/connectors/secrets_manager/mapper.py
from __future__ import annotations

from typing import Any

from packages.core.models.enums import NodeType
from packages.core.models.events import NodeEnrichment, NodeMatch

SOURCE = "secrets_manager"
ENRICHMENT_KEY = "secrets"


class SecretsManagerMapper:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id

    def map_application_secrets(self, group: dict[str, Any]) -> NodeEnrichment:
        native: dict[str, bool | int | float | str] = {
            "secret_count": int(group["secret_count"]),
            "stale_secret_count": int(group["stale_secret_count"]),
        }
        if group.get("oldest_secret_age_days") is not None:
            native["oldest_secret_age_days"] = float(group["oldest_secret_age_days"])
        return NodeEnrichment(
            key=ENRICHMENT_KEY,
            target=NodeMatch(
                node_types=[NodeType.APPLICATION.value],
                name=group["application"],
                normalize_name=True,
            ),
            # chemins, dates, policies : métadonnées seulement, jamais une valeur
            data={
                "secrets": group["secrets"],
                "stale_threshold_days": group["stale_threshold_days"],
            },
            native=native,
        )
