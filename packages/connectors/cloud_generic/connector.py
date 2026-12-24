# packages/connectors/cloud_generic/connector.py
"""P2.20 (DEC-053) : connecteur cloud public générique.

- `provider="azure"` sans fixture : inventaire RÉEL par Azure Resource Graph (azure.py) ;
- `fixtures_path` : export JSON d'un provider (azure | aws | gcp), pour les tests et la
  preuve de portabilité des deux providers non implémentés en direct (stubs).

Taux de couverture du scan (critère du plan : > 95 %) : part des ressources dont le type
natif est mappé à un NodeType ; les types inconnus sont listés, jamais mappés au hasard.
Un échec de lecture lève : un inventaire vide présenté comme complet ferait retirer les
ressources par la réconciliation de présence (DEC-048). RÈGLE 1 : aucune écriture Neo4j.
"""

from __future__ import annotations

import asyncio
import json
import logging
import uuid
from collections import Counter
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

from packages.connectors.cloud_generic import aws, azure, gcp
from packages.connectors.cloud_generic.azure import AzureResourceGraphClient
from packages.connectors.cloud_generic.resources import (
    CloudAccount,
    CloudResource,
    CloudRoleAssignment,
    to_raw,
)
from packages.core.interfaces.connector import IConnector
from packages.core.models.events import EventType, RawEvent

logger = logging.getLogger(__name__)
SOURCE = "cloud_generic"
FIXTURE_ADAPTERS = {"azure": azure.from_fixture, "aws": aws.from_fixture, "gcp": gcp.from_fixture}

Inventory = tuple[list[CloudAccount], list[CloudResource], list[CloudRoleAssignment]]


class CloudGenericConnector(IConnector):
    def __init__(
        self,
        tenant_id: str,
        provider: str,
        fixtures_path: str | None = None,
        azure_client: AzureResourceGraphClient | None = None,
    ) -> None:
        super().__init__(tenant_id, {"provider": provider, "fixtures_path": fixtures_path})
        if provider not in FIXTURE_ADAPTERS:
            raise ValueError(f"provider inconnu : {provider} (azure | aws | gcp)")
        if fixtures_path is None and provider != "azure":
            raise ValueError(f"{provider} : stub sur fixtures seulement (fixtures_path requis)")
        if fixtures_path is None and azure_client is None:
            raise ValueError("azure en direct : AzureResourceGraphClient requis")
        self.provider = provider
        self.fixtures_path = fixtures_path
        self.azure_client = azure_client
        self.coverage: dict[str, Any] = {}

    async def test_connection(self) -> bool:
        if self.fixtures_path:
            with open(self.fixtures_path, encoding="utf-8"):
                return True
        assert self.azure_client is not None
        await self.azure_client.query("resourcecontainers | take 1")
        return True

    async def _inventory(self) -> Inventory:
        if self.fixtures_path:
            with open(self.fixtures_path, encoding="utf-8") as f:
                return FIXTURE_ADAPTERS[self.provider](json.load(f))
        assert self.azure_client is not None
        return await self.azure_client.inventory()

    def _measure(self, resources: list[CloudResource]) -> None:
        unmapped = Counter(r.native_type for r in resources if r.kind == "other")
        total = len(resources)
        mapped = total - sum(unmapped.values())
        self.coverage = {
            "total": total,
            "mapped": mapped,
            "coverage_pct": round(100.0 * mapped / total, 1) if total else None,
            "unmapped_types": dict(unmapped.most_common()),
        }
        logger.info(
            "[cloud_generic/%s] %d ressource(s), %d mappée(s) (%s %%), types non mappés : %s",
            self.provider,
            total,
            mapped,
            self.coverage["coverage_pct"],
            self.coverage["unmapped_types"] or "aucun",
        )

    async def pull_full(self) -> list[RawEvent]:
        accounts, resources, assignments = await self._inventory()
        self._measure(resources)
        events = [self._wrap("cloud_account", to_raw(a)) for a in accounts]
        events += [self._wrap("cloud_resource", to_raw(r)) for r in resources if r.kind != "other"]
        events += [self._wrap("cloud_role_assignment", to_raw(ra)) for ra in assignments]
        return events

    async def subscribe_events(self) -> AsyncIterator[RawEvent]:
        while True:
            for event in await self.pull_full():
                yield event
            await asyncio.sleep(3600)

    def _wrap(self, object_type: str, record: dict[str, Any]) -> RawEvent:
        return RawEvent(
            event_id=str(uuid.uuid4()),
            tenant_id=self.tenant_id,
            source=SOURCE,
            event_type=EventType.NODE_UPDATED,
            timestamp=datetime.now(UTC),
            raw_data={"object_type": object_type, "record": record},
        )
