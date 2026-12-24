# packages/connectors/observability/connector.py
"""P2.21 (DEC-053) : connecteur observabilité (Prometheus ou compatible).

Interroge l'API HTTP de Prometheus (`GET /api/v1/targets?state=active`) : pour chaque cible
scrapée, son état (`health` = up/down), sa dernière collecte et sa dernière erreur. Ces
informations ENRICHISSENT les nœuds déjà connus (SERVER, CONTAINER, APPLICATION...) au lieu
de créer de nouveaux nœuds, comme le demande le plan.

Rattachement d'une cible à un nœud, par ordre de préférence (labels de la cible) :
1. `node`  (relabel de __meta_kubernetes_node_name) -> SERVER vu par kubernetes ;
2. `pod`   (relabel de __meta_kubernetes_pod_name)  -> CONTAINER vu par kubernetes ;
3. hôte de `instance` (sans le port)               -> SERVER / VIRTUAL_MACHINE / APPLICATION /
   DATABASE de même nom (toutes sources).
Plusieurs cibles pour un même nœud sont agrégées (sain seulement si TOUTES sont saines).
Le GraphWriter n'écrit que si exactement un nœud correspond (DEC-053) ; sinon c'est compté.

RÈGLE 1 : aucune écriture dans Neo4j.
"""

from __future__ import annotations

import asyncio
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

import httpx

from packages.core.interfaces.connector import IConnector
from packages.core.models.events import EventType, RawEvent

SOURCE = "observability"


def target_key(labels: dict[str, str]) -> tuple[str, str] | None:
    """(stratégie, valeur) de rattachement d'une cible, ou None si inexploitable."""
    if labels.get("node"):
        return "k8s_node", labels["node"]
    if labels.get("pod"):
        return "k8s_pod", labels["pod"]
    instance = labels.get("instance", "")
    host = instance.rsplit(":", 1)[0] if instance.count(":") == 1 else instance
    host = host.strip("[]")
    if host and not host.replace(".", "").isdigit():  # une IP seule n'est pas un nom de nœud
        return "hostname", host
    return None


def aggregate_targets(active_targets: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    """Regroupe les cibles par nœud visé. Retourne (agrégats, cibles non rattachables)."""
    groups: dict[tuple[str, str], dict[str, Any]] = {}
    unusable = 0
    for target in active_targets:
        labels = target.get("labels") or {}
        key = target_key(labels)
        if key is None:
            unusable += 1
            continue
        g = groups.setdefault(
            key,
            {
                "strategy": key[0],
                "name": key[1],
                "jobs": set(),
                "targets": 0,
                "healthy": 0,
                "last_scrape": None,
                "last_errors": [],
            },
        )
        g["targets"] += 1
        g["jobs"].add(labels.get("job", ""))
        if target.get("health") == "up":
            g["healthy"] += 1
        elif target.get("lastError"):
            g["last_errors"].append(str(target["lastError"])[:200])
        scrape = target.get("lastScrape")
        if scrape and (g["last_scrape"] is None or scrape > g["last_scrape"]):
            g["last_scrape"] = scrape
    out = []
    for g in groups.values():
        out.append(
            {
                **g,
                "jobs": sorted(j for j in g["jobs"] if j),
                "scrape_healthy": g["healthy"] == g["targets"],
                "last_errors": g["last_errors"][:3],
            }
        )
    return sorted(out, key=lambda g: (g["strategy"], g["name"])), unusable


class ObservabilityConnector(IConnector):
    def __init__(
        self,
        tenant_id: str,
        prometheus_url: str,
        bearer_token: str = "",
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        super().__init__(tenant_id, {"prometheus_url": prometheus_url})
        self.url = prometheus_url.rstrip("/")
        self.bearer_token = bearer_token
        self.transport = transport
        self.unusable_targets = 0

    def _client(self) -> httpx.AsyncClient:
        headers = {"Authorization": f"Bearer {self.bearer_token}"} if self.bearer_token else {}
        return httpx.AsyncClient(timeout=30, transport=self.transport, headers=headers)

    async def test_connection(self) -> bool:
        async with self._client() as client:
            r = await client.get(f"{self.url}/-/ready")
            r.raise_for_status()
            return True

    async def _active_targets(self) -> list[dict[str, Any]]:
        async with self._client() as client:
            r = await client.get(f"{self.url}/api/v1/targets", params={"state": "active"})
            r.raise_for_status()
            body = r.json()
        if body.get("status") != "success":
            raise RuntimeError(f"Prometheus : statut {body.get('status')} ({body.get('error')})")
        return list((body.get("data") or {}).get("activeTargets") or [])

    async def pull_full(self) -> list[RawEvent]:
        groups, self.unusable_targets = aggregate_targets(await self._active_targets())
        return [self._wrap(g) for g in groups]

    async def subscribe_events(self) -> AsyncIterator[RawEvent]:
        while True:
            for event in await self.pull_full():
                yield event
            await asyncio.sleep(300)

    def _wrap(self, group: dict[str, Any]) -> RawEvent:
        return RawEvent(
            event_id=str(uuid.uuid4()),
            tenant_id=self.tenant_id,
            source=SOURCE,
            event_type=EventType.NODE_UPDATED,
            timestamp=datetime.now(UTC),
            raw_data={"object_type": "scrape_status", "group": group},
        )
