# packages/connectors/network_egress/connector.py
"""P2.19 (DEC-053) : shadow IT par les logs réseau sortants (DNS ou proxy).

Lit un export de journaux sortants au format simplifié `timestamp,source_ip,domain`
(CSV, une ligne par requête ou par résolution DNS), agrège par éditeur SaaS reconnu dans le
catalogue (config/saas_catalog.json) et émet un nœud APPLICATION par éditeur.

Ce que ça détecte : les SaaS auxquels l'organisation SE CONNECTE, qu'aucune autre source ne
déclare. Ce que ça ne détecte pas : les applications installées localement (il faudrait un
agent poste), ni un éditeur absent du catalogue (compté dans `unmatched_domains`).

En production, le même format s'obtient d'un export du proxy ou du résolveur DNS ; seule
la lecture du fichier change, pas le mapping. RÈGLE 1 : aucune écriture dans Neo4j.
"""

from __future__ import annotations

import asyncio
import csv
import logging
import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

from packages.connectors.saas_catalog.catalog import SaaSCatalog
from packages.core.interfaces.connector import IConnector
from packages.core.models.events import EventType, RawEvent

logger = logging.getLogger(__name__)
SOURCE = "network_egress"
REQUIRED_COLUMNS = {"timestamp", "source_ip", "domain"}


class NetworkEgressConnector(IConnector):
    def __init__(self, tenant_id: str, logs_path: str, catalog: SaaSCatalog | None = None) -> None:
        super().__init__(tenant_id, {"logs_path": logs_path})
        self.logs_path = logs_path
        self.catalog = catalog or SaaSCatalog.load()
        self.unmatched_domains: set[str] = set()

    async def test_connection(self) -> bool:
        if not os.path.exists(self.logs_path):
            raise FileNotFoundError(f"journal sortant introuvable : {self.logs_path}")
        return True

    def _rows(self) -> list[dict[str, str]]:
        with open(self.logs_path, encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])
            if missing:
                # Un fichier mal formé ne doit pas passer pour « aucun SaaS détecté »
                raise ValueError(f"colonnes manquantes dans {self.logs_path} : {sorted(missing)}")
            return list(reader)

    def aggregate(self) -> list[dict[str, Any]]:
        by_vendor: dict[str, dict[str, Any]] = {}
        self.unmatched_domains = set()
        for row in self._rows():
            domain = (row.get("domain") or "").strip().lower()
            if not domain:
                continue
            vendor = self.catalog.match_domain(domain)
            if vendor is None:
                self.unmatched_domains.add(domain)
                continue
            ts = row["timestamp"].strip()
            agg = by_vendor.setdefault(
                vendor.id,
                {
                    "vendor_id": vendor.id,
                    "hits": 0,
                    "domains": set(),
                    "source_ips": set(),
                    "first_seen": ts,
                    "last_seen": ts,
                },
            )
            agg["hits"] += 1
            agg["domains"].add(domain)
            if row.get("source_ip"):
                agg["source_ips"].add(row["source_ip"].strip())
            agg["first_seen"] = min(agg["first_seen"], ts)
            agg["last_seen"] = max(agg["last_seen"], ts)
        out = []
        for agg in by_vendor.values():
            out.append(
                {
                    "vendor_id": agg["vendor_id"],
                    "hits": agg["hits"],
                    "domains": sorted(agg["domains"]),
                    "source_ip_count": len(agg["source_ips"]),
                    "first_seen": agg["first_seen"],
                    "last_seen": agg["last_seen"],
                }
            )
        return sorted(out, key=lambda a: a["vendor_id"])

    async def pull_full(self) -> list[RawEvent]:
        events = [self._wrap(agg) for agg in self.aggregate()]
        if self.unmatched_domains:
            logger.info(
                "[network_egress] %d domaine(s) hors catalogue SaaS (non qualifiés) : %s",
                len(self.unmatched_domains),
                sorted(self.unmatched_domains)[:10],
            )
        return events

    async def subscribe_events(self) -> AsyncIterator[RawEvent]:
        while True:
            for event in await self.pull_full():
                yield event
            await asyncio.sleep(3600)

    def _wrap(self, agg: dict[str, Any]) -> RawEvent:
        return RawEvent(
            event_id=str(uuid.uuid4()),
            tenant_id=self.tenant_id,
            source=SOURCE,
            event_type=EventType.NODE_UPDATED,
            timestamp=datetime.now(UTC),
            raw_data={"object_type": "saas_usage", "usage": agg},
        )
