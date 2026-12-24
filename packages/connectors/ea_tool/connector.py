# packages/connectors/ea_tool/connector.py
"""P2.23 (DEC-053) : connecteur outil d'architecture d'entreprise (LeanIX, Ardoq...).

Importe un export générique (les deux outils cités par la vision produit savent produire un
export tabulaire) :
- JSON : `{"applications": [...], "interfaces": [...], "process_links": [...]}` ;
- CSV  : une ligne par application (`id,name,criticality,lifecycle,owner`), sans flux.

Une application de l'outil EA est rapprochée d'une application DÉJÀ dans le graphe (CMDB,
Entra...) par nom normalisé (« Billing API » == « billing-api ») : elle ENRICHIT ce nœud
(criticité métier déclarée, cycle de vie, responsable) au lieu d'en créer un doublon. Sans
correspondance, elle devient un nœud APPLICATION de source `ea_tool` (déclarative, hors
SHADOW-IT), que la résolution probabiliste (P2.5) proposera à la validation humaine (P2.6)
si une application proche existe sous un autre nom. Plusieurs correspondances : rien n'est
écrit, l'ambiguïté est signalée. RÈGLE 1 : aucune écriture dans Neo4j.
"""

from __future__ import annotations

import asyncio
import csv
import json
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

from packages.core.interfaces.connector import IConnector
from packages.core.models.events import EventType, RawEvent

SOURCE = "ea_tool"
APP_REQUIRED = {"id", "name"}


class EAToolConnector(IConnector):
    def __init__(self, tenant_id: str, export_path: str) -> None:
        super().__init__(tenant_id, {"export_path": export_path})
        self.export_path = export_path

    async def test_connection(self) -> bool:
        self._load()
        return True

    def _load(self) -> dict[str, list[dict[str, Any]]]:
        if self.export_path.endswith(".csv"):
            with open(self.export_path, encoding="utf-8", newline="") as f:
                reader = csv.DictReader(f)
                missing = APP_REQUIRED - set(reader.fieldnames or [])
                if missing:
                    raise ValueError(
                        f"colonnes manquantes dans {self.export_path} : {sorted(missing)}"
                    )
                apps = [dict(row) for row in reader]
            return {"applications": apps, "interfaces": [], "process_links": []}
        with open(self.export_path, encoding="utf-8") as f:
            data = json.load(f)
        apps = data.get("applications")
        if not isinstance(apps, list):
            raise ValueError(f"{self.export_path} : clé `applications` absente ou invalide")
        for app in apps:
            if not APP_REQUIRED <= set(app):
                raise ValueError(f"application EA sans id/name : {app}")
        return {
            "applications": apps,
            "interfaces": list(data.get("interfaces") or []),
            "process_links": list(data.get("process_links") or []),
        }

    async def pull_full(self) -> list[RawEvent]:
        data = self._load()
        names = {a["id"]: a["name"] for a in data["applications"]}
        events = [self._wrap("ea_application", {"application": a}) for a in data["applications"]]
        for itf in data["interfaces"]:
            events.append(
                self._wrap(
                    "ea_interface",
                    {
                        "interface": itf,
                        "from_name": names.get(itf["from"], itf["from"]),
                        "to_name": names.get(itf["to"], itf["to"]),
                    },
                )
            )
        for link in data["process_links"]:
            events.append(
                self._wrap(
                    "ea_process_link",
                    {
                        "link": link,
                        "application_name": names.get(link["application"], link["application"]),
                    },
                )
            )
        return events

    async def subscribe_events(self) -> AsyncIterator[RawEvent]:
        while True:
            for event in await self.pull_full():
                yield event
            await asyncio.sleep(86400)

    def _wrap(self, object_type: str, payload: dict[str, Any]) -> RawEvent:
        return RawEvent(
            event_id=str(uuid.uuid4()),
            tenant_id=self.tenant_id,
            source=SOURCE,
            event_type=EventType.NODE_UPDATED,
            timestamp=datetime.now(UTC),
            raw_data={"object_type": object_type, **payload},
        )
