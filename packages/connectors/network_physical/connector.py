# packages/connectors/network_physical/connector.py
"""P2.22 (DEC-053) : connecteur réseau physique (switches, routeurs, pare-feux).

Deux modes, même sortie :
- `snmp` : interrogation SNMP v2c en lecture seule d'une liste d'équipements (snmp.py) ;
- `export` : import de l'export fabricant quand aucun accès SNMP n'est donné (le plan le
  prévoit) -- deux CSV : inventaire (`hostname,role,vendor,model,os_version,mgmt_ip,serial,
  site`) et voisinage (`local_device,local_port,remote_name,remote_port`, issu de
  `show lldp/cdp neighbors`).

Limite assumée (plan) : un fabricant générique testé (OID standard / export tabulaire), pas un
catalogue multi-constructeur. RÈGLE 1 : aucune écriture dans Neo4j.
"""

from __future__ import annotations

import asyncio
import csv
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

from packages.connectors.network_physical.snmp import Walker, collect_device
from packages.core.interfaces.connector import IConnector
from packages.core.models.events import EventType, RawEvent

SOURCE = "network_physical"
INVENTORY_COLUMNS = {"hostname", "role", "vendor", "model", "mgmt_ip"}
LINK_COLUMNS = {"local_device", "local_port", "remote_name", "remote_port"}


def _read_csv(path: str, required: set[str]) -> list[dict[str, str]]:
    with open(path, encoding="utf-8", newline="") as f:
        reader = csv.DictReader(f)
        missing = required - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"colonnes manquantes dans {path} : {sorted(missing)}")
        return [{k: (v or "").strip() for k, v in row.items()} for row in reader]


class NetworkPhysicalConnector(IConnector):
    def __init__(
        self,
        tenant_id: str,
        mode: str,
        inventory_path: str | None = None,
        links_path: str | None = None,
        snmp_hosts: list[str] | None = None,
        walker: Walker | None = None,
        roles: dict[str, str] | None = None,
    ) -> None:
        super().__init__(tenant_id, {"mode": mode})
        if mode == "export" and not (inventory_path and links_path):
            raise ValueError("mode export : inventory_path et links_path requis")
        if mode == "snmp" and not (snmp_hosts and walker):
            raise ValueError("mode snmp : snmp_hosts et walker requis")
        if mode not in ("export", "snmp"):
            raise ValueError(f"mode inconnu : {mode} (export | snmp)")
        self.mode = mode
        self.inventory_path = inventory_path
        self.links_path = links_path
        self.snmp_hosts = snmp_hosts or []
        self.walker = walker
        self.roles = roles or {}

    async def test_connection(self) -> bool:
        if self.mode == "export":
            _read_csv(str(self.inventory_path), INVENTORY_COLUMNS)
            return True
        assert self.walker is not None
        self.walker(self.snmp_hosts[0], "1.3.6.1.2.1.1.5.0")
        return True

    def _from_export(self) -> list[dict[str, Any]]:
        devices: dict[str, dict[str, Any]] = {
            row["hostname"]: {
                "hostname": row["hostname"],
                "role": row.get("role") or "unknown",
                "hardware_vendor": row.get("vendor"),
                "model": row.get("model"),
                "os_version": row.get("os_version"),
                "mgmt_ip": row.get("mgmt_ip"),
                "serial": row.get("serial"),
                "site": row.get("site"),
                "neighbors": [],
            }
            for row in _read_csv(str(self.inventory_path), INVENTORY_COLUMNS)
        }
        for link in _read_csv(str(self.links_path), LINK_COLUMNS):
            device = devices.get(link["local_device"])
            if device is None:
                raise ValueError(f"lien depuis un équipement absent de l'inventaire : {link}")
            device["neighbors"].append(
                {k: link[k] for k in ("local_port", "remote_name", "remote_port")}
            )
        return list(devices.values())

    def _from_snmp(self) -> list[dict[str, Any]]:
        assert self.walker is not None
        devices = []
        for host in self.snmp_hosts:
            device = collect_device(host, self.walker)
            device["role"] = self.roles.get(device["hostname"], "unknown")
            devices.append(device)
        return devices

    async def pull_full(self) -> list[RawEvent]:
        devices = self._from_export() if self.mode == "export" else self._from_snmp()
        known = sorted(d["hostname"] for d in devices)
        # Qui déclare un lien VERS chaque équipement : un lien vu des deux côtés ne doit
        # donner qu'une arête, un lien vu d'un seul côté doit quand même en donner une.
        linked_from: dict[str, set[str]] = {}
        for d in devices:
            for nb in d.get("neighbors", []):
                linked_from.setdefault(nb["remote_name"], set()).add(d["hostname"])
        return [
            self._wrap(
                {
                    **d,
                    "known_devices": known,
                    "linked_from": sorted(linked_from.get(d["hostname"], [])),
                }
            )
            for d in devices
        ]

    async def subscribe_events(self) -> AsyncIterator[RawEvent]:
        while True:
            for event in await self.pull_full():
                yield event
            await asyncio.sleep(3600)

    def _wrap(self, device: dict[str, Any]) -> RawEvent:
        return RawEvent(
            event_id=str(uuid.uuid4()),
            tenant_id=self.tenant_id,
            source=SOURCE,
            event_type=EventType.NODE_UPDATED,
            timestamp=datetime.now(UTC),
            raw_data={"object_type": "network_device", "device": device},
        )
