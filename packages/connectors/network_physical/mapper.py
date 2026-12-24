# packages/connectors/network_physical/mapper.py
"""P2.22 (DEC-053) : équipement -> NETWORK ; voisinage -> CONNECTS_TO.

- voisin lui-même inventorié : arête directe entre les deux équipements (ids connus) ;
- voisin non inventorié (serveur, VM...) : arête par correspondance de nom vers un
  SERVER / VIRTUAL_MACHINE déjà dans le graphe (ex. srv-prod-01 de la CMDB). Résolue par le
  GraphWriter, écrite seulement si un seul nœud correspond (DEC-053).
Un lien vu des deux côtés (A->B et B->A) ne donne qu'une arête (paire triée)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.events import MatchedEdge, NodeMatch, NodeRef
from packages.core.models.node import CuzNode
from packages.core.scoring import compute_confidence, compute_freshness

SOURCE = "network_physical"


def device_node_id(hostname: str) -> str:
    return f"{SOURCE}:{hostname}"


class NetworkPhysicalMapper:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id

    def map_device(self, device: dict[str, Any]) -> CuzNode:
        last_seen = datetime.now(UTC)
        attributes = {
            k: device.get(k)
            for k in (
                "role",
                "hardware_vendor",
                "model",
                "os_version",
                "mgmt_ip",
                "serial",
                "site",
                "sys_descr",
                "interfaces_total",
                "interfaces_up",
            )
            if device.get(k) not in (None, "")
        }
        attributes["device_role"] = attributes.pop("role", "unknown")
        return CuzNode(
            tenant_id=self.tenant_id,
            node_type=NodeType.NETWORK,
            name=device["hostname"],
            external_id=device["hostname"],
            external_ids={SOURCE: device["hostname"]},
            confidence_score=compute_confidence([SOURCE]),
            freshness_score=compute_freshness(NodeType.NETWORK, last_seen),
            sources=[SOURCE],
            last_seen=last_seen,
            attributes=attributes,
            tags={"object_type": "physical_network_device"},
        )

    def map_links(self, device: dict[str, Any]) -> tuple[list[CuzEdge], list[MatchedEdge]]:
        known = set(device.get("known_devices", []))
        linked_from = set(device.get("linked_from", []))
        local = device["hostname"]
        direct: list[CuzEdge] = []
        matched: list[MatchedEdge] = []
        last_seen = datetime.now(UTC)
        for nb in device.get("neighbors", []):
            remote = nb["remote_name"]
            attrs = {"local_port": nb.get("local_port"), "remote_port": nb.get("remote_port")}
            if remote in known:
                if remote in linked_from and remote < local:
                    continue  # vu des deux côtés : seul l'équipement au plus petit nom l'émet
                direct.append(
                    CuzEdge(
                        tenant_id=self.tenant_id,
                        edge_type=EdgeType.CONNECTS_TO,
                        source_id=device_node_id(local),
                        target_id=device_node_id(remote),
                        confidence_score=compute_confidence([SOURCE]),
                        freshness_score=compute_freshness(NodeType.NETWORK, last_seen),
                        sources=[SOURCE],
                        last_seen=last_seen,
                        attributes=attrs,
                    )
                )
            else:
                matched.append(
                    MatchedEdge(
                        edge_type=EdgeType.CONNECTS_TO.value,
                        source=NodeRef(id=device_node_id(local)),
                        target=NodeRef(
                            match=NodeMatch(
                                node_types=[NodeType.SERVER.value, NodeType.VIRTUAL_MACHINE.value],
                                name=remote,
                            )
                        ),
                        sources=[SOURCE],
                        attributes=attrs,
                    )
                )
        return direct, matched
