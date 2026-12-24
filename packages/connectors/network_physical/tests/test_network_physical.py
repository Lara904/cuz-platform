# P2.22 (DEC-053) : réseau physique (export fabricant ou SNMP générique).
import pytest

from packages.connectors.network_physical.connector import NetworkPhysicalConnector
from packages.connectors.network_physical.snmp import (
    IF_OPER_STATUS,
    LLDP_LOC_PORT_ID,
    LLDP_REM_PORT_ID,
    LLDP_REM_SYS_NAME,
    SYS_DESCR,
    SYS_NAME,
    collect_device,
)
from packages.core.models.enums import EdgeType, NodeType
from packages.ingestion.normalizer import Normalizer

INV = "tests/fixtures/acmecorp_network_inventory.csv"
LINKS = "tests/fixtures/acmecorp_network_links.csv"


async def _events(connector):
    return [n for r in await connector.pull_full() for n in Normalizer().normalize(r)]


@pytest.mark.asyncio
async def test_export_mode_builds_devices_and_deduplicated_links():
    events = await _events(NetworkPhysicalConnector("acmecorp", "export", INV, LINKS))
    nodes = {ev.node.name: ev.node for ev in events if ev.node is not None}
    assert set(nodes) == {"rtr-wan-01", "fw-edge-01", "core-sw-01", "acc-sw-01", "acc-sw-02"}
    assert all(n.node_type == NodeType.NETWORK for n in nodes.values())
    assert nodes["fw-edge-01"].attributes["device_role"] == "firewall"
    assert nodes["fw-edge-01"].attributes["hardware_vendor"] == "Fortinet"
    assert nodes["fw-edge-01"].id == "network_physical:fw-edge-01"
    direct = [(e.source_id, e.target_id) for ev in events if (e := ev.edge) is not None]
    assert all(ev.edge.edge_type == EdgeType.CONNECTS_TO for ev in events if ev.edge)
    # rtr<->fw et fw<->core vus des deux côtés : une seule arête chacun
    assert len(direct) == 4
    assert ("network_physical:fw-edge-01", "network_physical:rtr-wan-01") in direct
    # vu d'un seul côté (core-sw-01 -> acc-sw-01) : l'arête existe quand même
    assert ("network_physical:core-sw-01", "network_physical:acc-sw-01") in direct


@pytest.mark.asyncio
async def test_unknown_neighbours_become_edges_resolved_on_existing_servers():
    events = await _events(NetworkPhysicalConnector("acmecorp", "export", INV, LINKS))
    matched = [ev.matched_edge for ev in events if ev.matched_edge is not None]
    names = sorted(m.target.match.name for m in matched)
    assert names == [
        "lab-printer-07",
        "srv-prod-01",
        "srv-prod-02",
        "srv-prod-03",
        "srv-stg-01",
        "srv-stg-02",
    ]
    assert all(m.target.match.node_types == ["SERVER", "VIRTUAL_MACHINE"] for m in matched)


@pytest.mark.asyncio
async def test_link_from_device_absent_of_inventory_is_rejected(tmp_path):
    links = tmp_path / "links.csv"
    links.write_text("local_device,local_port,remote_name,remote_port\nghost,1,core-sw-01,2\n")
    with pytest.raises(ValueError, match="absent de l'inventaire"):
        await NetworkPhysicalConnector("acmecorp", "export", INV, str(links)).pull_full()


def _fake_walker():
    data = {
        "10.99.0.10": {
            "1.3.6.1.2.1.1": {SYS_NAME: "core-sw-01", SYS_DESCR: "Cisco IOS XE"},
            IF_OPER_STATUS: {
                f"{IF_OPER_STATUS}.1": "1",
                f"{IF_OPER_STATUS}.2": "2",
                f"{IF_OPER_STATUS}.3": "1",
            },
            LLDP_LOC_PORT_ID: {
                f"{LLDP_LOC_PORT_ID}.1": "Gi1/0/1",
                f"{LLDP_LOC_PORT_ID}.3": "Te1/1/1",
            },
            LLDP_REM_PORT_ID: {
                f"{LLDP_REM_PORT_ID}.0.1.1": "ge-0/0/23",
                f"{LLDP_REM_PORT_ID}.0.3.1": "port1",
            },
            LLDP_REM_SYS_NAME: {
                f"{LLDP_REM_SYS_NAME}.0.1.1": "acc-sw-01",
                f"{LLDP_REM_SYS_NAME}.0.3.1": "fw-edge-01",
            },
        }
    }
    return lambda host, oid: data[host].get(oid, {})


def test_snmp_collection_reads_identity_interfaces_and_lldp_neighbours():
    device = collect_device("10.99.0.10", _fake_walker())
    assert device["hostname"] == "core-sw-01"
    assert (device["interfaces_total"], device["interfaces_up"]) == (3, 2)
    assert {
        "local_port": "Gi1/0/1",
        "remote_name": "acc-sw-01",
        "remote_port": "ge-0/0/23",
    } in device["neighbors"]


@pytest.mark.asyncio
async def test_snmp_mode_produces_the_same_shape_as_export():
    connector = NetworkPhysicalConnector(
        "acmecorp",
        "snmp",
        snmp_hosts=["10.99.0.10"],
        walker=_fake_walker(),
        roles={"core-sw-01": "switch"},
    )
    events = await _events(connector)
    node = next(ev.node for ev in events if ev.node is not None)
    assert node.name == "core-sw-01" and node.attributes["device_role"] == "switch"
    assert len([ev for ev in events if ev.matched_edge]) == 2  # voisins non inventoriés
