# P2.20 (DEC-053) : connecteur cloud public générique (Azure en profondeur, AWS/GCP stubs).
import json

import httpx
import pytest

from packages.connectors.cloud_generic.azure import AzureResourceGraphClient, azure_kind
from packages.connectors.cloud_generic.connector import CloudGenericConnector
from packages.connectors.cloud_generic.resources import exposed_ports, port_in_range
from packages.core.models.enums import EdgeType, NodeType
from packages.ingestion.normalizer import Normalizer

TENANT = "acmecorp"
AZ = "tests/fixtures/cloud_generic/azure_resource_graph.json"
AWS = "tests/fixtures/cloud_generic/aws_config.json"
GCP = "tests/fixtures/cloud_generic/gcp_assets.json"
SUB = "0f1e2d3c-aaaa-bbbb-cccc-000000000001"


async def _graph(provider, path):
    connector = CloudGenericConnector(TENANT, provider, fixtures_path=path)
    raws = await connector.pull_full()
    normalizer = Normalizer()
    events = [n for r in raws for n in normalizer.normalize(r)]
    nodes = {ev.node.id: ev.node for ev in events if ev.node is not None}
    edges = [ev.edge for ev in events if ev.edge is not None]
    return connector, nodes, edges


def test_port_ranges_and_exposure():
    assert port_in_range(22, "20-25") and port_in_range(22, "*") and not port_in_range(22, "443")
    assert exposed_ports(["22", "443"]) == [22]
    assert exposed_ports(["*"])[:2] == [22, 23]


def test_azure_kind_distinguishes_function_apps():
    assert azure_kind("Microsoft.Web/sites", "functionapp,linux") == "function"
    assert azure_kind("Microsoft.Web/sites", "app,linux") == "web_app"
    assert azure_kind("microsoft.insights/components", None) == "other"


@pytest.mark.asyncio
async def test_azure_coverage_above_95_percent_and_unmapped_types_listed():
    connector, nodes, _ = await _graph("azure", AZ)
    assert connector.coverage["total"] == 21
    assert connector.coverage["coverage_pct"] > 95  # critère du plan
    assert connector.coverage["unmapped_types"] == {"microsoft.insights/components": 1}
    assert not any(n.name == "appi-acmecorp" for n in nodes.values())  # jamais mappé au hasard


@pytest.mark.asyncio
async def test_azure_security_flags_from_nsg_and_storage():
    _, nodes, _ = await _graph("azure", AZ)
    by_name = {n.name: n for n in nodes.values()}
    bastion = by_name["nsg-bastion"]
    assert bastion.node_type == NodeType.NETWORK
    assert bastion.attributes["port_22_exposed"] is True
    assert bastion.attributes["internet_exposed_ports"] == [22]
    app = by_name["nsg-app"]  # 3389 en Deny, le reste depuis 10/8 seulement
    assert (
        app.attributes["port_22_exposed"] is False
        and app.attributes["critical_port_exposed"] is False
    )
    exports = by_name["acmecorpexports"]
    assert exports.node_type == NodeType.STORAGE
    assert exports.attributes["allow_blob_public_access"] is True
    assert "is_public" not in exports.attributes  # niveau conteneur illisible : jamais supposé
    assert by_name["acme-billing-func"].node_type == NodeType.FUNCTION
    assert by_name["aks-acmecorp"].node_type == NodeType.CLUSTER


@pytest.mark.asyncio
async def test_azure_resources_attached_to_subscription_with_hosts_or_part_of():
    _, nodes, edges = await _graph("azure", AZ)
    account_id = f"cloud_generic:azure/account/{SUB}"
    assert nodes[account_id].node_type == NodeType.CLOUD_ACCOUNT
    ids = set(nodes)
    for edge in edges:  # aucune arête vers un nœud qui n'est pas émis (hors principaux Entra)
        if edge.edge_type != EdgeType.HAS_ROLE:
            assert edge.source_id in ids and edge.target_id in ids, edge
    vm = next(n for n in nodes.values() if n.name == "vm-bastion")
    assert any(
        e.edge_type == EdgeType.HOSTS and e.source_id == account_id and e.target_id == vm.id
        for e in edges
    )
    nsg = next(n for n in nodes.values() if n.name == "nsg-bastion")
    assert any(
        e.edge_type == EdgeType.PART_OF and e.source_id == nsg.id and e.target_id == account_id
        for e in edges
    )


@pytest.mark.asyncio
async def test_azure_role_assignments_follow_the_entra_and_k8s_model():
    _, nodes, edges = await _graph("azure", AZ)
    grants = {n.name: n for n in nodes.values() if n.node_type == NodeType.ROLE}
    owner = grants["Owner @ account"]
    assert owner.attributes["is_admin"] is True and "permanent" not in owner.attributes
    assert grants["Reader @ account"].attributes["is_admin"] is False
    has_role = [e for e in edges if e.edge_type == EdgeType.HAS_ROLE]
    assert any(
        e.source_id == "entra_id:11111111-0000-0000-0000-00000000d1a7" and e.target_id == owner.id
        for e in has_role
    )
    allows = {e.source_id: e.target_id for e in edges if e.edge_type == EdgeType.ALLOWS}
    assert allows[owner.id] == f"cloud_generic:azure/account/{SUB}"
    contributor = grants["Contributor @ resource"]  # portée : un compte de stockage précis
    assert nodes[allows[contributor.id]].name == "acmecorpexports"
    rg_reader = next(
        g for n, g in grants.items() if g.attributes["scope_level"] == "resource_group"
    )
    assert allows[rg_reader.id] == f"cloud_generic:azure/account/{SUB}"  # RG rattaché au compte


@pytest.mark.asyncio
async def test_aws_and_gcp_stubs_run_on_fixtures():
    """Critère du plan : stubs des 2 autres providers exécutés sur fixtures sans erreur."""
    aws_conn, aws_nodes, _ = await _graph("aws", AWS)
    assert aws_conn.coverage["coverage_pct"] == 100.0
    by_name = {n.name: n for n in aws_nodes.values()}
    assert by_name["acmecorp-public-assets"].attributes["is_public"] is True
    assert by_name["sg-ssh-world"].attributes["port_22_exposed"] is True
    gcp_conn, gcp_nodes, _ = await _graph("gcp", GCP)
    by_name = {n.name: n for n in gcp_nodes.values()}
    assert by_name["acmecorp-ml-datasets"].attributes["is_public"] is True
    assert by_name["allow-rdp"].attributes["internet_exposed_ports"] == [3389]


def test_stub_providers_refuse_live_mode():
    with pytest.raises(ValueError, match="stub"):
        CloudGenericConnector(TENANT, "aws")


@pytest.mark.asyncio
async def test_azure_live_client_paginates_and_uses_management_scope():
    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        if "login.microsoftonline.com" in request.url.host:
            assert b"management.azure.com" in request.content
            return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
        body = json.loads(request.content)
        calls.append(body)
        assert request.headers["Authorization"] == "Bearer t"
        if "$skipToken" not in body["options"]:
            return httpx.Response(200, json={"data": [{"n": 1}], "$skipToken": "next"})
        return httpx.Response(200, json={"data": [{"n": 2}]})

    client = AzureResourceGraphClient(
        "tid", "cid", "sec", subscriptions=["s1"], transport=httpx.MockTransport(handler)
    )
    rows = await client.query("resources")
    assert rows == [{"n": 1}, {"n": 2}]
    assert calls[0]["subscriptions"] == ["s1"] and calls[1]["options"]["$skipToken"] == "next"


@pytest.mark.asyncio
async def test_azure_live_error_fails_the_scan_instead_of_returning_empty():
    def handler(request):
        if "login" in request.url.host:
            return httpx.Response(200, json={"access_token": "t", "expires_in": 3600})
        return httpx.Response(403, json={"error": {"code": "AuthorizationFailed"}})

    client = AzureResourceGraphClient("tid", "cid", "sec", transport=httpx.MockTransport(handler))
    connector = CloudGenericConnector(TENANT, "azure", azure_client=client)
    with pytest.raises(httpx.HTTPStatusError):
        await connector.pull_full()
