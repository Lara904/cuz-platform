# P2.21 (DEC-053) : observabilité Prometheus -> enrichissement des nœuds existants.
import httpx
import pytest

from packages.connectors.observability.connector import (
    ObservabilityConnector,
    aggregate_targets,
    target_key,
)
from packages.ingestion.normalizer import Normalizer

TARGETS = [
    {
        "labels": {
            "job": "node-exporter",
            "instance": "172.18.0.3:9100",
            "node": "k3d-acmecorp-server-0",
        },
        "health": "up",
        "lastScrape": "2026-12-24T10:00:01Z",
    },
    {
        "labels": {
            "job": "node-exporter",
            "instance": "172.18.0.4:9100",
            "node": "k3d-acmecorp-agent-0",
        },
        "health": "down",
        "lastError": "connection refused",
        "lastScrape": "2026-12-24T10:00:02Z",
    },
    {
        "labels": {
            "job": "kubernetes-pods",
            "instance": "10.42.0.9:9090",
            "pod": "prometheus-7d9f",
            "namespace": "monitoring",
        },
        "health": "up",
        "lastScrape": "2026-12-24T10:00:03Z",
    },
    {"labels": {"job": "blackbox", "instance": "srv-prod-01.acme.local:9115"}, "health": "up"},
    {"labels": {"job": "static", "instance": "10.0.0.7:9100"}, "health": "up"},  # IP seule
]


def test_target_key_prefers_kubernetes_labels_and_ignores_bare_ips():
    assert target_key({"node": "n1", "instance": "x:1"}) == ("k8s_node", "n1")
    assert target_key({"pod": "p1"}) == ("k8s_pod", "p1")
    assert target_key({"instance": "srv-prod-01:9100"}) == ("hostname", "srv-prod-01")
    assert target_key({"instance": "10.0.0.7:9100"}) is None


def test_aggregation_is_healthy_only_if_every_target_is_up():
    groups, unusable = aggregate_targets(
        TARGETS
        + [
            {
                "labels": {"job": "cadvisor", "node": "k3d-acmecorp-server-0"},
                "health": "down",
                "lastError": "x",
            },
        ]
    )
    server = next(g for g in groups if g["name"] == "k3d-acmecorp-server-0")
    assert server["targets"] == 2 and server["healthy"] == 1 and server["scrape_healthy"] is False
    assert sorted(server["jobs"]) == ["cadvisor", "node-exporter"]
    assert unusable == 1


@pytest.mark.asyncio
async def test_connector_reads_active_targets_and_emits_enrichments_not_nodes():
    def handler(request: httpx.Request) -> httpx.Response:
        assert request.url.path == "/api/v1/targets" and request.url.params["state"] == "active"
        return httpx.Response(200, json={"status": "success", "data": {"activeTargets": TARGETS}})

    connector = ObservabilityConnector(
        "acmecorp", "http://prom:9090", transport=httpx.MockTransport(handler)
    )
    raws = await connector.pull_full()
    events = [n for r in raws for n in Normalizer().normalize(r)]
    assert all(ev.node is None and ev.edge is None for ev in events)  # aucun nœud créé
    by_name = {ev.enrichment.target.name: ev.enrichment for ev in events}
    agent = by_name["k3d-acmecorp-agent-0"]
    assert agent.key == "observability"
    assert agent.target.node_types == ["SERVER"] and agent.target.source == "kubernetes"
    assert agent.native == {"scrape_healthy": False}
    assert agent.data["last_errors"] == ["connection refused"]
    assert by_name["prometheus-7d9f"].target.node_types == ["CONTAINER"]
    assert by_name["srv-prod-01.acme.local"].target.source is None
    assert connector.unusable_targets == 1


@pytest.mark.asyncio
async def test_prometheus_error_status_fails_the_scan():
    transport = httpx.MockTransport(
        lambda r: httpx.Response(200, json={"status": "error", "error": "boom"})
    )
    with pytest.raises(RuntimeError, match="boom"):
        await ObservabilityConnector(
            "acmecorp", "http://prom:9090", transport=transport
        ).pull_full()
