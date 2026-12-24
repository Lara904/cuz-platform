"""P3.6 : les findings GNN sont enrichis par la recherche ANN Qdrant ; tout écart ou
panne de l'index retombe sur neighbors.json de la même version, signalé."""

import numpy as np
import pytest
from qdrant_client import QdrantClient

from packages.detection import runner as runner_module
from packages.detection.gnn_anomalies import (
    REGISTRY_NEIGHBORS_SOURCE,
    NeighborLookupResult,
    scores_to_findings,
)
from packages.detection.runner import _qdrant_neighbor_lookup
from packages.detection.tests.test_gnn_anomalies import _population
from packages.ml.vectorstore.qdrant_store import QdrantNodeStore

TENANT = "acmecorp"
SERVED = "20261224T100000Z"
REGISTRY_NEIGHBORS = {"n50": [{"id": "n7", "similarity": 0.97}]}


@pytest.fixture
def population():
    nodes, scores = _population()
    scores["n50"] *= 8  # seul nœud signalé
    return nodes, scores


@pytest.fixture
def qdrant_store(population):
    nodes, _ = population
    ids = sorted(nodes)
    rng = np.random.default_rng(0)
    matrix = rng.normal(size=(len(ids), 8)).astype(np.float32)
    matrix[ids.index("n11")] = matrix[ids.index("n50")] + 0.01  # voisin évident de n50
    store = QdrantNodeStore(QdrantClient(":memory:"), TENANT)
    store.index_version(SERVED, ids, matrix, [nodes[i].node_type for i in ids])
    store.activate_version(SERVED)
    return store


def test_lookup_is_called_only_for_flagged_nodes(population):
    nodes, scores = population
    asked: list[list[str]] = []

    def lookup(ids):
        asked.append(ids)
        return NeighborLookupResult({"n50": [{"id": "n3", "similarity": 0.9}]}, "test-source")

    result = scores_to_findings(TENANT, scores, nodes, neighbor_lookup=lookup, model_version_id="v")
    assert asked == [["n50"]]  # une requête groupée, pas une par nœud du SI
    meta = result.findings[0].metadata
    assert (
        meta["nearest_neighbors"][0]["id"] == "n3"
        and meta["nearest_neighbors_source"] == "test-source"
    )


def test_lookup_notice_reaches_detection_errors_and_neighbors_are_capped_to_five(population):
    nodes, scores = population
    many = [{"id": f"n{i}", "similarity": 0.9} for i in range(1, 12)] + [
        {"id": "deleted-since-training", "similarity": 0.95}
    ]

    def lookup(ids):
        return NeighborLookupResult({"n50": many}, "src", notice="GNN : index désynchronisé")

    result = scores_to_findings(TENANT, scores, nodes, neighbor_lookup=lookup, model_version_id="v")
    near = result.findings[0].metadata["nearest_neighbors"]
    assert len(near) == 5 and all(n["id"] in nodes for n in near)
    assert result.notices == ["GNN : index désynchronisé"]


def test_no_lookup_when_nothing_is_flagged():
    nodes, scores = _population()

    def lookup(ids):
        raise AssertionError("aucun nœud signalé : aucune requête Qdrant")

    assert (
        scores_to_findings(
            TENANT, scores, nodes, neighbor_lookup=lookup, model_version_id="v"
        ).findings
        == []
    )


def test_in_sync_index_serves_ann_neighbors(qdrant_store):
    res = _qdrant_neighbor_lookup(lambda: qdrant_store, SERVED, REGISTRY_NEIGHBORS)(["n50"])
    assert res.notice is None and "Qdrant" in res.source and SERVED in res.source
    assert res.neighbors["n50"][0]["id"] == "n11" and len(res.neighbors["n50"]) == 10


def test_desynchronised_index_falls_back_to_registry_with_notice(qdrant_store):
    res = _qdrant_neighbor_lookup(lambda: qdrant_store, "20261225T100000Z", REGISTRY_NEIGHBORS)(
        ["n50"]
    )
    assert res.neighbors == REGISTRY_NEIGHBORS and res.source == REGISTRY_NEIGHBORS_SOURCE
    assert "désynchronisé" in res.notice and SERVED in res.notice


@pytest.mark.parametrize(
    "factory",
    [
        lambda: (_ for _ in ()).throw(ConnectionError("refused")),  # serveur injoignable
        lambda: (_ for _ in ()).throw(ImportError("qdrant_client")),  # dépendance absente
    ],
)
def test_unavailable_index_falls_back_to_registry_without_internal_details(factory):
    res = _qdrant_neighbor_lookup(factory, SERVED, REGISTRY_NEIGHBORS)(["n50"])
    assert res.neighbors == REGISTRY_NEIGHBORS
    assert res.notice == "GNN : index Qdrant indisponible -- voisins lus depuis le registre"


def test_unconfigured_index_is_a_deployment_choice_not_a_failure():
    res = _qdrant_neighbor_lookup(lambda: None, SERVED, REGISTRY_NEIGHBORS)(["n50"])
    assert res.notice is None and res.source == REGISTRY_NEIGHBORS_SOURCE


def test_vector_store_disabled_without_qdrant_url(monkeypatch):
    monkeypatch.setenv("QDRANT_URL", "")
    assert runner_module._gnn_vector_store(TENANT) is None


def test_runner_uses_qdrant_neighbors_end_to_end(monkeypatch, tmp_path, qdrant_store):
    from packages.detection.tests.test_gnn_anomalies import GRAPH, _registry_with_version, _runner

    registry = _registry_with_version(tmp_path)  # version servie 20261222T100000Z
    runner = _runner(monkeypatch, registry, GRAPH)
    qdrant_store.index_version(
        "20261222T100000Z", ["n50", "n11", "n12"], np.eye(3, 4, dtype=np.float32) + 0.1
    )
    qdrant_store.activate_version("20261222T100000Z")
    monkeypatch.setattr(runner_module, "_gnn_vector_store", lambda t: qdrant_store)
    findings, errors = runner.run_all_with_status(TENANT)
    gnn = [f for f in findings if f.rule_id.startswith("ANOMALY-GNN-")]
    assert errors == [] and [f.affected_nodes[0] for f in gnn] == ["n50"]
    assert "Qdrant" in gnn[0].metadata["nearest_neighbors_source"]
    assert {n["id"] for n in gnn[0].metadata["nearest_neighbors"]} == {"n11", "n12"}
