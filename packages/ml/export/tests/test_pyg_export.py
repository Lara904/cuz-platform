# packages/ml/export/tests/test_pyg_export.py
import json
from datetime import UTC, datetime
from unittest.mock import MagicMock

import torch

from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.node import CuzNode
from packages.ml.export.placeholder_features import FEATURE_DIM, assemble_feature_matrix
from packages.ml.export.pyg_export import (
    build_hetero_data,
    export_tenant_graph,
    fetch_edges,
    fetch_nodes,
    to_homogeneous_for_dominant,
    validate_no_nan,
)

TENANT = "acmecorp"


def _node(node_type: NodeType, name: str, confidence: float = 0.9) -> CuzNode:
    return CuzNode(
        tenant_id=TENANT,
        node_type=node_type,
        name=name,
        external_id=name,
        confidence_score=confidence,
        freshness_score=0.8,
    )


def _edge(edge_type: EdgeType, source: CuzNode, target: CuzNode) -> CuzEdge:
    return CuzEdge(
        tenant_id=TENANT,
        edge_type=edge_type,
        source_id=source.id,
        target_id=target.id,
        confidence_score=0.9,
        freshness_score=0.8,
    )


# ---------------------------------------------------------------------------
# placeholder_features
# ---------------------------------------------------------------------------


def test_feature_matrix_has_uniform_dimension_across_node_types():
    nodes = [_node(NodeType.SERVER, "s1"), _node(NodeType.USER, "u1")]
    matrix = assemble_feature_matrix(nodes)
    assert matrix.shape == (2, FEATURE_DIM)


def test_feature_matrix_never_contains_nan():
    nodes = [_node(NodeType.SERVER, "s1"), _node(NodeType.USER, "u1", confidence=0.0)]
    matrix = assemble_feature_matrix(nodes)
    assert not (matrix != matrix).any()  # NaN != NaN


def test_feature_matrix_one_hot_encodes_node_type_distinctly():
    nodes = [_node(NodeType.SERVER, "s1"), _node(NodeType.USER, "u1")]
    matrix = assemble_feature_matrix(nodes)
    assert not (matrix[0, : len(NodeType)] == matrix[1, : len(NodeType)]).all()


# ---------------------------------------------------------------------------
# build_hetero_data (fonction pure)
# ---------------------------------------------------------------------------


def test_build_hetero_data_groups_nodes_by_type():
    servers = [_node(NodeType.SERVER, f"s{i}") for i in range(3)]
    users = [_node(NodeType.USER, f"u{i}") for i in range(2)]
    result = build_hetero_data(servers + users, [])
    assert result.data["SERVER"].x.shape == (3, FEATURE_DIM)
    assert result.data["USER"].x.shape == (2, FEATURE_DIM)
    assert result.node_ids_by_type["SERVER"] == [n.id for n in servers]


def test_build_hetero_data_creates_edge_index_per_triplet():
    server = _node(NodeType.SERVER, "s1")
    vm = _node(NodeType.VIRTUAL_MACHINE, "vm1")
    edge = _edge(EdgeType.HOSTS, server, vm)
    result = build_hetero_data([server, vm], [edge])
    triplet = ("SERVER", "HOSTS", "VIRTUAL_MACHINE")
    assert result.data[triplet].edge_index.shape == (2, 1)
    assert result.skipped_edges_missing_endpoint == 0


def test_build_hetero_data_skips_edges_with_missing_endpoint_without_crashing():
    server = _node(NodeType.SERVER, "s1")
    ghost = _node(NodeType.VIRTUAL_MACHINE, "ghost")  # jamais ajouté à la liste de nœuds
    edge = _edge(EdgeType.HOSTS, server, ghost)
    result = build_hetero_data([server], [edge])
    assert result.skipped_edges_missing_endpoint == 1
    assert ("SERVER", "HOSTS", "VIRTUAL_MACHINE") not in result.data.edge_types


def test_build_hetero_data_on_empty_graph():
    result = build_hetero_data([], [])
    assert result.node_ids_by_type == {}
    assert result.skipped_edges_missing_endpoint == 0


# ---------------------------------------------------------------------------
# to_homogeneous_for_dominant
# ---------------------------------------------------------------------------


def test_to_homogeneous_works_without_padding_because_dims_match():
    servers = [_node(NodeType.SERVER, f"s{i}") for i in range(4)]
    users = [_node(NodeType.USER, f"u{i}") for i in range(3)]
    edges = [_edge(EdgeType.DEPENDS_ON, servers[0], users[0])]
    hetero = build_hetero_data(servers + users, edges)
    homogeneous = to_homogeneous_for_dominant(hetero.data)
    assert homogeneous.x.shape == (7, FEATURE_DIM)
    assert not torch.isnan(homogeneous.x).any()


def test_to_homogeneous_on_totally_empty_graph_returns_empty_data_without_keyerror():
    hetero = build_hetero_data([], [])
    homogeneous = to_homogeneous_for_dominant(hetero.data)
    assert homogeneous.x.shape == (0, FEATURE_DIM)
    assert validate_no_nan(homogeneous)


def test_validate_no_nan_true_on_normal_graph():
    nodes = [_node(NodeType.SERVER, "s1")]
    hetero = build_hetero_data(nodes, [])
    homogeneous = to_homogeneous_for_dominant(hetero.data)
    assert validate_no_nan(homogeneous) is True


# ---------------------------------------------------------------------------
# fetch_nodes / fetch_edges (I/O, session Neo4j mockée -- pas de Neo4j réel
# disponible dans cet environnement, cf. rapport final)
# ---------------------------------------------------------------------------


def test_fetch_nodes_parses_rows_from_mocked_session():
    now = datetime.now(UTC).isoformat()
    row = {
        "id": "node-1",
        "node_type": "SERVER",
        "name": "web-01",
        "external_id": "ext-1",
        "confidence_score": 0.95,
        "freshness_score": 0.8,
        "sources": ["terraform"],
        "created_at": now,
        "updated_at": now,
        "last_seen": now,
        "attributes": json.dumps({"is_public": True}),
        "tags": json.dumps({}),
    }
    session = MagicMock()
    session.run.return_value.data.return_value = [row]

    nodes = fetch_nodes(session, TENANT)

    assert len(nodes) == 1
    assert nodes[0].id == "node-1"
    assert nodes[0].node_type == NodeType.SERVER
    assert nodes[0].attributes == {"is_public": True}
    session.run.assert_called_once()


def test_fetch_nodes_accepts_native_neo4j_temporal_type_for_created_at():
    """Écart réel constaté sur le tenant acmecorp (P3.3, 2026-12-17) : Neo4j peut
    restituer created_at/updated_at/last_seen comme neo4j.time.DateTime (type
    temporel natif, pas une chaîne ISO) -- fromisoformat() plantait dessus
    (TypeError: argument must be str)."""
    import neo4j.time as neo4j_time

    native_dt = neo4j_time.DateTime(2026, 1, 1, 12, 0, 0)
    row = {
        "id": "node-1",
        "node_type": "SERVER",
        "name": "web-01",
        "external_id": "ext-1",
        "confidence_score": 0.95,
        "freshness_score": 0.8,
        "sources": ["terraform"],
        "created_at": native_dt,
        "updated_at": native_dt,
        "last_seen": native_dt,
        "attributes": json.dumps({}),
        "tags": json.dumps({}),
    }
    session = MagicMock()
    session.run.return_value.data.return_value = [row]

    nodes = fetch_nodes(session, TENANT)

    assert len(nodes) == 1
    assert nodes[0].created_at == native_dt.to_native()


def test_fetch_nodes_accepts_native_neo4j_date_without_time_component():
    import neo4j.time as neo4j_time

    native_date = neo4j_time.Date(2026, 1, 1)
    row = {
        "id": "node-1",
        "node_type": "SERVER",
        "name": "web-01",
        "external_id": "ext-1",
        "confidence_score": 0.95,
        "freshness_score": 0.8,
        "sources": ["terraform"],
        "created_at": native_date,
        "updated_at": native_date,
        "last_seen": native_date,
        "attributes": json.dumps({}),
        "tags": json.dumps({}),
    }
    session = MagicMock()
    session.run.return_value.data.return_value = [row]

    nodes = fetch_nodes(session, TENANT)

    assert nodes[0].created_at.date() == native_date.to_native()


def test_fetch_nodes_raises_clearly_on_genuinely_unexpected_temporal_type():
    """Jamais de valeur fabriquée en silence : un type vraiment inattendu (ni
    chaîne, ni datetime, ni objet convertible via to_native()) doit lever, pas
    être avalé."""
    row = {
        "id": "node-1",
        "node_type": "SERVER",
        "name": "web-01",
        "external_id": "ext-1",
        "confidence_score": 0.95,
        "freshness_score": 0.8,
        "sources": ["terraform"],
        "created_at": 12345,
        "updated_at": None,
        "last_seen": None,
        "attributes": json.dumps({}),
        "tags": json.dumps({}),
    }
    session = MagicMock()
    session.run.return_value.data.return_value = [row]

    try:
        fetch_nodes(session, TENANT)
        raise AssertionError("devait lever TypeError")
    except TypeError as e:
        assert "int" in str(e)


def test_fetch_edges_parses_rows_from_mocked_session():
    now = datetime.now(UTC).isoformat()
    row = {
        "id": "edge-1",
        "edge_type": "DEPENDS_ON",
        "source_id": "node-1",
        "target_id": "node-2",
        "confidence_score": 0.9,
        "freshness_score": 0.8,
        "sources": ["terraform"],
        "created_at": now,
        "last_seen": now,
    }
    session = MagicMock()
    session.run.return_value.data.return_value = [row]

    edges = fetch_edges(session, TENANT)

    assert len(edges) == 1
    assert edges[0].edge_type == EdgeType.DEPENDS_ON
    assert edges[0].source_id == "node-1"


# ---------------------------------------------------------------------------
# Critère de sortie P3.1 : graphe >5000 nœuds (réel + synthétique), HeteroData
# puis Data homogène valides, exporté en < 5 min.
#
# Pas de Neo4j réel dans cet environnement (cf. rapport final) : le graphe
# "réel" simulé ici est volontairement vide (mock sans ligne), le seuil de
# 5000 est donc atteint entièrement par la part synthétique -- exactement le
# cas AcmeCorp actuel (quelques dizaines de nœuds réels, très inférieur au
# seuil), donc un test honnête de ce qui serait exécuté en conditions réelles.
# ---------------------------------------------------------------------------


def test_export_tenant_graph_reaches_5000_plus_nodes_under_5_minutes():
    session = MagicMock()
    session.run.return_value.data.return_value = []  # aucun nœud/arête réel (mock)

    result = export_tenant_graph(
        session, TENANT, synthetic_n_nodes=5500, synthetic_tenant_id="acmecorp-synthetic-bench"
    )

    total_nodes = result.real_node_count + result.synthetic_node_count
    assert total_nodes > 5000
    assert result.homogeneous.x.shape[0] == total_nodes
    assert validate_no_nan(result.homogeneous)
    assert result.elapsed_seconds < 300  # < 5 min, critère de sortie explicite
