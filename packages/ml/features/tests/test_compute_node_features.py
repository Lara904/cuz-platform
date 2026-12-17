from unittest.mock import MagicMock

from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode
from packages.ml.features.compute_node_features import compute_and_write_embeddings


def _node(name: str, node_type: NodeType = NodeType.SERVER) -> CuzNode:
    return CuzNode(
        tenant_id="acmecorp",
        node_type=node_type,
        name=name,
        confidence_score=0.9,
        freshness_score=0.9,
    )


def test_empty_tenant_returns_zero_stats_without_touching_neo4j_write() -> None:
    session = MagicMock()
    stats = compute_and_write_embeddings(session, "acmecorp", nodes=[])
    assert stats == {"total": 0, "written": 0, "missing": 0}
    session.run.assert_not_called()


def test_computes_and_writes_embeddings_for_injected_nodes() -> None:
    """Nœuds injectés directement (pas de vrai Neo4j) : vérifie que le job
    calcule bien un embedding par nœud et les écrit via embedding_writer."""
    nodes = [_node("web-01"), _node("alice", NodeType.USER)]
    session = MagicMock()
    session.run.return_value = [{"id": n.id} for n in nodes]

    stats = compute_and_write_embeddings(session, "acmecorp", nodes=nodes)

    assert stats["total"] == 2
    assert stats["written"] == 2
    assert stats["missing"] == 0
    session.run.assert_called_once()


def test_written_embeddings_have_correct_dimension() -> None:
    nodes = [_node("web-01")]
    session = MagicMock()
    session.run.return_value = [{"id": nodes[0].id}]

    compute_and_write_embeddings(session, "acmecorp", nodes=nodes)

    _, kwargs = session.run.call_args
    rows = kwargs["rows"]
    assert len(rows) == 1
    assert len(rows[0]["embedding"]) == 384


def test_fetches_from_neo4j_when_nodes_not_injected() -> None:
    """Sans `nodes=`, le job doit passer par fetch_nodes (packages.ml.export.pyg_export) --
    vérifié ici en patchant ce point d'entrée plutôt qu'un vrai Neo4j."""
    from unittest.mock import patch

    fake_nodes = [_node("web-01")]
    session = MagicMock()
    session.run.return_value = [{"id": fake_nodes[0].id}]

    with patch(
        "packages.ml.features.compute_node_features.fetch_nodes", return_value=fake_nodes
    ) as mock_fetch:
        stats = compute_and_write_embeddings(session, "acmecorp")

    mock_fetch.assert_called_once_with(session, "acmecorp")
    assert stats["total"] == 1
