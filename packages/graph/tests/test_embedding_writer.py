from unittest.mock import MagicMock

from packages.graph.embedding_writer import write_embeddings_batch


def _mock_session_returning(written_ids: list[str]) -> MagicMock:
    session = MagicMock()
    session.run.return_value = [{"id": node_id} for node_id in written_ids]
    return session


def test_empty_input_short_circuits_without_calling_neo4j() -> None:
    session = MagicMock()
    written, missing = write_embeddings_batch(session, "acmecorp", {})
    assert written == 0
    assert missing == []
    session.run.assert_not_called()


def test_writes_all_and_reports_zero_missing_when_all_matched() -> None:
    session = _mock_session_returning(["n1", "n2"])
    written, missing = write_embeddings_batch(
        session, "acmecorp", {"n1": [0.1, 0.2], "n2": [0.3, 0.4]}
    )
    assert written == 2
    assert missing == []


def test_reports_missing_ids_not_found_in_neo4j() -> None:
    """Un id absent du résultat Neo4j (nœud supprimé entre temps) ne doit
    jamais faire planter l'écriture -- juste être rapporté."""
    session = _mock_session_returning(["n1"])  # n2 jamais retourné
    written, missing = write_embeddings_batch(
        session, "acmecorp", {"n1": [0.1, 0.2], "n2": [0.3, 0.4]}
    )
    assert written == 1
    assert missing == ["n2"]


def test_cypher_uses_match_never_merge() -> None:
    """Garde-fou architectural explicite (cf. docstring du module) : un
    embedding ne doit jamais créer de nœud."""
    from packages.graph.embedding_writer import WRITE_EMBEDDINGS_CYPHER

    assert "MATCH" in WRITE_EMBEDDINGS_CYPHER
    assert "MERGE" not in WRITE_EMBEDDINGS_CYPHER


def test_run_called_with_correct_tenant_and_rows_shape() -> None:
    session = _mock_session_returning(["n1"])
    write_embeddings_batch(session, "acmecorp", {"n1": [0.1, 0.2]})
    _, kwargs = session.run.call_args
    assert kwargs["tenant_id"] == "acmecorp"
    # P3.5 : card_hash None quand aucun hash n'est fourni (coalesce côté Cypher : hash existant conservé)
    assert kwargs["rows"] == [{"id": "n1", "embedding": [0.1, 0.2], "card_hash": None}]
