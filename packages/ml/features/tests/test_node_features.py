import numpy as np
import pytest

from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode
from packages.ml.features.node_features import (
    FEATURE_DIM,
    TEXT_EMBEDDING_DIM,
    EmbeddingNotComputedError,
    assemble_feature_matrix,
    assemble_feature_vector,
)


def _node(**overrides: object) -> CuzNode:
    defaults: dict[str, object] = {
        "tenant_id": "acmecorp",
        "node_type": NodeType.SERVER,
        "name": "web-01",
        "confidence_score": 0.9,
        "freshness_score": 0.9,
    }
    defaults.update(overrides)
    return CuzNode(**defaults)  # type: ignore[arg-type]


def test_feature_dim_is_412() -> None:
    """412 = 384 (embedding) + 9 (bloc numérique, DEC-037) + 19 drapeaux de sécurité (P3.5)."""
    assert FEATURE_DIM == 412
    assert TEXT_EMBEDDING_DIM == 384


def test_raises_explicit_error_when_embedding_missing() -> None:
    """Jamais un vecteur de zéros silencieux -- cf. docstring EmbeddingNotComputedError."""
    with pytest.raises(EmbeddingNotComputedError):
        assemble_feature_vector(_node(embedding=None))


def test_raises_explicit_error_when_embedding_has_wrong_dimension() -> None:
    with pytest.raises(EmbeddingNotComputedError):
        assemble_feature_vector(_node(embedding=[0.1, 0.2]))


def test_assembles_vector_of_correct_dimension_when_embedding_present() -> None:
    node = _node(embedding=[0.1] * 384)
    vec = assemble_feature_vector(node)
    assert vec.shape == (FEATURE_DIM,)
    assert vec.dtype == np.float32


def test_embedding_portion_matches_input() -> None:
    embedding = [float(i) / 1000 for i in range(384)]
    vec = assemble_feature_vector(_node(embedding=embedding))
    np.testing.assert_allclose(vec[:384], embedding, atol=1e-6)


def test_no_nan_in_assembled_vector() -> None:
    vec = assemble_feature_vector(_node(embedding=[0.1] * 384))
    assert not np.isnan(vec).any()


def test_empty_list_returns_correctly_shaped_empty_matrix() -> None:
    matrix = assemble_feature_matrix([])
    assert matrix.shape == (0, FEATURE_DIM)


def test_matrix_stacks_multiple_nodes() -> None:
    nodes = [
        _node(node_type=NodeType.SERVER, embedding=[0.1] * 384),
        _node(node_type=NodeType.USER, embedding=[0.2] * 384),
    ]
    matrix = assemble_feature_matrix(nodes)
    assert matrix.shape == (2, FEATURE_DIM)
