"""P3.5 : vrai vecteur de features dans l'export, avec cache d'embeddings
(encodeur factice déterministe : aucun téléchargement Hugging Face)."""

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import numpy as np
import pytest

from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode
from packages.ml.export.pyg_export import export_tenant_graph
from packages.ml.features.node_features import FEATURE_DIM, TEXT_EMBEDDING_DIM
from packages.ml.features.real_features import (
    CachedEmbedding,
    attach_embeddings,
    card_hash,
)
from packages.ml.features.text_card import build_node_text_card

TENANT = "acmecorp"


class CountingEncoder:
    def __init__(self) -> None:
        self.calls: list[list[str]] = []

    def __call__(self, texts: list[str]) -> np.ndarray:
        self.calls.append(list(texts))
        out = np.zeros((len(texts), TEXT_EMBEDDING_DIM), dtype=np.float32)
        for i, t in enumerate(texts):
            out[i, hash(t) % TEXT_EMBEDDING_DIM] = 1.0
        return out


def _node(nid: str, **attrs: Any) -> CuzNode:
    return CuzNode(
        id=nid,
        tenant_id=TENANT,
        node_type=NodeType.CONTAINER,
        name=nid,
        confidence_score=0.9,
        freshness_score=0.9,
        attributes=attrs,
    )


def test_unchanged_card_reuses_cache_and_never_calls_encoder():
    node = _node("pod-a", privileged=False)
    cached = CachedEmbedding([0.5] * TEXT_EMBEDDING_DIM, card_hash(build_node_text_card(node)))
    enc = CountingEncoder()
    refresh = attach_embeddings([node], {"pod-a": cached}, encode=enc)
    assert (refresh.reused, refresh.encoded) == (1, 0)
    assert enc.calls == [] and node.embedding == cached.embedding
    assert refresh.to_write == {}


def test_changed_attribute_reencodes_only_that_node():
    a, b = _node("pod-a", privileged=False), _node("pod-b", privileged=False)
    cache = {
        n.id: CachedEmbedding([0.5] * TEXT_EMBEDDING_DIM, card_hash(build_node_text_card(n)))
        for n in (a, b)
    }
    b.attributes["privileged"] = True  # le pod devient privilégié depuis le dernier calcul
    enc = CountingEncoder()
    refresh = attach_embeddings([a, b], cache, encode=enc)
    assert (refresh.reused, refresh.encoded) == (1, 1)
    assert len(enc.calls) == 1 and len(enc.calls[0]) == 1  # un seul appel, un seul texte
    assert set(refresh.to_write) == {"pod-b"}
    assert refresh.to_write["pod-b"][1] == card_hash(build_node_text_card(b))


def test_cache_without_hash_or_wrong_dim_is_recomputed():
    a, b = _node("a"), _node("b")
    cache = {
        "a": CachedEmbedding([0.5] * TEXT_EMBEDDING_DIM, None),  # écrit avant P3.5
        "b": CachedEmbedding([0.5] * 10, card_hash(build_node_text_card(b))),
    }
    assert attach_embeddings([a, b], cache, encode=CountingEncoder()).encoded == 2


def test_encoder_wrong_shape_is_an_error_not_silent():
    with pytest.raises(ValueError):
        attach_embeddings([_node("a")], {}, encode=lambda t: np.zeros((1, 5)))


# ── export de bout en bout, session Neo4j factice ───────────────────────────


class _Session:
    def __init__(self, nodes: list[CuzNode]):
        self.nodes = nodes
        self.written: list[dict[str, Any]] = []

    def run(self, query: str, **kw: Any) -> Any:
        if "SET n.embedding" in query:
            self.written.extend(kw["rows"])
            return [{"id": r["id"]} for r in kw["rows"]]
        if "n.embedding AS embedding" in query:
            rows: list[dict[str, Any]] = []
        elif "RETURN n.id AS id, n.node_type" in query:
            now = datetime.now(UTC).isoformat()
            rows = [
                {
                    "id": n.id,
                    "node_type": n.node_type.value,
                    "name": n.name,
                    "external_id": None,
                    "confidence_score": n.confidence_score,
                    "freshness_score": n.freshness_score,
                    "sources": ["kubernetes"],
                    "created_at": now,
                    "updated_at": now,
                    "last_seen": now,
                    "attributes": '{"privileged": false}',
                    "tags": None,
                }
                for n in self.nodes
            ]
        else:
            rows = []
        return SimpleNamespace(data=lambda: rows)


def test_export_real_features_412_dims_and_writes_cache_for_real_nodes_only():
    session = _Session([_node(f"pod-{i}") for i in range(5)])
    result = export_tenant_graph(
        session, TENANT, features="real", synthetic_n_nodes=20, encode=CountingEncoder()
    )
    assert result.homogeneous.x.shape == (25, FEATURE_DIM)
    assert FEATURE_DIM == 412
    assert {r["id"] for r in session.written} == {f"pod-{i}" for i in range(5)}
    assert all(r["card_hash"] for r in session.written)  # synthétiques jamais écrits


def test_export_default_stays_placeholder_for_p33_compat():
    result = export_tenant_graph(_Session([_node("a")]), TENANT, synthetic_n_nodes=0)
    assert result.homogeneous.x.shape[1] == 28


def test_every_promoted_key_is_classified():
    """Un nouvel attribut promu doit être rangé (drapeau ou non) : jamais oublié en silence."""
    from packages.graph.writer import NATIVE_PROMOTED_KEYS
    from packages.ml.features.security_flags import NON_FLAG_PROMOTED_KEYS, SECURITY_FLAG_KEYS

    flags = set(SECURITY_FLAG_KEYS)
    assert not flags & NON_FLAG_PROMOTED_KEYS
    assert set(NATIVE_PROMOTED_KEYS) == flags | NON_FLAG_PROMOTED_KEYS


@pytest.mark.parametrize(
    "value,expected",
    [(True, 1.0), (False, -1.0), ("true", 1.0), ("False", -1.0), (None, 0.0), ("x", 0.0)],
)
def test_flag_encoding_unknown_is_zero_never_false(value, expected):
    from packages.ml.features.security_flags import build_security_flag_features

    flags = build_security_flag_features({"privileged": value})
    assert flags[list(SECURITY_FLAG_KEYS_ORDER).index("privileged")] == expected


from packages.ml.features.security_flags import SECURITY_FLAG_KEYS as SECURITY_FLAG_KEYS_ORDER  # noqa: E402


def test_each_security_flag_varies_when_data_varies():
    from packages.ml.features.node_features import assemble_feature_matrix

    nodes = []
    for value in (True, False):
        n = _node(f"n-{value}", **dict.fromkeys(SECURITY_FLAG_KEYS_ORDER, value))
        n.embedding = [0.0] * TEXT_EMBEDDING_DIM
        nodes.append(n)
    flags = assemble_feature_matrix(nodes)[:, -len(SECURITY_FLAG_KEYS_ORDER) :]
    assert (flags.std(axis=0) > 0).all()
