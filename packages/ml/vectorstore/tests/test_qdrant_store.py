"""P3.6 : QdrantNodeStore contre un vrai moteur Qdrant (embarqué, `:memory:`)."""

import uuid

import numpy as np
import pytest

from packages.ml.vectorstore.qdrant_store import (
    KEEP_INACTIVE_VERSIONS,
    QdrantNodeStore,
    VectorIndexError,
    collection_name_for_tenant,
    point_id,
    version_collection_name,
)

V1, V2, V3, V4, V5 = (f"2026122{i}T100000Z" for i in range(1, 6))


def _cosine_top(matrix: np.ndarray, ids: list[str], query: str, k: int) -> list[str]:
    unit = matrix / np.linalg.norm(matrix, axis=1, keepdims=True)
    sims = unit @ unit[ids.index(query)]
    order = [ids[j] for j in np.argsort(-sims) if ids[j] != query]
    return order[:k]


def _matrix(n: int = 40, dim: int = 8, seed: int = 0) -> tuple[list[str], np.ndarray]:
    rng = np.random.default_rng(seed)
    return [f"node-{i}" for i in range(n)], rng.normal(size=(n, dim)).astype(np.float32)


@pytest.fixture
def store(memory_client) -> QdrantNodeStore:
    return QdrantNodeStore(memory_client, "acmecorp")


def _serve(store: QdrantNodeStore, version: str, ids, matrix, types=None) -> None:
    store.index_version(version, ids, matrix, types)
    store.activate_version(version)


# ── nommage et isolation ────────────────────────────────────────────────────
def test_collection_names_are_scoped_per_tenant_and_version():
    assert collection_name_for_tenant("acmecorp") == "cuz_gnn_embeddings_acmecorp"
    assert version_collection_name("acmecorp", V1) == f"cuz_gnn_acmecorp__v{V1}"
    assert collection_name_for_tenant("a") != collection_name_for_tenant("b")


@pytest.mark.parametrize("bad", ["../acmecorp", "a/b", "", "a b", "x" * 80])
def test_invalid_tenant_never_composes_a_collection_name(memory_client, bad):
    with pytest.raises(ValueError):
        QdrantNodeStore(memory_client, bad)


def test_point_id_is_a_deterministic_uuid_for_any_node_id():
    assert point_id("node-1") == point_id("node-1") != point_id("node-2")
    uuid.UUID(point_id("servicenow:cmdb_ci/xyz?weird id"))  # tout node_id devient un UUID valide


def test_tenants_never_see_each_other(memory_client):
    ids, m = _matrix()
    a, b = QdrantNodeStore(memory_client, "tenant-a"), QdrantNodeStore(memory_client, "tenant-b")
    _serve(a, V1, ids, m)
    _serve(b, V1, [f"b-{i}" for i in ids], m)
    assert all(n.node_id.startswith("node-") for n in a.nearest("node-0", 10))
    assert all(n.node_id.startswith("b-") for n in b.nearest("b-node-0", 10))
    with pytest.raises(KeyError):
        b.nearest("node-0")  # le nœud de A n'existe pas dans l'index de B


# ── recherche ───────────────────────────────────────────────────────────────
def test_nearest_matches_exact_cosine_top_k_and_never_returns_self(store):
    ids, m = _matrix()
    _serve(store, V1, ids, m, ["SERVER"] * len(ids))
    for query in ("node-0", "node-17", "node-39"):
        got = store.nearest(query, k=5)
        assert [n.node_id for n in got] == _cosine_top(m, ids, query, 5)
        assert query not in {n.node_id for n in got}
        assert all(-1.0 <= n.similarity <= 1.0 and n.node_type == "SERVER" for n in got)
        assert got == sorted(got, key=lambda n: -n.similarity)


def test_nearest_many_is_one_batch_and_skips_unindexed_nodes(store):
    ids, m = _matrix()
    _serve(store, V1, ids, m)
    found = store.nearest_many(["node-3", "added-after-training", "node-9"], k=3)
    assert set(found) == {"node-3", "node-9"}
    assert all(len(v) == 3 for v in found.values())


def test_unknown_node_raises_instead_of_empty_list(store):
    ids, m = _matrix()
    _serve(store, V1, ids, m)
    with pytest.raises(KeyError):
        store.nearest("absent")


def test_search_without_served_version_is_explicit(store):
    with pytest.raises(VectorIndexError):
        store.nearest_many(["node-0"])


def test_k_is_bounded(store):
    ids, m = _matrix()
    _serve(store, V1, ids, m)
    with pytest.raises(ValueError):
        store.nearest("node-0", k=0)
    with pytest.raises(ValueError):
        store.nearest("node-0", k=101)


# ── indexation ──────────────────────────────────────────────────────────────
@pytest.mark.parametrize(
    "ids, matrix",
    [
        (["a", "b"], np.ones((3, 4))),  # désalignement
        (["a", "a"], np.ones((2, 4))),  # doublon : un point écraserait l'autre
        ([], np.ones((0, 4))),  # rien à indexer
        (["a", "b"], np.array([[1.0, np.nan], [1.0, 2.0]])),  # NaN
        (["a"], np.ones(4)),  # pas une matrice
    ],
)
def test_invalid_embeddings_are_refused_before_any_write(store, ids, matrix):
    with pytest.raises(ValueError):
        store.index_version(V1, ids, matrix)
    assert store.indexed_versions() == []


def test_index_version_is_idempotent_and_rebuilds_incomplete_collections(store):
    ids, m = _matrix()
    assert store.index_version(V1, ids, m) == len(ids)
    assert store.index_version(V1, ids, m) == len(ids)  # complète : inchangée
    # collection laissée incomplète par un job interrompu : détectée et reconstruite
    name = version_collection_name("acmecorp", V1)
    store.client.delete(name, points_selector=[point_id("node-0"), point_id("node-1")])
    assert store.index_version(V1, ids, m) == len(ids)
    assert store.client.count(name, exact=True).count == len(ids)


# ── versions servies ─────────────────────────────────────────────────────────
def test_new_version_is_indexed_while_previous_one_stays_served(store):
    ids, m1 = _matrix(seed=1)
    _, m2 = _matrix(seed=2)
    _serve(store, V1, ids, m1)
    store.index_version(V2, ids, m2)  # entraînée, pas (encore) promue
    assert store.active_version_id() == V1
    assert [n.node_id for n in store.nearest("node-0")] == _cosine_top(m1, ids, "node-0", 5)
    assert store.activate_version(V2) == V1  # bascule : renvoie la version précédente
    assert store.active_version_id() == V2
    assert [n.node_id for n in store.nearest("node-0")] == _cosine_top(m2, ids, "node-0", 5)


def test_cannot_serve_a_version_that_was_never_indexed(store):
    with pytest.raises(VectorIndexError):
        store.activate_version(V1)
    assert store.active_version_id() is None


def test_rollback_is_a_simple_alias_switch(store):
    ids, m = _matrix()
    _serve(store, V1, ids, m)
    _serve(store, V2, ids, m * -1)
    store.activate_version(V1)
    assert store.active_version_id() == V1


def test_old_inactive_versions_are_pruned_from_qdrant_only(store):
    ids, m = _matrix(n=10)
    for v in (V1, V2, V3, V4, V5):
        _serve(store, v, ids, m)
    # servie + KEEP_INACTIVE_VERSIONS plus récentes non servies
    assert store.indexed_versions() == [V5, V4, V3][: 1 + KEEP_INACTIVE_VERSIONS]
    assert store.active_version_id() == V5


def test_status_reports_served_version_and_size(store):
    ids, m = _matrix(n=12, dim=6)
    assert store.status().active_version_id is None
    _serve(store, V1, ids, m)
    st = store.status()
    assert (st.alias, st.active_version_id, st.points_count, st.vector_size) == (
        "cuz_gnn_embeddings_acmecorp",
        V1,
        12,
        6,
    )
