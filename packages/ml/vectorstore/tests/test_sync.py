"""P3.6 : registre (source de vérité) -> index Qdrant. Registre sur disque réel,
moteur Qdrant embarqué réel."""

from datetime import UTC, datetime
from types import SimpleNamespace

import numpy as np
import pytest

from packages.ml.retraining.model_registry import ModelRegistry, ModelVersion
from packages.ml.retraining.object_store import LocalObjectStore
from packages.ml.vectorstore.qdrant_store import QdrantNodeStore, VectorIndexError
from packages.ml.vectorstore.sync import (
    index_registry_version,
    qdrant_client_from_env,
    require_compatible_server,
    sync_served_version,
    vector_store_from_env,
)

TENANT = "acmecorp"
V1, V2 = "20261221T100000Z", "20261222T100000Z"
IDS = [f"n{i}" for i in range(20)]


def _version(vid: str) -> ModelVersion:
    return ModelVersion(
        tenant_id=TENANT,
        version_id=vid,
        created_at=datetime(2026, 12, 21, tzinfo=UTC),
        trigger="manual",
        real_node_count=len(IDS),
        real_edge_count=0,
        synthetic_node_count=0,
        in_dim=4,
        hid_dim=8,
        num_layers=2,
        epochs=1,
        final_loss=0.1,
    )


def _save(registry: ModelRegistry, vid: str, seed: int, with_embeddings: bool = True) -> np.ndarray:
    m = np.random.default_rng(seed).normal(size=(len(IDS), 8)).astype(np.float32)
    registry.save_version(
        _version(vid),
        {},
        dict.fromkeys(IDS, 0.1),
        {},
        embeddings=(IDS, m) if with_embeddings else None,
        embedding_node_types=["SERVER"] * len(IDS) if with_embeddings else None,
    )
    return m


@pytest.fixture
def registry(tmp_path) -> ModelRegistry:
    return ModelRegistry(LocalObjectStore(tmp_path))


@pytest.fixture
def store(memory_client) -> QdrantNodeStore:
    return QdrantNodeStore(memory_client, TENANT)


def test_registry_embeddings_roundtrip_without_pickle(registry):
    m = _save(registry, V1, seed=0)
    ids, loaded = registry.load_embeddings(TENANT, V1)
    assert ids == IDS and loaded.dtype == np.float32 and np.array_equal(loaded, m)
    raw = registry.store.get_bytes(f"models/{TENANT}/versions/{V1}/embeddings.npy")
    assert raw.startswith(b"\x93NUMPY")  # format .npy brut, lu avec allow_pickle=False


def test_pre_p36_version_has_no_embeddings_and_cannot_be_indexed(registry, store):
    _save(registry, V1, seed=0, with_embeddings=False)
    assert registry.load_embeddings(TENANT, V1) is None
    with pytest.raises(VectorIndexError, match="antérieure à P3.6"):
        index_registry_version(registry, store, V1)


def test_misaligned_embeddings_are_refused_at_save(registry):
    with pytest.raises(ValueError):
        registry.save_version(
            _version(V1), {}, {}, embeddings=(IDS[:5], np.ones((len(IDS), 8), np.float32))
        )


def test_sync_indexes_and_serves_the_registry_version(registry, store):
    _save(registry, V1, seed=0)
    assert sync_served_version(registry, store).action == "no_served_version"
    registry.promote(TENANT, V1)
    res = sync_served_version(registry, store)
    assert (res.action, res.served_version_id, store.active_version_id()) == (
        "indexed_and_activated",
        V1,
        V1,
    )
    assert sync_served_version(registry, store).action == "in_sync"  # idempotent


def test_qdrant_restarted_empty_is_rebuilt_from_registry(registry, store):
    _save(registry, V1, seed=0)
    registry.promote(TENANT, V1)
    sync_served_version(registry, store)
    store.drop_all()  # Qdrant perdu / réinitialisé
    assert sync_served_version(registry, store).action == "indexed_and_activated"
    rebuilt = store.nearest("n0", 5)
    assert len(rebuilt) == 5 and {n.node_type for n in rebuilt} == {"SERVER"}  # types conservés


def test_rollback_in_registry_is_followed_by_qdrant(registry, store):
    m1 = _save(registry, V1, seed=1)
    _save(registry, V2, seed=2)
    registry.promote(TENANT, V2)
    sync_served_version(registry, store)
    registry.promote(TENANT, V1)  # rollback (cli promote)
    res = sync_served_version(registry, store)
    assert (res.active_before, store.active_version_id()) == (V2, V1)
    unit = m1 / np.linalg.norm(m1, axis=1, keepdims=True)
    expected = [IDS[j] for j in np.argsort(-(unit @ unit[0]))[1:6]]
    assert [n.node_id for n in store.nearest("n0")] == expected  # vecteurs de V1, pas de V2


def test_disabled_when_qdrant_url_is_not_configured(monkeypatch):
    monkeypatch.setenv("QDRANT_URL", "")
    monkeypatch.setattr("dotenv.load_dotenv", lambda *a, **k: False)
    assert qdrant_client_from_env() is None
    assert vector_store_from_env(TENANT) is None


@pytest.mark.parametrize(
    "version, ok", [("1.8.4", False), ("1.9.7", False), ("1.10.0", True), ("1.21.0", True)]
)
def test_server_older_than_query_api_is_refused_with_actionable_message(version, ok):
    client = SimpleNamespace(info=lambda: SimpleNamespace(version=version))
    if ok:
        assert require_compatible_server(client) == version
    else:
        with pytest.raises(VectorIndexError, match="docker-compose"):
            require_compatible_server(client)
