"""P3.4 : registre versionné -- vrai torch, vrai DOMINANTBase, stockage disque
réel (tmp_path) ou client MinIO factice ; aucun service externe requis."""

import io
import json
import os
import socket
from datetime import UTC, datetime

import pytest
import torch
from torch_geometric.data import Data

from packages.ml.anomaly.train_dominant import train_dominant
from packages.ml.retraining.model_registry import (
    CurrentModelCache,
    ModelRegistry,
    ModelVersion,
    VersionAlreadyExistsError,
    VersionNotFoundError,
    new_version_id,
)
from packages.ml.retraining.object_store import LocalObjectStore, S3ObjectStore

TENANT = "acmecorp"


def _toy_graph(n: int = 12, dim: int = 6) -> Data:
    torch.manual_seed(0)
    src = torch.arange(n)
    dst = (src + 1) % n
    return Data(x=torch.rand(n, dim), edge_index=torch.stack([src, dst]))


def _version(version_id: str, **kw) -> ModelVersion:
    base = dict(
        tenant_id=TENANT,
        version_id=version_id,
        created_at=datetime(2026, 12, 21, tzinfo=UTC),
        trigger="manual",
        real_node_count=100,
        real_edge_count=50,
        synthetic_node_count=0,
        in_dim=6,
        hid_dim=8,
        num_layers=2,
        epochs=3,
        final_loss=0.5,
    )
    base.update(kw)
    return ModelVersion(**base)


@pytest.fixture
def trained():
    return train_dominant(_toy_graph(), hid_dim=8, num_layers=2, epochs=3, gpu_index=-1)


@pytest.fixture
def registry(tmp_path):
    return ModelRegistry(LocalObjectStore(tmp_path))


def test_save_promote_and_reload_reproduces_weights(registry, trained):
    v = _version("20261221T100000Z")
    registry.save_version(v, trained.model_state, {"n1": 0.3})
    registry.promote(TENANT, v.version_id)

    loaded = registry.load(TENANT)
    assert loaded.version.version_id == v.version_id
    assert loaded.scores == {"n1": 0.3}
    for k, t in trained.model_state.items():
        assert torch.equal(loaded.model.state_dict()[k], t)
    assert not loaded.model.training  # eval()


def test_train_dominant_exposes_reconstructible_model(trained):
    # Ajout P3.4 à DominantResult : les hyperparamètres suffisent à reconstruire le modèle
    assert trained.model_state and trained.in_dim == 6
    assert trained.hid_dim == 8 and trained.num_layers == 2


def test_version_without_manifest_is_never_listed(registry, trained, tmp_path):
    # Upload interrompu : poids écrits, manifest jamais -> version invisible
    store = registry.store
    store.put_bytes(f"models/{TENANT}/versions/20261221T090000Z/model.pt", b"partial")
    registry.save_version(_version("20261221T100000Z"), trained.model_state, {})
    assert [v.version_id for v in registry.list_versions(TENANT)] == ["20261221T100000Z"]
    with pytest.raises(VersionNotFoundError):
        registry.promote(TENANT, "20261221T090000Z")


def test_versions_are_immutable(registry, trained):
    v = _version("20261221T100000Z")
    registry.save_version(v, trained.model_state, {})
    with pytest.raises(VersionAlreadyExistsError):
        registry.save_version(v, trained.model_state, {})


def test_list_is_newest_first_and_rollback_keeps_all_versions(registry, trained):
    for vid in ("20261201T000000Z", "20261221T000000Z", "20261210T000000Z"):
        registry.save_version(_version(vid), trained.model_state, {})
    registry.promote(TENANT, "20261221T000000Z")
    assert [v.version_id for v in registry.list_versions(TENANT)] == [
        "20261221T000000Z",
        "20261210T000000Z",
        "20261201T000000Z",
    ]
    registry.promote(TENANT, "20261210T000000Z")  # rollback
    assert registry.current_version_id(TENANT) == "20261210T000000Z"
    assert len(registry.list_versions(TENANT)) == 3


def test_tenants_are_isolated(registry, trained):
    registry.save_version(_version("20261221T100000Z"), trained.model_state, {})
    registry.promote(TENANT, "20261221T100000Z")
    assert registry.list_versions("other-tenant") == []
    assert registry.current("other-tenant") is None


@pytest.mark.parametrize("bad", ["../acmecorp", "a/b", "", "acme corp"])
def test_tenant_id_cannot_escape_its_prefix(registry, bad):
    with pytest.raises(ValueError):
        registry.list_versions(bad)


def test_local_store_rejects_path_traversal(tmp_path):
    with pytest.raises(ValueError):
        LocalObjectStore(tmp_path).put_bytes("../escape", b"x")


def test_weights_loaded_with_weights_only(registry, trained, monkeypatch):
    registry.save_version(_version("20261221T100000Z"), trained.model_state, {})
    seen = {}
    real_load = torch.load

    def spy(*args, **kwargs):
        seen.update(kwargs)
        return real_load(*args, **kwargs)

    monkeypatch.setattr(torch, "load", spy)
    registry.load(TENANT, "20261221T100000Z")
    assert seen.get("weights_only") is True


def test_current_cache_switches_version_without_reload_gap(registry, trained):
    registry.save_version(_version("20261220T000000Z"), trained.model_state, {"a": 1.0})
    registry.promote(TENANT, "20261220T000000Z")
    cache = CurrentModelCache(registry)
    first = cache.get(TENANT)
    assert cache.get(TENANT) is first  # pas de rechargement si la version n'a pas bougé

    registry.save_version(_version("20261221T000000Z"), trained.model_state, {"a": 2.0})
    assert cache.get(TENANT).version.version_id == "20261220T000000Z"  # v2 pas encore promue
    registry.promote(TENANT, "20261221T000000Z")
    assert cache.get(TENANT).scores == {"a": 2.0}


def test_new_version_id_is_sortable_utc():
    assert new_version_id(datetime(2026, 12, 21, 15, 4, 5, tzinfo=UTC)) == "20261221T150405Z"


# ── S3ObjectStore : client MinIO factice (mêmes appels que minio.Minio) ─────


class _FakeObj:
    def __init__(self, name):
        self.object_name = name


class _FakeResponse(io.BytesIO):
    def release_conn(self):
        pass


class _FakeMinio:
    def __init__(self):
        self.buckets: dict[str, dict[str, bytes]] = {}

    def bucket_exists(self, b):
        return b in self.buckets

    def make_bucket(self, b):
        self.buckets[b] = {}

    def put_object(self, b, key, data, length):
        self.buckets[b][key] = data.read(length)

    def get_object(self, b, key):
        from minio.error import S3Error

        if key not in self.buckets[b]:
            raise S3Error(None, "NoSuchKey", "missing", key, "req", "host")
        return _FakeResponse(self.buckets[b][key])

    def list_objects(self, b, prefix, recursive):
        return [_FakeObj(k) for k in self.buckets[b] if k.startswith(prefix)]


def test_s3_store_roundtrip_with_registry(trained):
    client = _FakeMinio()
    registry = ModelRegistry(S3ObjectStore(client, "cuz-models"))
    assert "cuz-models" in client.buckets  # bucket créé si absent
    registry.save_version(_version("20261221T100000Z"), trained.model_state, {"x": 0.1})
    registry.promote(TENANT, "20261221T100000Z")
    assert registry.load(TENANT).scores == {"x": 0.1}
    assert registry.store.get_bytes("absent") is None
    assert json.loads(client.buckets["cuz-models"][f"models/{TENANT}/CURRENT.json"])[
        "version_id"
    ] == ("20261221T100000Z")


def _model_store_reachable() -> bool:
    host, _, port = os.getenv("CUZ_MODEL_STORE_ENDPOINT", "localhost:9002").partition(":")
    try:
        socket.create_connection((host, int(port or 80)), timeout=2).close()
        return True
    except OSError:
        return False


@pytest.mark.live_integration("cuz-model-store")
@pytest.mark.skipif(not _model_store_reachable(), reason="cuz-model-store injoignable")
def test_live_roundtrip_against_cuz_model_store(trained, monkeypatch):
    """Contre le vrai conteneur cuz-model-store (docker-compose). Tenant jetable."""
    from packages.ml.retraining.object_store import object_store_from_env

    monkeypatch.setenv("CUZ_MODEL_STORE", "s3")
    registry = ModelRegistry(object_store_from_env())
    tenant = "p34-live-test"
    vid = new_version_id()
    registry.save_version(_version(vid, tenant_id=tenant), trained.model_state, {"live": 0.42})
    registry.promote(tenant, vid)
    assert registry.load(tenant).scores == {"live": 0.42}
    assert vid in [v.version_id for v in registry.list_versions(tenant)]
