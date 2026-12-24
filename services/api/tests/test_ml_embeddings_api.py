"""Router ml_embeddings (P3.6). Vrai moteur Qdrant embarqué, vrai registre disque ;
Neo4j (noms des nœuds) remplacé par une fonction."""

import numpy as np
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from qdrant_client import QdrantClient

from packages.ml.retraining.model_registry import ModelRegistry
from packages.ml.retraining.object_store import LocalObjectStore
from packages.ml.vectorstore.qdrant_store import QdrantNodeStore
from services.api.middleware.auth import Role, create_access_token
from services.api.routers import ml_embeddings, ml_models
from services.api.tests.test_ml_models_api import _version

TENANT = "acmecorp"
BASE = f"/api/v1/tenants/{TENANT}/ml/embeddings"
VID = "20261221T100000Z"
IDS = [f"n{i}" for i in range(12)]


@pytest.fixture
def registry(tmp_path, monkeypatch):
    reg = ModelRegistry(LocalObjectStore(tmp_path))
    monkeypatch.setattr(ml_models, "get_registry", lambda: reg)
    return reg


@pytest.fixture
def store(monkeypatch):
    qdrant = QdrantClient(":memory:")
    stores: dict[str, QdrantNodeStore] = {}

    def get_store(tenant_id):
        return stores.setdefault(tenant_id, QdrantNodeStore(qdrant, tenant_id))

    monkeypatch.setattr(ml_embeddings, "get_store", get_store)
    monkeypatch.setattr(
        ml_embeddings, "node_names", lambda t, ids: {i: f"name-{i}" for i in ids if i != "n3"}
    )
    return get_store(TENANT)


@pytest.fixture
def client(registry, store):
    app = FastAPI()
    app.include_router(ml_embeddings.router)
    return TestClient(app)


def _auth(tenant: str = TENANT) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token('auditor', Role.VIEWER, tenant)}"}


def _serve(registry, store):
    matrix = np.random.default_rng(0).normal(size=(len(IDS), 6)).astype(np.float32)
    matrix[3] = matrix[0] + 0.01  # n3 est le plus proche voisin de n0
    registry.save_version(_version(VID), {}, {}, embeddings=(IDS, matrix))
    registry.promote(TENANT, VID)
    store.index_version(VID, IDS, matrix, ["SERVER"] * len(IDS))
    store.activate_version(VID)


def test_status_reports_sync_between_index_and_registry(client, registry, store):
    body = client.get(f"{BASE}/status", headers=_auth()).json()
    assert body["indexed_version_id"] is None and body["in_sync"] is False
    _serve(registry, store)
    body = client.get(f"{BASE}/status", headers=_auth()).json()
    assert body == {
        "tenant_id": TENANT,
        "collection": "cuz_gnn_embeddings_acmecorp",
        "indexed_version_id": VID,
        "served_version_id": VID,
        "in_sync": True,
        "points_count": len(IDS),
        "vector_size": 6,
        "available_versions": [VID],
    }


def test_neighbors_endpoint_returns_top_k_with_names_and_timing(client, registry, store):
    _serve(registry, store)
    r = client.get(f"{BASE}/neighbors/n0?k=3", headers=_auth())
    assert r.status_code == 200
    body = r.json()
    assert body["model_version_id"] == VID and body["k"] == 3 and body["search_ms"] >= 0
    assert [n["node_id"] for n in body["neighbors"]][0] == "n3"
    assert len(body["neighbors"]) == 3 and "n0" not in {n["node_id"] for n in body["neighbors"]}
    assert body["neighbors"][0]["name"] is None  # supprimé du graphe depuis : signalé, pas masqué
    assert body["neighbors"][1]["name"].startswith("name-")


def test_unknown_node_is_404_and_k_is_bounded(client, registry, store):
    _serve(registry, store)
    assert client.get(f"{BASE}/neighbors/absent", headers=_auth()).status_code == 404
    assert client.get(f"{BASE}/neighbors/n0?k=0", headers=_auth()).status_code == 422
    assert client.get(f"{BASE}/neighbors/n0?k=101", headers=_auth()).status_code == 422


def test_no_served_version_is_404(client):
    assert client.get(f"{BASE}/neighbors/n0", headers=_auth()).status_code == 404


def test_auth_and_tenant_isolation(client, registry, store):
    _serve(registry, store)
    assert client.get(f"{BASE}/status").status_code == 401
    assert client.get(f"{BASE}/neighbors/n0", headers=_auth("other-tenant")).status_code == 403


def test_unconfigured_or_down_index_is_503_without_internal_details(client, monkeypatch):
    monkeypatch.setattr(ml_embeddings, "get_store", lambda t: None)
    r = client.get(f"{BASE}/status", headers=_auth())
    assert r.status_code == 503 and "QDRANT_URL" in r.json()["detail"]

    class Down:
        def status(self):
            raise ConnectionError("qdrant:6333 connection refused")

    monkeypatch.setattr(ml_embeddings, "get_store", lambda t: Down())
    r = client.get(f"{BASE}/status", headers=_auth())
    assert r.status_code == 503 and "refused" not in r.json()["detail"]
