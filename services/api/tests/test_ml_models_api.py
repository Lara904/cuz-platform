"""Router ml_models (P3.4). Registre sur disque réel (tmp_path), aucun Neo4j."""

from datetime import UTC, datetime

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from packages.ml.retraining.model_registry import ModelRegistry, ModelVersion
from packages.ml.retraining.object_store import LocalObjectStore
from services.api.middleware.auth import Role, create_access_token
from services.api.routers import ml_models

TENANT = "acmecorp"
BASE = f"/api/v1/tenants/{TENANT}/ml/models"


def _version(vid: str) -> ModelVersion:
    return ModelVersion(
        tenant_id=TENANT,
        version_id=vid,
        created_at=datetime(2026, 12, 21, tzinfo=UTC),
        trigger="weekly",
        real_node_count=361,
        real_edge_count=500,
        synthetic_node_count=6000,
        in_dim=28,
        hid_dim=64,
        num_layers=4,
        epochs=100,
        final_loss=0.2,
        auc_roc=0.79,
    )


@pytest.fixture
def registry(tmp_path, monkeypatch):
    reg = ModelRegistry(LocalObjectStore(tmp_path))
    monkeypatch.setattr(ml_models, "get_registry", lambda: reg)
    return reg


@pytest.fixture
def client(registry):
    app = FastAPI()
    app.include_router(ml_models.router)
    return TestClient(app)


def _auth(tenant: str = TENANT) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token('auditor', Role.VIEWER, tenant)}"}


def _seed(registry, *vids):
    for vid in vids:
        # Le router ne lit que les manifests : pas besoin de vrais poids ici
        registry.save_version(_version(vid), {}, {})


def test_versions_listed_newest_first_with_current_flag(client, registry):
    _seed(registry, "20261214T000000Z", "20261221T000000Z")
    registry.promote(TENANT, "20261221T000000Z")
    r = client.get(f"{BASE}/versions", headers=_auth())
    assert r.status_code == 200
    body = r.json()
    assert body["current_version_id"] == "20261221T000000Z"
    assert [v["version_id"] for v in body["versions"]] == ["20261221T000000Z", "20261214T000000Z"]
    assert [v["is_current"] for v in body["versions"]] == [True, False]
    assert body["versions"][0]["auc_roc"] == 0.79


def test_current_and_404_when_none(client, registry):
    assert client.get(f"{BASE}/current", headers=_auth()).status_code == 404
    _seed(registry, "20261221T000000Z")
    registry.promote(TENANT, "20261221T000000Z")
    r = client.get(f"{BASE}/current", headers=_auth())
    assert r.status_code == 200 and r.json()["version_id"] == "20261221T000000Z"


def test_requires_auth(client):
    assert client.get(f"{BASE}/versions").status_code == 401


def test_other_tenant_forbidden(client):
    assert client.get(f"{BASE}/versions", headers=_auth("other")).status_code == 403


def test_store_unavailable_is_503(monkeypatch):
    def boom():
        raise RuntimeError("no credentials")

    monkeypatch.setattr(ml_models, "get_registry", boom)
    app = FastAPI()
    app.include_router(ml_models.router)
    r = TestClient(app).get(f"{BASE}/versions", headers=_auth())
    assert r.status_code == 503
