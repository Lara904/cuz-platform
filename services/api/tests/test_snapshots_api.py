# P2.18 (DEC-053) : API des snapshots et du mode dégradé.
from fastapi import FastAPI
from fastapi.testclient import TestClient

from services.api.middleware.auth import Role, create_access_token
from services.api.routers import snapshots as router_mod

TENANT = "acmecorp"


def _client(monkeypatch) -> TestClient:
    monkeypatch.setattr(router_mod, "_list", lambda t: [{"snapshot_id": "20261227T020000Z"}])
    monkeypatch.setattr(
        router_mod,
        "_export",
        lambda t: {"snapshot_id": "20261227T030000Z", "connector_status": [{"x": 1}]},
    )
    monkeypatch.setattr(
        router_mod,
        "_source_nodes",
        lambda t, sid, src: (
            None
            if sid != "20261227T020000Z"
            else {
                "snapshot_id": sid,
                "taken_at": "2026-12-27T02:00:00+00:00",
                "nodes": [{"id": i} for i in range(5)],
            }
        ),
    )
    monkeypatch.setattr(
        router_mod,
        "_status",
        lambda t: [
            {"source": "servicenow", "degraded": True},
            {"source": "minio", "degraded": False},
        ],
    )
    app = FastAPI()
    app.include_router(router_mod.router)
    return TestClient(app)


def _auth(role=Role.VIEWER, tenant=TENANT):
    return {"Authorization": f"Bearer {create_access_token('u', role, tenant)}"}


def test_status_lists_degraded_sources(monkeypatch):
    body = (
        _client(monkeypatch)
        .get(f"/api/v1/tenants/{TENANT}/data-sources/status", headers=_auth())
        .json()
    )
    assert body["degraded"] == ["servicenow"]


def test_manual_snapshot_requires_admin(monkeypatch):
    c = _client(monkeypatch)
    assert c.post(f"/api/v1/tenants/{TENANT}/snapshots", headers=_auth()).status_code == 403
    r = c.post(f"/api/v1/tenants/{TENANT}/snapshots", headers=_auth(Role.ADMIN))
    assert r.status_code == 201 and "connector_status" not in r.json()


def test_source_nodes_paginated_validated_and_tenant_scoped(monkeypatch):
    c = _client(monkeypatch)
    url = f"/api/v1/tenants/{TENANT}/snapshots/20261227T020000Z/sources/servicenow"
    body = c.get(url, params={"size": 2}, headers=_auth()).json()
    assert body["total"] == 5 and len(body["nodes"]) == 2
    assert c.get(url.replace("20261227T020000Z", "..%2Fx"), headers=_auth()).status_code in (
        400,
        404,
    )
    assert (
        c.get(url.replace("20261227T020000Z", "20991231T000000Z"), headers=_auth()).status_code
        == 404
    )
    assert c.get(url, headers=_auth(tenant="other")).status_code == 403
