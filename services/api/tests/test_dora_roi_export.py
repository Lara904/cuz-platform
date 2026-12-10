# services/api/tests/test_dora_roi_export.py
"""Router dora_compliance, endpoint /export/roi (P2.17). Même style que
test_dora_compliance_api.py : monkeypatch des fonctions qui touchent Neo4j, aucune base réelle.

Portée des tests : structure de l'extrait servi par l'API (auth, scope tenant, zip bien formé,
en-têtes officiels, non-fabrication d'identifiants réglementaires). La conformité DPM/XBRL réelle
n'est pas testée ici --- voir docs/dora-roi-format-gap-analysis.md pour pourquoi."""

import zipfile
from io import BytesIO

from fastapi import FastAPI
from fastapi.testclient import TestClient

from packages.compliance.dora_roi import (
    B_05_01_FIELDNAMES,
    B_06_01_FIELDNAMES,
    INTERNAL_ID_CODE_TYPE,
    NOT_COLLECTED,
)
from services.api.middleware.auth import Role, create_access_token
from services.api.routers import dora_compliance as dora_router

TENANT = "acmecorp"


def _client(monkeypatch, *, third_parties=None, functions=None) -> TestClient:
    monkeypatch.setattr(dora_router, "_roi_third_parties", lambda t: third_parties or [])
    monkeypatch.setattr(dora_router, "_roi_functions", lambda t: functions or [])
    app = FastAPI()
    app.include_router(dora_router.router)
    return TestClient(app)


def _auth(tenant: str = TENANT) -> dict[str, str]:
    return {"Authorization": f"Bearer {create_access_token('auditor', Role.VIEWER, tenant)}"}


def _unzip(content: bytes) -> dict[str, str]:
    with zipfile.ZipFile(BytesIO(content)) as zf:
        return {name: zf.read(name).decode() for name in zf.namelist()}


def test_export_roi_requires_auth(monkeypatch):
    client = _client(monkeypatch)
    assert client.get(f"/api/v1/tenants/{TENANT}/compliance/dora/export/roi").status_code == 401


def test_export_roi_rejects_other_tenant(monkeypatch):
    client = _client(monkeypatch)
    r = client.get(
        f"/api/v1/tenants/{TENANT}/compliance/dora/export/roi", headers=_auth("autre-tenant")
    )
    assert r.status_code == 403


def test_export_roi_returns_a_zip_with_both_tables(monkeypatch):
    third_parties = [
        {"node_id": "tp-1", "name": "Acme-Payment-SaaS", "attributes": {"country": "FR"}}
    ]
    functions = [{"node_id": "bf-1", "name": "Paiement client", "criticality_raw": "critical"}]
    r = _client(monkeypatch, third_parties=third_parties, functions=functions).get(
        f"/api/v1/tenants/{TENANT}/compliance/dora/export/roi", headers=_auth()
    )
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/zip"
    assert "dora_roi_acmecorp.zip" in r.headers["content-disposition"]

    files = _unzip(r.content)
    assert set(files) == {"b_05_01.csv", "b_06_01.csv", "README.txt"}

    b_05_01_lines = files["b_05_01.csv"].splitlines()
    assert b_05_01_lines[0] == ",".join(B_05_01_FIELDNAMES)
    assert "Acme-Payment-SaaS" in b_05_01_lines[1]
    assert "FR" in b_05_01_lines[1]
    assert INTERNAL_ID_CODE_TYPE in b_05_01_lines[1]

    b_06_01_lines = files["b_06_01.csv"].splitlines()
    assert b_06_01_lines[0] == ",".join(B_06_01_FIELDNAMES)
    assert "Paiement client" in b_06_01_lines[1]


def test_export_roi_marks_unpopulated_official_fields_explicitly(monkeypatch):
    """Aucun champ officiel non alimenté ne doit apparaître comme une case vide silencieuse."""
    third_parties = [{"node_id": "tp-2", "name": "Vendor-X", "attributes": {}}]
    r = _client(monkeypatch, third_parties=third_parties).get(
        f"/api/v1/tenants/{TENANT}/compliance/dora/export/roi", headers=_auth()
    )
    files = _unzip(r.content)
    row = files["b_05_01.csv"].splitlines()[1]
    assert NOT_COLLECTED in row
    assert row.split(",")[-1] == NOT_COLLECTED  # c0080 (country) jamais alimenté aujourd'hui


def test_export_roi_never_labels_internal_id_as_lei_or_euid(monkeypatch):
    third_parties = [{"node_id": "tp-3", "name": "Z", "attributes": {}}]
    r = _client(monkeypatch, third_parties=third_parties).get(
        f"/api/v1/tenants/{TENANT}/compliance/dora/export/roi", headers=_auth()
    )
    files = _unzip(r.content)
    header, row = files["b_05_01.csv"].splitlines()
    type_col_index = header.split(",").index("c0010_type")
    assert row.split(",")[type_col_index] == INTERNAL_ID_CODE_TYPE


def test_export_roi_empty_tenant_still_returns_well_formed_zip(monkeypatch):
    r = _client(monkeypatch).get(
        f"/api/v1/tenants/{TENANT}/compliance/dora/export/roi", headers=_auth()
    )
    assert r.status_code == 200
    files = _unzip(r.content)
    assert files["b_05_01.csv"].splitlines() == [",".join(B_05_01_FIELDNAMES)]
    assert files["b_06_01.csv"].splitlines() == [",".join(B_06_01_FIELDNAMES)]


def test_export_esa_legacy_endpoint_still_reuses_the_same_csv_as_p1_15(monkeypatch):
    """Non-régression (DEC-008) : /export/esa reste inchangé --- seule sa docstring est
    corrigée en P2.17 pour ne plus revendiquer une conformité au format officiel ESA qu'il n'a
    jamais eue."""
    monkeypatch.setattr(dora_router, "_ict_rows", lambda t: [])
    app = FastAPI()
    app.include_router(dora_router.router)
    r = TestClient(app).get(f"/api/v1/tenants/{TENANT}/compliance/dora/export/esa", headers=_auth())
    assert r.status_code == 200
    assert r.headers["content-type"].startswith("text/csv")
