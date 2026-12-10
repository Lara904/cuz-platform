# services/api/tests/test_dora_roi_export.py
"""Router dora_compliance, endpoint /export/roi (P2.17, scope complet DEC-018). Même style que
test_dora_compliance_api.py : monkeypatch des fonctions qui touchent Neo4j/le fichier de
configuration d'entité, aucune base réelle.

Portée des tests : structure de l'extrait servi par l'API (auth, scope tenant, zip bien formé
avec les 15 templates officiels, en-têtes officiels pour B_05.01/B_06.01, non-fabrication
d'identifiants réglementaires). La conformité DPM/XBRL réelle n'est pas testée ici --- voir le
gap analysis DORA RoI (doc_dev, hors dépôt) pour pourquoi."""

import zipfile
from io import BytesIO

from fastapi import FastAPI
from fastapi.testclient import TestClient

from packages.compliance.dora_roi import (
    B_05_01_FIELDNAMES,
    B_06_01_FIELDNAMES,
    LEI_CODE_TYPE,
    NOT_APPLICABLE,
    NOT_COLLECTED,
    ReportingEntityConfig,
)
from services.api.middleware.auth import Role, create_access_token
from services.api.routers import dora_compliance as dora_router

TENANT = "acmecorp"

ALL_TEMPLATE_FILES = {
    f"b_{a}.csv"
    for a in [
        "01_01",
        "01_02",
        "01_03",
        "02_01",
        "02_02",
        "02_03",
        "03_01",
        "03_02",
        "03_03",
        "04_01",
        "05_01",
        "05_02",
        "06_01",
        "07_01",
        "99_01",
    ]
} | {"README.txt"}

ENTITY = ReportingEntityConfig(
    lei="TESTACMECORP00000157",
    name="AcmeCorp Financial Services",
    country="FR",
    entity_type="credit_institution",
    competent_authority="ACPR (placeholder)",
)


def _client(monkeypatch, *, third_parties=None, functions=None, contracts=None) -> TestClient:
    monkeypatch.setattr(dora_router, "_roi_third_parties", lambda t: third_parties or [])
    monkeypatch.setattr(dora_router, "_roi_functions", lambda t: functions or [])
    monkeypatch.setattr(dora_router, "_roi_contracts", lambda t: contracts or [])
    monkeypatch.setattr(dora_router, "_reporting_entity_config", lambda: ENTITY)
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


def test_export_roi_returns_a_zip_with_all_fifteen_official_templates(monkeypatch):
    third_parties = [
        {"node_id": "tp-1", "name": "Acme-Payment-SaaS", "attributes": {"country": "FR"}}
    ]
    functions = [{"node_id": "bf-1", "name": "Paiement client", "criticality_raw": "critical"}]
    contracts = [
        {
            "contract_reference_number": "CTR-ACME-0001",
            "attributes": {"currency": "EUR", "annual_cost": "120000"},
            "provider_id": "tp-1",
            "provider_lei": None,
            "provider_exit_plan_status": "none",
            "function_id": "bf-1",
        }
    ]
    r = _client(
        monkeypatch, third_parties=third_parties, functions=functions, contracts=contracts
    ).get(f"/api/v1/tenants/{TENANT}/compliance/dora/export/roi", headers=_auth())
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/zip"
    assert "dora_roi_acmecorp.zip" in r.headers["content-disposition"]

    files = _unzip(r.content)
    assert set(files) == ALL_TEMPLATE_FILES

    b_01_01_lines = files["b_01_01.csv"].splitlines()
    assert ENTITY.lei in b_01_01_lines[1]

    b_05_01_lines = files["b_05_01.csv"].splitlines()
    assert b_05_01_lines[0] == ",".join(B_05_01_FIELDNAMES)
    assert "Acme-Payment-SaaS" in b_05_01_lines[1]
    assert "eba_GA:FR" in b_05_01_lines[1]
    assert NOT_COLLECTED in b_05_01_lines[1]  # pas de code officiel pour un id interne (c0020)

    b_06_01_lines = files["b_06_01.csv"].splitlines()
    assert b_06_01_lines[0] == ",".join(B_06_01_FIELDNAMES)
    assert "Paiement client" in b_06_01_lines[1]
    assert ENTITY.lei in b_06_01_lines[1]  # c0040, désormais réellement alimenté

    b_02_01_lines = files["b_02_01.csv"].splitlines()
    assert "CTR-ACME-0001" in b_02_01_lines[1]
    assert "120000" in b_02_01_lines[1]


def test_export_roi_uses_real_lei_when_provider_lei_is_known(monkeypatch):
    contracts = [
        {
            "contract_reference_number": "CTR-ACME-0002",
            "attributes": {},
            "provider_id": "tp-2",
            "provider_lei": "TESTACMEHRSAAS000089",
            "provider_exit_plan_status": None,
            "function_id": None,
        }
    ]
    r = _client(monkeypatch, contracts=contracts).get(
        f"/api/v1/tenants/{TENANT}/compliance/dora/export/roi", headers=_auth()
    )
    files = _unzip(r.content)
    b_02_02_lines = files["b_02_02.csv"].splitlines()
    header = b_02_02_lines[0].split(",")
    row = b_02_02_lines[1].split(",")
    assert row[header.index("c0030")] == "TESTACMEHRSAAS000089"  # provider id code
    assert row[header.index("c0040")] == LEI_CODE_TYPE  # provider id code type
    # pas de fonction couverte connue pour ce contrat -> non applicable, jamais fabriqué
    assert row[header.index("c0050")] == NOT_APPLICABLE  # function identifier


def test_export_roi_marks_unpopulated_official_fields_explicitly(monkeypatch):
    """Aucun champ officiel non alimenté ne doit apparaître comme une case vide silencieuse."""
    third_parties = [{"node_id": "tp-2", "name": "Vendor-X", "attributes": {}}]
    r = _client(monkeypatch, third_parties=third_parties).get(
        f"/api/v1/tenants/{TENANT}/compliance/dora/export/roi", headers=_auth()
    )
    files = _unzip(r.content)
    row = files["b_05_01.csv"].splitlines()[1]
    assert NOT_COLLECTED in row
    header = files["b_05_01.csv"].splitlines()[0].split(",")
    assert row.split(",")[header.index("c0080")] == NOT_COLLECTED  # country, jamais alimenté


def test_export_roi_never_labels_internal_id_as_lei_or_euid(monkeypatch):
    third_parties = [{"node_id": "tp-3", "name": "Z", "attributes": {}}]
    r = _client(monkeypatch, third_parties=third_parties).get(
        f"/api/v1/tenants/{TENANT}/compliance/dora/export/roi", headers=_auth()
    )
    files = _unzip(r.content)
    header, row = files["b_05_01.csv"].splitlines()
    type_col_index = header.split(",").index("c0020")  # type of code to identify the TPP
    assert row.split(",")[type_col_index] not in ("eba_qCO:qx2000", "eba_qCO:qx2001")


def test_export_roi_empty_tenant_still_returns_well_formed_zip_structurally_not_applicable_tables_empty(
    monkeypatch,
):
    r = _client(monkeypatch).get(
        f"/api/v1/tenants/{TENANT}/compliance/dora/export/roi", headers=_auth()
    )
    assert r.status_code == 200
    files = _unzip(r.content)
    assert set(files) == ALL_TEMPLATE_FILES
    assert files["b_05_01.csv"].splitlines() == [",".join(B_05_01_FIELDNAMES)]
    assert files["b_06_01.csv"].splitlines() == [",".join(B_06_01_FIELDNAMES)]
    # B_01.03/B_02.03/B_03.03/B_99.01 : en-tête seul, structure réellement non applicable
    assert len(files["b_01_03.csv"].splitlines()) == 1
    assert len(files["b_02_03.csv"].splitlines()) == 1
    assert len(files["b_99_01.csv"].splitlines()) == 1
    # B_01.01/B_01.02 ne dépendent pas des contrats/tiers/fonctions : toujours 1 ligne
    assert len(files["b_01_01.csv"].splitlines()) == 2
    assert len(files["b_01_02.csv"].splitlines()) == 2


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
