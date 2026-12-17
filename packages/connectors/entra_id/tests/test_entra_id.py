# packages/connectors/entra_id/tests/test_entra_id.py
import os

import pytest

from packages.connectors.entra_id.connector import EntraIDConnector
from packages.connectors.entra_id.mapper import EntraIDMapper
from packages.core.models.enums import NodeType


@pytest.fixture
def connector():
    return EntraIDConnector(
        tenant_id_cuz="acmecorp",
        entra_tenant_id=os.getenv("ENTRA_TENANT_ID"),
        client_id=os.getenv("ENTRA_CLIENT_ID"),
        client_secret=os.getenv("ENTRA_CLIENT_SECRET"),
    )


@pytest.mark.live_integration("entra_id")
@pytest.mark.asyncio
async def test_connection(connector):
    assert await connector.test_connection() is True


@pytest.mark.live_integration("entra_id")
@pytest.mark.asyncio
async def test_pull_full_returns_users(connector):
    events = await connector.pull_full()
    users = [e for e in events if e.raw_data.get("object_type") == "user"]
    assert len(users) >= 6, f"Attendu >=6 users, obtenu {len(users)}"


@pytest.mark.live_integration("entra_id")
@pytest.mark.asyncio
async def test_djana_dev_no_mfa(connector):
    events = await connector.pull_full()
    users = [e for e in events if e.raw_data.get("object_type") == "user"]
    djana = next(
        (e for e in users if "djana" in e.raw_data["record"].get("userPrincipalName", "").lower()),
        None,
    )
    assert djana is not None, "djana.dev non trouvée"
    assert djana.raw_data["record"]["has_mfa"] is False


@pytest.mark.live_integration("entra_id")
@pytest.mark.asyncio
async def test_svc_pipeline_no_mfa(connector):
    events = await connector.pull_full()
    users = [e for e in events if e.raw_data.get("object_type") == "user"]
    svc = next(
        (
            e
            for e in users
            if "svc-pipeline" in e.raw_data["record"].get("userPrincipalName", "").lower()
        ),
        None,
    )
    assert svc is not None, "svc-pipeline non trouvé"
    assert svc.raw_data["record"]["has_mfa"] is False


def test_mapper_user_has_mfa_false():
    mapper = EntraIDMapper("acmecorp")
    rec = {
        "id": "uid1",
        "displayName": "Djana Dev",
        "userPrincipalName": "djana.dev@acmecorp.onmicrosoft.com",
        "accountEnabled": True,
        "has_mfa": False,
        "mfa_methods": [],
        "createdDateTime": "2024-01-01T00:00:00Z",
    }
    node = mapper.map_user(rec)
    assert node.node_type == NodeType.USER
    assert node.attributes["has_mfa"] is False
    assert node.attributes["upn"] == "djana.dev@acmecorp.onmicrosoft.com"


# ── DEC-044 : CIS-005 (groupes) et CIS-006 (credential permanent) ────────────

from datetime import UTC, datetime, timedelta  # noqa: E402

import httpx  # noqa: E402

from packages.core.models.enums import EdgeType  # noqa: E402
from packages.core.models.events import EventType, RawEvent  # noqa: E402
from packages.ingestion.normalizer import Normalizer  # noqa: E402


def _sp(**creds) -> dict:
    return {"id": "sp1", "displayName": "svc-pipeline-app", "appId": "app1", **creds}


def _in(days: int) -> str:
    return (datetime.now(UTC) + timedelta(days=days)).isoformat().replace("+00:00", "Z")


def test_sp_with_far_future_secret_has_permanent_credential():
    node = EntraIDMapper("acmecorp").map_service_principal(
        _sp(passwordCredentials=[{"keyId": "k1", "endDateTime": "2299-12-31T00:00:00Z"}])
    )
    assert node.attributes["permanent_credential"] is True
    assert node.attributes["permanent_credential_ids"] == ["k1"]


def test_sp_with_two_year_secret_is_not_permanent():
    node = EntraIDMapper("acmecorp").map_service_principal(
        _sp(passwordCredentials=[{"keyId": "k1", "endDateTime": _in(730)}])
    )
    assert node.attributes["permanent_credential"] is False


def test_sp_certificate_without_end_date_is_permanent():
    node = EntraIDMapper("acmecorp").map_service_principal(
        _sp(passwordCredentials=[], keyCredentials=[{"keyId": "c1"}])
    )
    assert node.attributes["permanent_credential"] is True


def test_sp_record_without_credential_fields_gets_no_flag():
    """Enregistrement d'avant DEC-044 (champs non demandés) : jamais un False deviné."""
    node = EntraIDMapper("acmecorp").map_service_principal(_sp())
    assert "permanent_credential" not in node.attributes


def test_group_maps_to_group_node_with_membership_type():
    mapper = EntraIDMapper("acmecorp")
    assigned = mapper.map_group({"id": "g1", "displayName": "Admins", "groupTypes": []})
    dynamic = mapper.map_group(
        {"id": "g2", "displayName": "All", "groupTypes": ["DynamicMembership"]}
    )
    assert assigned.node_type == NodeType.GROUP
    assert assigned.attributes["membership_type"] == "assigned"
    assert dynamic.attributes["membership_type"] == "dynamic"


def test_normalizer_group_event_produces_group_node_and_user_member_of_edges():
    raw = RawEvent(
        event_id="r1",
        tenant_id="acmecorp",
        source="entra_id",
        event_type=EventType.NODE_CREATED,
        timestamp=datetime.now(UTC),
        raw_data={
            "object_type": "group",
            "record": {"id": "g1", "displayName": "Admins", "groupTypes": []},
            "member_user_ids": ["u1", "u2"],
        },
    )
    results = Normalizer().normalize(raw)
    nodes = [r.node for r in results if r.node]
    edges = [r.edge for r in results if r.edge]
    assert [n.id for n in nodes] == ["entra_id:g1"]
    assert {(e.source_id, e.target_id) for e in edges} == {
        ("entra_id:u1", "entra_id:g1"),
        ("entra_id:u2", "entra_id:g1"),
    }
    assert all(e.edge_type == EdgeType.MEMBER_OF for e in edges)


@pytest.mark.asyncio
async def test_pull_groups_returns_nothing_on_missing_permission(monkeypatch):
    conn = EntraIDConnector("acmecorp", "t", "c", "s")

    async def forbidden(url):
        req = httpx.Request("GET", url)
        raise httpx.HTTPStatusError("403", request=req, response=httpx.Response(403, request=req))

    monkeypatch.setattr(conn, "_get_all_pages", forbidden)
    assert await conn._pull_groups() == []


@pytest.mark.asyncio
async def test_pull_groups_skips_member_listing_for_dynamic_groups(monkeypatch):
    conn = EntraIDConnector("acmecorp", "t", "c", "s")
    calls = []

    async def pages(url):
        calls.append(url)
        if "/members/" in url:
            return [{"id": "u1"}]
        return [
            {"id": "g1", "displayName": "Admins", "groupTypes": []},
            {"id": "g2", "displayName": "All", "groupTypes": ["DynamicMembership"]},
        ]

    monkeypatch.setattr(conn, "_get_all_pages", pages)
    events = await conn._pull_groups()
    members = {e.raw_data["record"]["id"]: e.raw_data["member_user_ids"] for e in events}
    assert members == {"g1": ["u1"], "g2": []}
    assert not any("/groups/g2/members" in u for u in calls)
