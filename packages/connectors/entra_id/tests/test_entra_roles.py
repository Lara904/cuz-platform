"""DEC-052 : rôles d'administration Entra -> ROLE + HAS_ROLE (titulaires)."""

import os

import httpx
import pytest

from packages.connectors.entra_id.connector import EntraIDConnector, EntraRoleScanError
from packages.connectors.entra_id.mapper import (
    PRIVILEGED_DIRECTORY_ROLES,
    EntraIDMapper,
    is_privileged_directory_role,
)
from packages.core.models.enums import EdgeType, NodeType
from packages.ingestion.normalizer import Normalizer

GLOBAL_ADMIN = {
    "id": "act-1",
    "displayName": "Global Administrator",
    "roleTemplateId": "62e90394-69f5-4237-9190-012177145e10",
}
GLOBAL_READER = {
    "id": "act-2",
    "displayName": "Global Reader",
    "roleTemplateId": "f2ef992c-3afb-46b9-b7cf-a126ee74c451",
}
# Réponses Graph réelles : les membres d'un directoryRole portent leur @odata.type
PAGES = {
    "/directoryRoles?": [GLOBAL_ADMIN, GLOBAL_READER],
    "/directoryRoles/act-1/members": [
        {"@odata.type": "#microsoft.graph.user", "id": "u-diana"},
        {"@odata.type": "#microsoft.graph.group", "id": "g-admins"},
        {"@odata.type": "#microsoft.graph.servicePrincipal", "id": "sp-deploy"},
        {"@odata.type": "#microsoft.graph.device", "id": "dev-1"},
    ],
    "/directoryRoles/act-2/members": [{"@odata.type": "#microsoft.graph.user", "id": "u-eve"}],
}


def _connector(fail: bool = False, scan_roles: bool = True) -> EntraIDConnector:
    conn = EntraIDConnector("acmecorp", "t", "c", "s", scan_roles=scan_roles)

    async def pages(url):
        if fail and "directoryRoles" in url:
            request = httpx.Request("GET", url)
            raise httpx.HTTPStatusError(
                "403", request=request, response=httpx.Response(403, request=request)
            )
        for key, value in PAGES.items():
            if key in url:
                return value
        return []  # users, service principals, groups : vides dans ce scénario

    conn._get_all_pages = pages  # type: ignore[method-assign]
    return conn


# ── classification ─────────────────────────────────────────────────────────
def test_privileged_roles_by_template_id_or_name():
    assert is_privileged_directory_role(GLOBAL_ADMIN)
    assert is_privileged_directory_role(
        {"displayName": "User Administrator", "roleTemplateId": "x"}
    )
    assert is_privileged_directory_role(
        {"displayName": "?", "roleTemplateId": GLOBAL_ADMIN["roleTemplateId"].upper()}
    )
    assert not is_privileged_directory_role(GLOBAL_READER)  # lecture seule
    assert len(set(PRIVILEGED_DIRECTORY_ROLES.values())) == len(PRIVILEGED_DIRECTORY_ROLES)


def test_role_node_is_stable_and_never_claims_permanence():
    node = EntraIDMapper("acmecorp").map_directory_role(GLOBAL_ADMIN)
    assert node.node_type == NodeType.ROLE and node.attributes["is_admin"] is True
    assert node.external_id == f"directory-role/{GLOBAL_ADMIN['roleTemplateId']}"
    # sans PIM (licence P2), on ne sait pas si l'attribution est permanente : CIS-011 ne
    # doit pas se déclencher sur une supposition
    assert "permanent" not in node.attributes


def test_holder_edge_only_for_types_present_in_the_graph():
    mapper = EntraIDMapper("acmecorp")
    edge = mapper.map_role_holder_edge({"id": "u-diana", "type": "user"}, GLOBAL_ADMIN)
    assert edge.edge_type == EdgeType.HAS_ROLE and edge.source_id == "entra_id:u-diana"
    assert edge.target_id == f"entra_id:directory-role/{GLOBAL_ADMIN['roleTemplateId']}"
    assert mapper.map_role_holder_edge({"id": "dev-1", "type": "device"}, GLOBAL_ADMIN) is None


# ── connecteur ─────────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_pull_full_emits_one_event_per_active_role_with_typed_members():
    events = await _connector().pull_full()
    roles = [e.raw_data for e in events if e.raw_data["object_type"] == "directory_role"]
    assert [r["record"]["displayName"] for r in roles] == ["Global Administrator", "Global Reader"]
    assert [m["type"] for m in roles[0]["members"]] == [
        "user",
        "group",
        "servicePrincipal",
        "device",
    ]


@pytest.mark.asyncio
async def test_unreadable_roles_fail_the_scan_instead_of_claiming_no_admin():
    with pytest.raises(EntraRoleScanError, match="ENTRA_SCAN_ROLES"):
        await _connector(fail=True).pull_full()


@pytest.mark.asyncio
async def test_role_scan_can_be_disabled_explicitly():
    events = await _connector(fail=True, scan_roles=False).pull_full()
    assert all(e.raw_data["object_type"] != "directory_role" for e in events)


# ── normalisation ──────────────────────────────────────────────────────────
@pytest.mark.asyncio
async def test_normalized_role_and_holders_use_existing_node_ids():
    events = await _connector().pull_full()
    out = [ne for e in events for ne in Normalizer().normalize(e)]
    roles = {ne.node.id: ne.node for ne in out if ne.node and ne.node.node_type == NodeType.ROLE}
    admin_id = f"entra_id:directory-role/{GLOBAL_ADMIN['roleTemplateId']}"
    assert roles[admin_id].attributes["is_admin"] is True
    holders = {(ne.edge.source_id, ne.edge.target_id) for ne in out if ne.edge}
    assert holders == {
        ("entra_id:u-diana", admin_id),
        ("entra_id:g-admins", admin_id),
        ("entra_id:sp-deploy", admin_id),
        ("entra_id:u-eve", f"entra_id:directory-role/{GLOBAL_READER['roleTemplateId']}"),
    }  # aucune arête vers l'appareil (aucun nœud correspondant)


# ── live (tenant Azure Free de Lara) ─────────────────────────────────────────
@pytest.mark.live_integration("entra_id")
@pytest.mark.asyncio
async def test_live_directory_roles_are_readable():
    conn = EntraIDConnector(
        "acmecorp",
        os.getenv("ENTRA_TENANT_ID", ""),
        os.getenv("ENTRA_CLIENT_ID", ""),
        os.getenv("ENTRA_CLIENT_SECRET", ""),
    )
    events = await conn._pull_directory_roles()
    # tout tenant a au moins un Global Administrator actif (son créateur)
    admins = [e for e in events if is_privileged_directory_role(e.raw_data["record"])]
    assert admins and any(e.raw_data["members"] for e in admins)
