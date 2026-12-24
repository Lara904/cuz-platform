# packages/connectors/cloud_generic/azure.py
"""P2.20 (DEC-053) : adaptateur Azure (provider implémenté en profondeur).

Source : Azure Resource Graph (`POST /providers/Microsoft.ResourceGraph/resources`), une
seule API pour tout l'inventaire d'un ou plusieurs abonnements :
- `resourcecontainers` : abonnements (-> CLOUD_ACCOUNT) ;
- `resources` : ressources de calcul, stockage, réseau... ;
- `authorizationresources` : attributions de rôles RBAC et définitions de rôles (IAM).

Authentification : même app Entra que le connecteur entra_id (client credentials), scope
`https://management.azure.com/.default`. Droit requis : rôle **Reader** sur l'abonnement
(lecture seule ; inclut la lecture des attributions de rôles). Aucun droit d'écriture.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from packages.connectors.cloud_generic.resources import (
    INTERNET_SOURCES,
    CloudAccount,
    CloudResource,
    CloudRoleAssignment,
    network_security_flags,
)

ARG_URL = "https://management.azure.com/providers/Microsoft.ResourceGraph/resources"
ARG_API_VERSION = "2022-10-01"
PAGE_SIZE = 1000

QUERY_SUBSCRIPTIONS = (
    "resourcecontainers | where type =~ 'microsoft.resources/subscriptions' "
    "| project subscriptionId, name, properties"
)
QUERY_RESOURCES = (
    "resources | project id, name, type, kind, location, resourceGroup, subscriptionId, "
    "tags, properties"
)
QUERY_ROLE_ASSIGNMENTS = (
    "authorizationresources | where type =~ 'microsoft.authorization/roleassignments' "
    "| project id, subscriptionId, properties"
)
QUERY_ROLE_DEFINITIONS = (
    "authorizationresources | where type =~ 'microsoft.authorization/roledefinitions' "
    "| project id, name, properties"
)

AZURE_TYPE_KIND: dict[str, str] = {
    "microsoft.storage/storageaccounts": "storage",
    "microsoft.compute/disks": "disk",
    "microsoft.compute/snapshots": "disk",
    "microsoft.compute/virtualmachines": "vm",
    "microsoft.compute/virtualmachinescalesets": "vm",
    "microsoft.network/networksecuritygroups": "network_security",
    "microsoft.network/azurefirewalls": "network_security",
    "microsoft.network/virtualnetworks": "network",
    "microsoft.network/publicipaddresses": "network",
    "microsoft.network/networkinterfaces": "network",
    "microsoft.network/loadbalancers": "network",
    "microsoft.network/applicationgateways": "network",
    "microsoft.network/networkwatchers": "network",
    "microsoft.web/sites": "web_app",  # function si kind contient functionapp
    "microsoft.web/serverfarms": "web_app",
    "microsoft.sql/servers": "database",
    "microsoft.sql/servers/databases": "database",
    "microsoft.dbforpostgresql/flexibleservers": "database",
    "microsoft.dbformysql/flexibleservers": "database",
    "microsoft.documentdb/databaseaccounts": "database",
    "microsoft.cache/redis": "database",
    "microsoft.containerservice/managedclusters": "k8s_cluster",
    "microsoft.keyvault/vaults": "secret_store",
}


def azure_kind(native_type: str, kind: str | None) -> str:
    t = native_type.lower()
    mapped = AZURE_TYPE_KIND.get(t, "other")
    if mapped == "web_app" and kind and "functionapp" in kind.lower():
        return "function"
    return mapped


def _nsg_open_specs(props: dict[str, Any]) -> list[str]:
    specs: list[str] = []
    for rule in props.get("securityRules", []) or []:
        p = rule.get("properties", rule)
        if str(p.get("direction", "")).lower() != "inbound":
            continue
        if str(p.get("access", "")).lower() != "allow":
            continue
        sources = [p.get("sourceAddressPrefix")] + list(p.get("sourceAddressPrefixes") or [])
        if not any(str(s).lower() in INTERNET_SOURCES for s in sources if s):
            continue
        specs += [p.get("destinationPortRange")] + list(p.get("destinationPortRanges") or [])
    return [str(s) for s in specs if s]


def _security(kind: str, props: dict[str, Any]) -> dict[str, Any]:
    if kind == "network_security":
        return network_security_flags(_nsg_open_specs(props))
    if kind == "storage":
        return {
            "allow_blob_public_access": props.get("allowBlobPublicAccess"),
            "public_network_access": props.get("publicNetworkAccess"),
            "https_only": props.get("supportsHttpsTrafficOnly"),
            "min_tls_version": props.get("minimumTlsVersion"),
        }
    if kind == "database":
        return {"public_network_access": props.get("publicNetworkAccess")}
    if kind == "vm":
        profile = props.get("osProfile") or {}
        linux = profile.get("linuxConfiguration") or {}
        return {"password_authentication": not linux.get("disablePasswordAuthentication", True)}
    return {}


def to_account(row: dict[str, Any]) -> CloudAccount:
    return CloudAccount(
        provider="azure",
        account_id=row["subscriptionId"],
        name=row.get("name") or row["subscriptionId"],
        attributes={"state": (row.get("properties") or {}).get("state")},
    )


def to_resource(row: dict[str, Any]) -> CloudResource:
    kind = azure_kind(row["type"], row.get("kind"))
    return CloudResource(
        provider="azure",
        account_id=row["subscriptionId"],
        resource_id=row["id"].lower(),
        name=row["name"],
        native_type=row["type"].lower(),
        kind=kind,
        region=row.get("location"),
        resource_group=row.get("resourceGroup"),
        tags={k: str(v) for k, v in (row.get("tags") or {}).items()},
        security=_security(kind, row.get("properties") or {}),
    )


def to_role_assignment(
    row: dict[str, Any], role_names: dict[str, str]
) -> CloudRoleAssignment | None:
    p = row.get("properties") or {}
    principal = p.get("principalId")
    role_def = str(p.get("roleDefinitionId", "")).lower()
    if not principal or not role_def:
        return None
    # Une définition illisible n'est jamais devinée : le rôle reste nommé par son GUID
    role_name = role_names.get(role_def.rsplit("/", 1)[-1], role_def.rsplit("/", 1)[-1])
    scope = str(p.get("scope", "")).lower()
    parts = scope.strip("/").split("/")
    if len(parts) == 2:  # /subscriptions/{id}
        level, scope_res = "account", None
    elif len(parts) == 4 and parts[2] == "resourcegroups":
        level, scope_res = "resource_group", None
    else:
        level, scope_res = "resource", scope
    return CloudRoleAssignment(
        provider="azure",
        account_id=row.get("subscriptionId") or (parts[1] if len(parts) > 1 else ""),
        principal_id=principal,
        principal_type=p.get("principalType", "Unknown"),
        role_name=role_name,
        scope=scope,
        scope_resource_id=scope_res,
        scope_level=level,
    )


class AzureResourceGraphClient:
    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        subscriptions: list[str] | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.subscriptions = subscriptions or []
        self.transport = transport
        self._now = now
        self._token: str | None = None
        self._expiry: datetime | None = None

    async def _get_token(self, client: httpx.AsyncClient) -> str:
        if self._token and self._expiry and self._now() < self._expiry:
            return self._token
        r = await client.post(
            f"https://login.microsoftonline.com/{self.tenant_id}/oauth2/v2.0/token",
            data={
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "scope": "https://management.azure.com/.default",
            },
        )
        r.raise_for_status()
        body = r.json()
        self._token = str(body["access_token"])
        self._expiry = self._now() + timedelta(seconds=int(body.get("expires_in", 3600)) - 60)
        return self._token

    async def query(self, kql: str) -> list[dict[str, Any]]:
        """Toutes les pages d'une requête Resource Graph. Une erreur HTTP lève : un
        inventaire partiel ne doit jamais passer pour complet (présence, DEC-048)."""
        rows: list[dict[str, Any]] = []
        skip: str | None = None
        async with httpx.AsyncClient(timeout=60, transport=self.transport) as client:
            token = await self._get_token(client)
            while True:
                options: dict[str, Any] = {"resultFormat": "objectArray", "$top": PAGE_SIZE}
                if skip:
                    options["$skipToken"] = skip
                body: dict[str, Any] = {"query": kql, "options": options}
                if self.subscriptions:
                    body["subscriptions"] = self.subscriptions
                r = await client.post(
                    ARG_URL,
                    params={"api-version": ARG_API_VERSION},
                    json=body,
                    headers={"Authorization": f"Bearer {token}"},
                )
                r.raise_for_status()
                payload = r.json()
                rows.extend(payload.get("data") or [])
                skip = payload.get("$skipToken")
                if not skip:
                    return rows

    async def inventory(
        self,
    ) -> tuple[list[CloudAccount], list[CloudResource], list[CloudRoleAssignment]]:
        accounts = [to_account(r) for r in await self.query(QUERY_SUBSCRIPTIONS)]
        resources = [to_resource(r) for r in await self.query(QUERY_RESOURCES)]
        role_names = {
            str(r.get("name", "")).lower(): (r.get("properties") or {}).get("roleName", "")
            for r in await self.query(QUERY_ROLE_DEFINITIONS)
        }
        assignments = [
            a
            for a in (
                to_role_assignment(r, role_names) for r in await self.query(QUERY_ROLE_ASSIGNMENTS)
            )
            if a is not None
        ]
        return accounts, resources, assignments


def from_fixture(
    data: dict[str, Any],
) -> tuple[list[CloudAccount], list[CloudResource], list[CloudRoleAssignment]]:
    """Même traduction, depuis un export JSON des 4 requêtes (tests, démonstration hors ligne)."""
    role_names = {
        str(r.get("name", "")).lower(): (r.get("properties") or {}).get("roleName", "")
        for r in data.get("role_definitions", [])
    }
    assignments = [to_role_assignment(r, role_names) for r in data.get("role_assignments", [])]
    return (
        [to_account(r) for r in data.get("subscriptions", [])],
        [to_resource(r) for r in data.get("resources", [])],
        [a for a in assignments if a is not None],
    )
