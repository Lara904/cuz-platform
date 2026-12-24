# packages/connectors/cloud_generic/gcp.py
"""P2.20 (DEC-053) : adaptateur GCP -- STUB sur fixtures (preuve de portabilité).

Format d'entrée : export Cloud Asset Inventory (`gcloud asset search-all-resources` /
`exportAssets`, content-type RESOURCE + IAM_POLICY). En direct, seul l'appel
`asset_v1.AssetServiceClient.list_assets` (rôle roles/cloudasset.viewer) serait ajouté.
Pas d'IAM GCP mappé en rôles dans ce stub (seule l'exposition allUsers d'un bucket est lue)."""

from __future__ import annotations

from typing import Any

from packages.connectors.cloud_generic.resources import (
    INTERNET_SOURCES,
    CloudAccount,
    CloudResource,
    CloudRoleAssignment,
    network_security_flags,
)

GCP_TYPE_KIND: dict[str, str] = {
    "storage.googleapis.com/Bucket": "storage",
    "compute.googleapis.com/Disk": "disk",
    "compute.googleapis.com/Instance": "vm",
    "compute.googleapis.com/Firewall": "network_security",
    "compute.googleapis.com/Network": "network",
    "compute.googleapis.com/Subnetwork": "network",
    "cloudfunctions.googleapis.com/CloudFunction": "function",
    "sqladmin.googleapis.com/Instance": "database",
    "container.googleapis.com/Cluster": "k8s_cluster",
    "secretmanager.googleapis.com/Secret": "secret_store",
}
PUBLIC_MEMBERS = frozenset({"allUsers", "allAuthenticatedUsers"})


def _project(asset: dict[str, Any]) -> str:
    for ancestor in asset.get("ancestors", []):
        if ancestor.startswith("projects/"):
            return str(ancestor.split("/", 1)[1])
    return "unknown-project"


def _security(kind: str, asset: dict[str, Any]) -> dict[str, Any]:
    data = (asset.get("resource") or {}).get("data") or {}
    if kind == "network_security":
        if data.get("direction", "INGRESS") != "INGRESS" or data.get("disabled"):
            return network_security_flags([])
        if not any(str(r).lower() in INTERNET_SOURCES for r in data.get("sourceRanges", [])):
            return network_security_flags([])
        specs: list[str] = []
        for allowed in data.get("allowed", []):
            specs += allowed.get("ports") or ["*"]
        return network_security_flags(specs)
    if kind == "storage":
        bindings = (asset.get("iamPolicy") or {}).get("bindings", [])
        public = any(set(b.get("members", [])) & PUBLIC_MEMBERS for b in bindings)
        return {"is_public": public} if asset.get("iamPolicy") is not None else {}
    return {}


def from_fixture(
    data: dict[str, Any],
) -> tuple[list[CloudAccount], list[CloudResource], list[CloudRoleAssignment]]:
    accounts: dict[str, CloudAccount] = {}
    resources: list[CloudResource] = []
    for asset in data.get("assets", []):
        project = _project(asset)
        accounts.setdefault(project, CloudAccount("gcp", project, project))
        kind = GCP_TYPE_KIND.get(asset["assetType"], "other")
        name = asset["name"]
        resources.append(
            CloudResource(
                provider="gcp",
                account_id=project,
                resource_id=name,
                name=name.rsplit("/", 1)[-1],
                native_type=asset["assetType"],
                kind=kind,
                region=(asset.get("resource") or {}).get("location"),
                tags={k: str(v) for k, v in (asset.get("labels") or {}).items()},
                security=_security(kind, asset),
            )
        )
    return list(accounts.values()), resources, []
