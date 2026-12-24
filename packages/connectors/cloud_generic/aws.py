# packages/connectors/cloud_generic/aws.py
"""P2.20 (DEC-053) : adaptateur AWS -- STUB sur fixtures (preuve de portabilité).

Format d'entrée : résultats d'une requête avancée AWS Config
(`SELECT resourceId, resourceName, resourceType, awsRegion, accountId, configuration,
supplementaryConfiguration, tags`), tels que renvoyés par `select_resource_config`.
Le passage en direct ne demanderait que l'appel boto3 `config.select_resource_config`
(rôle ReadOnly) : la traduction ci-dessous ne change pas. Pas d'IAM AWS dans ce stub
(documenté dans docs/known-limits.md)."""

from __future__ import annotations

from typing import Any

from packages.connectors.cloud_generic.resources import (
    INTERNET_SOURCES,
    CloudAccount,
    CloudResource,
    CloudRoleAssignment,
    network_security_flags,
)

AWS_TYPE_KIND: dict[str, str] = {
    "AWS::S3::Bucket": "storage",
    "AWS::EC2::Volume": "disk",
    "AWS::EC2::Instance": "vm",
    "AWS::EC2::SecurityGroup": "network_security",
    "AWS::EC2::VPC": "network",
    "AWS::EC2::Subnet": "network",
    "AWS::Lambda::Function": "function",
    "AWS::RDS::DBInstance": "database",
    "AWS::DynamoDB::Table": "database",
    "AWS::EKS::Cluster": "k8s_cluster",
    "AWS::SecretsManager::Secret": "secret_store",
}


def _sg_open_specs(cfg: dict[str, Any]) -> list[str]:
    specs: list[str] = []
    for perm in cfg.get("ipPermissions", []) or []:
        cidrs = [r.get("cidrIp") for r in perm.get("ipRanges", []) or []]
        cidrs += [r.get("cidrIpv6") for r in perm.get("ipv6Ranges", []) or []]
        if not any(str(c).lower() in INTERNET_SOURCES for c in cidrs if c):
            continue
        lo, hi = perm.get("fromPort"), perm.get("toPort")
        if perm.get("ipProtocol") == "-1" or lo is None:
            specs.append("*")
        else:
            specs.append(f"{lo}-{hi}" if lo != hi else str(lo))
    return specs


def _security(kind: str, item: dict[str, Any]) -> dict[str, Any]:
    cfg = item.get("configuration") or {}
    if kind == "network_security":
        return network_security_flags(_sg_open_specs(cfg))
    if kind == "storage":
        sup = item.get("supplementaryConfiguration") or {}
        block = sup.get("PublicAccessBlockConfiguration") or {}
        policy_public = (sup.get("BucketPolicy") or {}).get("policyStatus", {}).get("isPublic")
        out: dict[str, Any] = {
            "public_access_block": all(
                block.get(k)
                for k in (
                    "blockPublicAcls",
                    "ignorePublicAcls",
                    "blockPublicPolicy",
                    "restrictPublicBuckets",
                )
            )
            if block
            else None,
        }
        # Preuve explicite seulement : statut de policy « public » renvoyé par AWS
        if policy_public is not None:
            out["is_public"] = bool(policy_public)
        return out
    if kind == "database":
        return {"publicly_accessible": cfg.get("publiclyAccessible")}
    return {}


def from_fixture(
    data: dict[str, Any],
) -> tuple[list[CloudAccount], list[CloudResource], list[CloudRoleAssignment]]:
    accounts: dict[str, CloudAccount] = {}
    resources: list[CloudResource] = []
    for item in data.get("results", []):
        account = item["accountId"]
        accounts.setdefault(
            account, CloudAccount("aws", account, item.get("accountAlias") or account)
        )
        kind = AWS_TYPE_KIND.get(item["resourceType"], "other")
        resources.append(
            CloudResource(
                provider="aws",
                account_id=account,
                resource_id=item.get("arn") or f"{item['resourceType']}/{item['resourceId']}",
                name=item.get("resourceName") or item["resourceId"],
                native_type=item["resourceType"],
                kind=kind,
                region=item.get("awsRegion"),
                tags={t["key"]: t["value"] for t in item.get("tags", []) or []},
                security=_security(kind, item),
            )
        )
    return list(accounts.values()), resources, []
