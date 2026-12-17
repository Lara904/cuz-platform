# packages/connectors/terraform/mapper.py
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode
from packages.core.scoring import compute_confidence, compute_freshness
from packages.core.secret_detection import plaintext_secret_keys

# Types de ressources Terraform reconnus → type de nœud CUz.
# Les autres types sont ignorés (pas d'invention de mapping).
RESOURCE_TYPE_TO_NODE_TYPE = {
    "minio_bucket": NodeType.STORAGE,
    "kubernetes_deployment": NodeType.CONTAINER,
    # P2.3 : types cloud du spec (aucun state AcmeCorp ne les contient aujourd'hui)
    "minio_s3_bucket": NodeType.STORAGE,
    "aws_s3_bucket": NodeType.STORAGE,
    "azurerm_storage_account": NodeType.STORAGE,
    "aws_instance": NodeType.SERVER,
    # P2.10 bis (DEC-004) : fixtures fictives couvrant les 3 autres exemples Tier 1 du guide
    "aws_iam_role": NodeType.ROLE,
    "aws_security_group_rule": NodeType.NETWORK,
    "aws_acm_certificate": NodeType.CERTIFICATE,
    # DEC-044 (CIS-007) : base de données managée -- backup_retention_period est un attribut
    # réel du schéma Terraform aws_db_instance (0 = sauvegardes automatiques désactivées).
    "aws_db_instance": NodeType.DATABASE,
}

# P2.10 bis : seuil au-delà duquel un rôle IAM est considéré inutilisé (IAM-STALE-ROLE-001).
ROLE_UNUSED_THRESHOLD_DAYS = 90


def _role_attributes(attrs: dict[str, Any], now: datetime) -> dict[str, Any]:
    derived: dict[str, Any] = {}
    last_used = attrs.get("last_used_date")
    if last_used:
        last_used_dt = datetime.fromisoformat(str(last_used).replace("Z", "+00:00"))
        age_days = (now - last_used_dt).days
        derived["role_unused_90d"] = age_days > ROLE_UNUSED_THRESHOLD_DAYS
        derived["role_unused_days"] = age_days
    # CIS-011 (admin permanent) : simple passage de l'attribut fixture au nœud, rien de calculé —
    # contrairement à role_unused_90d/cert_expired, is_admin/permanent n'ont pas d'équivalent réel
    # dans le schéma Terraform aws_iam_role, c'est une convention propre aux fixtures CUz.
    if "is_admin" in attrs:
        derived["is_admin"] = bool(attrs["is_admin"])
    if "permanent" in attrs:
        derived["permanent"] = bool(attrs["permanent"])
    return derived


# DEC-044 (CIS-002) : ports d'administration et de bases de données qui ne doivent jamais
# être ouverts à Internet. 22/3389 = CIS AWS Foundations 5.2/5.3 ; les autres sont les ports
# par défaut des services listés dans la description de la règle (base de données, admin).
CRITICAL_PORTS = {
    22: "ssh",
    23: "telnet",
    445: "smb",
    1433: "mssql",
    1521: "oracle",
    3306: "mysql",
    3389: "rdp",
    5432: "postgresql",
    5900: "vnc",
    6379: "redis",
    9200: "elasticsearch",
    27017: "mongodb",
}


def _exposed_ports(attrs: dict[str, Any], candidates: Any) -> list[int]:
    from_port = attrs.get("from_port")
    to_port = attrs.get("to_port")
    protocol = attrs.get("protocol")
    if not (isinstance(from_port, int) and isinstance(to_port, int)):
        return []
    if protocol not in ("tcp", "-1"):
        return []
    return sorted(p for p in candidates if from_port <= p <= to_port)


def _security_group_rule_attributes(attrs: dict[str, Any]) -> dict[str, Any]:
    cidrs = attrs.get("cidr_blocks") or []
    critical = _exposed_ports(attrs, CRITICAL_PORTS)
    return {
        "port_22_exposed": 22 in critical,
        "critical_port_exposed": bool(critical),
        "critical_ports": critical,
        "is_public": "0.0.0.0/0" in cidrs,
    }


def _db_instance_attributes(attrs: dict[str, Any]) -> dict[str, Any]:
    """CIS-007 : sans backup_retention_period dans le state, aucune valeur n'est posée
    (backup_configured reste absent, la règle ne matche pas) -- jamais un False deviné."""
    retention = attrs.get("backup_retention_period")
    if not isinstance(retention, int):
        return {}
    return {"backup_configured": retention > 0, "backup_retention_days": retention}


def _certificate_attributes(attrs: dict[str, Any], now: datetime) -> dict[str, Any]:
    not_after = attrs.get("not_after")
    if not not_after:
        return {}
    not_after_dt = datetime.fromisoformat(str(not_after).replace("Z", "+00:00"))
    return {"cert_expired": not_after_dt < now}


# P2.10 bis : attributs dérivés (booléens prêts pour un filtre Cypher natif, cf. FIX-3 du
# GraphWriter) par type de ressource. Rien n'est deviné : une fixture sans l'attribut source
# attendu (last_used_date, cidr_blocks, not_after) ne produit simplement aucun dérivé.
DERIVED_ATTRIBUTES: dict[str, Any] = {
    "aws_iam_role": _role_attributes,
    "aws_security_group_rule": lambda attrs, _now: _security_group_rule_attributes(attrs),
    "aws_acm_certificate": _certificate_attributes,
    "aws_db_instance": lambda attrs, _now: _db_instance_attributes(attrs),
}


class TerraformMapper:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id

    def map_resource(self, resource: dict[str, Any]) -> CuzNode | None:
        node_type = RESOURCE_TYPE_TO_NODE_TYPE.get(resource["type"])
        if node_type is None:
            return None
        attrs = resource.get("attributes", {})
        # Le nom réel de la ressource : bucket pour minio, nom/domaine pour les types P2.10 bis,
        # sinon nom Terraform.
        name = (
            attrs.get("bucket")
            or attrs.get("domain_name")
            or attrs.get("name")
            or attrs.get("identifier")  # aws_db_instance (DEC-044)
            or resource["name"]
        )
        last_seen = datetime.now(UTC)
        external_id = f"{resource['type']}.{resource['name']}"
        derive = DERIVED_ATTRIBUTES.get(resource["type"])
        derived = derive(attrs, last_seen) if derive else {}
        # DEC-044 (CIS-010) : le tfstate stocke en clair les attributs sensibles (mot de passe
        # d'une base, secret_string...). Seuls les NOMS des clés sont conservés, jamais la valeur.
        secret_keys = plaintext_secret_keys(attrs)
        derived["plaintext_secret"] = bool(secret_keys)
        if secret_keys:
            derived["plaintext_secret_keys"] = secret_keys
        return CuzNode(
            tenant_id=self.tenant_id,
            node_type=node_type,
            name=name,
            external_id=external_id,
            external_ids={"terraform": external_id},
            confidence_score=compute_confidence(["terraform"]),
            freshness_score=compute_freshness(node_type, last_seen),
            sources=["terraform"],
            last_seen=last_seen,
            attributes={
                "tf_type": resource["type"],
                "namespace": attrs.get("namespace"),
                **derived,
            },
            tags={"source": "terraform", "iac_managed": "true", "tf_type": resource["type"]},
        )


def load_resources(path: Path) -> list[dict[str, Any]]:
    """Lit un fichier tfstate (version 4) et retourne les ressources aplaties."""
    state = json.loads(path.read_text(encoding="utf-8"))
    resources = []
    for res in state.get("resources", []):
        for inst in res.get("instances", []):
            resources.append(
                {
                    "type": res["type"],
                    "name": res["name"],
                    "attributes": inst.get("attributes", {}),
                }
            )
    return resources


def compute_drift(iac_names: set[str], real_names: set[str]) -> dict[str, Any]:
    """Drift entre ressources gérées par Terraform et ressources réelles observées.

    Les ensembles contiennent des clés typées « TYPE:nom » (ex: « STORAGE:acmecorp-cold-backups »,
    « DEPLOYMENT:production/backend »), pour que buckets et Deployments ne se confondent pas.

    - resources_not_in_iac : réelles sans équivalent IaC (drift « non géré »)
    - resources_in_iac_but_missing_real : déclarées en IaC mais absentes du réel (drift « fantôme »)
    drift_rate_pct = part des ressources réelles non gérées. None si aucune ressource réelle.
    """
    not_in_iac = real_names - iac_names
    not_in_real = iac_names - real_names
    total = len(real_names)
    return {
        "real_total": total,
        "iac_total": len(iac_names),
        "drift_count": len(not_in_iac),
        "drift_rate_pct": round(100 * len(not_in_iac) / total, 1) if total else None,
        "resources_not_in_iac": sorted(not_in_iac),
        "resources_in_iac_but_missing_real": sorted(not_in_real),
    }
