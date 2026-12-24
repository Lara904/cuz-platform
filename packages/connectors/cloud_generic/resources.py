# packages/connectors/cloud_generic/resources.py
"""P2.20 (DEC-053) : format pivot commun aux trois providers.

Chaque adaptateur (azure.py, aws.py, gcp.py) traduit l'inventaire natif de son provider en
`CloudResource` / `CloudRoleAssignment` ; le mapper ne connaît que ce format. C'est ce qui
prouve la portabilité demandée par le plan : un nouveau provider = un adaptateur, sans
toucher au mapper, au Normalizer ni au GraphWriter.

`kind` normalisé -> NodeType (cf. mapper.KIND_TO_NODE_TYPE). Un type natif inconnu reste
`other` : il n'est PAS mappé au hasard, il est compté (taux de couverture du scan).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

KINDS = (
    "storage",
    "disk",
    "vm",
    "network_security",
    "network",
    "function",
    "web_app",
    "database",
    "k8s_cluster",
    "secret_store",
    "other",
)

# Ports dont l'ouverture à Internet est critique (même liste que CIS-002, terraform)
CRITICAL_PORTS: tuple[int, ...] = (22, 3389, 3306, 5432, 1433, 6379, 27017, 9200, 23)
INTERNET_SOURCES = frozenset({"*", "internet", "0.0.0.0/0", "::/0", "any"})

ADMIN_ROLE_NAMES = frozenset(
    {
        # Azure
        "owner",
        "contributor",
        "user access administrator",
        "role based access control administrator",
        # AWS (politiques gérées)
        "administratoraccess",
        "poweruseraccess",
        "iamfullaccess",
        # GCP
        "roles/owner",
        "roles/editor",
        "roles/resourcemanager.projectiamadmin",
    }
)


@dataclass
class CloudAccount:
    provider: str
    account_id: str
    name: str
    attributes: dict[str, Any] = field(default_factory=dict)


@dataclass
class CloudResource:
    provider: str
    account_id: str
    resource_id: str
    name: str
    native_type: str
    kind: str
    region: str | None = None
    resource_group: str | None = None
    tags: dict[str, str] = field(default_factory=dict)
    # Propriétés de sécurité normalisées (None = inconnu, jamais un faux par défaut)
    security: dict[str, Any] = field(default_factory=dict)


@dataclass
class CloudRoleAssignment:
    provider: str
    account_id: str
    principal_id: str
    principal_type: str  # User | Group | ServicePrincipal | ...
    role_name: str
    scope: str  # identifiant natif de la portée
    scope_resource_id: str | None  # None = tout le compte / abonnement / projet
    scope_level: str  # account | resource_group | resource

    @property
    def is_admin(self) -> bool:
        return self.role_name.lower() in ADMIN_ROLE_NAMES


def port_in_range(port: int, spec: str) -> bool:
    spec = str(spec).strip()
    if spec in ("*", "", "all", "-1"):
        return True
    if "-" in spec:
        lo, hi = spec.split("-", 1)
        return int(lo) <= port <= int(hi)
    return spec.isdigit() and int(spec) == port


def exposed_ports(port_specs: list[str]) -> list[int]:
    """Ports critiques couverts par des plages ouvertes à Internet."""
    return sorted({p for p in CRITICAL_PORTS for spec in port_specs if port_in_range(p, spec)})


def network_security_flags(open_specs: list[str]) -> dict[str, Any]:
    ports = exposed_ports(open_specs)
    return {
        "internet_exposed_ports": ports,
        "port_22_exposed": 22 in ports,
        "critical_port_exposed": bool(ports),
    }


def to_raw(obj: CloudAccount | CloudResource | CloudRoleAssignment) -> dict[str, Any]:
    from dataclasses import asdict

    return asdict(obj)
