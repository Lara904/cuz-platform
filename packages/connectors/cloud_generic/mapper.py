# packages/connectors/cloud_generic/mapper.py
"""P2.20 (DEC-053) : format pivot -> CuzNode / CuzEdge, commun aux trois providers.

- compte / abonnement / projet -> CLOUD_ACCOUNT ;
- ressource -> NodeType selon `kind` ; arête HOSTS (compte -> ressource de calcul, stockage,
  base, fonction, cluster) ou PART_OF (ressource réseau -> compte), comme le demande le plan ;
- attribution de rôle -> même modèle que Kubernetes (DEC-052) : un nœud ROLE par
  (rôle, portée), principal -HAS_ROLE-> rôle -ALLOWS-> compte ou ressource. Le principal
  Azure est l'objet Entra (`entra_id:{objectId}`) : l'arête n'existe que si le connecteur
  entra_id l'a déjà ingéré. C'est ce qui fait remonter « propriétaire de l'abonnement sans
  MFA » dans IAM-PRIV-NO-MFA-001 sans aucune règle nouvelle.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from packages.connectors.cloud_generic.resources import (
    CloudAccount,
    CloudResource,
    CloudRoleAssignment,
)
from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.node import CuzNode
from packages.core.scoring import compute_confidence, compute_freshness

SOURCE = "cloud_generic"

KIND_TO_NODE_TYPE: dict[str, NodeType] = {
    "storage": NodeType.STORAGE,
    "disk": NodeType.STORAGE,
    "secret_store": NodeType.STORAGE,
    "vm": NodeType.VIRTUAL_MACHINE,
    "network_security": NodeType.NETWORK,
    "network": NodeType.NETWORK,
    "function": NodeType.FUNCTION,
    "web_app": NodeType.APPLICATION,
    "database": NodeType.DATABASE,
    "k8s_cluster": NodeType.CLUSTER,
}
PART_OF_KINDS = frozenset({"network", "network_security"})
# Clés de sécurité recopiées telles quelles dans attributes (promues si listées par le writer)
_PROMOTED_SECURITY = ("is_public", "port_22_exposed", "critical_port_exposed")
_ENTRA_PRINCIPALS = frozenset({"user", "group", "serviceprincipal"})


def account_external_id(provider: str, account_id: str) -> str:
    return f"{provider}/account/{account_id}".lower()


def resource_external_id(provider: str, resource_id: str) -> str:
    return f"{provider}/{resource_id}".lower()


def node_id(external_id: str) -> str:
    """Même id que Normalizer._stamp : `{source}:{external_id}`."""
    return f"{SOURCE}:{external_id}"


class CloudGenericMapper:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id

    def _node(
        self,
        node_type: NodeType,
        name: str,
        external_id: str,
        attributes: dict[str, Any],
        tags: dict[str, str],
    ) -> CuzNode:
        last_seen = datetime.now(UTC)
        return CuzNode(
            tenant_id=self.tenant_id,
            node_type=node_type,
            name=name,
            external_id=external_id,
            external_ids={SOURCE: external_id},
            confidence_score=compute_confidence([SOURCE]),
            freshness_score=compute_freshness(node_type, last_seen),
            sources=[SOURCE],
            last_seen=last_seen,
            attributes=attributes,
            tags=tags,
        )

    def _edge(self, edge_type: EdgeType, source_id: str, target_id: str, **attrs: Any) -> CuzEdge:
        last_seen = datetime.now(UTC)
        return CuzEdge(
            tenant_id=self.tenant_id,
            edge_type=edge_type,
            source_id=source_id,
            target_id=target_id,
            confidence_score=compute_confidence([SOURCE]),
            freshness_score=compute_freshness(NodeType.CLOUD_ACCOUNT, last_seen),
            sources=[SOURCE],
            last_seen=last_seen,
            attributes=attrs,
        )

    def map_account(self, acc: CloudAccount) -> CuzNode:
        return self._node(
            NodeType.CLOUD_ACCOUNT,
            acc.name,
            account_external_id(acc.provider, acc.account_id),
            {"provider": acc.provider, "account_id": acc.account_id, **acc.attributes},
            {"provider": acc.provider},
        )

    def map_resource(self, res: CloudResource) -> CuzNode | None:
        node_type = KIND_TO_NODE_TYPE.get(res.kind)
        if node_type is None:  # `other` : compté par le connecteur, jamais mappé au hasard
            return None
        attributes: dict[str, Any] = {
            "provider": res.provider,
            "account_id": res.account_id,
            "native_type": res.native_type,
            "cloud_kind": res.kind,
            "region": res.region,
            "resource_group": res.resource_group,
        }
        for key, value in res.security.items():
            if value is not None:
                attributes[key] = value
        return self._node(
            node_type,
            res.name,
            resource_external_id(res.provider, res.resource_id),
            attributes,
            {"provider": res.provider, **{f"cloud_tag:{k}": v for k, v in res.tags.items()}},
        )

    def map_containment_edge(self, res: CloudResource) -> CuzEdge:
        account = node_id(account_external_id(res.provider, res.account_id))
        resource = node_id(resource_external_id(res.provider, res.resource_id))
        if res.kind in PART_OF_KINDS:
            return self._edge(EdgeType.PART_OF, resource, account)
        return self._edge(EdgeType.HOSTS, account, resource)

    def map_role_grant(self, ra: CloudRoleAssignment) -> CuzNode:
        external_id = f"{ra.provider}-grant/{ra.role_name}/{ra.scope}".lower()
        return self._node(
            NodeType.ROLE,
            f"{ra.role_name} @ {ra.scope_level}",
            external_id,
            {
                "provider": ra.provider,
                "role_name": ra.role_name,
                "scope": ra.scope,
                "scope_level": ra.scope_level,
                "is_admin": ra.is_admin,
                # Sans PIM (P2 Entra), une attribution active n'est pas forcément permanente :
                # jamais `permanent` supposé (même règle que DEC-052).
            },
            {"provider": ra.provider, "object_type": "cloud_role_grant"},
        )

    def map_principal_edge(self, ra: CloudRoleAssignment, grant: CuzNode) -> CuzEdge | None:
        """Principal -HAS_ROLE-> grant, pour les principaux Entra seulement (Azure)."""
        if ra.provider != "azure" or ra.principal_type.lower() not in _ENTRA_PRINCIPALS:
            return None
        return self._edge(
            EdgeType.HAS_ROLE,
            f"entra_id:{ra.principal_id}",
            grant.id,
            principal_type=ra.principal_type,
        )

    def map_scope_edge(self, ra: CloudRoleAssignment, grant: CuzNode) -> CuzEdge:
        if ra.scope_resource_id:
            target = node_id(resource_external_id(ra.provider, ra.scope_resource_id))
        else:  # abonnement ou groupe de ressources : portée rattachée au compte
            target = node_id(account_external_id(ra.provider, ra.account_id))
        return self._edge(EdgeType.ALLOWS, grant.id, target, scope_level=ra.scope_level)
