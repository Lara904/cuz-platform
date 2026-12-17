# packages/connectors/entra_id/mapper.py
from datetime import UTC, datetime, timedelta
from typing import Any

from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.node import CuzNode
from packages.core.scoring import compute_confidence, compute_freshness

# CIS-006 (DEC-044) : Entra impose une endDateTime à tout credential créé via le portail (max
# 24 mois) ; un credential "sans expiration" n'existe en pratique que sous forme d'une date
# repoussée très loin via API/PowerShell (valeurs courantes : 2299-12-31, 9999-12-31). Seuil
# volontairement large (10 ans) : aucune politique de rotation légitime ne le dépasse, donc
# pas de faux positif sur un certificat applicatif classique à 1-3 ans.
PERMANENT_CREDENTIAL_THRESHOLD = timedelta(days=3650)


def _parse_graph_datetime(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _is_permanent_credential(cred: dict[str, Any], now: datetime) -> bool:
    end = cred.get("endDateTime")
    if not end:
        return True
    return _parse_graph_datetime(str(end)) - now > PERMANENT_CREDENTIAL_THRESHOLD


class EntraIDMapper:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id

    def map_user(self, rec: dict[str, Any]) -> CuzNode:
        last_seen = datetime.now(UTC)
        return CuzNode(
            tenant_id=self.tenant_id,
            node_type=NodeType.USER,
            name=rec.get("displayName", "unknown"),
            external_id=rec.get("id"),
            external_ids={"entra_id": rec.get("id", "")},
            confidence_score=compute_confidence(["entra_id"]),
            freshness_score=compute_freshness(NodeType.USER, last_seen),
            sources=["entra_id"],
            last_seen=last_seen,
            attributes={
                "upn": rec.get("userPrincipalName"),
                "account_enabled": rec.get("accountEnabled"),
                "has_mfa": rec.get("has_mfa", False),
                "mfa_methods": [m.get("@odata.type") for m in rec.get("mfa_methods", [])],
                "created_at": rec.get("createdDateTime"),
            },
            tags={"source": "entra_id", "object_type": "user"},
        )

    def map_service_principal(self, rec: dict[str, Any]) -> CuzNode:
        last_seen = datetime.now(UTC)
        creds = rec.get("passwordCredentials", [])
        expired = any(
            c.get("endDateTime") and c["endDateTime"] < datetime.now(UTC).isoformat() for c in creds
        )
        return CuzNode(
            tenant_id=self.tenant_id,
            node_type=NodeType.SERVICE_ACCOUNT,
            name=rec.get("displayName", "unknown"),
            external_id=rec.get("id"),
            external_ids={"entra_id": rec.get("id", "")},
            confidence_score=compute_confidence(["entra_id"]),
            freshness_score=compute_freshness(NodeType.SERVICE_ACCOUNT, last_seen),
            sources=["entra_id"],
            last_seen=last_seen,
            attributes={
                "app_id": rec.get("appId"),
                "account_enabled": rec.get("accountEnabled"),
                "has_expired_creds": expired,
                **self._permanent_credential_attributes(rec, last_seen),
            },
            tags={"source": "entra_id", "object_type": "service_principal"},
        )

    @staticmethod
    def _permanent_credential_attributes(rec: dict[str, Any], now: datetime) -> dict[str, Any]:
        """CIS-006 : secrets (passwordCredentials) ET certificats (keyCredentials). Si le
        connecteur n'a pas demandé ces champs (enregistrement ancien), rien n'est posé :
        permanent_credential reste absent plutôt que faussement False."""
        if "passwordCredentials" not in rec and "keyCredentials" not in rec:
            return {}
        creds = (rec.get("passwordCredentials") or []) + (rec.get("keyCredentials") or [])
        permanent = [c for c in creds if _is_permanent_credential(c, now)]
        return {
            "permanent_credential": bool(permanent),
            "credential_count": len(creds),
            "permanent_credential_ids": sorted(str(c.get("keyId")) for c in permanent),
        }

    def map_group(self, rec: dict[str, Any]) -> CuzNode:
        """CIS-005 (DEC-044) : groupe Entra. membership_type distingue un groupe dynamique
        (appartenance calculée par une règle) d'un groupe à appartenance assignée -- seuls
        ces derniers reçoivent des arêtes MEMBER_OF (cf. connector.py)."""
        last_seen = datetime.now(UTC)
        dynamic = "DynamicMembership" in (rec.get("groupTypes") or [])
        return CuzNode(
            tenant_id=self.tenant_id,
            node_type=NodeType.GROUP,
            name=rec.get("displayName", "unknown"),
            external_id=rec.get("id"),
            external_ids={"entra_id": rec.get("id", "")},
            confidence_score=compute_confidence(["entra_id"]),
            freshness_score=compute_freshness(NodeType.GROUP, last_seen),
            sources=["entra_id"],
            last_seen=last_seen,
            attributes={
                "security_enabled": rec.get("securityEnabled"),
                "membership_type": "dynamic" if dynamic else "assigned",
                "role_assignable": rec.get("isAssignableToRole"),
            },
            tags={"source": "entra_id", "object_type": "group"},
        )

    def map_member_of_edge(self, user_entra_id: str, group_entra_id: str) -> CuzEdge:
        """USER -> GROUP, ids reconstruits selon la convention Normalizer._stamp()
        (`entra_id:{external_id}`) : l'arête n'est créée que si les deux nœuds existent."""
        last_seen = datetime.now(UTC)
        return CuzEdge(
            tenant_id=self.tenant_id,
            edge_type=EdgeType.MEMBER_OF,
            source_id=f"entra_id:{user_entra_id}",
            target_id=f"entra_id:{group_entra_id}",
            confidence_score=compute_confidence(["entra_id"]),
            freshness_score=compute_freshness(NodeType.GROUP, last_seen),
            sources=["entra_id"],
            last_seen=last_seen,
            attributes={"membership": "direct"},
        )
