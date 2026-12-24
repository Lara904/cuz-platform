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

# DEC-052 : rôles Entra à privilèges élevés (peuvent prendre le contrôle du tenant, des
# identités ou des applications). Reconnus par roleTemplateId (identique dans tous les tenants)
# OU par nom (Graph renvoie le nom anglais quelle que soit la langue) : une coquille sur l'un
# des deux ne fait pas manquer le rôle. Les rôles de lecture seule (Global Reader...) n'en sont
# pas. Liste ajustable ; un rôle absent est traité comme non administrateur (limite documentée).
PRIVILEGED_DIRECTORY_ROLES: dict[str, str] = {
    "62e90394-69f5-4237-9190-012177145e10": "Global Administrator",
    "e8611ab8-c189-46e8-94e1-60213ab1f814": "Privileged Role Administrator",
    "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Privileged Authentication Administrator",
    "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator",
    "fe930be7-5e62-47db-91af-98c3a49a38b1": "User Administrator",
    "9b895d92-2cd3-44c7-9d02-a6ac2d5ea5c3": "Application Administrator",
    "158c047a-c907-4556-b7ef-446551a6b5f7": "Cloud Application Administrator",
    "b1be1c3e-b65d-4f19-8427-f6fa0d97feb9": "Conditional Access Administrator",
    "c4e39bd9-1100-46d3-8c65-fb160da0071f": "Authentication Administrator",
    "8ac3fc64-6eca-42ea-9e69-59f4c7b60eb2": "Hybrid Identity Administrator",
    "729827e3-9c14-49f7-bb1b-9608f156bbb8": "Helpdesk Administrator",
    "966707d0-3269-4727-9be2-8c3a10f19b9d": "Password Administrator",
    "29232cdf-9323-42fd-ade2-1d097af3e4de": "Exchange Administrator",
    "f28a1f50-f6e7-4571-818b-6a12f2af6b6c": "SharePoint Administrator",
    "3a2c62db-5318-420d-8d74-23affee5d9d5": "Intune Administrator",
}
_PRIVILEGED_ROLE_NAMES = {name.lower() for name in PRIVILEGED_DIRECTORY_ROLES.values()}
# Types de titulaires dont le nœud existe dans le graphe (ids `entra_id:{objectId}`)
ROLE_HOLDER_TYPES = {"user", "servicePrincipal", "group"}
DIRECTORY_ROLE_PREFIX = "directory-role/"


def is_privileged_directory_role(rec: dict[str, Any]) -> bool:
    return (
        str(rec.get("roleTemplateId", "")).lower() in PRIVILEGED_DIRECTORY_ROLES
        or str(rec.get("displayName", "")).lower() in _PRIVILEGED_ROLE_NAMES
    )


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

    # ── DEC-052 : rôles d'administration ─────────────────────────────────────
    def map_directory_role(self, rec: dict[str, Any]) -> CuzNode:
        """Rôle Entra actif -> ROLE. external_id = roleTemplateId (stable), pas l'id
        d'activation propre au tenant. `permanent` n'est PAS posé : sans PIM (licence P2),
        on ne sait pas si une attribution est permanente ou limitée dans le temps."""
        last_seen = datetime.now(UTC)
        template = str(rec.get("roleTemplateId") or rec.get("id"))
        return CuzNode(
            tenant_id=self.tenant_id,
            node_type=NodeType.ROLE,
            name=rec.get("displayName", "unknown"),
            external_id=f"{DIRECTORY_ROLE_PREFIX}{template}",
            external_ids={"entra_id": f"{DIRECTORY_ROLE_PREFIX}{template}"},
            confidence_score=compute_confidence(["entra_id"]),
            freshness_score=compute_freshness(NodeType.ROLE, last_seen),
            sources=["entra_id"],
            last_seen=last_seen,
            attributes={
                "is_admin": is_privileged_directory_role(rec),
                "identity_store": "entra_id",
                "role_template_id": template,
                "role_scope": "tenant",
                "description": rec.get("description"),
            },
            tags={"source": "entra_id", "object_type": "directory_role"},
        )

    def map_role_holder_edge(
        self, member: dict[str, Any], role_rec: dict[str, Any]
    ) -> CuzEdge | None:
        """Titulaire -> rôle (HAS_ROLE). None pour un type de titulaire sans nœud dans le
        graphe (ex. appareil) : jamais une arête vers un nœud qui n'existera pas."""
        if member.get("type") not in ROLE_HOLDER_TYPES:
            return None
        last_seen = datetime.now(UTC)
        template = str(role_rec.get("roleTemplateId") or role_rec.get("id"))
        return CuzEdge(
            tenant_id=self.tenant_id,
            edge_type=EdgeType.HAS_ROLE,
            source_id=f"entra_id:{member['id']}",
            target_id=f"entra_id:{DIRECTORY_ROLE_PREFIX}{template}",
            confidence_score=compute_confidence(["entra_id"]),
            freshness_score=compute_freshness(NodeType.ROLE, last_seen),
            sources=["entra_id"],
            last_seen=last_seen,
            attributes={"assignment": "active", "holder_type": member["type"]},
        )
