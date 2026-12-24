# packages/connectors/minio/mapper.py
from datetime import UTC, datetime
from typing import Any

from packages.connectors.minio_connector.iam import bucket_access, is_admin_policy
from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.node import CuzNode
from packages.core.scoring import compute_confidence, compute_freshness

# Préfixes d'external_id IAM : un nom de bucket ne contient jamais « / », aucune collision
# possible avec l'id d'un bucket (`minio:{bucket}`, cf. Normalizer._stamp).
IAM_USER_PREFIX = "iam-user/"
IAM_POLICY_PREFIX = "iam-policy/"


class MinIOMapper:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id

    def map_bucket(self, raw: dict[str, Any]) -> CuzNode:
        last_seen = datetime.now(UTC)
        # DEC-049 : le guide AcmeCorp (AC.2) pose le tag sur le BUCKET
        # (`mc tag set acme/acmecorp-public contains_pii=true`) ; seuls les tags d'OBJETS
        # étaient lus, le bucket restait donc contains_pii=false. Les deux sont pris en compte.
        contains_pii = str(raw.get("tags", {}).get("contains_pii", "")).lower() == "true" or any(
            obj.get("tags", {}).get("contains_pii") == "true" for obj in raw.get("objects", [])
        )
        # P2.16 : tag bucket "retention_years" (posé manuellement via `mc tag set`, cf.
        # docs/known-limits.md — aucune API MinIO native ne déclare une durée de rétention
        # métier) -> attributes["retention_years"], lu par la priorisation Mosca.
        retention_raw = raw.get("tags", {}).get("retention_years")
        retention_years = int(retention_raw) if str(retention_raw or "").isdigit() else None
        return CuzNode(
            tenant_id=self.tenant_id,
            node_type=NodeType.STORAGE,
            name=raw["bucket_name"],
            external_id=raw["bucket_name"],
            external_ids={"minio": raw["bucket_name"]},
            confidence_score=compute_confidence(["minio"]),
            freshness_score=compute_freshness(NodeType.STORAGE, last_seen),
            sources=["minio"],
            last_seen=last_seen,
            attributes={
                "is_public": raw.get("is_public", False),
                "contains_pii": contains_pii,
                "object_count": len(raw.get("objects", [])),
                "endpoint": raw.get("endpoint"),
                "creation_date": raw.get("creation_date"),
                "retention_years": retention_years,
            },
            tags={
                **raw.get("tags", {}),
                "source": "minio",
            },
        )

    # ── DEC-049 : IAM MinIO ──────────────────────────────────────────────────
    def map_iam_user(self, raw: dict[str, Any]) -> CuzNode:
        """Utilisateur IAM MinIO = identité technique à clé d'accès (aucune connexion
        interactive, aucun MFA possible) -> SERVICE_ACCOUNT."""
        last_seen = datetime.now(UTC)
        access_key = raw["access_key"]
        return CuzNode(
            tenant_id=self.tenant_id,
            node_type=NodeType.SERVICE_ACCOUNT,
            name=access_key,
            external_id=f"{IAM_USER_PREFIX}{access_key}",
            external_ids={"minio": f"{IAM_USER_PREFIX}{access_key}"},
            confidence_score=compute_confidence(["minio"]),
            freshness_score=compute_freshness(NodeType.SERVICE_ACCOUNT, last_seen),
            sources=["minio"],
            last_seen=last_seen,
            attributes={
                "account_enabled": raw.get("status", "enabled") == "enabled",
                "identity_store": "minio",
                "credential_type": "access_key",
                "policies": sorted({p["name"] for p in raw.get("policies", [])}),
                "member_of": raw.get("member_of", []),
                "endpoint": raw.get("endpoint"),
            },
            tags={"source": "minio", "object_type": "iam_user"},
        )

    def map_policy(self, policy: dict[str, Any], known_buckets: list[str]) -> CuzNode:
        last_seen = datetime.now(UTC)
        document = policy["document"]
        access = bucket_access(document, known_buckets)
        return CuzNode(
            tenant_id=self.tenant_id,
            node_type=NodeType.ROLE,
            name=policy["name"],
            external_id=f"{IAM_POLICY_PREFIX}{policy['name']}",
            external_ids={"minio": f"{IAM_POLICY_PREFIX}{policy['name']}"},
            confidence_score=compute_confidence(["minio"]),
            freshness_score=compute_freshness(NodeType.ROLE, last_seen),
            sources=["minio"],
            last_seen=last_seen,
            attributes={
                "is_admin": is_admin_policy(document),
                "identity_store": "minio",
                "buckets": sorted(access),
            },
            tags={"source": "minio", "object_type": "iam_policy"},
        )

    def map_has_role_edge(self, access_key: str, policy_name: str, granted_via: str) -> CuzEdge:
        last_seen = datetime.now(UTC)
        return CuzEdge(
            tenant_id=self.tenant_id,
            edge_type=EdgeType.HAS_ROLE,
            source_id=f"minio:{IAM_USER_PREFIX}{access_key}",
            target_id=f"minio:{IAM_POLICY_PREFIX}{policy_name}",
            confidence_score=compute_confidence(["minio"]),
            freshness_score=compute_freshness(NodeType.ROLE, last_seen),
            sources=["minio"],
            last_seen=last_seen,
            attributes={"granted_via": granted_via},
        )

    def map_allows_edges(self, policy: dict[str, Any], known_buckets: list[str]) -> list[CuzEdge]:
        """policy -> bucket, une arête par bucket ouvert (ids `minio:{bucket}`, convention
        Normalizer._stamp) : créée seulement si le bucket existe dans le graphe."""
        last_seen = datetime.now(UTC)
        edges = []
        for bucket, access in sorted(bucket_access(policy["document"], known_buckets).items()):
            edges.append(
                CuzEdge(
                    tenant_id=self.tenant_id,
                    edge_type=EdgeType.ALLOWS,
                    source_id=f"minio:{IAM_POLICY_PREFIX}{policy['name']}",
                    target_id=f"minio:{bucket}",
                    confidence_score=compute_confidence(["minio"]),
                    freshness_score=compute_freshness(NodeType.STORAGE, last_seen),
                    sources=["minio"],
                    last_seen=last_seen,
                    attributes={
                        "actions": sorted(access.actions),
                        "access_level": access.level,
                        "conditional": access.conditional,
                    },
                )
            )
        return edges
