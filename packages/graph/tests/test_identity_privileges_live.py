"""DEC-052 : IAM-PRIV-NO-MFA-001 (et la chaîne Entra -> rôles) contre un VRAI Neo4j.

Graphe écrit avec les VRAIES requêtes du GraphWriter (UPSERT_NODE/EDGE_CYPHER) et sa vraie
promotion d'attributs, à partir des événements normalisés par le vrai Normalizer. Ignoré si
Neo4j est injoignable ; exécuté par le job « Integration Tests » de la CI (Neo4j 5.18).
Tenant jetable, nettoyé avant/après."""

import json
import socket
from datetime import UTC, datetime

import pytest

from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType
from packages.core.models.events import EventType, RawEvent
from packages.core.models.node import CuzNode
from packages.detection.rules import make_rule
from packages.detection.rules.iam import IAM_PRIV_NO_MFA_001, OAUTH_LATERAL_001
from packages.detection.rules.network import K8S_POD_ADMIN_SA_001
from packages.graph.writer import UPSERT_EDGE_CYPHER, UPSERT_NODE_CYPHER, GraphWriter
from packages.ingestion.normalizer import Normalizer

TENANT = "identity-priv-test"
GA = "62e90394-69f5-4237-9190-012177145e10"  # Global Administrator
GR = "f2ef992c-3afb-46b9-b7cf-a126ee74c451"  # Global Reader (lecture seule)


def _neo4j_reachable() -> bool:
    try:
        socket.create_connection(("localhost", 7687), timeout=2).close()
        return True
    except OSError:
        return False


pytestmark = [
    pytest.mark.live_integration("neo4j"),
    pytest.mark.skipif(not _neo4j_reachable(), reason="Neo4j injoignable"),
]


@pytest.fixture
def session():
    from packages.graph.client import Neo4jClient

    with Neo4jClient.get_driver().session() as s:
        s.run("MATCH (n {tenant_id: $t}) DETACH DELETE n", t=TENANT)
        yield s
        s.run("MATCH (n {tenant_id: $t}) DETACH DELETE n", t=TENANT)


def _write_node(session, node: CuzNode) -> None:
    session.run(
        UPSERT_NODE_CYPHER,
        tenant_id=node.tenant_id,
        external_id=node.external_id or node.id,
        id=node.id,
        node_type=node.node_type.value,
        name=node.name,
        confidence_score=node.confidence_score,
        freshness_score=node.freshness_score,
        sources=node.sources,
        created_at=node.created_at.isoformat(),
        updated_at=node.updated_at.isoformat(),
        last_seen=node.last_seen.isoformat(),
        attributes_json=json.dumps(node.attributes),
        tags_json=json.dumps(node.tags),
        native_attrs=GraphWriter._native_attrs(None, node.attributes, node.tags),  # type: ignore[arg-type]
    )


def _write_edge(session, edge: CuzEdge) -> None:
    session.run(
        UPSERT_EDGE_CYPHER,
        tenant_id=edge.tenant_id,
        id=edge.id,
        edge_type=edge.edge_type.value,
        source_id=edge.source_id,
        target_id=edge.target_id,
        confidence_score=edge.confidence_score,
        freshness_score=edge.freshness_score,
        sources=edge.sources,
        created_at=edge.created_at.isoformat(),
        last_seen=edge.last_seen.isoformat(),
        attributes_json=json.dumps(edge.attributes),
    )


def _raw(source: str, data: dict) -> RawEvent:
    return RawEvent(
        event_id=f"evt-{source}-{len(json.dumps(data))}-{id(data)}",
        tenant_id=TENANT,
        source=source,
        event_type=EventType.NODE_CREATED,
        timestamp=datetime.now(UTC),
        raw_data=data,
    )


def _user(uid: str, name: str, mfa: bool, enabled: bool = True) -> RawEvent:
    return _raw(
        "entra_id",
        {
            "object_type": "user",
            "record": {"id": uid, "displayName": name, "accountEnabled": enabled, "has_mfa": mfa},
        },
    )


def _ingest(session, raws: list[RawEvent]) -> None:
    normalized = [ne for r in raws for ne in Normalizer().normalize(r)]
    for ne in normalized:  # nœuds d'abord, comme un scan complet
        if ne.node:
            _write_node(session, ne.node)
    for ne in normalized:
        if ne.edge:
            _write_edge(session, ne.edge)


@pytest.fixture
def graph(session):
    """Entra : diana (sans MFA, Global Admin direct), bob (sans MFA, admin via groupe),
    alice (MFA, Global Admin), eve (sans MFA, Global Reader seulement), frank (sans MFA,
    Global Admin mais compte DÉSACTIVÉ). Kubernetes : dev@acme (cluster-admin, MFA inconnu).
    MinIO : bucket PII ouvert par une policy que détient carol (sans MFA, non admin)."""
    raws = [
        _user("u-diana", "diana", mfa=False),
        _user("u-bob", "bob", mfa=False),
        _user("u-alice", "alice", mfa=True),
        _user("u-eve", "eve", mfa=False),
        _user("u-frank", "frank", mfa=False, enabled=False),
        _user("u-carol", "carol", mfa=False),
        _raw(
            "entra_id",
            {
                "object_type": "group",
                "record": {"id": "g-admins", "displayName": "Admins", "isAssignableToRole": True},
                "member_user_ids": ["u-bob"],
            },
        ),
        _raw(
            "entra_id",
            {
                "object_type": "directory_role",
                "record": {"id": "a1", "displayName": "Global Administrator", "roleTemplateId": GA},
                "members": [
                    {"id": "u-diana", "type": "user"},
                    {"id": "g-admins", "type": "group"},
                    {"id": "u-alice", "type": "user"},
                    {"id": "u-frank", "type": "user"},
                ],
            },
        ),
        _raw(
            "entra_id",
            {
                "object_type": "directory_role",
                "record": {"id": "a2", "displayName": "Global Reader", "roleTemplateId": GR},
                "members": [{"id": "u-eve", "type": "user"}],
            },
        ),
        _raw(
            "kubernetes",
            {
                "object_type": "rbac_binding",
                "binding_kind": "ClusterRoleBinding",
                "binding_name": "dev-admin",
                "namespace": None,
                "namespace_uid": None,
                "cluster_name": "acmecorp",
                "role_kind": "ClusterRole",
                "role_name": "cluster-admin",
                "role_rules": [{"api_groups": ["*"], "resources": ["*"], "verbs": ["*"]}],
                "subjects": [{"kind": "User", "name": "dev@acme", "namespace": None}],
            },
        ),
        _raw(
            "minio",
            {
                "bucket_name": "acmecorp-public",
                "is_public": True,
                "tags": {"contains_pii": "true"},
                "objects": [],
                "endpoint": "x",
            },
        ),
        _raw(
            "minio",
            {
                "object_type": "iam_user",
                "access_key": "svc-pipeline",
                "status": "enabled",
                "policies": [
                    {
                        "name": "public-read",
                        "granted_via": "direct",
                        "document": {
                            "Statement": [
                                {
                                    "Effect": "Allow",
                                    "Action": ["s3:GetObject"],
                                    "Resource": ["arn:aws:s3:::acmecorp-public/*"],
                                }
                            ]
                        },
                    }
                ],
                "known_buckets": ["acmecorp-public"],
            },
        ),
    ]
    # Kubernetes (DEC-052, RUNS_AS) : legacy-job tourne sous le compte « ci », admin du
    # cluster ; web tourne sous le même compte mais SANS jeton monté ; ci-admin accordé au
    # compte de service ci
    raws += [
        _raw(
            "kubernetes",
            {
                "object_type": "rbac_binding",
                "binding_kind": "ClusterRoleBinding",
                "binding_name": "ci-admin",
                "namespace": None,
                "namespace_uid": None,
                "cluster_name": "acmecorp",
                "role_kind": "ClusterRole",
                "role_name": "cluster-admin",
                "role_rules": [{"api_groups": ["*"], "resources": ["*"], "verbs": ["*"]}],
                "subjects": [{"kind": "ServiceAccount", "name": "ci", "namespace": "production"}],
            },
        ),
    ]
    for name, automount in (("legacy-job", None), ("web", False)):
        raws.append(
            _raw(
                "kubernetes",
                {
                    "object_type": "pod",
                    "uid": f"uid-{name}",
                    "name": name,
                    "namespace": "production",
                    "namespace_uid": "uid-ns-production",
                    "cluster_name": "acmecorp",
                    "node_name": None,
                    "privileged": name == "legacy-job",
                    "service_account": "ci",
                    "automount_token": automount,
                },
            )
        )
    _ingest(session, raws)
    # carol détient la même policy MinIO (cas d'un IAM cloud où un humain reçoit un rôle,
    # ex. P2.20) : branche « données personnelles » de la règle, sans rôle admin
    _write_edge(
        session,
        CuzEdge(
            tenant_id=TENANT,
            edge_type=EdgeType.HAS_ROLE,
            source_id="entra_id:u-carol",
            target_id="minio:iam-policy/public-read",
            confidence_score=0.9,
            freshness_score=0.9,
            sources=["test"],
        ),
    )
    return session


def test_privileged_identities_without_mfa_are_flagged(graph):
    findings = make_rule(IAM_PRIV_NO_MFA_001)(graph, TENANT)
    by_user = {f.affected_node_names[0]: f for f in findings}
    assert set(by_user) == {"diana", "bob", "carol"}
    assert all(f.severity == "CRITICAL" for f in findings)
    assert by_user["diana"].metadata["admin_roles"] == ["Global Administrator"]
    assert by_user["bob"].metadata["admin_roles"] == ["Global Administrator"]  # via le groupe
    assert by_user["carol"].metadata["admin_roles"] == []
    assert by_user["carol"].metadata["pii_resources"] == ["acmecorp-public"]
    assert "minio:acmecorp-public" in by_user["carol"].affected_nodes
    # jamais : alice (MFA), eve (rôle de lecture), frank (désactivé), dev@acme (MFA inconnu)


def test_one_finding_per_user_even_with_several_paths(graph):
    graph.run(  # diana reçoit aussi le rôle via le groupe : toujours un seul finding
        "MATCH (u {tenant_id: $t, id: 'entra_id:u-diana'}), (g {tenant_id: $t, id: 'entra_id:g-admins'}) "
        "MERGE (u)-[:CUZ_EDGE {tenant_id: $t, edge_type: 'MEMBER_OF', source_id: u.id, target_id: g.id}]->(g)",
        t=TENANT,
    )
    names = [f.affected_node_names[0] for f in make_rule(IAM_PRIV_NO_MFA_001)(graph, TENANT)]
    assert sorted(names) == ["bob", "carol", "diana"]


def test_minio_chain_still_feeds_oauth_lateral(graph):
    findings = make_rule(OAUTH_LATERAL_001)(graph, TENANT)
    assert [f.affected_node_names for f in findings] == [["svc-pipeline", "acmecorp-public"]]


def test_pod_running_as_admin_service_account_is_flagged(graph):
    findings = make_rule(K8S_POD_ADMIN_SA_001)(graph, TENANT)
    assert [f.affected_node_names[:2] for f in findings] == [["legacy-job", "production/ci"]]
    f = findings[0]
    assert f.metadata["admin_roles"] == ["cluster-admin @ cluster"]
    assert f.metadata["pod_privileged"] is True
    # « web » utilise le même compte mais sans jeton monté : jamais signalé
