"""DEC-049 : accès IAM MinIO -> SERVICE_ACCOUNT -HAS_ROLE-> ROLE -ALLOWS-> STORAGE,
la chaîne exacte que lit OAUTH-LATERAL-001."""

import json
import os
import re
from types import SimpleNamespace

import pytest

from packages.connectors.minio_connector.connector import MinIOConnector, MinIOIAMScanError
from packages.connectors.minio_connector.iam import (
    bucket_access,
    is_admin_policy,
    parse_policy_document,
    split_policy_names,
)
from packages.connectors.minio_connector.mapper import MinIOMapper
from packages.core.models.enums import EdgeType, NodeType
from packages.detection.rules.iam import OAUTH_LATERAL_001
from packages.ingestion.normalizer import Normalizer

BUCKETS = ["acmecorp-data", "acmecorp-logs", "acmecorp-public", "acmecorp-archive"]
PUBLIC_READ = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["s3:GetObject", "s3:ListBucket"],
            "Resource": ["arn:aws:s3:::acmecorp-public", "arn:aws:s3:::acmecorp-public/*"],
        }
    ],
}
# Policy intégrée MinIO « readwrite » (même document que le serveur renvoie)
READWRITE = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": ["s3:*"], "Resource": ["arn:aws:s3:::*"]}],
}


# ── évaluation des policies ─────────────────────────────────────────────────
def test_explicit_bucket_policy_opens_only_that_bucket():
    access = bucket_access(PUBLIC_READ, BUCKETS)
    assert set(access) == {"acmecorp-public"}
    assert access["acmecorp-public"].level == "read"
    assert access["acmecorp-public"].actions == {"s3:GetObject", "s3:ListBucket"}


def test_wildcards_are_matched_against_real_buckets():
    doc = {
        "Statement": [
            {"Effect": "Allow", "Action": "s3:Get*", "Resource": "arn:aws:s3:::acmecorp-*/*"}
        ]
    }
    assert set(bucket_access(doc, BUCKETS)) == set(BUCKETS)
    assert set(bucket_access(READWRITE, BUCKETS)) == set(BUCKETS)
    assert bucket_access(READWRITE, BUCKETS)["acmecorp-data"].level == "write"


def test_deny_removes_access_and_conditional_deny_does_not():
    doc = {
        "Statement": [
            {"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::*"},
            {"Effect": "Deny", "Action": "s3:*", "Resource": "arn:aws:s3:::acmecorp-public/*"},
            {
                "Effect": "Deny",
                "Action": "s3:*",
                "Resource": "arn:aws:s3:::acmecorp-data",
                "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
            },
        ]
    }
    access = bucket_access(doc, BUCKETS)
    assert "acmecorp-public" not in access  # Deny certain : retiré
    assert "acmecorp-data" in access  # Deny conditionnel : non évaluable, jamais supposé


def test_conditional_allow_is_kept_and_flagged():
    doc = {
        "Statement": {
            "Effect": "Allow",
            "Action": "s3:GetObject",
            "Resource": "arn:aws:s3:::acmecorp-logs/*",
            "Condition": {"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}},
        }
    }
    assert bucket_access(doc, BUCKETS)["acmecorp-logs"].conditional is True


def test_non_s3_actions_open_nothing():
    doc = {"Statement": [{"Effect": "Allow", "Action": "admin:ServerInfo", "Resource": "*"}]}
    assert bucket_access(doc, BUCKETS) == {}


def test_admin_detection_and_policy_envelope():
    assert is_admin_policy(READWRITE) and not is_admin_policy(PUBLIC_READ)
    wrapped = json.dumps({"PolicyName": "x", "Policy": PUBLIC_READ})  # format madmin v2
    assert parse_policy_document(wrapped) == PUBLIC_READ
    assert split_policy_names("readonly, acmecorp-public-read,") == [
        "readonly",
        "acmecorp-public-read",
    ]


# ── connecteur (client d'administration simulé, formats réels madmin v3) ────
class _FakeAdmin:
    def __init__(self, fail: bool = False):
        self.fail = fail

    def user_list(self):
        if self.fail:
            raise ConnectionError("403 AccessDenied")
        return json.dumps(
            {
                "svc-pipeline": {"policyName": "acmecorp-public-read", "status": "enabled"},
                "backup-bot": {"status": "enabled", "memberOf": ["ops"]},
            }
        )

    def group_list(self):
        return json.dumps(["ops"])

    def group_info(self, group):
        return json.dumps(
            {"name": group, "status": "enabled", "members": ["backup-bot"], "policy": "readwrite"}
        )

    def policy_info(self, name):
        return json.dumps({"acmecorp-public-read": PUBLIC_READ, "readwrite": READWRITE}[name])


def _connector(admin) -> MinIOConnector:
    conn = MinIOConnector("acmecorp", "localhost:9000", "k", "s", admin_client=admin)
    conn.client = SimpleNamespace(
        list_buckets=lambda: [SimpleNamespace(name=b, creation_date=None) for b in BUCKETS]
    )
    conn._is_bucket_public = lambda b: b == "acmecorp-public"  # type: ignore[method-assign]
    conn._get_bucket_tags = lambda b: {"contains_pii": "true"} if b == "acmecorp-public" else {}  # type: ignore[method-assign]
    conn._list_objects_with_tags = lambda b: []  # type: ignore[method-assign]
    return conn


@pytest.mark.asyncio
async def test_pull_full_emits_buckets_then_iam_users_with_direct_and_group_policies():
    events = await _connector(_FakeAdmin()).pull_full()
    kinds = [e.raw_data.get("object_type", "bucket") for e in events]
    assert kinds == ["bucket"] * 4 + ["iam_user"] * 2  # buckets d'abord
    iam = {e.raw_data["access_key"]: e.raw_data for e in events if "access_key" in e.raw_data}
    assert [(p["name"], p["granted_via"]) for p in iam["svc-pipeline"]["policies"]] == [
        ("acmecorp-public-read", "direct")
    ]
    assert [(p["name"], p["granted_via"]) for p in iam["backup-bot"]["policies"]] == [
        ("readwrite", "group:ops")
    ]


@pytest.mark.asyncio
async def test_iam_failure_fails_the_scan_instead_of_an_empty_inventory():
    with pytest.raises(MinIOIAMScanError, match="MINIO_SCAN_IAM"):
        await _connector(_FakeAdmin(fail=True)).pull_full()


@pytest.mark.asyncio
async def test_iam_scan_can_be_disabled_explicitly():
    conn = _connector(_FakeAdmin(fail=True))
    conn.scan_iam = False
    events = await conn.pull_full()
    assert all("access_key" not in e.raw_data for e in events)


# ── normalisation : la chaîne exacte de OAUTH-LATERAL-001 ──────────────────
@pytest.mark.asyncio
async def test_normalized_chain_matches_oauth_lateral_rule():
    events = await _connector(_FakeAdmin()).pull_full()
    normalizer = Normalizer()
    out = [ne for e in events for ne in normalizer.normalize(e)]
    nodes = {ne.node.id: ne.node for ne in out if ne.node}
    edges = [ne.edge for ne in out if ne.edge]

    bucket = nodes["minio:acmecorp-public"]
    assert bucket.attributes["contains_pii"] is True  # tag de BUCKET (AC.2) désormais lu
    svc = nodes["minio:iam-user/svc-pipeline"]
    role = nodes["minio:iam-policy/acmecorp-public-read"]
    assert svc.node_type == NodeType.SERVICE_ACCOUNT and role.node_type == NodeType.ROLE
    assert svc.attributes["account_enabled"] is True and not role.attributes["is_admin"]

    has_role = {(e.source_id, e.target_id) for e in edges if e.edge_type == EdgeType.HAS_ROLE}
    allows = {(e.source_id, e.target_id) for e in edges if e.edge_type == EdgeType.ALLOWS}
    assert (svc.id, role.id) in has_role
    assert allows & {(role.id, bucket.id)} == {(role.id, bucket.id)}
    # chaque arête vise des ids de nœuds réellement émis (sinon UPSERT_EDGE n'écrit rien)
    assert all(e.source_id in nodes and e.target_id in nodes for e in edges)
    # le rôle « readwrite » via groupe ouvre les 4 buckets, en écriture, et il est admin
    rw = [e for e in edges if e.edge_type == EdgeType.ALLOWS and e.source_id.endswith("/readwrite")]
    assert len(rw) == 4 and {e.attributes["access_level"] for e in rw} == {"write"}
    assert nodes["minio:iam-policy/readwrite"].attributes["is_admin"] is True

    # la règle lit exactement ces types/arêtes/propriétés
    cypher = OAUTH_LATERAL_001.cypher
    assert re.search(r"node_type: 'SERVICE_ACCOUNT'", cypher)
    assert "HAS_ROLE" in cypher and "ALLOWS" in cypher and "contains_pii = true" in cypher


def test_bucket_tag_or_object_tag_marks_pii():
    mapper = MinIOMapper("acmecorp")
    base = {"bucket_name": "b", "objects": [], "endpoint": "x"}
    assert mapper.map_bucket({**base, "tags": {"contains_pii": "true"}}).attributes["contains_pii"]
    assert not mapper.map_bucket({**base, "tags": {}}).attributes["contains_pii"]


# ── live (acme-minio + tests/fixtures/setup_minio_iam.py) ──────────────────
@pytest.mark.live_integration("minio")
@pytest.mark.asyncio
async def test_live_svc_pipeline_reaches_pii_bucket():
    conn = MinIOConnector(
        "acmecorp",
        os.getenv("MINIO_ENDPOINT", "localhost:9000"),
        os.getenv("MINIO_USER", "acmeadmin"),
        os.getenv("MINIO_PASSWORD", ""),
    )
    events = await conn.pull_full()
    svc = next(e for e in events if e.raw_data.get("access_key") == "svc-pipeline")
    normalizer = Normalizer()
    out = [ne for ne in normalizer.normalize(svc)]
    allows = {ne.edge.target_id for ne in out if ne.edge and ne.edge.edge_type == EdgeType.ALLOWS}
    assert "minio:acmecorp-public" in allows
