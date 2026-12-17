# packages/detection/tests/test_cis_coverage.py
"""DEC-044 : garde-fou contre le trou constaté en P3.3 (12 règles CIS écrites en P1.8 contre
des propriétés qu'aucun connecteur ne produisait -- elles ne pouvaient jamais matcher, sans
aucune erreur visible, Neo4j se contentant d'un WARNING 01N42).

1. Toute propriété lue par une règle CIS doit être promue en natif par le GraphWriter (sinon
   Cypher ne la voit pas), sauf exception documentée.
2. Pour chaque règle, un vrai mapper de connecteur, alimenté par un enregistrement source
   réaliste, produit bien la propriété/valeur que la clause WHERE attend, après promotion."""

import re
from unittest.mock import MagicMock

import pytest

from packages.connectors.crypto_scan.mapper import CryptoScanMapper
from packages.connectors.entra_id.mapper import EntraIDMapper
from packages.connectors.kubernetes.mapper import KubernetesMapper
from packages.connectors.terraform.mapper import TerraformMapper
from packages.detection.rules import cis
from packages.graph.writer import NATIVE_PROMOTED_KEYS, GraphWriter

TENANT = "acmecorp"

# Propriétés top-level de CuzNode (écrites directement par UPSERT_NODE_CYPHER).
TOP_LEVEL = {"tenant_id", "node_type", "id", "name", "freshness_score", "confidence_score"}

# Seule exception assumée : aucun signal honnête de signature d'image n'est disponible (la
# notion de "signée" n'a de sens que relativement à une clé/identité de confiance, qu'aucune
# politique CUz ne définit aujourd'hui). La règle reste écrite, elle ne matchera pas.
KNOWN_UNPRODUCED = {"image_signed"}

SPECS = [getattr(cis, name) for name in dir(cis) if re.fullmatch(r"CIS_\d{3}", name)]


def _properties_read(cypher: str) -> set[str]:
    where = cypher.split("WHERE", 1)[1].split("RETURN", 1)[0] if "WHERE" in cypher else ""
    return set(re.findall(r"\b[a-z]\.(\w+)", where))


def test_all_twelve_cis_rules_are_inspected():
    assert len(SPECS) == 12


@pytest.mark.parametrize("spec", SPECS, ids=lambda s: s.rule_id)
def test_every_property_read_by_a_cis_rule_is_promoted_natively(spec):
    missing = _properties_read(spec.cypher) - TOP_LEVEL - set(NATIVE_PROMOTED_KEYS)
    assert missing <= KNOWN_UNPRODUCED, f"{spec.rule_id} lit {missing}, jamais promu(s)"


def test_image_signed_is_still_deliberately_unproduced():
    """Si un jour un connecteur produit image_signed, retirer l'exception ci-dessus."""
    assert "image_signed" not in NATIVE_PROMOTED_KEYS


def _native(node) -> dict:
    writer = object.__new__(GraphWriter)
    writer.producer = MagicMock()
    return writer._native_attrs(node.attributes, node.tags)


def _tf(resource_type: str, attributes: dict):
    return TerraformMapper(TENANT).map_resource(
        {"type": resource_type, "name": "r", "attributes": attributes}
    )


def test_cis_001_served_expired_certificate():
    node = CryptoScanMapper(TENANT).map_crypto_asset(
        {
            "host": "legacy.acmecorp.local",
            "port": 443,
            "scan_result": {"certificate": {"not_valid_after": "2026-01-01T00:00:00Z"}},
        }
    )
    assert _native(node)["tls_cert_expired"] is True


def test_cis_002_critical_port_open_to_the_world():
    native = _native(
        _tf(
            "aws_security_group_rule",
            {"from_port": 22, "to_port": 22, "protocol": "tcp", "cidr_blocks": ["0.0.0.0/0"]},
        )
    )
    assert native["critical_port_exposed"] is True and native["is_public"] is True


def test_cis_006_service_principal_with_never_expiring_secret():
    node = EntraIDMapper(TENANT).map_service_principal(
        {
            "id": "sp",
            "displayName": "svc",
            "passwordCredentials": [{"keyId": "k", "endDateTime": "9999-12-31T23:59:59Z"}],
        }
    )
    assert node.node_type.value == "SERVICE_ACCOUNT"
    assert _native(node)["permanent_credential"] is True


def test_cis_007_database_without_backup():
    node = _tf("aws_db_instance", {"identifier": "db", "backup_retention_period": 0})
    assert node.node_type.value == "DATABASE"
    assert _native(node)["backup_configured"] is False


def test_cis_008_and_cis_012_public_api_without_auth_nor_rate_limit():
    node = KubernetesMapper(TENANT).map_ingress(
        {
            "uid": "u",
            "name": "frontend",
            "namespace": "production",
            "cluster_name": "acmecorp",
            "auth_annotations": [],
            "rate_limit_annotations": [],
            "traefik_middlewares": [],
        }
    )
    native = _native(node)
    assert node.node_type.value == "API"
    assert native["auth_required"] is False
    assert native["is_public"] is True and native["rate_limited"] is False


def test_unknown_ingress_capability_is_not_promoted_so_rules_do_not_match():
    """None (middleware illisible) : jamais promu, donc ni CIS-008 ni CIS-012 ne matchent."""
    node = KubernetesMapper(TENANT).map_ingress(
        {
            "uid": "u",
            "name": "frontend",
            "namespace": "production",
            "cluster_name": "acmecorp",
            "traefik_middlewares": [{"ref": "production-x", "kinds": None}],
        }
    )
    native = _native(node)
    assert "auth_required" not in native and "rate_limited" not in native


def test_cis_010_plaintext_secret_in_pod_env_and_in_tfstate():
    pod = KubernetesMapper(TENANT).map_pod(
        {
            "uid": "p",
            "name": "app",
            "namespace": "production",
            "cluster_name": "acmecorp",
            "plaintext_secret_env_keys": ["app:DB_PASSWORD"],
        }
    )
    db = _tf("aws_db_instance", {"identifier": "db", "password": "x"})
    assert _native(pod)["plaintext_secret"] is True
    assert _native(db)["plaintext_secret"] is True


def test_cis_005_group_membership_edge_is_produced():
    mapper = EntraIDMapper(TENANT)
    group = mapper.map_group({"id": "g", "displayName": "Admins"})
    edge = mapper.map_member_of_edge("u", "g")
    assert group.node_type.value == "GROUP"
    assert edge.edge_type.value == "MEMBER_OF"
    assert (edge.source_id, edge.target_id) == ("entra_id:u", "entra_id:g")


def test_secret_values_never_reach_native_properties():
    db = _tf("aws_db_instance", {"identifier": "db", "password": "S3cr3t"})
    assert "S3cr3t" not in repr(_native(db)) and "S3cr3t" not in repr(db.attributes)
