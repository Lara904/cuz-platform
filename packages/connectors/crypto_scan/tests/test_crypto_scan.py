# packages/connectors/crypto_scan/tests/test_crypto_scan.py
from datetime import UTC, datetime

import pytest

from packages.connectors.crypto_scan.cbom_export import build_cbom
from packages.connectors.crypto_scan.connector import CryptoScanConnector
from packages.connectors.crypto_scan.mapper import CryptoScanMapper
from packages.connectors.crypto_scan.mosca_priority import (
    mosca_inequality,
    prioritize_storage_nodes,
)
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.events import EventType, RawEvent
from packages.core.models.node import CuzNode
from packages.ingestion.normalizer import Normalizer

TENANT = "acmecorp"
FIXTURES = "tests/fixtures/acmecorp_crypto_endpoints.json"


def _connector() -> CryptoScanConnector:
    return CryptoScanConnector(TENANT, fixtures_path=FIXTURES)


# ---------------------------------------------------------------------------
# Connecteur
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_test_connection_ok_and_ko(tmp_path):
    assert await _connector().test_connection() is True
    ko = CryptoScanConnector(TENANT, fixtures_path=str(tmp_path / "absent.json"))
    assert await ko.test_connection() is False


@pytest.mark.asyncio
async def test_pull_full_replays_fixture_scan_results():
    events = await _connector().pull_full()
    assert len(events) == 2
    legacy = next(e for e in events if e.raw_data["host"] == "legacy.acmecorp.local")
    assert legacy.tenant_id == TENANT
    assert legacy.source == "crypto_scan"
    assert legacy.raw_data["protected_node_id"] == "terraform:aws_acm_certificate.expired_cert"
    assert "TLS_RSA_WITH_AES_128_CBC_SHA" in legacy.raw_data["scan_result"]["accepted_ciphers"]


@pytest.mark.asyncio
async def test_pull_full_is_idempotent():
    first = await _connector().pull_full()
    second = await _connector().pull_full()
    assert len(first) == len(second)
    assert {e.raw_data["host"] for e in first} == {e.raw_data["host"] for e in second}


# ---------------------------------------------------------------------------
# Mapper
# ---------------------------------------------------------------------------


def test_mapper_detects_weak_cbc_cipher():
    """AcmeCorp : un endpoint HTTP délibérément laissé en TLS 1.2 avec cipher CBC faible
    (Plan V3 §P2.16, scénario de test)."""
    mapper = CryptoScanMapper(TENANT)
    raw = {
        "host": "legacy.acmecorp.local",
        "port": 443,
        "protected_node_id": "terraform:aws_acm_certificate.expired_cert",
        "scan_result": {
            "accepted_protocols": ["TLSv1.2"],
            "accepted_ciphers": ["TLS_RSA_WITH_AES_128_CBC_SHA"],
            "certificate": {"key_size": 2048, "signature_algorithm": "sha256WithRSAEncryption"},
        },
    }
    node = mapper.map_crypto_asset(raw)
    assert node.node_type == NodeType.CRYPTO_ASSET
    assert node.attributes["has_weak_cipher"] is True
    assert node.attributes["weakest_protocol"] == "TLSv1.2"


def test_mapper_no_weak_cipher_on_strong_endpoint():
    mapper = CryptoScanMapper(TENANT)
    raw = {
        "host": "backend.acmecorp.local",
        "port": 443,
        "scan_result": {
            "accepted_protocols": ["TLSv1.2", "TLSv1.3"],
            "accepted_ciphers": ["TLS_AES_256_GCM_SHA384"],
            "certificate": {"key_size": 4096, "signature_algorithm": "sha384WithRSAEncryption"},
        },
    }
    node = mapper.map_crypto_asset(raw)
    assert node.attributes["has_weak_cipher"] is False
    assert node.attributes["weakest_protocol"] == "TLSv1.2"


def test_mapper_secures_edge():
    mapper = CryptoScanMapper(TENANT)
    crypto_node = CuzNode(
        tenant_id=TENANT,
        node_type=NodeType.CRYPTO_ASSET,
        name="tls-x",
        external_id="x:443",
        confidence_score=0.9,
        freshness_score=0.9,
        sources=["crypto_scan"],
        last_seen=datetime.now(UTC),
    )
    edge = mapper.map_secures_edge(crypto_node, protected_node_id="n1")
    assert edge.edge_type == EdgeType.SECURES
    assert edge.source_id == crypto_node.id
    assert edge.target_id == "n1"


# ---------------------------------------------------------------------------
# Normalizer — node + arête SECURES posés depuis le même RawEvent
# ---------------------------------------------------------------------------


def test_normalizer_produces_crypto_node_and_secures_edge():
    raw = RawEvent(
        event_id="e1",
        tenant_id=TENANT,
        source="crypto_scan",
        event_type=EventType.NODE_CREATED,
        timestamp=datetime.now(UTC),
        raw_data={
            "object_type": "crypto_asset",
            "host": "legacy.acmecorp.local",
            "port": 443,
            "protected_node_id": "terraform:aws_acm_certificate.expired_cert",
            "protected_node_name": "legacy.acmecorp.local",
            "scan_result": {
                "accepted_protocols": ["TLSv1.2"],
                "accepted_ciphers": ["TLS_RSA_WITH_AES_128_CBC_SHA"],
                "certificate": {"key_size": 2048, "signature_algorithm": "sha256WithRSAEncryption"},
            },
        },
    )
    results = Normalizer().normalize(raw)
    assert len(results) == 2
    node_event = next(r for r in results if r.node is not None)
    edge_event = next(r for r in results if r.edge is not None)
    assert node_event.node.id == "crypto_scan:legacy.acmecorp.local:443"
    assert node_event.node.attributes["has_weak_cipher"] is True
    assert edge_event.edge.edge_type == EdgeType.SECURES
    assert edge_event.edge.source_id == node_event.node.id
    assert edge_event.edge.target_id == "terraform:aws_acm_certificate.expired_cert"


# ---------------------------------------------------------------------------
# Inégalité de Mosca
# ---------------------------------------------------------------------------


def test_mosca_inequality_flags_bucket_at_risk():
    """AcmeCorp : bucket MinIO avec retention_years:10, migration estimée 2 ans, horizon de
    menace fixé à 10 ans (paramètre explicite, pas codé en dur silencieusement) -> exposition
    12 ans > 10 ans -> à risque."""
    assessment = mosca_inequality(
        retention_years=10, migration_years=2.0, threat_horizon_years=10.0
    )
    assert assessment.is_at_risk is True
    assert assessment.years_of_margin == -2.0


def test_prioritize_storage_nodes_orders_by_urgency():
    bucket_high_retention = CuzNode(
        tenant_id=TENANT,
        node_type=NodeType.STORAGE,
        name="acmecorp-archive",
        external_id="archive",
        confidence_score=0.9,
        freshness_score=0.9,
        sources=["minio"],
        last_seen=datetime.now(UTC),
        attributes={"retention_years": 10},
    )
    bucket_low_retention = CuzNode(
        tenant_id=TENANT,
        node_type=NodeType.STORAGE,
        name="acmecorp-logs",
        external_id="logs",
        confidence_score=0.9,
        freshness_score=0.9,
        sources=["minio"],
        last_seen=datetime.now(UTC),
        attributes={"retention_years": 1},
    )
    ranked = prioritize_storage_nodes([bucket_low_retention, bucket_high_retention])
    assert ranked[0].node_name == "acmecorp-archive"  # le plus urgent en premier


# ---------------------------------------------------------------------------
# Export CBOM
# ---------------------------------------------------------------------------


def test_build_cbom_is_valid_cyclonedx_1_6_structure():
    crypto_node = CuzNode(
        tenant_id=TENANT,
        node_type=NodeType.CRYPTO_ASSET,
        name="tls-legacy",
        external_id="legacy:443",
        confidence_score=0.9,
        freshness_score=0.9,
        sources=["crypto_scan"],
        last_seen=datetime.now(UTC),
        attributes={
            "weakest_protocol": "TLSv1.2",
            "weak_ciphers": ["TLS_RSA_WITH_AES_128_CBC_SHA"],
        },
    )
    cbom = build_cbom(
        TENANT,
        [crypto_node],
        gitea_crypto_libs=[{"package_name": "cryptography", "version": "42.0.0"}],
    )
    assert cbom["bomFormat"] == "CycloneDX"
    assert cbom["specVersion"] == "1.6"
    assert len(cbom["components"]) == 2


# ── DEC-044 : CIS-001 (certificat servi par l'endpoint) ──────────────────────


def _crypto_raw(certificate: dict) -> dict:
    return {
        "host": "h.acmecorp.local",
        "port": 443,
        "protected_node_id": "x",
        "scan_result": {"accepted_protocols": ["TLSv1.3"], "certificate": certificate},
    }


def test_served_expired_certificate_is_flagged():
    node = CryptoScanMapper(TENANT).map_crypto_asset(
        _crypto_raw({"not_valid_after": "2026-01-01T00:00:00Z"})
    )
    assert node.attributes["tls_cert_expired"] is True


def test_served_valid_certificate_is_not_flagged():
    node = CryptoScanMapper(TENANT).map_crypto_asset(
        _crypto_raw({"not_valid_after": "2099-01-01T00:00:00Z"})
    )
    assert node.attributes["tls_cert_expired"] is False


def test_unknown_expiry_is_none_never_false():
    node = CryptoScanMapper(TENANT).map_crypto_asset(_crypto_raw({"key_size": 2048}))
    assert node.attributes["tls_cert_expired"] is None


@pytest.mark.asyncio
async def test_acmecorp_fixture_legacy_endpoint_serves_the_expired_cert():
    """Fixture : legacy.acmecorp.local sert le certificat déclaré
    terraform:aws_acm_certificate.expired_cert (not_after 2026-01-01 dans le tfstate)."""
    events = await _connector().pull_full()
    mapper = CryptoScanMapper(TENANT)
    by_host = {e.raw_data["host"]: mapper.map_crypto_asset(e.raw_data) for e in events}
    assert by_host["legacy.acmecorp.local"].attributes["tls_cert_expired"] is True
    assert by_host["backend.acmecorp.local"].attributes["tls_cert_expired"] is None
