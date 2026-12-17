# packages/connectors/crypto_scan/mapper.py
"""NodeType.CRYPTO_ASSET (nouveau, ajout pur à l'enum existant — packages/core/models/enums.py).
EdgeType.SECURES existait déjà dans l'énum (depuis P0) sans jamais avoir été utilisé jusqu'ici :
ce mapper l'exploite enfin, conformément au plan V3 (§2 : les types prévus mais inutilisés sont
exploités plutôt que recréés)."""

from datetime import UTC, datetime
from typing import Any

from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.node import CuzNode
from packages.core.scoring import compute_confidence, compute_freshness

_PROTOCOL_ORDER = ["SSLv2", "SSLv3", "TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3"]


def _extract_weakest_protocol(scan_result: dict[str, Any]) -> str:
    accepted = scan_result.get("accepted_protocols", []) or ["unknown"]
    return min(
        accepted,
        key=lambda p: _PROTOCOL_ORDER.index(p) if p in _PROTOCOL_ORDER else -1,
        default="unknown",
    )


def _tls_cert_expired(certificate: dict[str, Any], now: datetime) -> bool | None:
    """CIS-001 (DEC-044) : certificat effectivement SERVI par l'endpoint scanné (observé
    réseau), distinct de CERT-EXPIRED-001 qui porte sur le certificat DÉCLARÉ en IaC.
    Sans not_valid_after dans le résultat de scan : None (inconnu), jamais False deviné."""
    not_after = certificate.get("not_valid_after")
    if not not_after:
        return None
    not_after_dt = datetime.fromisoformat(str(not_after).replace("Z", "+00:00"))
    if not_after_dt.tzinfo is None:
        not_after_dt = not_after_dt.replace(tzinfo=UTC)
    return not_after_dt < now


class CryptoScanMapper:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id

    def map_crypto_asset(self, raw: dict[str, Any]) -> CuzNode:
        last_seen = datetime.now(UTC)
        scan = raw.get("scan_result", {}) or {}
        weakest_protocol = _extract_weakest_protocol(scan)
        weak_ciphers = [c for c in scan.get("accepted_ciphers", []) if "CBC" in c or "RC4" in c]
        return CuzNode(
            tenant_id=self.tenant_id,
            node_type=NodeType.CRYPTO_ASSET,
            name=f"tls-{raw['host']}:{raw['port']}",
            external_id=f"{raw['host']}:{raw['port']}",
            external_ids={"crypto_scan": f"{raw['host']}:{raw['port']}"},
            confidence_score=compute_confidence(["crypto_scan"]),
            freshness_score=compute_freshness(NodeType.CRYPTO_ASSET, last_seen),
            sources=["crypto_scan"],
            last_seen=last_seen,
            attributes={
                "algorithm_context": "TLS",
                "weakest_protocol": weakest_protocol,
                "weak_ciphers": weak_ciphers,
                "has_weak_cipher": len(weak_ciphers) > 0,
                "cert_key_size": scan.get("certificate", {}).get("key_size"),
                "cert_algorithm": scan.get("certificate", {}).get("signature_algorithm"),
                "cert_not_valid_after": scan.get("certificate", {}).get("not_valid_after"),
                "tls_cert_expired": _tls_cert_expired(scan.get("certificate", {}) or {}, last_seen),
            },
            tags={"source": "crypto_scan"},
        )

    def map_secures_edge(self, crypto_node: CuzNode, protected_node_id: str) -> CuzEdge:
        last_seen = datetime.now(UTC)
        return CuzEdge(
            tenant_id=self.tenant_id,
            edge_type=EdgeType.SECURES,
            source_id=crypto_node.id,
            target_id=protected_node_id,
            confidence_score=compute_confidence(["crypto_scan"]),
            freshness_score=compute_freshness(NodeType.CRYPTO_ASSET, last_seen),
            sources=["crypto_scan"],
        )
