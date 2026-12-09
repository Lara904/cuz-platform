# packages/connectors/crypto_scan/cbom_export.py
"""Export CycloneDX 1.6 CBOM (Cryptographic Bill of Materials). Même famille de standard que le
futur SBOM (P2.17, hors périmètre de ce connecteur mais cohérent pour une réutilisation future
de la structure d'export)."""

import uuid
from datetime import UTC, datetime
from typing import Any

from packages.core.models.node import CuzNode


def build_cbom(
    tenant_id: str,
    crypto_assets: list[CuzNode],
    gitea_crypto_libs: list[dict[str, Any]],
) -> dict[str, Any]:
    components: list[dict[str, Any]] = []
    for asset in crypto_assets:
        components.append(
            {
                "type": "cryptographic-asset",
                "name": asset.name,
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {
                        "type": "tls",
                        "version": asset.attributes.get("weakest_protocol"),
                        "cipherSuites": asset.attributes.get("weak_ciphers", []),
                    },
                },
            }
        )
    for lib in gitea_crypto_libs:
        components.append(
            {
                "type": "library",
                "name": lib.get("package_name"),
                "version": lib.get("version"),
                "cryptoProperties": {"assetType": "algorithm"},
            }
        )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(UTC).isoformat(),
            "component": {"type": "application", "name": f"cuz-cbom-{tenant_id}"},
        },
        "components": components,
    }
