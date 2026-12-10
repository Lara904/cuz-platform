# packages/connectors/crypto_scan/connector.py
"""Connecteur d'inventaire cryptographique (P2.16) : TLS/suites de chiffrement exposées par les
endpoints, algorithmes et tailles de clés des certificats X.509.

RÈGLE 1 (docs/connector-interface.md) : un connecteur n'importe jamais `neo4j` et n'a aucun accès
direct au graphe. Contrairement au brouillon initial du guide Phase 2 (qui faisait lire
`KNOWN_ENDPOINTS_CYPHER` depuis le connecteur lui-même), ce connecteur ne découvre donc pas les
endpoints à scanner : il les reçoit en configuration (`endpoints`), exactement comme
VulnScannerConnector reçoit ses CVE via `fixtures_path` (packages/connectors/vuln_scanner/connector.py).
Chaque endpoint porte déjà le `protected_node_id` du nœud existant qu'il sécurise (ex: le
CERTIFICATE Terraform `terraform:aws_acm_certificate.expired_cert`) — cette association est un fait
de configuration (quel domaine sert quel actif), pas une lecture du graphe.

pull_full() scanne réellement (sslyze en sous-process) quand aucun `scan_result` n'est déjà fourni
dans l'entrée d'endpoint ; `fixtures_path` permet de rejouer un résultat déjà observé en local/CI,
sans dépendance réseau (cf. tests/fixtures/acmecorp_crypto_endpoints.json)."""

import asyncio
import json
import os
import subprocess
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

from packages.core.interfaces.connector import IConnector
from packages.core.models.events import EventType, RawEvent


class CryptoScanConnector(IConnector):
    def __init__(
        self,
        tenant_id: str,
        endpoints: list[dict[str, Any]] | None = None,
        fixtures_path: str | None = None,
    ):
        super().__init__(tenant_id, {"fixtures_path": fixtures_path})
        self._endpoints = endpoints
        self.fixtures_path = fixtures_path

    async def test_connection(self) -> bool:
        # Même contrat que VulnScannerConnector : True si la source configurée (fixture ou
        # catalogue d'endpoints en mémoire) est effectivement disponible.
        if self.fixtures_path:
            return os.path.exists(self.fixtures_path)
        return self._endpoints is not None

    def _known_endpoints(self) -> list[dict[str, Any]]:
        """Catalogue d'endpoints à scanner, jamais lu depuis Neo4j (RÈGLE 1) : fourni
        explicitement par l'appelant (en mémoire) ou rejoué depuis une fixture locale."""
        if self._endpoints is not None:
            return self._endpoints
        if self.fixtures_path:
            with open(self.fixtures_path, encoding="utf-8") as f:
                data = json.load(f)
            return data if isinstance(data, list) else data.get("endpoints", [])
        return []

    def _scan_tls(self, host: str, port: int) -> dict[str, Any]:
        """sslyze en sous-process (sortie JSON) : seul ce qui est réellement observable
        depuis le réseau est remonté (périmètre honnête, cf. docs/known-limits.md)."""
        try:
            raw = subprocess.run(
                ["sslyze", "--json_out=-", f"{host}:{port}"],
                capture_output=True,
                timeout=30,
                text=True,
                check=False,
            )
            return json.loads(raw.stdout) if raw.stdout else {"error": raw.stderr}
        except Exception as e:  # sslyze absent, timeout, hôte injoignable, etc.
            return {"error": str(e)}

    async def pull_full(self) -> list[RawEvent]:
        events: list[RawEvent] = []
        for ep in self._known_endpoints():
            host = ep["host"]
            port = ep.get("port", 443)
            # scan_result déjà fourni (fixture/test) -> rejoué tel quel, idempotence garantie ;
            # sinon scan réel via sslyze.
            scan_result = ep.get("scan_result") or self._scan_tls(host, port)
            events.append(
                RawEvent(
                    event_id=str(uuid.uuid4()),
                    tenant_id=self.tenant_id,
                    source="crypto_scan",
                    event_type=EventType.NODE_CREATED,
                    timestamp=datetime.now(UTC),
                    raw_data={
                        "object_type": "crypto_asset",
                        "host": host,
                        "port": port,
                        "protected_node_id": ep["protected_node_id"],
                        "protected_node_name": ep.get("protected_node_name", host),
                        "scan_result": scan_result,
                    },
                )
            )
        return events

    async def subscribe_events(self) -> AsyncIterator[RawEvent]:
        while True:
            for e in await self.pull_full():
                yield e
            await asyncio.sleep(86400)  # scan quotidien, aligné sur Gitea (P1.4)
