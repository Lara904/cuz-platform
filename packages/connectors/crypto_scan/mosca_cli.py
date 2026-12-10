# packages/connectors/crypto_scan/mosca_cli.py
"""CLI de priorisation Mosca (P2.16) : lit les nœuds STORAGE du graphe réel et affiche leur
ordre de priorité de migration post-quantique (packages.connectors.crypto_scan.mosca_priority).

Lecture Neo4j directe : autorisée ici (script autonome, pas un connecteur — cf. cbom_cli.py,
terraform/baseline.py, vuln_scanner/correlate.py pour le même principe), interdite dans
connector.py (RÈGLE 1, docs/connector-interface.md).

Usage : python -m packages.connectors.crypto_scan.mosca_cli --tenant acmecorp
        python -m packages.connectors.crypto_scan.mosca_cli --tenant acmecorp --migration-years 2 --threat-horizon-years 10
"""

import argparse
import json
import sys
from datetime import UTC, datetime
from typing import Any

from dotenv import load_dotenv

from packages.connectors.crypto_scan.mosca_priority import prioritize_storage_nodes
from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode

STORAGE_NODES_CYPHER = """
MATCH (n:CuzNode {tenant_id:$tenant_id, node_type:'STORAGE'})
WHERE n.retention_years IS NOT NULL
RETURN n.id AS id, n.name AS name, n.retention_years AS retention_years, n.attributes AS attrs
"""


def _storage_nodes(rows: list[dict[str, Any]], tenant_id: str) -> list[CuzNode]:
    nodes = []
    for r in rows:
        try:
            attrs = json.loads(r["attrs"] or "{}")
        except json.JSONDecodeError:
            attrs = {}
        attrs["retention_years"] = r["retention_years"]  # propriété native prioritaire sur le JSON
        nodes.append(
            CuzNode(
                id=r["id"],
                tenant_id=tenant_id,
                node_type=NodeType.STORAGE,
                name=r["name"],
                confidence_score=0.85,
                freshness_score=1.0,
                sources=["minio"],
                last_seen=datetime.now(UTC),
                attributes=attrs,
            )
        )
    return nodes


def main() -> int:
    from packages.graph.client import Neo4jClient

    load_dotenv()
    parser = argparse.ArgumentParser()
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--migration-years", type=float, default=2.0)
    parser.add_argument("--threat-horizon-years", type=float, default=10.0)
    args = parser.parse_args()

    with Neo4jClient.get_driver().session() as session:
        rows = session.run(STORAGE_NODES_CYPHER, tenant_id=args.tenant).data()

    if not rows:
        print(
            "Aucun nœud STORAGE avec retention_years trouvé. "
            "Avez-vous tagué le bucket (retention_years) ET relancé un scan MinIO ? "
            "cf. docs/known-limits.md."
        )
        return 1

    nodes = _storage_nodes(rows, args.tenant)
    ranked = prioritize_storage_nodes(
        nodes, migration_years=args.migration_years, threat_horizon_years=args.threat_horizon_years
    )

    print(
        f"{'rang':<5}{'bucket':<25}{'retention':<11}{'migration':<11}{'horizon':<9}{'marge':<8}{'à risque'}"
    )
    for i, a in enumerate(ranked, start=1):
        print(
            f"{i:<5}{a.node_name:<25}{a.retention_years:<11}{a.migration_years:<11}"
            f"{a.threat_horizon_years:<9}{a.years_of_margin:<8}{a.is_at_risk}"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
