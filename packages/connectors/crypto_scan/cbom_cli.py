# packages/connectors/crypto_scan/cbom_cli.py
"""CLI d'export CBOM (P2.16) : lit les CRYPTO_ASSET du graphe et les bibliothèques crypto connues
parmi les dépendances Gitea (P1.4), construit le CBOM CycloneDX 1.6 (build_cbom) et l'écrit dans
docs/cbom-export.json.

Lecture Neo4j directe : autorisée ici (script autonome, pas un connecteur — cf.
packages/connectors/terraform/baseline.py et packages/connectors/vuln_scanner/correlate.py,
même pattern), interdite dans connector.py (RÈGLE 1, docs/connector-interface.md).

Bibliothèques crypto : allowlist explicite (CRYPTO_LIBRARY_NAMES ci-dessous), pas une heuristique
de nom — cf. docs/known-limits.md. Les dépendances Gitea sont aujourd'hui toutes mappées en
NodeType.VULNERABILITY (limite connue, cf. P2.17) ; ce script les identifie donc par
`'gitea' IN sources` + `package_name`, pas par node_type.

Usage : python -m packages.connectors.crypto_scan.cbom_cli --tenant acmecorp
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from packages.connectors.crypto_scan.cbom_export import build_cbom
from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode

OUTPUT = Path(__file__).resolve().parents[3] / "docs" / "cbom-export.json"

# Allowlist explicite (pas de détection sémantique) : à enrichir au cas par cas, cf.
# docs/known-limits.md. qs n'est pas une lib crypto — volontairement absente.
CRYPTO_LIBRARY_NAMES = {
    "cryptography",
    "pyjwt",
    "jsonwebtoken",
    "bcrypt",
    "openssl",
    "node-forge",
    "pyopenssl",
    "jose",
    "argon2",
}

CRYPTO_ASSETS_CYPHER = """
MATCH (n:CuzNode {tenant_id:$tenant_id, node_type:'CRYPTO_ASSET'})
RETURN n.id AS id, n.name AS name, n.attributes AS attrs, n.sources AS sources
"""

GITEA_DEPENDENCIES_CYPHER = """
MATCH (n:CuzNode {tenant_id:$tenant_id})
WHERE 'gitea' IN n.sources AND n.package_name IS NOT NULL
RETURN n.package_name AS package_name, n.attributes AS attrs
"""


def _parse_attrs(raw: str | None) -> dict[str, Any]:
    try:
        return json.loads(raw or "{}")  # type: ignore[no-any-return]
    except json.JSONDecodeError:
        return {}


def _crypto_asset_nodes(rows: list[dict[str, Any]], tenant_id: str) -> list[CuzNode]:
    nodes = []
    for r in rows:
        attrs = _parse_attrs(r["attrs"])
        nodes.append(
            CuzNode(
                id=r["id"],
                tenant_id=tenant_id,
                node_type=NodeType.CRYPTO_ASSET,
                name=r["name"],
                confidence_score=0.85,
                freshness_score=1.0,
                sources=list(r["sources"] or ["crypto_scan"]),
                attributes=attrs,
            )
        )
    return nodes


def _crypto_libs(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    libs = []
    for r in rows:
        name = r["package_name"]
        if name not in CRYPTO_LIBRARY_NAMES:
            continue
        attrs = _parse_attrs(r["attrs"])
        libs.append({"package_name": name, "version": attrs.get("version")})
    return libs


def main() -> int:
    from packages.graph.client import Neo4jClient

    load_dotenv()
    parser = argparse.ArgumentParser()
    parser.add_argument("--tenant", required=True)
    args = parser.parse_args()

    with Neo4jClient.get_driver().session() as session:
        asset_rows = session.run(CRYPTO_ASSETS_CYPHER, tenant_id=args.tenant).data()
        dep_rows = session.run(GITEA_DEPENDENCIES_CYPHER, tenant_id=args.tenant).data()

    crypto_assets = _crypto_asset_nodes(asset_rows, args.tenant)
    crypto_libs = _crypto_libs(dep_rows)
    cbom = build_cbom(args.tenant, crypto_assets, crypto_libs)

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_text(json.dumps(cbom, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(cbom, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
