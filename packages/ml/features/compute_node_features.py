# packages/ml/features/compute_node_features.py
"""P3.2 : job batch qui calcule et écrit CuzNode.embedding pour tout un tenant.

Usage : python -m packages.ml.features.compute_node_features --tenant acmecorp

Réutilise fetch_nodes de packages.ml.export.pyg_export (P3.1, déjà testé)
plutôt que de dupliquer la logique de lecture Neo4j -- ce module ne lit jamais
Neo4j lui-même, seulement via cette fonction et via embedding_writer.py.
"""

import argparse
import logging

from neo4j import Session

from packages.core.models.node import CuzNode
from packages.graph.client import Neo4jClient
from packages.graph.embedding_writer import write_embeddings_batch
from packages.ml.export.pyg_export import fetch_nodes
from packages.ml.features.embedder import encode_texts
from packages.ml.features.text_card import build_node_text_card

logger = logging.getLogger(__name__)


def compute_and_write_embeddings(
    session: Session, tenant_id: str, nodes: list[CuzNode] | None = None
) -> dict[str, int]:
    """Calcule les embeddings texte de tous les nœuds du tenant et les écrit.
    `nodes` injectable pour les tests (évite une dépendance à un Neo4j réel).
    """
    if nodes is None:
        nodes = fetch_nodes(session, tenant_id)
    if not nodes:
        logger.warning("compute_and_write_embeddings(tenant=%s): aucun nœud trouvé", tenant_id)
        return {"total": 0, "written": 0, "missing": 0}

    texts = [build_node_text_card(n) for n in nodes]
    vectors = encode_texts(texts)
    embeddings_by_id = {node.id: vectors[i].tolist() for i, node in enumerate(nodes)}

    written, missing = write_embeddings_batch(session, tenant_id, embeddings_by_id)
    logger.info(
        "compute_and_write_embeddings(tenant=%s): %d nœud(s), %d écrit(s), %d manquant(s)",
        tenant_id,
        len(nodes),
        written,
        len(missing),
    )
    return {"total": len(nodes), "written": written, "missing": len(missing)}


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tenant", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    driver = Neo4jClient.get_driver()
    with driver.session() as session:
        stats = compute_and_write_embeddings(session, args.tenant)
    logger.info("Terminé : %s", stats)


if __name__ == "__main__":
    main()
