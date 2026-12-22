# packages/graph/embedding_writer.py
"""P3.2 : écriture batch de CuzNode.embedding dans Neo4j.

Écart assumé par rapport à la convention « GraphWriter reste le seul à écrire
dans Neo4j » (cf. docstring de packages/detection/freshness_decay.py, P1.14) :
freshness_decay.py republie sur cuz.normalized.{tenant} parce que
freshness_score est filtré par des règles Cypher (CIS-004) et doit donc
repasser par GraphWriter._native_attrs/promotion pour rester cohérent avec la
détection. CuzNode.embedding n'est lu par AUCUNE règle de détection (seulement
par l'assemblage de features Python, packages/ml/features/node_features.py) :
le router par Kafka n'apporterait aucune garantie supplémentaire, seulement le
coût de faire transiter d'assez gros vecteurs (384 floats/nœud) pour rien. Ce
module écrit donc directement, mais avec un garde-fou qu'aucun autre writer de
ce dépôt n'a besoin d'avoir : MATCH seul, jamais MERGE — un embedding ne crée
jamais de nœud. À reconsidérer si une future règle de détection venait un jour
à dépendre de l'embedding (cf. DEC-035).
"""

import logging
from typing import Any

from neo4j import Session

logger = logging.getLogger(__name__)

WRITE_EMBEDDINGS_CYPHER = """
UNWIND $rows AS row
MATCH (n:CuzNode {tenant_id: $tenant_id, id: row.id})
SET n.embedding = row.embedding,
    n.embedding_card_hash = coalesce(row.card_hash, n.embedding_card_hash)
RETURN row.id AS id
"""


def write_embeddings_batch(
    session: Session,
    tenant_id: str,
    embeddings_by_id: dict[str, list[float]],
    *,
    card_hashes: dict[str, str] | None = None,
) -> tuple[int, list[str]]:
    """Écrit `embedding` sur les nœuds existants du tenant. Retourne
    (nombre écrit, ids non trouvés dans Neo4j -- ex. nœud supprimé entre temps).
    Jamais d'exception sur un id manquant : c'est un état normal (course entre
    le fetch de compute_node_features.py et une suppression concurrente), pas
    une erreur de ce module.
    """
    if not embeddings_by_id:
        return 0, []

    rows: list[dict[str, Any]] = [
        {
            "id": node_id,
            "embedding": vector,
            # P3.5 : hash de la carte texte source, pour ne réencoder que les nœuds modifiés
            "card_hash": (card_hashes or {}).get(node_id),
        }
        for node_id, vector in embeddings_by_id.items()
    ]
    result = session.run(WRITE_EMBEDDINGS_CYPHER, tenant_id=tenant_id, rows=rows)
    written_ids = {record["id"] for record in result}
    missing = [node_id for node_id in embeddings_by_id if node_id not in written_ids]
    if missing:
        logger.warning(
            "write_embeddings_batch(tenant=%s): %d id(s) non trouvé(s) en Neo4j (sur %d) -- "
            "nœud supprimé entre le fetch et cette écriture ?",
            tenant_id,
            len(missing),
            len(embeddings_by_id),
        )
    return len(written_ids), missing
