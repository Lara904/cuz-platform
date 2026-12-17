"""P3.2 bis (suite, cf. DEC-038) : pose une criticité DICT réelle (pas
inventée) sur les nœuds Kubernetes (CONTAINER/SERVER/CLUSTER), à partir de
signaux techniques déjà collectés par packages/connectors/kubernetes/mapper.py.

Pourquoi seulement ces 3 NodeType et seulement les axes I/C :
docs/dict-convention.md est explicite : « aucune valeur par défaut n'est
inventée » et traduire une note métier globale (criticality_raw) en DICT
« serait une invention » -- donc ce module ne touche JAMAIS criticality_raw
(cf. packages/ml/features/numeric_features.py pour son traitement, séparé).
En revanche, un pod Kubernetes porte déjà des faits techniques réels
(`privileged`, `run_as_root`, `is_public_exposed`, cf. mapper.py `map_pod`) qui
justifient directement un jugement de sécurité sur 2 axes précis :
  - I (Intégrité)     : un conteneur privileged/root a un impact d'intégrité
                        bien plus élevé en cas de compromission.
  - C (Confidentialité): un conteneur exposé publiquement a une surface
                        d'exposition de confidentialité plus grande.
D (Disponibilité) et T (Traçabilité) ne sont PAS posés : aucun signal réel ne
les justifie depuis ce connecteur -- les laisser absents plutôt que d'inventer
une valeur plate, exactement la règle que docs/dict-convention.md énonce.
SERVER et CLUSTER (nœud k8s / cluster / namespace) ne portent aucun de ces
3 attributs (cf. mapper.py `map_node`/`map_cluster`/`map_namespace`) : aucune
valeur n'est donc posée pour ces deux NodeType, pour la même raison.

Écart assumé par rapport à « GraphWriter reste le seul à écrire dans Neo4j »
(même déviation, et même justification, que packages/graph/embedding_writer.py,
P3.2) : la criticité DICT n'est lue par aucune règle de détection aujourd'hui,
seulement par packages/ml/features/numeric_features.py. Garde-fou identique :
MATCH seul, jamais MERGE -- ce module ne crée jamais de nœud, et ne fait que
compléter (jamais écraser) les attributs déjà présents sur un nœud existant.

Script one-shot associé : scripts/seed_k8s_criticality.py (idempotent --
relancer sur les mêmes nœuds reproduit le même résultat, cf. tests).
"""

import json
import logging
from typing import Any

from neo4j import Session

from packages.core.models.enums import NodeType

logger = logging.getLogger(__name__)

# NodeType réellement produits avec les attributs techniques attendus
# (cf. packages/connectors/kubernetes/mapper.py `map_pod`) -- seul CONTAINER
# (un pod) porte privileged/run_as_root/is_public_exposed aujourd'hui.
SEEDABLE_NODE_TYPES = (NodeType.CONTAINER,)

FETCH_SEEDABLE_CYPHER = """
MATCH (n:CuzNode {tenant_id: $tenant_id})
WHERE n.node_type IN $node_types
RETURN n.id AS id, n.node_type AS node_type, n.attributes AS attributes
"""

WRITE_CRITICALITY_CYPHER = """
UNWIND $rows AS row
MATCH (n:CuzNode {tenant_id: $tenant_id, id: row.id})
SET n.attributes = row.attributes_json,
    n.criticality_I = row.criticality_I,
    n.criticality_C = row.criticality_C
RETURN row.id AS id
"""


def _load_json_dict(value: str | None) -> dict[str, Any]:
    if not value:
        return {}
    result: dict[str, Any] = json.loads(value)
    return result


def compute_dict_criticality_from_k8s_signals(attributes: dict[str, Any]) -> dict[str, int]:
    """I et C seulement, jamais D ni T (cf. docstring du module -- aucun signal
    k8s réel ne les justifie). Valeurs 1-4, cohérentes avec docs/dict-convention.md
    (1=faible, 4=très forte)."""
    privileged_or_root = bool(attributes.get("privileged")) or bool(attributes.get("run_as_root"))
    publicly_exposed = bool(attributes.get("is_public_exposed"))
    return {
        "I": 4 if privileged_or_root else 2,
        "C": 3 if publicly_exposed else 1,
    }


def seed_k8s_criticality(session: Session, tenant_id: str) -> dict[str, int]:
    """Lit les nœuds CONTAINER du tenant, calcule I/C à partir de leurs
    attributs techniques réels, et écrit la criticité DICT résultante --
    fusionnée dans attributes existants, jamais en écrasant le reste.
    Idempotent : relancer sur un nœud déjà seedé reproduit la même valeur,
    tant que ses attributs techniques n'ont pas changé.
    """
    rows = session.run(
        FETCH_SEEDABLE_CYPHER,
        tenant_id=tenant_id,
        node_types=[t.value for t in SEEDABLE_NODE_TYPES],
    ).data()

    if not rows:
        logger.warning("seed_k8s_criticality(tenant=%s): aucun nœud éligible trouvé", tenant_id)
        return {"total": 0, "written": 0}

    write_rows: list[dict[str, Any]] = []
    for row in rows:
        attributes = _load_json_dict(row.get("attributes"))
        dict_axes = compute_dict_criticality_from_k8s_signals(attributes)
        attributes["criticality"] = {**attributes.get("criticality", {}), **dict_axes}
        write_rows.append(
            {
                "id": row["id"],
                "attributes_json": json.dumps(attributes),
                "criticality_I": dict_axes["I"],
                "criticality_C": dict_axes["C"],
            }
        )

    result = session.run(WRITE_CRITICALITY_CYPHER, tenant_id=tenant_id, rows=write_rows)
    written_ids = {record["id"] for record in result}
    logger.info(
        "seed_k8s_criticality(tenant=%s): %d nœud(s) éligible(s), %d écrit(s)",
        tenant_id,
        len(rows),
        len(written_ids),
    )
    return {"total": len(rows), "written": len(written_ids)}
