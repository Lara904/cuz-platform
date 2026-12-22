# packages/ml/features/node_features.py
"""P3.2 : assemble le vecteur de features final d'un nœud : embedding textuel
(384) + bloc numérique universel (9, depuis DEC-037 -- ex-7) + 19 drapeaux de
sécurité explicites (P3.5, cf. security_flags.py) = 412 dimensions,
IDENTIQUES pour les 26 NodeType (cf. DEC-024 côté Project claude.ai, DEC-035
ici pour la version réellement committée dans ce dépôt).

Ce vecteur à 391 dims est une alternative à packages/ml/export/placeholder_features.py
(28 dims, P3.1) : les deux coexistent, packages/ml/export/pyg_export.py (P3.1,
déjà committé) continue d'utiliser le placeholder sans changement — faire
basculer l'export PyG vers ces features réelles est laissé à P3.3 (quand le
modèle DOMINANT consommera réellement ces embeddings), pas fait ici pour ne pas
dépasser le périmètre P3.2.
"""

import numpy as np

from packages.core.models.node import CuzNode
from packages.ml.features.numeric_features import (
    NUMERIC_FEATURE_NAMES,
    build_universal_numeric_features,
)
from packages.ml.features.security_flags import (
    SECURITY_FLAG_KEYS,
    build_security_flag_features,
)

TEXT_EMBEDDING_DIM = 384
FEATURE_DIM = (
    TEXT_EMBEDDING_DIM + len(NUMERIC_FEATURE_NAMES) + len(SECURITY_FLAG_KEYS)
)  # 384 + 9 + 19 = 412


class EmbeddingNotComputedError(ValueError):
    """Levée quand un nœud sans CuzNode.embedding est présenté à l'assemblage.
    Jamais remplacé en silence par un vecteur de zéros : un vecteur nul se
    comporterait comme un point appris valide pour DOMINANT (P3.3), ce qui
    fausserait silencieusement les scores d'anomalie.
    """


def assemble_feature_vector(node: CuzNode) -> np.ndarray:
    if node.embedding is None:
        raise EmbeddingNotComputedError(
            f"CuzNode {node.id} ({node.node_type}) n'a pas d'embedding : "
            "exécuter packages/ml/features/compute_node_features.py avant d'assembler les features."
        )
    if len(node.embedding) != TEXT_EMBEDDING_DIM:
        raise EmbeddingNotComputedError(
            f"CuzNode {node.id}: embedding de dimension {len(node.embedding)}, "
            f"attendu {TEXT_EMBEDDING_DIM} (modèle changé sans migration ?)."
        )
    numeric = build_universal_numeric_features(node)
    flags = build_security_flag_features(node.attributes)
    return np.concatenate(
        [
            np.asarray(node.embedding, dtype=np.float32),
            np.asarray(numeric, dtype=np.float32),
            np.asarray(flags, dtype=np.float32),
        ]
    )


def assemble_feature_matrix(nodes: list[CuzNode]) -> np.ndarray:
    """Matrice (len(nodes), FEATURE_DIM). Liste vide -> (0, FEATURE_DIM)."""
    if not nodes:
        return np.zeros((0, FEATURE_DIM), dtype=np.float32)
    return np.stack([assemble_feature_vector(n) for n in nodes])
