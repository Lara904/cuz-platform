# packages/ml/export/placeholder_features.py
"""Vecteur de features PLACEHOLDER pour l'export P3.1.

ATTENTION PÉRIMÈTRE : le feature engineering complet par NodeType (attributs
numériques pertinents par type, normalisation z-score, imputation, concaténation
avec l'embedding texte CuzNode.embedding) est le périmètre de P3.2, PAS de P3.1
-- CuzNode n'a d'ailleurs aujourd'hui aucun champ `embedding` dans ce dépôt
(vérifié : packages/core/models/node.py). Ce module fournit seulement un
vecteur minimal, suffisant pour que `build_hetero_data`/`to_homogeneous()`
produisent un HeteroData PyG valide (dimensions correctes, aucun NaN) -- le
critère de sortie réel de P3.1 -- sans anticiper P3.2.

Vecteur par nœud, dimension FEATURE_DIM, identique pour les 26 NodeType (donc
pas de padding nécessaire pour HeteroData.to_homogeneous(), même principe que
la dimension commune prévue par le guide pour P3.2, appliqué ici à un vecteur
volontairement plus simple) :
  - one-hot du NodeType (len(NodeType) dims, ordre de déclaration de l'enum)
  - confidence_score, freshness_score (2 dims, toujours renseignés et dans
    [0, 1] par construction Pydantic -- CuzNode les déclare `Field(ge=0, le=1)`
    sans défaut, donc jamais None/NaN)
"""

from __future__ import annotations

import numpy as np

from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode

NODE_TYPE_ORDER: list[NodeType] = list(NodeType)
_NODE_TYPE_INDEX: dict[NodeType, int] = {nt: i for i, nt in enumerate(NODE_TYPE_ORDER)}

# len(NodeType) one-hot dims + 2 dims numériques (confidence_score, freshness_score).
FEATURE_DIM = len(NODE_TYPE_ORDER) + 2


def assemble_feature_matrix(nodes: list[CuzNode]) -> np.ndarray:
    """Fonction pure. Retourne un tableau (len(nodes), FEATURE_DIM) float32,
    jamais de NaN (confidence_score/freshness_score sont des champs Pydantic
    obligatoires validés dans [0, 1])."""
    matrix = np.zeros((len(nodes), FEATURE_DIM), dtype=np.float32)
    for row, node in enumerate(nodes):
        matrix[row, _NODE_TYPE_INDEX[node.node_type]] = 1.0
        matrix[row, -2] = node.confidence_score
        matrix[row, -1] = node.freshness_score
    return matrix
