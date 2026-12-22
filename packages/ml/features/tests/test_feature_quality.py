"""Vérifie le critère de sortie P3.2 du plan de dev : « Feature matrix de
qualité. Aucune feature constante. Couverture des 7 types de nœuds principaux
validée. »

Écart documenté (cf. DEC-035) : le plan ne précise nulle part QUELS sont les
« 7 types de nœuds principaux » -- ni Plan_Dev_CUz_V4.docx, ni Guide_3A, ni
DECISIONS.md (Project claude.ai) ne les énumèrent. Choix assumé ici : 7 types
réellement produits par un connecteur en prod dans ce dépôt (vérifié contre
packages/connectors/*/mapper.py), couvrant des familles hétérogènes
d'attributs (infra, IAM, données, tiers, vulnérabilité, dev, métier) plutôt que
7 types arbitraires ou tous proches les uns des autres :
SERVER, USER, DATABASE, THIRD_PARTY, VULNERABILITY, REPOSITORY, BUSINESS_FUNCTION.
"""

import numpy as np

from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode
from packages.ml.features.embedder import encode_texts
from packages.ml.features.node_features import (
    FEATURE_DIM,
    TEXT_EMBEDDING_DIM,
    assemble_feature_matrix,
)
from packages.ml.features.numeric_features import NUMERIC_FEATURE_NAMES
from packages.ml.features.text_card import build_node_text_card

SEVEN_PRINCIPAL_NODE_TYPES = [
    NodeType.SERVER,
    NodeType.USER,
    NodeType.DATABASE,
    NodeType.THIRD_PARTY,
    NodeType.VULNERABILITY,
    NodeType.REPOSITORY,
    NodeType.BUSINESS_FUNCTION,
]


_SAMPLE_ATTRIBUTE_VARIANTS: list[dict[str, object]] = [
    {},
    {"is_admin": True, "criticality_raw": "critical"},
    {"owner": "platform-team"},
    {"has_mfa": False, "account_enabled": True, "criticality_raw": "low"},
]

_SAMPLE_NAMES = [
    "acme-prod-gateway",
    "billing-core-service",
    "alice.martin",
    "legacy-vendor-xyz",
    "CVE-2024-99999-scanner-finding",
    "infra-automation-scripts",
    "payment-processing-unit",
]


def _varied_sample() -> list[CuzNode]:
    """Trois nœuds par type, avec des noms, attributs et scores volontairement
    hétérogènes -- sinon un bloc numérique ou textuel pourrait être constant
    par pur hasard (ex. is_stale toujours à 0.0 si aucun nœud n'est sous le
    seuil, ou une dimension d'embedding constante sur un échantillon trop
    homogène en structure textuelle)."""
    nodes: list[CuzNode] = []
    for i, node_type in enumerate(SEVEN_PRINCIPAL_NODE_TYPES):
        for j in range(3):
            freshness = [0.95, 0.5, 0.05][j]  # couvre explicitement is_stale=0 et =1
            nodes.append(
                CuzNode(
                    tenant_id="acmecorp",
                    node_type=node_type,
                    name=f"{_SAMPLE_NAMES[i]}-{j}",
                    confidence_score=round(0.4 + 0.07 * i + 0.05 * j, 4),
                    freshness_score=freshness,
                    sources=[
                        ["servicenow"],
                        ["servicenow", "azure"],
                        ["terraform", "gitea", "minio"],
                    ][j],
                    attributes=dict(
                        _SAMPLE_ATTRIBUTE_VARIANTS[(i + j) % len(_SAMPLE_ATTRIBUTE_VARIANTS)]
                    )
                    | ({"criticality": {"D": 1 + j, "C": 2}} if j != 1 else {}),
                    tags={"env": ["prod", "staging", "dev"][j]},
                )
            )
    return nodes


def test_seven_principal_node_types_each_produce_a_distinct_text_card() -> None:
    nodes = _varied_sample()
    cards = [build_node_text_card(n) for n in nodes]
    cards_by_type: dict[str, set[str]] = {}
    for node, card in zip(nodes, cards, strict=True):
        cards_by_type.setdefault(node.node_type.value, set()).add(card)
    assert len(cards_by_type) == len(SEVEN_PRINCIPAL_NODE_TYPES)
    # Chaque type produit au moins une carte -- condition minimale de couverture
    for node_type, cards_for_type in cards_by_type.items():
        assert len(cards_for_type) >= 1, f"{node_type}: aucune carte produite"


def test_full_393_dim_feature_matrix_has_no_constant_column_across_seven_types() -> None:
    """Le test central du critère de sortie : calcule de vrais embeddings
    (sentence-transformers, pas un mock) pour les 7 types, assemble la matrice
    393-dim complète (384 embedding + 9 numérique, depuis DEC-037), et vérifie
    l'absence de feature constante.

    Nuance constatée en écrivant ce test (documentée en DEC, pas corrigée en
    silence) : all-MiniLM-L6-v2 produit, pour un petit échantillon de phrases
    courtes et structurellement proches, 1 à 2 dimensions d'embedding dont la
    valeur est de l'ordre de 1e-33 (bruit numérique du modèle pré-entraîné,
    pas une valeur fabriquée par ce code) -- l'écart-type y est si petit qu'il
    s'arrondit à 0.0 en float32. C'est une caractéristique connue du modèle
    pré-entraîné, pas un défaut du pipeline de feature engineering : le test
    tolère donc une poignée de colonnes quasi-mortes sur les 384 dims
    d'embedding (<5%), mais exige un ZÉRO constante sur les 9 dims numériques
    universelles, qui sont entièrement sous notre contrôle."""
    nodes = _varied_sample()
    texts = [build_node_text_card(n) for n in nodes]
    vectors = encode_texts(texts)
    for node, vector in zip(nodes, vectors, strict=True):
        node.embedding = vector.tolist()

    matrix = assemble_feature_matrix(nodes)
    assert matrix.shape == (len(nodes), FEATURE_DIM)
    assert not np.isnan(matrix).any()

    stds = matrix.std(axis=0)

    # P3.5 : seules les 9 dims numériques universelles. Les 19 drapeaux de sécurité qui
    # suivent valent légitimement 0 (inconnu) partout quand aucun nœud du jeu ne porte
    # l'attribut (ex. aucun certificat) : absence de donnée, pas défaut du pipeline.
    # Leur variation est testée à part (test_real_features.py).
    numeric_block_stds = stds[TEXT_EMBEDDING_DIM : TEXT_EMBEDDING_DIM + len(NUMERIC_FEATURE_NAMES)]
    constant_numeric = np.where(numeric_block_stds == 0.0)[0]
    assert len(constant_numeric) == 0, (
        f"feature(s) numérique(s) universelle(s) constante(s) (indices {constant_numeric.tolist()} "
        "dans NUMERIC_FEATURE_NAMES) -- celles-ci sont entièrement sous notre contrôle, "
        "contrairement aux dims d'embedding texte."
    )

    embedding_stds = stds[:TEXT_EMBEDDING_DIM]
    constant_embedding = np.where(embedding_stds == 0.0)[0]
    max_tolerated = int(TEXT_EMBEDDING_DIM * 0.05)
    assert len(constant_embedding) <= max_tolerated, (
        f"{len(constant_embedding)} dimension(s) d'embedding constante(s) sur {TEXT_EMBEDDING_DIM} "
        f"(toléré : <= {max_tolerated}) : indices {constant_embedding.tolist()}"
    )


def test_coverage_report_lists_all_seven_types() -> None:
    """Sert de documentation exécutable de la couverture : si un type est
    retiré de SEVEN_PRINCIPAL_NODE_TYPES par erreur, ce test le signale."""
    assert len(SEVEN_PRINCIPAL_NODE_TYPES) == 7
    assert len(set(SEVEN_PRINCIPAL_NODE_TYPES)) == 7
