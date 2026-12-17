# packages/ml/features/text_card.py
"""P3.2 : construit la « carte texte » d'un CuzNode, la représentation
structurée qui sera encodée par le modèle d'embeddings (embedder.py).

Écart assumé par rapport à la lettre du plan de dev (P3.2 parle d'un « encodage
one-hot du type + attributs numériques » par NodeType, cf. DEC-024 dans le
Project claude.ai pour la même décision prise dans le sandbox jetable, jamais
commise dans ce dépôt avant ce travail) : plutôt que de maintenir un schéma de
colonnes one-hot différent par type (26 NodeType, attributs hétérogènes), le
type et les attributs catégoriels pertinents sont injectés dans le texte
décrivant le nœud, puis encodés par sentence-transformers (embedder.py).
Bénéfices : une seule fonction de feature-building pour les 26 NodeType, pas 26
schémas de colonnes à maintenir en parallèle de enums.py ; l'ajout d'un 27e
NodeType (ou d'une nouvelle clé native promue) n'exige aucune ré-ingénierie de
la dimensionnalité des features existantes.

Le texte reste strictement dérivé de données déjà vérifiées par le pipeline
d'ingestion (jamais de champ fabriqué pour un attribut absent).
"""

from typing import Any

from packages.core.models.node import CuzNode
from packages.graph.writer import NATIVE_PROMOTED_KEYS

# Clé exclue même si présente dans attributes : la criticité DICT (D/I/C/T) est
# traitée à part (phrase dédiée ci-dessous), pas listée comme un attribut plat
# parmi d'autres.
_EXCLUDED_ATTRIBUTE_KEYS = {"criticality"}

_MAX_ATTRIBUTE_VALUE_LEN = 80  # une valeur plus longue est tronquée, jamais supprimée en silence

_DICT_AXES = ("D", "I", "C", "T")


def _format_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    text = str(value)
    if len(text) > _MAX_ATTRIBUTE_VALUE_LEN:
        return text[: _MAX_ATTRIBUTE_VALUE_LEN - 3] + "..."
    return text


def build_node_text_card(node: CuzNode) -> str:
    """Construit la description texte d'un nœud, déterministe (même nœud ->
    même texte -> même embedding). Les attributs pertinents sont triés par clé
    pour cette raison : l'ordre d'itération d'un dict Python n'est pas une
    garantie sur laquelle s'appuyer pour la stabilité d'un embedding.

    Seuls les attributs listés dans NATIVE_PROMOTED_KEYS (packages/graph/writer.py)
    sont inclus, en excluant `criticality` (traitée à part) : ce sont déjà les
    attributs jugés pertinents pour le filtrage des règles de détection, il est
    cohérent de les réutiliser ici plutôt que de maintenir une seconde liste qui
    diverge de la première au fil des connecteurs.
    """
    parts = [f"Type: {node.node_type.value}.", f"Nom: {node.name}."]

    if node.sources:
        parts.append(f"Sources: {', '.join(sorted(node.sources))}.")

    criticality = node.attributes.get("criticality")
    if isinstance(criticality, dict):
        axes = ", ".join(
            f"{axis}={criticality[axis]}"
            for axis in _DICT_AXES
            if criticality.get(axis) is not None
        )
        if axes:
            parts.append(f"Criticité DICT: {axes}.")

    relevant_keys = sorted(
        k
        for k in node.attributes
        if k in NATIVE_PROMOTED_KEYS
        and k not in _EXCLUDED_ATTRIBUTE_KEYS
        and node.attributes[k] is not None
    )
    for key in relevant_keys:
        parts.append(f"{key}: {_format_value(node.attributes[key])}.")

    if node.tags:
        tag_str = ", ".join(f"{k}={v}" for k, v in sorted(node.tags.items()))
        parts.append(f"Tags: {tag_str}.")

    return " ".join(parts)
