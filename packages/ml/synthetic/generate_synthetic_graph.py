# packages/ml/synthetic/generate_synthetic_graph.py
"""Génération d'un graphe synthétique (P3.1, prérequis volumétrique >5000 nœuds).

RÈGLE DE SÉCURITÉ (candidat DEC, cf. rapport final) : ce graphe est généré
EXCLUSIVEMENT en mémoire Python, avec un tenant_id dédié qui ne doit jamais
collisionner avec un tenant réel. Il n'est jamais écrit dans Neo4j par ce
module -- la fusion avec le graphe réel (fetch_nodes/fetch_edges) n'a lieu
qu'en mémoire, dans packages.ml.export.pyg_export, pour l'export PyG (P3.1)
et un futur entraînement (P3.3, hors périmètre ici).

Utilise networkx.barabasi_albert_graph (attachement préférentiel) pour une
distribution de degré heavy-tailed, plus réaliste qu'un graphe aléatoire
uniforme pour représenter un SI (quelques nœuds très connectés -- serveurs
centraux, IdP -- et une longue traîne de nœuds peu connectés)."""

from __future__ import annotations

import random
from dataclasses import dataclass

import networkx as nx

from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.node import CuzNode

# Jamais un tenant réel : la seule protection est le refus explicite ci-dessous
# (DEFAULT_SYNTHETIC_TENANT_ID lui-même n'est qu'une valeur par défaut, pas une
# garantie -- generate_synthetic_graph() refuse tout tenant_id="acmecorp").
DEFAULT_SYNTHETIC_TENANT_ID = "acmecorp-synthetic-bench"

# Nombre d'arêtes créées par nouveau nœud dans l'attachement préférentiel
# (networkx.barabasi_albert_graph) -- valeur arbitraire mais raisonnable pour
# un graphe SI synthétique de quelques milliers de nœuds (ratio arêtes/nœuds
# comparable à un graphe clairsemé réel, pas un graphe dense).
DEFAULT_EDGES_PER_NEW_NODE = 3

# Tenants réels connus de ce dépôt (fixtures AcmeCorp) : jamais acceptés comme
# tenant_id d'un graphe synthétique. Liste non exhaustive par nature (un futur
# second client ne peut pas être prédit ici) -- une défense en profondeur, pas
# une garantie absolue ; voir le rapport final pour la limite assumée.
_REAL_TENANT_IDS_FORBIDDEN = {"acmecorp"}


@dataclass
class SyntheticGraph:
    nodes: list[CuzNode]
    edges: list[CuzEdge]


def generate_synthetic_graph(
    n_nodes: int,
    seed: int = 42,
    tenant_id: str = DEFAULT_SYNTHETIC_TENANT_ID,
    edges_per_new_node: int = DEFAULT_EDGES_PER_NEW_NODE,
) -> SyntheticGraph:
    """Génère un graphe synthétique de `n_nodes` nœuds, exclusivement en mémoire.

    Lève ValueError si `tenant_id` est un tenant réel connu -- jamais une
    génération silencieuse sur un tenant de production (cf. docstring module)."""
    if tenant_id in _REAL_TENANT_IDS_FORBIDDEN:
        raise ValueError(
            f"generate_synthetic_graph: tenant_id={tenant_id!r} est un tenant réel connu "
            "-- un graphe synthétique ne doit jamais partager son tenant_id avec un tenant "
            "réel (il polluerait son graphe et ses dashboards)."
        )
    if n_nodes < 1:
        raise ValueError(f"generate_synthetic_graph: n_nodes doit être >= 1, reçu {n_nodes}")

    rng = random.Random(seed)
    node_types = list(NodeType)

    # barabasi_albert_graph exige m < n ; pour un tout petit graphe (tests), on
    # réduit m en conséquence plutôt que de lever une erreur sur un cas de test légitime.
    m = min(edges_per_new_node, max(1, n_nodes - 1))
    nx_graph = nx.barabasi_albert_graph(n_nodes, m, seed=seed)

    nodes: list[CuzNode] = []
    index_to_node: dict[int, CuzNode] = {}
    for idx in nx_graph.nodes:
        node_type = node_types[rng.randrange(len(node_types))]
        node = CuzNode(
            # BUG CORRIGÉ (trouvé en écrivant test_reproducible_at_identical_seed) :
            # CuzNode.id a pour défaut uuid.uuid4() (aléatoire, jamais piloté par la
            # seed) -- sans id explicite ici, deux appels avec la même seed produisaient
            # des nœuds/arêtes identiques en structure mais des id différents à chaque
            # exécution, cassant la reproductibilité promise par la docstring et faisant
            # échouer silencieusement toute comparaison basée sur les id (dont le test
            # lui-même). id dérivé déterministement de (tenant_id, idx) : stable à seed
            # égale, jamais de collision inter-tenant (tenant_id dans la chaîne source).
            id=f"synthetic-{tenant_id}-{idx:05d}",
            tenant_id=tenant_id,
            node_type=node_type,
            name=f"SYNTHETIC-{node_type.value}-{idx:05d}",
            external_id=f"synthetic-{idx:05d}",
            confidence_score=1.0,
            freshness_score=1.0,
            sources=["synthetic"],
        )
        nodes.append(node)
        index_to_node[idx] = node

    edges: list[CuzEdge] = []
    for edge_idx, (src_idx, dst_idx) in enumerate(nx_graph.edges):
        src_node = index_to_node[src_idx]
        dst_node = index_to_node[dst_idx]
        edges.append(
            CuzEdge(
                # Même correction que CuzNode.id ci-dessus : id déterministe, pas le
                # uuid4() aléatoire par défaut.
                id=f"synthetic-edge-{tenant_id}-{edge_idx:06d}",
                tenant_id=tenant_id,
                # Type générique : le plan de dev ne spécifie pas de règle d'affinité de
                # type pour les arêtes synthétiques, et networkx.barabasi_albert_graph ne
                # biaise pas par type lors du choix des connexions -- DEPENDS_ON (type
                # générique du schéma, cf. enums.py) est donc utilisé uniformément, plutôt
                # que de deviner une distribution de types sans source. Documenté comme
                # simplification assumée dans le rapport final.
                edge_type=EdgeType.DEPENDS_ON,
                source_id=src_node.id,
                target_id=dst_node.id,
                confidence_score=1.0,
                freshness_score=1.0,
                sources=["synthetic"],
            )
        )

    return SyntheticGraph(nodes=nodes, edges=edges)
