# packages/ml/export/pyg_export.py
"""P3.1 : conversion du graphe (CuzNode/CuzEdge, réel + synthétique) en
HeteroData PyTorch Geometric, puis en graphe homogène prêt pour un futur
entraînement (P3.3, hors périmètre ici).

Lecture Neo4j (fetch_nodes/fetch_edges) et construction PyG (build_hetero_data,
to_homogeneous_for_dominant) sont délibérément séparées : les fonctions de
construction sont pures (aucun I/O), testables sans Neo4j -- seules
fetch_nodes/fetch_edges touchent Neo4j.

PÉRIMÈTRE : contrairement au Guide 3A (Model SI Cyber, P3.1, jamais commité --
cf. rapport final), ce module n'suppose PAS que CuzNode porte déjà un embedding
(P3.2, pas encore implémenté dans ce dépôt) : les features sont le vecteur
placeholder de packages.ml.export.placeholder_features, pas un assemblage
391-dim avec embedding texte."""

from __future__ import annotations

import json
import logging
import time
from collections import defaultdict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Literal, cast

import numpy as np
import torch
from neo4j import Session
from torch_geometric.data import Data, HeteroData

from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.node import CuzNode
from packages.ml.export.placeholder_features import FEATURE_DIM, assemble_feature_matrix
from packages.ml.features import node_features as real_node_features
from packages.ml.synthetic.generate_synthetic_graph import (
    DEFAULT_SYNTHETIC_TENANT_ID,
    generate_synthetic_graph,
)

logger = logging.getLogger(__name__)

FETCH_NODES_CYPHER = """
MATCH (n:CuzNode {tenant_id: $tenant_id})
RETURN n.id AS id, n.node_type AS node_type, n.name AS name,
       n.external_id AS external_id, n.confidence_score AS confidence_score,
       n.freshness_score AS freshness_score, n.sources AS sources,
       n.created_at AS created_at, n.updated_at AS updated_at, n.last_seen AS last_seen,
       n.attributes AS attributes, n.tags AS tags
"""

FETCH_EDGES_CYPHER = """
MATCH (a:CuzNode {tenant_id: $tenant_id})-[r:CUZ_EDGE]->(b:CuzNode {tenant_id: $tenant_id})
RETURN r.id AS id, r.edge_type AS edge_type, r.source_id AS source_id, r.target_id AS target_id,
       r.confidence_score AS confidence_score, r.freshness_score AS freshness_score,
       r.sources AS sources, r.created_at AS created_at, r.last_seen AS last_seen
"""


def _parse_iso_datetime(value: Any) -> datetime | None:
    """CuzNode/CuzEdge exigent un datetime (pas une chaîne) pour created_at/last_seen.

    ÉCART CONSTATÉ (P3.3, run réel sur tenant acmecorp, 2026-12-17) : l'hypothèse
    d'origine de ce module ("Neo4j les restitue en ISO 8601") est fausse pour au
    moins une partie des nœuds réels -- Neo4j restitue certaines propriétés
    created_at/updated_at/last_seen comme un type temporel natif (neo4j.time.DateTime),
    pas une chaîne, ce qui faisait planter fromisoformat() avec
    `TypeError: argument must be str`. Cause racine non élucidée (tous les chemins
    d'écriture connus -- packages/graph/writer.py -- utilisent bien .isoformat(), donc
    une chaîne ; un chemin d'écriture ou une migration plus ancienne a dû stocker une
    vraie valeur temporelle Cypher à un moment donné). Plutôt que de deviner ce chemin,
    cette fonction accepte maintenant les deux représentations possibles et échoue
    explicitement (jamais silencieusement) sur un troisième type inattendu."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value
    if isinstance(value, str):
        return datetime.fromisoformat(value)
    to_native = getattr(value, "to_native", None)
    if callable(to_native):
        native = to_native()
        if isinstance(native, datetime):
            return native
        # neo4j.time.Date : pas de composante horaire, mais created_at/last_seen
        # exigent un datetime -- minuit UTC plutôt qu'une perte de la valeur.
        return datetime(native.year, native.month, native.day, tzinfo=UTC)
    raise TypeError(
        "created_at/updated_at/last_seen Neo4j : type inattendu "
        f"{type(value)!r} (ni chaîne ISO 8601, ni type temporel natif Neo4j "
        "convertible via to_native())."
    )


def _load_json_dict(value: str | None) -> dict[str, Any]:
    """attributes/tags sont stockés en JSON (packages/graph/writer.py:
    json.dumps(node.attributes)) -- jamais un dict natif Neo4j (pas de maps
    imbriquées en propriété)."""
    if not value:
        return {}
    return cast(dict[str, Any], json.loads(value))


def fetch_nodes(session: Session, tenant_id: str) -> list[CuzNode]:
    """Nœuds réels du tenant. Ne lève jamais pour un nœud sans attribut
    optionnel -- seuls les champs obligatoires de CuzNode (confidence_score,
    freshness_score, etc.) peuvent faire échouer la validation Pydantic, ce qui
    serait une vraie anomalie de données, jamais masquée ici."""
    rows = session.run(FETCH_NODES_CYPHER, tenant_id=tenant_id).data()
    nodes = []
    for row in rows:
        nodes.append(
            CuzNode(
                id=row["id"],
                tenant_id=tenant_id,
                node_type=NodeType(row["node_type"]),
                name=row["name"],
                external_id=row.get("external_id"),
                confidence_score=row["confidence_score"],
                freshness_score=row["freshness_score"],
                sources=row.get("sources") or [],
                created_at=_parse_iso_datetime(row.get("created_at")) or datetime.now(),
                updated_at=_parse_iso_datetime(row.get("updated_at")) or datetime.now(),
                last_seen=_parse_iso_datetime(row.get("last_seen")) or datetime.now(),
                attributes=_load_json_dict(row.get("attributes")),
                tags=_load_json_dict(row.get("tags")),
            )
        )
    return nodes


def fetch_edges(session: Session, tenant_id: str) -> list[CuzEdge]:
    """Arêtes réelles depuis Neo4j. Pour le graphe synthétique, les CuzEdge sont
    déjà en mémoire (packages/ml/synthetic/generate_synthetic_graph.py) :
    jamais lues ici."""
    rows = session.run(FETCH_EDGES_CYPHER, tenant_id=tenant_id).data()
    edges = []
    for row in rows:
        edges.append(
            CuzEdge(
                id=row["id"],
                tenant_id=tenant_id,
                edge_type=EdgeType(row["edge_type"]),
                source_id=row["source_id"],
                target_id=row["target_id"],
                confidence_score=row["confidence_score"],
                freshness_score=row["freshness_score"],
                sources=row.get("sources") or [],
            )
        )
    return edges


@dataclass
class HeteroExportResult:
    data: HeteroData
    # id du CuzNode d'origine, dans le MÊME ORDRE que la dimension 0 de data[node_type].x
    # -- nécessaire pour réattribuer un futur score/embedding GNN (P3.5/P3.6, hors
    # périmètre ici) au bon nœud Neo4j après une éventuelle inférence.
    node_ids_by_type: dict[str, list[str]]
    skipped_edges_missing_endpoint: int


FeatureFn = Callable[[list[CuzNode]], np.ndarray]
FeatureSet = Literal["placeholder", "real"]


def build_hetero_data(
    nodes: list[CuzNode],
    edges: list[CuzEdge],
    *,
    feature_fn: FeatureFn = assemble_feature_matrix,
) -> HeteroExportResult:
    """Fonction pure : aucune I/O. Groupe les nœuds par NodeType (une matrice
    de features par type), puis les arêtes par triplet (type source, EdgeType,
    type cible) comme l'exige HeteroData."""
    nodes_by_type: dict[str, list[CuzNode]] = defaultdict(list)
    for node in nodes:
        nodes_by_type[node.node_type.value].append(node)

    id_to_local: dict[str, tuple[str, int]] = {}
    data = HeteroData()
    node_ids_by_type: dict[str, list[str]] = {}
    for node_type, type_nodes in nodes_by_type.items():
        for local_idx, node in enumerate(type_nodes):
            id_to_local[node.id] = (node_type, local_idx)
        feature_matrix = feature_fn(type_nodes)
        data[node_type].x = torch.from_numpy(feature_matrix).float()
        node_ids_by_type[node_type] = [n.id for n in type_nodes]

    edges_by_triplet: dict[tuple[str, str, str], list[tuple[int, int]]] = defaultdict(list)
    skipped = 0
    for edge in edges:
        if edge.source_id not in id_to_local or edge.target_id not in id_to_local:
            # Arête pointant vers un nœud absent du jeu de nœuds fourni (quarantaine,
            # arête non résolue, etc.) : ignorée, jamais une KeyError qui ferait
            # échouer tout l'export pour un seul maillon incomplet.
            skipped += 1
            continue
        src_type, src_idx = id_to_local[edge.source_id]
        dst_type, dst_idx = id_to_local[edge.target_id]
        key = (src_type, edge.edge_type.value, dst_type)
        edges_by_triplet[key].append((src_idx, dst_idx))

    for (src_type, edge_type, dst_type), pairs in edges_by_triplet.items():
        edge_index = torch.tensor(pairs, dtype=torch.long).t().contiguous()
        data[src_type, edge_type, dst_type].edge_index = edge_index

    if skipped:
        logger.warning("build_hetero_data: %d arête(s) ignorée(s) (nœud absent)", skipped)

    return HeteroExportResult(
        data=data, node_ids_by_type=node_ids_by_type, skipped_edges_missing_endpoint=skipped
    )


def to_homogeneous_for_dominant(hetero: HeteroData, feature_dim: int = FEATURE_DIM) -> Data:
    """Convertit en graphe homogène (torch_geometric.data.Data), utile à un
    futur modèle d'anomalie (P3.3, hors périmètre ici) qui ne consomme pas
    HeteroData directement. Fonctionne SANS padding arbitraire car tous les
    node_type partagent la même dimension de features (FEATURE_DIM, cf.
    placeholder_features.py) -- c'est précisément ce que cette dimension
    commune permet."""
    if len(hetero.node_types) == 0:
        # HeteroData.to_homogeneous() lève une KeyError sur un graphe totalement vide
        # (aucun node_type défini, donc aucun 'num_nodes' à collecter) -- cas réel
        # (tenant sans aucun nœud), pas une limite digne d'un crash.
        return Data(x=torch.empty(0, feature_dim), edge_index=torch.empty(2, 0, dtype=torch.long))
    return hetero.to_homogeneous()


def validate_no_nan(data: Data) -> bool:
    """True si data.x ne contient aucun NaN (critère de sortie explicite de P3.1)."""
    if data.x is None or data.x.numel() == 0:
        return True
    return not bool(torch.isnan(data.x).any())


@dataclass
class TenantExportResult:
    hetero: HeteroExportResult
    homogeneous: Data
    real_node_count: int
    synthetic_node_count: int
    elapsed_seconds: float


def export_tenant_graph(
    session: Session,
    tenant_id: str,
    *,
    synthetic_n_nodes: int = 6000,
    synthetic_seed: int = 42,
    synthetic_tenant_id: str = DEFAULT_SYNTHETIC_TENANT_ID,
    features: FeatureSet = "placeholder",
    encode: Callable[[list[str]], np.ndarray] | None = None,
) -> TenantExportResult:
    """Pipeline P3.1 complet : lit le graphe réel du tenant, génère (en mémoire
    uniquement -- jamais écrit dans Neo4j, cf. generate_synthetic_graph.py) un
    graphe synthétique, fusionne les deux EN MÉMOIRE, puis exporte en
    HeteroData et en graphe homogène. Mesure le temps total.

    `features` (P3.5) :
    - "placeholder" (défaut, comportement P3.1-P3.3 inchangé) : 28 dims, type +
      confiance + fraîcheur ;
    - "real" : vecteur P3.2 de 393 dims (embedding de la carte texte, qui
      contient les attributs de sécurité promus, + bloc numérique). Embeddings
      relus depuis le cache Neo4j, réencodés seulement si la carte a changé
      (cf. packages/ml/features/real_features.py). Les nœuds synthétiques,
      s'il y en a, sont encodés en mémoire et jamais écrits.
    """
    start = time.monotonic()

    real_nodes = fetch_nodes(session, tenant_id)
    real_edges = fetch_edges(session, tenant_id)

    synthetic = (
        generate_synthetic_graph(
            n_nodes=synthetic_n_nodes, seed=synthetic_seed, tenant_id=synthetic_tenant_id
        )
        if synthetic_n_nodes > 0
        else None
    )
    synthetic_nodes = synthetic.nodes if synthetic else []
    synthetic_edges = synthetic.edges if synthetic else []

    feature_fn: FeatureFn = assemble_feature_matrix
    feature_dim = FEATURE_DIM
    if features == "real":
        from packages.ml.features.real_features import attach_embeddings, refresh_tenant_embeddings

        refresh_tenant_embeddings(session, tenant_id, real_nodes, encode=encode)
        if synthetic_nodes:
            attach_embeddings(synthetic_nodes, {}, encode=encode)  # mémoire seule
        feature_fn = real_node_features.assemble_feature_matrix
        feature_dim = real_node_features.FEATURE_DIM

    merged_nodes = real_nodes + synthetic_nodes
    merged_edges = real_edges + synthetic_edges

    hetero = build_hetero_data(merged_nodes, merged_edges, feature_fn=feature_fn)
    homogeneous = to_homogeneous_for_dominant(hetero.data, feature_dim)

    elapsed = time.monotonic() - start

    return TenantExportResult(
        hetero=hetero,
        homogeneous=homogeneous,
        real_node_count=len(real_nodes),
        synthetic_node_count=len(synthetic_nodes),
        elapsed_seconds=elapsed,
    )
