"""P3.5 : vrai vecteur de features (393 dims, P3.2) pour l'entraînement DOMINANT,
avec cache des embeddings dans Neo4j -- viable sur un SI de 100 000+ nœuds.

L'embedding texte d'un nœud n'est recalculé QUE si sa carte texte a changé :
chaque nœud porte `embedding` et `embedding_card_hash` (sha256 de la carte qui
a produit l'embedding). Au réentraînement, on reconstruit toutes les cartes
(quelques microsecondes chacune), on compare les hash, et on n'encode que les
nœuds nouveaux ou modifiés. Sur un SI stable, l'essentiel des embeddings est
relu tel quel.

Jamais de vecteur nul en remplacement d'un embedding manquant
(cf. node_features.EmbeddingNotComputedError) : tout nœud sans embedding à jour
est encodé avant l'assemblage.
"""

from __future__ import annotations

import hashlib
import logging
from collections.abc import Callable
from dataclasses import dataclass

import numpy as np
from neo4j import Session

from packages.core.models.node import CuzNode
from packages.graph.embedding_writer import write_embeddings_batch
from packages.ml.features.node_features import TEXT_EMBEDDING_DIM
from packages.ml.features.text_card import build_node_text_card

logger = logging.getLogger(__name__)

Encoder = Callable[[list[str]], np.ndarray]

FETCH_EMBEDDING_CACHE_CYPHER = """
MATCH (n:CuzNode {tenant_id: $tenant_id})
WHERE n.embedding IS NOT NULL
RETURN n.id AS id, n.embedding AS embedding, n.embedding_card_hash AS card_hash
"""


def card_hash(card: str) -> str:
    return hashlib.sha256(card.encode("utf-8")).hexdigest()[:32]


@dataclass(frozen=True)
class CachedEmbedding:
    embedding: list[float]
    card_hash: str | None


@dataclass
class EmbeddingRefresh:
    reused: int
    encoded: int
    # À réécrire dans Neo4j : id -> (embedding, hash de la carte)
    to_write: dict[str, tuple[list[float], str]]


def fetch_embedding_cache(session: Session, tenant_id: str) -> dict[str, CachedEmbedding]:
    rows = session.run(FETCH_EMBEDDING_CACHE_CYPHER, tenant_id=tenant_id).data()
    return {
        r["id"]: CachedEmbedding(list(r["embedding"]), r.get("card_hash"))
        for r in rows
        if r.get("embedding") is not None
    }


def attach_embeddings(
    nodes: list[CuzNode],
    cache: dict[str, CachedEmbedding],
    *,
    encode: Encoder | None = None,
) -> EmbeddingRefresh:
    """Pose `node.embedding` sur chaque nœud (en place) : réutilise le cache si
    la carte texte n'a pas changé, encode sinon (un seul appel batch)."""
    if encode is None:
        from packages.ml.features.embedder import encode_texts

        encode = encode_texts

    stale: list[tuple[CuzNode, str, str]] = []
    reused = 0
    for node in nodes:
        card = build_node_text_card(node)
        h = card_hash(card)
        cached = cache.get(node.id)
        if (
            cached is not None
            and cached.card_hash == h
            and len(cached.embedding) == TEXT_EMBEDDING_DIM
        ):
            node.embedding = cached.embedding
            reused += 1
        else:
            stale.append((node, card, h))

    to_write: dict[str, tuple[list[float], str]] = {}
    if stale:
        vectors = encode([card for _, card, _ in stale])
        if vectors.shape != (len(stale), TEXT_EMBEDDING_DIM):
            raise ValueError(
                f"encodeur : forme {vectors.shape}, attendu ({len(stale)}, {TEXT_EMBEDDING_DIM})"
            )
        for (node, _, h), vec in zip(stale, vectors, strict=True):
            node.embedding = vec.astype(np.float32).tolist()
            to_write[node.id] = (node.embedding, h)
    return EmbeddingRefresh(reused=reused, encoded=len(stale), to_write=to_write)


def refresh_tenant_embeddings(
    session: Session, tenant_id: str, nodes: list[CuzNode], *, encode: Encoder | None = None
) -> EmbeddingRefresh:
    """Pose les embeddings à jour sur `nodes` et réécrit dans Neo4j ceux qui ont changé."""
    refresh = attach_embeddings(nodes, fetch_embedding_cache(session, tenant_id), encode=encode)
    if refresh.to_write:
        write_embeddings_batch(
            session,
            tenant_id,
            {nid: emb for nid, (emb, _) in refresh.to_write.items()},
            card_hashes={nid: h for nid, (_, h) in refresh.to_write.items()},
        )
    logger.info(
        "embeddings tenant=%s : %d réutilisé(s) depuis le cache, %d (ré)encodé(s)",
        tenant_id,
        refresh.reused,
        refresh.encoded,
    )
    return refresh
