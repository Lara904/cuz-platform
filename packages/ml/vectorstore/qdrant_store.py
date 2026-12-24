"""P3.6 : embeddings latents GNN (sortie de l'encodeur DOMINANT) dans Qdrant,
recherche de similarité ANN (top-K nœuds proches) par tenant.

QUOI : l'embedding LATENT de chaque nœud RÉEL (`DominantResult.embeddings`,
hid_dim=64), pas `CuzNode.embedding` (embedding texte 384-dim, entrée du modèle,
qui reste dans Neo4j pour P4.1). Jamais un nœud synthétique : l'appelant
(retrain_job) ne passe que les nœuds réels, et ce module ne fait aucun tri
implicite -- documenté ici pour qu'aucun futur appelant ne le suppose.

ORGANISATION (calquée sur le registre P3.4, model_registry.py) :

    cuz_gnn_{tenant}__v{version_id}   une collection PAR VERSION de modèle,
                                      remplie une fois, jamais modifiée ensuite
    cuz_gnn_embeddings_{tenant}       ALIAS Qdrant = « collection du tenant »
                                      du plan, pointe vers la version SERVIE

Pourquoi un alias plutôt qu'une collection unique réécrite à chaque retraining :
1. bascule sans interruption : la v2 est indexée pendant que l'alias sert la v1,
   puis l'alias est re-pointé en UN appel `update_collection_aliases` (suppression
   + création dans la même opération, atomique côté Qdrant) -- même garantie que le
   PUT de CURRENT.json du registre : un lecteur voit v1 ou v2, jamais un mélange ;
2. une version entraînée mais NON promue (seuil AUC, P3.4) est indexée sans être
   servie, exactement comme dans le registre ;
3. rollback (`cli promote` vers une version antérieure) = re-pointer l'alias ; si
   la collection de cette version a été purgée, elle est reconstruite depuis
   `embeddings.npy` du registre (le registre reste la source de vérité, Qdrant
   est un index reconstructible).

Isolation tenant : une collection (et un alias) par tenant, nom dérivé d'un
tenant_id validé par la même regex que les clés du registre (jamais de « / »).

Identifiant de point : Qdrant n'accepte qu'un entier ou un UUID. Un node_id CUz
est en pratique un uuid4, mais rien ne le garantit pour toutes les sources : le
point reçoit un uuid5 déterministe du node_id, et le node_id d'origine est dans
le payload. Même nœud -> même point, d'une version à l'autre.

Similarité : distance COSINE, le score Qdrant est donc la similarité cosinus --
même mesure que latent_neighbors.py (P3.5), les deux sources sont comparables.
"""

from __future__ import annotations

import logging
import math
import re
import time
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import Any

import numpy as np
from qdrant_client import QdrantClient, models

from packages.ml.retraining.model_registry import validate_tenant_id, validate_version_id

logger = logging.getLogger(__name__)

ALIAS_PREFIX = "cuz_gnn_embeddings_"
VERSION_COLLECTION_PREFIX = "cuz_gnn_"
_VERSION_SEP = "__v"
_VERSION_RE = re.compile(r"^\d{8}T\d{6}Z$")

DEFAULT_K = 5
MAX_K = 100
UPSERT_BATCH = 512
# Versions NON servies conservées dans Qdrant (rollback immédiat sans réindexation).
# Les plus anciennes sont supprimées de Qdrant -- jamais du registre.
KEEP_INACTIVE_VERSIONS = 2

# Espace de noms fixe : changer cette valeur changerait tous les ids de points.
POINT_ID_NAMESPACE = uuid.UUID("5d0c7b1e-3f8a-4c55-9a6e-2b1f0c9e7a36")


class VectorIndexError(RuntimeError):
    """Index incohérent ou incomplet : jamais d'état partiel présenté comme valide."""


def collection_name_for_tenant(tenant_id: str) -> str:
    """Nom stable « de la collection du tenant » : c'est un alias Qdrant vers la
    collection de la version servie. C'est ce nom que les lecteurs interrogent."""
    return f"{ALIAS_PREFIX}{validate_tenant_id(tenant_id)}"


def version_collection_name(tenant_id: str, version_id: str) -> str:
    return (
        f"{VERSION_COLLECTION_PREFIX}{validate_tenant_id(tenant_id)}"
        f"{_VERSION_SEP}{validate_version_id(version_id)}"
    )


def point_id(node_id: str) -> str:
    return str(uuid.uuid5(POINT_ID_NAMESPACE, node_id))


@dataclass(frozen=True)
class Neighbor:
    node_id: str
    similarity: float
    node_type: str | None = None

    def as_dict(self) -> dict[str, Any]:
        """Même forme que neighbors.json (P3.5) : {"id", "similarity"} (+ node_type)."""
        out: dict[str, Any] = {"id": self.node_id, "similarity": round(self.similarity, 4)}
        if self.node_type:
            out["node_type"] = self.node_type
        return out


@dataclass
class IndexStatus:
    tenant_id: str
    alias: str
    active_version_id: str | None
    points_count: int | None
    vector_size: int | None
    indexed_versions: list[str] = field(default_factory=list)


class QdrantNodeStore:
    """Toutes les opérations Qdrant d'UN tenant."""

    def __init__(self, client: QdrantClient, tenant_id: str) -> None:
        self.client = client
        self.tenant_id = validate_tenant_id(tenant_id)
        self.alias = collection_name_for_tenant(tenant_id)
        self._version_prefix = f"{VERSION_COLLECTION_PREFIX}{self.tenant_id}{_VERSION_SEP}"

    # ── écriture ─────────────────────────────────────────────────────────────
    def index_version(
        self,
        version_id: str,
        node_ids: Sequence[str],
        embeddings: np.ndarray,
        node_types: Sequence[str | None] | None = None,
    ) -> int:
        """Indexe les embeddings d'une version dans SA collection. N'en fait PAS la
        version servie (cf. activate_version). Idempotent : une collection déjà
        complète (même nombre de points, même dimension) n'est pas réécrite ; une
        collection incomplète (job interrompu) est supprimée puis reconstruite."""
        name = version_collection_name(self.tenant_id, version_id)
        matrix = np.asarray(embeddings, dtype=np.float32)
        if matrix.ndim != 2:
            raise ValueError(f"embeddings : matrice 2D attendue, reçu {matrix.shape}")
        if matrix.shape[0] != len(node_ids):
            raise ValueError(
                f"{matrix.shape[0]} embedding(s) pour {len(node_ids)} node_id(s) -- désalignement"
            )
        if node_types is not None and len(node_types) != len(node_ids):
            raise ValueError(f"{len(node_types)} node_type(s) pour {len(node_ids)} node_id(s)")
        if len(set(node_ids)) != len(node_ids):
            raise ValueError("node_ids en double : un point Qdrant écraserait l'autre")
        if not node_ids:
            raise ValueError("aucun embedding à indexer")
        if not np.isfinite(matrix).all():
            raise ValueError("embeddings non finis (NaN/inf) : refusés, jamais indexés")
        dim = int(matrix.shape[1])

        if self.client.collection_exists(name):
            if self._count(name) == len(node_ids) and self._vector_size(name) == dim:
                logger.info("Qdrant %s déjà complète (%d points) -- inchangée", name, len(node_ids))
                return len(node_ids)
            logger.warning("Qdrant %s incomplète ou incohérente -- reconstruite", name)
            self.client.delete_collection(name)

        self.client.create_collection(
            collection_name=name,
            vectors_config=models.VectorParams(size=dim, distance=models.Distance.COSINE),
        )
        for start in range(0, len(node_ids), UPSERT_BATCH):
            stop = min(start + UPSERT_BATCH, len(node_ids))
            points = []
            for i in range(start, stop):
                payload: dict[str, Any] = {
                    "node_id": node_ids[i],
                    "tenant_id": self.tenant_id,
                    "version_id": version_id,
                }
                if node_types is not None and node_types[i]:
                    payload["node_type"] = node_types[i]
                points.append(
                    models.PointStruct(
                        id=point_id(node_ids[i]), vector=matrix[i].tolist(), payload=payload
                    )
                )
            self.client.upsert(collection_name=name, points=points, wait=True)

        count = self._count(name)
        if count != len(node_ids):
            raise VectorIndexError(f"{name} : {count} point(s) indexé(s) pour {len(node_ids)}")
        logger.info("Qdrant %s indexée : %d points, dim=%d", name, count, dim)
        return count

    def activate_version(self, version_id: str) -> str | None:
        """Fait de `version_id` la version servie (alias re-pointé atomiquement).
        Renvoie la version servie auparavant. La collection doit être complète."""
        name = version_collection_name(self.tenant_id, version_id)
        if not self.client.collection_exists(name) or self._count(name) == 0:
            raise VectorIndexError(
                f"{name} absente ou vide : indexer la version avant de la servir"
            )
        previous = self.active_version_id()
        operations: list[Any] = []
        if self._alias_target() is not None:
            operations.append(
                models.DeleteAliasOperation(delete_alias=models.DeleteAlias(alias_name=self.alias))
            )
        operations.append(
            models.CreateAliasOperation(
                create_alias=models.CreateAlias(collection_name=name, alias_name=self.alias)
            )
        )
        # Suppression + création dans la MÊME requête : aucune fenêtre sans alias.
        self.client.update_collection_aliases(change_aliases_operations=operations)
        self.prune()
        return previous

    def prune(self, keep_inactive: int = KEEP_INACTIVE_VERSIONS) -> list[str]:
        """Supprime de Qdrant les collections de versions non servies au-delà des
        `keep_inactive` plus récentes. Le registre garde toutes les versions."""
        active = self.active_version_id()
        inactive = [v for v in self.indexed_versions() if v != active]
        removed = inactive[keep_inactive:]
        for version_id in removed:
            self.client.delete_collection(version_collection_name(self.tenant_id, version_id))
            logger.info("Qdrant : version %s/%s retirée de l'index", self.tenant_id, version_id)
        return removed

    def drop_all(self) -> None:
        """Retire l'alias et toutes les collections du tenant (tests, désinscription)."""
        if self._alias_target() is not None:
            self.client.update_collection_aliases(
                change_aliases_operations=[
                    models.DeleteAliasOperation(
                        delete_alias=models.DeleteAlias(alias_name=self.alias)
                    )
                ]
            )
        for version_id in self.indexed_versions():
            self.client.delete_collection(version_collection_name(self.tenant_id, version_id))

    # ── lecture ──────────────────────────────────────────────────────────────
    def indexed_versions(self) -> list[str]:
        """Versions présentes dans Qdrant, de la plus récente à la plus ancienne."""
        names = [c.name for c in self.client.get_collections().collections]
        versions = [
            n[len(self._version_prefix) :]
            for n in names
            if n.startswith(self._version_prefix)
            and _VERSION_RE.match(n[len(self._version_prefix) :])
        ]
        return sorted(versions, reverse=True)

    def active_version_id(self) -> str | None:
        target = self._alias_target()
        if target is None or not target.startswith(self._version_prefix):
            return None
        version_id = target[len(self._version_prefix) :]
        return version_id if _VERSION_RE.match(version_id) else None

    def status(self) -> IndexStatus:
        active = self.active_version_id()
        points = size = None
        if active is not None:
            name = version_collection_name(self.tenant_id, active)
            points, size = self._count(name), self._vector_size(name)
        return IndexStatus(
            tenant_id=self.tenant_id,
            alias=self.alias,
            active_version_id=active,
            points_count=points,
            vector_size=size,
            indexed_versions=self.indexed_versions(),
        )

    def nearest(self, node_id: str, k: int = DEFAULT_K) -> list[Neighbor]:
        """Les k nœuds les plus proches de `node_id` dans la version servie, jamais
        lui-même. KeyError si le nœud n'est pas indexé (jamais une liste vide
        silencieuse qui ferait croire à un nœud sans voisin)."""
        found = self.nearest_many([node_id], k)
        if node_id not in found:
            raise KeyError(f"nœud {node_id} absent de l'index {self.alias}")
        return found[node_id]

    def nearest_many(
        self, node_ids: Sequence[str], k: int = DEFAULT_K
    ) -> dict[str, list[Neighbor]]:
        """Recherche ANN groupée (une requête batch Qdrant pour tous les nœuds).
        Les nœuds absents de l'index sont absents du résultat."""
        if not 1 <= k <= MAX_K:
            raise ValueError(f"k doit être entre 1 et {MAX_K}")
        if self._alias_target() is None:
            raise VectorIndexError(f"aucune version servie dans Qdrant pour {self.tenant_id}")
        wanted = {point_id(nid): nid for nid in dict.fromkeys(node_ids)}
        if not wanted:
            return {}
        # Une requête « par id » sur un point inexistant fait échouer TOUT le batch :
        # on ne requête que les points réellement présents.
        present = self.client.retrieve(
            collection_name=self.alias, ids=list(wanted), with_payload=False, with_vectors=False
        )
        pids = [str(p.id) for p in present]
        if not pids:
            return {}
        requests = [
            models.QueryRequest(
                query=pid,  # recherche à partir du vecteur stocké de ce point
                limit=k,
                filter=models.Filter(must_not=[models.HasIdCondition(has_id=[pid])]),
                with_payload=["node_id", "node_type"],
            )
            for pid in pids
        ]
        responses = self.client.query_batch_points(collection_name=self.alias, requests=requests)
        out: dict[str, list[Neighbor]] = {}
        for pid, response in zip(pids, responses, strict=True):
            neighbors = []
            for point in response.points:
                payload = point.payload or {}
                neighbor_id = payload.get("node_id")
                if not neighbor_id or not math.isfinite(point.score):
                    continue
                neighbors.append(
                    Neighbor(
                        node_id=str(neighbor_id),
                        similarity=float(point.score),
                        node_type=payload.get("node_type"),
                    )
                )
            out[wanted[pid]] = neighbors
        return out

    def timed_nearest(self, node_id: str, k: int = DEFAULT_K) -> tuple[list[Neighbor], float]:
        """(voisins, durée en ms) -- mesure côté client, aller-retour réseau inclus."""
        start = time.perf_counter()
        neighbors = self.nearest(node_id, k)
        return neighbors, (time.perf_counter() - start) * 1000.0

    def sample_node_ids(self, limit: int) -> list[str]:
        """Quelques node_id indexés (banc de latence, diagnostic)."""
        records, _ = self.client.scroll(
            collection_name=self.alias, limit=limit, with_payload=["node_id"], with_vectors=False
        )
        return [str(r.payload["node_id"]) for r in records if r.payload and "node_id" in r.payload]

    # ── interne ──────────────────────────────────────────────────────────────
    def _alias_target(self) -> str | None:
        for alias in self.client.get_aliases().aliases:
            if alias.alias_name == self.alias:
                return str(alias.collection_name)
        return None

    def _count(self, name: str) -> int:
        return int(self.client.count(collection_name=name, exact=True).count)

    def _vector_size(self, name: str) -> int | None:
        vectors = self.client.get_collection(name).config.params.vectors
        size = getattr(vectors, "size", None)
        return int(size) if size is not None else None
