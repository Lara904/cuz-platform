# packages/core/models/events.py
from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Any

from pydantic import BaseModel, Field, model_validator

from packages.core.models.edge import CuzEdge
from packages.core.models.node import CuzNode


class EventType(StrEnum):
    NODE_CREATED = "NODE_CREATED"
    NODE_UPDATED = "NODE_UPDATED"
    NODE_DELETED = "NODE_DELETED"
    EDGE_CREATED = "EDGE_CREATED"
    EDGE_UPDATED = "EDGE_UPDATED"
    EDGE_DELETED = "EDGE_DELETED"


class RawEvent(BaseModel):
    """Produit par les connecteurs — format brut de la source."""

    event_id: str
    tenant_id: str
    source: str
    event_type: EventType
    timestamp: datetime
    raw_data: dict[str, Any]
    schema_version: str = "1.0"


class NodeMatch(BaseModel):
    """P2.19-P2.24 (DEC-053) : désigne un nœud DÉJÀ présent dans le graphe sans connaître son
    id. Un connecteur ne lit jamais Neo4j (RÈGLE 1) : c'est le GraphWriter qui résout la
    correspondance au moment de l'écriture. Résolution stricte : exactement UN nœud doit
    correspondre, sinon rien n'est écrit (jamais de rattachement deviné).

    Critères cumulatifs : au moins `name` ou `upn_local_part`.
    - `name` : nom du nœud, comparé sans casse ; avec `normalize_name`, aussi sans espaces,
      tirets, points ni soulignés (« Billing API » == « billing-api ») ;
    - `upn_local_part` : partie locale de l'UPN (même convention que owner_linker, P1.6) ;
    - `source` : le nœud doit avoir été vu par cette source (ex. `kubernetes`) ;
    - `exclude_only_source` : ignorer les nœuds connus de CETTE seule source (une source
      qui crée des nœuds de repli ne doit pas se retrouver elle-même au tour suivant)."""

    node_types: list[str]
    name: str | None = None
    normalize_name: bool = False
    upn_local_part: str | None = None
    source: str | None = None
    exclude_only_source: str | None = None

    @model_validator(mode="after")
    def _has_criterion(self) -> NodeMatch:
        if not self.node_types:
            raise ValueError("NodeMatch : au moins un node_type")
        if not (self.name or self.upn_local_part):
            raise ValueError("NodeMatch : name ou upn_local_part requis")
        return self

    def describe(self) -> str:
        key = self.name or f"upn:{self.upn_local_part}"
        return f"{'/'.join(self.node_types)}:{key}" + (f"@{self.source}" if self.source else "")


class NodeRef(BaseModel):
    """Extrémité d'arête : un id déjà connu (`{source}:{external_id}`) OU une correspondance."""

    id: str | None = None
    match: NodeMatch | None = None

    @model_validator(mode="after")
    def _one_of(self) -> NodeRef:
        if (self.id is None) == (self.match is None):
            raise ValueError("NodeRef : exactement un de id / match")
        return self


class MatchedEdge(BaseModel):
    """Arête dont au moins une extrémité est désignée par correspondance (NodeMatch).
    Écrite seulement si les deux extrémités sont résolues sans ambiguïté."""

    edge_type: str
    source: NodeRef
    target: NodeRef
    sources: list[str]
    attributes: dict[str, Any] = Field(default_factory=dict)


class NodeEnrichment(BaseModel):
    """Propriétés ajoutées à un nœud existant par une source qui ne le « possède » pas
    (observabilité P2.21, secrets P2.24, outil EA P2.23). Stockées à part
    (`n.enrichments`, JSON par clé) pour qu'un rescan de la source propriétaire, qui réécrit
    `n.attributes`, ne les efface pas. `native` : propriétés scalaires filtrables en Cypher,
    limitées à la liste blanche ENRICHMENT_NATIVE_KEYS du GraphWriter.

    `fallback_node` : nœud à créer si AUCUN nœud ne correspond (ex. application déclarée
    dans l'outil EA mais inconnue ailleurs). Si plusieurs nœuds correspondent, rien n'est
    écrit : l'ambiguïté est signalée, jamais tranchée au hasard."""

    key: str
    target: NodeMatch
    data: dict[str, Any] = Field(default_factory=dict)
    native: dict[str, bool | int | float | str] = Field(default_factory=dict)
    fallback_node: CuzNode | None = None


class NormalizedEvent(BaseModel):
    """Produit après normalisation — prêt pour Neo4j."""

    event_id: str
    raw_event_id: str
    tenant_id: str
    source: str
    event_type: EventType
    timestamp: datetime
    node: CuzNode | None = None  # inchangé
    edge: CuzEdge | None = None  # NOUVEAU (V3)
    enrichment: NodeEnrichment | None = None  # DEC-053 (P2.21-P2.24)
    matched_edge: MatchedEdge | None = None  # DEC-053 (P2.19, P2.22, P2.23)
    schema_version: str = "1.0"
