# packages/graph/enrichment.py
"""DEC-053 : enrichissement de nœuds existants et arêtes résolues par correspondance.

Pourquoi ce module (P2.19-P2.24) : plusieurs familles de sources ne « possèdent » pas les
nœuds qu'elles décrivent. Prometheus dit qu'un serveur répond (P2.21), Vault qu'une
application a un secret de 400 jours (P2.24), l'outil d'architecture qu'une application est
critique (P2.23), un export réseau qu'un serveur est branché sur tel switch (P2.22). Le plan
demande d'enrichir les nœuds déjà connus plutôt que d'en créer de nouveaux.

Deux contraintes du dépôt rendaient cela impossible tel quel :
- un connecteur ne lit jamais Neo4j (RÈGLE 1) : il ne connaît pas l'id du nœud visé ;
- l'upsert d'un nœud réécrit tout `n.attributes` et `n.sources` : un enrichissement écrit
  comme un nœud ordinaire effacerait les données de la source propriétaire (et inversement
  au rescan suivant).

D'où : le connecteur désigne la cible par une correspondance (`NodeMatch`, nom + type,
éventuellement UPN ou source), le GraphWriter la résout au moment d'écrire, et
l'enrichissement va dans une propriété à part (`n.enrichments`, JSON par clé) que l'upsert
ordinaire ne touche jamais.

Règle de résolution, sans exception : exactement UN nœud doit correspondre. Zéro ou
plusieurs -> rien n'est écrit sur un nœud existant, et l'écart est compté dans le
`MatchReport` (affiché par run_scan). Même principe que DEC-051 : un rapprochement fragile
ne doit jamais fusionner ni rattacher deux choses différentes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from neo4j import Session

from packages.core.models.events import NodeMatch

# Propriétés natives qu'un enrichissement a le droit de poser (filtrables en Cypher).
# Liste blanche : un connecteur ne peut pas écraser has_mfa ou is_admin d'un nœud qu'il ne
# possède pas.
ENRICHMENT_NATIVE_KEYS: frozenset[str] = frozenset(
    {
        # P2.21 observabilité
        "scrape_healthy",
        # P2.24 gestionnaire de secrets
        "secret_count",
        "stale_secret_count",
        "oldest_secret_age_days",
        # P2.23 outil d'architecture
        "ea_criticality",
        "ea_lifecycle",
    }
)

_NORMALIZE_CHARS = (" ", "-", "_", ".")


def normalize_name(name: str) -> str:
    """Même normalisation qu'en Cypher (`_normalized_cypher`) : minuscules, sans espaces,
    tirets, soulignés ni points. « Billing API » == « billing-api » == « billing_api »."""
    value = name.lower()
    for ch in _NORMALIZE_CHARS:
        value = value.replace(ch, "")
    return value


def _normalized_cypher(expr: str) -> str:
    out = f"toLower({expr})"
    for ch in _NORMALIZE_CHARS:
        out = f"replace({out}, '{ch}', '')"
    return out


MATCH_NODE_CYPHER = f"""
MATCH (n:CuzNode {{tenant_id: $t}})
WHERE n.node_type IN $types
  AND ($name IS NULL OR
       (CASE WHEN $normalize THEN {_normalized_cypher("n.name")} = $name_norm
             ELSE toLower(n.name) = toLower($name) END))
  AND ($upn IS NULL OR toLower(split(coalesce(n.upn, ''), '@')[0]) = toLower($upn))
  AND ($source IS NULL OR $source IN n.sources)
  AND ($exclude IS NULL OR NOT (size(n.sources) = 1 AND $exclude IN n.sources))
RETURN n.id AS id
LIMIT 2
"""

READ_ENRICHMENTS_CYPHER = """
MATCH (n:CuzNode {tenant_id: $t, id: $id}) RETURN n.enrichments AS enrichments
"""

WRITE_ENRICHMENT_CYPHER = """
MATCH (n:CuzNode {tenant_id: $t, id: $id})
SET n.enrichments = $enrichments, n += $native
RETURN n.id AS id
"""


def resolve_match(session: Session, tenant_id: str, match: NodeMatch) -> list[str]:
    """Ids des nœuds correspondants (au plus 2 : au-delà de 1, c'est ambigu de toute façon)."""
    rows = session.run(
        MATCH_NODE_CYPHER,
        t=tenant_id,
        types=list(match.node_types),
        name=match.name,
        normalize=match.normalize_name,
        name_norm=normalize_name(match.name) if match.name else None,
        upn=match.upn_local_part,
        source=match.source,
        exclude=match.exclude_only_source,
    ).data()
    return [r["id"] for r in rows]


def merge_enrichments(
    existing_json: str | None, key: str, source: str, data: dict[str, Any], now: datetime
) -> str:
    """Ajoute/remplace l'entrée `key` sans toucher aux autres enrichissements du nœud."""
    try:
        current = json.loads(existing_json) if existing_json else {}
    except json.JSONDecodeError:
        current = {}
    if not isinstance(current, dict):
        current = {}
    current[key] = {**data, "source": source, "enriched_at": now.isoformat()}
    return json.dumps(current, sort_keys=True, default=str)


def filter_native(native: dict[str, Any]) -> dict[str, Any]:
    """Refuse toute clé hors liste blanche (erreur explicite, jamais ignorée en silence :
    c'est un bug de connecteur, pas une donnée)."""
    unknown = sorted(set(native) - ENRICHMENT_NATIVE_KEYS)
    if unknown:
        raise ValueError(f"enrichissement : propriétés natives non autorisées {unknown}")
    return {k: v for k, v in native.items() if v is not None}


def apply_enrichment(
    session: Session,
    tenant_id: str,
    node_id: str,
    key: str,
    source: str,
    data: dict[str, Any],
    native: dict[str, Any],
    now: datetime | None = None,
) -> None:
    now = now or datetime.now(UTC)
    record = session.run(READ_ENRICHMENTS_CYPHER, t=tenant_id, id=node_id).single()
    existing = record["enrichments"] if record else None
    session.run(
        WRITE_ENRICHMENT_CYPHER,
        t=tenant_id,
        id=node_id,
        enrichments=merge_enrichments(existing, key, source, data, now),
        native=filter_native(native),
    )


@dataclass
class MatchReport:
    """Bilan des correspondances d'un passage du GraphWriter (affiché par run_scan)."""

    enriched: dict[str, int] = field(default_factory=dict)
    created_fallback: dict[str, int] = field(default_factory=dict)
    unresolved: dict[str, list[str]] = field(default_factory=dict)
    edges_written: dict[str, int] = field(default_factory=dict)
    edges_unresolved: dict[str, list[str]] = field(default_factory=dict)

    @staticmethod
    def _inc(counter: dict[str, int], key: str) -> None:
        counter[key] = counter.get(key, 0) + 1

    def add_enriched(self, key: str) -> None:
        self._inc(self.enriched, key)

    def add_fallback(self, key: str) -> None:
        self._inc(self.created_fallback, key)

    def add_unresolved(self, key: str, what: str) -> None:
        self.unresolved.setdefault(key, []).append(what)

    def add_edge(self, edge_type: str) -> None:
        self._inc(self.edges_written, edge_type)

    def add_edge_unresolved(self, edge_type: str, what: str) -> None:
        self.edges_unresolved.setdefault(edge_type, []).append(what)

    def is_empty(self) -> bool:
        return not (
            self.enriched
            or self.created_fallback
            or self.unresolved
            or self.edges_written
            or self.edges_unresolved
        )

    def lines(self) -> list[str]:
        out: list[str] = []
        keys = sorted(set(self.enriched) | set(self.created_fallback) | set(self.unresolved))
        for key in keys:
            unresolved = self.unresolved.get(key, [])
            out.append(
                f"enrichissement {key} : {self.enriched.get(key, 0)} appliqué(s), "
                f"{self.created_fallback.get(key, 0)} nœud(s) créé(s) faute de correspondance, "
                f"{len(unresolved)} non résolu(s)" + (f" {unresolved[:10]}" if unresolved else "")
            )
        for et in sorted(set(self.edges_written) | set(self.edges_unresolved)):
            unresolved = self.edges_unresolved.get(et, [])
            out.append(
                f"arêtes {et} par correspondance : {self.edges_written.get(et, 0)} écrite(s), "
                f"{len(unresolved)} non résolue(s)" + (f" {unresolved[:10]}" if unresolved else "")
            )
        return out


def describe_resolution(match: NodeMatch, ids: list[str]) -> str:
    if not ids:
        return f"aucun nœud pour {match.describe()}"
    return f"ambigu ({len(ids)}+ nœuds) pour {match.describe()}"
