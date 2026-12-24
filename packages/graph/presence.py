"""Réconciliation de présence : ce qui disparaît d'une source finit par sortir du
graphe, de façon RÉVERSIBLE et jamais sur un simple incident.

Avant ce module, aucun nœud n'était jamais retiré (aucun connecteur n'émet
NODE_DELETED, freshness_decay ne fait que baisser un score) : chaque changement
d'instance ServiceNow ou chaque pod recréé laissait une copie morte à côté de la
nouvelle (42 doublons ServiceNow sur AcmeCorp, `legacy-job` en double).

Cycle de vie d'un nœud, évalué après chaque scan COMPLET et RÉUSSI de ses sources :

    present --(absent de toutes ses sources)--> missing   (« down » : reste visible)
    missing --(absent N scans ET depuis T heures)--> deleted (label CuzNodeRetired)
    missing/deleted --(revu par une source)--> present     (réversible, automatique)

Règles de sûreté :
- un nœud n'est compté absent que si TOUTES ses sources ont réussi leur scan et
  qu'aucune ne l'a vu (une source en panne, en 401, ne fait jamais disparaître ce
  qu'elle seule connaît) ; les nœuds manuels (`manual`) ne sont jamais concernés ;
- « vu » est calculé à partir des événements renvoyés par le connecteur pendant ce
  scan (mêmes ids stables que le GraphWriter), pas d'horodatages Neo4j : un retard
  d'écriture Kafka ou un rejeu ne fausse rien ;
- garde-fou : si une source « réussit » mais ne renvoie plus qu'une petite partie
  de ce qu'elle connaissait (> MAX_MISSING_RATIO absents), on ne marque RIEN pour
  elle et on le signale -- c'est plus probablement un problème d'accès qu'une
  disparition massive réelle ;
- supprimé = changement de label (:CuzNode -> :CuzNodeRetired), rien n'est effacé :
  les 87 requêtes du dépôt sur :CuzNode (règles, GNN, API, dashboard) ignorent
  ces nœuds sans modification, et l'historique reste consultable pour l'audit.

Garde-fou réglable : CUZ_PRESENCE_MAX_MISSING_RATIO (défaut 0.5), à relever
seulement pour le premier nettoyage d'un graphe qui a accumulé des copies mortes.

Seuils (variables d'environnement) : CUZ_PRESENCE_DELETE_AFTER_SCANS (défaut 3)
ET CUZ_PRESENCE_DELETE_AFTER_HOURS (défaut 24) -- les DEUX doivent être atteints :
trois scans manuels en cinq minutes pendant une courte panne ne suffisent pas.
Mettre l'un des deux à 0 revient à n'utiliser que l'autre.

Écart assumé à « GraphWriter seul writer », même justification que
embedding_writer.py / criticality_seeder.py : MATCH seul, jamais MERGE, aucune
création de nœud, idempotent.
"""

from __future__ import annotations

import logging
import os
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from neo4j import Session

logger = logging.getLogger(__name__)

RETIRED_LABEL = "CuzNodeRetired"
DEFAULT_DELETE_AFTER_SCANS = 3
DEFAULT_DELETE_AFTER_HOURS = 24.0
MAX_MISSING_RATIO = 0.5

COUNT_SOURCE_CYPHER = """
MATCH (n:CuzNode {tenant_id: $t})
WHERE $source IN n.sources
RETURN count(n) AS total,
       count(CASE WHEN NOT (n.id IN $seen_ids OR n.external_id IN $seen_ext) THEN 1 END) AS absent
"""

# Revus : retour à « present », y compris depuis « deleted » (label restauré).
REAPPEAR_CYPHER = f"""
MATCH (n {{tenant_id: $t}})
WHERE (n:CuzNode OR n:{RETIRED_LABEL})
  AND (n.id IN $seen_ids OR n.external_id IN $seen_ext)
  AND coalesce(n.presence_status, 'present') <> 'present'
REMOVE n:{RETIRED_LABEL}
SET n:CuzNode,
    n.presence_status = 'present',
    n.missed_scans = 0,
    n.missing_since = null,
    n.deleted_at = null,
    n.reappeared_at = $now
RETURN n.id AS id, n.name AS name
"""

# Absents : toutes leurs sources ont réussi ce scan et aucune ne les a vus.
MARK_MISSING_CYPHER = """
MATCH (n:CuzNode {tenant_id: $t})
WHERE size(coalesce(n.sources, [])) > 0
  AND all(s IN n.sources WHERE s IN $succeeded)
  AND NOT (n.id IN $seen_ids OR n.external_id IN $seen_ext)
SET n.missed_scans = coalesce(n.missed_scans, 0) + 1,
    n.missing_since = coalesce(n.missing_since, $now),
    n.presence_status = 'missing'
RETURN n.id AS id, n.name AS name, n.missed_scans AS missed, n.missing_since AS since
"""

RETIRE_CYPHER = f"""
MATCH (n:CuzNode {{tenant_id: $t}})
WHERE n.id IN $ids
REMOVE n:CuzNode
SET n:{RETIRED_LABEL}, n.presence_status = 'deleted', n.deleted_at = $now
RETURN count(n) AS c
"""


@dataclass
class PresenceReport:
    reappeared: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)  # nouvellement ou toujours absents
    retired: list[str] = field(default_factory=list)
    skipped_sources: dict[str, str] = field(default_factory=dict)  # source -> raison


def thresholds_from_env() -> tuple[int, timedelta]:
    scans = int(os.getenv("CUZ_PRESENCE_DELETE_AFTER_SCANS", DEFAULT_DELETE_AFTER_SCANS))
    hours = float(os.getenv("CUZ_PRESENCE_DELETE_AFTER_HOURS", DEFAULT_DELETE_AFTER_HOURS))
    return scans, timedelta(hours=hours)


def seen_identifiers(normalized_events: Iterable[Any]) -> tuple[set[str], set[str]]:
    """(ids, external_ids) des nœuds présents dans les événements normalisés d'un scan."""
    ids: set[str] = set()
    ext: set[str] = set()
    for ev in normalized_events:
        node = getattr(ev, "node", None)
        enrichment = getattr(ev, "enrichment", None)
        # DEC-053 : le nœud de repli d'un enrichissement (ex. application EA inconnue
        # ailleurs) appartient à la source qui l'émet : il doit compter comme « vu ».
        fallback = getattr(enrichment, "fallback_node", None) if enrichment else None
        for candidate in (node, fallback):
            if candidate is None:
                continue
            ids.add(candidate.id)
            if candidate.external_id:
                ext.add(candidate.external_id)
    return ids, ext


def _parse(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value
    if hasattr(value, "to_native"):
        return value.to_native()  # type: ignore[no-any-return]
    return datetime.fromisoformat(str(value))


def should_retire(missed: int, since: Any, now: datetime, scans: int, age: timedelta) -> bool:
    return missed >= scans and now - _parse(since) >= age


def reconcile_presence(
    session: Session,
    tenant_id: str,
    seen_by_source: dict[str, tuple[set[str], set[str]]],
    *,
    now: datetime | None = None,
    delete_after_scans: int | None = None,
    delete_after: timedelta | None = None,
    max_missing_ratio: float | None = None,
) -> PresenceReport:
    """`seen_by_source` : pour chaque source dont le scan a RÉUSSI, les identifiants
    vus. Une source absente du dict (échec, 401...) ne fait rien disparaître."""
    now = now or datetime.now(UTC)
    if max_missing_ratio is None:
        # Relevable ponctuellement (CUZ_PRESENCE_MAX_MISSING_RATIO=1) pour un premier
        # nettoyage d'un graphe accumulé : là, une majorité d'absents est la réalité.
        max_missing_ratio = float(os.getenv("CUZ_PRESENCE_MAX_MISSING_RATIO", MAX_MISSING_RATIO))
    env_scans, env_age = thresholds_from_env()
    scans = env_scans if delete_after_scans is None else delete_after_scans
    age = env_age if delete_after is None else delete_after
    report = PresenceReport()

    all_ids: set[str] = set()
    all_ext: set[str] = set()
    for ids, ext in seen_by_source.values():
        all_ids |= ids
        all_ext |= ext
    params: dict[str, Any] = {
        "t": tenant_id,
        "seen_ids": sorted(all_ids),
        "seen_ext": sorted(all_ext),
    }

    # 1. Garde-fou par source : une source qui ne renvoie plus qu'une fraction de ce
    #    qu'elle connaissait n'a pas « réussi » au sens de la présence.
    succeeded: list[str] = []
    for source, (ids, ext) in seen_by_source.items():
        row = session.run(
            COUNT_SOURCE_CYPHER,
            t=tenant_id,
            source=source,
            seen_ids=sorted(ids),
            seen_ext=sorted(ext),
        ).single()
        total, absent = (int(row["total"]), int(row["absent"])) if row else (0, 0)
        if total and absent / total > max_missing_ratio:
            reason = (
                f"{absent}/{total} nœuds connus absents du scan (> {max_missing_ratio:.0%}) : "
                "rien n'est marqué pour cette source, vérifier ses droits d'accès"
            )
            report.skipped_sources[source] = reason
            logger.warning("présence %s : %s", source, reason)
            continue
        succeeded.append(source)

    now_iso = now.isoformat()
    # 2. Retours (réversibilité) -- avant le marquage, pour qu'un nœud revu ne soit
    #    jamais compté absent dans le même passage.
    report.reappeared = [
        r["name"] or r["id"] for r in session.run(REAPPEAR_CYPHER, **params, now=now_iso)
    ]

    # 3. Absences, puis retrait de ceux qui dépassent les DEUX seuils.
    to_retire: list[str] = []
    for r in session.run(MARK_MISSING_CYPHER, **params, succeeded=succeeded, now=now_iso):
        report.missing.append(r["name"] or r["id"])
        if should_retire(int(r["missed"]), r["since"], now, scans, age):
            to_retire.append(r["id"])
    if to_retire:
        session.run(RETIRE_CYPHER, t=tenant_id, ids=to_retire, now=now_iso)
        retired = set(to_retire)
        report.retired = [
            r["name"] or r["id"]
            for r in session.run(
                f"MATCH (n:{RETIRED_LABEL} {{tenant_id: $t}}) WHERE n.id IN $ids "
                "RETURN n.id AS id, n.name AS name",
                t=tenant_id,
                ids=sorted(retired),
            )
        ]
    logger.info(
        "présence %s : %d revu(s), %d absent(s), %d retiré(s), source(s) ignorée(s) : %s",
        tenant_id,
        len(report.reappeared),
        len(report.missing),
        len(report.retired),
        report.skipped_sources or "aucune",
    )
    return report
