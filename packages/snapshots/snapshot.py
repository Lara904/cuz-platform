# packages/snapshots/snapshot.py
"""P2.18 (DEC-053) : snapshot daté du graphe d'un tenant, et mode dégradé.

Le plan : « sérialise l'état complet du graphe d'un tenant (nœuds + arêtes + scores) en un
fichier daté, déclenché manuellement ou en tâche de fond hebdomadaire. Si un connecteur
reste en échec au-delà d'un seuil, le dashboard bascule l'affichage de cette source sur
« dernier snapshot connu » avec la date ». C'est un filet de sécurité, pas une fonctionnalité
vendue comme continue.

Stockage : stockage objet de la PLATEFORME (cuz-model-store, bucket `cuz-snapshots`), jamais
le MinIO d'AcmeCorp (même raison que DEC-046) :
    snapshots/{tenant}/{AAAAMMJJTHHMMSSZ}.json.gz        état complet (nœuds, arêtes, scores)
    snapshots/{tenant}/{AAAAMMJJTHHMMSSZ}.manifest.json  résumé (listable sans tout lire)
Le manifest est écrit APRÈS le fichier complet : un snapshot listé est toujours complet.

Ce que le mode dégradé change réellement : rien n'est effacé du graphe quand une source
tombe (réconciliation de présence, DEC-048). Le mode dégradé rend VISIBLE que les données de
cette source datent de son dernier scan réussi, et donne accès à l'état archivé le plus
récent -- jamais un affichage silencieux de données périmées comme si elles étaient
fraîches.
"""

from __future__ import annotations

import gzip
import json
import logging
import os
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from neo4j import Session

from packages.ml.retraining.object_store import ObjectStore

logger = logging.getLogger(__name__)

SCHEMA_VERSION = "1"
PREFIX = "snapshots"
DEFAULT_BUCKET = "cuz-snapshots"
DEFAULT_KEEP = 12  # ~3 mois de snapshots hebdomadaires
DEFAULT_DEGRADED_AFTER_HOURS = 24.0

NODES_CYPHER = """
MATCH (n:CuzNode {tenant_id: $t})
RETURN n.id AS id, n.external_id AS external_id, n.node_type AS node_type, n.name AS name,
       n.sources AS sources, n.confidence_score AS confidence_score,
       n.freshness_score AS freshness_score, n.gnn_anomaly_score AS gnn_anomaly_score,
       n.presence_status AS presence_status, n.last_seen AS last_seen,
       n.attributes AS attributes, n.tags AS tags, n.enrichments AS enrichments
ORDER BY n.id
"""

EDGES_CYPHER = """
MATCH (a:CuzNode {tenant_id: $t})-[r:CUZ_EDGE {tenant_id: $t}]->(b:CuzNode {tenant_id: $t})
RETURN r.edge_type AS edge_type, r.source_id AS source_id, r.target_id AS target_id,
       r.sources AS sources, r.confidence_score AS confidence_score,
       r.freshness_score AS freshness_score, r.attributes AS attributes
ORDER BY r.edge_type, r.source_id, r.target_id
"""


def _json_value(value: Any) -> Any:
    """Les champs JSON du graphe (attributes, tags, enrichments) redeviennent des objets ;
    les dates Neo4j deviennent des chaînes ISO."""
    if isinstance(value, str) and value[:1] in "{[":
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    if hasattr(value, "iso_format"):
        return value.iso_format()
    return value


def _clean(row: dict[str, Any]) -> dict[str, Any]:
    return {k: _json_value(v) for k, v in row.items() if v is not None}


def snapshot_id(now: datetime) -> str:
    return now.astimezone(UTC).strftime("%Y%m%dT%H%M%SZ")


def _keys(tenant_id: str, sid: str) -> tuple[str, str]:
    base = f"{PREFIX}/{tenant_id}/{sid}"
    return f"{base}.json.gz", f"{base}.manifest.json"


def build_snapshot(
    nodes: list[dict[str, Any]],
    edges: list[dict[str, Any]],
    tenant_id: str,
    now: datetime,
    connector_status: list[dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """(snapshot complet, manifest). Fonction pure."""
    sid = snapshot_id(now)
    by_source: Counter[str] = Counter()
    for node in nodes:
        for source in node.get("sources") or []:
            by_source[source] += 1
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "snapshot_id": sid,
        "tenant_id": tenant_id,
        "taken_at": now.astimezone(UTC).isoformat(),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes_by_source": dict(sorted(by_source.items())),
        "connector_status": connector_status or [],
    }
    return {**manifest, "nodes": nodes, "edges": edges}, manifest


def export_snapshot(
    session: Session,
    tenant_id: str,
    store: ObjectStore,
    *,
    now: datetime | None = None,
    connector_status: list[dict[str, Any]] | None = None,
    keep: int = DEFAULT_KEEP,
) -> dict[str, Any]:
    """Lit le graphe, écrit le snapshot puis son manifest, applique la rétention.
    Retourne le manifest."""
    now = now or datetime.now(UTC)
    nodes = [_clean(r) for r in session.run(NODES_CYPHER, t=tenant_id).data()]
    edges = [_clean(r) for r in session.run(EDGES_CYPHER, t=tenant_id).data()]
    full, manifest = build_snapshot(nodes, edges, tenant_id, now, connector_status)
    data_key, manifest_key = _keys(tenant_id, manifest["snapshot_id"])
    store.put_bytes(data_key, gzip.compress(json.dumps(full, default=str).encode("utf-8")))
    store.put_bytes(manifest_key, json.dumps(manifest, default=str).encode("utf-8"))
    removed = apply_retention(store, tenant_id, keep)
    logger.info(
        "snapshot %s/%s : %d nœuds, %d arêtes (%d ancien(s) retiré(s))",
        tenant_id,
        manifest["snapshot_id"],
        len(nodes),
        len(edges),
        len(removed),
    )
    return manifest


def list_manifests(store: ObjectStore, tenant_id: str) -> list[dict[str, Any]]:
    """Du plus récent au plus ancien. Un snapshot sans manifest (écriture interrompue)
    n'est pas listé."""
    out = []
    for key in store.list_keys(f"{PREFIX}/{tenant_id}/"):
        if not key.endswith(".manifest.json"):
            continue
        raw = store.get_bytes(key)
        if raw is not None:
            out.append(json.loads(raw))
    return sorted(out, key=lambda m: m["snapshot_id"], reverse=True)


def load_snapshot(store: ObjectStore, tenant_id: str, sid: str) -> dict[str, Any] | None:
    raw = store.get_bytes(_keys(tenant_id, sid)[0])
    return None if raw is None else json.loads(gzip.decompress(raw))


def apply_retention(store: ObjectStore, tenant_id: str, keep: int) -> list[str]:
    if keep <= 0:
        return []
    removed = []
    for manifest in list_manifests(store, tenant_id)[keep:]:
        data_key, manifest_key = _keys(tenant_id, manifest["snapshot_id"])
        store.delete_key(manifest_key)  # d'abord le manifest : jamais listé à moitié supprimé
        store.delete_key(data_key)
        removed.append(manifest["snapshot_id"])
    return removed


def nodes_of_source(snapshot: dict[str, Any], source: str) -> list[dict[str, Any]]:
    return [n for n in snapshot.get("nodes", []) if source in (n.get("sources") or [])]


@dataclass(frozen=True)
class SourceStatus:
    source: str
    last_attempt: datetime | None
    last_successful_sync: datetime | None
    last_error: str | None


def _aware(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=UTC)


def degraded_view(
    statuses: list[SourceStatus],
    latest_manifest: dict[str, Any] | None,
    now: datetime,
    threshold_hours: float = DEFAULT_DEGRADED_AFTER_HOURS,
) -> list[dict[str, Any]]:
    """État de chaque source pour le dashboard. Dégradée = en échec au dernier essai ET
    sans scan réussi depuis plus de `threshold_hours` (une panne de quelques minutes ne
    bascule rien). Pour une source dégradée : dernier snapshot connu, sa date, et le
    nombre de nœuds de cette source qu'il contient."""
    out = []
    limit = timedelta(hours=threshold_hours)
    for st in sorted(statuses, key=lambda s: s.source):
        last_ok = _aware(st.last_successful_sync)
        last_attempt = _aware(st.last_attempt)
        failing = bool(st.last_error)
        degraded = failing and (last_ok is None or now - last_ok > limit)
        entry: dict[str, Any] = {
            "source": st.source,
            "last_attempt": last_attempt.isoformat() if last_attempt else None,
            "last_successful_sync": last_ok.isoformat() if last_ok else None,
            "last_error": st.last_error,
            "failing": failing,
            "degraded": degraded,
            "data_age_hours": round((now - last_ok).total_seconds() / 3600, 1) if last_ok else None,
            "fallback_snapshot": None,
        }
        if degraded and latest_manifest is not None:
            entry["fallback_snapshot"] = {
                "snapshot_id": latest_manifest["snapshot_id"],
                "taken_at": latest_manifest["taken_at"],
                "nodes_of_source": latest_manifest.get("nodes_by_source", {}).get(st.source, 0),
            }
        out.append(entry)
    return out


def snapshot_store_from_env() -> ObjectStore:
    from packages.ml.retraining.object_store import object_store_from_env

    return object_store_from_env(
        bucket=os.getenv("CUZ_SNAPSHOT_BUCKET", DEFAULT_BUCKET),
        local_dir=os.getenv("CUZ_SNAPSHOT_DIR", "data/snapshots"),
    )
