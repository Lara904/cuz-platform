# packages/snapshots/cli.py
"""P2.18 (DEC-053) : snapshots datés du graphe -- déclenchement manuel et consultation.

    python -m packages.snapshots.cli export --tenant acmecorp
    python -m packages.snapshots.cli list   --tenant acmecorp
    python -m packages.snapshots.cli status --tenant acmecorp        # mode dégradé par source
    python -m packages.snapshots.cli show   --tenant acmecorp --snapshot <id> --source servicenow

Le déclenchement hebdomadaire passe par Celery (tâche cuz.snapshot.export_all).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
from datetime import UTC, datetime
from typing import Any

from dotenv import load_dotenv

from packages.snapshots.snapshot import (
    DEFAULT_DEGRADED_AFTER_HOURS,
    DEFAULT_KEEP,
    SourceStatus,
    degraded_view,
    export_snapshot,
    list_manifests,
    load_snapshot,
    nodes_of_source,
    snapshot_store_from_env,
)

logger = logging.getLogger(__name__)


def connector_statuses(tenant_id: str) -> list[SourceStatus]:
    """Statuts PostgreSQL (connector_status) ; vide si la base est injoignable (signalé)."""
    if not os.getenv("DATABASE_URL"):
        logger.warning("DATABASE_URL absent : statut des connecteurs non lu")
        return []
    from packages.ingestion.status import fetch_statuses

    try:
        rows = asyncio.run(fetch_statuses(tenant_id))
    except Exception as e:  # noqa: BLE001
        logger.warning("statut des connecteurs illisible : %s", e)
        return []
    return [
        SourceStatus(
            source=str(r["source"]),
            last_attempt=r["last_attempt"],  # type: ignore[arg-type]
            last_successful_sync=r["last_successful_sync"],  # type: ignore[arg-type]
            last_error=r["last_error"],  # type: ignore[arg-type]
        )
        for r in rows
    ]


def export_tenant(tenant_id: str) -> dict[str, Any]:
    from packages.graph.client import Neo4jClient

    statuses = [
        {
            "source": s.source,
            "last_successful_sync": s.last_successful_sync.isoformat()
            if s.last_successful_sync
            else None,
            "last_error": s.last_error,
        }
        for s in connector_statuses(tenant_id)
    ]
    with Neo4jClient.get_driver().session() as session:
        return export_snapshot(
            session,
            tenant_id,
            snapshot_store_from_env(),
            connector_status=statuses,
            keep=int(os.getenv("CUZ_SNAPSHOT_KEEP", str(DEFAULT_KEEP))),
        )


def source_status(tenant_id: str) -> list[dict[str, Any]]:
    manifests = list_manifests(snapshot_store_from_env(), tenant_id)
    return degraded_view(
        connector_statuses(tenant_id),
        manifests[0] if manifests else None,
        datetime.now(UTC),
        float(os.getenv("CUZ_DEGRADED_AFTER_HOURS", str(DEFAULT_DEGRADED_AFTER_HOURS))),
    )


def main() -> None:
    load_dotenv()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    for name in ("export", "list", "status"):
        sub.add_parser(name).add_argument("--tenant", required=True)
    show = sub.add_parser("show")
    show.add_argument("--tenant", required=True)
    show.add_argument("--snapshot", required=True)
    show.add_argument("--source", required=True)
    args = parser.parse_args()

    if args.cmd == "export":
        manifest = export_tenant(args.tenant)
        print(json.dumps({k: v for k, v in manifest.items() if k != "connector_status"}, indent=2))
    elif args.cmd == "list":
        for m in list_manifests(snapshot_store_from_env(), args.tenant):
            print(f"{m['snapshot_id']}  {m['node_count']:>6} nœuds  {m['edge_count']:>6} arêtes")
    elif args.cmd == "status":
        print(json.dumps(source_status(args.tenant), indent=2, default=str))
    else:
        snap = load_snapshot(snapshot_store_from_env(), args.tenant, args.snapshot)
        if snap is None:
            raise SystemExit(f"snapshot introuvable : {args.snapshot}")
        nodes = nodes_of_source(snap, args.source)
        print(f"{len(nodes)} nœud(s) {args.source} dans le snapshot du {snap['taken_at']}")
        for n in nodes[:50]:
            print(f"  {n.get('node_type'):<16} {n.get('name')}")


if __name__ == "__main__":
    main()
