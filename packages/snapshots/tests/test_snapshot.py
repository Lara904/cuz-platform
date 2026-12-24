# P2.18 (DEC-053) : snapshot daté du graphe et mode dégradé.
import gzip
import json
from datetime import UTC, datetime, timedelta
from unittest.mock import MagicMock

from packages.ml.retraining.object_store import LocalObjectStore
from packages.snapshots.snapshot import (
    SourceStatus,
    degraded_view,
    export_snapshot,
    list_manifests,
    load_snapshot,
    nodes_of_source,
)

NOW = datetime(2026, 12, 27, 2, 0, tzinfo=UTC)
NODES = [
    {
        "id": "servicenow:1",
        "node_type": "SERVER",
        "name": "srv-prod-01",
        "sources": ["servicenow"],
        "confidence_score": 0.8,
        "freshness_score": 0.9,
        "attributes": '{"os": "RHEL 9"}',
        "enrichments": '{"observability": {"scrape_healthy": true}}',
        "gnn_anomaly_score": None,
    },
    {
        "id": "minio:b",
        "node_type": "STORAGE",
        "name": "b",
        "sources": ["minio", "terraform"],
        "confidence_score": 0.9,
        "freshness_score": 1.0,
        "attributes": "{}",
    },
]
EDGES = [
    {
        "edge_type": "DEPENDS_ON",
        "source_id": "servicenow:1",
        "target_id": "minio:b",
        "sources": ["servicenow"],
        "attributes": "{}",
    }
]


def _session():
    session = MagicMock()
    session.run.side_effect = lambda cypher, **kw: MagicMock(
        data=MagicMock(return_value=NODES if "RETURN n.id" in cypher else EDGES)
    )
    return session


def test_export_writes_full_snapshot_then_manifest(tmp_path):
    store = LocalObjectStore(tmp_path)
    manifest = export_snapshot(
        _session(),
        "acmecorp",
        store,
        now=NOW,
        connector_status=[{"source": "servicenow", "last_error": None}],
    )
    assert manifest["snapshot_id"] == "20261227T020000Z"
    assert (manifest["node_count"], manifest["edge_count"]) == (2, 1)
    assert manifest["nodes_by_source"] == {"minio": 1, "servicenow": 1, "terraform": 1}
    raw = (tmp_path / "snapshots/acmecorp/20261227T020000Z.json.gz").read_bytes()
    full = json.loads(gzip.decompress(raw))
    assert full["nodes"][0]["attributes"] == {"os": "RHEL 9"}  # JSON du graphe redevenu objet
    assert full["nodes"][0]["enrichments"]["observability"]["scrape_healthy"] is True
    assert "gnn_anomaly_score" not in full["nodes"][0]  # valeurs nulles omises
    assert full["edges"][0]["edge_type"] == "DEPENDS_ON"
    snap = load_snapshot(store, "acmecorp", "20261227T020000Z")
    assert [n["name"] for n in nodes_of_source(snap, "terraform")] == ["b"]


def test_listing_ignores_incomplete_snapshots_and_retention_keeps_most_recent(tmp_path):
    store = LocalObjectStore(tmp_path)
    for days in range(4):
        export_snapshot(_session(), "acmecorp", store, now=NOW + timedelta(days=days), keep=3)
    store.put_bytes("snapshots/acmecorp/20300101T000000Z.json.gz", b"interrompu")  # sans manifest
    ids = [m["snapshot_id"] for m in list_manifests(store, "acmecorp")]
    assert ids == ["20261230T020000Z", "20261229T020000Z", "20261228T020000Z"]
    assert not (tmp_path / "snapshots/acmecorp/20261227T020000Z.json.gz").exists()


def test_degraded_only_after_threshold_and_points_to_last_snapshot():
    manifest = {
        "snapshot_id": "20261227T020000Z",
        "taken_at": "2026-12-27T02:00:00+00:00",
        "nodes_by_source": {"servicenow": 158},
    }
    statuses = [
        SourceStatus("servicenow", NOW, NOW - timedelta(hours=30), "401 Unauthorized"),
        SourceStatus("minio", NOW, NOW - timedelta(hours=2), "timeout"),  # panne récente
        SourceStatus("gitea", NOW, NOW - timedelta(minutes=5), None),
        SourceStatus("vault", NOW, None, "refused"),  # jamais réussi
    ]
    view = {v["source"]: v for v in degraded_view(statuses, manifest, NOW, threshold_hours=24)}
    assert view["servicenow"]["degraded"] is True and view["servicenow"]["data_age_hours"] == 30.0
    assert view["servicenow"]["fallback_snapshot"] == {
        "snapshot_id": "20261227T020000Z",
        "taken_at": "2026-12-27T02:00:00+00:00",
        "nodes_of_source": 158,
    }
    assert view["minio"]["failing"] is True and view["minio"]["degraded"] is False
    assert view["gitea"]["degraded"] is False and view["gitea"]["fallback_snapshot"] is None
    assert (
        view["vault"]["degraded"] is True
        and view["vault"]["fallback_snapshot"]["nodes_of_source"] == 0
    )


def test_degraded_without_any_snapshot_says_so():
    view = degraded_view([SourceStatus("servicenow", NOW, None, "x")], None, NOW)
    assert view[0]["degraded"] is True and view[0]["fallback_snapshot"] is None
