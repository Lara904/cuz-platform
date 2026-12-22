"""Réconciliation de présence contre un VRAI Neo4j (labels, FOREACH, multi-sources).
Ignoré si Neo4j est injoignable. Tenant jetable, nettoyé avant/après chaque test."""

import json
import socket
from datetime import UTC, datetime, timedelta

import pytest

from packages.graph.presence import RETIRED_LABEL, reconcile_presence
from packages.graph.writer import UPSERT_NODE_CYPHER

TENANT = "presence-test"
T0 = datetime(2026, 12, 22, 12, tzinfo=UTC)


def _neo4j_reachable() -> bool:
    try:
        socket.create_connection(("localhost", 7687), timeout=2).close()
        return True
    except OSError:
        return False


pytestmark = [
    pytest.mark.live_integration("neo4j"),
    pytest.mark.skipif(not _neo4j_reachable(), reason="Neo4j injoignable"),
]


@pytest.fixture
def session():
    from packages.graph.client import Neo4jClient

    with Neo4jClient.get_driver().session() as s:
        s.run("MATCH (n {tenant_id: $t}) DETACH DELETE n", t=TENANT)
        yield s
        s.run("MATCH (n {tenant_id: $t}) DETACH DELETE n", t=TENANT)


def upsert(session, nid: str, sources: list[str], name: str | None = None) -> None:
    """Écriture par la VRAIE requête du GraphWriter."""
    now = datetime.now(UTC).isoformat()
    session.run(
        UPSERT_NODE_CYPHER,
        tenant_id=TENANT,
        external_id=nid.split(":", 1)[1],
        id=nid,
        node_type="SERVER",
        name=name or nid,
        confidence_score=0.9,
        freshness_score=0.9,
        sources=sources,
        created_at=now,
        updated_at=now,
        last_seen=now,
        attributes_json=json.dumps({}),
        tags_json=json.dumps([]),
        native_attrs={},
    )


def seen(*ids: str) -> tuple[set[str], set[str]]:
    return set(ids), {i.split(":", 1)[1] for i in ids}


def state(session, nid: str) -> dict:
    r = session.run(
        "MATCH (n {tenant_id: $t, id: $id}) RETURN labels(n) AS labels, "
        "n.presence_status AS status, n.missed_scans AS missed, n.deleted_at AS deleted_at",
        t=TENANT,
        id=nid,
    ).data()
    assert len(r) == 1, f"{nid}: {len(r)} nœud(s) -- attendu exactement 1"
    return r[0]


def scan(session, seen_by_source, at: datetime, **kw):
    return reconcile_presence(
        session,
        TENANT,
        seen_by_source,
        now=at,
        delete_after_scans=kw.get("scans", 3),
        delete_after=kw.get("age", timedelta(hours=24)),
    )


def _base(session):
    for i in range(6):
        upsert(session, f"servicenow:srv-{i}", ["servicenow"])


def test_absent_node_goes_down_then_deleted_after_both_thresholds(session):
    _base(session)
    present = seen(*(f"servicenow:srv-{i}" for i in range(5)))  # srv-5 a disparu
    scan(session, {"servicenow": present}, T0)
    s = state(session, "servicenow:srv-5")
    assert s["status"] == "missing" and s["missed"] == 1 and "CuzNode" in s["labels"]

    scan(session, {"servicenow": present}, T0 + timedelta(hours=1))
    scan(session, {"servicenow": present}, T0 + timedelta(hours=2))
    s = state(session, "servicenow:srv-5")
    assert s["missed"] == 3 and s["status"] == "missing"  # 3 scans mais < 24 h : PAS supprimé

    report = scan(session, {"servicenow": present}, T0 + timedelta(hours=25))
    s = state(session, "servicenow:srv-5")
    assert s["status"] == "deleted" and s["labels"] == [RETIRED_LABEL]
    assert report.retired == ["servicenow:srv-5"]
    # Exclu de toutes les requêtes :CuzNode (règles, GNN, API), mais rien n'est effacé
    assert (
        session.run(
            "MATCH (n:CuzNode {tenant_id: $t, id: 'servicenow:srv-5'}) RETURN n", t=TENANT
        ).single()
        is None
    )


def test_time_alone_is_not_enough_either(session):
    _base(session)
    present = seen(*(f"servicenow:srv-{i}" for i in range(5)))
    scan(session, {"servicenow": present}, T0)
    scan(session, {"servicenow": present}, T0 + timedelta(days=10))  # 2 scans seulement
    assert state(session, "servicenow:srv-5")["status"] == "missing"


def test_reappearance_after_down_is_automatic(session):
    _base(session)
    all_seen = seen(*(f"servicenow:srv-{i}" for i in range(6)))
    scan(session, {"servicenow": seen(*(f"servicenow:srv-{i}" for i in range(5)))}, T0)
    report = scan(session, {"servicenow": all_seen}, T0 + timedelta(hours=1))
    s = state(session, "servicenow:srv-5")
    assert s["status"] == "present" and s["missed"] == 0
    assert report.reappeared == ["servicenow:srv-5"]


def test_reappearance_after_deleted_restores_label(session):
    _base(session)
    present = seen(*(f"servicenow:srv-{i}" for i in range(5)))
    for h in (0, 1, 2, 25):
        scan(session, {"servicenow": present}, T0 + timedelta(hours=h))
    assert state(session, "servicenow:srv-5")["status"] == "deleted"

    scan(
        session,
        {"servicenow": seen(*(f"servicenow:srv-{i}" for i in range(6)))},
        T0 + timedelta(hours=30),
    )
    s = state(session, "servicenow:srv-5")
    assert (
        s["status"] == "present" and "CuzNode" in s["labels"] and RETIRED_LABEL not in s["labels"]
    )
    assert s["deleted_at"] is None


def test_graphwriter_resurrects_retired_node_without_duplicate(session):
    """Le cas piège : le GraphWriter réécrit un nœud retiré AVANT la réconciliation.
    Sans la restauration du label dans UPSERT_NODE_CYPHER, le MERGE (qui ne voit que
    :CuzNode) créerait un doublon à côté du nœud retiré."""
    _base(session)
    present = seen(*(f"servicenow:srv-{i}" for i in range(5)))
    for h in (0, 1, 2, 25):
        scan(session, {"servicenow": present}, T0 + timedelta(hours=h))
    assert state(session, "servicenow:srv-5")["status"] == "deleted"

    upsert(session, "servicenow:srv-5", ["servicenow"])  # réingestion normale
    s = state(session, "servicenow:srv-5")  # exactement 1 nœud
    assert s["status"] == "present" and s["labels"] == ["CuzNode"]


def test_failed_source_never_makes_anything_disappear(session):
    _base(session)
    for h in (0, 1, 2, 25):
        scan(session, {}, T0 + timedelta(hours=h))  # servicenow en échec (401...) à chaque scan
    assert state(session, "servicenow:srv-5")["status"] == "present"


def test_multi_source_node_needs_all_its_sources_to_succeed_without_it(session):
    _base(session)
    upsert(session, "servicenow:shared", ["servicenow", "kubernetes"])
    others = seen(*(f"servicenow:srv-{i}" for i in range(6)))
    upsert(session, "kubernetes:pod-0", ["kubernetes"])
    k8s = seen("kubernetes:pod-0")

    scan(session, {"servicenow": others}, T0)  # kubernetes en échec : on ne sait pas
    assert state(session, "servicenow:shared")["status"] == "present"

    scan(session, {"servicenow": others, "kubernetes": k8s}, T0 + timedelta(hours=1))
    assert state(session, "servicenow:shared")["status"] == "missing"


def test_guard_source_returning_almost_nothing_marks_nothing(session):
    _base(session)
    report = scan(session, {"servicenow": seen("servicenow:srv-0")}, T0)  # 5/6 absents
    assert "servicenow" in report.skipped_sources
    assert all(state(session, f"servicenow:srv-{i}")["status"] == "present" for i in range(6))


def test_manual_nodes_are_never_touched(session):
    _base(session)
    upsert(session, "manual:bp-Paiement client", ["manual"])
    for h in (0, 1, 2, 25):
        scan(
            session,
            {"servicenow": seen(*(f"servicenow:srv-{i}" for i in range(6)))},
            T0 + timedelta(hours=h),
        )
    assert state(session, "manual:bp-Paiement client")["status"] == "present"


def test_edges_to_retired_nodes_disappear_from_export(session):
    from packages.ml.export.pyg_export import FETCH_EDGES_CYPHER

    _base(session)
    session.run(
        "MATCH (a:CuzNode {tenant_id: $t, id: 'servicenow:srv-0'}), "
        "(b:CuzNode {tenant_id: $t, id: 'servicenow:srv-5'}) "
        "CREATE (a)-[:CUZ_EDGE {tenant_id: $t, id: 'e1', edge_type: 'DEPENDS_ON', "
        "source_id: a.id, target_id: b.id}]->(b)",
        t=TENANT,
    )
    present = seen(*(f"servicenow:srv-{i}" for i in range(5)))
    for h in (0, 1, 2, 25):
        scan(session, {"servicenow": present}, T0 + timedelta(hours=h))
    assert session.run(FETCH_EDGES_CYPHER, tenant_id=TENANT).data() == []
