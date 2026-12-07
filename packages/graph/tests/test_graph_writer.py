# packages/graph/tests/test_graph_writer.py
#
# Les 3 tests marqués `requires_live_graph_data` ci-dessous vérifient le contenu réel du graphe
# AcmeCorp (nombre de nœuds, arêtes DEPENDS_ON, utilisateurs sans MFA) : ils ne peuvent passer que
# sur un Neo4j déjà peuplé par un run_scan.py local contre les vrais connecteurs (ServiceNow,
# Entra ID...). Le Neo4j démarré par le job "Integration Tests" de la CI GitHub Actions est
# toujours vide (seul le schéma lui est appliqué) -- jamais lancés automatiquement, donc, mais
# toujours là pour vérifier à la main (`pytest packages/graph/tests/ -v`) depuis ton environnement
# local après un scan réel.
import pytest

from packages.graph.client import Neo4jClient

TENANT = "acmecorp"


def test_neo4j_connection():
    driver = Neo4jClient.get_driver()
    with driver.session() as session:
        result = session.run("RETURN 1 AS ok")
        assert result.single()["ok"] == 1


@pytest.mark.requires_live_graph_data
def test_node_count_after_ingestion():
    """Après P1.7 complet : >200 nœuds AcmeCorp dans le graphe."""
    driver = Neo4jClient.get_driver()
    with driver.session() as session:
        result = session.run("MATCH (n:CuzNode {tenant_id: $t}) RETURN count(n) AS cnt", t=TENANT)
        count = result.single()["cnt"]
        assert count > 200


@pytest.mark.requires_live_graph_data
def test_edge_upsert_creates_relationship():
    """Après un cycle normalize -> upsert, l'arête DEPENDS_ON existe."""
    driver = Neo4jClient.get_driver()
    with driver.session() as session:
        result = session.run(
            "MATCH ()-[r:CUZ_EDGE {tenant_id:$t, edge_type:'DEPENDS_ON'}]->() "
            "RETURN count(r) AS cnt",
            t=TENANT,
        )
        assert result.single()["cnt"] > 0


@pytest.mark.requires_live_graph_data
def test_native_attrs_promoted_on_user_node():
    """has_mfa doit être filtrable comme propriété native, pas seulement
    dans le blob attributes JSON."""
    driver = Neo4jClient.get_driver()
    with driver.session() as session:
        result = session.run(
            "MATCH (n:CuzNode {tenant_id:$t, node_type:'USER'}) "
            "WHERE n.has_mfa = false RETURN count(n) AS cnt",
            t=TENANT,
        )
        assert result.single()["cnt"] > 0
