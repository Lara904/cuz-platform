"""DEC-053 (P2.19-P2.24) contre un VRAI Neo4j : enrichissements, arêtes par correspondance,
SHADOW-IT à deux niveaux, SECRET-STALE-001, IAM cloud -> IAM-PRIV-NO-MFA-001.

Événements produits par les vrais connecteurs (fixtures AcmeCorp) et le vrai Normalizer,
écrits par le vrai GraphWriter (process_event). Ignoré si Neo4j est injoignable ; exécuté par
le job « Integration Tests » de la CI (Neo4j 5.18). Tenant jetable, nettoyé avant/après."""

import json
import socket
from datetime import UTC, datetime
from unittest.mock import MagicMock

import pytest

from packages.connectors.cloud_generic.connector import CloudGenericConnector
from packages.connectors.ea_tool.connector import EAToolConnector
from packages.connectors.expense.connector import ExpenseConnector
from packages.connectors.network_egress.connector import NetworkEgressConnector
from packages.core.models.events import EventType, RawEvent
from packages.detection.rules import make_rule
from packages.detection.rules.iam import IAM_PRIV_NO_MFA_001
from packages.detection.rules.secrets import SECRET_STALE_001
from packages.detection.rules.shadow_it import SHADOW_IT_001
from packages.entity_resolution.merger import NodeMerger
from packages.entity_resolution.owner_linker import OwnerLinker
from packages.entity_resolution.resolver import DeterministicResolver
from packages.graph.enrichment import MatchReport
from packages.graph.writer import GraphWriter
from packages.ingestion.normalizer import Normalizer

TENANT = "exhaustivity-test"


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


def _writer() -> GraphWriter:
    w = object.__new__(GraphWriter)
    w.resolver = DeterministicResolver()
    w.merger = NodeMerger(w.resolver)
    w.owner_linker = OwnerLinker(owner_mapping={})
    w._pending_repos = {}
    w.producer = MagicMock()  # mutations : pas de Kafka dans ce test
    w.mutation_delivery_failures = 0
    w.match_report = MatchReport()
    return w


def _raw(source: str, data: dict) -> RawEvent:
    return RawEvent(
        event_id=f"e-{id(data)}",
        tenant_id=TENANT,
        source=source,
        event_type=EventType.NODE_UPDATED,
        timestamp=datetime.now(UTC),
        raw_data=data,
    )


async def _pull(connector) -> list[RawEvent]:
    connector.tenant_id = TENANT
    return await connector.pull_full()


def _ingest(session, writer: GraphWriter, raws: list[RawEvent]) -> None:
    """Comme un scan complet : nœuds, puis arêtes, puis correspondances."""
    normalized = [ne for r in raws for ne in Normalizer().normalize(r)]
    order = sorted(normalized, key=lambda ne: 0 if ne.node else 1 if ne.edge else 2)
    for ne in order:
        writer.process_event(session, ne.model_dump_json().encode())


def _cmdb(name: str, table: str = "cmdb_ci_appl", **extra) -> RawEvent:
    return _raw(
        "servicenow",
        {
            "table": table,
            "record": {"sys_id": f"sys-{name}", "name": name, "sys_class_name": table, **extra},
        },
    )


def _user(uid: str, upn: str, mfa: bool) -> RawEvent:
    return _raw(
        "entra_id",
        {
            "object_type": "user",
            "record": {
                "id": uid,
                "displayName": upn.split("@")[0],
                "userPrincipalName": upn,
                "accountEnabled": True,
                "has_mfa": mfa,
            },
        },
    )


def _enrich_secrets(app: str, stale: int) -> RawEvent:
    return _raw(
        "secrets_manager",
        {
            "object_type": "application_secrets",
            "group": {
                "application": app,
                "secrets": [{"path": f"secret/{app}/k", "age_days": 300.0, "stale": stale > 0}],
                "secret_count": 1,
                "stale_secret_count": stale,
                "oldest_secret_age_days": 300.0,
                "stale_threshold_days": 180.0,
            },
        },
    )


@pytest.mark.asyncio
async def test_enrichment_survives_a_rescan_of_the_owning_source(session):
    writer = _writer()
    _ingest(session, writer, [_cmdb("billing-api"), _enrich_secrets("billing-api", 1)])
    _ingest(session, writer, [_cmdb("billing-api")])  # la CMDB réécrit attributes/sources
    row = session.run(
        "MATCH (n:CuzNode {tenant_id: $t, name: 'billing-api'}) "
        "RETURN n.enrichments AS e, n.stale_secret_count AS s, n.sources AS src",
        t=TENANT,
    ).single()
    assert json.loads(row["e"])["secrets"]["source"] == "secrets_manager"
    assert row["s"] == 1 and row["src"] == ["servicenow"]  # source propriétaire inchangée
    findings = make_rule(SECRET_STALE_001)(session, TENANT)
    assert [f.affected_node_names for f in findings] == [["billing-api"]]


@pytest.mark.asyncio
async def test_ambiguous_target_is_never_enriched(session):
    writer = _writer()
    _ingest(
        session, writer, [_cmdb("reporting"), _cmdb("Reporting", table="cmdb_ci_appl", sys_id="x")]
    )
    _ingest(session, writer, [_enrich_secrets("reporting", 1)])
    assert writer.match_report.unresolved["secrets"][0].startswith("ambigu")
    assert make_rule(SECRET_STALE_001)(session, TENANT) == []


@pytest.mark.asyncio
async def test_ea_import_enriches_known_apps_and_creates_only_the_unknown_one(session):
    writer = _writer()
    apps = [
        "backend",
        "frontend",
        "data-pipeline",
        "billing-api",
        "crm-core",
        "reporting",
        "auth-gateway",
        "notification-svc",
        "identity-sync",
    ]
    _ingest(
        session,
        writer,
        [_cmdb(a) for a in apps]
        + [
            _cmdb(
                "Acme-Customer-Portal",
                table="cmdb_ci_service",
                business_criticality="1 - most critical",
            )
        ],
    )
    ea = await _pull(EAToolConnector(TENANT, "tests/fixtures/acmecorp_ea_export.json"))
    _ingest(session, writer, ea)
    assert writer.match_report.enriched["ea_tool"] == 10
    assert writer.match_report.created_fallback["ea_tool"] == 1  # Legacy Fax Gateway
    rate = 10 / 11
    assert rate >= 0.90  # critère du plan : >= 90 % de correspondance automatique
    crit = session.run(
        "MATCH (n:CuzNode {tenant_id: $t, name: 'billing-api'}) RETURN n.ea_criticality AS c",
        t=TENANT,
    ).single()["c"]
    assert crit == "mission_critical"
    flows = session.run(
        "MATCH ()-[r:CUZ_EDGE {tenant_id: $t, edge_type: 'TRANSFERS_TO'}]->() RETURN count(r) AS c",
        t=TENANT,
    ).single()["c"]
    assert flows == 5  # dont le flux depuis l'application EA seule (nœud de repli)
    # Deuxième import : le nœud de repli ne rend pas la cible ambiguë
    writer2 = _writer()
    _ingest(session, writer2, ea)
    assert writer2.match_report.enriched["ea_tool"] == 10 and not writer2.match_report.unresolved


@pytest.mark.asyncio
async def test_saas_discovery_two_levels_and_declared_vendor_excluded(session):
    writer = _writer()
    raws = [
        _user("u-djana", "djana.dev@acmecorp.example", mfa=False),
        _cmdb(
            "Acme-HR-SaaS", table="cmdb_ci_service", u_vendor_type="third_party", vendor="HRCloud"
        ),
        _raw(
            "minio",
            {"bucket_name": "acmecorp-internal", "is_public": False, "tags": {}, "objects": []},
        ),
    ]
    raws += await _pull(
        NetworkEgressConnector(TENANT, "tests/fixtures/acmecorp_network_egress.csv")
    )
    raws += await _pull(ExpenseConnector(TENANT, "tests/fixtures/acmecorp_expenses.csv"))
    _ingest(session, writer, raws)
    notion = session.run(
        "MATCH (n:CuzNode {tenant_id: $t, id: 'saas:notion'}) RETURN n.sources AS s", t=TENANT
    ).single()
    assert sorted(notion["s"]) == ["expense", "network_egress"]  # un seul nœud, deux sources
    owned = session.run(
        "MATCH (a {id: 'saas:notion'})-[r:CUZ_EDGE {edge_type: 'OWNED_BY'}]->(u) "
        "WHERE a.tenant_id = $t RETURN u.id AS u",
        t=TENANT,
    ).single()
    assert owned["u"] == "entra_id:u-djana"
    levels = {
        f.affected_node_names[0]: f.metadata["shadow_level"]
        for f in make_rule(SHADOW_IT_001)(session, TENANT)
    }
    assert levels["Notion"] == "external_only"
    assert levels["acmecorp-internal"] == "not_in_cmdb"
    assert "HRCloud" not in levels  # éditeur déjà déclaré en CMDB (Acme-HR-SaaS)


@pytest.mark.asyncio
async def test_subscription_owner_without_mfa_is_flagged_by_existing_rule(session):
    """P2.20 + DEC-052 : l'IAM Azure alimente IAM-PRIV-NO-MFA-001 sans règle nouvelle."""
    writer = _writer()
    raws = [_user("11111111-0000-0000-0000-00000000d1a7", "djana.dev@acmecorp.example", mfa=False)]
    raws += await _pull(
        CloudGenericConnector(
            TENANT, "azure", fixtures_path="tests/fixtures/cloud_generic/azure_resource_graph.json"
        )
    )
    _ingest(session, writer, raws)
    findings = make_rule(IAM_PRIV_NO_MFA_001)(session, TENANT)
    assert len(findings) == 1
    assert findings[0].metadata["admin_roles"] == ["Owner @ account"]
