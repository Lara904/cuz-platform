# P2.19 (DEC-053) : shadow IT par logs réseau sortants et notes de frais.
import pytest

from packages.connectors.expense.connector import ExpenseConnector
from packages.connectors.network_egress.connector import NetworkEgressConnector
from packages.connectors.saas_catalog.catalog import SaaSCatalog
from packages.core.models.enums import EdgeType, NodeType
from packages.entity_resolution.merger import NodeMerger
from packages.entity_resolution.resolver import DeterministicResolver
from packages.ingestion.normalizer import Normalizer

TENANT = "acmecorp"
EGRESS = "tests/fixtures/acmecorp_network_egress.csv"
EXPENSES = "tests/fixtures/acmecorp_expenses.csv"


def _norm(events):
    normalizer = Normalizer()
    return [n for raw in events for n in normalizer.normalize(raw)]


def test_catalog_matches_domain_suffix_on_label_boundary():
    cat = SaaSCatalog.load()
    assert cat.match_domain("api.notion.com").id == "notion"
    assert cat.match_domain("NOTION.SO").id == "notion"
    assert cat.match_domain("notnotion.com") is None  # pas une frontière de label
    assert cat.match_domain("gitea.acmecorp.local") is None
    assert cat.match_merchant("CANVA* SUBSCRIPTION").id == "canva"
    assert cat.match_merchant("RESTAURANT LE MIDI") is None


@pytest.mark.asyncio
async def test_egress_aggregates_per_vendor_and_counts_unknown_domains():
    connector = NetworkEgressConnector(TENANT, EGRESS)
    usages = {
        e.raw_data["usage"]["vendor_id"]: e.raw_data["usage"] for e in await connector.pull_full()
    }
    assert set(usages) == {"notion", "figma", "hrcloud", "wetransfer"}
    assert usages["notion"]["hits"] == 3
    assert usages["notion"]["source_ip_count"] == 2
    assert usages["notion"]["domains"] == ["api.notion.com", "notion.so", "www.notion.so"]
    assert {
        "gitea.acmecorp.local",
        "updates.ubuntu.com",
        "notnotion.com",
    } == connector.unmatched_domains


@pytest.mark.asyncio
async def test_egress_rejects_malformed_file(tmp_path):
    bad = tmp_path / "bad.csv"
    bad.write_text("ts,host\n1,a.com\n")
    with pytest.raises(ValueError, match="colonnes manquantes"):
        await NetworkEgressConnector(TENANT, str(bad)).pull_full()


@pytest.mark.asyncio
async def test_expense_keeps_only_recurring_subscriptions():
    connector = ExpenseConnector(TENANT, EXPENSES)
    subs = {
        e.raw_data["subscription"]["vendor_id"]: e.raw_data["subscription"]
        for e in await connector.pull_full()
    }
    assert set(subs) == {"notion", "canva"}  # figma : un seul paiement -> pas un abonnement
    assert subs["notion"]["months"] == ["2026-09", "2026-10", "2026-11"]
    assert subs["notion"]["total_amount"] == 288.0
    assert subs["notion"]["payers"] == ["djana.dev@acmecorp.example"]
    assert connector.one_off_vendors == {"figma"}
    assert connector.unmatched_merchants == {"RESTAURANT LE MIDI"}


@pytest.mark.asyncio
async def test_both_sources_converge_on_one_application_node():
    """Critère P2.19 : les deux sources croisées sur un seul nœud APPLICATION."""
    egress = _norm(await NetworkEgressConnector(TENANT, EGRESS).pull_full())
    expense = _norm(await ExpenseConnector(TENANT, EXPENSES).pull_full())
    notion = [
        ev.node for ev in egress + expense if ev.node is not None and ev.node.name == "Notion"
    ]
    assert len(notion) == 2
    assert {n.id for n in notion} == {"saas:notion"}  # même id, quelle que soit la source
    assert {n.external_id for n in notion} == {"saas/notion"}
    assert all(n.node_type == NodeType.APPLICATION for n in notion)
    merger = NodeMerger(DeterministicResolver())
    merger.merge_or_create(notion[0])
    merged = merger.merge_or_create(notion[1])
    assert sorted(merged.sources) == ["expense", "network_egress"]
    assert merged.id == "saas:notion"
    assert merged.attributes["egress_hits"] == 3 and merged.attributes["expense_payer_count"] == 1
    assert merged.attributes["vendor"] == "Notion Labs"


@pytest.mark.asyncio
async def test_expense_payer_becomes_owned_by_edge_resolved_by_upn():
    events = _norm(await ExpenseConnector(TENANT, EXPENSES).pull_full())
    edges = [ev.matched_edge for ev in events if ev.matched_edge is not None]
    notion_edge = next(e for e in edges if e.source.id == "saas:notion")
    assert notion_edge.edge_type == EdgeType.OWNED_BY.value
    assert notion_edge.target.match.upn_local_part == "djana.dev"
    assert notion_edge.target.match.node_types == ["USER"]
