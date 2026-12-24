# P2.23 (DEC-053) : outil d'architecture d'entreprise -> enrichissement, flux, processus.
import pytest

from packages.connectors.ea_tool.connector import EAToolConnector
from packages.core.models.enums import EdgeType
from packages.graph.enrichment import normalize_name
from packages.graph.presence import seen_identifiers
from packages.ingestion.normalizer import Normalizer

EXPORT = "tests/fixtures/acmecorp_ea_export.json"


async def _events(path=EXPORT):
    return [
        n
        for r in await EAToolConnector("acmecorp", path).pull_full()
        for n in Normalizer().normalize(r)
    ]


def test_name_normalisation_matches_cmdb_spelling():
    assert normalize_name("Billing API") == normalize_name("billing-api") == "billingapi"
    assert normalize_name("Acme Customer Portal") == normalize_name("Acme-Customer-Portal")
    assert normalize_name("Legacy Fax Gateway") != normalize_name("legacy-fax")


@pytest.mark.asyncio
async def test_applications_are_enrichments_with_a_fallback_node():
    events = await _events()
    enrich = {ev.enrichment.target.name: ev.enrichment for ev in events if ev.enrichment}
    assert len(enrich) == 11
    billing = enrich["Billing API"]
    assert billing.key == "ea_tool" and billing.target.normalize_name is True
    assert billing.target.node_types == ["APPLICATION", "BUSINESS_FUNCTION"]
    assert billing.target.exclude_only_source == "ea_tool"  # son propre repli ne rend pas ambigu
    assert billing.native == {"ea_criticality": "mission_critical", "ea_lifecycle": "active"}
    fallback = billing.fallback_node
    assert fallback.id == "ea_tool:ea/EA-004" and fallback.sources == ["ea_tool"]
    assert all(ev.node is None for ev in events)  # aucun nœud écrit d'office


@pytest.mark.asyncio
async def test_fallback_nodes_count_as_seen_for_presence():
    ids, ext = seen_identifiers(await _events())
    assert "ea_tool:ea/EA-011" in ids and "ea/EA-011" in ext


@pytest.mark.asyncio
async def test_interfaces_and_process_links_are_matched_edges():
    events = await _events()
    edges = [ev.matched_edge for ev in events if ev.matched_edge]
    flows = [e for e in edges if e.edge_type == EdgeType.TRANSFERS_TO.value]
    assert len(flows) == 5
    first = flows[0]
    assert (first.source.match.name, first.target.match.name) == ("Frontend", "Backend")
    assert first.attributes == {"data_object": "commandes client", "protocol": "REST"}
    supports = [e for e in edges if e.edge_type == EdgeType.SUPPORTS.value]
    assert {e.target.match.name for e in supports} == {"Facturation interne", "Paiement client"}
    assert all(e.target.match.node_types == ["BUSINESS_PROCESS"] for e in supports)


@pytest.mark.asyncio
async def test_csv_export_is_supported_and_validated(tmp_path):
    good = tmp_path / "apps.csv"
    good.write_text(
        "id,name,criticality,lifecycle,owner\nX1,Reporting,administrative,active,Data\n"
    )
    events = await _events(str(good))
    assert [ev.enrichment.target.name for ev in events] == ["Reporting"]
    bad = tmp_path / "bad.csv"
    bad.write_text("name\nReporting\n")
    with pytest.raises(ValueError, match="colonnes manquantes"):
        await _events(str(bad))
