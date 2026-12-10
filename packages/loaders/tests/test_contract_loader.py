# packages/loaders/tests/test_contract_loader.py
from packages.core.models.enums import EdgeType, NodeType
from packages.loaders.contract_loader import ContractLoader

FIXTURE = "tests/fixtures/acmecorp_contracts.csv"


def _resolver(mapping: dict[str, str | None]):
    return lambda ref: mapping.get(ref)


def test_csv_creates_one_contract_node_per_row_with_official_fields():
    rows = ContractLoader("acmecorp").load_csv(FIXTURE)
    assert len(rows) == 2
    assert all(n.node_type == NodeType.CONTRACT for n, _, _ in rows)
    first, provider_ref, function_ref = rows[0]
    assert first.external_id == "CTR-ACME-0001"
    assert provider_ref == "Acme-Payment-SaaS"
    assert function_ref == "Paiement client"
    assert first.attributes["governing_law_country"] == "FR"
    assert first.attributes["notice_period_tpp_days"] == "60"
    # une colonne vide dans le CSV (termination_reason) ne doit jamais être fabriquée
    assert first.attributes["termination_reason"] is None


def test_events_link_contract_to_provider_and_function():
    loader = ContractLoader("acmecorp")
    resolve = _resolver(
        {
            "Acme-Payment-SaaS": "n-pay",
            "Paiement client": "n-bp-pay",
            "Acme-HR-SaaS": "n-hr",
            "Onboarding fournisseur": "n-bp-hr",
        }
    )
    events, unresolved = loader.build_events(FIXTURE, resolve)
    assert unresolved == []
    nodes = [e.node for e in events if e.node is not None]
    edges = [e.edge for e in events if e.edge is not None]
    assert len(nodes) == 2
    assert len(edges) == 4  # 1 GOVERNED_BY + 1 COVERS par contrat

    governed = [e for e in edges if e.edge_type == EdgeType.GOVERNED_BY]
    covers = [e for e in edges if e.edge_type == EdgeType.COVERS]
    assert {e.target_id for e in governed} == {"n-pay", "n-hr"}
    assert {e.target_id for e in covers} == {"n-bp-pay", "n-bp-hr"}
    assert all(e.source_id.startswith("manual:contract-") for e in governed + covers)


def test_unresolved_provider_is_reported_and_no_link_is_invented():
    loader = ContractLoader("acmecorp")
    events, unresolved = loader.build_events(FIXTURE, _resolver({"Acme-Payment-SaaS": "n-pay"}))
    assert len([e for e in events if e.node is not None]) == 1
    assert len(unresolved) == 1
    assert "Acme-HR-SaaS" in unresolved[0]


def test_node_ids_are_stable_across_loads():
    a = ContractLoader("acmecorp").load_csv(FIXTURE)
    b = ContractLoader("acmecorp").load_csv(FIXTURE)
    assert [n.id for n, _, _ in a] == [n.id for n, _, _ in b]
