# packages/ml/synthetic/tests/test_generate_synthetic_graph.py
from collections import Counter

import pytest

from packages.ml.synthetic.generate_synthetic_graph import (
    DEFAULT_SYNTHETIC_TENANT_ID,
    generate_synthetic_graph,
)


def test_generates_exactly_the_requested_number_of_nodes():
    graph = generate_synthetic_graph(n_nodes=500, seed=1)
    assert len(graph.nodes) == 500


def test_tenant_id_always_distinct_from_real_tenant():
    with pytest.raises(ValueError):
        generate_synthetic_graph(n_nodes=10, seed=1, tenant_id="acmecorp")


def test_tenant_id_default_is_never_acmecorp():
    graph = generate_synthetic_graph(n_nodes=10, seed=1)
    for node in graph.nodes:
        assert node.tenant_id == DEFAULT_SYNTHETIC_TENANT_ID
        assert node.tenant_id != "acmecorp"
    for edge in graph.edges:
        assert edge.tenant_id != "acmecorp"


def test_reproducible_at_identical_seed():
    g1 = generate_synthetic_graph(n_nodes=300, seed=7)
    g2 = generate_synthetic_graph(n_nodes=300, seed=7)
    assert [n.name for n in g1.nodes] == [n.name for n in g2.nodes]
    assert [(e.source_id, e.target_id) for e in g1.edges] == [
        (e.source_id, e.target_id) for e in g2.edges
    ]


def test_different_seed_produces_a_different_graph():
    g1 = generate_synthetic_graph(n_nodes=300, seed=1)
    g2 = generate_synthetic_graph(n_nodes=300, seed=2)
    assert [n.node_type for n in g1.nodes] != [n.node_type for n in g2.nodes]


def test_all_edges_reference_existing_node_ids():
    graph = generate_synthetic_graph(n_nodes=800, seed=3)
    node_ids = {n.id for n in graph.nodes}
    for edge in graph.edges:
        assert edge.source_id in node_ids
        assert edge.target_id in node_ids


def test_degree_distribution_is_heavy_tailed():
    """barabasi_albert_graph produit un attachement préférentiel : le top 1%
    des nœuds (par degré) doit concentrer sensiblement plus que 1% des
    connexions totales -- propriété testée, pas seulement supposée de l'usage
    de barabasi_albert_graph."""
    graph = generate_synthetic_graph(n_nodes=3000, seed=5)
    degree: Counter[str] = Counter()
    for edge in graph.edges:
        degree[edge.source_id] += 1
        degree[edge.target_id] += 1
    total_degree = sum(degree.values())
    top_1pct_n = max(1, len(graph.nodes) // 100)
    top_1pct_degree = sum(d for _, d in degree.most_common(top_1pct_n))
    assert top_1pct_degree / total_degree > 0.05  # très au-delà du 1% attendu uniforme


def test_generation_on_small_n_does_not_crash_when_n_below_edges_per_new_node():
    """barabasi_albert_graph exige m < n ; m est réduit automatiquement pour
    un petit n plutôt que de lever une erreur sur un cas de test légitime."""
    graph = generate_synthetic_graph(n_nodes=2, seed=1)
    assert len(graph.nodes) == 2


def test_rejects_n_nodes_below_one():
    with pytest.raises(ValueError):
        generate_synthetic_graph(n_nodes=0, seed=1)


def test_node_names_are_synthetic_and_never_collide_with_a_prefix_convention_alone():
    """Les noms sont préfixés SYNTHETIC- pour lisibilité humaine, mais ce n'est
    PAS le mécanisme de sécurité (cf. DEC-025 dans Guide 3A, repris ici) --
    seul tenant_id distingue réel et synthétique. Ce test vérifie seulement la
    lisibilité, pas une garantie de sécurité."""
    graph = generate_synthetic_graph(n_nodes=5, seed=1)
    assert all(n.name.startswith("SYNTHETIC-") for n in graph.nodes)
