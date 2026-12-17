import numpy as np
import pytest

from packages.detection.models import Finding
from packages.ml.anomaly.evaluate import (
    MIN_POSITIVE_EXAMPLES,
    compute_auc_roc,
    node_ids_with_known_findings,
)


def _finding(affected_nodes: list[str]) -> Finding:
    return Finding(
        tenant_id="acmecorp",
        rule_id="TEST-RULE",
        severity="HIGH",
        title="test",
        description="test",
        affected_nodes=affected_nodes,
        affected_node_names=affected_nodes,
        remediation_hint="",
    )


def test_node_ids_with_known_findings_unions_affected_nodes() -> None:
    findings = [_finding(["n1", "n2"]), _finding(["n2", "n3"])]
    assert node_ids_with_known_findings(findings) == {"n1", "n2", "n3"}


def test_node_ids_with_known_findings_empty_list() -> None:
    assert node_ids_with_known_findings([]) == set()


def test_raises_on_mismatched_lengths() -> None:
    with pytest.raises(ValueError):
        compute_auc_roc(np.array([0.1, 0.2]), ["n1"], {"n1"})


def test_returns_none_below_minimum_positive_examples() -> None:
    node_ids = [f"n{i}" for i in range(100)]
    scores = np.random.RandomState(0).rand(100)
    known = set(node_ids[: MIN_POSITIVE_EXAMPLES - 1])  # juste sous le seuil
    assert compute_auc_roc(scores, node_ids, known) is None


def test_returns_none_when_all_nodes_are_positive() -> None:
    """Une seule classe présente -- roc_auc_score non défini, jamais un calcul trompeur."""
    node_ids = [f"n{i}" for i in range(20)]
    scores = np.random.RandomState(0).rand(20)
    assert compute_auc_roc(scores, node_ids, set(node_ids)) is None


def test_perfect_separation_gives_auc_of_one() -> None:
    node_ids = [f"n{i}" for i in range(40)]
    known = set(node_ids[:15])  # 15 positifs, au-dessus du seuil
    scores = np.array([2.0 if nid in known else 1.0 for nid in node_ids])
    result = compute_auc_roc(scores, node_ids, known)
    assert result is not None
    assert result.auc_roc == 1.0
    assert result.num_positive == 15
    assert result.num_total == 40


def test_random_scores_give_auc_near_half_on_average() -> None:
    rng = np.random.RandomState(1)
    node_ids = [f"n{i}" for i in range(200)]
    known = set(node_ids[:30])
    scores = rng.rand(200)  # aucun lien avec `known` -- signal nul attendu
    result = compute_auc_roc(scores, node_ids, known)
    assert result is not None
    assert 0.3 < result.auc_roc < 0.7  # large marge, pas un seuil fragile au bruit
