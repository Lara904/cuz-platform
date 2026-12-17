import numpy as np
import pytest

from packages.detection.models import Finding, Severity
from packages.ml.anomaly.evaluate import (
    MIN_POSITIVE_EXAMPLES,
    compute_auc_roc,
    findings_count_by_severity,
    node_ids_with_known_findings,
)


def _finding(affected_nodes: list[str], severity: Severity = "HIGH") -> Finding:
    return Finding(
        tenant_id="acmecorp",
        rule_id="TEST-RULE",
        severity=severity,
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


def test_min_severity_filters_out_lower_severity_findings() -> None:
    findings = [
        _finding(["n1"], severity="INFO"),
        _finding(["n2"], severity="LOW"),
        _finding(["n3"], severity="MEDIUM"),
        _finding(["n4"], severity="HIGH"),
        _finding(["n5"], severity="CRITICAL"),
    ]
    assert node_ids_with_known_findings(findings, min_severity="HIGH") == {"n4", "n5"}
    assert node_ids_with_known_findings(findings, min_severity="CRITICAL") == {"n5"}
    assert node_ids_with_known_findings(findings, min_severity="INFO") == {
        "n1",
        "n2",
        "n3",
        "n4",
        "n5",
    }


def test_min_severity_none_keeps_historical_unfiltered_behavior() -> None:
    findings = [_finding(["n1"], severity="INFO"), _finding(["n2"], severity="CRITICAL")]
    assert node_ids_with_known_findings(findings) == {"n1", "n2"}
    assert node_ids_with_known_findings(findings, min_severity=None) == {"n1", "n2"}


def test_a_node_with_both_a_low_and_a_high_finding_counts_once_filtered() -> None:
    """Un même nœud peut avoir plusieurs findings de sévérités différentes --
    il reste "positif" dès qu'au moins un finding atteint le seuil."""
    findings = [_finding(["n1"], severity="LOW"), _finding(["n1"], severity="CRITICAL")]
    assert node_ids_with_known_findings(findings, min_severity="CRITICAL") == {"n1"}
    assert node_ids_with_known_findings(findings, min_severity="HIGH") == {"n1"}


def test_findings_count_by_severity() -> None:
    findings = [
        _finding(["n1"], severity="HIGH"),
        _finding(["n2"], severity="HIGH"),
        _finding(["n3"], severity="LOW"),
    ]
    assert findings_count_by_severity(findings) == {"HIGH": 2, "LOW": 1}
    assert findings_count_by_severity([]) == {}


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
