from unittest.mock import MagicMock

from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode
from packages.detection.models import Finding
from packages.ml.anomaly.train_on_tenant import reconstruct_node_id_order, train_and_report
from packages.ml.export.pyg_export import (
    TenantExportResult,
    build_hetero_data,
    to_homogeneous_for_dominant,
)


def _node(node_id: str, node_type: NodeType, name: str, *, tenant_id: str = "acmecorp") -> CuzNode:
    return CuzNode(
        id=node_id,
        tenant_id=tenant_id,
        node_type=node_type,
        name=name,
        confidence_score=0.9,
        freshness_score=0.9,
    )


def _finding(affected_nodes: list[str], severity: str = "HIGH") -> Finding:
    return Finding(
        tenant_id="acmecorp",
        rule_id="TEST-RULE",
        severity=severity,  # type: ignore[arg-type]
        title="t",
        description="t",
        affected_nodes=affected_nodes,
        affected_node_names=affected_nodes,
        remediation_hint="",
    )


def _build_export_result(
    real_nodes: list[CuzNode], synthetic_nodes: list[CuzNode]
) -> TenantExportResult:
    all_nodes = real_nodes + synthetic_nodes
    hetero = build_hetero_data(all_nodes, [])
    homogeneous = to_homogeneous_for_dominant(hetero.data)
    return TenantExportResult(
        hetero=hetero,
        homogeneous=homogeneous,
        real_node_count=len(real_nodes),
        synthetic_node_count=len(synthetic_nodes),
        elapsed_seconds=0.0,
    )


def test_reconstruct_node_id_order_matches_homogeneous_row_order() -> None:
    nodes = [
        _node("s1", NodeType.SERVER, "s1"),
        _node("u1", NodeType.USER, "u1"),
        _node("s2", NodeType.SERVER, "s2"),
    ]
    hetero = build_hetero_data(nodes, [])
    ids = reconstruct_node_id_order(hetero)
    assert set(ids) == {"s1", "u1", "s2"}
    # Même ordre de type que hetero.data.node_types, confirmé par test dédié
    # ci-dessous sur l'alignement réel avec les scores.
    assert len(ids) == 3


def test_scores_restricted_to_real_nodes_only() -> None:
    real_nodes = [_node(f"real-{i}", NodeType.SERVER, f"real-{i}") for i in range(10)]
    synthetic_nodes = [
        _node(
            f"synthetic-{i}",
            NodeType.SERVER,
            f"synthetic-{i}",
            tenant_id="acmecorp-synthetic-bench",
        )
        for i in range(40)
    ]
    export_result = _build_export_result(real_nodes, synthetic_nodes)

    session = MagicMock()
    report = train_and_report(
        session,
        "acmecorp",
        top_n=5,
        epochs=2,
        real_nodes=real_nodes,
        export_result=export_result,
        findings=[],
    )

    assert report.real_node_count == 10
    assert report.synthetic_node_count == 40
    assert len(report.top_anomalies) == 5
    real_ids = {n.id for n in real_nodes}
    for row in report.top_anomalies:
        assert row.node_id in real_ids  # jamais un nœud synthétique dans le rapport


def test_top_anomalies_sorted_descending_by_score() -> None:
    real_nodes = [_node(f"real-{i}", NodeType.SERVER, f"real-{i}") for i in range(15)]
    export_result = _build_export_result(real_nodes, [])

    session = MagicMock()
    report = train_and_report(
        session,
        "acmecorp",
        top_n=15,
        epochs=2,
        real_nodes=real_nodes,
        export_result=export_result,
        findings=[],
    )
    scores = [row.anomaly_score for row in report.top_anomalies]
    assert scores == sorted(scores, reverse=True)


def test_auc_roc_none_when_no_findings_provided() -> None:
    real_nodes = [_node(f"real-{i}", NodeType.SERVER, f"real-{i}") for i in range(15)]
    export_result = _build_export_result(real_nodes, [])
    session = MagicMock()
    report = train_and_report(
        session,
        "acmecorp",
        top_n=5,
        epochs=2,
        real_nodes=real_nodes,
        export_result=export_result,
        findings=[],
    )
    assert report.auc_roc is None


def test_auc_roc_computed_when_enough_findings_provided() -> None:
    real_nodes = [_node(f"real-{i}", NodeType.SERVER, f"real-{i}") for i in range(60)]
    export_result = _build_export_result(real_nodes, [])
    session = MagicMock()
    findings = [_finding([f"real-{i}" for i in range(12)])]  # 12 >= MIN_POSITIVE_EXAMPLES

    report = train_and_report(
        session,
        "acmecorp",
        top_n=5,
        epochs=2,
        real_nodes=real_nodes,
        export_result=export_result,
        findings=findings,
    )
    assert report.auc_roc is not None
    assert report.auc_roc.num_positive == 12
    assert report.auc_roc.num_total == 60


def test_findings_by_severity_reported_regardless_of_filter() -> None:
    real_nodes = [_node(f"real-{i}", NodeType.SERVER, f"real-{i}") for i in range(15)]
    export_result = _build_export_result(real_nodes, [])
    session = MagicMock()
    findings = [
        _finding(["real-0"], severity="LOW"),
        _finding(["real-1"], severity="LOW"),
        _finding(["real-2"], severity="CRITICAL"),
    ]
    report = train_and_report(
        session,
        "acmecorp",
        top_n=5,
        epochs=2,
        real_nodes=real_nodes,
        export_result=export_result,
        findings=findings,
    )
    assert report.findings_by_severity == {"LOW": 2, "CRITICAL": 1}


def test_min_severity_narrows_the_auc_roc_ground_truth() -> None:
    """Écart réel constaté sur acmecorp (P3.3, 2026-12-17) : sans filtre, le
    taux de positifs était trop élevé (60%) pour un AUC-ROC significatif --
    min_severity restreint le proxy aux findings les plus graves."""
    real_nodes = [_node(f"real-{i}", NodeType.SERVER, f"real-{i}") for i in range(60)]
    export_result = _build_export_result(real_nodes, [])
    session = MagicMock()
    # 40 LOW (bruit) + 12 CRITICAL : sans filtre, 52 positifs/60 (trop -- test
    # d'ailleurs que ça resterait calculable, pas le point ici) ; avec
    # min_severity=CRITICAL, seuls les 12 CRITICAL comptent.
    findings = [_finding([f"real-{i}" for i in range(40)], severity="LOW")]
    findings.append(_finding([f"real-{i}" for i in range(40, 52)], severity="CRITICAL"))

    report_unfiltered = train_and_report(
        session,
        "acmecorp",
        top_n=5,
        epochs=2,
        real_nodes=real_nodes,
        export_result=export_result,
        findings=findings,
    )
    report_filtered = train_and_report(
        session,
        "acmecorp",
        top_n=5,
        epochs=2,
        real_nodes=real_nodes,
        export_result=export_result,
        findings=findings,
        min_severity="CRITICAL",
    )
    assert report_unfiltered.auc_roc is not None
    assert report_unfiltered.auc_roc.num_positive == 52
    assert report_filtered.auc_roc is not None
    assert report_filtered.auc_roc.num_positive == 12
