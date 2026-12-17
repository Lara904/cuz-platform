"""P3.3 : one-shot qui entraîne DOMINANT sur le graphe réel (+ synthétique
volumétrique, cf. packages/ml/export/pyg_export.py::export_tenant_graph) d'un
tenant, restreint les scores et l'évaluation aux nœuds RÉELS uniquement
(jamais les nœuds synthétiques, qui n'ont ni finding ni sens métier), et
produit un rapport des N nœuds réels les plus anormaux pour revue humaine --
substitut documenté à la « validation par l'équipe cyber » du critère de
sortie du plan (cf. docstring de train_dominant.py) : dans ce projet solo,
Lara est cette équipe.

Les findings réels viennent de packages.detection.runner.DetectionRunner
directement, PAS de l'API REST (cf. docstring de evaluate.py -- les findings
n'y sont jamais persistés durablement).

Usage :
    python -m packages.ml.anomaly.train_on_tenant --tenant acmecorp --top 20
"""

import argparse
import logging
from dataclasses import dataclass

import numpy as np
from neo4j import Session

from packages.core.models.node import CuzNode
from packages.detection.models import Finding, Severity
from packages.detection.runner import DetectionRunner
from packages.graph.client import Neo4jClient
from packages.ml.anomaly.evaluate import (
    AucRocResult,
    compute_auc_roc,
    findings_count_by_severity,
    node_ids_with_known_findings,
)
from packages.ml.anomaly.train_dominant import DEFAULT_EPOCHS, train_dominant
from packages.ml.export.pyg_export import (
    HeteroExportResult,
    TenantExportResult,
    export_tenant_graph,
    fetch_nodes,
)

logger = logging.getLogger(__name__)


@dataclass
class AnomalyRow:
    node_id: str
    name: str
    node_type: str
    anomaly_score: float


@dataclass
class TenantAnomalyReport:
    real_node_count: int
    synthetic_node_count: int
    top_anomalies: list[AnomalyRow]
    auc_roc: AucRocResult | None
    findings_by_severity: dict[str, int]


def reconstruct_node_id_order(hetero_result: HeteroExportResult) -> list[str]:
    """Reconstruit, dans le MÊME ORDRE que les lignes de data.x après
    to_homogeneous_for_dominant(), la liste des node_id d'origine.

    Vérifié empiriquement (pas supposé) : HeteroData.to_homogeneous()
    concatène les types dans l'ordre de hetero_result.data.node_types, et
    préserve l'ordre interne à chaque type -- donc concaténer
    node_ids_by_type dans ce même ordre reconstruit exactement l'alignement
    ligne-à-ligne avec data.x/data.node_type.
    """
    ids: list[str] = []
    for node_type in hetero_result.data.node_types:
        ids.extend(hetero_result.node_ids_by_type[node_type])
    return ids


def train_and_report(
    session: Session,
    tenant_id: str,
    *,
    top_n: int = 20,
    epochs: int = DEFAULT_EPOCHS,
    real_nodes: list[CuzNode] | None = None,
    export_result: TenantExportResult | None = None,
    findings: list[Finding] | None = None,
    min_severity: Severity | None = None,
    **train_kwargs: object,
) -> TenantAnomalyReport:
    """`real_nodes`/`export_result`/`findings` injectables pour les tests
    (évite une dépendance à un Neo4j réel) -- sinon lus/calculés via `session`.
    """
    if real_nodes is None:
        real_nodes = fetch_nodes(session, tenant_id)
    real_node_by_id = {n.id: n for n in real_nodes}

    if export_result is None:
        export_result = export_tenant_graph(session, tenant_id)

    all_node_ids = reconstruct_node_id_order(export_result.hetero)
    training_result = train_dominant(export_result.homogeneous, epochs=epochs, **train_kwargs)  # type: ignore[arg-type]
    scores = training_result.anomaly_scores.numpy()

    if len(all_node_ids) != len(scores):
        raise ValueError(
            f"train_and_report: {len(all_node_ids)} id(s) reconstruit(s) mais "
            f"{len(scores)} score(s) -- désalignement entre l'export et l'entraînement."
        )

    real_indices = [i for i, nid in enumerate(all_node_ids) if nid in real_node_by_id]
    real_node_ids = [all_node_ids[i] for i in real_indices]
    real_scores = scores[real_indices]

    order = np.argsort(-real_scores)[:top_n]
    top_anomalies = [
        AnomalyRow(
            node_id=real_node_ids[i],
            name=real_node_by_id[real_node_ids[i]].name,
            node_type=real_node_by_id[real_node_ids[i]].node_type.value,
            anomaly_score=float(real_scores[i]),
        )
        for i in order
    ]

    if findings is None:
        findings = DetectionRunner().run_all(tenant_id)
    known_anomalous = node_ids_with_known_findings(findings, min_severity=min_severity)
    auc_result = compute_auc_roc(real_scores, real_node_ids, known_anomalous)

    return TenantAnomalyReport(
        real_node_count=len(real_nodes),
        synthetic_node_count=export_result.synthetic_node_count,
        top_anomalies=top_anomalies,
        auc_roc=auc_result,
        findings_by_severity=findings_count_by_severity(findings),
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--top", type=int, default=20)
    parser.add_argument("--epochs", type=int, default=DEFAULT_EPOCHS)
    parser.add_argument(
        "--min-severity",
        choices=["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"],
        default=None,
        help=(
            "Ne retient, comme ground truth AUC-ROC, que les findings de cette "
            "sévérité ou plus grave (défaut : tous les findings, sans filtre -- "
            "comportement historique). Utile quand le taux de positifs sans "
            "filtre est trop élevé pour que l'AUC-ROC veuille dire quelque chose "
            "(cf. docstring de packages.ml.anomaly.evaluate.node_ids_with_known_findings)."
        ),
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    driver = Neo4jClient.get_driver()
    with driver.session() as session:
        report = train_and_report(
            session,
            args.tenant,
            top_n=args.top,
            epochs=args.epochs,
            min_severity=args.min_severity,
        )

    logger.info(
        "tenant=%s : %d nœud(s) réel(s), %d synthétique(s)",
        args.tenant,
        report.real_node_count,
        report.synthetic_node_count,
    )
    logger.info("Findings réels par sévérité : %s", report.findings_by_severity)
    if args.min_severity is not None:
        logger.info("Ground truth AUC-ROC filtré : min_severity=%s", args.min_severity)
    if report.auc_roc is not None:
        logger.info(
            "AUC-ROC = %.3f (%d positif(s) sur %d nœud(s) réel(s))",
            report.auc_roc.auc_roc,
            report.auc_roc.num_positive,
            report.auc_roc.num_total,
        )
    else:
        logger.warning(
            "AUC-ROC non calculé : pas assez de findings réels connus pour un résultat "
            "statistiquement significatif (cf. evaluate.MIN_POSITIVE_EXAMPLES)."
        )

    print(
        f"\nTop {len(report.top_anomalies)} nœuds réels les plus anormaux (à revoir manuellement) :"
    )
    for row in report.top_anomalies:
        print(f"  {row.anomaly_score:8.4f}  {row.node_type:20s}  {row.name}  ({row.node_id})")


if __name__ == "__main__":
    main()
