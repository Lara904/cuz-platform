"""P3.3 : évalue les scores DOMINANT contre les findings RÉELS connus d'un
tenant (critère de sortie littéral du plan, Plan_Dev_CUz_V4.docx P3.3 :
« AUC-ROC > 0.70 sur les nœuds avec findings connus comme proxy »).

Source des findings : packages.detection.runner.DetectionRunner.run_all()
directement -- PAS l'API REST (services/api/routers/findings.py). Vérifié en
lisant ce routeur : les findings n'y sont JAMAIS persistés durablement, le
store est un dict en mémoire (`_store`) recalculé à chaque appel/flux réactif.
DetectionRunner.run_all() est la même source de vérité (mêmes règles, même
Neo4j), sans dépendre d'un serveur API démarré -- plus simple pour un script
one-shot.
"""

from dataclasses import dataclass

import numpy as np
from sklearn.metrics import roc_auc_score

from packages.detection.models import Finding

# En dessous de ce nombre d'exemples positifs, un AUC-ROC n'a aucune
# signification statistique (cf. docstring du plan : "proxy de validation" --
# un proxy sur 2-3 points n'en est pas un). Seuil documenté, pas un chiffre
# arbitraire caché : avec moins de 10 positifs, l'intervalle de confiance
# d'un AUC-ROC est si large que le nombre ne veut rien dire.
MIN_POSITIVE_EXAMPLES = 10


@dataclass
class AucRocResult:
    auc_roc: float
    num_positive: int
    num_total: int


def node_ids_with_known_findings(findings: list[Finding]) -> set[str]:
    """Union de tous les affected_nodes (node.id) des findings fournis --
    jamais une déduction indirecte, seulement ce que DetectionRunner a
    effectivement rapporté."""
    ids: set[str] = set()
    for finding in findings:
        ids.update(finding.affected_nodes)
    return ids


def compute_auc_roc(
    anomaly_scores: np.ndarray, node_ids: list[str], known_anomalous_node_ids: set[str]
) -> AucRocResult | None:
    """None (jamais un chiffre trompeur) si trop peu d'exemples positifs, ou
    si tous les nœuds sont positifs/négatifs (roc_auc_score non défini dans ce
    cas -- une seule classe présente)."""
    if len(anomaly_scores) != len(node_ids):
        raise ValueError(
            f"compute_auc_roc: anomaly_scores ({len(anomaly_scores)}) et node_ids "
            f"({len(node_ids)}) doivent avoir la même longueur."
        )

    labels = np.array([1 if nid in known_anomalous_node_ids else 0 for nid in node_ids])
    num_positive = int(labels.sum())
    num_total = len(labels)

    if num_positive < MIN_POSITIVE_EXAMPLES or num_positive == num_total:
        return None

    auc = roc_auc_score(labels, anomaly_scores)
    return AucRocResult(auc_roc=float(auc), num_positive=num_positive, num_total=num_total)
