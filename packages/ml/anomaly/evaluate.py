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

from packages.detection.models import Finding, Severity

# En dessous de ce nombre d'exemples positifs, un AUC-ROC n'a aucune
# signification statistique (cf. docstring du plan : "proxy de validation" --
# un proxy sur 2-3 points n'en est pas un). Seuil documenté, pas un chiffre
# arbitraire caché : avec moins de 10 positifs, l'intervalle de confiance
# d'un AUC-ROC est si large que le nombre ne veut rien dire.
MIN_POSITIVE_EXAMPLES = 10

# Ordre croissant de gravité -- utilisé uniquement pour le filtre min_severity
# ci-dessous, jamais pour transformer la sévérité en score numérique ailleurs.
_SEVERITY_ORDER: dict[Severity, int] = {
    "INFO": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


@dataclass
class AucRocResult:
    auc_roc: float
    num_positive: int
    num_total: int


def findings_count_by_severity(findings: list[Finding]) -> dict[str, int]:
    """Répartition des findings par sévérité -- purement informatif, pour
    choisir un min_severity éclairé plutôt qu'au hasard (ex: constater que
    tel tenant a 300 LOW/INFO et seulement 12 HIGH avant de filtrer)."""
    counts: dict[str, int] = {}
    for finding in findings:
        counts[finding.severity] = counts.get(finding.severity, 0) + 1
    return counts


def node_ids_with_known_findings(
    findings: list[Finding], *, min_severity: Severity | None = None
) -> set[str]:
    """Union des affected_nodes (node.id) des findings fournis -- jamais une
    déduction indirecte, seulement ce que DetectionRunner a effectivement
    rapporté.

    min_severity (optionnel) : ne retient que les findings de cette sévérité
    ou plus grave. Motivation (P3.3, constat réel sur acmecorp le 2026-12-17) :
    sans filtre, 209/347 nœuds réels (60%) ont au moins un finding connu --
    un taux de positifs trop élevé pour qu'une détection d'anomalies
    structurelles (conçue pour repérer une minorité de nœuds déviants) puisse
    s'aligner dessus. Restreindre aux findings HIGH/CRITICAL rapproche le
    proxy d'une vraie minorité anomale -- hypothèse à vérifier empiriquement,
    pas une certitude."""
    ids: set[str] = set()
    min_rank = _SEVERITY_ORDER[min_severity] if min_severity is not None else None
    for finding in findings:
        # P3.5 : les findings ANOMALY-GNN-* sont produits PAR le modèle évalué ;
        # les compter comme vérité terrain rendrait l'AUC-ROC circulaire.
        if finding.rule_id.startswith("ANOMALY-GNN-"):
            continue
        if min_rank is not None and _SEVERITY_ORDER[finding.severity] < min_rank:
            continue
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
