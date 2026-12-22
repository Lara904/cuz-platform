"""P3.5 : scores d'anomalie DOMINANT -> Finding `ANOMALY-GNN-{NODE_TYPE}`.

Fonction pure, sans torch ni Neo4j : la détection lit les scores et les voisins
latents de la version de modèle SERVIE (registre P3.4) et les nœuds présents
dans le graphe ; elle ne fait jamais d'inférence.

Seuils du plan (Plan_Dev_CUz_V4.docx, P3.5) : > 0.85 -> HIGH, > 0.70 -> MEDIUM,
appliqués au score NORMALISÉ. Le score brut DOMINANT (erreur de reconstruction)
n'est pas borné : il est ramené dans [0, 1] par min-max sur les nœuds réels
scorés par la version. Conséquence assumée : le score est RELATIF au tenant
(le nœud le plus anomal vaut toujours 1.0, donc au moins un HIGH dès que les
scores ne sont pas tous égaux). Un graphe entièrement sain produit donc quand
même des candidats -- c'est la validation humaine (critère « < 20 % de faux
positifs sur 30 anomalies ») qui dit si ce relatif a du sens sur AcmeCorp.

Garde-fous :
- seuls les nœuds présents MAINTENANT dans le graphe du tenant produisent un
  finding (un nœud supprimé depuis l'entraînement n'en produit pas, et les
  nœuds synthétiques n'existent pas dans Neo4j -- double protection avec P3.4,
  qui ne stocke que des scores de nœuds réels) ;
- Tier 4 (humain uniquement) par défaut : aucun `ANOMALY-GNN-*` n'est dans
  RULE_TIER_MAPPING, `classify()` retombe sur Tier 4. Une anomalie statistique
  n'est jamais un motif d'action automatique.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from packages.detection.models import Finding, Severity

RULE_PREFIX = "ANOMALY-GNN-"
HIGH_THRESHOLD = 0.85
MEDIUM_THRESHOLD = 0.70


@dataclass(frozen=True)
class GraphNodeInfo:
    id: str
    name: str
    node_type: str


def is_gnn_rule(rule_id: str) -> bool:
    return rule_id.startswith(RULE_PREFIX)


def normalize_scores(scores: dict[str, float]) -> dict[str, float]:
    finite = {k: v for k, v in scores.items() if math.isfinite(v)}
    if not finite:
        return {}
    lo, hi = min(finite.values()), max(finite.values())
    if hi <= lo:
        return {k: 0.0 for k in finite}  # aucune dispersion : aucun nœud ne se distingue
    return {k: (v - lo) / (hi - lo) for k, v in finite.items()}


def severity_for(normalized: float) -> Severity | None:
    if normalized > HIGH_THRESHOLD:
        return "HIGH"
    if normalized > MEDIUM_THRESHOLD:
        return "MEDIUM"
    return None


def scores_to_findings(
    tenant_id: str,
    scores: dict[str, float],
    nodes: dict[str, GraphNodeInfo],
    *,
    neighbors: dict[str, list[dict[str, Any]]] | None = None,
    model_version_id: str,
    model_trained_at: datetime | None = None,
) -> list[Finding]:
    """`scores` : scores bruts de la version servie (nœuds réels uniquement).
    `nodes` : nœuds présents dans le graphe du tenant, par id."""
    neighbors = neighbors or {}
    normalized = normalize_scores(scores)
    findings: list[Finding] = []
    for node_id, value in sorted(normalized.items(), key=lambda kv: -kv[1]):
        severity = severity_for(value)
        node = nodes.get(node_id)
        if severity is None or node is None:
            continue
        near = [
            {
                "id": n["id"],
                "name": nodes[n["id"]].name,
                "node_type": nodes[n["id"]].node_type,
                "similarity": n["similarity"],
            }
            for n in neighbors.get(node_id, [])
            if n.get("id") in nodes
        ]
        findings.append(
            Finding(
                tenant_id=tenant_id,
                rule_id=f"{RULE_PREFIX}{node.node_type}",
                severity=severity,
                title=f"Anomalie structurelle détectée par le GNN : {node.name}",
                description=(
                    f"Le modèle DOMINANT (version {model_version_id}) reconstruit mal ce nœud "
                    f"{node.node_type} : score d'anomalie {value:.2f} (normalisé sur le tenant, "
                    f"seuils {MEDIUM_THRESHOLD} MEDIUM / {HIGH_THRESHOLD} HIGH). Ses attributs "
                    "ou ses connexions s'écartent de ceux des nœuds comparables."
                ),
                affected_nodes=[node_id],
                affected_node_names=[node.name],
                remediation_hint=(
                    "Analyse manuelle : comparer ce nœud à ses voisins latents les plus proches "
                    "(metadata.nearest_neighbors) pour identifier ce qui le distingue. "
                    "Aucune action automatique (Tier 4)."
                ),
                metadata={
                    "anomaly_score": round(value, 4),
                    "anomaly_score_raw": scores[node_id],
                    "model_version_id": model_version_id,
                    "model_trained_at": model_trained_at.isoformat() if model_trained_at else None,
                    "nearest_neighbors": near,
                    "nearest_neighbors_source": "espace latent DOMINANT (registre P3.4)"
                    if neighbors
                    else "indisponible (version de modèle antérieure à P3.5)",
                },
            )
        )
    return findings
