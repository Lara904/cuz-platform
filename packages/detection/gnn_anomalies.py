"""P3.5 : scores d'anomalie DOMINANT -> Finding `ANOMALY-GNN-{NODE_TYPE}`.

Fonction pure, sans torch ni Neo4j : la détection lit les scores et les voisins
latents de la version de modèle SERVIE (registre P3.4) et les nœuds présents
dans le graphe ; elle ne fait jamais d'inférence.

NORMALISATION (DEC-047) -- pourquoi pas le min-max du plan :
Le score brut DOMINANT additionne une erreur de reconstruction des attributs et
une erreur de reconstruction de la STRUCTURE. Cette seconde croît mécaniquement
avec le degré du nœud : corrélation log(score)/log(1+degré) mesurée à 0.91-0.94
sur graphes synthétiques. Le nœud le plus « anomal » en brut est donc presque
toujours un hub, pas une anomalie : un min-max écrase toute l'échelle sur ce
hub (1 à 4 findings, 0 % des anomalies injectées retrouvées).

Méthode retenue, indépendante de la taille du graphe :
1. log du score (distribution très asymétrique) ;
2. on retire la part expliquée par le degré (régression linéaire de log(score)
   sur log(1+degré), ajustée sur les nœuds réels du tenant) ;
3. z-score ROBUSTE du résidu (médiane / MAD x 1.4826, Iglewicz & Hoaglin) :
   insensible aux quelques anomalies elles-mêmes, contrairement à moyenne/écart-type ;
4. seuils : z > 3.5 -> HIGH (seuil standard d'Iglewicz & Hoaglin), z > 2.5 -> MEDIUM.
Le nombre de findings suit le nombre de nœuds réellement atypiques, pas la taille
du SI ni un pourcentage fixe : 0 finding sur un graphe sain, de 50 à 6361 nœuds.

Garde-fous :
- moins de MIN_POPULATION nœuds scorés : médiane/MAD non fiables -> aucun
  finding, signalé (jamais silencieux) ;
- au-delà de MAX_FINDINGS (CUZ_GNN_MAX_FINDINGS, défaut 500) : seuls les plus
  atypiques sont émis, le nombre total est signalé (SI immense) ;
- seuls les nœuds présents MAINTENANT dans le graphe produisent un finding
  (jamais un nœud synthétique ni un nœud supprimé depuis l'entraînement) ;
- Tier 4 (humain uniquement) : aucun `ANOMALY-GNN-*` n'est dans RULE_TIER_MAPPING.

Limite assumée : un nœud anormal PAR son degré seul (ex. un compte utilisateur
relié à 500 ressources) n'est plus signalé par cette règle, puisque la
correction considère un fort degré comme attendu. Ce cas relève d'une règle
dédiée (degré atypique pour son NodeType), pas du GNN.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from packages.detection.models import Finding, Severity

RULE_PREFIX = "ANOMALY-GNN-"
HIGH_Z = 3.5
MEDIUM_Z = 2.5
MIN_POPULATION = 30
MAD_TO_SIGMA = 1.4826
DEFAULT_MAX_FINDINGS = 500


@dataclass(frozen=True)
class GraphNodeInfo:
    id: str
    name: str
    node_type: str
    degree: int = 0


@dataclass
class GnnDetectionResult:
    findings: list[Finding]
    notices: list[str] = field(default_factory=list)  # remontés dans detection_errors


def is_gnn_rule(rule_id: str) -> bool:
    return rule_id.startswith(RULE_PREFIX)


def _median(values: list[float]) -> float:
    v = sorted(values)
    n = len(v)
    return v[n // 2] if n % 2 else (v[n // 2 - 1] + v[n // 2]) / 2


def degree_adjusted_zscores(scores: dict[str, float], degrees: dict[str, int]) -> dict[str, float]:
    """z-score robuste du log-score corrigé du log-degré. {} si non calculable."""
    pts = [
        (nid, math.log(v), math.log1p(max(degrees.get(nid, 0), 0)))
        for nid, v in scores.items()
        if math.isfinite(v) and v > 0
    ]
    if len(pts) < 2:
        return {}
    ys = [p[1] for p in pts]
    xs = [p[2] for p in pts]
    mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
    sxx = sum((x - mx) ** 2 for x in xs)
    slope = sum((x - mx) * (y - my) for x, y in zip(xs, ys, strict=True)) / sxx if sxx else 0.0
    residuals = {nid: y - (my + slope * (x - mx)) for nid, y, x in pts}
    med = _median(list(residuals.values()))
    spread = _median([abs(r - med) for r in residuals.values()]) * MAD_TO_SIGMA
    if spread <= 0:  # plus de la moitié des résidus identiques : repli sur l'écart absolu moyen
        spread = sum(abs(r - med) for r in residuals.values()) / len(residuals) * 1.2533
    if spread <= 0:
        return {}
    return {nid: (r - med) / spread for nid, r in residuals.items()}


def severity_for(z: float) -> Severity | None:
    if z > HIGH_Z:
        return "HIGH"
    if z > MEDIUM_Z:
        return "MEDIUM"
    return None


def max_findings() -> int:
    raw = os.getenv("CUZ_GNN_MAX_FINDINGS")
    return int(raw) if raw else DEFAULT_MAX_FINDINGS


def scores_to_findings(
    tenant_id: str,
    scores: dict[str, float],
    nodes: dict[str, GraphNodeInfo],
    *,
    neighbors: dict[str, list[dict[str, Any]]] | None = None,
    model_version_id: str,
    model_trained_at: datetime | None = None,
    limit: int | None = None,
) -> GnnDetectionResult:
    """`scores` : scores bruts de la version servie (nœuds réels uniquement).
    `nodes` : nœuds présents dans le graphe du tenant, par id (avec leur degré)."""
    neighbors = neighbors or {}
    present = {nid: v for nid, v in scores.items() if nid in nodes}
    if len(present) < MIN_POPULATION:
        return GnnDetectionResult(
            [],
            [
                f"GNN : {len(present)} nœud(s) scoré(s), moins de {MIN_POPULATION} -- "
                "population trop petite pour une détection statistique fiable"
            ],
        )
    z = degree_adjusted_zscores(present, {nid: n.degree for nid, n in nodes.items()})
    flagged = sorted(
        ((nid, zv) for nid, zv in z.items() if severity_for(zv) is not None),
        key=lambda kv: -kv[1],
    )
    notices: list[str] = []
    cap = max_findings() if limit is None else limit
    if len(flagged) > cap:
        notices.append(
            f"GNN : {len(flagged)} anomalies, seules les {cap} plus atypiques sont affichées"
        )
        flagged = flagged[:cap]

    findings: list[Finding] = []
    for node_id, zv in flagged:
        severity = severity_for(zv)
        assert severity is not None
        node = nodes[node_id]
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
                    f"Le modèle DOMINANT (version {model_version_id}) reconstruit ce nœud "
                    f"{node.node_type} nettement moins bien que les nœuds de même degré : "
                    f"écart de {zv:.1f} écarts-types robustes (seuils {MEDIUM_Z} MEDIUM / "
                    f"{HIGH_Z} HIGH). Ses attributs ou ses connexions s'écartent de ceux des "
                    "nœuds comparables."
                ),
                affected_nodes=[node_id],
                affected_node_names=[node.name],
                remediation_hint=(
                    "Analyse manuelle : comparer ce nœud à ses voisins latents les plus proches "
                    "(metadata.nearest_neighbors) pour identifier ce qui le distingue. "
                    "Aucune action automatique (Tier 4)."
                ),
                metadata={
                    "anomaly_zscore": round(zv, 2),
                    "anomaly_score_raw": scores[node_id],
                    "degree": node.degree,
                    "normalization": "z robuste du log-score corrigé du degré (DEC-047)",
                    "model_version_id": model_version_id,
                    "model_trained_at": model_trained_at.isoformat() if model_trained_at else None,
                    "nearest_neighbors": near,
                    "nearest_neighbors_source": "espace latent DOMINANT (registre P3.4)"
                    if neighbors
                    else "indisponible (version de modèle antérieure à P3.5)",
                },
            )
        )
    return GnnDetectionResult(findings, notices)
