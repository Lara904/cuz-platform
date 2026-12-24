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
2. on retire la part expliquée par le degré (droite robuste de Theil-Sen de
   log(score) sur log(1+degré), ajustée sur les nœuds réels du tenant) ;
3. z-score ROBUSTE du résidu (médiane / MAD x 1.4826, Iglewicz & Hoaglin) :
   insensible aux quelques anomalies elles-mêmes, contrairement à moyenne/écart-type ;
4. chaque nœud est comparé à ses PAIRS de même NodeType (estimateur « intra-type »)
   dès que le type compte >= 30 nœuds ; en dessous, au tenant entier (une médiane
   sur moins de ~30 valeurs n'est pas fiable : seuil 8 mesuré -> 21 fausses alertes
   sur graphe sain) ;
4 bis. petit type décalé EN BLOC (2 à 29 nœuds) : si son membre TYPIQUE est lui-même
   atypique (médiane des z du type > seuil MEDIUM), c'est le type qui est décalé
   (ex. 3 processus métier déclarés à la main), pas ses nœuds. Ses z sont recentrés
   sur sa médiane : seul un nœud qui sort AUSSI de son propre type reste signalé.
   Aucun ratio ni nombre minimal de nœuds signalés : un nœud seul dans son type
   (aucun pair) n'est jamais recentré. Mesuré (mini-AcmeCorp x10, graphes 50-6361) :
   97 -> 12 fausses alertes, 0 vraie anomalie isolée perdue (une règle « la moitié
   du type signalée » en perdait 3, toutes seules dans leur type) ;
5. seuils : z > 3.5 -> HIGH (seuil standard d'Iglewicz & Hoaglin), z > 2.5 -> MEDIUM.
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

import logging
import math
import os
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from packages.detection.models import Finding, Severity

logger = logging.getLogger(__name__)

RULE_PREFIX = "ANOMALY-GNN-"
HIGH_Z = 3.5
MEDIUM_Z = 2.5
MIN_POPULATION = 30
# En dessous, un type n'a pas assez de pairs pour une médiane/MAD propre : repli global
MIN_PEER_GROUP = 30  # une médiane robuste demande ~30 valeurs ; mesuré : 8 -> 21 fausses alertes
MAD_TO_SIGMA = 1.4826
DEFAULT_MAX_FINDINGS = 500
NEIGHBORS_PER_FINDING = 5
REGISTRY_NEIGHBORS_SOURCE = "espace latent DOMINANT (registre P3.4, neighbors.json)"


@dataclass(frozen=True)
class GraphNodeInfo:
    id: str
    name: str
    node_type: str
    degree: int = 0


@dataclass
class NeighborLookupResult:
    """P3.6 : voisins latents des nœuds signalés, et d'où ils viennent."""

    neighbors: dict[str, list[dict[str, Any]]]
    source: str
    notice: str | None = None  # écart ou panne de l'index -> detection_errors


# Appelée avec les SEULS nœuds signalés (une requête ANN groupée, pas une par nœud du SI)
NeighborLookup = Callable[[list[str]], NeighborLookupResult]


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


THEIL_SEN_MAX_POINTS = 800  # ~320 000 paires : borne le coût sur un très grand SI


def theil_sen(xs: list[float], ys: list[float]) -> tuple[float, float]:
    """Droite robuste (pente = médiane des pentes entre paires de points, ordonnée =
    médiane des y - pente.x). Résiste jusqu'à ~29 % de points aberrants -- un type
    entier décalé ne tord pas la correction du degré, contrairement aux moindres
    carrés (mesuré : 10 buckets décalés -> un hub signalé à tort). Sous-échantillon
    déterministe (pas régulier) au-delà de THEIL_SEN_MAX_POINTS."""
    n = len(xs)
    step = max(1, n // THEIL_SEN_MAX_POINTS)
    px, py = xs[::step], ys[::step]
    slopes = [
        (py[j] - py[i]) / (px[j] - px[i])
        for i in range(len(px))
        for j in range(i + 1, len(px))
        if px[j] != px[i]
    ]
    slope = _median(slopes) if slopes else 0.0
    intercept = _median([y - slope * x for x, y in zip(xs, ys, strict=True)])
    return slope, intercept


def _robust_z(values: dict[str, float]) -> dict[str, float] | None:
    med = _median(list(values.values()))
    spread = _median([abs(r - med) for r in values.values()]) * MAD_TO_SIGMA
    if spread <= 0:  # plus de la moitié des valeurs identiques : repli sur l'écart absolu moyen
        spread = sum(abs(r - med) for r in values.values()) / len(values) * 1.2533
    if spread <= 0:
        return None
    return {k: (v - med) / spread for k, v in values.items()}


def degree_adjusted_zscores(
    scores: dict[str, float],
    degrees: dict[str, int],
    groups: dict[str, str] | None = None,
    *,
    min_group: int = MIN_PEER_GROUP,
) -> dict[str, float]:
    """z-score robuste du log-score corrigé du log-degré. {} si non calculable.

    `groups` (id -> NodeType) : chaque nœud est comparé à ses PAIRS de même type
    (médiane/MAD du groupe) dès que le groupe compte >= `min_group` nœuds ; sinon
    à la population entière. Sans ça, un type minoritaire (10 buckets sur 89
    nœuds) ressort en bloc comme « atypique » alors qu'aucun bucket ne l'est par
    rapport aux autres buckets."""
    pts = [
        (nid, math.log(v), math.log1p(max(degrees.get(nid, 0), 0)))
        for nid, v in scores.items()
        if math.isfinite(v) and v > 0
    ]
    if len(pts) < 2:
        return {}

    # 1-2. Correction du degré par l'estimateur « intra-type » (effets fixes) :
    #    log(score) ET log(1+degré) sont centrés sur la médiane de leur NodeType
    #    (groupe >= min_group, sinon médiane du tenant), puis la pente score/degré
    #    est estimée sur ces valeurs centrées (Theil-Sen, robuste). Chaque nœud est ainsi comparé à ses
    #    pairs, et un type minoritaire entièrement décalé (10 buckets) ne peut ni
    #    ressortir en bloc, ni tordre la pente utilisée pour les autres types.
    ys = {nid: y for nid, y, _ in pts}
    xs = {nid: x for nid, _, x in pts}
    if groups:
        members: dict[str, list[str]] = {}
        for nid in ys:
            members.setdefault(groups.get(nid, ""), []).append(nid)
        gy, gx = _median(list(ys.values())), _median(list(xs.values()))
        for ids in members.values():
            cy = _median([ys[i] for i in ids]) if len(ids) >= min_group else gy
            cx = _median([xs[i] for i in ids]) if len(ids) >= min_group else gx
            for i in ids:
                ys[i] -= cy
                xs[i] -= cx
    slope, intercept = theil_sen(list(xs.values()), list(ys.values()))
    residuals = {nid: ys[nid] - (intercept + slope * xs[nid]) for nid in xs}

    # 3. z robuste avec une échelle (MAD) GLOBALE : bien plus stable qu'une MAD par
    #    type (mesuré sur mini-AcmeCorp : rappel 13/20 avec MAD par type, 15/20 ici).
    return _robust_z(residuals) or {}


def recenter_shifted_small_types(
    z: dict[str, float],
    groups: dict[str, str],
    *,
    min_group: int = MIN_PEER_GROUP,
    threshold: float = MEDIUM_Z,
) -> tuple[dict[str, float], list[str]]:
    """Recentre les petits types (2 <= n < min_group) dont le membre typique est déjà
    au-dessus du seuil : le décalage vient du type, pas du nœud. Renvoie (z, types
    recentrés). Les grands types sont déjà comparés à leurs pairs ; un type d'un seul
    nœud n'a pas de pair et reste comparé au tenant."""
    members: dict[str, list[str]] = {}
    for nid in z:
        members.setdefault(groups.get(nid, ""), []).append(nid)
    out = dict(z)
    shifted: list[str] = []
    for node_type, ids in sorted(members.items()):
        if not 2 <= len(ids) < min_group:
            continue
        typical = _median([z[i] for i in ids])
        if typical > threshold:
            shifted.append(node_type)
            for i in ids:
                out[i] = z[i] - typical
    return out, shifted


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
    neighbor_lookup: NeighborLookup | None = None,
    model_version_id: str,
    model_trained_at: datetime | None = None,
    limit: int | None = None,
) -> GnnDetectionResult:
    """`scores` : scores bruts de la version servie (nœuds réels uniquement).
    `nodes` : nœuds présents dans le graphe du tenant, par id (avec leur degré).
    `neighbor_lookup` (P3.6, prioritaire sur `neighbors`) : recherche ANN des voisins
    des seuls nœuds signalés (index Qdrant), avec sa propre source/notice."""
    neighbors = neighbors or {}
    neighbors_source = REGISTRY_NEIGHBORS_SOURCE
    present = {nid: v for nid, v in scores.items() if nid in nodes}
    if len(present) < MIN_POPULATION:
        return GnnDetectionResult(
            [],
            [
                f"GNN : {len(present)} nœud(s) scoré(s), moins de {MIN_POPULATION} -- "
                "population trop petite pour une détection statistique fiable"
            ],
        )
    z = degree_adjusted_zscores(
        present,
        {nid: n.degree for nid, n in nodes.items()},
        {nid: n.node_type for nid, n in nodes.items()},
    )
    z, shifted = recenter_shifted_small_types(z, {nid: n.node_type for nid, n in nodes.items()})
    flagged = sorted(
        ((nid, zv) for nid, zv in z.items() if severity_for(zv) is not None),
        key=lambda kv: -kv[1],
    )
    for t in shifted:  # information, pas une erreur : journalisé, pas dans les notices
        logger.info(
            "GNN tenant=%s : type %s décalé en bloc (< %d nœuds), recentré sur ses pairs",
            tenant_id,
            t,
            MIN_PEER_GROUP,
        )
    notices: list[str] = []
    cap = max_findings() if limit is None else limit
    if len(flagged) > cap:
        notices.append(
            f"GNN : {len(flagged)} anomalies, seules les {cap} plus atypiques sont affichées"
        )
        flagged = flagged[:cap]

    if neighbor_lookup is not None and flagged:
        looked_up = neighbor_lookup([nid for nid, _ in flagged])
        neighbors, neighbors_source = looked_up.neighbors, looked_up.source
        if looked_up.notice:
            notices.append(looked_up.notice)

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
        ][:NEIGHBORS_PER_FINDING]
        findings.append(
            Finding(
                tenant_id=tenant_id,
                rule_id=f"{RULE_PREFIX}{node.node_type}",
                severity=severity,
                title=f"Anomalie structurelle détectée par le GNN : {node.name}",
                description=(
                    f"Le modèle DOMINANT (version {model_version_id}) reconstruit ce nœud "
                    f"{node.node_type} nettement moins bien que ses pairs (même type, même degré) : "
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
                    "normalization": "z robuste du log-score corrigé du degré, par NodeType (DEC-047)",
                    "model_version_id": model_version_id,
                    "model_trained_at": model_trained_at.isoformat() if model_trained_at else None,
                    "nearest_neighbors": near,
                    "nearest_neighbors_source": neighbors_source
                    if neighbors
                    else "indisponible (version de modèle antérieure à P3.5)",
                },
            )
        )
    return GnnDetectionResult(findings, notices)
