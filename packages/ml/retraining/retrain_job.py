"""P3.4 : job de réentraînement GNN d'un tenant -- décide, entraîne, valide,
versionne, puis bascule la version servie.

Réutilise tel quel le pipeline P3.3 (export_tenant_graph -> train_dominant ->
scores restreints aux nœuds RÉELS -> AUC-ROC contre DetectionRunner), sans le
réécrire : seule la persistance et la bascule sont nouvelles.

Garde-fous avant promotion (une version invalide n'est JAMAIS servie, la
précédente reste en place) :
1. perte finale et scores finis (aucun NaN/inf) ;
2. alignement export/scores vérifié (même contrôle que train_and_report) ;
3. au moins un nœud réel scoré ;
4. optionnel, `min_auc_roc` : si fourni, la version est ENREGISTRÉE (pour
   inspection) mais pas promue si l'AUC-ROC est inférieur ou incalculable.
   Désactivé par défaut : le plan P3.4 ne fixe aucun seuil de qualité pour le
   réentraînement, et un AUC-ROC sur ~13 positifs (DEC-045) fluctue trop d'un
   run à l'autre (0.738 -> 0.790) pour bloquer automatiquement sans décision
   humaine sur le seuil.

Les nœuds synthétiques n'apparaissent jamais dans scores.json (même règle que
P3.3 : ils n'ont ni finding ni sens métier).
"""

from __future__ import annotations

import logging
import math
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import numpy as np
from neo4j import Session

from packages.detection.models import Finding, Severity
from packages.ml.anomaly.evaluate import compute_auc_roc, node_ids_with_known_findings
from packages.ml.anomaly.latent_neighbors import latent_nearest_neighbors
from packages.ml.anomaly.train_dominant import DEFAULT_EPOCHS, DominantResult, train_dominant
from packages.ml.anomaly.train_on_tenant import reconstruct_node_id_order
from packages.ml.export.pyg_export import (
    FeatureSet,
    TenantExportResult,
    export_tenant_graph,
    fetch_nodes,
)
from packages.ml.retraining.model_registry import ModelRegistry, ModelVersion, new_version_id
from packages.ml.retraining.retrain_policy import RetrainDecision, decide_retrain

logger = logging.getLogger(__name__)

# Même filtre que la mesure de référence P3.3 (DEC-042/043/045) : sans lui, 60 %
# des nœuds ont un finding et l'AUC-ROC ne veut rien dire.
DEFAULT_AUC_MIN_SEVERITY: Severity = "HIGH"

# P3.5 : le vrai vecteur (393 dims, attributs de sécurité inclus) et AUCUN nœud
# synthétique. Les cartes texte synthétiques (« SYNTHETIC-NETWORK-00042 », sans
# attribut) n'ont rien de commun avec un SI réel : à 16 synthétiques pour 1 réel
# (AcmeCorp), le modèle apprendrait la « normalité » du faux graphe. Le seuil
# >5000 nœuds du plan était un critère de volumétrie de l'export (P3.1), pas un
# besoin du modèle ; un grand SI le dépasse de toute façon avec ses propres nœuds.
DEFAULT_FEATURES: FeatureSet = "real"
DEFAULT_SYNTHETIC_NODES = 0

COUNT_REAL_GRAPH_CYPHER = """
MATCH (n:CuzNode {tenant_id: $tenant_id})
WITH count(n) AS nodes
OPTIONAL MATCH (:CuzNode {tenant_id: $tenant_id})-[r:CUZ_EDGE]->(:CuzNode {tenant_id: $tenant_id})
RETURN nodes, count(r) AS edges
"""


class RetrainValidationError(RuntimeError):
    """Le modèle entraîné est invalide : rien n'est enregistré, rien n'est promu."""


@dataclass
class RetrainOutcome:
    tenant_id: str
    decision: RetrainDecision
    version: ModelVersion | None = None
    promoted: bool = False
    previous_version_id: str | None = None
    rejection_reason: str | None = None


def count_real_graph(session: Session, tenant_id: str) -> tuple[int, int]:
    record = session.run(COUNT_REAL_GRAPH_CYPHER, tenant_id=tenant_id).single()
    if record is None:
        return 0, 0
    return int(record["nodes"]), int(record["edges"])


def run_retrain(
    tenant_id: str,
    registry: ModelRegistry,
    *,
    session: Session | None = None,
    force: bool = False,
    now: datetime | None = None,
    epochs: int = DEFAULT_EPOCHS,
    auc_min_severity: Severity | None = DEFAULT_AUC_MIN_SEVERITY,
    min_auc_roc: float | None = None,
    count_fn: Callable[[str], tuple[int, int]] | None = None,
    export_fn: Callable[[str], TenantExportResult] | None = None,
    real_node_ids_fn: Callable[[str], set[str]] | None = None,
    findings_fn: Callable[[str], list[Finding]] | None = None,
    train_fn: Callable[..., DominantResult] = train_dominant,
    features: FeatureSet = DEFAULT_FEATURES,
    synthetic_n_nodes: int = DEFAULT_SYNTHETIC_NODES,
    **train_kwargs: Any,
) -> RetrainOutcome:
    """Les `*_fn` sont injectables (tests sans Neo4j) ; sinon dérivés de `session`."""
    export_fn_is_default = export_fn is None
    if count_fn is None or export_fn is None or real_node_ids_fn is None:
        if session is None:
            raise ValueError("run_retrain: `session` requis si les *_fn ne sont pas tous fournis")
        neo = session
        count_fn = count_fn or (lambda t: count_real_graph(neo, t))
        export_fn = export_fn or (
            lambda t: export_tenant_graph(
                neo, t, features=features, synthetic_n_nodes=synthetic_n_nodes
            )
        )
        real_node_ids_fn = real_node_ids_fn or (lambda t: {n.id for n in fetch_nodes(neo, t)})
    if findings_fn is None:

        def findings_fn(t: str) -> list[Finding]:
            from packages.detection.runner import DetectionRunner

            return DetectionRunner().run_all(t)

    now = now or datetime.now(UTC)
    current = registry.current(tenant_id)
    real_nodes, real_edges = count_fn(tenant_id)
    decision = decide_retrain(current, real_nodes, real_edges, now=now)
    if force:
        decision = RetrainDecision(True, "manual", f"forcé ({decision.detail})")
    outcome = RetrainOutcome(
        tenant_id=tenant_id,
        decision=decision,
        previous_version_id=current.version_id if current else None,
    )
    if not decision.should_retrain:
        logger.info("tenant=%s : pas de réentraînement (%s)", tenant_id, decision.detail)
        return outcome

    logger.info("tenant=%s : réentraînement [%s] %s", tenant_id, decision.trigger, decision.detail)
    start = time.monotonic()
    export_result = export_fn(tenant_id)
    real_ids = real_node_ids_fn(tenant_id)
    result = train_fn(export_result.homogeneous, epochs=epochs, **train_kwargs)
    elapsed = time.monotonic() - start

    # ── validation : rien n'est écrit si le modèle est invalide ─────────────
    all_ids = reconstruct_node_id_order(export_result.hetero)
    raw_scores = result.anomaly_scores.tolist()
    if len(all_ids) != len(raw_scores):
        raise RetrainValidationError(
            f"{len(all_ids)} id(s) reconstruit(s) pour {len(raw_scores)} score(s) -- désalignement"
        )
    if not math.isfinite(result.final_loss):
        raise RetrainValidationError(f"perte finale non finie : {result.final_loss}")
    scores = {nid: float(s) for nid, s in zip(all_ids, raw_scores, strict=True) if nid in real_ids}
    if not scores:
        raise RetrainValidationError("aucun nœud réel scoré -- tenant vide ou export incohérent")
    bad = [nid for nid, s in scores.items() if not math.isfinite(s)]
    if bad:
        raise RetrainValidationError(f"{len(bad)} score(s) non fini(s), ex. {bad[:3]}")
    if result.model_state is None:
        raise RetrainValidationError("train_fn n'a pas renvoyé les poids du modèle")

    # ── évaluation (informative, jamais bloquante sauf min_auc_roc) ─────────
    auc_roc: float | None = None
    auc_positive: int | None = None
    evaluation_error: str | None = None
    try:
        findings = findings_fn(tenant_id)
        known = node_ids_with_known_findings(findings, min_severity=auc_min_severity)
        node_ids = list(scores)
        auc = compute_auc_roc(np.array([scores[n] for n in node_ids]), node_ids, known)
        if auc is not None:
            auc_roc, auc_positive = auc.auc_roc, auc.num_positive
        else:
            evaluation_error = "AUC-ROC non calculable (trop peu de positifs)"
    except Exception as e:  # noqa: BLE001 -- consigné dans le manifest, jamais avalé
        logger.exception("tenant=%s : évaluation AUC-ROC impossible", tenant_id)
        evaluation_error = f"{type(e).__name__}: {e}"

    version = ModelVersion(
        tenant_id=tenant_id,
        version_id=new_version_id(now),
        created_at=now,
        trigger=decision.trigger,
        trigger_detail=decision.detail,
        real_node_count=real_nodes,
        real_edge_count=real_edges,
        synthetic_node_count=export_result.synthetic_node_count,
        in_dim=result.in_dim,
        hid_dim=result.hid_dim,
        num_layers=result.num_layers,
        dropout=result.dropout,
        epochs=epochs,
        final_loss=result.final_loss,
        auc_roc=auc_roc,
        auc_num_positive=auc_positive,
        auc_min_severity=auc_min_severity,
        evaluation_error=evaluation_error,
        training_seconds=round(elapsed, 2),
        extra={
            "features": features if export_fn_is_default else "injected",
            "block_count": result.block_count,
            "cut_edge_fraction": result.cut_edge_fraction,
        },
    )
    # P3.5 : 5 voisins latents par nœud réel, stockés avec la version (lus par la détection)
    neighbors = latent_nearest_neighbors(result.embeddings, all_ids, set(scores))
    registry.save_version(version, result.model_state, scores, neighbors)
    outcome.version = version

    if min_auc_roc is not None and (auc_roc is None or auc_roc < min_auc_roc):
        outcome.rejection_reason = (
            f"AUC-ROC {auc_roc if auc_roc is not None else 'incalculable'} < seuil {min_auc_roc} "
            f"-- version enregistrée, NON promue ; {outcome.previous_version_id} reste servie"
        )
        logger.warning("tenant=%s : %s", tenant_id, outcome.rejection_reason)
        return outcome

    registry.promote(tenant_id, version.version_id)
    outcome.promoted = True
    logger.info(
        "tenant=%s : version %s promue (précédente : %s)",
        tenant_id,
        version.version_id,
        outcome.previous_version_id,
    )
    return outcome
