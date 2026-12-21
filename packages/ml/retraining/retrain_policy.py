"""P3.4 : quand réentraîner (Plan_Dev_CUz_V4.docx : « déclenchée par changement
>5% de la taille du graphe OU hebdomadairement »).

Fonction pure, sans I/O : testable sans Neo4j ni stockage.

Choix explicités (le plan ne les précise pas) :
- « taille du graphe » = nœuds RÉELS + arêtes RÉELLES du tenant. Les nœuds
  synthétiques (P3.1, toujours 6000 à seed fixe) sont exclus : constants, ils
  dilueraient toute variation réelle sous le seuil.
- « changement » = variation relative ABSOLUE (croissance OU réduction) :
  une suppression massive de ressources change autant la structure du SI
  qu'un ajout.
- « hebdomadairement » = 7 jours depuis la DERNIÈRE version servie, pas un
  créneau fixe du calendrier : évaluée par le même contrôle horaire
  (celery_app.py) que la règle des 5 % -- un seul mécanisme, pas deux.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from packages.ml.retraining.model_registry import ModelVersion

GROWTH_THRESHOLD = 0.05
MAX_MODEL_AGE = timedelta(days=7)


@dataclass(frozen=True)
class RetrainDecision:
    should_retrain: bool
    trigger: str  # initial | graph_size_change | weekly | up_to_date
    detail: str


def decide_retrain(
    current: ModelVersion | None,
    real_node_count: int,
    real_edge_count: int,
    *,
    now: datetime | None = None,
    growth_threshold: float = GROWTH_THRESHOLD,
    max_age: timedelta = MAX_MODEL_AGE,
) -> RetrainDecision:
    now = now or datetime.now(UTC)
    size = real_node_count + real_edge_count

    if current is None:
        return RetrainDecision(True, "initial", "aucune version servie pour ce tenant")

    previous = current.graph_size
    if previous == 0:
        if size > 0:
            return RetrainDecision(
                True,
                "graph_size_change",
                f"graphe vide à l'entraînement précédent, {size} maintenant",
            )
    else:
        change = abs(size - previous) / previous
        if change > growth_threshold:
            return RetrainDecision(
                True,
                "graph_size_change",
                f"taille {previous} -> {size} ({change:+.1%} en valeur absolue, seuil {growth_threshold:.0%})",
            )

    age = now - current.created_at
    if age >= max_age:
        return RetrainDecision(True, "weekly", f"version {current.version_id} âgée de {age}")

    return RetrainDecision(
        False, "up_to_date", f"taille {previous} -> {size}, version âgée de {age}"
    )
