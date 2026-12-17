# packages/ml/features/numeric_features.py
"""P3.2 bis : bloc numérique universel, commun aux 26 NodeType.

Toutes ces grandeurs existent déjà sur CuzNode ou via la convention DICT
(attributes["criticality"]) pour TOUT nœud, donc aucune valeur n'est jamais
inventée pour un type qui ne la porterait pas : un nœud sans criticité
renseignée obtient criticality_known=0.0 et criticality_max_norm=0.0 (jamais
une moyenne ni une extrapolation — même principe que
packages/core/scoring/criticality.py : « pas de fausse précision »).

Écart constaté par rapport au repo réel (documenté, cf. DEC-035) : aucun
connecteur de ce dépôt ne pose aujourd'hui attributes["criticality"] comme un
dict {D,I,C,T} — seul business_process_loader.py (P1.16) pose
attributes["criticality_raw"] (une chaîne ServiceNow "critical"/"high", pas la
convention DICT). criticality_known/criticality_max_norm valent donc 0.0 pour
la quasi-totalité des nœuds réels AcmeCorp aujourd'hui — ce n'est pas un bug de
ce module (il réagit correctement à une absence de donnée), c'est un gap de
collecte en amont, à traiter séparément si la convention DICT doit un jour être
réellement peuplée.

P3.2 bis (suite, cf. DEC-037) : plutôt que de traduire criticality_raw en DICT
(ce que docs/dict-convention.md documente explicitement comme « une invention »
-- une seule note globale ne permet pas de deviner les 4 axes D/I/C/T), cette
donnée réelle et déjà posée par ServiceNow est encodée ici directement comme sa
propre feature (criticality_raw_known/criticality_raw_norm), sans jamais la
faire passer par la convention DICT. Aucun axe D/I/C/T n'est inventé.

Ordre des colonnes (FIGÉ — tout changement d'ordre ou d'ajout casse la
compatibilité avec un modèle déjà entraîné, donc à versionner explicitement) :
  0. confidence_score            (déjà dans [0,1])
  1. freshness_score             (déjà dans [0,1])
  2. is_stale                    (freshness_score < 0.2, cf. CIS-004/tier_classifier.py)
  3. criticality_known           (1.0 si attributes["criticality"] a au moins un axe renseigné)
  4. criticality_max_norm        (max(D,I,C,T) / 4, 0.0 si non renseigné)
  5. source_count_norm           (len(sources) / 5, plafonné à 1.0 — diversité des sources)
  6. age_days_log                (log1p(jours depuis created_at) — échelle bornée, testé)
  7. criticality_raw_known       (1.0 si attributes["criticality_raw"] est une valeur reconnue)
  8. criticality_raw_norm        (ordinal critical=4/high=3/medium=2/low=1, / 4 ; 0.0 si absent/inconnu)
"""

import math
from datetime import UTC, datetime

from packages.core.models.node import CuzNode
from packages.core.scoring.criticality import node_criticality_order

NUMERIC_FEATURE_NAMES = [
    "confidence_score",
    "freshness_score",
    "is_stale",
    "criticality_known",
    "criticality_max_norm",
    "source_count_norm",
    "age_days_log",
    "criticality_raw_known",
    "criticality_raw_norm",
]

STALE_FRESHNESS_THRESHOLD = 0.2  # cohérent avec CIS-004 (packages/detection/tier_classifier.py)
_MAX_CRITICALITY_AXIS_VALUE = 4.0  # axes DICT bornés 1-4 (packages/core/scoring/criticality.py)
_SOURCE_COUNT_NORM_CAP = 5.0

# Même vocabulaire/ordre que SERVICENOW_BUSINESS_CRITICALITY_MAP
# (packages/connectors/servicenow/mapper.py) et business_process_loader.py (P1.16).
# PAS la convention DICT : ceci encode criticality_raw directement comme sa propre
# feature ordinale, jamais traduite en axes D/I/C/T (cf. docs/dict-convention.md,
# « la traduction serait une invention » -- DEC-037). Chaîne non reconnue ou absente
# -> known=0.0, norm=0.0, jamais une valeur devinée.
CRITICALITY_RAW_ORDER: dict[str, float] = {
    "critical": 4.0,
    "high": 3.0,
    "medium": 2.0,
    "low": 1.0,
}


def build_universal_numeric_features(
    node: CuzNode, *, as_of: datetime | None = None
) -> list[float]:
    """Vecteur numérique de dimension fixe (len == len(NUMERIC_FEATURE_NAMES)),
    valable pour n'importe quel NodeType. `as_of` est injectable (tests de
    stabilité) ; par défaut l'heure actuelle.
    """
    now = as_of if as_of is not None else datetime.now(UTC)

    is_stale = 1.0 if node.freshness_score < STALE_FRESHNESS_THRESHOLD else 0.0

    max_axis = node_criticality_order(node)
    criticality_known = 1.0 if max_axis is not None else 0.0
    criticality_max_norm = (max_axis / _MAX_CRITICALITY_AXIS_VALUE) if max_axis is not None else 0.0

    source_count_norm = min(len(node.sources) / _SOURCE_COUNT_NORM_CAP, 1.0)

    created_at = node.created_at
    if created_at.tzinfo is None:
        created_at = created_at.replace(tzinfo=UTC)
    age_days = max((now - created_at).total_seconds() / 86400.0, 0.0)
    age_days_log = math.log1p(age_days)

    criticality_raw = node.attributes.get("criticality_raw")
    raw_order = (
        CRITICALITY_RAW_ORDER.get(criticality_raw) if isinstance(criticality_raw, str) else None
    )
    criticality_raw_known = 1.0 if raw_order is not None else 0.0
    criticality_raw_norm = (
        (raw_order / _MAX_CRITICALITY_AXIS_VALUE) if raw_order is not None else 0.0
    )

    return [
        node.confidence_score,
        node.freshness_score,
        is_stale,
        criticality_known,
        criticality_max_norm,
        source_count_norm,
        age_days_log,
        criticality_raw_known,
        criticality_raw_norm,
    ]
