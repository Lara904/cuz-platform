import math
from datetime import UTC, datetime, timedelta

from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode
from packages.ml.features.numeric_features import (
    NUMERIC_FEATURE_NAMES,
    build_universal_numeric_features,
)


def _node(**overrides: object) -> CuzNode:
    defaults: dict[str, object] = {
        "tenant_id": "acmecorp",
        "node_type": NodeType.SERVER,
        "name": "web-01",
        "confidence_score": 0.9,
        "freshness_score": 0.9,
    }
    defaults.update(overrides)
    return CuzNode(**defaults)  # type: ignore[arg-type]


def test_vector_has_fixed_dimension() -> None:
    vec = build_universal_numeric_features(_node())
    assert len(vec) == len(NUMERIC_FEATURE_NAMES) == 9


def test_confidence_and_freshness_passed_through() -> None:
    vec = build_universal_numeric_features(_node(confidence_score=0.73, freshness_score=0.42))
    assert vec[0] == 0.73
    assert vec[1] == 0.42


def test_is_stale_true_below_threshold() -> None:
    vec = build_universal_numeric_features(_node(freshness_score=0.1))
    assert vec[2] == 1.0


def test_is_stale_false_above_threshold() -> None:
    vec = build_universal_numeric_features(_node(freshness_score=0.5))
    assert vec[2] == 0.0


def test_criticality_unknown_never_fabricated() -> None:
    """Pas de criticité renseignée -> known=0.0 et max_norm=0.0, jamais une
    moyenne ou une valeur devinée (cf. docstring du module)."""
    vec = build_universal_numeric_features(_node(attributes={}))
    assert vec[3] == 0.0
    assert vec[4] == 0.0


def test_criticality_known_and_normalized_when_present() -> None:
    vec = build_universal_numeric_features(_node(attributes={"criticality": {"D": 4, "I": 2}}))
    assert vec[3] == 1.0
    assert vec[4] == 1.0  # max(4,2)/4 = 1.0


def test_criticality_raw_string_does_not_count_as_known() -> None:
    """criticality_raw (convention ServiceNow, cf. DEC-008/business_process_loader.py)
    n'est PAS la convention DICT -- ne doit jamais être confondue avec elle."""
    vec = build_universal_numeric_features(_node(attributes={"criticality_raw": "critical"}))
    assert vec[3] == 0.0
    assert vec[4] == 0.0


def test_source_count_normalized_and_capped() -> None:
    vec = build_universal_numeric_features(_node(sources=["a", "b"]))
    assert vec[5] == 2 / 5

    vec_capped = build_universal_numeric_features(
        _node(sources=["a", "b", "c", "d", "e", "f", "g"])
    )
    assert vec_capped[5] == 1.0


def test_age_days_log_zero_at_creation() -> None:
    now = datetime.now(UTC)
    vec = build_universal_numeric_features(_node(created_at=now), as_of=now)
    assert vec[6] == math.log1p(0.0)


def test_age_days_log_matches_expected_at_7_days() -> None:
    now = datetime.now(UTC)
    created = now - timedelta(days=7)
    vec = build_universal_numeric_features(_node(created_at=created), as_of=now)
    assert abs(vec[6] - math.log1p(7.0)) < 1e-6


def test_never_returns_nan_or_negative_age() -> None:
    """as_of antérieur à created_at (horloge désynchronisée) ne doit jamais
    produire un âge négatif ni un NaN."""
    now = datetime.now(UTC)
    future_created = now + timedelta(days=5)
    vec = build_universal_numeric_features(_node(created_at=future_created), as_of=now)
    assert vec[6] >= 0.0
    assert all(v == v for v in vec)  # v == v est False pour NaN


def test_criticality_raw_unknown_or_absent_never_fabricated() -> None:
    vec = build_universal_numeric_features(_node(attributes={}))
    assert vec[7] == 0.0
    assert vec[8] == 0.0

    vec_unrecognized = build_universal_numeric_features(
        _node(attributes={"criticality_raw": "not-a-real-value"})
    )
    assert vec_unrecognized[7] == 0.0
    assert vec_unrecognized[8] == 0.0


def test_criticality_raw_known_and_normalized_for_each_recognized_value() -> None:
    """Même vocabulaire que SERVICENOW_BUSINESS_CRITICALITY_MAP
    (packages/connectors/servicenow/mapper.py) : critical=4, high=3, medium=2, low=1."""
    expected = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25}
    for raw_value, expected_norm in expected.items():
        vec = build_universal_numeric_features(_node(attributes={"criticality_raw": raw_value}))
        assert vec[7] == 1.0
        assert vec[8] == expected_norm


def test_criticality_raw_never_confused_with_dict_convention() -> None:
    """La feature DICT (index 4) et la feature criticality_raw (index 8) sont
    indépendantes -- poser l'une ne doit jamais faire bouger l'autre."""
    vec = build_universal_numeric_features(_node(attributes={"criticality_raw": "critical"}))
    assert vec[4] == 0.0  # criticality_max_norm (DICT) : rien n'est inventé ici
    assert vec[8] == 1.0  # criticality_raw_norm : bien renseigné

    vec_dict = build_universal_numeric_features(_node(attributes={"criticality": {"D": 4}}))
    assert vec_dict[4] == 1.0
    assert vec_dict[8] == 0.0  # criticality_raw_norm : rien n'est inventé ici
