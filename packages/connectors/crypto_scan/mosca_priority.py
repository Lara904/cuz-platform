# packages/connectors/crypto_scan/mosca_priority.py
"""Inégalité de Mosca : priorise la migration post-quantique quand
(temps de rétention des données + temps de migration) > (temps avant
menace quantique crédible). Calcul simple et documenté comme tel — pas
une prédiction, cf. docs/known-limits.md. S'applique aux nœuds STORAGE
portant attributes['retention_years']."""

from dataclasses import dataclass

from packages.core.models.node import CuzNode


@dataclass
class MoscaAssessment:
    node_name: str
    retention_years: int
    migration_years: float
    threat_horizon_years: float
    is_at_risk: bool
    years_of_margin: float


def mosca_inequality(
    retention_years: int, migration_years: float, threat_horizon_years: float
) -> MoscaAssessment:
    exposure_window = retention_years + migration_years
    is_at_risk = exposure_window > threat_horizon_years
    return MoscaAssessment(
        node_name="",
        retention_years=retention_years,
        migration_years=migration_years,
        threat_horizon_years=threat_horizon_years,
        is_at_risk=is_at_risk,
        years_of_margin=round(threat_horizon_years - exposure_window, 1),
    )


def prioritize_storage_nodes(
    storage_nodes: list[CuzNode],
    migration_years: float = 2.0,
    threat_horizon_years: float = 10.0,
) -> list[MoscaAssessment]:
    """AcmeCorp : le bucket MinIO acmecorp-archive porte retention_years:10 — avec un
    threat_horizon par défaut non sourcé précisément (cf. docs/known-limits.md, point de
    vigilance sur les échéances non vérifiées), ce paramètre DOIT rester explicite et
    ajustable, jamais codé en dur sans doc."""
    assessments = []
    for node in storage_nodes:
        retention = node.attributes.get("retention_years")
        if retention is None:
            continue
        assessment = mosca_inequality(retention, migration_years, threat_horizon_years)
        assessment.node_name = node.name
        assessments.append(assessment)
    return sorted(assessments, key=lambda a: a.years_of_margin)
