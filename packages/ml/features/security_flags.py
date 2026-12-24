"""P3.5 : attributs booléens de sécurité en colonnes explicites du vecteur de features.

Pourquoi en plus de la carte texte : dans un embedding de phrase (all-MiniLM),
« privileged: true » et « privileged: false » ne diffèrent que d'un mot dans une
phrase dominée par le nom et le type du nœud. Mesuré sur un mini-AcmeCorp
(89 nœuds, 4 scénarios plantés, 3 graphes) : texte seul -> 0/12 scénarios
retrouvés ; texte + ces colonnes -> 11/12, et le témoin sain au nom inhabituel
(`legacy-cron`) jamais signalé. C'est l'« encodage one-hot des catégoriels » du
plan (P3.2), appliqué aux seuls attributs qui en ont besoin.

Codage : +1 vrai, -1 faux, 0 inconnu (attribut absent) -- jamais un faux par
défaut : l'absence de donnée n'est pas une valeur.

Liste FIGÉE et ordonnée (la dimension du vecteur en dépend). Le test
`test_every_promoted_key_is_classified` échoue si une clé est ajoutée à
NATIVE_PROMOTED_KEYS sans être rangée ici ou dans NON_FLAG_PROMOTED_KEYS :
un nouvel attribut de sécurité ne peut pas être oublié en silence.
"""

from __future__ import annotations

from typing import Any

SECURITY_FLAG_KEYS: tuple[str, ...] = (
    "account_enabled",
    "auth_required",
    "backup_configured",
    "cert_expired",
    "contains_pii",
    "critical_port_exposed",
    "has_mfa",
    "has_weak_cipher",
    "is_admin",
    "is_public",
    "permanent",
    "permanent_credential",
    "plaintext_secret",
    "port_22_exposed",
    "privileged",
    "rate_limited",
    "role_unused_90d",
    "run_as_root",
    "tls_cert_expired",
)

# Clés promues non booléennes : déjà portées par la carte texte et/ou le bloc numérique.
NON_FLAG_PROMOTED_KEYS: frozenset[str] = frozenset(
    {
        "criticality_raw",  # bloc numérique (DEC-037)
        "exit_plan_status",
        "owner",
        "owner_deployment",
        "package_name",
        "retention_years",
        "upn",  # DEC-053 : clé de rapprochement, pas un attribut de sécurité
        "vendor",  # DEC-053 : idem
    }
)


def _flag_value(value: Any) -> float:
    if value is True:
        return 1.0
    if value is False:
        return -1.0
    if isinstance(value, str) and value.strip().lower() in ("true", "false"):
        return 1.0 if value.strip().lower() == "true" else -1.0
    return 0.0


def build_security_flag_features(attributes: dict[str, Any]) -> list[float]:
    return [_flag_value(attributes.get(key)) for key in SECURITY_FLAG_KEYS]
