# packages/detection/rules/secrets.py
"""P2.24 (DEC-053) : SECRET-STALE-001 -- secret non tourné depuis plus de 180 jours.

Alimentée par le connecteur secrets_manager (Vault), qui pose sur l'APPLICATION consommatrice
`stale_secret_count` (secrets dont la version courante a plus de SECRET_STALE_DAYS jours) et
`oldest_secret_age_days`. Le seuil est appliqué au scan (variable d'environnement), la règle
lit le résultat : un changement de seuil prend effet au scan suivant."""

from packages.detection.rules import RuleSpec, make_rule

SECRET_STALE_001 = RuleSpec(
    rule_id="SECRET-STALE-001",
    severity="MEDIUM",
    title="Secret non tourné depuis plus de 180 jours",
    description=(
        "Au moins un secret consommé par cette application n'a pas été renouvelé depuis plus "
        "de 180 jours : en cas de fuite passée, il serait encore valide."
    ),
    remediation_hint=(
        "Planifier la rotation du secret (nouvelle version dans le gestionnaire, redéploiement "
        "de l'application), puis révoquer l'ancienne valeur. Coordonner avec l'équipe "
        "applicative : une rotation non synchronisée coupe le service."
    ),
    cypher="""
MATCH (n:CuzNode {tenant_id: $tenant_id})
WHERE n.stale_secret_count > 0
RETURN [n.id] AS node_ids, [n.name] AS node_names,
       n.stale_secret_count AS stale_secrets, n.oldest_secret_age_days AS oldest_age_days
""",
)

RULES = [make_rule(SECRET_STALE_001)]
