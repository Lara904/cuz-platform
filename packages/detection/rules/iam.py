# packages/detection/rules/iam.py
from packages.detection.rules import RuleSpec, make_rule

IAM_001 = RuleSpec(
    rule_id="IAM-001",
    severity="HIGH",
    title="Identité humaine sans MFA",
    description="Un compte utilisateur actif n'a pas de MFA configuré.",
    remediation_hint="Imposer l'enregistrement MFA (Conditional Access) pour ce compte.",
    cypher="""
MATCH (u:CuzNode {tenant_id: $tenant_id, node_type: 'USER'})
WHERE u.has_mfa = false AND u.account_enabled = true
RETURN [u.id] AS node_ids, [u.name] AS node_names
""",
)

# DEC-049 : HAS_ROLE / ALLOWS sont produites par l'IAM MinIO (compte -> policy ->
# bucket, packages/connectors/minio_connector/iam.py). Avant, aucune source ne les
# produisait : la règle ne pouvait se déclencher sur aucun graphe réel. Un futur
# connecteur IAM cloud (P2.20, AWS IAM) produit la même chaîne sans changer la règle.
OAUTH_LATERAL_001 = RuleSpec(
    rule_id="OAUTH-LATERAL-001",
    severity="HIGH",
    title="Service account OAuth vers données PII",
    description="Un service account accède à un stockage contenant des PII.",
    remediation_hint="Restreindre le rôle du service account au strict nécessaire.",
    cypher="""
MATCH (sa:CuzNode {tenant_id: $tenant_id, node_type: 'SERVICE_ACCOUNT'})
      -[:CUZ_EDGE {edge_type: 'HAS_ROLE'}]->(r:CuzNode)
      -[:CUZ_EDGE {edge_type: 'ALLOWS'}]->(bucket:CuzNode {node_type: 'STORAGE'})
WHERE bucket.contains_pii = true
RETURN [sa.id, bucket.id] AS node_ids, [sa.name, bucket.name] AS node_names
""",
)

# DEC-052 : croise l'absence de MFA (IAM-001) et ce que le compte peut atteindre. Un compte
# sans MFA est un risque ; un compte sans MFA qui détient un rôle d'administration (Entra,
# Kubernetes, MinIO...) ou un rôle ouvrant des données personnelles, c'est une prise de
# contrôle à un mot de passe près. Le rôle peut être tenu directement ou via un groupe
# (MEMBER_OF sur 0 ou 1 saut : groupes Entra « role-assignable »). Seuls les USER dont
# has_mfa vaut explicitement false : une identité dont le MFA est inconnu (utilisateur
# Kubernetes) n'est jamais supposée sans MFA.
IAM_PRIV_NO_MFA_001 = RuleSpec(
    rule_id="IAM-PRIV-NO-MFA-001",
    severity="CRITICAL",
    title="Identité privilégiée sans MFA",
    description=(
        "Un compte utilisateur actif sans MFA détient un rôle d'administration, ou un rôle qui "
        "lui ouvre des données personnelles : un seul mot de passe compromis suffit."
    ),
    remediation_hint=(
        "Imposer le MFA à ce compte avant toute autre action (Conditional Access), puis "
        "réduire ses droits au strict nécessaire ou passer à une élévation temporaire (PIM)."
    ),
    cypher="""
MATCH (u:CuzNode {tenant_id: $tenant_id, node_type: 'USER'})
WHERE u.has_mfa = false AND u.account_enabled = true
MATCH (u)-[:CUZ_EDGE*0..1 {edge_type: 'MEMBER_OF'}]->(holder:CuzNode {tenant_id: $tenant_id})
      -[:CUZ_EDGE {edge_type: 'HAS_ROLE'}]->(r:CuzNode {tenant_id: $tenant_id, node_type: 'ROLE'})
OPTIONAL MATCH (r)-[:CUZ_EDGE {edge_type: 'ALLOWS'}]->(t:CuzNode {tenant_id: $tenant_id})
WHERE t.contains_pii = true
WITH u, r, collect(DISTINCT t) AS pii
WHERE r.is_admin = true OR size(pii) > 0
WITH u, collect(DISTINCT r) AS roles, collect(pii) AS pii_lists
WITH u, roles, reduce(acc = [], l IN pii_lists | acc + [x IN l WHERE NOT x IN acc]) AS pii_targets
RETURN [u.id] + [r IN roles | r.id] + [t IN pii_targets | t.id] AS node_ids,
       [u.name] + [r IN roles | r.name] + [t IN pii_targets | t.name] AS node_names,
       [r IN roles WHERE r.is_admin = true | r.name] AS admin_roles,
       [t IN pii_targets | t.name] AS pii_resources
""",
)

RULES = [make_rule(IAM_001), make_rule(OAUTH_LATERAL_001), make_rule(IAM_PRIV_NO_MFA_001)]
