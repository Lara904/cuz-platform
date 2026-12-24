# packages/core/scoring/confidence.py

# Poids de confiance par source (configurables par tenant)
DEFAULT_SOURCE_WEIGHTS: dict[str, float] = {
    "servicenow": 0.80,  # CMDB — données saisies manuellement
    "azure": 0.95,  # API cloud — données auto-collectées
    "entra_id": 0.95,  # IAM Microsoft
    "github": 0.90,  # Source de vérité pour le code
    "kubernetes": 0.92,  # API K8s
    "sentinel": 0.85,  # Alertes sécurité
    "terraform": 0.88,  # IaC
    "minio": 0.85,  # ← AJOUTER
    "gitea": 0.88,  # ← AJOUTER
    "cloud_detection": 0.85,  # alertes Defender (même ordre que sentinel)
    "vuln_scanner": 0.85,  # scanner de vulnérabilités (même ordre que cloud_detection)
    "crypto_scan": 0.85,  # P2.16 : scan TLS/certificats, observation réseau directe
    # DEC-053 (P2.19-P2.24)
    "network_egress": 0.80,  # logs DNS/proxy : observation réelle, rapprochement par catalogue
    "expense": 0.75,  # notes de frais : indirect (un paiement n'est pas un usage)
    "cloud_generic": 0.95,  # API d'inventaire du provider (Resource Graph, Config, Asset Inv.)
    "network_physical": 0.85,  # SNMP/LLDP ou export fabricant
    "ea_tool": 0.80,  # déclaratif (architecture d'entreprise), comparable à la CMDB
    "manual": 0.80,  # saisie humaine (ex: BIA, processus métier) — comparable à la CMDB
}


def compute_confidence(
    sources: list[str], weights: dict[str, float] = DEFAULT_SOURCE_WEIGHTS
) -> float:
    """Formule bayésienne : confidence = 1 - prod(1 - s_i) pour toutes les sources."""
    if not sources:
        return 0.0
    product = 1.0
    for source in sources:
        s_i = weights.get(source, 0.5)  # 0.5 par défaut si source inconnue
        product *= 1.0 - s_i
    return round(1.0 - product, 4)
