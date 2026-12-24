# packages/detection/cmdb_scope.py
"""DEC-049 : périmètre de la CMDB, partagé par SHADOW-IT-001 (P1.18) et l'indicateur
de couverture `/coverage` -- une seule définition, les deux ne peuvent pas diverger.

Le plan (P1.18) mesure « ce qui est vu techniquement mais pas déclaré en CMDB ». Cette
question n'a de sens que pour ce qu'une CMDB est censée contenir : des éléments de
configuration (serveurs, applications, bases, buckets, réseaux, clusters, comptes cloud,
certificats, prestataires...). Sont HORS périmètre, parce que leur référentiel est un
autre système, jamais la CMDB :

- identités (USER, SERVICE_ACCOUNT, GROUP, ROLE) : l'annuaire (Entra ID, IAM). Dans
  ServiceNow, les personnes sont dans `sys_user`, table ITSM alimentée DEPUIS l'annuaire,
  pas des éléments de CMDB. Constat du 24/12 : tous les comptes Entra sortaient en
  SHADOW-IT-001, et un compte inconnu de l'annuaire relève des règles IAM, pas d'un écart
  de CMDB ;
- composition logicielle (VULNERABILITY, ARTIFACT) : SBOM / scanner (P2.17) ;
- inventaire cryptographique (CRYPTO_ASSET) : CBOM (P2.16) ;
- CONTRACT : hors code (plan V3 §9).

De même, un nœud vu UNIQUEMENT par une source déclarative (`manual` : processus métier
chargés à la main, P1.16 ; `ea_tool` : outil d'architecture, P2.23) n'est pas « vu par une
source technique ».

Un NodeType ajouté plus tard est DANS le périmètre par défaut : un oubli se voit (alertes
en trop), il ne masque jamais un actif.
"""

from packages.core.models.enums import NodeType

NON_CMDB_NODE_TYPES: tuple[str, ...] = (
    NodeType.USER.value,
    NodeType.SERVICE_ACCOUNT.value,
    NodeType.GROUP.value,
    NodeType.ROLE.value,
    NodeType.VULNERABILITY.value,
    NodeType.ARTIFACT.value,
    NodeType.CRYPTO_ASSET.value,
    NodeType.CONTRACT.value,
)
DECLARATIVE_SOURCES: tuple[str, ...] = ("manual", "ea_tool")
# DEC-053 (P2.19) : sources de découverte EXTERNE (trafic sortant, paiements). Un actif vu
# uniquement par elles n'est connu d'AUCUNE source interne : shadow IT « au sens Beamy »,
# plus grave qu'un actif vu techniquement mais simplement non déclaré en CMDB.
EXTERNAL_DISCOVERY_SOURCES: tuple[str, ...] = ("network_egress", "expense")


def cypher_list(values: tuple[str, ...]) -> str:
    return "[" + ", ".join(f"'{v}'" for v in values) + "]"


def cmdb_scope_condition(var: str = "n") -> str:
    """Condition Cypher : `var` est un actif du périmètre CMDB, vu par une source technique.
    Les alertes/recommandations cloud (`node_subtype`) ne sont pas des actifs."""
    return (
        f"NOT {var}.node_type IN {cypher_list(NON_CMDB_NODE_TYPES)} "
        f"AND {var}.node_subtype IS NULL "
        f"AND any(s IN {var}.sources WHERE NOT s IN {cypher_list(DECLARATIVE_SOURCES)})"
    )
