# packages/compliance/dora_roi.py
"""Extrait du Register of Information (RoI) DORA, visant un scope complet pour la structure
réelle d'AcmeCorp (P2.17, DEC-018 --- décision explicite de Lara de construire le modèle de
données manquant plutôt que de garder un scope réduit, cf. DEC-017).

Contexte complet, sources officielles et justification détaillée de chaque écart restant dans
docs/dora-roi-format-gap-analysis.md --- à lire avant de modifier ce fichier.

Ce que ce module fait et ne fait PAS (important --- cf. "si on dit qu'on couvre un scope
complet il se doit d'être complet") :

  - Il produit un tableau pour les 15 templates officiels niveau entité de l'Annexe I de
    l'ITS (B_01.01 à B_99.01, liste complète confirmée section 1 du gap analysis). Aucun
    n'est silencieusement omis.
  - Pour chaque template, un tableau VIDE est un résultat légitime et distinct d'un tableau
    non peuplé par manque de données : ``NOT_APPLICABLE`` (structure réelle d'AcmeCorp --- pas
    de groupe, pas de succursale, aucun code "autre" personnalisé --- donc le template officiel
    n'a rien à contenir) est utilisé partout où c'est le cas, jamais confondu avec
    ``NOT_COLLECTED`` (une donnée qui existe réglementairement mais qu'aucune source CUz
    n'alimente aujourd'hui).
  - Les codes de colonnes ``cNNNN`` du Data Point Model ne sont utilisés QUE pour B_05.01 et
    B_06.01, où ils ont été vérifiés contre le PDF officiel "Data Model for DORA RoI" de l'EBA.
    Pour tous les autres templates, les colonnes sont nommées de façon descriptive
    (``snake_case``), PAS avec un code ``cNNNN`` inventé --- le mappage vers le code DPM exact
    de chaque champ reste à confirmer contre les gabarits Excel annotés officiels (annexe I +
    DPM v4.0), que ce sandbox ne peut pas télécharger (cf. gap analysis §5, point 2). Prétendre
    un code officiel non vérifié serait fabriquer un résultat, ce que ce dépôt interdit
    explicitement (DEC-006/DEC-007).
  - DEC-019 (10/12/2026) : Lara a fourni l'Annexe 2 officielle de l'ITS ("list of licenced
    activities ... mapped to financial entity types") --- un document réellement différent de
    l'Annexe I (qui liste les 15 templates et leurs champs) mais qui confirme deux choses
    vérifiables : (a) la liste complète des codes officiels ``eba_CT:xNNN`` pour le champ "type
    d'entité financière" (voir ``ENTITY_TYPE_TO_EBA_CODE`` ci-dessous, désormais utilisés dans
    B_01.01/B_01.02 à la place du vocabulaire interne CUz) ; (b) l'existence d'une colonne
    ``c0020`` dans B_06.01 ("Type of licenced activity") qui avait été omise, désormais présente
    mais NOT_COLLECTED (CUz ne modélise pas l'activité licenciée par fonction). Le mappage des
    13 autres templates vers leurs codes ``cNNNN`` exacts reste non confirmé --- point (a)
    ci-dessus de la gap analysis §5 reste ouvert, il faut l'Annexe I elle-même (ou le
    "Reporting technical package" annoté), pas l'Annexe 2.
  - Ce n'est TOUJOURS PAS un paquet xBRL-CSV soumissible (pas de META-INF/reportPackage.json,
    pas de FilingIndicators.csv, pas de validation contre la taxonomie XBRL réelle).
  - Aucun LEI dans ce module n'est un LEI réellement enregistré auprès d'un LOU GLEIF (voir
    tests/fixtures/acmecorp_roi_entity.json et acmecorp_third_party_lei.csv --- valeurs de
    test, structurellement valides, marquées comme telles).

RÈGLE de ce module (cohérente avec le reste du dépôt) : ne jamais fabriquer un identifiant
réglementaire (LEI, numéro de contrat, code d'énumération officiel) qui n'existe pas. Un
identifiant interne CUz (UUID de nœud) peut être exposé comme identifiant de ligne, mais
toujours accompagné du type réel ("INTERNAL_ID"), jamais présenté comme un LEI/EUID.
"""

from __future__ import annotations

import csv
import io
import zipfile
from dataclasses import dataclass
from typing import Any

NOT_COLLECTED = "#NOT_COLLECTED"
NOT_APPLICABLE = "#NOT_APPLICABLE"

# Vocabulaire interne CUz (hérité de ServiceNow business_criticality, cf.
# packages/connectors/servicenow/mapper.py) vers une indication de criticité DORA. Volontairement
# PAS un code d'énumération officiel ``eba_...`` : c'est une hypothèse de travail à confirmer par
# un humain, jamais une classification réglementaire (cf. gap analysis §3.3).
_CRITICALITY_TO_ROI_HINT = {
    "critical": "LIKELY_CRITICAL_OR_IMPORTANT (non vérifié)",
    "high": "LIKELY_CRITICAL_OR_IMPORTANT (non vérifié)",
    "medium": "LIKELY_NOT_CRITICAL (non vérifié)",
    "low": "LIKELY_NOT_CRITICAL (non vérifié)",
}

INTERNAL_ID_CODE_TYPE = "INTERNAL_ID"  # jamais "LEI" ni "EUID" : voir docstring du module.
LEI_CODE_TYPE = "LEI"

# Codes officiels "type d'entité financière" (eba_CT:xNNN) confirmés par l'Annexe 2 de l'ITS
# ("list of licenced activities ... mapped to financial entity types", fichier fourni par Lara
# le 10/12/2026, cf. DEC-019). Cette annexe documente explicitement que ces codes alimentent le
# champ B_06.01.0020, mais la même liste de valeurs est la liste déroulante "type d'entité"
# utilisée par B_01.01 et B_01.02 -- PAS une invention : reproduction verbatim de la colonne
# "Code of entity type" du fichier Annexe 2. Clé = vocabulaire interne CUz (``entity_type`` de
# ReportingEntityConfig), normalisé en snake_case à partir du libellé "Type of entity" officiel.
ENTITY_TYPE_TO_EBA_CODE = {
    "credit_institution": "eba_CT:x12",
    "crowdfunding_service_provider": "eba_CT:x314",
    "management_company": "eba_CT:x639",
    "manager_of_alternative_investment_funds": "eba_CT:x307",
    "central_counterparty": "eba_CT:x643",
    "central_securities_depository": "eba_CT:x304",
    "issuer_of_asset_referenced_tokens": "eba_CT:x310",
    "crypto_asset_service_provider": "eba_CT:x303",
    "trading_venue": "eba_CT:x305",
    "payment_institution": "eba_CT:x300",
    "account_information_service_provider": "eba_CT:x301",
    "electronic_money_institution": "eba_CT:x302",
    "data_reporting_service_provider": "eba_CT:x308",
    "securitisation_repository": "eba_CT:x315",
    "trade_repository": "eba_CT:x306",
    "administrator_of_critical_benchmarks": "eba_CT:x313",
    "credit_rating_agency": "eba_CT:x312",
    "institution_for_occupational_retirement_provision": "eba_CT:x311",
    "investment_firm": "eba_CT:x599",
    "reinsurance_intermediary": "eba_CT:x320",
    "insurance_intermediary": "eba_CT:x320",
    "ancillary_insurance_intermediary": "eba_CT:x320",
    "insurance_or_reinsurance_undertaking": "eba_CT:x309",
}


def entity_type_to_eba_code(entity_type: str) -> str:
    """Traduit le ``entity_type`` humain de ReportingEntityConfig (ex. "credit_institution") en
    code officiel ``eba_CT:xNNN`` de la liste déroulante DPM, confirmé par l'Annexe 2 de l'ITS.

    Ne renvoie JAMAIS un code approché ou deviné : une valeur absente de
    ``ENTITY_TYPE_TO_EBA_CODE`` renvoie NOT_COLLECTED plutôt qu'un code fabriqué (DEC-006/007)."""
    return ENTITY_TYPE_TO_EBA_CODE.get(entity_type, NOT_COLLECTED)


def map_criticality_to_roi_hint(criticality_raw: str | None) -> str:
    """Traduit ``criticality_raw`` (vocabulaire interne CUz) en indication DORA non autoritaire.

    Ne renvoie jamais une des valeurs d'énumération officielle du Data Point Model --- seulement
    une hypothèse de travail explicitement marquée ``(non vérifié)``, ou NOT_COLLECTED si la
    donnée source est absente. Voir gap analysis §3.3 pour l'écart sémantique (4 niveaux CUz vs
    classification binaire réglementaire DORA Art. 3(29))."""
    if not criticality_raw:
        return NOT_COLLECTED
    return _CRITICALITY_TO_ROI_HINT.get(criticality_raw, NOT_COLLECTED)


@dataclass(frozen=True)
class ReportingEntityConfig:
    """Métadonnées de l'entité financière elle-même (AcmeCorp). Source :
    tests/fixtures/acmecorp_roi_entity.json --- une configuration humaine maintenue par l'équipe
    conformité, au même titre que acmecorp_crypto_endpoints.json en P2.16. PAS une donnée du
    graphe Neo4j ni une colonne Postgres (cf. gap analysis §3.2 pour la justification de ce
    choix)."""

    lei: str
    name: str
    country: str
    entity_type: str
    competent_authority: str


def load_reporting_entity_config(data: dict[str, Any]) -> ReportingEntityConfig:
    """``data`` : le JSON déjà chargé de acmecorp_roi_entity.json (ou équivalent par tenant,
    à terme). Aucune valeur par défaut fabriquée : une clé manquante lève une KeyError plutôt
    que d'inventer une métadonnée réglementaire."""
    return ReportingEntityConfig(
        lei=data["lei"],
        name=data["name"],
        country=data["country"],
        entity_type=data["entity_type"],
        competent_authority=data["competent_authority"],
    )


# ── B_01.01 — Entité maintenant le registre ─────────────────────────────────────────────────

B_01_01_FIELDNAMES = ["lei", "entity_name", "country", "entity_type", "competent_authority"]


def build_b_01_01_rows(entity: ReportingEntityConfig) -> list[dict[str, str]]:
    """Une seule ligne : l'entité qui maintient le registre (AcmeCorp elle-même).
    ``reference_date`` (date de la version du registre) est volontairement absent : c'est une
    décision de l'équipe conformité au moment de la soumission, pas une donnée technique CUz."""
    return [
        {
            "lei": entity.lei,
            "entity_name": entity.name,
            "country": entity.country,
            "entity_type": entity_type_to_eba_code(entity.entity_type),
            "competent_authority": entity.competent_authority,
        }
    ]


# ── B_01.02 — Entités dans le périmètre de consolidation ────────────────────────────────────

B_01_02_FIELDNAMES = [
    "lei",
    "entity_name",
    "country",
    "type_of_financial_entity",
    "hierarchy_within_group",
    "lei_of_direct_parent",
]


def build_b_01_02_rows(entity: ReportingEntityConfig) -> list[dict[str, str]]:
    """AcmeCorp ne fait pas partie d'un groupe (hypothèse du projet CUz, à confirmer par Lara
    si ce n'est plus le cas) : une seule ligne, l'entité elle-même -- confirmé obligatoire même
    hors groupe par l'Annexe I ("Where the financial entity ... does not belong to a group,
    only that financial entity shall be reported")."""
    return [
        {
            "lei": entity.lei,
            "entity_name": entity.name,
            "country": entity.country,
            "type_of_financial_entity": entity_type_to_eba_code(entity.entity_type),
            # Valeur officielle de la liste déroulante DPM non confirmée (gap analysis §2) :
            # on sait seulement que ce champ reste obligatoire même hors groupe.
            "hierarchy_within_group": NOT_COLLECTED,
            "lei_of_direct_parent": NOT_APPLICABLE,  # pas de groupe, pas de parent
        }
    ]


# ── B_01.03 — Liste des succursales ─────────────────────────────────────────────────────────
# AcmeCorp n'a pas de succursale (hypothèse du projet CUz). Un tableau vide est un résultat
# officiellement légitime (confirmé par une Q&A EIOPA citée dans le gap analysis §2), pas un
# gap de données.

B_01_03_FIELDNAMES = ["branch_identifier", "branch_country", "lei_of_financial_entity"]


def build_b_01_03_rows() -> list[dict[str, str]]:
    return []


# ── B_02.01 — Contrats : informations générales ─────────────────────────────────────────────

B_02_01_FIELDNAMES = [
    "contract_reference_number",
    "type_of_arrangement",
    "overarching_arrangement_reference",
    "currency",
    "annual_cost",
]


def build_b_02_01_rows(contracts: list[dict[str, Any]]) -> list[dict[str, str]]:
    rows = []
    for c in contracts:
        attrs = c.get("attributes") or {}
        rows.append(
            {
                "contract_reference_number": c["contract_reference_number"],
                "type_of_arrangement": NOT_COLLECTED,  # pas dans le CSV contrats aujourd'hui
                "overarching_arrangement_reference": NOT_APPLICABLE,  # pas de hiérarchie modélisée
                "currency": attrs.get("currency") or NOT_COLLECTED,
                "annual_cost": attrs.get("annual_cost") or NOT_COLLECTED,
            }
        )
    return rows


# ── B_02.02 — Contrats : informations spécifiques ───────────────────────────────────────────

B_02_02_FIELDNAMES = [
    "contract_reference_number",
    "lei_of_financial_entity",
    "provider_id_code",
    "provider_id_code_type",
    "function_id",
    "type_of_ict_service",
    "country_of_provision",
    "start_date",
    "end_date",
    "termination_reason",
    "notice_period_fe_days",
    "notice_period_tpp_days",
    "governing_law_country",
    "storage_of_data",
    "data_at_rest_country",
    "data_management_country",
    "data_sensitivity",
    "reliance_level",
]


def build_b_02_02_rows(
    contracts: list[dict[str, Any]], entity: ReportingEntityConfig
) -> list[dict[str, str]]:
    rows = []
    for c in contracts:
        attrs = c.get("attributes") or {}
        provider_lei = c.get("provider_lei")
        rows.append(
            {
                "contract_reference_number": c["contract_reference_number"],
                "lei_of_financial_entity": entity.lei,
                "provider_id_code": provider_lei or c["provider_id"],
                "provider_id_code_type": LEI_CODE_TYPE if provider_lei else INTERNAL_ID_CODE_TYPE,
                "function_id": c.get("function_id") or NOT_APPLICABLE,
                "type_of_ict_service": attrs.get("type_of_ict_services") or NOT_COLLECTED,
                "country_of_provision": attrs.get("country_of_provision") or NOT_COLLECTED,
                "start_date": attrs.get("start_date") or NOT_COLLECTED,
                "end_date": attrs.get("end_date") or NOT_COLLECTED,
                "termination_reason": attrs.get("termination_reason") or NOT_COLLECTED,
                "notice_period_fe_days": attrs.get("notice_period_fe_days") or NOT_COLLECTED,
                "notice_period_tpp_days": attrs.get("notice_period_tpp_days") or NOT_COLLECTED,
                "governing_law_country": attrs.get("governing_law_country") or NOT_COLLECTED,
                "storage_of_data": NOT_COLLECTED,  # pas dans le CSV contrats aujourd'hui
                "data_at_rest_country": attrs.get("data_at_rest_country") or NOT_COLLECTED,
                "data_management_country": attrs.get("data_management_country") or NOT_COLLECTED,
                "data_sensitivity": attrs.get("data_sensitivity") or NOT_COLLECTED,
                "reliance_level": attrs.get("reliance_level") or NOT_COLLECTED,
            }
        )
    return rows


# ── B_02.03 — Contrats intra-groupe ──────────────────────────────────────────────────────────
# Non applicable : AcmeCorp n'appartient pas à un groupe.

B_02_03_FIELDNAMES = ["contract_reference_number", "related_contract_reference_number"]


def build_b_02_03_rows() -> list[dict[str, str]]:
    return []


# ── B_03.01 — Entités signataires côté entité financière ────────────────────────────────────

B_03_01_FIELDNAMES = ["contract_reference_number", "lei_of_signing_entity", "extra_column_note"]


def build_b_03_01_rows(
    contracts: list[dict[str, Any]], entity: ReportingEntityConfig
) -> list[dict[str, str]]:
    """AcmeCorp n'appartenant pas à un groupe, l'entité signataire est toujours l'entité
    elle-même (pas de délégation intra-groupe possible)."""
    rows = []
    for c in contracts:
        rows.append(
            {
                "contract_reference_number": c["contract_reference_number"],
                "lei_of_signing_entity": entity.lei,
                # Une Q&A EBA demande elle-même à quoi sert cette colonne supplémentaire du
                # template (gap analysis §2) --- non résolu publiquement au moment de l'écriture.
                "extra_column_note": NOT_COLLECTED,
            }
        )
    return rows


# ── B_03.02 — Prestataires signataires ──────────────────────────────────────────────────────

B_03_02_FIELDNAMES = [
    "contract_reference_number",
    "provider_id_code",
    "provider_id_code_type",
    "extra_column_note",
]


def build_b_03_02_rows(contracts: list[dict[str, Any]]) -> list[dict[str, str]]:
    rows = []
    for c in contracts:
        provider_lei = c.get("provider_lei")
        rows.append(
            {
                "contract_reference_number": c["contract_reference_number"],
                "provider_id_code": provider_lei or c["provider_id"],
                "provider_id_code_type": LEI_CODE_TYPE if provider_lei else INTERNAL_ID_CODE_TYPE,
                "extra_column_note": NOT_COLLECTED,  # même colonne ambiguë que B_03.01/B_03.03
            }
        )
    return rows


# ── B_03.03 — Entités signataires pour fournir des services à d'autres entités du groupe ────
# Non applicable : pas de groupe, AcmeCorp ne fournit de services ICT à aucune autre entité.

B_03_03_FIELDNAMES = ["contract_reference_number", "lei_of_signing_entity", "extra_column_note"]


def build_b_03_03_rows() -> list[dict[str, str]]:
    return []


# ── B_04.01 — Entités utilisatrices des services ICT ────────────────────────────────────────

B_04_01_FIELDNAMES = [
    "contract_reference_number",
    "lei_of_financial_entity",
    "branch_identifier",
    "type_of_ict_service",
]


def build_b_04_01_rows(
    contracts: list[dict[str, Any]], entity: ReportingEntityConfig
) -> list[dict[str, str]]:
    rows = []
    for c in contracts:
        attrs = c.get("attributes") or {}
        rows.append(
            {
                "contract_reference_number": c["contract_reference_number"],
                "lei_of_financial_entity": entity.lei,
                # Colonne obligatoire seulement si l'entité est une succursale (gap analysis §2)
                # --- AcmeCorp n'en est pas une : NOT_APPLICABLE, pas NOT_COLLECTED.
                "branch_identifier": NOT_APPLICABLE,
                "type_of_ict_service": attrs.get("type_of_ict_services") or NOT_COLLECTED,
            }
        )
    return rows


# ── B_05.01 — Prestataires tiers ICT ────────────────────────────────────────────────────────

B_05_01_FIELDNAMES = ["c0010", "c0010_type", "c0050", "c0080"]
B_05_01_HEADER_LABELS = {
    "c0010": "Identification code of the third-party service provider",
    "c0010_type": "Type of code to identify the third-party service provider",
    "c0050": "Legal name of the third-party service provider",
    "c0080": "Country of the third-party service provider's headquarters",
}


def build_b_05_01_rows(third_parties: list[dict[str, Any]]) -> list[dict[str, str]]:
    """``third_parties`` : une entrée par nœud THIRD_PARTY, avec au moins ``node_id``, ``name``
    et ``attributes`` (dict déjà parsé, pas la chaîne JSON brute). Si ``attributes.lei`` est
    posé (packages/loaders/third_party_lei_loader.py), il est utilisé comme identifiant réel ;
    sinon on retombe sur l'identifiant interne CUz, jamais présenté comme un LEI."""
    rows = []
    for tp in third_parties:
        attrs = tp.get("attributes") or {}
        lei = attrs.get("lei")
        rows.append(
            {
                "c0010": lei or tp["node_id"],
                "c0010_type": LEI_CODE_TYPE if lei else INTERNAL_ID_CODE_TYPE,
                "c0050": tp.get("name") or NOT_COLLECTED,
                "c0080": attrs.get("country") or NOT_COLLECTED,
            }
        )
    return rows


# ── B_05.02 — Chaîne d'approvisionnement des services ICT ───────────────────────────────────

B_05_02_FIELDNAMES = [
    "contract_reference_number",
    "provider_id_code",
    "provider_id_code_type",
    "chain_rank",
]


def build_b_05_02_rows(contracts: list[dict[str, Any]]) -> list[dict[str, str]]:
    """CUz ne modélise aujourd'hui que le prestataire direct de chaque contrat --- aucune donnée
    de sous-traitance en cascade (gap analysis §2). Chaque ligne est donc rang 1 (direct) ; un
    vrai rang 2+ nécessiterait un concept "sous-traitant" absent du graphe aujourd'hui."""
    rows = []
    for c in contracts:
        provider_lei = c.get("provider_lei")
        rows.append(
            {
                "contract_reference_number": c["contract_reference_number"],
                "provider_id_code": provider_lei or c["provider_id"],
                "provider_id_code_type": LEI_CODE_TYPE if provider_lei else INTERNAL_ID_CODE_TYPE,
                "chain_rank": "1",  # direct -- pas de sous-traitant modélisé, voir docstring
            }
        )
    return rows


# ── B_06.01 — Fonctions ──────────────────────────────────────────────────────────────────────

B_06_01_FIELDNAMES = ["c0010", "c0020", "c0030", "c0040", "c0050"]
B_06_01_HEADER_LABELS = {
    "c0010": "Function identifier",
    "c0020": "Type of licenced activity",
    "c0030": "Function name",
    "c0040": "LEI of the financial entity",
    "c0050": "Criticality or importance assessment",
}


def build_b_06_01_rows(
    functions: list[dict[str, Any]], entity: ReportingEntityConfig
) -> list[dict[str, str]]:
    """``functions`` : une entrée par nœud BUSINESS_FUNCTION/BUSINESS_PROCESS, avec au moins
    ``node_id``, ``name`` et ``criticality_raw`` (propriété native, peut être None).

    ``c0020`` ("Type of licenced activity", code ``eba_TA:xNNN``) a été ajouté le 10/12/2026
    (DEC-019) après lecture de l'Annexe 2 de l'ITS fournie par Lara : cette colonne existe
    réellement dans le template officiel et avait été omise jusqu'ici. Elle reste NOT_COLLECTED
    -- CUz ne modélise pas, au niveau d'une fonction métier individuelle, quelle(s) activité(s)
    licenciées (parmi la liste de l'Annexe 2, propre au type d'entité) cette fonction supporte ;
    déduire un code ``eba_TA:x...`` à partir du seul nom de la fonction serait fabriquer un
    résultat (DEC-006/007)."""
    rows = []
    for fn in functions:
        rows.append(
            {
                "c0010": fn["node_id"],
                "c0020": NOT_COLLECTED,
                "c0030": fn.get("name") or NOT_COLLECTED,
                "c0040": entity.lei,
                "c0050": map_criticality_to_roi_hint(fn.get("criticality_raw")),
            }
        )
    return rows


# ── B_07.01 — Évaluation des services ICT ───────────────────────────────────────────────────

B_07_01_FIELDNAMES = [
    "contract_reference_number",
    "provider_id_code",
    "provider_id_code_type",
    "type_of_ict_service",
    "substitutability",
    "last_audit_date",
    "exit_plan_exists",
    "alternative_provider_identified",
]


def build_b_07_01_rows(contracts: list[dict[str, Any]]) -> list[dict[str, str]]:
    """``contracts`` entrées enrichies de ``provider_exit_plan_status`` (attribut natif
    THIRD_PARTY ``exit_plan_status``, posé par le mapper ServiceNow, cf. gap analysis §3.1 ---
    seul champ officiel de ce template que CUz alimente réellement aujourd'hui)."""
    rows = []
    for c in contracts:
        attrs = c.get("attributes") or {}
        provider_lei = c.get("provider_lei")
        exit_plan_status = c.get("provider_exit_plan_status")
        if exit_plan_status == "none":
            exit_plan_exists = "false"
        elif exit_plan_status:
            exit_plan_exists = NOT_COLLECTED  # vocabulaire interne non mappé à bit officiel
        else:
            exit_plan_exists = NOT_COLLECTED
        rows.append(
            {
                "contract_reference_number": c["contract_reference_number"],
                "provider_id_code": provider_lei or c["provider_id"],
                "provider_id_code_type": LEI_CODE_TYPE if provider_lei else INTERNAL_ID_CODE_TYPE,
                "type_of_ict_service": attrs.get("type_of_ict_services") or NOT_COLLECTED,
                "substitutability": NOT_COLLECTED,  # jugement humain, jamais déduit
                "last_audit_date": NOT_COLLECTED,  # pas de registre d'audits dans CUz
                "exit_plan_exists": exit_plan_exists,
                "alternative_provider_identified": NOT_COLLECTED,
            }
        )
    return rows


# ── B_99.01 — Définitions des codes personnalisés ───────────────────────────────────────────
# Non applicable : cet extrait n'utilise aucun code "autre"/personnalisé --- toutes les valeurs
# produites sont soit un champ officiel renseigné, soit NOT_COLLECTED/NOT_APPLICABLE (qui ne
# sont pas des codes d'énumération ESA et n'ont donc pas à être définis ici).

B_99_01_FIELDNAMES = ["custom_code", "definition"]


def build_b_99_01_rows() -> list[dict[str, str]]:
    return []


# ── Rendu CSV / zip ──────────────────────────────────────────────────────────────────────────


def render_table_csv(fieldnames: list[str], rows: list[dict[str, str]]) -> str:
    """En-têtes en minuscules, conforme à la convention plain-CSV ESA observée (cf. gap
    analysis §1, guide CSSF) --- pas le format binaire xBRL-CSV réel."""
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


_README = """Extrait du Register of Information DORA (scope complet pour la structure reelle
d'AcmeCorp -- entite unique, sans groupe, sans succursale) --- PAS un paquet xBRL-CSV soumissible.

Ce zip contient un fichier CSV par template officiel niveau entite de l'Annexe I (15 au total,
B_01.01 a B_99.01). Un fichier VIDE signifie l'un des deux :
  - le template est NOT_APPLICABLE a la structure reelle d'AcmeCorp (pas de groupe, pas de
    succursale, aucun code personnalise utilise) -- resultat officiellement legitime, pas un gap ;
  - voir docs/dora-roi-format-gap-analysis.md pour la liste exacte, template par template.

Toute case marquee #NOT_COLLECTED correspond a un champ officiel du Data Point Model qu'aucun
connecteur ou fichier de configuration CUz n'alimente aujourd'hui -- ce n'est pas une case vide
par erreur, et ce n'est pas une valeur d'enumeration officielle ESA.
Toute case marquee #NOT_APPLICABLE correspond a un champ dont la structure reelle d'AcmeCorp
(entite unique, sans groupe, sans succursale) rend la non-reponse legitime.

Les colonnes de B_05.01 et B_06.01 utilisent les codes officiels du Data Point Model (cNNNN),
verifies contre le PDF "Data Model for DORA RoI" de l'EBA. Les colonnes de tous les autres
templates sont nommees de facon descriptive : leur code DPM exact reste a confirmer contre les
gabarits Excel annotes officiels (non telechargeables depuis ce sandbox, voir gap analysis §5).

Aucun LEI de ce zip n'est enregistre aupres d'un LOU GLEIF reel (voir
tests/fixtures/acmecorp_roi_entity.json / acmecorp_third_party_lei.csv).

Voir docs/dora-roi-format-gap-analysis.md (dans le depot cuz-platform) pour la liste complete
des ecarts avec le format officiel, et ce qu'il reste a faire pour produire un vrai registre
soumissible.

Ce fichier n'a pas ete valide contre les regles de validation DPM/taxonomie officielles de
l'EBA/ESMA/EIOPA, et n'a pas ete soumis a un client ou consultant DORA reel pour retour.
"""


@dataclass(frozen=True)
class RoiExtract:
    b_01_01_rows: list[dict[str, str]]
    b_01_02_rows: list[dict[str, str]]
    b_01_03_rows: list[dict[str, str]]
    b_02_01_rows: list[dict[str, str]]
    b_02_02_rows: list[dict[str, str]]
    b_02_03_rows: list[dict[str, str]]
    b_03_01_rows: list[dict[str, str]]
    b_03_02_rows: list[dict[str, str]]
    b_03_03_rows: list[dict[str, str]]
    b_04_01_rows: list[dict[str, str]]
    b_05_01_rows: list[dict[str, str]]
    b_05_02_rows: list[dict[str, str]]
    b_06_01_rows: list[dict[str, str]]
    b_07_01_rows: list[dict[str, str]]
    b_99_01_rows: list[dict[str, str]]


_TABLES: list[tuple[str, list[str]]] = [
    ("b_01_01", B_01_01_FIELDNAMES),
    ("b_01_02", B_01_02_FIELDNAMES),
    ("b_01_03", B_01_03_FIELDNAMES),
    ("b_02_01", B_02_01_FIELDNAMES),
    ("b_02_02", B_02_02_FIELDNAMES),
    ("b_02_03", B_02_03_FIELDNAMES),
    ("b_03_01", B_03_01_FIELDNAMES),
    ("b_03_02", B_03_02_FIELDNAMES),
    ("b_03_03", B_03_03_FIELDNAMES),
    ("b_04_01", B_04_01_FIELDNAMES),
    ("b_05_01", B_05_01_FIELDNAMES),
    ("b_05_02", B_05_02_FIELDNAMES),
    ("b_06_01", B_06_01_FIELDNAMES),
    ("b_07_01", B_07_01_FIELDNAMES),
    ("b_99_01", B_99_01_FIELDNAMES),
]


def build_roi_zip(extract: RoiExtract) -> bytes:
    """Construit le zip (un ``b_xx_xx.csv`` par template officiel + README.txt). Nommage des
    fichiers aligné sur la convention plain-CSV observée (``b_xx.xx`` en minuscules, cf. gap
    analysis §1) --- ce n'est pas pour autant un zip de soumission valide (pas de
    META-INF/reportPackage.json ni de FilingIndicators.csv, cf. docstring du module)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        for table_name, fieldnames in _TABLES:
            rows = getattr(extract, f"{table_name}_rows")
            zf.writestr(f"{table_name}.csv", render_table_csv(fieldnames, rows))
        zf.writestr("README.txt", _README)
    return buffer.getvalue()


# ── Validation LEI (ISO 17442) ───────────────────────────────────────────────────────────────

_LEI_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def is_valid_lei(code: str) -> bool:
    """Valide le format d'un LEI (ISO 17442) : 20 caracteres alphanumeriques majuscules, les
    18 premiers etant l'identifiant et les 2 derniers une cle de controle mod-97 (norme ISO
    7064, module 97-10), comme pour un IBAN. Ne verifie PAS que le LEI est reellement enregistre
    aupres d'un LOU GLEIF -- cela necessiterait un appel reseau a l'API GLEIF, hors de portee ici
    (cf. gap analysis §5)."""
    code = code.strip().upper()
    if len(code) != 20 or not all(c in _LEI_ALPHABET for c in code):
        return False
    numeric = "".join(str(_LEI_ALPHABET.index(c)) if c.isalpha() else c for c in code)
    return int(numeric) % 97 == 1
