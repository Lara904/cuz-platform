# packages/compliance/dora_roi.py
"""Extrait du Register of Information (RoI) DORA, visant un scope complet pour la structure
réelle d'AcmeCorp (P2.17, DEC-018 --- décision explicite de Lara de construire le modèle de
données manquant plutôt que de garder un scope réduit, cf. DEC-017).

Contexte complet, sources officielles et justification détaillée de chaque écart restant : voir
le gap analysis DORA RoI (doc_dev, hors dépôt git --- Project Claude "Model SI Cyber") --- à lire
avant de modifier ce fichier.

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
  - DEC-020 (10/12/2026) --- MISE À JOUR MAJEURE : Lara a fourni le fichier officiel exact qui
    manquait (le "20241217 Annotated Table Layout DORADORA 4.0.xlsx", extrait du
    "Reporting technical package" EBA) ainsi que le fichier officiel des valeurs de liste
    déroulante ("List of possible values for all data fields with drop downs"). Toutes les
    colonnes des 15 templates utilisent désormais leur code ``cNNNN`` réel et leur libellé
    officiel exact, dans l'ordre réel du template --- plus un nom de colonne descriptif deviné
    pour les 13 templates qui n'étaient pas encore vérifiés (DEC-017/018/019). Les valeurs
    d'énumération officielles (``eba_...``) ne sont utilisées que lorsqu'un mappage déterministe
    et vérifié existe depuis la donnée CUz réelle (ex. code pays = ``eba_GA:`` + ISO-3166 alpha-2
    déjà stocké, confirmé par le fichier des valeurs possibles) --- jamais une correspondance
    sémantique devinée (ex. "confidential"/"high" côté CUz vers une échelle Low/Medium/High
    réglementaire) : ces champs restent ``NOT_COLLECTED``, documentés un par un ci-dessous.
  - Ce n'est TOUJOURS PAS un paquet xBRL-CSV soumissible (pas de META-INF/reportPackage.json,
    pas de FilingIndicators.csv, pas de validation contre la taxonomie XBRL réelle).
  - Aucun LEI dans ce module n'est un LEI réellement enregistré auprès d'un LOU GLEIF (voir
    tests/fixtures/acmecorp_roi_entity.json et acmecorp_third_party_lei.csv --- valeurs de
    test, structurellement valides, marquées comme telles).

RÈGLE de ce module (cohérente avec le reste du dépôt) : ne jamais fabriquer un identifiant
réglementaire (LEI, numéro de contrat, code d'énumération officiel) qui n'existe pas. Un
identifiant interne CUz (UUID de nœud) peut être exposé comme identifiant de ligne, mais
toujours accompagné du type réel ("INTERNAL_ID" si aucun code officiel ne s'applique), jamais
présenté comme un LEI/EUID/code national.
"""

from __future__ import annotations

import csv
import io
import zipfile
from dataclasses import dataclass
from typing import Any

NOT_COLLECTED = "#NOT_COLLECTED"
NOT_APPLICABLE = "#NOT_APPLICABLE"

INTERNAL_ID_CODE_TYPE = "INTERNAL_ID"  # jamais un code eba_qCO: officiel -- voir docstring module.
LEI_CODE_TYPE = "eba_qCO:qx2000"  # confirmé par "List of possible values..." (LISTIDTYPE), DEC-020.
NATIONAL_CODE_TYPE = "eba_qCO:qx2001"  # existe dans l'énumération officielle, jamais utilisé ici :
# CUz n'a aucune source de code d'enregistrement national pour un prestataire (SIREN etc.) --
# présenter un UUID interne comme un "code national" serait fabriquer un fait, pas seulement un
# identifiant (DEC-020). cf. INTERNAL_ID_CODE_TYPE ci-dessus pour le cas réellement utilisé.

# Codes officiels "type d'entité financière" (eba_CT:xNNN) confirmés par l'Annexe 2 de l'ITS
# ("list of licenced activities ... mapped to financial entity types", fichier fourni par Lara
# le 10/12/2026, cf. DEC-019) et recoupés avec "List of possible values for all data fields with
# drop downs" (DEC-020, même table de valeurs que LIST0101040/B_01.01). Clé = vocabulaire interne
# CUz (``entity_type`` de ReportingEntityConfig), normalisé en snake_case depuis le libellé
# officiel "Type of entity".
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

# Type d'activité ICT (champ "Type of ICT services", LISTSERVICE) -- confirmé par "List of
# possible values..." (DEC-020). Mappage volontairement PARTIEL : "software_as_a_service" (notre
# vocabulaire CSV contrats) correspond sans ambiguïté à "Cloud services: SaaS". En revanche
# "cloud_computing_services" (l'autre valeur utilisée dans tests/fixtures/acmecorp_contracts.csv)
# est ambigu -- il pourrait être IaaS (eba_TA:S17), PaaS (eba_TA:S18) ou SaaS (eba_TA:S19) -- choisir
# l'un des trois serait deviner, donc NOT_COLLECTED (gap analysis, nouvelle section dédiée).
ICT_SERVICE_TYPE_TO_EBA_CODE = {
    "software_as_a_service": "eba_TA:S19",
}

EXIT_PLAN_YES = "eba_BT:x28"
EXIT_PLAN_NO = "eba_BT:x29"


def country_to_eba_code(iso2: str | None) -> str:
    """``eba_GA:`` + code ISO-3166 alpha-2, confirmé déterministe par "List of possible values
    for all data fields with drop downs" (ex. ``eba_GA:FR``, ``eba_GA:IE`` -- vérifiés
    littéralement dans ce fichier, DEC-020). Ce n'est pas une correspondance devinée : CUz stocke
    déjà ses codes pays en ISO-3166 alpha-2, et le fichier officiel confirme que le code EBA est
    exactement ce préfixe -- aucune table de correspondance à deviner. NOT_COLLECTED si absent."""
    if not iso2:
        return NOT_COLLECTED
    return f"eba_GA:{iso2.strip().upper()}"


def currency_to_eba_code(iso_currency: str | None) -> str:
    """``eba_CU:`` + code ISO-4217, même logique que ``country_to_eba_code`` (``eba_CU:EUR``
    vérifié littéralement dans le fichier officiel des valeurs possibles, DEC-020)."""
    if not iso_currency:
        return NOT_COLLECTED
    return f"eba_CU:{iso_currency.strip().upper()}"


def ict_service_type_to_eba_code(raw: str | None) -> str:
    """Traduit le vocabulaire interne CUz (``type_of_ict_services`` du CSV contrats) en code
    officiel ``eba_TA:SNN``, uniquement pour les valeurs non ambiguës (DEC-020). Ne devine jamais
    entre plusieurs codes officiels plausibles -- NOT_COLLECTED sinon."""
    if not raw:
        return NOT_COLLECTED
    return ICT_SERVICE_TYPE_TO_EBA_CODE.get(raw, NOT_COLLECTED)


def entity_type_to_eba_code(entity_type: str) -> str:
    """Traduit le ``entity_type`` humain de ReportingEntityConfig (ex. "credit_institution") en
    code officiel ``eba_CT:xNNN`` de la liste déroulante DPM, confirmé par l'Annexe 2 de l'ITS.

    Ne renvoie JAMAIS un code approché ou deviné : une valeur absente de
    ``ENTITY_TYPE_TO_EBA_CODE`` renvoie NOT_COLLECTED plutôt qu'un code fabriqué (DEC-006/007)."""
    return ENTITY_TYPE_TO_EBA_CODE.get(entity_type, NOT_COLLECTED)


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
# Colonnes/libellés confirmés par "20241217 Annotated Table Layout DORADORA 4.0.xlsx" (DEC-020).

B_01_01_FIELDNAMES = ["c0010", "c0020", "c0030", "c0040", "c0050", "c0060"]
B_01_01_HEADER_LABELS = {
    "c0010": "LEI of the entity maintaining the register of information",
    "c0020": "Name of the entity",
    "c0030": "Country of the entity",
    "c0040": "Type of entity",
    "c0050": "Competent Authority",
    "c0060": "Date of the reporting",
}


def build_b_01_01_rows(entity: ReportingEntityConfig) -> list[dict[str, str]]:
    """Une seule ligne : l'entité qui maintient le registre (AcmeCorp elle-même). ``c0060``
    (date de la version du registre) reste NOT_COLLECTED : c'est une décision de l'équipe
    conformité au moment de la soumission, pas une donnée technique CUz."""
    return [
        {
            "c0010": entity.lei,
            "c0020": entity.name,
            "c0030": country_to_eba_code(entity.country),
            "c0040": entity_type_to_eba_code(entity.entity_type),
            "c0050": entity.competent_authority,
            "c0060": NOT_COLLECTED,
        }
    ]


# ── B_01.02 — Entités dans le périmètre de consolidation ────────────────────────────────────

B_01_02_FIELDNAMES = [
    "c0010",
    "c0020",
    "c0030",
    "c0040",
    "c0050",
    "c0060",
    "c0070",
    "c0080",
    "c0090",
    "c0100",
    "c0110",
]
B_01_02_HEADER_LABELS = {
    "c0010": "LEI of the entity",
    "c0020": "Name of the entity",
    "c0030": "Country of the entity",
    "c0040": "Type of entity",
    "c0050": "Hierarchy of the entity within the group (where applicable)",
    "c0060": "LEI of the direct parent undertaking of the entity",
    "c0070": "Date of last update",
    "c0080": "Date of integration in the Register of information",
    "c0090": "Date of deletion in the Register of information",
    "c0100": "Currency",
    "c0110": "Value of total assets - of the financial entity",
}


def build_b_01_02_rows(entity: ReportingEntityConfig) -> list[dict[str, str]]:
    """AcmeCorp ne fait pas partie d'un groupe (hypothèse du projet CUz, à confirmer par Lara
    si ce n'est plus le cas) : une seule ligne, l'entité elle-même -- confirmé obligatoire même
    hors groupe par l'Annexe I ("Where the financial entity ... does not belong to a group,
    only that financial entity shall be reported"). ``c0090`` (date de suppression du registre)
    est NOT_APPLICABLE : l'entité n'a jamais été retirée du registre. ``c0050``/``c0070``/``c0080``
    et ``c0100``/``c0110`` (total des actifs) restent NOT_COLLECTED : aucune source CUz
    n'alimente la hiérarchie de groupe (même hors groupe, un code de rôle officiel est attendu),
    les dates de mise à jour/intégration, ni le total des actifs de l'entité."""
    return [
        {
            "c0010": entity.lei,
            "c0020": entity.name,
            "c0030": country_to_eba_code(entity.country),
            "c0040": entity_type_to_eba_code(entity.entity_type),
            "c0050": NOT_COLLECTED,
            "c0060": NOT_APPLICABLE,  # pas de groupe, pas de parent
            "c0070": NOT_COLLECTED,
            "c0080": NOT_COLLECTED,
            "c0090": NOT_APPLICABLE,  # jamais supprimée du registre
            "c0100": NOT_COLLECTED,
            "c0110": NOT_COLLECTED,
        }
    ]


# ── B_01.03 — Liste des succursales ─────────────────────────────────────────────────────────
# AcmeCorp n'a pas de succursale (hypothèse du projet CUz). Un tableau vide est un résultat
# officiellement légitime (confirmé par une Q&A EIOPA citée dans le gap analysis §2), pas un
# gap de données.

B_01_03_FIELDNAMES = ["c0010", "c0020", "c0030", "c0040"]
B_01_03_HEADER_LABELS = {
    "c0010": "Identification code of the branch",
    "c0020": "LEI of the financial entity head office of the branch",
    "c0030": "Name of the branch",
    "c0040": "Country of the branch",
}


def build_b_01_03_rows() -> list[dict[str, str]]:
    return []


# ── B_02.01 — Contrats : informations générales ─────────────────────────────────────────────

B_02_01_FIELDNAMES = ["c0010", "c0020", "c0030", "c0040", "c0050"]
B_02_01_HEADER_LABELS = {
    "c0010": "Contractual arrangement reference number",
    "c0020": "Type of contractual arrangement",
    "c0030": "Overarching contractual arrangement reference number",
    "c0040": "Currency of the amount reported in RT.02.01.0050",
    "c0050": "Annual expense or estimated cost of the contractual arrangement for the past year",
}


def build_b_02_01_rows(contracts: list[dict[str, Any]]) -> list[dict[str, str]]:
    """``c0020`` (type d'arrangement) est posé à ``eba_CO:x1`` ("Standalone arrangement") pour
    chaque contrat : ce n'est pas une donnée devinée mais une conséquence structurelle du modèle
    CUz, qui ne représente aujourd'hui aucun lien entre contrats (pas de concept "accord-cadre" /
    "accord subséquent") -- chaque contrat connu est donc nécessairement autonome au sens de ce
    champ. ``c0030`` (référence de l'accord englobant) est en conséquence NOT_APPLICABLE."""
    rows = []
    for c in contracts:
        attrs = c.get("attributes") or {}
        rows.append(
            {
                "c0010": c["contract_reference_number"],
                "c0020": "eba_CO:x1",
                "c0030": NOT_APPLICABLE,
                "c0040": currency_to_eba_code(attrs.get("currency")),
                "c0050": attrs.get("annual_cost") or NOT_COLLECTED,
            }
        )
    return rows


# ── B_02.02 — Contrats : informations spécifiques ───────────────────────────────────────────

B_02_02_FIELDNAMES = [
    "c0010",
    "c0020",
    "c0030",
    "c0040",
    "c0050",
    "c0060",
    "c0070",
    "c0080",
    "c0090",
    "c0100",
    "c0110",
    "c0120",
    "c0130",
    "c0140",
    "c0150",
    "c0160",
    "c0170",
    "c0180",
]
B_02_02_HEADER_LABELS = {
    "c0010": "Contractual arrangement reference number",
    "c0020": "LEI of the entity making use of the ICT service(s)",
    "c0030": "Identification code of the ICT third-party service provider",
    "c0040": "Type of code to identify the ICT third-party service provider",
    "c0050": "Function identifier",
    "c0060": "Type of ICT services",
    "c0070": "Start date of the contractual arrangement",
    "c0080": "End date of the contractual arrangement",
    "c0090": "Reason of the termination or ending of the contractual arrangement",
    "c0100": "Notice period for the financial entity making use of the ICT service(s)",
    "c0110": "Notice period for the ICT third-party service provider",
    "c0120": "Country of the governing law of the contractual arrangement",
    "c0130": "Country of provision of the ICT services",
    "c0140": "Storage of data",
    "c0150": "Location of the data at rest (storage)",
    "c0160": "Location of management of the data (processing)",
    "c0170": "Sensitiveness of the data stored by the ICT third-party service provider",
    "c0180": "Level of reliance on the ICT service supporting the critical or important function.",
}


def build_b_02_02_rows(
    contracts: list[dict[str, Any]], entity: ReportingEntityConfig
) -> list[dict[str, str]]:
    """``c0170`` (sensibilité des données) et ``c0180`` (niveau de dépendance) restent
    NOT_COLLECTED malgré la présence de ``data_sensitivity``/``reliance_level`` dans le CSV
    contrats : ce sont des échelles internes CUz ("confidential"/"personal_data",
    "high"/"medium") qui ne correspondent pas terme à terme à l'énumération officielle
    (Low/Medium/High pour la sensibilité ; Not significant/Low/Material/Full pour la dépendance)
    -- les convertir serait un jugement de fond, pas un renommage, donc une fabrication
    potentielle (même principe que la criticité, gap analysis §3.3)."""
    rows = []
    for c in contracts:
        attrs = c.get("attributes") or {}
        provider_lei = c.get("provider_lei")
        rows.append(
            {
                "c0010": c["contract_reference_number"],
                "c0020": entity.lei,
                "c0030": provider_lei or c["provider_id"],
                "c0040": LEI_CODE_TYPE if provider_lei else NOT_COLLECTED,
                "c0050": c.get("function_id") or NOT_APPLICABLE,
                "c0060": ict_service_type_to_eba_code(attrs.get("type_of_ict_services")),
                "c0070": attrs.get("start_date") or NOT_COLLECTED,
                "c0080": attrs.get("end_date") or NOT_COLLECTED,
                "c0090": attrs.get("termination_reason") or NOT_COLLECTED,
                "c0100": attrs.get("notice_period_fe_days") or NOT_COLLECTED,
                "c0110": attrs.get("notice_period_tpp_days") or NOT_COLLECTED,
                "c0120": country_to_eba_code(attrs.get("governing_law_country")),
                "c0130": country_to_eba_code(attrs.get("country_of_provision")),
                "c0140": NOT_COLLECTED,  # pas de booléen "stockage de données" dans le CSV contrats
                "c0150": country_to_eba_code(attrs.get("data_at_rest_country")),
                "c0160": country_to_eba_code(attrs.get("data_management_country")),
                "c0170": NOT_COLLECTED,  # échelle interne non convertible, voir docstring
                "c0180": NOT_COLLECTED,  # échelle interne non convertible, voir docstring
            }
        )
    return rows


# ── B_02.03 — Contrats intra-groupe ──────────────────────────────────────────────────────────
# Non applicable : AcmeCorp n'appartient pas à un groupe.

B_02_03_FIELDNAMES = ["c0010", "c0020", "c0030"]
B_02_03_HEADER_LABELS = {
    "c0010": "Contractual arrangement reference number",
    "c0020": "Contractual arrangement linked to the contractual arrangement referred in RT.02.03.0010",
    "c0030": "Link",
}


def build_b_02_03_rows() -> list[dict[str, str]]:
    return []


# ── B_03.01 — Entités signataires côté entité financière ────────────────────────────────────

B_03_01_FIELDNAMES = ["c0010", "c0020", "c0030"]
B_03_01_HEADER_LABELS = {
    "c0010": "Contractual arrangement reference number",
    "c0020": "LEI of the entity signing the contractual arrangement",
    "c0030": "Link",
}


def build_b_03_01_rows(
    contracts: list[dict[str, Any]], entity: ReportingEntityConfig
) -> list[dict[str, str]]:
    """AcmeCorp n'appartenant pas à un groupe, l'entité signataire est toujours l'entité
    elle-même (pas de délégation intra-groupe possible). ``c0030`` ("Link") était une colonne
    non expliquée dans DEC-017/018 -- l'Annexe 2 annotée (DEC-020) confirme qu'il s'agit d'un
    indicateur booléen de présence du lien, avec valeur exemple "TRUE" -- toujours vrai pour
    toute ligne que ce module produit, puisqu'une ligne n'existe que si le lien existe."""
    rows = []
    for c in contracts:
        rows.append(
            {
                "c0010": c["contract_reference_number"],
                "c0020": entity.lei,
                "c0030": "true",
            }
        )
    return rows


# ── B_03.02 — Prestataires signataires ──────────────────────────────────────────────────────

B_03_02_FIELDNAMES = ["c0010", "c0020", "c0030"]
B_03_02_HEADER_LABELS = {
    "c0010": "Contractual arrangement reference number",
    "c0020": "Identification code of ICT third-party service provider",
    "c0030": "Type of code to identify the ICT third-party service provider",
}


def build_b_03_02_rows(contracts: list[dict[str, Any]]) -> list[dict[str, str]]:
    rows = []
    for c in contracts:
        provider_lei = c.get("provider_lei")
        rows.append(
            {
                "c0010": c["contract_reference_number"],
                "c0020": provider_lei or c["provider_id"],
                "c0030": LEI_CODE_TYPE if provider_lei else NOT_COLLECTED,
            }
        )
    return rows


# ── B_03.03 — Entités signataires pour fournir des services à d'autres entités du groupe ────
# Non applicable : pas de groupe, AcmeCorp ne fournit de services ICT à aucune autre entité.
# Note : le code officiel de la 3e colonne est bien "0031" (pas "0030"), tel qu'annoté dans le
# gabarit officiel -- un écart de numérotation confirmé par la source, pas une faute de frappe
# introduite ici.

B_03_03_FIELDNAMES = ["c0010", "c0020", "c0031"]
B_03_03_HEADER_LABELS = {
    "c0010": "Contractual arrangement reference number",
    "c0020": "LEI of the entity providing ICT services",
    "c0031": "Link",
}


def build_b_03_03_rows() -> list[dict[str, str]]:
    return []


# ── B_04.01 — Entités utilisatrices des services ICT ────────────────────────────────────────

B_04_01_FIELDNAMES = ["c0010", "c0020", "c0030", "c0040"]
B_04_01_HEADER_LABELS = {
    "c0010": "Contractual arrangement reference number",
    "c0020": "LEI of the entity making use of the ICT service(s)",
    "c0030": "Nature of the entity making use of the ICT service(s)",
    "c0040": "Identification code of the branch",
}


def build_b_04_01_rows(
    contracts: list[dict[str, Any]], entity: ReportingEntityConfig
) -> list[dict[str, str]]:
    """``c0030`` utilise l'énumération officielle confirmée (``eba_ZZ:x839`` "not a branch") :
    AcmeCorp elle-même fait usage du service, et n'est pas une succursale (même hypothèse déjà
    établie pour B_01.03). ``c0040`` reste NOT_APPLICABLE en conséquence."""
    rows = []
    for c in contracts:
        rows.append(
            {
                "c0010": c["contract_reference_number"],
                "c0020": entity.lei,
                "c0030": "eba_ZZ:x839",
                "c0040": NOT_APPLICABLE,
            }
        )
    return rows


# ── B_05.01 — Prestataires tiers ICT ────────────────────────────────────────────────────────

B_05_01_FIELDNAMES = [
    "c0010",
    "c0020",
    "c0030",
    "c0040",
    "c0050",
    "c0060",
    "c0070",
    "c0080",
    "c0090",
    "c0100",
    "c0110",
    "c0120",
]
B_05_01_HEADER_LABELS = {
    "c0010": "Identification code of ICT third-party service provider",
    "c0020": "Type of code to identify the ICT third-party service provider",
    "c0030": "Additional identification code of ICT third-party service provider",
    "c0040": "Type of additional identification code of the ICT third-party service provider",
    "c0050": "Legal name of the ICT third-party service provider",
    "c0060": "Name of the ICT third-party service provider in Latin alphabet",
    "c0070": "Type of person of the ICT third-party service provider",
    "c0080": "Country of the ICT third-party service provider's headquarters",
    "c0090": "Currency of the amount reported in RT.05.01.0070",
    "c0100": "Total annual expense or estimated cost of the ICT third-party service provider",
    "c0110": "Identification code of the ICT third-party service provider's ultimate parent undertaking",
    "c0120": "Type of code to identify the ICT third-party service provider's ultimate parent undertaking",
}


def build_b_05_01_rows(third_parties: list[dict[str, Any]]) -> list[dict[str, str]]:
    """``third_parties`` : une entrée par nœud THIRD_PARTY, avec au moins ``node_id``, ``name``
    et ``attributes`` (dict déjà parsé, pas la chaîne JSON brute). Si ``attributes.lei`` est
    posé (packages/loaders/third_party_lei_loader.py), il est utilisé comme identifiant réel ;
    sinon on retombe sur l'identifiant interne CUz, jamais présenté comme un LEI/code national
    (cf. ``LEI_CODE_TYPE``/``NATIONAL_CODE_TYPE`` en tête de module).

    ``c0060`` (nom en alphabet latin) reprend le nom légal tel quel : AcmeCorp et ses
    prestataires connus utilisent déjà des noms en alphabet latin, donc ce n'est pas une
    invention mais une reformulation exacte d'un fait déjà connu. Toutes les autres colonnes
    (identifiants additionnels, type de personne, siège, montants, société mère ultime) restent
    NOT_COLLECTED -- aucune source CUz ne les alimente aujourd'hui."""
    rows = []
    for tp in third_parties:
        attrs = tp.get("attributes") or {}
        lei = attrs.get("lei")
        name = tp.get("name") or NOT_COLLECTED
        rows.append(
            {
                "c0010": lei or tp["node_id"],
                "c0020": LEI_CODE_TYPE if lei else NOT_COLLECTED,
                "c0030": NOT_COLLECTED,
                "c0040": NOT_COLLECTED,
                "c0050": name,
                "c0060": name,
                "c0070": NOT_COLLECTED,
                "c0080": country_to_eba_code(attrs.get("country")),
                "c0090": NOT_COLLECTED,
                "c0100": NOT_COLLECTED,
                "c0110": NOT_COLLECTED,
                "c0120": NOT_COLLECTED,
            }
        )
    return rows


# ── B_05.02 — Chaîne d'approvisionnement des services ICT ───────────────────────────────────

B_05_02_FIELDNAMES = ["c0010", "c0020", "c0030", "c0040", "c0050", "c0060", "c0070"]
B_05_02_HEADER_LABELS = {
    "c0010": "Contractual arrangement reference number",
    "c0020": "Type of ICT services",
    "c0030": "Identification code of the ICT third-party service provider",
    "c0040": "Type of code to identify the ICT third-party service provider",
    "c0050": "Rank",
    "c0060": "Identification code of the recipient of sub-contracted ICT services",
    "c0070": "Type of code to identify the recipient of sub-contracted ICT services",
}


def build_b_05_02_rows(contracts: list[dict[str, Any]]) -> list[dict[str, str]]:
    """CUz ne modélise aujourd'hui que le prestataire direct de chaque contrat --- aucune donnée
    de sous-traitance en cascade (gap analysis §2). Chaque ligne est donc rang 1 (direct) ;
    ``c0060``/``c0070`` (destinataire d'un service sous-traité, s'il existe) restent
    NOT_COLLECTED plutôt que NOT_APPLICABLE : l'absence d'une chaîne de sous-traitance au-delà
    du rang 1 n'est pas structurellement exclue dans la réalité, seulement non modélisée ici."""
    rows = []
    for c in contracts:
        attrs = c.get("attributes") or {}
        provider_lei = c.get("provider_lei")
        rows.append(
            {
                "c0010": c["contract_reference_number"],
                "c0020": ict_service_type_to_eba_code(attrs.get("type_of_ict_services")),
                "c0030": provider_lei or c["provider_id"],
                "c0040": LEI_CODE_TYPE if provider_lei else NOT_COLLECTED,
                "c0050": "1",  # direct -- pas de sous-traitant modélisé, voir docstring
                "c0060": NOT_COLLECTED,
                "c0070": NOT_COLLECTED,
            }
        )
    return rows


# ── B_06.01 — Fonctions ──────────────────────────────────────────────────────────────────────

B_06_01_FIELDNAMES = [
    "c0010",
    "c0020",
    "c0030",
    "c0040",
    "c0050",
    "c0060",
    "c0070",
    "c0080",
    "c0090",
    "c0100",
]
B_06_01_HEADER_LABELS = {
    "c0010": "Function Identifier",
    "c0020": "Licenced activity",
    "c0030": "Function name",
    "c0040": "LEI of the financial entity",
    "c0050": "Criticality or importance assessment",
    "c0060": "Reasons for criticality or importance",
    "c0070": "Date of the last assessment of criticality or importance",
    "c0080": "Recovery time objective of the function",
    "c0090": "Recovery point objective of the function",
    "c0100": "Impact of discontinuing the function",
}


def build_b_06_01_rows(
    functions: list[dict[str, Any]], entity: ReportingEntityConfig
) -> list[dict[str, str]]:
    """``functions`` : une entrée par nœud BUSINESS_FUNCTION/BUSINESS_PROCESS, avec au moins
    ``node_id``, ``name`` et ``criticality_raw`` (propriété native, peut être None).

    ``c0020`` ("Type of licenced activity") reste NOT_COLLECTED (DEC-019) : CUz ne modélise pas,
    par fonction, quelle activité licenciée (liste de l'Annexe 2) elle supporte.

    ``c0050`` ("Criticality or importance assessment") est une énumération officielle
    (Yes/No/"Assessment not performed"), PAS l'échelle interne CUz à 4 niveaux
    (``criticality_raw``). AcmeCorp n'a jamais fait réaliser l'évaluation formelle requise par
    DORA Art. 3(29)/RTS -- CUz ne peut donc affirmer ni Oui ni Non sans fabriquer un résultat
    réglementaire à partir d'un champ ServiceNow interne qui mesure autre chose. Choix retenu :
    NOT_COLLECTED plutôt que ``eba_BT:x21`` ("Assessment not performed") -- ce dernier affirmerait
    positivement qu'aucune évaluation n'existe nulle part chez AcmeCorp, ce que CUz ne peut pas
    garantir (seulement que CUz n'en a pas connaissance). L'indication interne non autoritaire
    (``criticality_raw``) est en revanche placée dans ``c0060`` ("Reasons..."), un champ texte
    libre non contraint par une énumération -- là, l'exposer comme hypothèse de travail explicite
    est honnête et utile, pas une fabrication."""
    rows = []
    for fn in functions:
        criticality_raw = fn.get("criticality_raw")
        rows.append(
            {
                "c0010": fn["node_id"],
                "c0020": NOT_COLLECTED,
                "c0030": fn.get("name") or NOT_COLLECTED,
                "c0040": entity.lei,
                "c0050": NOT_COLLECTED,
                "c0060": (
                    f"Indication interne CUz (non vérifiée, non autoritaire) : "
                    f"criticality_raw={criticality_raw}"
                    if criticality_raw
                    else NOT_COLLECTED
                ),
                "c0070": NOT_COLLECTED,
                "c0080": NOT_COLLECTED,
                "c0090": NOT_COLLECTED,
                "c0100": NOT_COLLECTED,
            }
        )
    return rows


# ── B_07.01 — Évaluation des services ICT ───────────────────────────────────────────────────

B_07_01_FIELDNAMES = [
    "c0010",
    "c0020",
    "c0030",
    "c0040",
    "c0050",
    "c0060",
    "c0070",
    "c0080",
    "c0090",
    "c0100",
    "c0110",
    "c0120",
]
B_07_01_HEADER_LABELS = {
    "c0010": "Contractual arrangement reference number",
    "c0020": "Identification code of the ICT third-party service provider",
    "c0030": "Type of code to identify the ICT third-party service provider",
    "c0040": "Type of ICT services",
    "c0050": "Substitutability of the ICT third-party service provider",
    "c0060": (
        "Reason if the ICT third-party service provider is considered not substitutable "
        "or difficult to be substitutable"
    ),
    "c0070": "Date of the last audit on the ICT third-party service provider",
    "c0080": "Existence of an exit plan",
    "c0090": "Possibility of reintegration of the contracted ICT service",
    "c0100": "Impact of discontinuing the ICT services",
    "c0110": "Are there alternative ICT third-party service providers identified?",
    "c0120": "Identification of alternative ICT TPP",
}


def build_b_07_01_rows(contracts: list[dict[str, Any]]) -> list[dict[str, str]]:
    """``contracts`` entrées enrichies de ``provider_exit_plan_status`` (attribut natif
    THIRD_PARTY ``exit_plan_status``, posé par le mapper ServiceNow, cf. gap analysis §3.1 ---
    seul champ officiel de ce template que CUz alimente réellement aujourd'hui).

    ``c0080`` utilise l'énumération officielle confirmée (``eba_BT:x28``/``eba_BT:x29``)
    uniquement quand ServiceNow confirme explicitement l'absence de plan ("none") -- un signal
    positif, pas une case vide. Dans tout autre cas (statut renseigné mais non "none", ou
    complètement absent), NOT_COLLECTED : CUz ne peut pas non plus affirmer "Oui" sans
    confirmation explicite."""
    rows = []
    for c in contracts:
        attrs = c.get("attributes") or {}
        provider_lei = c.get("provider_lei")
        exit_plan_status = c.get("provider_exit_plan_status")
        exit_plan_exists = EXIT_PLAN_NO if exit_plan_status == "none" else NOT_COLLECTED
        rows.append(
            {
                "c0010": c["contract_reference_number"],
                "c0020": provider_lei or c["provider_id"],
                "c0030": LEI_CODE_TYPE if provider_lei else NOT_COLLECTED,
                "c0040": ict_service_type_to_eba_code(attrs.get("type_of_ict_services")),
                "c0050": NOT_COLLECTED,  # jugement humain, jamais déduit
                "c0060": NOT_COLLECTED,
                "c0070": NOT_COLLECTED,  # pas de registre d'audits dans CUz
                "c0080": exit_plan_exists,
                "c0090": NOT_COLLECTED,
                "c0100": NOT_COLLECTED,
                "c0110": NOT_COLLECTED,
                "c0120": NOT_APPLICABLE,  # pas d'alternative identifiée -- rien à nommer ici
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
    """En-têtes conformes à la convention plain-CSV ESA observée (cf. gap analysis §1, guide
    CSSF) --- pas le format binaire xBRL-CSV réel."""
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
  - voir le gap analysis DORA RoI (doc_dev, hors depot) pour la liste exacte, template par template.

Toute case marquee #NOT_COLLECTED correspond a un champ officiel du Data Point Model qu'aucun
connecteur ou fichier de configuration CUz n'alimente aujourd'hui -- ce n'est pas une case vide
par erreur, et ce n'est pas une valeur d'enumeration officielle ESA.
Toute case marquee #NOT_APPLICABLE correspond a un champ dont la structure reelle d'AcmeCorp
(entite unique, sans groupe, sans succursale) rend la non-reponse legitime.

Depuis le 10/12/2026 (DEC-020), les colonnes des 15 templates utilisent leurs codes officiels
reels (cNNNN) et leurs libelles exacts, confirmes contre le gabarit annote officiel de l'EBA
("20241217 Annotated Table Layout DORADORA 4.0") fourni par Lara. Les valeurs d'enumeration
officielles (eba_...) ne sont utilisees que lorsqu'un mappage deterministe et verifie existe
depuis la donnee CUz reelle (codes pays/devise, type d'entite, type de code d'identifiant) --
jamais une correspondance semantique devinee (ex. echelles de criticite/sensibilite internes
CUz vers les echelles reglementaires officielles, qui restent #NOT_COLLECTED).

Aucun LEI de ce zip n'est enregistre aupres d'un LOU GLEIF reel (voir
tests/fixtures/acmecorp_roi_entity.json / acmecorp_third_party_lei.csv).

Voir le gap analysis DORA RoI (doc_dev, hors depot cuz-platform) pour la liste complete des
ecarts avec le format officiel, et ce qu'il reste a faire pour produire un vrai registre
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
