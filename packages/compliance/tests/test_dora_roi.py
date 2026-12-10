# packages/compliance/tests/test_dora_roi.py
"""Tests du module packages/compliance/dora_roi.py (P2.17, scope complet DEC-018).

Portée : valider la structure de l'extrait (codes/noms de colonnes documentés, marquage
explicite NOT_COLLECTED vs NOT_APPLICABLE, non-fabrication d'identifiants réglementaires), pas
une conformité DPM/XBRL réelle (hors de portée de ce sandbox, cf.
docs/dora-roi-format-gap-analysis.md §5)."""

import zipfile
from io import BytesIO

from packages.compliance.dora_roi import (
    B_01_01_FIELDNAMES,
    B_05_01_FIELDNAMES,
    B_06_01_FIELDNAMES,
    INTERNAL_ID_CODE_TYPE,
    LEI_CODE_TYPE,
    NOT_APPLICABLE,
    NOT_COLLECTED,
    ReportingEntityConfig,
    RoiExtract,
    build_b_01_01_rows,
    build_b_01_02_rows,
    build_b_01_03_rows,
    build_b_02_01_rows,
    build_b_02_02_rows,
    build_b_02_03_rows,
    build_b_03_01_rows,
    build_b_03_02_rows,
    build_b_03_03_rows,
    build_b_04_01_rows,
    build_b_05_01_rows,
    build_b_05_02_rows,
    build_b_06_01_rows,
    build_b_07_01_rows,
    build_b_99_01_rows,
    build_roi_zip,
    entity_type_to_eba_code,
    is_valid_lei,
    load_reporting_entity_config,
    map_criticality_to_roi_hint,
    render_table_csv,
)

ENTITY = ReportingEntityConfig(
    lei="TESTACMECORP00000157",
    name="AcmeCorp Financial Services",
    country="FR",
    entity_type="credit_institution",
    competent_authority="ACPR (placeholder)",
)

CONTRACT_NO_LEI = {
    "contract_reference_number": "CTR-ACME-0001",
    "attributes": {
        "type_of_ict_services": "cloud_computing_services",
        "currency": "EUR",
        "annual_cost": "120000",
        "country_of_provision": "FR",
        "start_date": "2024-01-01",
        "notice_period_tpp_days": "60",
        "governing_law_country": "FR",
    },
    "provider_id": "n-pay",
    "provider_lei": None,
    "provider_exit_plan_status": "none",
    "function_id": "n-bp-pay",
}

CONTRACT_WITH_LEI = {
    "contract_reference_number": "CTR-ACME-0002",
    "attributes": {},
    "provider_id": "n-hr",
    "provider_lei": "TESTACMEHRSAAS000089",
    "provider_exit_plan_status": None,
    "function_id": None,
}


# ── ReportingEntityConfig ─────────────────────────────────────────────────────


def test_load_reporting_entity_config_from_dict():
    cfg = load_reporting_entity_config(
        {
            "lei": "TESTACMECORP00000157",
            "name": "AcmeCorp",
            "country": "FR",
            "entity_type": "credit_institution",
            "competent_authority": "ACPR",
        }
    )
    assert cfg.lei == "TESTACMECORP00000157"


# ── B_01.01 / B_01.02 / B_01.03 ───────────────────────────────────────────────


def test_b_01_01_is_a_single_row_for_the_reporting_entity():
    rows = build_b_01_01_rows(ENTITY)
    assert rows == [
        {
            "lei": ENTITY.lei,
            "entity_name": ENTITY.name,
            "country": ENTITY.country,
            "entity_type": "eba_CT:x12",  # code officiel, pas le vocabulaire interne CUz
            "competent_authority": ENTITY.competent_authority,
        }
    ]


def test_entity_type_to_eba_code_uses_confirmed_annex_2_codes():
    """eba_CT:x12 = "credit institution", confirmé par l'Annexe 2 de l'ITS fournie par Lara
    (DEC-019) --- ne pas renvoyer un code deviné pour une valeur absente de la table."""
    assert entity_type_to_eba_code("credit_institution") == "eba_CT:x12"
    assert entity_type_to_eba_code("investment_firm") == "eba_CT:x599"
    assert entity_type_to_eba_code("some_unmapped_future_entity_type") == NOT_COLLECTED


def test_b_01_02_reports_the_entity_itself_when_not_part_of_a_group():
    rows = build_b_01_02_rows(ENTITY)
    assert len(rows) == 1
    assert rows[0]["lei"] == ENTITY.lei
    assert rows[0]["type_of_financial_entity"] == "eba_CT:x12"  # code officiel, pas le raw string
    assert rows[0]["lei_of_direct_parent"] == NOT_APPLICABLE  # pas de groupe, pas de parent


def test_b_01_03_is_legitimately_empty_acmecorp_has_no_branches():
    assert build_b_01_03_rows() == []


def test_b_02_03_is_legitimately_empty_acmecorp_has_no_group():
    assert build_b_02_03_rows() == []


def test_b_03_03_is_legitimately_empty_no_intra_group_provision():
    assert build_b_03_03_rows() == []


def test_b_99_01_is_legitimately_empty_no_custom_codes_used():
    assert build_b_99_01_rows() == []


# ── B_02.01 / B_02.02 (contrats) ──────────────────────────────────────────────


def test_b_02_01_maps_currency_and_cost_marks_unmapped_fields_not_collected():
    rows = build_b_02_01_rows([CONTRACT_NO_LEI])
    assert rows[0]["contract_reference_number"] == "CTR-ACME-0001"
    assert rows[0]["currency"] == "EUR"
    assert rows[0]["annual_cost"] == "120000"
    assert rows[0]["type_of_arrangement"] == NOT_COLLECTED  # pas dans le CSV contrats


def test_b_02_02_uses_lei_when_provider_lei_known_else_internal_id():
    rows = build_b_02_02_rows([CONTRACT_NO_LEI, CONTRACT_WITH_LEI], ENTITY)
    assert rows[0]["provider_id_code"] == "n-pay"
    assert rows[0]["provider_id_code_type"] == INTERNAL_ID_CODE_TYPE
    assert rows[1]["provider_id_code"] == "TESTACMEHRSAAS000089"
    assert rows[1]["provider_id_code_type"] == LEI_CODE_TYPE
    assert rows[0]["lei_of_financial_entity"] == ENTITY.lei


def test_b_02_02_missing_function_is_not_applicable_not_fabricated():
    rows = build_b_02_02_rows([CONTRACT_WITH_LEI], ENTITY)
    assert rows[0]["function_id"] == NOT_APPLICABLE


def test_b_02_02_unmapped_official_field_is_not_collected():
    rows = build_b_02_02_rows([CONTRACT_WITH_LEI], ENTITY)
    assert rows[0]["storage_of_data"] == NOT_COLLECTED
    assert rows[0]["start_date"] == NOT_COLLECTED  # absent de CONTRACT_WITH_LEI["attributes"]


# ── B_03.01 / B_03.02 / B_04.01 ───────────────────────────────────────────────


def test_b_03_01_signing_entity_is_the_reporting_entity_itself_no_group():
    rows = build_b_03_01_rows([CONTRACT_NO_LEI], ENTITY)
    assert rows[0]["lei_of_signing_entity"] == ENTITY.lei


def test_b_03_02_uses_provider_lei_when_known():
    rows = build_b_03_02_rows([CONTRACT_WITH_LEI])
    assert rows[0]["provider_id_code"] == "TESTACMEHRSAAS000089"
    assert rows[0]["provider_id_code_type"] == LEI_CODE_TYPE


def test_b_04_01_branch_identifier_is_not_applicable_entity_is_not_a_branch():
    rows = build_b_04_01_rows([CONTRACT_NO_LEI], ENTITY)
    assert rows[0]["branch_identifier"] == NOT_APPLICABLE
    assert rows[0]["lei_of_financial_entity"] == ENTITY.lei


# ── B_05.01 ──────────────────────────────────────────────────────────────────


def test_b_05_01_falls_back_to_internal_id_when_no_lei_known():
    rows = build_b_05_01_rows([{"node_id": "tp-1", "name": "Acme-Payment-SaaS", "attributes": {}}])
    assert rows == [
        {
            "c0010": "tp-1",
            "c0010_type": INTERNAL_ID_CODE_TYPE,
            "c0050": "Acme-Payment-SaaS",
            "c0080": NOT_COLLECTED,
        }
    ]


def test_b_05_01_uses_real_lei_when_known_not_internal_id():
    rows = build_b_05_01_rows(
        [{"node_id": "tp-2", "name": "Acme-HR-SaaS", "attributes": {"lei": "TESTACMEHRSAAS000089"}}]
    )
    assert rows[0]["c0010"] == "TESTACMEHRSAAS000089"
    assert rows[0]["c0010_type"] == LEI_CODE_TYPE


def test_b_05_01_identifier_type_is_never_lei_or_euid_without_a_real_lei():
    """RÈGLE du module : un id interne ne doit jamais être présenté comme un identifiant
    réglementaire réel."""
    rows = build_b_05_01_rows([{"node_id": "tp-1", "name": "X", "attributes": {}}])
    assert rows[0]["c0010_type"] not in ("LEI", "EUID")


def test_b_05_01_uses_country_attribute_when_present():
    rows = build_b_05_01_rows([{"node_id": "tp-2", "name": "Y", "attributes": {"country": "FR"}}])
    assert rows[0]["c0080"] == "FR"


def test_b_05_01_missing_name_marked_not_collected_not_blank():
    rows = build_b_05_01_rows([{"node_id": "tp-3", "name": "", "attributes": {}}])
    assert rows[0]["c0050"] == NOT_COLLECTED


# ── B_05.02 ──────────────────────────────────────────────────────────────────


def test_b_05_02_every_known_provider_is_rank_1_no_subcontractor_data():
    rows = build_b_05_02_rows([CONTRACT_NO_LEI, CONTRACT_WITH_LEI])
    assert all(r["chain_rank"] == "1" for r in rows)


# ── B_06.01 ──────────────────────────────────────────────────────────────────


def test_b_06_01_maps_function_name_criticality_hint_and_real_entity_lei():
    rows = build_b_06_01_rows(
        [{"node_id": "bf-1", "name": "Paiement client", "criticality_raw": "critical"}], ENTITY
    )
    assert rows == [
        {
            "c0010": "bf-1",
            "c0020": NOT_COLLECTED,  # type d'activité licenciée -- pas modélisé par fonction
            "c0030": "Paiement client",
            "c0040": ENTITY.lei,
            "c0050": "LIKELY_CRITICAL_OR_IMPORTANT (non vérifié)",
        }
    ]


def test_b_06_01_criticality_hint_is_never_an_official_enum_value():
    """L'évaluation officielle DORA de criticité est binaire (Art. 3(29)) et définie par des
    critères RTS, pas par le vocabulaire interne CUz --- la valeur exportée doit donc rester
    explicitement non autoritaire."""
    for raw in ("critical", "high", "medium", "low"):
        hint = map_criticality_to_roi_hint(raw)
        assert "non vérifié" in hint


def test_b_06_01_missing_criticality_is_not_collected():
    rows = build_b_06_01_rows([{"node_id": "bf-2", "name": "Z", "criticality_raw": None}], ENTITY)
    assert rows[0]["c0050"] == NOT_COLLECTED


def test_map_criticality_unknown_value_is_not_collected():
    assert map_criticality_to_roi_hint("unknown-vocab") == NOT_COLLECTED
    assert map_criticality_to_roi_hint(None) == NOT_COLLECTED


# ── B_07.01 ──────────────────────────────────────────────────────────────────


def test_b_07_01_maps_exit_plan_status_none_to_false():
    rows = build_b_07_01_rows([CONTRACT_NO_LEI])
    assert rows[0]["exit_plan_exists"] == "false"


def test_b_07_01_unknown_exit_plan_status_is_not_collected_never_guessed():
    rows = build_b_07_01_rows([CONTRACT_WITH_LEI])
    assert rows[0]["exit_plan_exists"] == NOT_COLLECTED


def test_b_07_01_never_fabricates_substitutability_or_audit_date():
    rows = build_b_07_01_rows([CONTRACT_NO_LEI])
    assert rows[0]["substitutability"] == NOT_COLLECTED
    assert rows[0]["last_audit_date"] == NOT_COLLECTED


# ── Rendu CSV / zip ────────────────────────────────────────────────────────────


def test_render_table_csv_header_matches_fieldnames():
    csv_text = render_table_csv(B_05_01_FIELDNAMES, [])
    header = csv_text.splitlines()[0]
    assert header == ",".join(B_05_01_FIELDNAMES)


def _empty_extract(**overrides) -> RoiExtract:
    base = dict(
        b_01_01_rows=build_b_01_01_rows(ENTITY),
        b_01_02_rows=build_b_01_02_rows(ENTITY),
        b_01_03_rows=build_b_01_03_rows(),
        b_02_01_rows=[],
        b_02_02_rows=[],
        b_02_03_rows=build_b_02_03_rows(),
        b_03_01_rows=[],
        b_03_02_rows=[],
        b_03_03_rows=build_b_03_03_rows(),
        b_04_01_rows=[],
        b_05_01_rows=[],
        b_05_02_rows=[],
        b_06_01_rows=[],
        b_07_01_rows=[],
        b_99_01_rows=build_b_99_01_rows(),
    )
    base.update(overrides)
    return RoiExtract(**base)


def test_build_roi_zip_contains_all_fifteen_official_templates_plus_readme():
    zip_bytes = build_roi_zip(_empty_extract())
    with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
        names = set(zf.namelist())
    expected = {
        f"b_{a}.csv"
        for a in [
            "01_01",
            "01_02",
            "01_03",
            "02_01",
            "02_02",
            "02_03",
            "03_01",
            "03_02",
            "03_03",
            "04_01",
            "05_01",
            "05_02",
            "06_01",
            "07_01",
            "99_01",
        ]
    } | {"README.txt"}
    assert names == expected


def test_build_roi_zip_b_01_01_contains_entity_lei():
    zip_bytes = build_roi_zip(_empty_extract())
    with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
        b_01_01_text = zf.read("b_01_01.csv").decode()
    assert ENTITY.lei in b_01_01_text
    assert b_01_01_text.splitlines()[0] == ",".join(B_01_01_FIELDNAMES)


def test_build_roi_zip_readme_explains_not_applicable_vs_not_collected():
    zip_bytes = build_roi_zip(_empty_extract())
    with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
        readme = zf.read("README.txt").decode()
    assert "NOT_APPLICABLE" in readme or "#NOT_APPLICABLE" in readme
    assert "NOT_COLLECTED" in readme or "#NOT_COLLECTED" in readme
    assert "PAS" in readme and "soumissible" in readme


def test_build_roi_zip_b_06_01_still_uses_official_dpm_codes():
    rows = build_b_06_01_rows(
        [{"node_id": "bf-1", "name": "Y", "criticality_raw": "critical"}], ENTITY
    )
    zip_bytes = build_roi_zip(_empty_extract(b_06_01_rows=rows))
    with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
        b_06_01_text = zf.read("b_06_01.csv").decode()
    assert b_06_01_text.splitlines()[0] == ",".join(B_06_01_FIELDNAMES)


# ── Validation LEI (ISO 17442, mod-97) ────────────────────────────────────────


def test_is_valid_lei_accepts_a_correctly_checksummed_code():
    # LEI réel et public (Deutsche Bank AG), utilisé uniquement pour vérifier l'algorithme de
    # clé de contrôle --- aucun LEI produit par ce module n'est réellement enregistré (voir
    # docstring du module et tests/fixtures/acmecorp_roi_entity.json).
    assert is_valid_lei("529900T8BM49AURSDO55") is True


def test_is_valid_lei_rejects_altered_checksum():
    assert is_valid_lei("529900T8BM49AURSDO54") is False


def test_is_valid_lei_rejects_wrong_length():
    assert is_valid_lei("TOOSHORT") is False


def test_is_valid_lei_normalizes_case_before_checking():
    assert is_valid_lei("529900t8bm49aursdo55") is True


def test_is_valid_lei_rejects_invalid_characters():
    assert is_valid_lei("529900T8BM49AURSD#55") is False


def test_fixture_test_lei_values_are_structurally_valid():
    """Les LEI de test utilisés dans les fixtures (tests/fixtures/acmecorp_roi_entity.json,
    acmecorp_third_party_lei.csv) doivent passer le checksum --- sinon ce ne serait même pas un
    LEI de test crédible, juste une chaîne au hasard."""
    assert is_valid_lei("TESTACMECORP00000157") is True
    assert is_valid_lei("TESTACMEPAYSAAS00010") is True
    assert is_valid_lei("TESTACMEHRSAAS000089") is True
