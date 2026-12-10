# packages/compliance/tests/test_dora_roi.py
"""Tests du module packages/compliance/dora_roi.py (P2.17).

Portée : valider la structure de l'extrait (codes de colonnes officiels, marquage explicite des
champs non collectés, non-fabrication d'identifiants réglementaires), pas une conformité DPM/
XBRL réelle (hors de portée de ce sandbox, cf. docs/dora-roi-format-gap-analysis.md §5)."""

import zipfile
from io import BytesIO

from packages.compliance.dora_roi import (
    B_05_01_FIELDNAMES,
    B_06_01_FIELDNAMES,
    INTERNAL_ID_CODE_TYPE,
    NOT_COLLECTED,
    RoiExtract,
    build_b_05_01_rows,
    build_b_06_01_rows,
    build_roi_zip,
    is_valid_lei,
    map_criticality_to_roi_hint,
    render_table_csv,
)

# ── B_05.01 ──────────────────────────────────────────────────────────────────


def test_b_05_01_maps_name_and_marks_identifier_as_internal_not_lei():
    rows = build_b_05_01_rows([{"node_id": "tp-1", "name": "Acme-Payment-SaaS", "attributes": {}}])
    assert rows == [
        {
            "c0010": "tp-1",
            "c0010_type": INTERNAL_ID_CODE_TYPE,
            "c0050": "Acme-Payment-SaaS",
            "c0080": NOT_COLLECTED,
        }
    ]


def test_b_05_01_identifier_type_is_never_lei_or_euid():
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


# ── B_06.01 ──────────────────────────────────────────────────────────────────


def test_b_06_01_maps_function_name_and_criticality_hint():
    rows = build_b_06_01_rows(
        [{"node_id": "bf-1", "name": "Paiement client", "criticality_raw": "critical"}]
    )
    assert rows == [
        {
            "c0010": "bf-1",
            "c0030": "Paiement client",
            "c0040": NOT_COLLECTED,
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
    rows = build_b_06_01_rows([{"node_id": "bf-2", "name": "Z", "criticality_raw": None}])
    assert rows[0]["c0050"] == NOT_COLLECTED


def test_map_criticality_unknown_value_is_not_collected():
    assert map_criticality_to_roi_hint("unknown-vocab") == NOT_COLLECTED
    assert map_criticality_to_roi_hint(None) == NOT_COLLECTED


# ── Rendu CSV / zip ──────────────────────────────────────────────────────────


def test_render_table_csv_uses_lowercase_official_column_codes_as_header():
    csv_text = render_table_csv(B_05_01_FIELDNAMES, [])
    header = csv_text.splitlines()[0]
    assert header == ",".join(B_05_01_FIELDNAMES)
    assert header == header.lower()


def test_build_roi_zip_contains_both_tables_and_readme():
    extract = RoiExtract(
        b_05_01_rows=build_b_05_01_rows([{"node_id": "tp-1", "name": "X", "attributes": {}}]),
        b_06_01_rows=build_b_06_01_rows(
            [{"node_id": "bf-1", "name": "Y", "criticality_raw": "critical"}]
        ),
    )
    zip_bytes = build_roi_zip(extract)
    with zipfile.ZipFile(BytesIO(zip_bytes)) as zf:
        names = set(zf.namelist())
        assert names == {"b_05_01.csv", "b_06_01.csv", "README.txt"}
        b_05_01_text = zf.read("b_05_01.csv").decode()
        assert b_05_01_text.splitlines()[0] == ",".join(B_05_01_FIELDNAMES)
        assert "X" in b_05_01_text
        b_06_01_text = zf.read("b_06_01.csv").decode()
        assert b_06_01_text.splitlines()[0] == ",".join(B_06_01_FIELDNAMES)
        readme = zf.read("README.txt").decode()
        assert "PAS" in readme and "soumissible" in readme


# ── Validation LEI (ISO 17442, mod-97) ────────────────────────────────────────


def test_is_valid_lei_accepts_a_correctly_checksummed_code():
    # LEI réel et public (Deutsche Bank AG), utilisé uniquement pour vérifier l'algorithme de
    # clé de contrôle --- aucune donnée LEI n'est produite par ce module aujourd'hui (voir
    # docstring du module).
    assert is_valid_lei("529900T8BM49AURSDO55") is True


def test_is_valid_lei_rejects_altered_checksum():
    assert is_valid_lei("529900T8BM49AURSDO54") is False


def test_is_valid_lei_rejects_wrong_length():
    assert is_valid_lei("TOOSHORT") is False


def test_is_valid_lei_normalizes_case_before_checking():
    assert is_valid_lei("529900t8bm49aursdo55") is True


def test_is_valid_lei_rejects_invalid_characters():
    assert is_valid_lei("529900T8BM49AURSD#55") is False
