# packages/compliance/dora_roi.py
"""Extrait partiel, non soumissible, du Register of Information (RoI) DORA au format officiel
ESA (P2.17).

Contexte complet, sources officielles et justification du scope dans
docs/dora-roi-format-gap-analysis.md --- à lire avant de modifier ce fichier.

Ce module ne produit PAS un paquet xBRL-CSV soumissible (pas de META-INF/reportPackage.json,
pas de FilingIndicators.csv, pas de validation contre la taxonomie XBRL réelle --- voir le gap
analysis §4-5 pour pourquoi). Il produit uniquement, pour les deux templates où une donnée
CUz réelle existe (B_05.01, B_06.01) :

  - des en-têtes de colonnes au format officiel (codes ``cNNNN`` du Data Point Model), pour
    faciliter une reprise manuelle future vers un vrai export xBRL-CSV ;
  - un marqueur explicite ``NOT_COLLECTED`` pour tout champ officiel qu'aucune source CUz
    n'alimente aujourd'hui --- jamais une chaîne vide silencieuse, jamais une valeur inventée.

RÈGLE de ce module (cohérente avec le reste du dépôt, cf. DECISIONS.md) : ne jamais fabriquer un
identifiant réglementaire (LEI, numéro de contrat) qui n'existe pas. Un identifiant interne CUz
(UUID de nœud) peut être exposé comme identifiant de ligne, mais toujours accompagné du type réel
("INTERNAL_ID"), jamais présenté comme un LEI/EUID.
"""

from __future__ import annotations

import csv
import io
import zipfile
from dataclasses import dataclass
from typing import Any

NOT_COLLECTED = "#NOT_COLLECTED"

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


def map_criticality_to_roi_hint(criticality_raw: str | None) -> str:
    """Traduit ``criticality_raw`` (vocabulaire interne CUz) en indication DORA non autoritaire.

    Ne renvoie jamais une des valeurs d'énumération officielle du Data Point Model --- seulement
    une hypothèse de travail explicitement marquée ``(non vérifié)``, ou NOT_COLLECTED si la
    donnée source est absente. Voir gap analysis §3.3 pour l'écart sémantique (4 niveaux CUz vs
    classification binaire réglementaire DORA Art. 3(29))."""
    if not criticality_raw:
        return NOT_COLLECTED
    return _CRITICALITY_TO_ROI_HINT.get(criticality_raw, NOT_COLLECTED)


# ── B_05.01 — ICT third-party service providers ─────────────────────────────────────────────

B_05_01_FIELDNAMES = ["c0010", "c0010_type", "c0050", "c0080"]
B_05_01_HEADER_LABELS = {
    "c0010": "Identification code of the third-party service provider",
    "c0010_type": "Type of code to identify the third-party service provider",
    "c0050": "Legal name of the third-party service provider",
    "c0080": "Country of the third-party service provider's headquarters",
}


def build_b_05_01_rows(third_parties: list[dict[str, Any]]) -> list[dict[str, str]]:
    """``third_parties`` : une entrée par nœud THIRD_PARTY, avec au moins ``node_id``, ``name``
    et ``attributes`` (dict déjà parsé, pas la chaîne JSON brute)."""
    rows = []
    for tp in third_parties:
        attrs = tp.get("attributes") or {}
        rows.append(
            {
                "c0010": tp["node_id"],
                "c0010_type": INTERNAL_ID_CODE_TYPE,
                "c0050": tp.get("name") or NOT_COLLECTED,
                "c0080": attrs.get("country") or NOT_COLLECTED,
            }
        )
    return rows


# ── B_06.01 — Functions identification ───────────────────────────────────────────────────────

B_06_01_FIELDNAMES = ["c0010", "c0030", "c0040", "c0050"]
B_06_01_HEADER_LABELS = {
    "c0010": "Function identifier",
    "c0030": "Function name",
    "c0040": "LEI of the financial entity",
    "c0050": "Criticality or importance assessment",
}


def build_b_06_01_rows(functions: list[dict[str, Any]]) -> list[dict[str, str]]:
    """``functions`` : une entrée par nœud BUSINESS_FUNCTION/BUSINESS_PROCESS, avec au moins
    ``node_id``, ``name`` et ``criticality_raw`` (propriété native, peut être None)."""
    rows = []
    for fn in functions:
        rows.append(
            {
                "c0010": fn["node_id"],
                "c0030": fn.get("name") or NOT_COLLECTED,
                "c0040": NOT_COLLECTED,  # pas de registre LEI entité --- cf. gap analysis §3.2
                "c0050": map_criticality_to_roi_hint(fn.get("criticality_raw")),
            }
        )
    return rows


# ── Rendu CSV / zip ──────────────────────────────────────────────────────────────────────────


def render_table_csv(fieldnames: list[str], rows: list[dict[str, str]]) -> str:
    """En-têtes en minuscules ``cNNNN``, conforme à la convention plain-CSV ESA observée (cf.
    gap analysis §1, guide CSSF) --- pas le format binaire xBRL-CSV réel."""
    output = io.StringIO()
    writer = csv.DictWriter(output, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue()


_README = """Extrait partiel du Register of Information DORA --- PAS un paquet xBRL-CSV soumissible.

Ce zip contient un extrait CSV par table, limite aux deux templates ou une donnee CUz reelle
existe (B_05.01, B_06.01). Toute case marquee #NOT_COLLECTED correspond a un champ officiel
du Data Point Model qu'aucun connecteur CUz n'alimente aujourd'hui -- ce n'est pas une case
vide par erreur, et ce n'est pas une valeur d'enumeration officielle ESA.

Voir docs/dora-roi-format-gap-analysis.md (dans le depot cuz-platform) pour :
  - la liste complete des ecarts avec le format officiel (structure xBRL-CSV, vocabulaire
    controle, cles LEI/EUID, templates hors scope) ;
  - ce qu'il reste a faire pour produire un vrai registre soumissible, et comment le faire.

Ce fichier n'a pas ete valide contre les regles de validation DPM/taxonomie officielles de
l'EBA/ESMA/EIOPA, et n'a pas ete soumis a un client ou consultant DORA reel pour retour.
"""


@dataclass(frozen=True)
class RoiExtract:
    b_05_01_rows: list[dict[str, str]]
    b_06_01_rows: list[dict[str, str]]


def build_roi_zip(extract: RoiExtract) -> bytes:
    """Construit le zip d'extrait (b_05_01.csv, b_06_01.csv, README.txt). Nommage des fichiers
    aligne sur la convention plain-CSV officielle (``b_xx.xx.csv`` en minuscules, cf. gap
    analysis §1), pour faciliter une reprise manuelle future --- ce n'est pas pour autant un zip
    de soumission valide (pas de META-INF/reportPackage.json ni de FilingIndicators.csv)."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("b_05_01.csv", render_table_csv(B_05_01_FIELDNAMES, extract.b_05_01_rows))
        zf.writestr("b_06_01.csv", render_table_csv(B_06_01_FIELDNAMES, extract.b_06_01_rows))
        zf.writestr("README.txt", _README)
    return buffer.getvalue()


# ── Validation LEI (ISO 17442) ───────────────────────────────────────────────────────────────
#
# Aucune donnee LEI n'existe encore dans ce depot (gap analysis §3.2/§5) : cette fonction n'est
# exercee par aucune donnee reelle aujourd'hui. Elle est ajoutee par anticipation, pour qu'un futur
# registre LEI (une fois le concept de donnee ajoute) puisse etre valide structurellement sans
# dependre d'un appel reseau a GLEIF (qui resterait necessaire pour verifier qu'un LEI bien forme
# est reellement enregistre, mais pas pour verifier qu'il est bien forme).

_LEI_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def is_valid_lei(code: str) -> bool:
    """Valide le format d'un LEI (ISO 17442) : 20 caracteres alphanumeriques majuscules, les
    18 premiers etant l'identifiant et les 2 derniers une cle de controle mod-97 (norme ISO
    7064, module 97-10), comme pour un IBAN. Ne verifie PAS que le LEI est reellement enregistre
    aupres d'un LOU GLEIF -- cela necessiterait un appel reseau a l'API GLEIF, hors de portee ici
    (cf. gap analysis §5, point 3)."""
    code = code.strip().upper()
    if len(code) != 20 or not all(c in _LEI_ALPHABET for c in code):
        return False
    numeric = "".join(str(_LEI_ALPHABET.index(c)) if c.isalpha() else c for c in code)
    return int(numeric) % 97 == 1
