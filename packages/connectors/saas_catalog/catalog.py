# packages/connectors/saas_catalog/catalog.py
"""P2.19 (DEC-053) : catalogue domaine / marchand -> éditeur SaaS, partagé par les
connecteurs network_egress et expense, et construction du nœud APPLICATION commun.

Les deux sources produisent le MÊME nœud pour un même éditeur (id `saas:{vendor_id}`,
indépendant de la source) : c'est ce qui permet de « croiser les deux sources sur un seul
nœud APPLICATION » (critère du plan), sans dépendre de l'ordre d'arrivée des événements.

Limite assumée : le rapprochement repose sur ce fichier (config/saas_catalog.json), pas sur
un service de threat intel tiers. Un éditeur absent du catalogue n'est pas détecté ; le
nombre de domaines/marchands non reconnus est remonté par chaque connecteur.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode
from packages.core.scoring import compute_confidence, compute_freshness

DEFAULT_CATALOG_PATH = Path(__file__).resolve().parents[3] / "config" / "saas_catalog.json"
SAAS_ID_PREFIX = "saas:"
STRONG_ID_KEY = "saas_catalog"


@dataclass(frozen=True)
class SaaSVendor:
    id: str
    product: str
    vendor: str
    category: str
    domains: tuple[str, ...] = ()
    merchants: tuple[str, ...] = ()


@dataclass
class SaaSCatalog:
    vendors: list[SaaSVendor] = field(default_factory=list)

    @classmethod
    def load(cls, path: str | Path | None = None) -> SaaSCatalog:
        raw = json.loads(Path(path or DEFAULT_CATALOG_PATH).read_text(encoding="utf-8"))
        vendors = [
            SaaSVendor(
                id=v["id"],
                product=v["product"],
                vendor=v["vendor"],
                category=v.get("category", ""),
                domains=tuple(d.lower().strip(".") for d in v.get("domains", [])),
                merchants=tuple(m.lower() for m in v.get("merchants", [])),
            )
            for v in raw["vendors"]
        ]
        ids = [v.id for v in vendors]
        if len(ids) != len(set(ids)):
            raise ValueError("saas_catalog : identifiant d'éditeur en double")
        return cls(vendors)

    def match_domain(self, domain: str) -> SaaSVendor | None:
        """Suffixe exact sur une frontière de label : `api.notion.com` -> notion.com, mais
        `notnotion.com` ne correspond pas. Le suffixe le plus long gagne."""
        d = domain.lower().strip().strip(".")
        best: tuple[int, SaaSVendor] | None = None
        for vendor in self.vendors:
            for suffix in vendor.domains:
                if d == suffix or d.endswith("." + suffix):
                    if best is None or len(suffix) > best[0]:
                        best = (len(suffix), vendor)
        return best[1] if best else None

    def match_merchant(self, merchant: str) -> SaaSVendor | None:
        m = merchant.lower()
        for vendor in self.vendors:
            if any(pattern in m for pattern in vendor.merchants):
                return vendor
        return None


def saas_node_id(vendor_id: str) -> str:
    return f"{SAAS_ID_PREFIX}{vendor_id}"


def build_saas_node(
    tenant_id: str, source: str, vendor: SaaSVendor, attributes: dict[str, Any]
) -> CuzNode:
    """Nœud APPLICATION d'un SaaS détecté. `external_ids[saas_catalog]` est une clé forte de
    la résolution d'entités : les événements network_egress et expense d'un même scan sont
    fusionnés (sources réunies), et l'id ne dépend pas de la source."""
    last_seen = datetime.now(UTC)
    return CuzNode(
        id=saas_node_id(vendor.id),
        tenant_id=tenant_id,
        node_type=NodeType.APPLICATION,
        name=vendor.product,
        external_id=f"saas/{vendor.id}",
        external_ids={STRONG_ID_KEY: vendor.id},
        confidence_score=compute_confidence([source]),
        freshness_score=compute_freshness(NodeType.APPLICATION, last_seen),
        sources=[source],
        last_seen=last_seen,
        attributes={
            "vendor": vendor.vendor,
            "saas_category": vendor.category,
            "saas_vendor_id": vendor.id,
            **attributes,
        },
        tags={"source": source},
    )
