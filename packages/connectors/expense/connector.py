# packages/connectors/expense/connector.py
"""P2.19 (DEC-053) : shadow IT par les notes de frais / cartes bancaires professionnelles.

Lit un export CSV `date,merchant,amount,currency,employee` (employee = e-mail ou UPN du
payeur), garde les marchands reconnus dans le catalogue SaaS dont les paiements se
RÉPÈTENT sur au moins `min_months` mois distincts (un abonnement, pas un achat ponctuel),
et émet un nœud APPLICATION par éditeur -- le même nœud que network_egress (id
`saas:{vendor_id}`).

Limites : un paiement prouve un abonnement, pas un usage ; un marchand absent du catalogue
n'est pas détecté (compté dans `unmatched_merchants`). Les montants restent agrégés : aucun
détail de transaction individuelle n'entre dans le graphe. RÈGLE 1 : aucune écriture Neo4j.
"""

from __future__ import annotations

import asyncio
import csv
import logging
import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any

from packages.connectors.saas_catalog.catalog import SaaSCatalog
from packages.core.interfaces.connector import IConnector
from packages.core.models.events import EventType, RawEvent

logger = logging.getLogger(__name__)
SOURCE = "expense"
REQUIRED_COLUMNS = {"date", "merchant", "amount", "currency", "employee"}
DEFAULT_MIN_MONTHS = 2


class ExpenseConnector(IConnector):
    def __init__(
        self,
        tenant_id: str,
        export_path: str,
        catalog: SaaSCatalog | None = None,
        min_months: int = DEFAULT_MIN_MONTHS,
    ) -> None:
        super().__init__(tenant_id, {"export_path": export_path})
        self.export_path = export_path
        self.catalog = catalog or SaaSCatalog.load()
        self.min_months = min_months
        self.unmatched_merchants: set[str] = set()
        self.one_off_vendors: set[str] = set()

    async def test_connection(self) -> bool:
        if not os.path.exists(self.export_path):
            raise FileNotFoundError(f"export de notes de frais introuvable : {self.export_path}")
        return True

    def _rows(self) -> list[dict[str, str]]:
        with open(self.export_path, encoding="utf-8", newline="") as f:
            reader = csv.DictReader(f)
            missing = REQUIRED_COLUMNS - set(reader.fieldnames or [])
            if missing:
                raise ValueError(f"colonnes manquantes dans {self.export_path} : {sorted(missing)}")
            return list(reader)

    def aggregate(self) -> list[dict[str, Any]]:
        by_vendor: dict[str, dict[str, Any]] = {}
        self.unmatched_merchants, self.one_off_vendors = set(), set()
        for row in self._rows():
            merchant = (row.get("merchant") or "").strip()
            vendor = self.catalog.match_merchant(merchant)
            if vendor is None:
                if merchant:
                    self.unmatched_merchants.add(merchant)
                continue
            agg = by_vendor.setdefault(
                vendor.id,
                {"months": set(), "total": 0.0, "currencies": set(), "payers": set(), "count": 0},
            )
            agg["months"].add(row["date"].strip()[:7])  # AAAA-MM
            agg["total"] += float(row["amount"])
            agg["currencies"].add(row["currency"].strip().upper())
            if row.get("employee"):
                agg["payers"].add(row["employee"].strip().lower())
            agg["count"] += 1
        out = []
        for vendor_id, agg in sorted(by_vendor.items()):
            if len(agg["months"]) < self.min_months:
                self.one_off_vendors.add(vendor_id)
                continue
            out.append(
                {
                    "vendor_id": vendor_id,
                    "transactions": agg["count"],
                    "months": sorted(agg["months"]),
                    "total_amount": round(agg["total"], 2),
                    # plusieurs devises : pas de somme fictive, la liste est rendue telle quelle
                    "currencies": sorted(agg["currencies"]),
                    "payers": sorted(agg["payers"]),
                }
            )
        return out

    async def pull_full(self) -> list[RawEvent]:
        events = [self._wrap(agg) for agg in self.aggregate()]
        if self.unmatched_merchants or self.one_off_vendors:
            logger.info(
                "[expense] %d marchand(s) hors catalogue, %d éditeur(s) payé(s) sur moins de "
                "%d mois (non retenus)",
                len(self.unmatched_merchants),
                len(self.one_off_vendors),
                self.min_months,
            )
        return events

    async def subscribe_events(self) -> AsyncIterator[RawEvent]:
        while True:
            for event in await self.pull_full():
                yield event
            await asyncio.sleep(86400)

    def _wrap(self, agg: dict[str, Any]) -> RawEvent:
        return RawEvent(
            event_id=str(uuid.uuid4()),
            tenant_id=self.tenant_id,
            source=SOURCE,
            event_type=EventType.NODE_UPDATED,
            timestamp=datetime.now(UTC),
            raw_data={"object_type": "saas_subscription", "subscription": agg},
        )
