# packages/loaders/contract_loader.py
"""Charge les contrats (arrangements contractuels ICT) depuis un CSV et les relie aux
prestataires (THIRD_PARTY) et fonctions métier (BUSINESS_FUNCTION/BUSINESS_PROCESS) déjà
présents dans le graphe (P2.17, DEC-018).

Aucun connecteur CUz existant (ServiceNow, Terraform, etc.) ne modélise de concept de
"contrat" : c'est une donnée purement humaine (dates, préavis, loi applicable, localisation
des données), au même titre que les processus métier de P1.16
(packages/loaders/business_process_loader.py, même pattern suivi ici). Alimentation
manuelle assumée.

Les nœuds et arêtes passent par le pipeline (cuz.normalized) : aucune écriture directe dans
Neo4j (RÈGLE 1). La résolution du prestataire et de la fonction lit le graphe existant, jamais
une fabrication d'id.

Usage :
  python -m packages.loaders.contract_loader \
    --csv tests/fixtures/acmecorp_contracts.csv --tenant acmecorp
"""

import argparse
import csv
import logging
import sys
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, cast

from neo4j import Session

from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.events import EventType, NormalizedEvent
from packages.core.models.node import CuzNode
from packages.core.scoring import compute_confidence, compute_freshness

logger = logging.getLogger(__name__)

# Résout un identifiant de nœud (external_id OU nom) vers l'id réel dans le graphe.
# None si absent ou ambigu : on ne fabrique jamais un lien incertain (même contrat que
# business_process_loader.py::AssetResolver).
NodeResolver = Callable[[str], str | None]

# Colonnes attendues du CSV (toutes optionnelles sauf les 3 premières) --- chacune correspond
# à un champ du Data Point Model officiel B_02.01/B_02.02, mappage documenté dans le gap
# analysis DORA RoI (doc_dev, hors dépôt). Une colonne absente du CSV pour une ligne donnée est
# exportée comme #NOT_COLLECTED (packages/compliance/dora_roi.py), jamais fabriquée.
CONTRACT_CSV_FIELDS = [
    "contract_reference_number",
    "provider_ref",
    "function_ref",
    "type_of_ict_services",
    "start_date",
    "end_date",
    "termination_reason",
    "notice_period_fe_days",
    "notice_period_tpp_days",
    "governing_law_country",
    "country_of_provision",
    "data_at_rest_country",
    "data_management_country",
    "data_sensitivity",
    "reliance_level",
    "currency",
    "annual_cost",
]


class ContractLoader:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id

    def load_csv(self, path: str) -> list[tuple[CuzNode, str, str]]:
        """Retourne [(nœud CONTRACT, provider_ref, function_ref)]."""
        out: list[tuple[CuzNode, str, str]] = []
        with open(path, newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                ref = row["contract_reference_number"].strip()
                last_seen = datetime.now(UTC)
                attributes = {
                    field: (row.get(field) or "").strip() or None
                    for field in CONTRACT_CSV_FIELDS
                    if field not in ("contract_reference_number", "provider_ref", "function_ref")
                }
                node = CuzNode(
                    id=f"manual:contract-{ref}",  # id stable : un rechargement ne duplique rien
                    tenant_id=self.tenant_id,
                    node_type=NodeType.CONTRACT,
                    name=f"Contrat {ref}",
                    external_id=ref,
                    external_ids={"manual": ref},
                    confidence_score=compute_confidence(["manual"]),
                    freshness_score=compute_freshness(NodeType.CONTRACT, last_seen),
                    sources=["manual"],
                    last_seen=last_seen,
                    attributes={"contract_reference_number": ref, **attributes},
                    tags={"source": "manual", "origin": "contract_csv"},
                )
                out.append((node, row["provider_ref"].strip(), row["function_ref"].strip()))
        return out

    def make_edges(self, contract: CuzNode, provider_id: str, function_id: str) -> list[CuzEdge]:
        """CONTRACT --GOVERNED_BY--> THIRD_PARTY (le prestataire du contrat) ;
        CONTRACT --COVERS--> BUSINESS_FUNCTION/BUSINESS_PROCESS (la fonction couverte).
        Les deux types d'arête étaient réservés dans EdgeType sans usage avant ce ticket
        (cf. DEC-018, même principe que NodeType.CRYPTO_ASSET réservé avant P2.16)."""
        now = datetime.now(UTC)
        confidence = compute_confidence(["manual"])
        freshness = compute_freshness(NodeType.CONTRACT, now)
        edges = [
            CuzEdge(
                tenant_id=self.tenant_id,
                edge_type=EdgeType.GOVERNED_BY,
                source_id=contract.id,
                target_id=provider_id,
                confidence_score=confidence,
                freshness_score=freshness,
                sources=["manual"],
            )
        ]
        if function_id:
            edges.append(
                CuzEdge(
                    tenant_id=self.tenant_id,
                    edge_type=EdgeType.COVERS,
                    source_id=contract.id,
                    target_id=function_id,
                    confidence_score=confidence,
                    freshness_score=freshness,
                    sources=["manual"],
                )
            )
        return edges

    def build_events(
        self, path: str, resolve: NodeResolver
    ) -> tuple[list[NormalizedEvent], list[str]]:
        """Événements à publier (nœud contrat + arêtes) et liste des lignes non résolues
        (prestataire introuvable --- la fonction est optionnelle, cf. B_02.02 qui admet un
        contrat sans fonction couverte explicite)."""
        events: list[NormalizedEvent] = []
        unresolved: list[str] = []
        now = datetime.now(UTC)
        for contract, provider_ref, function_ref in self.load_csv(path):
            provider_id = resolve(provider_ref)
            if provider_id is None:
                unresolved.append(f"{contract.name} → prestataire '{provider_ref}' introuvable")
                logger.warning("prestataire non résolu pour '%s' : %s", contract.name, provider_ref)
                continue
            function_id = resolve(function_ref) if function_ref else None
            if function_ref and function_id is None:
                logger.warning(
                    "fonction non résolue pour '%s' : %s (contrat créé quand même, "
                    "cf. B_02.02 : la fonction couverte n'est pas toujours applicable)",
                    contract.name,
                    function_ref,
                )
            base: dict[str, Any] = dict(
                event_id=str(uuid.uuid4()),
                raw_event_id="contract-csv",
                tenant_id=self.tenant_id,
                source="manual",
                event_type=EventType.NODE_CREATED,
                timestamp=now,
            )
            events.append(NormalizedEvent(node=contract, **base))
            for edge in self.make_edges(contract, provider_id, function_id or ""):
                events.append(NormalizedEvent(edge=edge, **base))
        return events, unresolved


def graph_resolver(session: Session, tenant_id: str) -> NodeResolver:
    """Résolution par external_id, puis par nom si le nom est unique dans le tenant --- même
    logique que business_process_loader.py::graph_resolver."""

    def resolve(ref: str) -> str | None:
        if not ref:
            return None
        rows = session.run(
            """MATCH (n:CuzNode {tenant_id: $t})
               WHERE n.external_id = $ref OR n.name = $ref
               RETURN n.id AS id, n.external_id = $ref AS by_ext""",
            t=tenant_id,
            ref=ref,
        ).data()
        by_ext = [r["id"] for r in rows if r["by_ext"]]
        if len(by_ext) == 1:
            return cast(str | None, by_ext[0])
        by_name = [r["id"] for r in rows]
        return by_name[0] if len(by_name) == 1 else None

    return resolve


def main() -> int:
    from dotenv import load_dotenv

    from packages.graph.client import Neo4jClient
    from packages.ingestion.producer import EventProducer

    load_dotenv()
    parser = argparse.ArgumentParser()
    parser.add_argument("--csv", required=True)
    parser.add_argument("--tenant", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    loader = ContractLoader(args.tenant)
    with Neo4jClient.get_driver().session() as session:
        events, unresolved = loader.build_events(args.csv, graph_resolver(session, args.tenant))
    producer = EventProducer()
    for event in events:
        producer.producer.produce(
            topic=f"cuz.normalized.{args.tenant}",
            key=event.event_id.encode(),
            value=event.model_dump_json().encode(),
        )
    producer.flush()
    logger.info(
        "contrats : %d événements publiés, %d ligne(s) non résolue(s) %s",
        len(events),
        len(unresolved),
        unresolved,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
