# packages/loaders/third_party_lei_loader.py
"""Pose le LEI (Legal Entity Identifier) connu d'un prestataire THIRD_PARTY existant, depuis
un CSV maintenu à la main (P2.17, DEC-018) : aucun connecteur CUz (ServiceNow compris) ne lit
de LEI nulle part --- ce n'est pas un champ CMDB standard.

ATTENTION (lu avant d'écrire ce module) : `packages/graph/writer.py::UPSERT_NODE_CYPHER` fait
`ON MATCH SET n.attributes = $attributes_json` --- un écrasement complet, pas une fusion. Envoyer
un événement NODE_UPDATED avec seulement `{"lei": ...}` dans `attributes` effacerait silencieusement
tous les autres attributs déjà posés sur ce nœud (operational_status, vendor, criticality_raw...).
Ce module lit donc d'abord l'état complet du nœud existant (attributs + champs d'identité) et ne
publie qu'un événement qui les reconduit tous, LEI ajouté/mis à jour en plus --- jamais un
remplacement partiel.

Le MERGE de upsert matche sur (tenant_id, external_id), pas sur l'id interne : il faut donc
republier le external_id réel du nœud, jamais en fabriquer un.

Usage :
  python -m packages.loaders.third_party_lei_loader \
    --csv tests/fixtures/acmecorp_third_party_lei.csv --tenant acmecorp
"""

import argparse
import csv
import json
import logging
import sys
import uuid
from datetime import UTC, datetime
from typing import Any

from neo4j import Session

from packages.core.models.enums import NodeType
from packages.core.models.events import EventType, NormalizedEvent
from packages.core.models.node import CuzNode

logger = logging.getLogger(__name__)

READ_NODE_CYPHER = """
MATCH (n:CuzNode {tenant_id: $tenant_id})
WHERE n.external_id = $ref OR n.name = $ref
RETURN n.id AS id, n.external_id AS external_id, n.node_type AS node_type, n.name AS name,
       n.confidence_score AS confidence_score, n.freshness_score AS freshness_score,
       n.sources AS sources, n.attributes AS attributes_json, n.tags AS tags_json
"""


def read_full_node(session: Session, tenant_id: str, ref: str) -> dict[str, Any] | None:
    """Lit l'état complet d'un nœud par external_id ou nom. None si absent ou ambigu (plusieurs
    matches) --- jamais de mise à jour sur une cible incertaine."""
    rows = session.run(READ_NODE_CYPHER, tenant_id=tenant_id, ref=ref).data()
    if len(rows) != 1:
        return None
    return rows[0]


def build_lei_update_events(
    tenant_id: str, csv_path: str, session: Session
) -> tuple[list[NormalizedEvent], list[str]]:
    events: list[NormalizedEvent] = []
    skipped: list[str] = []
    now = datetime.now(UTC)
    with open(csv_path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            ref = row["provider_ref"].strip()
            lei = row["lei"].strip()
            record = read_full_node(session, tenant_id, ref)
            if record is None:
                skipped.append(f"{ref} : prestataire introuvable ou ambigu dans le graphe")
                logger.warning("LEI non posé pour '%s' : nœud introuvable/ambigu", ref)
                continue
            try:
                attrs = json.loads(record["attributes_json"] or "{}")
            except json.JSONDecodeError:
                attrs = {}
            merged_attrs = {**attrs, "lei": lei}
            node = CuzNode(
                id=record["id"],
                tenant_id=tenant_id,
                node_type=NodeType(record["node_type"]),
                name=record["name"],
                external_id=record["external_id"],
                confidence_score=record["confidence_score"],
                freshness_score=record["freshness_score"],
                sources=record["sources"] or ["manual"],
                last_seen=now,
                attributes=merged_attrs,
                tags=json.loads(record["tags_json"] or "{}"),
            )
            events.append(
                NormalizedEvent(
                    node=node,
                    event_id=str(uuid.uuid4()),
                    raw_event_id="third-party-lei-csv",
                    tenant_id=tenant_id,
                    source="manual",
                    event_type=EventType.NODE_UPDATED,
                    timestamp=now,
                )
            )
    return events, skipped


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

    with Neo4jClient.get_driver().session() as session:
        events, skipped = build_lei_update_events(args.tenant, args.csv, session)
    producer = EventProducer()
    for event in events:
        producer.producer.produce(
            topic=f"cuz.normalized.{args.tenant}",
            key=event.event_id.encode(),
            value=event.model_dump_json().encode(),
        )
    producer.flush()
    logger.info(
        "LEI prestataires : %d posé(s), %d ignoré(s) %s", len(events), len(skipped), skipped
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
