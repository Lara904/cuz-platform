# packages/graph/writer.py
import json
import logging
import os
import socket
from typing import Any, cast

from confluent_kafka import Consumer, Producer
from neo4j import Session

from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType
from packages.core.models.events import NodeRef, NormalizedEvent
from packages.core.models.node import CuzNode
from packages.core.scoring import compute_confidence
from packages.entity_resolution.merger import NodeMerger
from packages.entity_resolution.owner_linker import OwnerLinker  # NOUVEAU (V3, P1.6)
from packages.entity_resolution.resolver import DeterministicResolver
from packages.graph.client import Neo4jClient
from packages.graph.enrichment import (
    MatchReport,
    apply_enrichment,
    describe_resolution,
    resolve_match,
)

logger = logging.getLogger(__name__)

# FIX-3 : ces clés, quand présentes dans attributes, sont recopiées
# comme propriétés top-level du nœud Neo4j, pour un filtrage Cypher
# natif (n.has_mfa = false) au lieu d'un CONTAINS fragile sur le JSON
# (json.dumps ajoute un espace après ':', ce qui casse tout CONTAINS).
NATIVE_PROMOTED_KEYS = [
    "has_mfa",
    "is_public",
    "privileged",
    "run_as_root",
    "contains_pii",
    "exit_plan_status",
    "owner",
    "account_enabled",
    "package_name",
    "owner_deployment",
    # P2.10 bis (DEC-004) : NET-001 attendait déjà port_22_exposed sans qu'aucun connecteur ne
    # le promeuve — corrigé ici. role_unused_90d/cert_expired : nouveaux dérivés du connecteur
    # Terraform (packages/connectors/terraform/mapper.py) pour IAM-STALE-ROLE-001/CERT-EXPIRED-001.
    "port_22_exposed",
    "role_unused_90d",
    "cert_expired",
    # P2.10 bis (DEC-004) : CIS-011 attendait déjà is_admin/permanent sans qu'aucun connecteur
    # ne les promeuve (cf. commentaire "non produites" dans cis.py) — corrigé ici.
    "is_admin",
    "permanent",
    # P2.13 (DEC-008) : DORA-CONCENTRATION-001 attendait bf.criticality_raw comme propriété
    # native filtrable en Cypher, alors que business_process_loader.py (P1.16) ne le pose que
    # dans attributes (JSON) — même bug que port_22_exposed/is_admin avant eux, corrigé ici.
    "criticality_raw",
    # P2.16 : has_weak_cipher (CryptoScanMapper) et retention_years (MinIOMapper) doivent être
    # filtrables nativement pour la priorisation Mosca et la détection TLS/CBC faible — même
    # correction que port_22_exposed/is_admin avant eux, appliquée dès l'introduction du connecteur.
    "has_weak_cipher",
    "retention_years",
    # Couverture CIS (DEC-044) : CIS-001/002/006/007/008/010/012 attendaient ces propriétés
    # natives depuis P1.8 sans qu'aucun connecteur ne les produise (cf. commentaires
    # "non produite" historiques de packages/detection/rules/cis.py) -- même correction que
    # port_22_exposed/is_admin (DEC-004). Chaque clé est désormais dérivée d'un signal réel
    # par un connecteur (voir cis.py pour la source de chacune). image_signed (CIS-009)
    # volontairement absent : aucun signal honnête disponible (cf. cis.py).
    "tls_cert_expired",
    "critical_port_exposed",
    "permanent_credential",
    "backup_configured",
    "auth_required",
    "plaintext_secret",
    "rate_limited",
    # DEC-053 : clés de rapprochement (pas des drapeaux de sécurité). `upn` permet de relier
    # un payeur de notes de frais à son compte (P2.19, même convention que owner_linker) ;
    # `vendor` d'exclure de SHADOW-IT un SaaS déjà déclaré en CMDB sous un autre nom.
    "upn",
    "vendor",
]

# Neo4j n'accepte pas les maps comme valeur de propriété : la criticité DICT
# {"D","I","C","T"} est éclatée en propriétés scalaires criticality_D, etc.
CRITICALITY_AXES = ("D", "I", "C", "T")

# Règle non négociable : aucun nœud sous ce seuil dans le graphe de production.
CONFIDENCE_THRESHOLD = 0.7

UPSERT_NODE_CYPHER = """
OPTIONAL MATCH (retired:CuzNodeRetired {tenant_id: $tenant_id, external_id: $external_id})
FOREACH (_ IN CASE WHEN retired IS NULL THEN [] ELSE [1] END |
  REMOVE retired:CuzNodeRetired
  SET retired:CuzNode, retired.reappeared_at = $updated_at, retired.deleted_at = null
)
WITH 1 AS _resurrected
MERGE (n:CuzNode {tenant_id: $tenant_id, external_id: $external_id})
ON CREATE SET
  n.id                = $id,
  n.node_type         = $node_type,
  n.name              = $name,
  n.confidence_score  = $confidence_score,
  n.freshness_score   = $freshness_score,
  n.sources           = $sources,
  n.created_at        = $created_at,
  n.updated_at        = $updated_at,
  n.last_seen         = $last_seen,
  n.attributes        = $attributes_json,
  n.tags              = $tags_json,
  n.presence_status   = 'present',
  n += $native_attrs
ON MATCH SET
  n.id                = $id,
  n.node_type         = $node_type,
  n.name              = $name,
  n.confidence_score  = $confidence_score,
  n.freshness_score   = $freshness_score,
  n.sources           = $sources,
  n.updated_at        = $updated_at,
  n.last_seen         = $last_seen,
  n.attributes        = $attributes_json,
  n.tags              = $tags_json,
  n.presence_status   = 'present',
  n.missed_scans      = 0,
  n.missing_since     = null,
  n += $native_attrs
RETURN n.id as node_id
"""
# PRÉSENCE (cf. packages/graph/presence.py) : un nœud retiré (:CuzNodeRetired) qui
# réapparaît récupère son label AVANT le MERGE -- sinon le MERGE, qui ne voit que
# :CuzNode, créerait un doublon à côté de l'ancien nœud retiré. Tout nœud réécrit
# par une source repasse « present » (réversibilité de l'état « missing »).
# BUG CORRIGÉ (DEC-012) : n.node_type était posé dans ON CREATE SET mais absent de
# ON MATCH SET -- une fois un nœud créé avec un node_type donné, aucune ré-ingestion
# ultérieure ne pouvait jamais le corriger (ex : un cmdb_ci_service ServiceNow
# requalifié en BUSINESS_FUNCTION après correction du mapper restait bloqué en
# APPLICATION tant que le nœud existait déjà). Découvert en vérifiant le scénario
# DORA-CONCENTRATION-001 sur le PDI réel de Lara (dev421064).

# NOUVEAU (V3) : upsert d'une arête. MATCH par tenant_id + id interne
# (les CuzEdge portent déjà des CuzNode.id générés par les mappers en
# source_id/target_id, pas des external_id).
UPSERT_EDGE_CYPHER = """
MATCH (a:CuzNode {tenant_id: $tenant_id, id: $source_id})
MATCH (b:CuzNode {tenant_id: $tenant_id, id: $target_id})
MERGE (a)-[r:CUZ_EDGE {
  tenant_id: $tenant_id, edge_type: $edge_type,
  source_id: $source_id, target_id: $target_id
}]->(b)
ON CREATE SET
  r.id               = $id,
  r.confidence_score = $confidence_score,
  r.freshness_score  = $freshness_score,
  r.sources          = $sources,
  r.created_at       = $created_at,
  r.last_seen        = $last_seen,
  r.attributes       = $attributes_json
ON MATCH SET
  r.confidence_score = $confidence_score,
  r.freshness_score  = $freshness_score,
  r.sources          = $sources,
  r.last_seen        = $last_seen,
  r.attributes       = $attributes_json
RETURN r.id as edge_id
"""


class GraphWriter:
    def __init__(
        self,
        bootstrap_servers: str = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092"),
        group_id: str = "cuz-graph-writer",
    ):
        self.driver = Neo4jClient.get_driver()
        self.resolver = DeterministicResolver()
        self.merger = NodeMerger(self.resolver)
        self.owner_linker = OwnerLinker()  # NOUVEAU (V3)
        # Repos vus avant leur propriétaire : OWNS rattrapé en fin de flux (reconcile_owns)
        self._pending_repos: dict[str, CuzNode] = {}
        self.consumer = Consumer(
            {
                "bootstrap.servers": bootstrap_servers,
                "group.id": group_id,
                "auto.offset.reset": "earliest",
                "enable.auto.commit": False,
                # Membership statique : un redémarrage reprend la place sans rebalancing
                # et sans membre fantôme. Une seule réplica par design.
                "group.instance.id": os.getenv("CONSUMER_INSTANCE_ID")
                or f"cuz-graph-writer-{socket.gethostname()}-{os.getpid()}",
                "session.timeout.ms": 10000,
            }
        )
        self.producer = Producer({"bootstrap.servers": bootstrap_servers})
        # BUG CORRIGÉ (P2.16, même classe de bug que packages/ingestion/producer.py et
        # PipelineConsumer._publish_normalized) : produce() sans on_delivery avalait tout
        # échec de livraison vers cuz.quarantine/cuz.graph.mutations en silence.
        self.mutation_delivery_failures = 0
        # DEC-053 : bilan des enrichissements / arêtes par correspondance (affiché par run_scan)
        self.match_report = MatchReport()

    def _on_mutation_delivery(self, err: Any, msg: Any) -> None:
        if err is not None:
            self.mutation_delivery_failures += 1
            logger.error(
                "Échec de livraison Kafka (topic=%s, key=%s) : %s",
                msg.topic() if msg else "?",
                msg.key() if msg else "?",
                err,
            )

    def _native_attrs(
        self, attributes: dict[str, Any], tags: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        """FIX-3 : extrait les clés promues, en filtrant les None
        (Neo4j n'accepte pas de propriété nulle sur += ).
        La criticité DICT est éclatée en criticality_D/I/C/T."""
        native = {
            k: v for k, v in attributes.items() if k in NATIVE_PROMOTED_KEYS and v is not None
        }
        # Tag IaC promu en booléen natif (IaC-DRIFT-001) : les tags sont stockés
        # en JSON, un CONTAINS sur tags_json ne matcherait pas (espace après ':').
        if tags and tags.get("iac_managed") is not None:
            native["iac_managed"] = tags["iac_managed"] == "true"
        # Sous-type de nœud (P2.2 : cloud_alert / recommendation) promu en natif
        if tags and tags.get("node_subtype"):
            native["node_subtype"] = tags["node_subtype"]
        criticality = attributes.get("criticality")
        if isinstance(criticality, dict):
            for axis in CRITICALITY_AXES:
                if criticality.get(axis) is not None:
                    native[f"criticality_{axis}"] = criticality[axis]
        return native

    def _quarantine(self, event: NormalizedEvent) -> None:
        """Nœud sous le seuil de confiance : pas d'écriture Neo4j, publication
        sur cuz.quarantine.{tenant_id} (table PostgreSQL pas encore créée)."""
        logger.warning(
            "node quarantined (confidence %.2f < %.2f): %s",
            cast(CuzNode, event.node).confidence_score,
            CONFIDENCE_THRESHOLD,
            cast(CuzNode, event.node).id,
        )
        self.producer.produce(
            topic=f"cuz.quarantine.{event.tenant_id}",
            key=event.event_id.encode(),
            value=event.model_dump_json().encode(),
            on_delivery=self._on_mutation_delivery,
        )
        self.producer.poll(0)

    def _upsert_node(self, session: Session, event: NormalizedEvent) -> None:
        incoming = cast(CuzNode, event.node)
        node = self.merger.merge_or_create(incoming)
        params: dict[str, Any] = {
            "tenant_id": node.tenant_id,
            "external_id": node.external_id or node.id,
            "id": node.id,
            "node_type": node.node_type.value,
            "name": node.name,
            "confidence_score": node.confidence_score,
            "freshness_score": node.freshness_score,
            "sources": node.sources,
            "created_at": node.created_at.isoformat(),
            "updated_at": node.updated_at.isoformat(),
            "last_seen": node.last_seen.isoformat(),
            "attributes_json": json.dumps(node.attributes),
            "tags_json": json.dumps(node.tags),
            "native_attrs": self._native_attrs(node.attributes, node.tags),  # FIX-3
        }
        session.run(UPSERT_NODE_CYPHER, **params)

        # NOUVEAU (V3, complète P1.6) : alimenter/consommer l'OwnerLinker
        # selon le type de nœud upserté.
        if node.node_type.value == "USER":
            self.owner_linker.register_user(node)
        elif node.node_type.value == "REPOSITORY":
            owns_edge = self.owner_linker.resolve_owns_edge(node)
            if owns_edge:
                self._upsert_edge(session, owns_edge)
                self._pending_repos.pop(node.id, None)
            else:
                self._pending_repos[node.id] = node

    def reconcile_owns(self, session: Session) -> int:
        """Rattrape les arêtes OWNS dont le USER est arrivé après le repo."""
        created = 0
        for repo_id, repo in list(self._pending_repos.items()):
            owns_edge = self.owner_linker.resolve_owns_edge(repo)
            if owns_edge:
                self._upsert_edge(session, owns_edge)
                del self._pending_repos[repo_id]
                created += 1
        logger.info("reconcile_owns: %d arête(s) OWNS créée(s)", created)
        return created

    def _upsert_edge(self, session: Session, edge: CuzEdge) -> None:
        """NOUVEAU (V3). Appelé pour les arêtes produites par le Normalizer
        (DEPENDS_ON) et pour l'arête OWNS résolue par OwnerLinker."""
        params: dict[str, Any] = {
            "tenant_id": edge.tenant_id,
            "id": edge.id,
            "edge_type": edge.edge_type.value,
            "source_id": edge.source_id,
            "target_id": edge.target_id,
            "confidence_score": edge.confidence_score,
            "freshness_score": edge.freshness_score,
            "sources": edge.sources,
            "created_at": edge.created_at.isoformat(),
            "last_seen": edge.last_seen.isoformat(),
            "attributes_json": json.dumps(edge.attributes),
        }
        session.run(UPSERT_EDGE_CYPHER, **params)

    def _publish_mutation(self, event: NormalizedEvent) -> None:
        topic = f"cuz.graph.mutations.{event.tenant_id}"
        self.producer.produce(
            topic=topic,
            key=event.event_id.encode(),
            value=event.model_dump_json().encode(),
            on_delivery=self._on_mutation_delivery,
        )
        self.producer.poll(0)

    def _resolve_ref(
        self, session: Session, tenant_id: str, ref: NodeRef
    ) -> tuple[str | None, str]:
        if ref.id is not None:
            return ref.id, ""
        assert ref.match is not None
        ids = resolve_match(session, tenant_id, ref.match)
        if len(ids) == 1:
            return ids[0], ""
        return None, describe_resolution(ref.match, ids)

    def _apply_enrichment(self, session: Session, event: NormalizedEvent) -> None:
        """DEC-053 : exactement un nœud correspond -> enrichi ; aucun -> nœud de repli s'il
        y en a un (sinon signalé) ; plusieurs -> rien, signalé (jamais tranché au hasard)."""
        enr = event.enrichment
        assert enr is not None
        ids = resolve_match(session, event.tenant_id, enr.target)
        if len(ids) == 1:
            apply_enrichment(
                session, event.tenant_id, ids[0], enr.key, event.source, enr.data, enr.native
            )
            self.match_report.add_enriched(enr.key)
            self._publish_mutation(event)
            return
        if not ids and enr.fallback_node is not None:
            fallback = event.model_copy(update={"node": enr.fallback_node, "enrichment": None})
            if enr.fallback_node.confidence_score < CONFIDENCE_THRESHOLD:
                self._quarantine(fallback)
                return
            self._upsert_node(session, fallback)
            self.match_report.add_fallback(enr.key)
            self._publish_mutation(fallback)
            return
        self.match_report.add_unresolved(enr.key, describe_resolution(enr.target, ids))

    def _apply_matched_edge(self, session: Session, event: NormalizedEvent) -> None:
        me = event.matched_edge
        assert me is not None
        source_id, why_s = self._resolve_ref(session, event.tenant_id, me.source)
        target_id, why_t = self._resolve_ref(session, event.tenant_id, me.target)
        if source_id is None or target_id is None:
            self.match_report.add_edge_unresolved(me.edge_type, why_s or why_t)
            return
        edge = CuzEdge(
            tenant_id=event.tenant_id,
            edge_type=EdgeType(me.edge_type),
            source_id=source_id,
            target_id=target_id,
            confidence_score=compute_confidence(me.sources),
            freshness_score=1.0,
            sources=me.sources,
            attributes=me.attributes,
        )
        self._upsert_edge(session, edge)
        self.match_report.add_edge(me.edge_type)
        self._publish_mutation(event.model_copy(update={"edge": edge, "matched_edge": None}))

    def process_event(self, session: Session, raw_value: bytes) -> None:
        """Traite un NormalizedEvent. Lève une exception en cas d'échec."""
        event = NormalizedEvent.model_validate_json(raw_value.decode())
        if event.node:
            if event.node.confidence_score < CONFIDENCE_THRESHOLD:
                self._quarantine(event)
            else:
                self._upsert_node(session, event)
                self._publish_mutation(event)
        if event.edge:
            self._upsert_edge(session, event.edge)
            self._publish_mutation(event)
        if event.enrichment:
            self._apply_enrichment(session, event)
        if event.matched_edge:
            self._apply_matched_edge(session, event)

    def _dlq(self, tenant_id: str, raw_value: bytes, reason: str) -> bool:
        """Envoie le message en DLQ et attend la confirmation du broker.
        Retourne False si la confirmation n'arrive pas : l'offset ne doit alors PAS être validé."""
        errors: list[Any] = []
        self.producer.produce(
            topic=f"cuz.graph.mutations.{tenant_id}.dlq",
            value=raw_value,
            headers=[("reason", reason.encode()[:200])],
            on_delivery=lambda err, _msg: errors.append(err) if err else None,
        )
        return self.producer.flush(timeout=10) == 0 and not errors

    def run(self, tenant_id: str, idle_timeout: float | None = None) -> None:
        """Consomme cuz.normalized. Si idle_timeout (s) est fourni, s'arrête
        après autant de secondes sans message (scan ponctuel).

        Un message en échec part en DLQ ; l'offset n'est validé qu'une fois la DLQ confirmée.
        Sans confirmation, on ne valide rien : le message sera relu au redémarrage."""
        self.consumer.subscribe([f"cuz.normalized.{tenant_id}"])
        with self.driver.session() as session:
            idle = 0.0
            try:
                while True:
                    msg = self.consumer.poll(1.0)
                    if msg is None:
                        idle += 1.0
                        if idle_timeout is not None and idle >= idle_timeout:
                            break
                        continue
                    idle = 0.0
                    if msg.error():
                        continue
                    try:
                        self.process_event(session, cast(bytes, msg.value()))
                    except Exception as e:
                        logger.error("GraphWriter error: %s", e)
                        if not self._dlq(tenant_id, cast(bytes, msg.value()), f"write_error:{e}"):
                            raise RuntimeError(
                                "DLQ non confirmée : arrêt sans validation d'offset"
                            ) from e
                    self.consumer.commit(message=msg)
                self.reconcile_owns(session)
            finally:
                remaining = self.producer.flush(timeout=10)  # ne rien perdre en sortie
                if remaining > 0:
                    logger.warning(
                        "%d message(s) encore en file après flush(timeout=10) sur "
                        "cuz.quarantine/cuz.graph.mutations : livraison potentiellement incomplète.",
                        remaining,
                    )
                if self.mutation_delivery_failures > 0:
                    logger.error(
                        "%d message(s) ont échoué à la livraison Kafka (voir logs d'erreur ci-dessus).",
                        self.mutation_delivery_failures,
                    )
                self.consumer.close()


def main() -> None:
    """Point d'entrée Deployment : python -m packages.graph.writer --tenant acmecorp
    Une seule réplica : la résolution d'entités est en mémoire."""
    import argparse

    from dotenv import load_dotenv

    load_dotenv()
    parser = argparse.ArgumentParser()
    parser.add_argument("--tenant", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    GraphWriter().run(args.tenant)


if __name__ == "__main__":
    main()
