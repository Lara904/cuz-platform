# packages/ingestion/consumer.py
import logging
import os
import socket
from collections.abc import Callable
from typing import Any, cast

from confluent_kafka import Consumer, KafkaError, Producer

from packages.core.models.events import NormalizedEvent, RawEvent
from packages.ingestion.normalizer import Normalizer

logger = logging.getLogger(__name__)
SEEN_EVENT_IDS: set[str] = set()  # en mémoire — Redis en prod


class PipelineConsumer:
    def __init__(
        self,
        bootstrap_servers: str = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:19092"),
        group_id: str = "cuz-ingestion",
        max_retries: int = 3,
    ):
        self.normalizer = Normalizer()
        self.max_retries = max_retries
        self.consumer = Consumer(
            {
                "bootstrap.servers": bootstrap_servers,
                "group.id": group_id,
                "auto.offset.reset": "earliest",
                "enable.auto.commit": False,
                "group.instance.id": os.getenv("CONSUMER_INSTANCE_ID")
                or f"cuz-ingestion-{socket.gethostname()}-{os.getpid()}",
                "session.timeout.ms": 10000,
            }
        )
        self.dlq_producer = Producer({"bootstrap.servers": bootstrap_servers})
        self.normalized_producer = Producer({"bootstrap.servers": bootstrap_servers})
        # BUG CORRIGÉ (P2.16, même classe de bug que packages/ingestion/producer.py) :
        # produce() sans on_delivery avalait silencieusement tout échec de livraison vers
        # cuz.normalized.{tenant_id} -- aucune exception, aucun DLQ, rien dans les logs.
        self.normalized_delivery_failures = 0

    def _get_dlq_topic(self, tenant_id: str) -> str:
        return f"cuz.graph.mutations.{tenant_id}.dlq"

    def _get_normalized_topic(self, tenant_id: str) -> str:
        return f"cuz.normalized.{tenant_id}"

    def _on_normalized_delivery(self, err: Any, msg: Any) -> None:
        if err is not None:
            self.normalized_delivery_failures += 1
            logger.error(
                "Échec de livraison Kafka vers cuz.normalized (topic=%s, key=%s) : %s",
                msg.topic() if msg else "?",
                msg.key() if msg else "?",
                err,
            )

    def _to_dlq(self, tenant_id: str, raw_bytes: bytes, reason: str) -> None:
        topic = self._get_dlq_topic(tenant_id)
        self.dlq_producer.produce(topic, value=raw_bytes, headers=[("reason", reason.encode())])
        self.dlq_producer.poll(0)

    def _publish_normalized(self, tenant_id: str, event: NormalizedEvent) -> None:
        """Sortie par défaut : le GraphWriter consomme cuz.normalized.{tenant_id}."""
        self.normalized_producer.produce(
            topic=self._get_normalized_topic(tenant_id),
            # Clé = raw_event_id : tous les événements d'un même RawEvent vont dans la même
            # partition, dans l'ordre (nœuds avant arêtes).
            key=event.raw_event_id.encode(),
            value=event.model_dump_json().encode(),
            on_delivery=self._on_normalized_delivery,
        )
        self.normalized_producer.poll(0)

    def process(
        self,
        tenant_id: str,
        raw_bytes: bytes,
        on_normalized: Callable[[NormalizedEvent], None] | None = None,
    ) -> str:
        """Traite un message brut. Retourne 'duplicate', 'parse_error',
        'normalize_error' ou 'processed'. Ne lit ni ne commit Kafka."""
        try:
            raw = RawEvent.model_validate_json(raw_bytes.decode())
        except Exception as e:
            self._to_dlq(tenant_id, raw_bytes, f"parse_error:{e}")
            return "parse_error"

        if raw.source == "crypto_scan":  # DEBUG TEMPORAIRE
            print(
                f"[DEBUG] reçu crypto_scan event_id={raw.event_id} seen={raw.event_id in SEEN_EVENT_IDS}"
            )

        # Idempotence
        if raw.event_id in SEEN_EVENT_IDS:
            if raw.source == "crypto_scan":  # DEBUG TEMPORAIRE
                print(f"[DEBUG] DUPLICATE {raw.event_id}")
            return "duplicate"
        SEEN_EVENT_IDS.add(raw.event_id)

        emit = on_normalized or (lambda ev: self._publish_normalized(tenant_id, ev))
        retries = 0
        while retries < self.max_retries:
            try:
                # normalize() retourne une LISTE (nœuds ET arêtes)
                normalized_list = self.normalizer.normalize(raw)
                if raw.source == "crypto_scan":  # DEBUG TEMPORAIRE
                    print(f"[DEBUG] normalize() -> {len(normalized_list)} événement(s)")
                for normalized in normalized_list:
                    emit(normalized)
                    if raw.source == "crypto_scan":  # DEBUG TEMPORAIRE
                        print(
                            f"[DEBUG] emit() OK pour node={normalized.node.id if normalized.node else None} edge={(normalized.edge.source_id, normalized.edge.target_id) if normalized.edge else None}"
                        )
                return "processed"
            except Exception as e:
                if raw.source == "crypto_scan":  # DEBUG TEMPORAIRE
                    print(f"[DEBUG] EXCEPTION: {e!r}")
                retries += 1
                if retries >= self.max_retries:
                    self._to_dlq(tenant_id, raw_bytes, f"normalize_error:{e}")
                    return "normalize_error"
        return "normalize_error"  # max_retries <= 0

    def run(
        self,
        tenant_id: str,
        on_normalized: Callable[[NormalizedEvent], None] | None = None,
        idle_timeout: float | None = None,
    ) -> None:
        """Si idle_timeout (s) est fourni, s'arrête après autant de secondes sans message."""
        topic = f"cuz.raw.{tenant_id}"
        self.consumer.subscribe([topic])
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
                    if cast(KafkaError, msg.error()).code() != KafkaError._PARTITION_EOF:
                        logger.error("Kafka error: %s", msg.error())
                    continue
                self.process(tenant_id, cast(bytes, msg.value()), on_normalized)
                self.consumer.commit(message=msg)
        finally:
            remaining = self.normalized_producer.flush(timeout=10)  # ne rien perdre en sortie
            if remaining > 0:
                logger.warning(
                    "%d message(s) normalisé(s) encore en file après flush(timeout=10) : "
                    "livraison potentiellement incomplète vers cuz.normalized.",
                    remaining,
                )
            if self.normalized_delivery_failures > 0:
                logger.error(
                    "%d message(s) normalisé(s) ont échoué à la livraison Kafka "
                    "(voir logs d'erreur ci-dessus).",
                    self.normalized_delivery_failures,
                )
            self.dlq_producer.flush(timeout=10)
            self.consumer.close()


def main() -> None:
    """Point d'entrée Deployment : python -m packages.ingestion.consumer --tenant acmecorp"""
    import argparse

    from dotenv import load_dotenv

    load_dotenv()
    parser = argparse.ArgumentParser()
    parser.add_argument("--tenant", required=True)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    PipelineConsumer().run(args.tenant)


if __name__ == "__main__":
    main()
