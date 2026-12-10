import logging
import os
from typing import Any

# packages/ingestion/producer.py
from confluent_kafka import Producer

from packages.core.models.events import RawEvent

logger = logging.getLogger(__name__)


class EventProducer:
    def __init__(
        self, bootstrap_servers: str = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:19092")
    ):
        self.producer = Producer({"bootstrap.servers": bootstrap_servers})
        # BUG CORRIGÉ (P2.16, découvert pendant la vérification live de crypto_scan) :
        # produce() n'avait aucun callback on_delivery -- un échec de livraison (partition
        # pas encore prête, erreur transitoire, etc.) était avalé en silence par confluent-kafka,
        # sans exception ni log, et flush() ne vérifiait pas non plus sa valeur de retour
        # (messages encore en file après le timeout). Résultat observé : "[crypto_scan] 2
        # RawEvents publiés" dans les logs, mais rien jamais écrit sur le broker -- aucune
        # trace nulle part (ni DLQ, ni erreur), car il n'y avait tout simplement aucun
        # mécanisme pour détecter l'échec de livraison lui-même.
        self.delivery_failures = 0

    def _get_topic(self, tenant_id: str) -> str:
        return f"cuz.raw.{tenant_id}"

    def _on_delivery(self, err: Any, msg: Any) -> None:
        if err is not None:
            self.delivery_failures += 1
            logger.error(
                "Échec de livraison Kafka (topic=%s, key=%s) : %s",
                msg.topic() if msg else "?",
                msg.key() if msg else "?",
                err,
            )

    def publish(self, event: RawEvent) -> None:
        topic = self._get_topic(event.tenant_id)
        payload = event.model_dump_json().encode("utf-8")
        self.producer.produce(
            topic=topic,
            key=event.event_id.encode("utf-8"),
            value=payload,
            on_delivery=self._on_delivery,
        )
        self.producer.poll(0)

    def flush(self) -> None:
        remaining = self.producer.flush(timeout=10)
        if remaining > 0:
            logger.warning(
                "%d message(s) encore en file après flush(timeout=10) : livraison "
                "potentiellement incomplète (relancer ou augmenter le timeout).",
                remaining,
            )
        if self.delivery_failures > 0:
            logger.error(
                "%d message(s) ont échoué à la livraison Kafka (voir logs d'erreur ci-dessus).",
                self.delivery_failures,
            )
