"""Diagnostic complet P2.16 en un seul run : publie les 2 events crypto_scan, vérifie leur
livraison, les relit depuis Kafka avec un groupe de consumer tout neuf (pour éliminer le
groupe "cuz-ingestion" comme cause), puis les fait passer par le vrai Normalizer."""

import asyncio
import os
import time
import uuid

from dotenv import load_dotenv

load_dotenv()

from confluent_kafka import Consumer, KafkaError, Producer  # noqa: E402

from packages.core.models.events import RawEvent  # noqa: E402
from packages.ingestion.normalizer import Normalizer  # noqa: E402
from packages.ingestion.sources import build_connectors  # noqa: E402

# Même résolution que scripts/run_scan.py (pas de valeur par défaut différente en dur)
BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
TOPIC = "cuz.raw.acmecorp"
print(f"KAFKA_BOOTSTRAP_SERVERS = {BOOTSTRAP}")


async def main() -> None:
    print("=== 1. pull_full() du connecteur crypto_scan ===")
    connectors = build_connectors()
    conn = connectors.get("crypto_scan")
    if conn is None:
        print("ERREUR : crypto_scan absent de build_connectors()")
        return
    raw_events = await conn.pull_full()
    print(f"{len(raw_events)} RawEvents produits")
    for r in raw_events:
        print(f"  - event_id={r.event_id} host={r.raw_data.get('host')}")

    print("\n=== 2. Publication avec callback de livraison explicite ===")
    delivery_results = {}

    def on_delivery(err, msg):
        key = msg.key().decode() if msg and msg.key() else "?"
        delivery_results[key] = ("ERROR", str(err)) if err else ("OK", msg.topic())

    producer = Producer({"bootstrap.servers": BOOTSTRAP})
    for r in raw_events:
        producer.produce(
            topic=TOPIC,
            key=r.event_id.encode(),
            value=r.model_dump_json().encode(),
            on_delivery=on_delivery,
        )
    remaining = producer.flush(timeout=15)
    print(f"flush() -> {remaining} message(s) encore en file (0 = tout traité)")
    for r in raw_events:
        print(f"  delivery[{r.event_id}] = {delivery_results.get(r.event_id, 'JAMAIS APPELÉ')}")

    print("\n=== 3. Relecture depuis Kafka avec un groupe tout neuf (earliest=False) ===")
    fresh_group = f"diag-{uuid.uuid4().hex[:8]}"
    consumer = Consumer(
        {
            "bootstrap.servers": BOOTSTRAP,
            "group.id": fresh_group,
            "auto.offset.reset": "earliest",
            "enable.auto.commit": False,
        }
    )
    consumer.subscribe([TOPIC])
    found = {}
    deadline = time.time() + 30
    target_ids = {r.event_id for r in raw_events}
    while time.time() < deadline and len(found) < len(target_ids):
        msg = consumer.poll(1.0)
        if msg is None:
            continue
        if msg.error():
            if msg.error().code() != KafkaError._PARTITION_EOF:
                print(f"  Kafka error pendant la relecture : {msg.error()}")
            continue
        try:
            raw = RawEvent.model_validate_json(msg.value().decode())
        except Exception:
            continue
        if raw.event_id in target_ids:
            found[raw.event_id] = raw
    consumer.close()
    print(
        f"{len(found)}/{len(target_ids)} message(s) retrouvé(s) sur le topic en relisant depuis le début"
    )
    for eid in target_ids:
        print(f"  {eid} : {'TROUVÉ' if eid in found else 'ABSENT DU TOPIC'}")

    print("\n=== 4. normalize() sur ce qui a été retrouvé ===")
    normalizer = Normalizer()
    for eid, raw in found.items():
        results = normalizer.normalize(raw)
        print(f"  {eid} (source={raw.source}) -> normalize() produit {len(results)} événement(s)")
        for res in results:
            print(
                f"      node={res.node.id if res.node else None} edge={(res.edge.source_id, res.edge.target_id) if res.edge else None}"
            )


if __name__ == "__main__":
    asyncio.run(main())
