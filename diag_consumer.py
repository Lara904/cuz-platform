"""Dernier test ciblé : un PipelineConsumer avec un group_id tout neuf, qui lit VRAIMENT
cuz.raw.acmecorp depuis le début (auto.offset.reset=earliest, aucun commit préalable pour ce
groupe), et intercepte les événements normalisés en mémoire (sans republier sur Kafka)."""

import os

from dotenv import load_dotenv

load_dotenv()

from packages.ingestion.consumer import PipelineConsumer  # noqa: E402

BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
print(f"KAFKA_BOOTSTRAP_SERVERS = {BOOTSTRAP}")

collected = []


def on_normalized(ev):
    if ev.source == "crypto_scan":
        print(
            f"[TROUVÉ] source={ev.source} node={ev.node.id if ev.node else None} "
            f"edge={(ev.edge.source_id, ev.edge.target_id) if ev.edge else None}"
        )
    collected.append(ev)


pc = PipelineConsumer(
    bootstrap_servers=BOOTSTRAP,
    group_id="cuz-ingestion-diag-fresh",  # groupe jamais vu : pas de commits préalables
)
print(
    "Lecture de cuz.raw.acmecorp depuis le début (ça va prendre un peu de temps, "
    "potentiellement plusieurs milliers de messages historiques)..."
)
pc.run("acmecorp", on_normalized=on_normalized, idle_timeout=45)

crypto_events = [e for e in collected if e.source == "crypto_scan"]
print(
    f"\n=== RÉSULTAT : {len(collected)} événements normalisés au total, "
    f"dont {len(crypto_events)} crypto_scan ==="
)
