"""
Scan AcmeCorp via le pipeline complet, conforme à la règle 1 (aucune écriture
directe dans Neo4j) :

    connecteurs → Redpanda cuz.raw.{tenant}
                → PipelineConsumer (normalisation) → cuz.normalized.{tenant}
                → GraphWriter (upsert Neo4j + OWNS)

Usage :
    python scripts/run_scan.py [--idle-timeout 30]

Variables d'environnement (depuis .env) :
    KAFKA_BOOTSTRAP_SERVERS (défaut localhost:9092)
    MINIO_ENDPOINT, MINIO_USER, MINIO_PASSWORD
    GITEA_URL, GITEA_ADMIN_TOKEN
    ENTRA_TENANT_ID, ENTRA_CLIENT_ID, ENTRA_CLIENT_SECRET
    SERVICENOW_URL, SERVICENOW_USER, SERVICENOW_PASSWORD
    NEO4J_URI, NEO4J_USER, NEO4J_PASSWORD
"""

import argparse
import asyncio
import logging
import os

from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

from packages.graph.client import Neo4jClient  # noqa: E402
from packages.graph.presence import reconcile_presence, seen_identifiers  # noqa: E402
from packages.graph.writer import GraphWriter  # noqa: E402
from packages.ingestion.consumer import PipelineConsumer  # noqa: E402
from packages.ingestion.normalizer import Normalizer  # noqa: E402
from packages.ingestion.producer import EventProducer  # noqa: E402
from packages.ingestion.sources import build_connectors  # noqa: E402

TENANT = "acmecorp"
BOOTSTRAP = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")


SeenBySource = dict[str, tuple[set[str], set[str]]]


async def _record_status(name: str, error: str | None) -> None:
    """P2.18 (DEC-053) : statut par source dans connector_status (mode dégradé du dashboard).
    Best effort : PostgreSQL injoignable ne bloque pas le scan, mais c'est signalé."""
    if not os.getenv("DATABASE_URL"):
        return
    from packages.ingestion import status

    try:
        await status.init_status_db()
        if error is None:
            await status.mark_success(TENANT, name)
        else:
            await status.mark_failure(TENANT, name, error)
    except Exception as e:  # noqa: BLE001
        logger.warning("[%s] statut non enregistré (PostgreSQL) : %s", name, e)


async def publish_raw(connectors: dict) -> tuple[int, SeenBySource]:
    """Étape 1 : chaque connecteur publie ses RawEvents sur cuz.raw.{tenant}.

    Retourne aussi, pour chaque source dont le scan a RÉUSSI, les identifiants des
    nœuds qu'elle a renvoyés (normalisation en mémoire, mêmes ids stables que le
    GraphWriter) : base de la réconciliation de présence (packages/graph/presence.py).
    Une source en échec n'y figure pas, donc ne fait rien disparaître."""
    producer = EventProducer(BOOTSTRAP)
    normalizer = Normalizer()
    total = 0
    seen: SeenBySource = {}
    for name, connector in connectors.items():
        try:
            raw_events = await connector.pull_full()
        except Exception as e:
            logger.warning("[%s] pull_full() échoué : %s", name, e)
            await _record_status(name, str(e))
            continue
        await _record_status(name, None)
        normalized = []
        for raw in raw_events:
            producer.publish(raw)
            try:
                normalized.extend(normalizer.normalize(raw))
            except Exception as e:  # noqa: BLE001
                # Un événement non normalisable rend l'inventaire de la source incomplet :
                # on ne s'en sert pas pour déclarer des absences.
                logger.warning("[%s] normalisation en échec (%s) : présence ignorée", name, e)
                normalized = None
                break
        if normalized is not None:
            seen[name] = seen_identifiers(normalized)
        logger.info("[%s] %d RawEvents publiés", name, len(raw_events))
        total += len(raw_events)
    producer.flush()
    return total, seen


def summarize() -> None:
    driver = Neo4jClient.get_driver()
    with driver.session() as session:
        nodes = session.run(
            "MATCH (n:CuzNode {tenant_id: $t}) RETURN count(n) AS c", t=TENANT
        ).single()["c"]
        edges = {
            r["et"]: r["c"]
            for r in session.run(
                "MATCH (:CuzNode)-[r:CUZ_EDGE {tenant_id: $t}]->(:CuzNode) "
                "RETURN r.edge_type AS et, count(r) AS c",
                t=TENANT,
            )
        }
    with driver.session() as session:
        presence = {
            r["s"]: r["c"]
            for r in session.run(
                "MATCH (n {tenant_id: $t}) WHERE n:CuzNode OR n:CuzNodeRetired "
                "RETURN coalesce(n.presence_status, 'present') AS s, count(n) AS c",
                t=TENANT,
            )
        }
    logger.info("Nœuds (%s) : %d", TENANT, nodes)
    logger.info("Présence : %s", presence)
    logger.info("Arêtes : %s", edges)
    if nodes > 200:
        logger.info("✅ Critère P1.7 : > 200 nœuds — OK")
    else:
        logger.warning("⚠️  Critère P1.7 : %d nœuds (attendu > 200)", nodes)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--idle-timeout",
        type=float,
        default=30.0,
        help="secondes sans message avant l'arrêt des consumers",
    )
    parser.add_argument(
        "--no-presence",
        action="store_true",
        help="ne pas marquer les nœuds disparus de leurs sources",
    )
    args = parser.parse_args()

    connectors = build_connectors()
    logger.info("Connecteurs actifs : %s", ", ".join(connectors) or "aucun")
    published, seen_by_source = asyncio.run(publish_raw(connectors))
    logger.info("Total RawEvents publiés : %d", published)

    # Étapes 2 et 3 : consumers qui s'arrêtent après idle_timeout secondes sans message
    # BUG CORRIGÉ (P2.16) : le groupe "cuz-ingestion" par défaut s'est retrouvé avec un offset
    # commité en avance sur une vingtaine de messages crypto_scan jamais réellement lus (constaté
    # via rpk + un groupe neuf qui, lui, les retrouve et les traite correctement -- cf. diagnostic
    # du 2026-12-09). Bascule définitive sur un group_id neuf pour repartir sur un état sain côté
    # ingestion ; le réapprovisionnement complet depuis le début de cuz.raw.{tenant} est sans
    # risque (MERGE idempotent -- juste plus long le temps de rattraper l'historique une fois).
    # CORRECTION (2026-12-09) : le raisonnement "cuz-graph-writer n'a jamais montré de dérive
    # (LAG toujours à 0)" était le MÊME argument qui semblait valider "cuz-ingestion" avant que
    # diag_consumer.py (groupe neuf) ne prouve que son offset était en réalité committé en avance
    # sur ~20 messages jamais réellement traités -- un LAG à 0 signifie seulement "caught up au
    # log end", pas "chaque message a été traité". cuz-graph-writer a subi le même historique de
    # kills/redémarrages répétés pendant ce debugging ; rien ne garantit qu'il n'a pas le même
    # biais sur les messages normalisés crypto_scan (CRYPTO_ASSET/SECURES) spécifiquement.
    # Même bascule défensive que côté ingestion : groupe neuf, rattrapage complet et idempotent
    # (MERGE) de cuz.normalized.{tenant} depuis le début.
    PipelineConsumer(bootstrap_servers=BOOTSTRAP, group_id="cuz-ingestion-v2").run(
        TENANT, idle_timeout=args.idle_timeout
    )
    writer = GraphWriter(bootstrap_servers=BOOTSTRAP, group_id="cuz-graph-writer-v2")
    writer.run(TENANT, idle_timeout=args.idle_timeout)
    # DEC-053 : enrichissements et arêtes par correspondance (P2.19-P2.24), y compris ce
    # qui n'a PAS pu être rattaché -- jamais deviné, toujours compté
    for line in writer.match_report.lines():
        logger.info("Correspondances — %s", line)

    if not args.no_presence:
        with Neo4jClient.get_driver().session() as session:
            report = reconcile_presence(session, TENANT, seen_by_source)
        for label, items in (
            ("revus après absence", report.reappeared),
            ("absents (down)", report.missing),
            ("retirés (deleted)", report.retired),
        ):
            if items:
                logger.info("Présence — %s : %d %s", label, len(items), items[:10])

    summarize()


if __name__ == "__main__":
    main()
