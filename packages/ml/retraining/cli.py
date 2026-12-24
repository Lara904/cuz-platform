"""P3.4 : déclenchement manuel / inspection du registre, sans Celery.

    python -m packages.ml.retraining.cli retrain --tenant acmecorp [--force] [--epochs 100]
    python -m packages.ml.retraining.cli list --tenant acmecorp
    python -m packages.ml.retraining.cli promote --tenant acmecorp --version 20261221T153000Z

P3.6 (index vectoriel Qdrant, QDRANT_URL) :

    python -m packages.ml.retraining.cli vector-status --tenant acmecorp
    python -m packages.ml.retraining.cli vector-sync   --tenant acmecorp
    python -m packages.ml.retraining.cli neighbors     --tenant acmecorp --node <node_id> [-k 5]
    python -m packages.ml.retraining.cli vector-bench  --tenant acmecorp [--queries 200]

`promote` sert au rollback : re-pointer la version servie vers une version
antérieure déjà enregistrée (aucune donnée supprimée, aucun réentraînement).
L'alias Qdrant suit (réindexé depuis le registre si la collection a été purgée).
"""

from __future__ import annotations

import argparse
import logging
import statistics
import sys

from packages.ml.anomaly.train_dominant import DEFAULT_EPOCHS
from packages.ml.retraining.model_registry import ModelRegistry
from packages.ml.retraining.object_store import object_store_from_env
from packages.ml.vectorstore.qdrant_store import QdrantNodeStore


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_retrain = sub.add_parser("retrain")
    p_retrain.add_argument("--tenant", required=True)
    p_retrain.add_argument("--force", action="store_true")
    p_retrain.add_argument("--epochs", type=int, default=DEFAULT_EPOCHS)
    p_retrain.add_argument("--min-auc", type=float, default=None)
    p_retrain.add_argument(
        "--features",
        choices=["real", "placeholder"],
        default="real",
        help="real = vecteur P3.2 (412 dims : texte + numérique + drapeaux de sécurité, défaut) ; placeholder = 28 dims (comparaison P3.3)",
    )
    p_retrain.add_argument(
        "--synthetic-nodes",
        type=int,
        default=0,
        help="nœuds synthétiques ajoutés en mémoire (0 par défaut ; 6000 = config P3.3)",
    )
    p_list = sub.add_parser("list")
    p_list.add_argument("--tenant", required=True)
    p_promote = sub.add_parser("promote")
    p_promote.add_argument("--tenant", required=True)
    p_promote.add_argument("--version", required=True)
    for name in ("vector-status", "vector-sync"):
        sub.add_parser(name).add_argument("--tenant", required=True)
    p_nn = sub.add_parser("neighbors")
    p_nn.add_argument("--tenant", required=True)
    p_nn.add_argument("--node", required=True)
    p_nn.add_argument("-k", type=int, default=5)
    p_bench = sub.add_parser("vector-bench")
    p_bench.add_argument("--tenant", required=True)
    p_bench.add_argument("--queries", type=int, default=200)
    p_bench.add_argument("-k", type=int, default=5)
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    # Une requête HTTP OPA par nœud et par policy pendant l'évaluation AUC : bruit pur
    logging.getLogger("httpx").setLevel(logging.WARNING)

    registry = ModelRegistry(object_store_from_env())

    if args.cmd == "retrain":
        from packages.graph.client import Neo4jClient
        from packages.ml.retraining.retrain_job import run_retrain

        with Neo4jClient.get_driver().session() as session:
            outcome = run_retrain(
                args.tenant,
                registry,
                session=session,
                force=args.force,
                epochs=args.epochs,
                min_auc_roc=args.min_auc,
                features=args.features,
                synthetic_n_nodes=args.synthetic_nodes,
            )
        print(f"décision : {outcome.decision.trigger} -- {outcome.decision.detail}")
        if outcome.version:
            v = outcome.version
            auc = f"{v.auc_roc:.3f} ({v.auc_num_positive} positifs)" if v.auc_roc else "n/a"
            print(f"version  : {v.version_id}  loss={v.final_loss:.4f}  AUC-ROC={auc}")
            print(
                f"features : {v.extra.get('features')} ({v.in_dim} dims), "
                f"{v.real_node_count} réels + {v.synthetic_node_count} synthétiques, "
                f"{v.extra.get('block_count')} bloc(s)"
            )
            print(f"promue   : {outcome.promoted}  (précédente : {outcome.previous_version_id})")
            if outcome.rejection_reason:
                print(f"rejet    : {outcome.rejection_reason}")
            print(f"qdrant   : {outcome.vector_index}")
            if outcome.vector_index_error:
                print(f"           {outcome.vector_index_error}")
            if v.evaluation_error:
                print(f"éval     : {v.evaluation_error}")
    elif args.cmd == "list":
        current = registry.current_version_id(args.tenant)
        for v in registry.list_versions(args.tenant):
            mark = "*" if v.version_id == current else " "
            auc = f"{v.auc_roc:.3f}" if v.auc_roc is not None else "  n/a"
            print(
                f"{mark} {v.version_id}  {v.trigger:18s} nœuds={v.real_node_count:5d} "
                f"arêtes={v.real_edge_count:5d} loss={v.final_loss:.4f} AUC={auc} "
                f"dims={v.in_dim}"
            )
    elif args.cmd == "promote":
        v = registry.promote(args.tenant, args.version)
        print(f"{args.tenant} : version servie -> {v.version_id}")
        store = _vector_store_or_none(args.tenant)
        if store is not None:
            from packages.ml.vectorstore.sync import sync_served_version

            res = sync_served_version(registry, store)
            print(f"qdrant   : {res.action} (alias {store.alias} -> {res.served_version_id})")
    else:
        _vector_command(args, registry)


def _vector_store_or_none(tenant_id: str) -> QdrantNodeStore | None:
    from packages.ml.vectorstore.sync import require_compatible_server, vector_store_from_env

    store = vector_store_from_env(tenant_id)
    if store is None:
        print("qdrant   : désactivé (QDRANT_URL absent de l'environnement)")
        return None
    require_compatible_server(store.client)
    return store


def _vector_command(args: argparse.Namespace, registry: ModelRegistry) -> None:
    from packages.ml.vectorstore.sync import server_version, sync_served_version

    store = _vector_store_or_none(args.tenant)
    if store is None:
        sys.exit(2)
    if args.cmd == "vector-status":
        st = store.status()
        served = registry.current_version_id(args.tenant)
        print(f"serveur  : Qdrant {server_version(store.client)}")
        print(f"alias    : {st.alias} -> {st.active_version_id or '(aucune version servie)'}")
        print(f"registre : version servie {served or '(aucune)'}")
        print(
            f"synchro  : {'OK' if served == st.active_version_id else 'ÉCART -- lancer vector-sync'}"
        )
        print(f"points   : {st.points_count}  dim={st.vector_size}")
        print(f"indexées : {', '.join(st.indexed_versions) or '(aucune)'}")
    elif args.cmd == "vector-sync":
        res = sync_served_version(registry, store)
        print(f"{args.tenant} : {res.action} ({res.active_before} -> {res.served_version_id})")
    elif args.cmd == "neighbors":
        neighbors, ms = store.timed_nearest(args.node, args.k)
        print(f"{args.k} plus proches voisins latents de {args.node} ({ms:.1f} ms) :")
        for n in neighbors:
            print(f"  {n.similarity:.4f}  {n.node_type or '?':16s} {n.node_id}")
    elif args.cmd == "vector-bench":
        ids = store.sample_node_ids(args.queries)
        if not ids:
            print("index vide : rien à mesurer")
            sys.exit(2)
        store.timed_nearest(ids[0], args.k)  # préchauffage (connexion HTTP)
        timings = sorted(
            store.timed_nearest(ids[i % len(ids)], args.k)[1] for i in range(args.queries)
        )
        p95 = timings[int(0.95 * (len(timings) - 1))]
        print(
            f"{args.queries} recherches top-{args.k} sur {store.status().points_count} points : "
            f"p50={statistics.median(timings):.1f} ms  p95={p95:.1f} ms  max={timings[-1]:.1f} ms"
        )
        print(f"critère P3.6 (< 100 ms) : {'OK' if p95 < 100 else 'NON ATTEINT'} (p95)")


if __name__ == "__main__":
    main()
