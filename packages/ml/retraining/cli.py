"""P3.4 : déclenchement manuel / inspection du registre, sans Celery.

    python -m packages.ml.retraining.cli retrain --tenant acmecorp [--force] [--epochs 100]
    python -m packages.ml.retraining.cli list --tenant acmecorp
    python -m packages.ml.retraining.cli promote --tenant acmecorp --version 20261221T153000Z

`promote` sert au rollback : re-pointer la version servie vers une version
antérieure déjà enregistrée (aucune donnée supprimée, aucun réentraînement).
"""

from __future__ import annotations

import argparse
import logging

from packages.ml.anomaly.train_dominant import DEFAULT_EPOCHS
from packages.ml.retraining.model_registry import ModelRegistry
from packages.ml.retraining.object_store import object_store_from_env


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


if __name__ == "__main__":
    main()
