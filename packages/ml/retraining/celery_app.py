"""P3.4 : planification Celery du réentraînement GNN (broker = Redis, déjà
présent dans infra/docker/docker-compose.yml depuis P0).

Une seule entrée Celery beat, horaire : `check_all_tenants`. Pour chaque tenant,
elle applique retrain_policy.decide_retrain() (> 5 % de variation de taille OU
version de plus de 7 jours) et n'envoie `retrain_tenant` que si nécessaire --
la règle hebdomadaire est évaluée par le même contrôle (cf. retrain_policy.py).

Un verrou Redis par tenant (SET NX EX) empêche deux entraînements simultanés
du même tenant (contrôle horaire + déclenchement manuel, ou deux workers).

Lancement local (venv avec torch, depuis la racine du dépôt) :
    celery -A packages.ml.retraining.celery_app worker --beat --loglevel=info --concurrency=1

Variables : CELERY_BROKER_URL (défaut redis://localhost:6379/1 -- base 1, pour
ne pas mêler les clés Celery aux autres usages de Redis en base 0),
CUZ_RETRAIN_TENANTS (liste séparée par des virgules ; défaut : tenants
distincts présents dans Neo4j), CUZ_RETRAIN_CHECK_SECONDS (défaut 3600),
CUZ_RETRAIN_MIN_AUC (optionnel, cf. retrain_job.min_auc_roc), + celles du
stockage objet (object_store.object_store_from_env).
"""

from __future__ import annotations

import logging
import os
from collections.abc import Callable
from contextlib import AbstractContextManager, contextmanager
from typing import Any

from celery import Celery
from dotenv import load_dotenv

load_dotenv()
logger = logging.getLogger(__name__)

BROKER_URL = os.getenv("CELERY_BROKER_URL", "redis://localhost:6379/1")
CHECK_INTERVAL_SECONDS = float(os.getenv("CUZ_RETRAIN_CHECK_SECONDS", "3600"))
LOCK_TTL_SECONDS = 2 * 3600  # > durée max raisonnable d'un entraînement ; libéré en fin de tâche

app = Celery("cuz_ml_retraining", broker=BROKER_URL)
app.conf.update(
    task_acks_late=True,  # tâche perdue si le worker meurt -> rejouée, pas oubliée
    worker_prefetch_multiplier=1,  # un entraînement à la fois par process
    timezone="UTC",
    beat_schedule={
        "cuz-gnn-retrain-check": {
            "task": "cuz.ml.check_all_tenants",
            "schedule": CHECK_INTERVAL_SECONDS,
        }
    },
)


class RetrainAlreadyRunningError(RuntimeError):
    pass


@contextmanager
def redis_tenant_lock(tenant_id: str) -> Any:
    import redis

    client = redis.Redis.from_url(BROKER_URL)
    key = f"cuz:ml:retrain-lock:{tenant_id}"
    if not client.set(key, "1", nx=True, ex=LOCK_TTL_SECONDS):
        raise RetrainAlreadyRunningError(f"réentraînement déjà en cours pour {tenant_id}")
    try:
        yield
    finally:
        client.delete(key)


def list_tenants_from_env_or_graph() -> list[str]:
    configured = os.getenv("CUZ_RETRAIN_TENANTS", "").strip()
    if configured:
        return [t.strip() for t in configured.split(",") if t.strip()]
    from packages.graph.client import Neo4jClient

    with Neo4jClient.get_driver().session() as session:
        rows = session.run("MATCH (n:CuzNode) RETURN DISTINCT n.tenant_id AS t")
        return sorted(str(r["t"]) for r in rows if r["t"])


def retrain_tenant_impl(
    tenant_id: str,
    *,
    force: bool = False,
    lock: Callable[[str], AbstractContextManager[Any]] = redis_tenant_lock,
    run: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Corps de la tâche, séparé du décorateur Celery pour être testable sans broker."""
    if run is None:
        from packages.graph.client import Neo4jClient
        from packages.ml.retraining.model_registry import ModelRegistry
        from packages.ml.retraining.object_store import object_store_from_env
        from packages.ml.retraining.retrain_job import run_retrain

        min_auc = os.getenv("CUZ_RETRAIN_MIN_AUC")

        def run(t: str, *, force: bool) -> Any:
            registry = ModelRegistry(object_store_from_env())
            with Neo4jClient.get_driver().session() as session:
                return run_retrain(
                    t,
                    registry,
                    session=session,
                    force=force,
                    min_auc_roc=float(min_auc) if min_auc else None,
                )

    try:
        with lock(tenant_id):
            outcome = run(tenant_id, force=force)
    except RetrainAlreadyRunningError as e:
        logger.info("%s", e)
        return {"tenant_id": tenant_id, "status": "skipped_already_running"}
    return {
        "tenant_id": tenant_id,
        "status": "promoted"
        if outcome.promoted
        else ("rejected" if outcome.version else "up_to_date"),
        "trigger": outcome.decision.trigger,
        "detail": outcome.decision.detail,
        "version_id": outcome.version.version_id if outcome.version else None,
        "previous_version_id": outcome.previous_version_id,
        "rejection_reason": outcome.rejection_reason,
    }


@app.task(name="cuz.ml.retrain_tenant")  # type: ignore[untyped-decorator, misc, unused-ignore]
def retrain_tenant(tenant_id: str, force: bool = False) -> dict[str, Any]:
    return retrain_tenant_impl(tenant_id, force=force)


@app.task(name="cuz.ml.check_all_tenants")  # type: ignore[untyped-decorator, misc, unused-ignore]
def check_all_tenants() -> list[str]:
    """Envoie une tâche par tenant ; la décision (5 % / 7 jours) est prise dans
    retrain_tenant lui-même, sous verrou -- jamais sur une lecture périmée."""
    tenants = list_tenants_from_env_or_graph()
    for tenant_id in tenants:
        retrain_tenant.delay(tenant_id)
    return tenants
