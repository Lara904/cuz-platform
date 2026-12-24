"""P3.4 : tâches Celery -- testées sans broker (corps séparé du décorateur)."""

from contextlib import contextmanager

from packages.ml.retraining import celery_app
from packages.ml.retraining.celery_app import RetrainAlreadyRunningError, retrain_tenant_impl
from packages.ml.retraining.model_registry import ModelVersion
from packages.ml.retraining.retrain_job import RetrainOutcome
from packages.ml.retraining.retrain_policy import RetrainDecision


@contextmanager
def _free_lock(_t):
    yield


@contextmanager
def _busy_lock(t):
    raise RetrainAlreadyRunningError(t)
    yield  # pragma: no cover


def test_beat_schedule_checks_hourly_by_default():
    entry = celery_app.app.conf.beat_schedule["cuz-gnn-retrain-check"]
    assert entry["task"] == "cuz.ml.check_all_tenants"
    assert entry["schedule"] == 3600


def test_concurrent_retrain_of_same_tenant_is_skipped():
    called = []
    res = retrain_tenant_impl("acmecorp", lock=_busy_lock, run=lambda t, force: called.append(t))
    assert res["status"] == "skipped_already_running" and called == []


def test_up_to_date_result():
    outcome = RetrainOutcome("acmecorp", RetrainDecision(False, "up_to_date", "ok"))
    res = retrain_tenant_impl("acmecorp", lock=_free_lock, run=lambda t, force: outcome)
    assert res["status"] == "up_to_date" and res["version_id"] is None


def test_promoted_result_and_force_forwarded():
    seen = {}
    version = ModelVersion.model_construct(version_id="20261221T100000Z")
    outcome = RetrainOutcome(
        "acmecorp",
        RetrainDecision(True, "manual", "forcé"),
        version=version,
        promoted=True,
        previous_version_id="20261220T100000Z",
    )

    def run(t, force):
        seen["force"] = force
        return outcome

    res = retrain_tenant_impl("acmecorp", force=True, lock=_free_lock, run=run)
    assert seen["force"] is True
    assert res["status"] == "promoted" and res["version_id"] == "20261221T100000Z"


def test_check_all_tenants_dispatches_one_task_per_configured_tenant(monkeypatch):
    monkeypatch.setenv("CUZ_RETRAIN_TENANTS", "acmecorp, other")
    sent = []
    monkeypatch.setattr(celery_app.retrain_tenant, "delay", lambda t: sent.append(t))
    assert celery_app.check_all_tenants() == ["acmecorp", "other"]
    assert sent == ["acmecorp", "other"]


def test_weekly_graph_snapshot_is_scheduled():
    """P2.18 (DEC-053) : snapshot hebdomadaire, dimanche 2 h UTC."""
    entry = celery_app.app.conf.beat_schedule["cuz-graph-snapshot-weekly"]
    assert entry["task"] == "cuz.snapshot.export_all"
    assert entry["schedule"].day_of_week == {0} and entry["schedule"].hour == {2}


def test_snapshot_task_isolates_tenant_failures(monkeypatch):
    from packages.snapshots import cli

    monkeypatch.setattr(celery_app, "list_tenants_from_env_or_graph", lambda: ["a", "b"])

    def fake_export(tenant):
        if tenant == "b":
            raise RuntimeError("Neo4j indisponible")
        return {"snapshot_id": "20261227T020000Z"}

    monkeypatch.setattr(cli, "export_tenant", fake_export)
    result = celery_app.export_all_snapshots()
    assert result["a"] == "20261227T020000Z"
    assert result["b"].startswith("échec") and "Neo4j" in result["b"]
