"""P3.6 : mise à jour automatique de l'index Qdrant à chaque réentraînement.
Vrai export PyG, vrai DOMINANT, vrai registre disque, vrai moteur Qdrant embarqué."""

from datetime import UTC, datetime, timedelta

import pytest
from qdrant_client import QdrantClient

from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode
from packages.ml.export.pyg_export import (
    TenantExportResult,
    build_hetero_data,
    to_homogeneous_for_dominant,
)
from packages.ml.retraining import celery_app
from packages.ml.retraining.model_registry import ModelRegistry
from packages.ml.retraining.object_store import LocalObjectStore
from packages.ml.retraining.retrain_job import RetrainOutcome, run_retrain
from packages.ml.vectorstore.qdrant_store import QdrantNodeStore

TENANT = "acmecorp"
T0 = datetime(2026, 12, 24, 10, tzinfo=UTC)


def _node(nid: str, tenant: str, i: int) -> CuzNode:
    return CuzNode(
        id=nid,
        tenant_id=tenant,
        node_type=NodeType.SERVER if i % 3 == 0 else NodeType.USER,
        name=nid,
        confidence_score=0.5 + (i % 17) / 40,
        freshness_score=0.3 + (i % 11) / 20,
    )


REAL = [_node(f"real-{i}", TENANT, i) for i in range(20)]
SYNTH = [_node(f"synthetic-{i}", "acmecorp-synthetic-bench", i) for i in range(25)]


def _export(_t: str) -> TenantExportResult:
    hetero = build_hetero_data(REAL + SYNTH, [])
    return TenantExportResult(
        hetero=hetero,
        homogeneous=to_homogeneous_for_dominant(hetero.data),
        real_node_count=len(REAL),
        synthetic_node_count=len(SYNTH),
        elapsed_seconds=0.0,
    )


def _deps(**extra):
    return dict(
        count_fn=lambda t: (20, 0),
        export_fn=_export,
        real_node_ids_fn=lambda t: {n.id for n in REAL},
        findings_fn=lambda t: [],
        epochs=3,
        hid_dim=8,
        num_layers=2,
        gpu_index=-1,
        **extra,
    )


@pytest.fixture
def registry(tmp_path):
    return ModelRegistry(LocalObjectStore(tmp_path))


@pytest.fixture
def store():
    return QdrantNodeStore(QdrantClient(":memory:"), TENANT)


def test_retrain_indexes_real_nodes_only_and_serves_the_promoted_version(registry, store):
    out = run_retrain(TENANT, registry, now=T0, vector_store_fn=lambda t: store, **_deps())
    assert out.promoted and out.vector_index == "served" and out.vector_index_error is None
    assert store.active_version_id() == out.version.version_id
    st = store.status()
    assert (st.points_count, st.vector_size) == (20, 8)  # hid_dim, jamais un synthétique
    ids, matrix = registry.load_embeddings(TENANT, out.version.version_id)
    assert set(ids) == {n.id for n in REAL} and matrix.shape == (20, 8)
    assert {n.node_type for n in store.nearest("real-0", 19)} == {"SERVER", "USER"}


def test_next_retrain_switches_the_alias_and_keeps_rollback_possible(registry, store):
    first = run_retrain(TENANT, registry, now=T0, vector_store_fn=lambda t: store, **_deps())
    second = run_retrain(
        TENANT,
        registry,
        now=T0 + timedelta(days=8),
        vector_store_fn=lambda t: store,
        seed=7,
        **_deps(),
    )
    assert second.vector_index == "served"
    assert store.active_version_id() == second.version.version_id
    assert first.version.version_id in store.indexed_versions()  # rollback immédiat possible


def test_non_promoted_version_is_indexed_but_never_served(registry, store):
    first = run_retrain(TENANT, registry, now=T0, vector_store_fn=lambda t: store, **_deps())
    rejected = run_retrain(
        TENANT,
        registry,
        now=T0 + timedelta(days=8),
        vector_store_fn=lambda t: store,
        min_auc_roc=0.99,  # AUC incalculable (aucun finding) -> non promue
        **_deps(),
    )
    assert not rejected.promoted and rejected.vector_index == "indexed_not_served"
    assert (
        store.active_version_id() == first.version.version_id == registry.current_version_id(TENANT)
    )


def test_qdrant_failure_never_blocks_promotion_and_is_reported(registry):
    def broken(_t):
        raise ConnectionError("qdrant: connection refused")

    out = run_retrain(TENANT, registry, now=T0, vector_store_fn=broken, **_deps())
    assert out.promoted and out.vector_index == "failed"
    assert "connection refused" in out.vector_index_error
    assert registry.current_version_id(TENANT) == out.version.version_id
    # les embeddings sont dans le registre : la resynchronisation pourra reconstruire l'index
    assert registry.load_embeddings(TENANT, out.version.version_id) is not None


def test_injected_export_never_touches_the_configured_qdrant(registry, monkeypatch):
    def must_not_be_called(_t):
        raise AssertionError("un test ne doit jamais écrire dans le Qdrant du .env")

    monkeypatch.setattr("packages.ml.vectorstore.sync.vector_store_from_env", must_not_be_called)
    out = run_retrain(TENANT, registry, now=T0, **_deps())
    assert out.promoted and out.vector_index == "disabled"


# ── Celery : réalignement horaire ────────────────────────────────────────────
class _NoLock:
    def __init__(self, _t):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def test_hourly_task_reports_vector_sync_result():
    outcome = RetrainOutcome(tenant_id=TENANT, decision=None)  # type: ignore[arg-type]
    outcome.decision = type("D", (), {"trigger": "none", "detail": "à jour"})()
    calls = []
    res = celery_app.retrain_tenant_impl(
        TENANT,
        lock=_NoLock,
        run=lambda t, force: outcome,
        sync=lambda t: calls.append(t) or {"tenant_id": t, "action": "in_sync"},
    )
    assert calls == [TENANT] and res["vector_sync"] == {"tenant_id": TENANT, "action": "in_sync"}
    assert res["status"] == "up_to_date" and res["vector_index"] == "disabled"


def test_injected_run_without_sync_does_not_sync():
    outcome = RetrainOutcome(tenant_id=TENANT, decision=None)  # type: ignore[arg-type]
    outcome.decision = type("D", (), {"trigger": "none", "detail": "à jour"})()
    res = celery_app.retrain_tenant_impl(TENANT, lock=_NoLock, run=lambda t, force: outcome)
    assert res["vector_sync"] is None


def test_sync_from_env_never_raises(monkeypatch):
    monkeypatch.setattr(
        "packages.ml.vectorstore.sync.vector_store_from_env",
        lambda t: (_ for _ in ()).throw(ConnectionError("down")),
    )
    res = celery_app.sync_vector_index_from_env(TENANT)
    assert res["action"] == "failed" and "down" in res["error"]
    monkeypatch.setattr("packages.ml.vectorstore.sync.vector_store_from_env", lambda t: None)
    assert celery_app.sync_vector_index_from_env(TENANT)["action"] == "disabled"
