"""P3.4 : job de réentraînement de bout en bout -- vrai export PyG, vrai
DOMINANT, vrai registre sur disque ; seul Neo4j est remplacé par des *_fn."""

from datetime import UTC, datetime, timedelta

import pytest
import torch

from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode
from packages.detection.models import Finding
from packages.ml.anomaly.train_dominant import train_dominant
from packages.ml.export.pyg_export import (
    TenantExportResult,
    build_hetero_data,
    to_homogeneous_for_dominant,
)
from packages.ml.retraining.model_registry import ModelRegistry
from packages.ml.retraining.object_store import LocalObjectStore
from packages.ml.retraining.retrain_job import RetrainValidationError, run_retrain

TENANT = "acmecorp"
T0 = datetime(2026, 12, 21, 10, tzinfo=UTC)


def _node(nid: str, tenant: str = TENANT) -> CuzNode:
    return CuzNode(
        id=nid,
        tenant_id=tenant,
        node_type=NodeType.SERVER if nid.endswith(("0", "2", "4")) else NodeType.USER,
        name=nid,
        confidence_score=0.9,
        freshness_score=0.8,
    )


REAL = [_node(f"real-{i}") for i in range(15)]
SYNTH = [_node(f"synthetic-{i}", "acmecorp-synthetic-bench") for i in range(30)]


def _export(_t: str) -> TenantExportResult:
    hetero = build_hetero_data(REAL + SYNTH, [])
    return TenantExportResult(
        hetero=hetero,
        homogeneous=to_homogeneous_for_dominant(hetero.data),
        real_node_count=len(REAL),
        synthetic_node_count=len(SYNTH),
        elapsed_seconds=0.0,
    )


def _deps(counts=(15, 0), findings=None, **extra):
    return dict(
        count_fn=lambda t: counts,
        export_fn=_export,
        real_node_ids_fn=lambda t: {n.id for n in REAL},
        findings_fn=lambda t: findings or [],
        epochs=3,
        hid_dim=8,
        num_layers=2,
        gpu_index=-1,
        **extra,
    )


@pytest.fixture
def registry(tmp_path):
    return ModelRegistry(LocalObjectStore(tmp_path))


def test_first_run_trains_versions_and_promotes(registry):
    out = run_retrain(TENANT, registry, now=T0, **_deps())
    assert out.decision.trigger == "initial" and out.promoted
    assert registry.current_version_id(TENANT) == out.version.version_id
    loaded = registry.load(TENANT)
    assert set(loaded.scores) == {n.id for n in REAL}  # jamais un nœud synthétique
    assert loaded.version.synthetic_node_count == 30
    assert loaded.version.real_node_count == 15


def test_up_to_date_graph_does_not_retrain(registry):
    run_retrain(TENANT, registry, now=T0, **_deps())
    out = run_retrain(TENANT, registry, now=T0 + timedelta(hours=1), **_deps(counts=(15, 0)))
    assert not out.decision.should_retrain and out.version is None
    assert len(registry.list_versions(TENANT)) == 1


def test_v1_to_v2_migration_without_downtime(registry):
    """Critère de sortie : pendant tout l'entraînement de v2, v1 reste servie et
    chargeable ; après, v2 est servie et v1 reste disponible (rollback)."""
    v1 = run_retrain(TENANT, registry, now=T0, **_deps()).version

    observed_during_training = []

    def train_watching_registry(data, **kw):
        loaded = registry.load(TENANT)  # un lecteur pendant l'entraînement
        observed_during_training.append(loaded.version.version_id)
        return train_dominant(data, **kw)

    out = run_retrain(
        TENANT,
        registry,
        now=T0 + timedelta(hours=2),
        train_fn=train_watching_registry,
        **_deps(counts=(20, 0)),  # +33 % -> déclenchement par taille
    )
    assert observed_during_training == [v1.version_id]
    assert out.decision.trigger == "graph_size_change" and out.promoted
    assert out.previous_version_id == v1.version_id
    assert registry.current_version_id(TENANT) == out.version.version_id
    assert [v.version_id for v in registry.list_versions(TENANT)] == [
        out.version.version_id,
        v1.version_id,
    ]


def test_invalid_model_is_never_saved_nor_promoted(registry):
    v1 = run_retrain(TENANT, registry, now=T0, **_deps()).version

    def nan_train(data, **kw):
        r = train_dominant(data, **kw)
        r.anomaly_scores = torch.full_like(r.anomaly_scores, float("nan"))
        return r

    with pytest.raises(RetrainValidationError):
        run_retrain(
            TENANT, registry, now=T0 + timedelta(days=1), force=True, train_fn=nan_train, **_deps()
        )
    assert registry.current_version_id(TENANT) == v1.version_id
    assert len(registry.list_versions(TENANT)) == 1


def test_auc_gate_saves_but_does_not_promote(registry):
    v1 = run_retrain(TENANT, registry, now=T0, **_deps()).version
    out = run_retrain(
        TENANT,
        registry,
        now=T0 + timedelta(days=1),
        force=True,
        min_auc_roc=0.7,
        **_deps(),  # 0 finding -> AUC-ROC incalculable -> rejet
    )
    assert out.version is not None and not out.promoted
    assert "NON promue" in out.rejection_reason
    assert registry.current_version_id(TENANT) == v1.version_id
    assert len(registry.list_versions(TENANT)) == 2


def test_auc_recorded_when_enough_positives(registry):
    findings = [
        Finding(
            tenant_id=TENANT,
            rule_id="TEST",
            severity="HIGH",
            title="t",
            description="t",
            affected_nodes=[f"real-{i}" for i in range(10)],
            affected_node_names=[],
            remediation_hint="",
        )
    ]
    v = run_retrain(TENANT, registry, now=T0, **_deps(findings=findings)).version
    assert v.auc_roc is not None and v.auc_num_positive == 10
    assert v.auc_min_severity == "HIGH" and v.evaluation_error is None


def test_evaluation_failure_is_recorded_not_swallowed(registry):
    def broken(_t):
        raise ConnectionError("neo4j down")

    deps = _deps()
    deps["findings_fn"] = broken
    out = run_retrain(TENANT, registry, now=T0, **deps)
    assert out.promoted  # l'évaluation est informative (min_auc_roc non fixé)
    assert "neo4j down" in out.version.evaluation_error


def test_session_required_without_injected_functions(registry):
    with pytest.raises(ValueError):
        run_retrain(TENANT, registry)


def test_retrain_persists_latent_neighbors_for_detection(registry):
    """P3.5 : chaque version porte ses voisins latents, lisibles sans torch."""
    run_retrain(TENANT, registry, now=T0, **_deps())
    artifacts = registry.load_detection_artifacts(TENANT)
    real = {n.id for n in REAL}
    assert set(artifacts.neighbors) == real
    for node_id, near in artifacts.neighbors.items():
        assert len(near) == 5
        assert all(n["id"] in real and n["id"] != node_id for n in near)
