"""P3.5 : conversion scores GNN -> findings, et intégration au runner (sans torch)."""

import subprocess
import sys
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest

from packages.detection import runner as runner_module
from packages.detection.gnn_anomalies import (
    GraphNodeInfo,
    normalize_scores,
    scores_to_findings,
    severity_for,
)
from packages.detection.runner import DetectionRunner
from packages.detection.tier_classifier import Tier, can_automate, classify
from packages.ml.retraining.model_registry import ModelRegistry, ModelVersion
from packages.ml.retraining.object_store import LocalObjectStore

TENANT = "acmecorp"


def _nodes(*specs: tuple[str, str]) -> dict[str, GraphNodeInfo]:
    return {nid: GraphNodeInfo(id=nid, name=f"name-{nid}", node_type=t) for nid, t in specs}


# Scores bruts -> normalisés : a=1.0, b=0.9, c=0.8, d=0.5, e=0.0
SCORES = {"a": 10.0, "b": 9.0, "c": 8.0, "d": 5.0, "e": 0.0}
NODES = _nodes(("a", "SERVER"), ("b", "USER"), ("c", "SERVER"), ("d", "USER"), ("e", "SERVER"))


@pytest.mark.parametrize(
    "value,expected",
    [(0.86, "HIGH"), (0.85, "MEDIUM"), (0.71, "MEDIUM"), (0.70, None), (0.1, None)],
)
def test_plan_thresholds_are_strict(value, expected):
    assert severity_for(value) == expected


def test_normalization_min_max_and_degenerate_cases():
    assert normalize_scores({"a": 2.0, "b": 4.0}) == {"a": 0.0, "b": 1.0}
    assert normalize_scores({"a": 3.0, "b": 3.0}) == {"a": 0.0, "b": 0.0}
    assert normalize_scores({"a": float("nan"), "b": 1.0}) == {"b": 0.0}
    assert normalize_scores({}) == {}


def test_findings_severity_rule_id_and_metadata():
    findings = scores_to_findings(TENANT, SCORES, NODES, model_version_id="20261222T100000Z")
    by_node = {f.affected_nodes[0]: f for f in findings}
    assert set(by_node) == {"a", "b", "c"}  # d (0.5) et e (0.0) sous le seuil MEDIUM
    assert by_node["a"].severity == "HIGH" and by_node["a"].rule_id == "ANOMALY-GNN-SERVER"
    assert by_node["b"].severity == "HIGH" and by_node["b"].rule_id == "ANOMALY-GNN-USER"
    assert by_node["c"].severity == "MEDIUM"
    meta = by_node["a"].metadata
    assert meta["anomaly_score"] == 1.0 and meta["anomaly_score_raw"] == 10.0
    assert meta["model_version_id"] == "20261222T100000Z"
    assert meta["nearest_neighbors"] == []
    assert "antérieure à P3.5" in meta["nearest_neighbors_source"]


def test_nearest_neighbors_enrichment_keeps_only_nodes_present_in_graph():
    neighbors = {
        "a": [
            {"id": "d", "similarity": 0.97},
            {"id": "gone", "similarity": 0.95},  # supprimé du graphe depuis l'entraînement
            {"id": "e", "similarity": 0.90},
        ]
    }
    [a] = [
        f
        for f in scores_to_findings(
            TENANT, SCORES, NODES, neighbors=neighbors, model_version_id="v"
        )
        if f.affected_nodes == ["a"]
    ]
    assert a.metadata["nearest_neighbors"] == [
        {"id": "d", "name": "name-d", "node_type": "USER", "similarity": 0.97},
        {"id": "e", "name": "name-e", "node_type": "SERVER", "similarity": 0.90},
    ]


def test_nodes_absent_from_graph_never_produce_findings():
    # 'synthetic-1' a le score max mais n'existe pas dans Neo4j : aucun finding
    scores = {**SCORES, "synthetic-1": 100.0}
    findings = scores_to_findings(TENANT, scores, NODES, model_version_id="v")
    assert "synthetic-1" not in {f.affected_nodes[0] for f in findings}


def test_gnn_findings_are_tier_4_never_automated():
    assert classify("ANOMALY-GNN-SERVER") == Tier.TIER_4
    assert not can_automate("ANOMALY-GNN-USER")


def test_detection_package_does_not_import_torch():
    code = (
        "import sys; import packages.detection.runner, packages.detection.gnn_anomalies; "
        "sys.exit(1 if 'torch' in sys.modules else 0)"
    )
    assert subprocess.run([sys.executable, "-c", code], check=False).returncode == 0


# ── intégration runner ───────────────────────────────────────────────────────


class _Session:
    def __init__(self, nodes: list[dict[str, Any]]):
        self.nodes = nodes

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def run(self, query: str, **kw: Any) -> Any:
        if "n.node_type AS node_type" in query and "ids" in kw:
            rows = [r for r in self.nodes if r["id"] in kw["ids"]]
        elif "confidence_score" in query:
            rows = [{"id": r["id"], "c": 0.9} for r in self.nodes]
        else:
            rows = []
        return SimpleNamespace(data=lambda: rows)


def _runner(monkeypatch, registry, graph_nodes) -> DetectionRunner:
    monkeypatch.setattr(
        runner_module.Neo4jClient,
        "get_driver",
        lambda: SimpleNamespace(session=lambda: _Session(graph_nodes)),
    )
    monkeypatch.setattr(runner_module, "ALL_RULE_MODULES", [])
    monkeypatch.setattr(runner_module, "_gnn_registry", lambda: registry)
    runner = DetectionRunner()
    monkeypatch.setattr(runner, "run_opa", lambda t: [])
    return runner


def _registry_with_version(tmp_path) -> ModelRegistry:
    registry = ModelRegistry(LocalObjectStore(tmp_path))
    version = ModelVersion(
        tenant_id=TENANT,
        version_id="20261222T100000Z",
        created_at=datetime(2026, 12, 22, tzinfo=UTC),
        trigger="manual",
        real_node_count=5,
        real_edge_count=0,
        synthetic_node_count=0,
        in_dim=28,
        hid_dim=64,
        num_layers=4,
        epochs=1,
        final_loss=1.0,
    )
    registry.save_version(version, {}, SCORES, {"a": [{"id": "d", "similarity": 0.97}]})
    registry.promote(TENANT, version.version_id)
    return registry


GRAPH = [{"id": k, "name": f"name-{k}", "node_type": v.node_type} for k, v in NODES.items()]


def test_runner_reads_served_version_and_fills_confidence(monkeypatch, tmp_path):
    runner = _runner(monkeypatch, _registry_with_version(tmp_path), GRAPH)
    findings, errors = runner.run_all_with_status(TENANT)
    assert errors == []
    gnn = {f.affected_nodes[0]: f for f in findings if f.rule_id.startswith("ANOMALY-GNN-")}
    assert set(gnn) == {"a", "b", "c"}
    assert gnn["a"].confidence_score == 0.9  # _fill_confidence appliqué aux findings GNN
    assert gnn["a"].metadata["nearest_neighbors"][0]["name"] == "name-d"


def test_runner_without_served_version_produces_nothing(monkeypatch, tmp_path):
    runner = _runner(monkeypatch, ModelRegistry(LocalObjectStore(tmp_path)), GRAPH)
    findings, errors = runner.run_all_with_status(TENANT)
    assert findings == [] and errors == []


def test_runner_disabled_when_model_store_not_configured(monkeypatch):
    monkeypatch.delenv("CUZ_MODEL_STORE", raising=False)
    assert runner_module._gnn_registry() is None


def test_unreachable_model_store_is_reported_not_silent(monkeypatch):
    class Broken:
        def load_detection_artifacts(self, tenant_id):
            raise ConnectionError("cuz-model-store: connection refused")

    runner = _runner(monkeypatch, Broken(), GRAPH)
    findings, errors = runner.run_all_with_status(TENANT)
    assert errors == ["GNN : modèle ou stockage des modèles indisponible"]
    assert "refused" not in errors[0]  # aucune donnée interne dans l'erreur exposée à l'API
