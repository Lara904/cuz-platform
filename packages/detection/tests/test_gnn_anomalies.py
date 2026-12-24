"""P3.5 : conversion scores GNN -> findings, et intégration au runner (sans torch)."""

import math
import random
import subprocess
import sys
from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import pytest

from packages.detection import runner as runner_module
from packages.detection.gnn_anomalies import (
    MIN_PEER_GROUP,
    MIN_POPULATION,
    GraphNodeInfo,
    degree_adjusted_zscores,
    scores_to_findings,
    severity_for,
)
from packages.detection.runner import DetectionRunner
from packages.detection.tier_classifier import Tier, can_automate, classify
from packages.ml.retraining.model_registry import ModelRegistry, ModelVersion
from packages.ml.retraining.object_store import LocalObjectStore

TENANT = "acmecorp"


def _population(n: int = 200, seed: int = 0):
    """Graphe « sain » : score brut proportionnel au degré (comme DOMINANT, corrélation ~0.9),
    bruit multiplicatif BORNÉ. Bruit borné et non gaussien : sur de vrais scores DOMINANT
    (graphes synthétiques de 50 à 6361 nœuds), les résidus ont des queues plus légères qu'une
    gaussienne (0 nœud au-delà de z=2.5 sur graphe sain) ; avec un bruit gaussien, ~0,6 %
    des nœuds dépasseraient 2.5 par simple hasard (cf. DEC-047)."""
    rng = random.Random(seed)
    nodes, scores = {}, {}
    for i in range(n):
        deg = 400 if i < 3 else rng.randint(1, 20)  # 3 hubs
        nid = f"n{i}"
        nodes[nid] = GraphNodeInfo(nid, f"name-{nid}", "SERVER" if i % 2 else "USER", deg)
        scores[nid] = 0.05 * (1 + deg) * math.exp(rng.uniform(-0.2, 0.2))
    return nodes, scores


@pytest.mark.parametrize(
    "z,expected", [(3.6, "HIGH"), (3.5, "MEDIUM"), (2.6, "MEDIUM"), (2.5, None), (0.0, None)]
)
def test_thresholds_are_strict(z, expected):
    assert severity_for(z) == expected


def test_healthy_graph_produces_no_finding_even_with_hubs():
    """Le piège du min-max : les hubs ont le score brut le plus élevé SANS être anormaux."""
    nodes, scores = _population()
    assert max(scores, key=scores.get) in {"n0", "n1", "n2"}  # un hub domine en brut
    assert scores_to_findings(TENANT, scores, nodes, model_version_id="v").findings == []


def test_low_degree_node_reconstructed_badly_is_flagged_not_the_hubs():
    nodes, scores = _population()
    scores["n50"] = scores["n50"] * 8  # anomalie : nœud ordinaire, très mal reconstruit
    result = scores_to_findings(TENANT, scores, nodes, model_version_id="20261222T100000Z")
    assert [f.affected_nodes[0] for f in result.findings] == ["n50"]
    f = result.findings[0]
    assert f.severity == "HIGH" and f.rule_id == f"ANOMALY-GNN-{nodes['n50'].node_type}"
    assert f.metadata["anomaly_zscore"] > 3.5 and f.metadata["degree"] == nodes["n50"].degree
    assert f.metadata["model_version_id"] == "20261222T100000Z"
    assert "antérieure à P3.5" in f.metadata["nearest_neighbors_source"]


@pytest.mark.parametrize("n", [50, 500, 5000])
def test_behaviour_is_independent_of_graph_size(n):
    nodes, scores = _population(n, seed=n)
    assert scores_to_findings(TENANT, scores, nodes, model_version_id="v").findings == []
    scores["n10"] *= 8
    found = scores_to_findings(TENANT, scores, nodes, model_version_id="v").findings
    assert [f.affected_nodes[0] for f in found] == ["n10"]


def test_too_small_population_is_reported_not_silent():
    nodes, scores = _population(MIN_POPULATION - 1)
    r = scores_to_findings(TENANT, scores, nodes, model_version_id="v")
    assert r.findings == [] and "population trop petite" in r.notices[0]


def test_cap_keeps_most_atypical_and_reports_total():
    nodes, scores = _population(300)
    for i, k in enumerate(range(100, 110)):
        scores[f"n{k}"] *= 2 ** (3 + i)  # 10 anomalies, intensité nettement croissante
    r = scores_to_findings(TENANT, scores, nodes, model_version_id="v", limit=3)
    assert [f.affected_nodes[0] for f in r.findings] == ["n109", "n108", "n107"]
    assert r.notices == ["GNN : 10 anomalies, seules les 3 plus atypiques sont affichées"]


def test_degenerate_inputs():
    assert degree_adjusted_zscores({}, {}) == {}
    assert degree_adjusted_zscores({"a": 1.0, "b": 1.0}, {"a": 1, "b": 1}) == {}
    assert degree_adjusted_zscores({"a": float("nan"), "b": 0.0}, {}) == {}


def test_neighbors_keep_only_nodes_present_in_graph():
    nodes, scores = _population()
    scores["n50"] *= 8
    neighbors = {"n50": [{"id": "n7", "similarity": 0.97}, {"id": "gone", "similarity": 0.9}]}
    [f] = scores_to_findings(
        TENANT, scores, nodes, neighbors=neighbors, model_version_id="v"
    ).findings
    assert f.metadata["nearest_neighbors"] == [
        {"id": "n7", "name": "name-n7", "node_type": nodes["n7"].node_type, "similarity": 0.97}
    ]


def test_nodes_absent_from_graph_never_produce_findings():
    nodes, scores = _population()
    scores["synthetic-1"] = 1e6
    found = scores_to_findings(TENANT, scores, nodes, model_version_id="v").findings
    assert "synthetic-1" not in {f.affected_nodes[0] for f in found}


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
            rows = [r for r in self.nodes if r["id"] in kw["ids"]]  # degré inclus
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
    # jamais le Qdrant du .env local
    monkeypatch.setattr(runner_module, "_gnn_vector_store", lambda t: None)
    runner = DetectionRunner()
    monkeypatch.setattr(runner, "run_opa", lambda t: [])
    return runner


NODES, SCORES = _population()
SCORES["n50"] *= 8
GRAPH = [
    {"id": k, "name": v.name, "node_type": v.node_type, "degree": v.degree}
    for k, v in NODES.items()
]


def _registry_with_version(tmp_path) -> ModelRegistry:
    registry = ModelRegistry(LocalObjectStore(tmp_path))
    version = ModelVersion(
        tenant_id=TENANT,
        version_id="20261222T100000Z",
        created_at=datetime(2026, 12, 22, tzinfo=UTC),
        trigger="manual",
        real_node_count=len(SCORES),
        real_edge_count=0,
        synthetic_node_count=0,
        in_dim=28,
        hid_dim=64,
        num_layers=4,
        epochs=1,
        final_loss=1.0,
    )
    registry.save_version(version, {}, SCORES, {"n50": [{"id": "n7", "similarity": 0.97}]})
    registry.promote(TENANT, version.version_id)
    return registry


def test_runner_reads_served_version_and_fills_confidence(monkeypatch, tmp_path):
    runner = _runner(monkeypatch, _registry_with_version(tmp_path), GRAPH)
    findings, errors = runner.run_all_with_status(TENANT)
    assert errors == []
    gnn = {f.affected_nodes[0]: f for f in findings if f.rule_id.startswith("ANOMALY-GNN-")}
    assert set(gnn) == {"n50"}
    assert gnn["n50"].confidence_score == 0.9  # _fill_confidence appliqué aux findings GNN
    assert gnn["n50"].metadata["nearest_neighbors"][0]["name"] == "name-n7"
    assert gnn["n50"].metadata["degree"] == NODES["n50"].degree  # degré lu depuis Neo4j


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


def _with_shifted_type(n_type: int, shift: float = 4.0):
    """Population saine + un type entier (STORAGE) au score décalé, sans anomalie."""
    nodes, scores = _population(300)
    rng = random.Random(1)
    for i in range(n_type):
        nid = f"bucket-{i}"
        nodes[nid] = GraphNodeInfo(nid, nid, "STORAGE", 1)
        scores[nid] = 0.05 * 2 * shift * math.exp(rng.uniform(-0.2, 0.2))
    return nodes, scores


def test_type_with_enough_peers_is_compared_to_its_peers_not_flagged_as_a_block():
    """Mesuré sur mini-AcmeCorp : sans comparaison par type, un type entier décalé
    ressortait en bloc. Avec >= MIN_PEER_GROUP nœuds, seul l'écart aux pairs compte."""
    nodes, scores = _with_shifted_type(MIN_PEER_GROUP + 10)
    found = scores_to_findings(TENANT, scores, nodes, model_version_id="v").findings
    assert not any(f.affected_nodes[0].startswith("bucket-") for f in found)

    scores["bucket-3"] *= 8  # celui-là s'écarte de SES pairs
    found = scores_to_findings(TENANT, scores, nodes, model_version_id="v").findings
    assert [f.affected_nodes[0] for f in found] == ["bucket-3"]


def test_small_shifted_type_no_longer_comes_out_as_a_block():
    """Ancienne limite de DEC-047 (petit type décalé -> ressort en bloc), corrigée par le
    recentrage des petits types dont le membre typique est lui-même atypique."""
    nodes, scores = _with_shifted_type(10)
    found = scores_to_findings(TENANT, scores, nodes, model_version_id="v").findings
    assert not {f.affected_nodes[0] for f in found} & {f"bucket-{i}" for i in range(10)}


# --- Petits types décalés en bloc (ex. 3 processus métier déclarés à la main) ---


def test_small_type_shifted_as_a_block_produces_no_finding():
    """Cas réel AcmeCorp (22/12) : les 3 BUSINESS_PROCESS ressortaient tous, en bloc."""
    nodes, scores = _population()
    for i, name in enumerate(("Paiement client", "Onboarding fournisseur", "Facturation")):
        nid = f"bp{i}"
        nodes[nid] = GraphNodeInfo(nid, name, "BUSINESS_PROCESS", 1)
        scores[nid] = 40.0 * (1 + 0.01 * i)  # tous très mal reconstruits, comme le type
    res = scores_to_findings(TENANT, scores, nodes, model_version_id="v")
    assert not [f for f in res.findings if f.rule_id == "ANOMALY-GNN-BUSINESS_PROCESS"]
    assert res.notices == []  # information journalisée, pas une erreur de détection


def test_node_standing_out_inside_a_shifted_small_type_is_kept():
    nodes, scores = _population()
    for i in range(5):
        nid = f"sg{i}"
        nodes[nid] = GraphNodeInfo(nid, nid, "NETWORK", 1)
        scores[nid] = 40.0 * (1 + 0.01 * i)
    nodes["sg-open"] = GraphNodeInfo("sg-open", "ssh_open_world", "NETWORK", 1)
    scores["sg-open"] = 40.0 * 30  # sort aussi de son propre type
    res = scores_to_findings(TENANT, scores, nodes, model_version_id="v")
    flagged = {f.affected_nodes[0] for f in res.findings}
    assert "sg-open" in flagged
    assert not flagged & {f"sg{i}" for i in range(5)}


def test_single_node_type_is_never_recentred():
    """Un nœud seul dans son type n'a pas de pair : il reste comparé au tenant (aucune
    vraie anomalie isolée perdue, contrairement à une règle « la moitié du type »)."""
    nodes, scores = _population()
    nodes["solo"] = GraphNodeInfo("solo", "solo", "CERTIFICATE", 1)
    scores["solo"] = 40.0
    res = scores_to_findings(TENANT, scores, nodes, model_version_id="v")
    assert "solo" in {f.affected_nodes[0] for f in res.findings}


def test_recentring_leaves_large_types_and_unshifted_small_types_untouched():
    from packages.detection.gnn_anomalies import recenter_shifted_small_types

    z = {f"a{i}": 0.1 * i for i in range(40)} | {"s0": 0.0, "s1": 3.0, "s2": 0.2}
    groups = {k: ("BIG" if k.startswith("a") else "SMALL") for k in z}
    z["a39"] = 9.0
    out, shifted = recenter_shifted_small_types(z, groups)
    assert shifted == []
    assert out == z  # médiane du petit type (0.2) sous le seuil : rien ne change
