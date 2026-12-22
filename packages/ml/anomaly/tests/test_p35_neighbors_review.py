"""P3.5 : voisins latents (torch), exclusion des findings GNN de la vérité terrain,
échantillon de revue humaine, et persistance des voisins par le job P3.4."""

import csv

import torch

from packages.detection.models import Finding
from packages.ml.anomaly.evaluate import node_ids_with_known_findings
from packages.ml.anomaly.latent_neighbors import latent_nearest_neighbors
from packages.ml.anomaly.review_sample import (
    SAMPLE_SIZE,
    sample_findings,
    score_review_csv,
    write_review_csv,
)


def _finding(rule_id: str, node: str, severity: str = "HIGH") -> Finding:
    return Finding(
        tenant_id="acmecorp",
        rule_id=rule_id,
        severity=severity,
        title="t",
        description="d",
        affected_nodes=[node],
        affected_node_names=[f"name-{node}"],
        remediation_hint="h",
        metadata={
            "anomaly_zscore": 4.1,
            "degree": 3,
            "nearest_neighbors": [{"name": "x", "similarity": 0.8}],
        },
    )


def test_neighbors_are_nearest_by_cosine_never_self_and_real_only():
    emb = torch.tensor([[1.0, 0.0], [0.9, 0.1], [0.0, 1.0], [0.1, 0.9], [1.0, 0.01]])
    ids = ["a", "b", "c", "d", "synthetic-1"]
    out = latent_nearest_neighbors(emb, ids, keep={"a", "b", "c", "d"}, k=2, chunk=2)
    assert set(out) == {"a", "b", "c", "d"}  # jamais de requête synthétique
    assert [n["id"] for n in out["a"]] == ["b", "d"]
    assert [n["id"] for n in out["c"]] == ["d", "b"]
    assert all(n["id"] != q for q, ns in out.items() for n in ns)
    assert all(n["id"] != "synthetic-1" for ns in out.values() for n in ns)


def test_neighbors_k_capped_by_population():
    out = latent_nearest_neighbors(torch.rand(3, 4), ["a", "b", "c"], {"a", "b", "c"}, k=5)
    assert all(len(v) == 2 for v in out.values())
    assert latent_nearest_neighbors(torch.rand(1, 4), ["a"], {"a"}) == {"a": []}


def test_gnn_findings_never_count_as_ground_truth():
    findings = [_finding("NET-001", "n1"), _finding("ANOMALY-GNN-SERVER", "n2")]
    assert node_ids_with_known_findings(findings) == {"n1"}


def test_review_sample_is_reproducible_and_gnn_only():
    findings = [_finding("ANOMALY-GNN-SERVER", f"n{i}") for i in range(50)]
    findings.append(_finding("NET-001", "other"))
    s1 = sample_findings(findings, seed=3)
    assert len(s1) == SAMPLE_SIZE
    assert [f.affected_nodes for f in s1] == [
        f.affected_nodes for f in sample_findings(findings, seed=3)
    ]
    assert all(f.rule_id.startswith("ANOMALY-GNN-") for f in s1)


def _fill(path, verdicts):
    rows = list(csv.DictReader(path.open(encoding="utf-8")))
    for row, v in zip(rows, verdicts, strict=False):
        row["verdict"] = v
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)


def test_review_csv_roundtrip_and_criterion(tmp_path):
    path = tmp_path / "review.csv"
    write_review_csv([_finding("ANOMALY-GNN-USER", f"n{i}") for i in range(30)], path)
    _fill(path, ["TP"] * 25 + ["FP"] * 5)  # 16.7 % < 20 %
    r = score_review_csv(path)
    assert (r.true_positives, r.false_positives) == (25, 5) and r.meets_criterion

    _fill(path, ["TP"] * 24 + ["fp"] * 6)  # 20 % : PAS strictement sous le seuil
    assert not score_review_csv(path).meets_criterion


def test_review_under_30_rated_never_meets_criterion(tmp_path):
    path = tmp_path / "review.csv"
    write_review_csv([_finding("ANOMALY-GNN-USER", f"n{i}") for i in range(10)], path)
    _fill(path, ["TP"] * 10)
    r = score_review_csv(path)
    assert r.false_positive_rate == 0.0 and not r.meets_criterion
