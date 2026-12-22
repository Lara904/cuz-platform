"""P3.5 : échantillon d'anomalies GNN à faire valider par l'équipe cyber, puis
calcul du taux de faux positifs (critère du plan : < 20 % sur 30 anomalies).

    # 1. Exporter un échantillon (aléatoire, graine fixe -> reproductible)
    python -m packages.ml.anomaly.review_sample export --tenant acmecorp --out review.csv
    # 2. Remplir la colonne `verdict` : TP (vraie anomalie) ou FP (faux positif)
    # 3. Calculer le taux
    python -m packages.ml.anomaly.review_sample score review.csv

Le verdict est humain par construction : cet outil ne fait que préparer
l'échantillon et compter. Un échantillon de moins de 30 lignes notées est
rapporté tel quel, jamais présenté comme satisfaisant le critère.
"""

from __future__ import annotations

import argparse
import csv
import random
from dataclasses import dataclass
from pathlib import Path

from packages.detection.models import Finding

SAMPLE_SIZE = 30
MAX_FALSE_POSITIVE_RATE = 0.20
FIELDS = [
    "finding_rule_id",
    "severity",
    "anomaly_zscore",
    "degree",
    "node_id",
    "node_name",
    "nearest_neighbors",
    "model_version_id",
    "verdict",
    "commentaire",
]


def sample_findings(findings: list[Finding], n: int = SAMPLE_SIZE, seed: int = 0) -> list[Finding]:
    gnn = sorted(
        (f for f in findings if f.rule_id.startswith("ANOMALY-GNN-")),
        key=lambda f: f.affected_nodes[0],
    )
    if len(gnn) <= n:
        return gnn
    return random.Random(seed).sample(gnn, n)


def write_review_csv(findings: list[Finding], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDS)
        writer.writeheader()
        for finding in findings:
            meta = finding.metadata
            writer.writerow(
                {
                    "finding_rule_id": finding.rule_id,
                    "severity": finding.severity,
                    "anomaly_zscore": meta.get("anomaly_zscore"),
                    "degree": meta.get("degree"),
                    "node_id": finding.affected_nodes[0],
                    "node_name": finding.affected_node_names[0],
                    "nearest_neighbors": " | ".join(
                        f"{n['name']} ({n['similarity']})"
                        for n in meta.get("nearest_neighbors", [])
                    ),
                    "model_version_id": meta.get("model_version_id"),
                    "verdict": "",
                    "commentaire": "",
                }
            )


@dataclass(frozen=True)
class ReviewResult:
    true_positives: int
    false_positives: int
    unrated: int

    @property
    def rated(self) -> int:
        return self.true_positives + self.false_positives

    @property
    def false_positive_rate(self) -> float | None:
        return self.false_positives / self.rated if self.rated else None

    @property
    def meets_criterion(self) -> bool:
        rate = self.false_positive_rate
        return self.rated >= SAMPLE_SIZE and rate is not None and rate < MAX_FALSE_POSITIVE_RATE


def score_review_csv(path: Path) -> ReviewResult:
    tp = fp = unrated = 0
    with path.open(newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            verdict = (row.get("verdict") or "").strip().upper()
            if verdict in ("TP", "VP"):
                tp += 1
            elif verdict == "FP":
                fp += 1
            else:
                unrated += 1
    return ReviewResult(tp, fp, unrated)


def main() -> None:
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_export = sub.add_parser("export")
    p_export.add_argument("--tenant", required=True)
    p_export.add_argument("--out", type=Path, default=Path("gnn_review.csv"))
    p_export.add_argument("--n", type=int, default=SAMPLE_SIZE)
    p_export.add_argument("--seed", type=int, default=0)
    p_score = sub.add_parser("score")
    p_score.add_argument("csv", type=Path)
    args = parser.parse_args()
    import logging

    logging.getLogger("httpx").setLevel(logging.WARNING)

    if args.cmd == "export":
        from packages.detection.runner import DetectionRunner

        findings = DetectionRunner().run_gnn_anomalies(args.tenant)
        sample = sample_findings(findings, args.n, args.seed)
        write_review_csv(sample, args.out)
        print(f"{len(findings)} anomalie(s) GNN au total, {len(sample)} exportée(s) -> {args.out}")
        if len(sample) < args.n:
            print(
                f"ATTENTION : moins de {args.n} anomalies disponibles, critère non évaluable tel quel"
            )
    else:
        r = score_review_csv(args.csv)
        rate = r.false_positive_rate
        print(
            f"notées : {r.rated} (TP={r.true_positives}, FP={r.false_positives}), non notées : {r.unrated}"
        )
        print(f"taux de faux positifs : {rate:.1%}" if rate is not None else "aucune ligne notée")
        if r.rated < SAMPLE_SIZE:
            print(f"critère NON évaluable : {r.rated} < {SAMPLE_SIZE} anomalies notées")
        else:
            print("critère < 20 % : " + ("ATTEINT" if r.meets_criterion else "NON atteint"))


if __name__ == "__main__":
    main()
