"""Benchmark P3.5 (DEC-047) : normalisations des scores DOMINANT selon la taille du SI.

Graphe synthétique (P3.1), anomalies injectées (fraction, échelle), sous-populations
« réelles » de 50 / 100 / 361 / N nœuds. Compare min-max (plan), z robuste, z corrigé
du degré, top-5 %, et la normalisation de production (prod_C).

    PYTHONPATH=. python scripts/bench/gnn_thresholds.py N FRACTION SCALE SEED
    ex. : 6361 0 0 11 (graphe sain)   6361 0.01 3 11 (1 % d'anomalies nettes)
"""

import random
import sys
import time

import numpy as np
import torch

from packages.ml.anomaly.synthetic_anomalies import inject_feature_anomalies
from packages.ml.anomaly.train_dominant import train_dominant
from packages.ml.export.pyg_export import build_hetero_data, to_homogeneous_for_dominant
from packages.ml.synthetic.generate_synthetic_graph import generate_synthetic_graph


def strategies(s, deg):
    global TYPES_SUB
    s = np.asarray(s)
    out = {}
    mm = (s - s.min()) / (s.max() - s.min())
    out["minmax"] = (mm > 0.85, mm > 0.70)
    ls = np.log(s)
    med = np.median(ls)
    mad = np.median(np.abs(ls - med)) * 1.4826
    z = (ls - med) / mad
    out["robust_z"] = (z > 3.5, z > 2.5)
    r = s.argsort().argsort() / (len(s) - 1)
    # résidu : log score corrigé du log degré (régression robuste simple), puis z robuste
    x = np.log1p(deg)
    a_mat = np.vstack([x, np.ones_like(x)]).T
    coef, *_ = np.linalg.lstsq(a_mat, ls, rcond=None)
    res = ls - a_mat @ coef
    rm = np.median(res)
    rmad = np.median(np.abs(res - rm)) * 1.4826
    zr = (res - rm) / rmad
    out["deg_z"] = (zr > 3.5, zr > 2.5)
    from packages.detection.gnn_anomalies import degree_adjusted_zscores

    ids_ = [str(i) for i in range(len(s))]
    zp = degree_adjusted_zscores(
        dict(zip(ids_, s.tolist(), strict=True)),
        dict(zip(ids_, deg.tolist(), strict=True)),
        dict(zip(ids_, TYPES_SUB, strict=True)),
    )
    zz = np.array([zp[i] for i in ids_])
    out["prod_C"] = (zz > 3.5, zz > 2.5)
    out["rank5%"] = (r > 0.99, r > 0.95)
    return out


N = int(sys.argv[1])
frac = float(sys.argv[2])
scale = float(sys.argv[3])
g = generate_synthetic_graph(N, seed=int(sys.argv[4]))
types_all = [n.node_type.value for n in g.nodes]
data = to_homogeneous_for_dominant(build_hetero_data(g.nodes, g.edges).data)
mask = torch.zeros(N, dtype=torch.bool)
if frac > 0:
    data, mask = inject_feature_anomalies(data, fraction=frac, scale=scale, seed=1)
t = time.time()
r = train_dominant(data, epochs=100, gpu_index=-1, seed=int(sys.argv[4]))
sc = r.anomaly_scores.numpy()
m = mask.numpy()
deg_all = np.bincount(data.edge_index[0].numpy(), minlength=N) + np.bincount(
    data.edge_index[1].numpy(), minlength=N
)
print(
    "corr(log score, log deg) =", round(float(np.corrcoef(np.log(sc), np.log1p(deg_all))[0, 1]), 2)
)
for n_real in (50, 100, 361, N):
    idx = (
        np.array(sorted(random.Random(0).sample(range(N), n_real))) if n_real < N else np.arange(N)
    )
    # garantir quelques anomalies dans le petit échantillon
    s, mm = sc[idx], m[idx]
    globals()["TYPES_SUB"] = [types_all[i] for i in idx]
    for name, (hi, me) in strategies(s, deg_all[idx]).items():
        flagged = me
        tp = int((flagged & mm).sum())
        print(
            f"N={N} real={n_real:5d} anomalies={int(mm.sum()):3d} {name:9s} HIGH={int(hi.sum()):4d} flagged={int(flagged.sum()):4d} "
            f"precision={tp / max(flagged.sum(), 1):.2f} recall={tp / max(mm.sum(), 1):.2f}"
        )
print(f"train {time.time() - t:.0f}s", file=sys.stderr)
