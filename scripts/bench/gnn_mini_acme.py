"""Benchmark P3.5 (DEC-047) : le GNN retrouve-t-il les scénarios plantés d'AcmeCorp ?

Mini-AcmeCorp en mémoire (92 nœuds) : 40 pods + legacy-job privilégié, 30 utilisateurs
dont diana.dev et svc-pipeline sans MFA, 10 buckets dont acmecorp-public, et un témoin
sain au nom inhabituel (legacy-cron) qui ne doit jamais sortir, et 3 processus
métier manuels (petit type décalé en bloc) qui ne doivent pas sortir non plus. Vrai encodeur
sentence-transformers (téléchargement Hugging Face au premier lancement).

    PYTHONPATH=. python scripts/bench/gnn_mini_acme.py SEED
"""

import random
import sys
from collections import Counter

from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.node import CuzNode
from packages.detection.gnn_anomalies import GraphNodeInfo, scores_to_findings
from packages.ml.anomaly.train_dominant import train_dominant
from packages.ml.anomaly.train_on_tenant import reconstruct_node_id_order
from packages.ml.export.pyg_export import build_hetero_data, to_homogeneous_for_dominant
from packages.ml.features import node_features as nf
from packages.ml.features.real_features import attach_embeddings

seed = int(sys.argv[1]) if len(sys.argv) > 1 else 0
rng = random.Random(seed)
T = "acme-exp"
nodes, edges = [], []


def node(nid, t, src, **a):
    n = CuzNode(
        id=nid,
        tenant_id=T,
        node_type=t,
        name=nid,
        confidence_score=0.9,
        freshness_score=0.9,
        sources=[src],
        attributes=a,
    )
    nodes.append(n)
    return n


def edge(a, b, t):
    edges.append(
        CuzEdge(
            tenant_id=T,
            edge_type=t,
            source_id=a.id,
            target_id=b.id,
            confidence_score=0.9,
            freshness_score=0.9,
        )
    )


servers = [node(f"k3d-acmecorp-agent-{i}", NodeType.SERVER, "kubernetes") for i in range(3)]
apps = ["frontend", "backend", "worker", "api", "cron", "metrics", "auth", "billing"]
pods = []
for i in range(40):
    p = node(
        f"{apps[i % 8]}-{rng.randrange(16**5):05x}",
        NodeType.CONTAINER,
        "kubernetes",
        privileged=False,
        run_as_root=False,
        owner=f"team-{apps[i % 8]}",
    )
    pods.append(p)
    edge(p, rng.choice(servers), EdgeType.RUNS_ON)
legacy = node(
    "legacy-job",
    NodeType.CONTAINER,
    "kubernetes",
    privileged=True,
    run_as_root=True,
    owner="team-ops",
)
edge(legacy, servers[0], EdgeType.RUNS_ON)
control = node(
    "legacy-cron",
    NodeType.CONTAINER,
    "kubernetes",
    privileged=False,
    run_as_root=False,
    owner="team-ops",
)  # nom inhabituel, mais sain
edge(control, servers[1], EdgeType.RUNS_ON)

roles = [
    node(f"role-{r}", NodeType.ROLE, "entra_id", is_admin=(r == "admin"))
    for r in ("reader", "dev", "ops", "admin")
]
users = []
names = [
    "alice",
    "bob",
    "charlie",
    "eve",
    "frank",
    "grace",
    "heidi",
    "ivan",
    "judy",
    "mallory",
    "nina",
    "oscar",
    "peggy",
    "quinn",
    "rupert",
    "sybil",
    "trent",
    "ursula",
    "victor",
    "walter",
    "xena",
    "yann",
    "zoe",
    "adam",
    "bea",
    "carl",
    "dora",
    "emil",
]
for nm in names:
    u = node(nm, NodeType.USER, "entra_id", has_mfa=True, account_enabled=True)
    users.append(u)
    edge(u, rng.choice(roles[:3]), EdgeType.HAS_ROLE)
diana = node("diana.dev", NodeType.USER, "entra_id", has_mfa=False, account_enabled=True)
svc = node("svc-pipeline", NodeType.USER, "entra_id", has_mfa=False, account_enabled=True)
edge(diana, roles[1], EdgeType.HAS_ROLE)
edge(svc, roles[2], EdgeType.HAS_ROLE)

buckets = [
    node(f"acmecorp-{b}", NodeType.STORAGE, "minio", is_public=False, contains_pii=False)
    for b in ("data", "logs", "backup", "media", "reports", "exports", "tmp", "ml", "cache")
]
public = node("acmecorp-public", NodeType.STORAGE, "minio", is_public=True, contains_pii=True)
for b in buckets + [public]:
    edge(rng.choice(pods), b, EdgeType.STORES_DATA_IN)

# 3 processus métier déclarés à la main (type minuscule, décalé en bloc) : ne doivent pas sortir
bps = [
    node(f"bp-{b}", NodeType.BUSINESS_PROCESS, "manual")
    for b in ("paiement", "onboarding", "facturation")
]
for b in bps:
    edge(b, rng.choice(pods), EdgeType.SUPPORTS)

planted = {"legacy-job", "diana.dev", "svc-pipeline", "acmecorp-public"}
degree = Counter()
for e in edges:
    degree[e.source_id] += 1
    degree[e.target_id] += 1
infos = {n.id: GraphNodeInfo(n.id, n.name, n.node_type.value, degree[n.id]) for n in nodes}


def run(label, fn, dim):
    h = build_hetero_data(nodes, edges, feature_fn=fn)
    data = to_homogeneous_for_dominant(h.data, dim)
    r = train_dominant(data, epochs=100, gpu_index=-1, seed=seed)
    ids = reconstruct_node_id_order(h)
    scores = dict(zip(ids, r.anomaly_scores.tolist(), strict=True))
    res = scores_to_findings(T, scores, infos, model_version_id="exp")
    found = [(f.affected_nodes[0], f.severity, f.metadata["anomaly_zscore"]) for f in res.findings]
    print(f"[{label}] {len(nodes)} nœuds, findings={found}")
    print(f"   plantés trouvés : {sorted(planted & {f[0] for f in found})} / {sorted(planted)}")
    print(f"   témoin legacy-cron signalé : {'legacy-cron' in {f[0] for f in found}}")
    print(f"   processus métier signalés : {sorted(f[0] for f in found if f[0].startswith('bp-'))}")


attach_embeddings(nodes, {})
run("prod 412d", nf.assemble_feature_matrix, nf.FEATURE_DIM)
