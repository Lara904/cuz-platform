"""P3.3 : entraînement DOMINANT (PyGOD) sur le graphe homogène produit par P3.1
(packages/ml/export/pyg_export.py::to_homogeneous_for_dominant).

Écart d'implémentation VÉRIFIÉ dans ce sandbox (pas une supposition reprise
d'ailleurs) : `pygod.detector.DOMINANT.fit()` route inconditionnellement
l'entraînement via `torch_geometric.loader.NeighborLoader`, y compris en
configuration "full batch" (`batch_size=0`). Avec les versions réellement
installées ici (`torch==2.15.0+cpu`, `torch_geometric==2.8.1`), un appel réel
à `DOMINANT(...).fit(data)` sur un graphe-jouet lève immédiatement :
`ImportError: 'NeighborSampler' requires either 'pyg-lib' or 'torch-sparse'`.
Confirmé également : ni `pyg-lib` ni `torch-sparse` n'ont de roue précompilée
publiée pour `torch==2.15.0+cpu` (`pip install ... -f
https://data.pyg.org/whl/torch-2.15.0+cpu.html` échoue ; build depuis les
sources échoue aussi, l'environnement de build isolé de pip ne voyant pas le
torch déjà installé). Downgrader tout le socle torch/torch_geometric a été
écarté : risque de régression sur packages/ml/export/ et packages/ml/features/,
déjà verts avec torch==2.15.0+cpu.

Solution retenue : réutiliser DIRECTEMENT `pygod.nn.dominant.DOMINANTBase` (la
classe modèle elle-même -- l'architecture encodeur/décodeurs DOMINANT publiée
par PyGOD, ZÉRO ré-implémentation du modèle) et écrire ici une boucle
d'entraînement pleine-batch maison, qui n'invoque jamais NeighborLoader. Ce
n'est pas un contournement hasardeux : `DOMINANTBase.process_graph` construit
de toute façon une adjacence dense (`to_dense_adj`, O(N²) mémoire) pour le
terme de reconstruction de structure -- le mini-batch ne lèverait donc pas la
vraie limite d'échelle du modèle (cf. `recommended_max_nodes_for_dense_adjacency`
ci-dessous).

Écart vis-à-vis du critère de sortie littéral du plan de dev (Plan_Dev_CUz_V4.docx,
P3.3 : "AUC-ROC > 0.70 sur les nœuds avec findings connus... 5 anomalies
structurelles validées par les équipes cyber", dépendance explicite
"Infrastructure GPU") : ni l'un ni l'autre n'est atteignable depuis ce sandbox
(aucun GPU disponible ; graphe AcmeCorp réel encore trop petit pour une
validation AUC-ROC statistiquement significative ; validation humaine par une
équipe cyber hors de portée d'un agent). Gap documenté, pas masqué -- à lever
par Lara une fois le graphe réel enrichi et une vraie infra GPU disponible.
Vérifié ici à la place, comme substitut pratique immédiat et vérifiable sans
ces deux prérequis : le modèle s'entraîne de bout en bout (perte décroissante
sur les epochs) et sépare, sur un graphe synthétique à vérité terrain connue
(packages/ml/anomaly/synthetic_anomalies.py), les nœuds dont les attributs ont
été délibérément rendus incohérents des nœuds normaux (cf. tests).

Device-agnostic (CPU/GPU) : `resolve_gpu_index()` résout l'infra réellement
disponible au runtime, sans jamais supposer un GPU présent.
"""

import math
from dataclasses import dataclass

import torch
from pygod.nn.dominant import DOMINANTBase
from pygod.nn.functional import double_recon_loss
from torch_geometric.data import Data
from torch_geometric.utils import to_dense_adj

DEFAULT_HID_DIM = 64
DEFAULT_NUM_LAYERS = 4
DEFAULT_EPOCHS = 100
DEFAULT_WEIGHT = 0.5  # alpha : pondération attribut vs structure dans double_recon_loss
DEFAULT_LR = 0.004

# Mêmes valeurs par défaut que pygod.detector.DOMINANT lui-même (hid_dim=64,
# num_layers=4, epoch=100, lr=4e-3, weight=0.5) -- et identiques à celles du
# plan de dev (Plan_Dev_CUz_V4.docx, P3.3) : pas un choix arbitraire.


@dataclass
class DominantResult:
    anomaly_scores: (
        torch.Tensor
    )  # shape (num_nodes,) -- score de reconstruction, score élevé = anomalie
    embeddings: (
        torch.Tensor
    )  # shape (num_nodes, hid_dim) -- représentation latente GNN (P3.6, Qdrant)
    final_loss: float
    loss_history: list[
        float
    ]  # une valeur par epoch -- vérifiable (perte décroissante), pas juste la dernière
    # P3.4 (ajout pur, défauts None/0 : aucun appelant P3.3 n'est affecté) : poids
    # du modèle entraîné + hyperparamètres nécessaires à sa reconstruction, pour
    # la sauvegarde versionnée (packages/ml/retraining/model_registry.py). Avant
    # P3.4, le modèle était jeté en fin de fonction -- seul le score survivait.
    model_state: dict[str, torch.Tensor] | None = None
    in_dim: int = 0
    hid_dim: int = 0
    num_layers: int = 0
    dropout: float = 0.0


def resolve_gpu_index(*, force_cpu: bool = False) -> int:
    """-1 = CPU (convention PyGOD), 0 = premier GPU visible. Ne suppose jamais
    un GPU présent : interroge torch.cuda.is_available() au runtime."""
    if force_cpu:
        return -1
    return 0 if torch.cuda.is_available() else -1


def recommended_max_nodes_for_dense_adjacency(available_ram_gb: float = 4.0) -> int:
    """Ordre de grandeur du nombre de nœuds au-delà duquel l'adjacence dense
    construite par DOMINANTBase.process_graph (to_dense_adj, N*N float32)
    risque de dépasser `available_ram_gb` à elle seule -- limite structurelle
    du modèle DOMINANT lui-même (pas de cette implémentation), jamais vérifiée
    contre un run réel à cette échelle dans ce sandbox. N*N*4 octets <=
    available_ram_gb * 1024**3 => N <= sqrt(available_ram_gb * 1024**3 / 4)."""
    bytes_available = available_ram_gb * (1024**3)
    return int(math.sqrt(bytes_available / 4))


def train_dominant(
    data: Data,
    *,
    hid_dim: int = DEFAULT_HID_DIM,
    num_layers: int = DEFAULT_NUM_LAYERS,
    epochs: int = DEFAULT_EPOCHS,
    lr: float = DEFAULT_LR,
    weight: float = DEFAULT_WEIGHT,
    dropout: float = 0.0,
    gpu_index: int | None = None,
) -> DominantResult:
    """Boucle d'entraînement pleine-batch de DOMINANTBase sur `data` (graphe
    homogène, `data.x`/`data.edge_index` -- cf. to_homogeneous_for_dominant).
    `gpu_index` : None -> résolu via resolve_gpu_index() ; explicite pour les
    tests (toujours -1, jamais de dépendance à un GPU réel dans la CI).

    Lève ValueError sur un graphe vide (0 nœud) : jamais un entraînement
    silencieux sur rien, qui produirait un DominantResult vide trompeur.
    """
    if data.x is None or data.x.shape[0] == 0:
        raise ValueError(
            "train_dominant: graphe vide (0 nœud) -- rien à entraîner. "
            "Vérifier l'export en amont (packages/ml/export/pyg_export.py)."
        )

    resolved_gpu = resolve_gpu_index() if gpu_index is None else gpu_index
    device = torch.device(f"cuda:{resolved_gpu}" if resolved_gpu >= 0 else "cpu")

    data = data.clone().to(device)
    if data.edge_index is None:
        # BUG TROUVÉ EN TESTANT (pas une supposition) : un graphe homogène avec des
        # nœuds mais ZÉRO arête (aucun type d'arête jamais assigné lors du
        # to_homogeneous() de P3.1 -- cas réel, pas qu'un artefact de test : un
        # tenant avec des nœuds isolés produit exactement ça) laisse data.edge_index
        # à None plutôt qu'un tenseur vide. Jamais corrigé en silence dans
        # packages/ml/export/pyg_export.py (P3.1, périmètre figé) : contourné ici,
        # localement, par un tenseur vide explicite -- sémantiquement correct (0 arête).
        data.edge_index = torch.empty(2, 0, dtype=torch.long, device=device)
    # N'appelle PAS DOMINANTBase.process_graph(data) directement : to_dense_adj(edge_index)
    # SANS max_num_nodes déduit sa taille du plus grand indice référencé par une arête, et
    # retourne une matrice (0,0) -- pas (N,N) de zéros -- dès que edge_index est vide (bug
    # trouvé par le même test que ci-dessus, pas supposé). max_num_nodes=data.x.shape[0]
    # est l'équivalent exact de process_graph() dans le cas normal, mais correct aussi
    # sur un graphe sans arête.
    data.s = to_dense_adj(data.edge_index, max_num_nodes=data.x.shape[0])[0]

    model = DOMINANTBase(
        in_dim=data.x.shape[1], hid_dim=hid_dim, num_layers=num_layers, dropout=dropout
    ).to(device)
    optimizer = torch.optim.Adam(model.parameters(), lr=lr)

    loss_history: list[float] = []
    model.train()
    for _ in range(epochs):
        optimizer.zero_grad()
        x_, s_ = model(data.x, data.edge_index)
        score = double_recon_loss(data.x, x_, data.s, s_, weight)
        loss = torch.mean(score)
        loss.backward()  # type: ignore[no-untyped-call]  # torch.Tensor.backward n'a pas de stub typé
        optimizer.step()
        loss_history.append(loss.item())

    model.eval()
    with torch.no_grad():
        x_, s_ = model(data.x, data.edge_index)
        final_score = double_recon_loss(data.x, x_, data.s, s_, weight)

    return DominantResult(
        anomaly_scores=final_score.detach().cpu(),
        embeddings=model.emb.detach().cpu(),
        final_loss=loss_history[-1],
        loss_history=loss_history,
        model_state={k: v.detach().cpu().clone() for k, v in model.state_dict().items()},
        in_dim=int(data.x.shape[1]),
        hid_dim=hid_dim,
        num_layers=num_layers,
        dropout=dropout,
    )
