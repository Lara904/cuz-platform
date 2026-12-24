"""P3.5 : les k nœuds les plus proches de chaque nœud RÉEL dans l'espace latent
DOMINANT (sortie de l'encodeur partagé, `DominantResult.embeddings`).

Calculé une fois par version de modèle, au moment du réentraînement (P3.4),
puis stocké avec la version (`neighbors.json`) : la détection (P3.5) lit ce
fichier sans jamais charger torch ni le modèle.

Similarité cosinus. Seuls les nœuds réels sont candidats voisins : un voisin
synthétique n'aurait aucun sens pour un analyste (et n'existe pas dans le
graphe). Calcul par blocs de lignes pour borner la mémoire à
`chunk x n_réels` flottants, pas n_réels².

Depuis P3.6, la détection lit les voisins dans l'index ANN Qdrant
(packages/ml/vectorstore/) ; ce calcul exact reste enregistré avec chaque
version comme repli (index désynchronisé ou injoignable) et comme référence
de test. Même format (`{node_id: [{"id", "similarity"}]}`), même mesure (cosinus).
"""

from __future__ import annotations

import torch

DEFAULT_K = 5


def latent_nearest_neighbors(
    embeddings: torch.Tensor,
    node_ids: list[str],
    keep: set[str],
    *,
    k: int = DEFAULT_K,
    chunk: int = 2048,
) -> dict[str, list[dict[str, float | str]]]:
    """`embeddings[i]` est l'embedding de `node_ids[i]` ; seuls les ids de `keep`
    (nœuds réels) sont requêtes ET candidats."""
    if embeddings.shape[0] != len(node_ids):
        raise ValueError(
            f"{embeddings.shape[0]} embedding(s) pour {len(node_ids)} id(s) -- désalignement"
        )
    idx = [i for i, nid in enumerate(node_ids) if nid in keep]
    if len(idx) < 2:
        return {node_ids[i]: [] for i in idx}
    ids = [node_ids[i] for i in idx]
    emb = torch.nn.functional.normalize(embeddings[idx].float(), dim=1)
    k_eff = min(k, len(ids) - 1)

    out: dict[str, list[dict[str, float | str]]] = {}
    for start in range(0, len(ids), chunk):
        block = emb[start : start + chunk]
        sims = block @ emb.T
        rows = torch.arange(block.shape[0])
        sims[rows, rows + start] = float("-inf")  # jamais soi-même
        values, indices = torch.topk(sims, k_eff, dim=1)
        for r in range(block.shape[0]):
            out[ids[start + r]] = [
                {"id": ids[j], "similarity": round(float(v), 4)}
                for v, j in zip(values[r].tolist(), indices[r].tolist(), strict=True)
            ]
    return out
