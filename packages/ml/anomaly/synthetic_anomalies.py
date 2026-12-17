"""P3.3 : injecte des anomalies synthétiques dans un graphe homogène (torch_geometric
Data), pour disposer d'une vérité terrain lors des tests de bout en bout de
l'entraînement DOMINANT -- aucune règle métier, aucun réalisme SI recherché ici,
seulement un signal statistique délibérément sorti de la distribution normale du
graphe pour vérifier que le pipeline capture réellement quelque chose (pas
seulement qu'il s'exécute sans erreur).

JAMAIS appelé en dehors des tests : ce module n'est importé par aucun code de
production (packages/ml/export/, packages/ml/anomaly/train_dominant.py ne le
référencent pas) -- vérifié explicitement par un test dédié.
"""

import torch
from torch_geometric.data import Data


def inject_feature_anomalies(
    data: Data, *, fraction: float = 0.05, scale: float = 8.0, seed: int = 0
) -> tuple[Data, torch.Tensor]:
    """Retourne (graphe modifié, masque booléen des nœuds rendus anormaux).

    Une fraction `fraction` des nœuds voit ses features remplacées par du bruit
    gaussien mis à l'échelle de l'écart-type du graphe réel multiplié par
    `scale` -- délibérément hors distribution, jamais une perturbation discrète
    qui se confondrait avec du bruit normal. `seed` : reproductible, jamais un
    tirage non déterministe qui ferait flakyer un test.

    Lève ValueError sur un graphe vide ou `fraction` hors de ]0, 1[ : jamais un
    masque vide silencieux qui rendrait un test de séparation trivialement
    toujours vrai (aucune anomalie injectée = aucune comparaison possible).
    """
    if data.x is None or data.x.shape[0] == 0:
        raise ValueError("inject_feature_anomalies: graphe vide -- rien à corrompre.")
    if not 0.0 < fraction < 1.0:
        raise ValueError(
            f"inject_feature_anomalies: fraction doit être dans ]0,1[, reçu {fraction}"
        )

    num_nodes = data.x.shape[0]
    num_anomalies = max(1, int(num_nodes * fraction))

    generator = torch.Generator().manual_seed(seed)
    anomaly_idx = torch.randperm(num_nodes, generator=generator)[:num_anomalies]

    mask = torch.zeros(num_nodes, dtype=torch.bool)
    mask[anomaly_idx] = True

    corrupted = data.clone()
    feature_std = data.x.std(dim=0, keepdim=True)
    # Un écart-type nul (feature constante) produirait un bruit nul -- plancher
    # explicite pour que l'anomalie reste visible même sur une colonne constante.
    feature_std = torch.where(feature_std > 0, feature_std, torch.ones_like(feature_std))
    noise = torch.randn((num_anomalies, data.x.shape[1]), generator=generator) * feature_std * scale
    corrupted.x[anomaly_idx] = noise

    return corrupted, mask
