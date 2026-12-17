import ast
from pathlib import Path

import pytest
import torch
from torch_geometric.data import Data

from packages.ml.anomaly.synthetic_anomalies import inject_feature_anomalies


def _toy_data(num_nodes: int = 100, num_features: int = 8, seed: int = 1) -> Data:
    generator = torch.Generator().manual_seed(seed)
    x = torch.randn(num_nodes, num_features, generator=generator)
    edge_index = torch.randint(0, num_nodes, (2, num_nodes * 3), generator=generator)
    return Data(x=x, edge_index=edge_index)


def test_mask_has_expected_number_of_anomalies() -> None:
    data = _toy_data(num_nodes=100)
    _, mask = inject_feature_anomalies(data, fraction=0.05, seed=0)
    assert mask.sum().item() == 5


def test_corrupted_features_differ_from_original_only_at_masked_nodes() -> None:
    data = _toy_data(num_nodes=50)
    corrupted, mask = inject_feature_anomalies(data, fraction=0.1, seed=0)
    changed = (corrupted.x != data.x).any(dim=1)
    assert torch.equal(changed, mask)


def test_reproducible_with_same_seed() -> None:
    data = _toy_data(num_nodes=50)
    corrupted_1, mask_1 = inject_feature_anomalies(data, fraction=0.1, seed=42)
    corrupted_2, mask_2 = inject_feature_anomalies(data, fraction=0.1, seed=42)
    assert torch.equal(mask_1, mask_2)
    assert torch.equal(corrupted_1.x, corrupted_2.x)


def test_empty_graph_raises() -> None:
    empty = Data(x=torch.zeros(0, 8), edge_index=torch.zeros(2, 0, dtype=torch.long))
    with pytest.raises(ValueError):
        inject_feature_anomalies(empty, fraction=0.1)


def test_fraction_out_of_range_raises() -> None:
    data = _toy_data(num_nodes=20)
    with pytest.raises(ValueError):
        inject_feature_anomalies(data, fraction=0.0)
    with pytest.raises(ValueError):
        inject_feature_anomalies(data, fraction=1.0)


def test_constant_feature_column_still_gets_visible_anomaly() -> None:
    """Un écart-type nul (colonne constante) ne doit jamais produire un bruit
    nul qui rendrait l'anomalie invisible -- cf. plancher documenté."""
    data = _toy_data(num_nodes=50)
    data.x[:, 0] = 1.0  # colonne constante
    corrupted, mask = inject_feature_anomalies(data, fraction=0.1, seed=0)
    anomalous_rows = corrupted.x[mask]
    assert not torch.allclose(anomalous_rows[:, 0], torch.ones(mask.sum().item()))


def test_never_imported_by_production_training_code() -> None:
    """Garde-fou explicite (cf. docstring du module) : train_dominant.py ne
    doit jamais dépendre de cet utilitaire de test."""
    train_dominant_path = Path(__file__).parent.parent / "train_dominant.py"
    tree = ast.parse(train_dominant_path.read_text())
    imported_modules = {
        alias.name
        for node in ast.walk(tree)
        if isinstance(node, ast.Import)
        for alias in node.names
    } | {node.module for node in ast.walk(tree) if isinstance(node, ast.ImportFrom) and node.module}
    assert "packages.ml.anomaly.synthetic_anomalies" not in imported_modules
