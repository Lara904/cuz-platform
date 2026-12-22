"""P3.5 : entraînement DOMINANT par blocs, pour les graphes trop grands pour une
adjacence dense N x N (grande entreprise)."""

import torch
from torch_geometric.data import Data

from packages.ml.anomaly.synthetic_anomalies import inject_feature_anomalies
from packages.ml.anomaly.train_dominant import partition_bfs_blocks, train_dominant


def _chain(n: int) -> torch.Tensor:
    src = torch.arange(n - 1)
    return torch.stack([src, src + 1])


def _graph(n: int = 600, dim: int = 8) -> Data:
    torch.manual_seed(0)
    src = torch.arange(n)
    ei = torch.cat([torch.stack([src, (src + 1) % n]), torch.stack([src, (src + 7) % n])], dim=1)
    return Data(x=torch.rand(n, dim), edge_index=ei)


def test_partition_covers_every_node_exactly_once_within_size():
    blocks = partition_bfs_blocks(_chain(1000), 1000, 128)
    flat = [n for b in blocks for n in b]
    assert sorted(flat) == list(range(1000))
    assert all(len(b) <= 128 for b in blocks)


def test_partition_keeps_neighbours_together_on_a_chain():
    blocks = partition_bfs_blocks(_chain(1000), 1000, 100)
    assert len(blocks) == 10
    assert all(sorted(b) == list(range(b[0], b[0] + 100)) for b in map(sorted, blocks))


def test_partition_handles_isolated_nodes():
    blocks = partition_bfs_blocks(torch.empty(2, 0, dtype=torch.long), 5, 2)
    assert sorted(n for b in blocks for n in b) == [0, 1, 2, 3, 4]


def test_small_graph_keeps_full_batch_path():
    r = train_dominant(_graph(100), hid_dim=8, num_layers=2, epochs=2, gpu_index=-1)
    assert r.block_count == 1 and r.cut_edge_fraction == 0.0


def test_block_training_produces_aligned_finite_outputs():
    r = train_dominant(
        _graph(600), hid_dim=8, num_layers=2, epochs=5, gpu_index=-1, max_block_nodes=150
    )
    assert r.block_count == 4
    assert r.anomaly_scores.shape == (600,) and torch.isfinite(r.anomaly_scores).all()
    assert r.embeddings.shape == (600, 8)
    assert 0.0 < r.cut_edge_fraction < 0.5
    assert r.loss_history[-1] < r.loss_history[0]


def test_block_training_still_separates_injected_anomalies():
    data, mask = inject_feature_anomalies(_graph(600), fraction=0.05, scale=8.0, seed=1)
    r = train_dominant(data, hid_dim=16, num_layers=2, epochs=60, gpu_index=-1, max_block_nodes=150)
    assert r.anomaly_scores[mask].mean() > 2 * r.anomaly_scores[~mask].mean()
