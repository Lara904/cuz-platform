"""P3.6 contre le VRAI serveur Qdrant (conteneur cuz-qdrant, QDRANT_URL).

Ignorés si le serveur est injoignable (CI GitHub Actions : exclus par
`-m "not live_integration"`). Tenants jetables `p36-live-*`, supprimés à la fin.

Ce sont ces tests qui vérifient le critère chiffré du plan (« recherche de
similarité < 100 ms ») : le moteur embarqué `:memory:` est une recherche exacte en
Python, sans index HNSW ni réseau, donc sans valeur pour une mesure de latence.
"""

import statistics
import threading
import time
from datetime import UTC, datetime

import numpy as np
import pytest

from packages.core.models.enums import NodeType
from packages.core.models.node import CuzNode
from packages.ml.export.pyg_export import (
    TenantExportResult,
    build_hetero_data,
    to_homogeneous_for_dominant,
)
from packages.ml.retraining.model_registry import ModelRegistry
from packages.ml.retraining.object_store import LocalObjectStore
from packages.ml.retraining.retrain_job import run_retrain
from packages.ml.vectorstore.qdrant_store import QdrantNodeStore
from packages.ml.vectorstore.sync import require_compatible_server

pytestmark = pytest.mark.live_integration("qdrant")

LATENCY_BUDGET_MS = 100.0  # critère de sortie P3.6
N_POINTS = 10_000  # ~30x le graphe AcmeCorp réel, ordre de grandeur d'un SI moyen
DIM = 64  # hid_dim DOMINANT


@pytest.fixture
def live_store(live_client, request):
    require_compatible_server(live_client)
    store = QdrantNodeStore(live_client, f"p36-live-{request.node.name[-20:].replace('_', '-')}")
    store.drop_all()
    yield store
    store.drop_all()


def test_server_version_supports_query_api(live_client):
    require_compatible_server(live_client)


def test_top5_search_p95_under_100ms_on_10k_points(live_store):
    rng = np.random.default_rng(0)
    ids = [f"node-{i}" for i in range(N_POINTS)]
    live_store.index_version("20261224T100000Z", ids, rng.normal(size=(N_POINTS, DIM)))
    live_store.activate_version("20261224T100000Z")
    live_store.timed_nearest(ids[0])  # préchauffage (connexion HTTP)

    timings = sorted(live_store.timed_nearest(ids[(i * 37) % N_POINTS], 5)[1] for i in range(200))
    p95 = timings[int(0.95 * (len(timings) - 1))]
    print(
        f"\nQdrant top-5 sur {N_POINTS} points : p50={statistics.median(timings):.1f} ms "
        f"p95={p95:.1f} ms max={timings[-1]:.1f} ms"
    )
    assert p95 < LATENCY_BUDGET_MS

    # Chemin de la détection : 50 nœuds signalés en UNE requête groupée
    start = time.perf_counter()
    found = live_store.nearest_many(ids[:50], k=10)
    batch_ms = (time.perf_counter() - start) * 1000
    print(f"Qdrant top-10 groupé pour 50 nœuds : {batch_ms:.1f} ms")
    assert len(found) == 50 and batch_ms < LATENCY_BUDGET_MS


def test_version_switch_never_interrupts_readers(live_store):
    rng = np.random.default_rng(1)
    ids = [f"node-{i}" for i in range(2000)]
    live_store.index_version("20261224T100000Z", ids, rng.normal(size=(2000, DIM)))
    live_store.activate_version("20261224T100000Z")

    errors: list[str] = []
    answered = 0
    stop = threading.Event()

    def reader() -> None:
        nonlocal answered
        while not stop.is_set():
            try:
                assert len(live_store.nearest("node-7", 5)) == 5
                answered += 1
            except Exception as e:  # noqa: BLE001 -- collecté, le test échoue dessus
                errors.append(repr(e))

    thread = threading.Thread(target=reader)
    thread.start()
    for i, version in enumerate(("20261224T110000Z", "20261224T120000Z", "20261224T130000Z")):
        live_store.index_version(version, ids, rng.normal(size=(2000, DIM)) + i)
        live_store.activate_version(version)  # bascule + purge pendant les lectures
    stop.set()
    thread.join()
    assert errors == [] and answered > 0
    assert live_store.active_version_id() == "20261224T130000Z"


def _node(nid: str, tenant: str, i: int = 0) -> CuzNode:
    # attributs distincts par nœud : des embeddings identiques donneraient des ex-aequo
    return CuzNode(
        id=nid,
        tenant_id=tenant,
        node_type=NodeType.SERVER if i % 3 == 0 else NodeType.USER,
        name=nid,
        confidence_score=0.5 + (i % 17) / 40,
        freshness_score=0.3 + (i % 11) / 20,
    )


def test_retraining_end_to_end_serves_qdrant_neighbors_identical_to_registry(live_client, tmp_path):
    """Vrai export PyG, vrai DOMINANT, vrai registre disque, VRAI Qdrant : la version
    promue est servie par Qdrant, et ses top-5 = ceux calculés exactement en P3.5."""
    tenant = "p36-live-e2e"
    store = QdrantNodeStore(live_client, tenant)
    store.drop_all()
    real = [_node(f"real-{i}", tenant, i) for i in range(40)]
    synthetic = [_node(f"synthetic-{i}", "acmecorp-synthetic-bench", i) for i in range(30)]

    def export(_t: str) -> TenantExportResult:
        hetero = build_hetero_data(real + synthetic, [])
        return TenantExportResult(
            hetero=hetero,
            homogeneous=to_homogeneous_for_dominant(hetero.data),
            real_node_count=len(real),
            synthetic_node_count=len(synthetic),
            elapsed_seconds=0.0,
        )

    registry = ModelRegistry(LocalObjectStore(tmp_path))
    try:
        out = run_retrain(
            tenant,
            registry,
            now=datetime(2026, 12, 24, 10, tzinfo=UTC),
            count_fn=lambda t: (40, 0),
            export_fn=export,
            real_node_ids_fn=lambda t: {n.id for n in real},
            findings_fn=lambda t: [],
            vector_store_fn=lambda t: store,
            epochs=3,
            hid_dim=8,
            num_layers=2,
            gpu_index=-1,
        )
        assert out.promoted and out.vector_index == "served", out.vector_index_error
        assert store.active_version_id() == out.version.version_id
        assert store.status().points_count == 40  # jamais un nœud synthétique
        expected = registry.load_detection_artifacts(tenant).neighbors
        compared_ids = 0
        for node_id in [n.id for n in real]:
            got = store.nearest(node_id, 5)
            ref = expected[node_id]
            # même profil de similarité : les deux sources renvoient un top-5 exact
            assert [round(n.similarity, 3) for n in got] == pytest.approx(
                [n["similarity"] for n in ref], abs=2e-3
            )
            sims = [n["similarity"] for n in ref]
            if all(a - b > 1e-3 for a, b in zip(sims, sims[1:], strict=False)):
                assert [n.node_id for n in got] == [
                    n["id"] for n in ref
                ]  # sans ex-aequo : mêmes ids
                compared_ids += 1
        assert compared_ids > 0  # au moins un nœud sans ex-aequo réellement comparé
    finally:
        store.drop_all()
