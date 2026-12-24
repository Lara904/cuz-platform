# packages/connectors/kubernetes/tests/test_kubernetes.py
import asyncio
import os
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from packages.connectors.kubernetes import connector as connector_mod
from packages.connectors.kubernetes.connector import KubernetesConnector
from packages.connectors.kubernetes.mapper import KubernetesMapper
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.events import EventType, RawEvent
from packages.core.models.node import CuzNode
from packages.ingestion.normalizer import Normalizer

TENANT = "acmecorp"


def _pod_raw(**overrides) -> dict:
    raw = {
        "uid": "pod-uid-legacy-job",
        "name": "legacy-job",
        "namespace": "production",
        "namespace_uid": "ns-uid-production",
        "cluster_name": "acmecorp",
        "node_name": "k3d-acmecorp-agent-0",
        "privileged": True,
        "run_as_root": True,
        "images": ["ubuntu:20.04"],
        "is_public_exposed": False,
        "phase": "Running",
    }
    raw.update(overrides)
    return raw


def _node(node_type, name, ext) -> CuzNode:
    return CuzNode(
        tenant_id=TENANT,
        node_type=node_type,
        name=name,
        external_id=ext,
        confidence_score=0.9,
        freshness_score=0.9,
        sources=["kubernetes"],
        last_seen=datetime.now(UTC),
    )


def test_mapper_pod_is_container_with_privileged_flag():
    node = KubernetesMapper(TENANT).map_pod(_pod_raw())
    assert node.node_type == NodeType.CONTAINER
    assert node.attributes["privileged"] is True
    assert node.attributes["is_public_exposed"] is False


def test_mapper_member_of_and_runs_on_edges():
    mapper = KubernetesMapper(TENANT)
    pod = _node(NodeType.CONTAINER, "legacy-job", "pod-uid")
    ns = _node(NodeType.CLUSTER, "acmecorp/production", "ns-uid")
    cluster = _node(NodeType.CLUSTER, "acmecorp", "acmecorp")
    assert mapper.map_member_of_edge(pod, ns).edge_type == EdgeType.MEMBER_OF
    assert mapper.map_runs_on_edge(pod, cluster).edge_type == EdgeType.RUNS_ON


def test_mapper_affects_edge():
    vuln = _node(NodeType.VULNERABILITY, "qs@6.5.2", "qs@6.5.2")
    pod = _node(NodeType.CONTAINER, "legacy-job", "pod-uid")
    assert KubernetesMapper(TENANT).map_affects_edge(vuln, pod).edge_type == EdgeType.AFFECTS


def test_mapper_exposes_edge():
    pod = _node(NodeType.CONTAINER, "legacy-job", "pod-uid")
    bucket = _node(NodeType.STORAGE, "acmecorp-public", "acmecorp-public")
    assert KubernetesMapper(TENANT).map_exposes_edge(pod, bucket).edge_type == EdgeType.EXPOSES


def test_normalizer_pod_produces_three_nodes_and_three_edges_from_one_raw():
    raw = RawEvent(
        event_id="raw-1",
        tenant_id=TENANT,
        source="kubernetes",
        event_type=EventType.NODE_CREATED,
        timestamp=datetime.now(UTC),
        raw_data={"object_type": "pod", **_pod_raw()},
    )
    results = Normalizer().normalize(raw)
    nodes = [r.node for r in results if r.node]
    edges = [r.edge for r in results if r.edge]
    assert {n.node_type for n in nodes} == {NodeType.CLUSTER, NodeType.CONTAINER, NodeType.SERVER}
    assert len(nodes) == 4 and len(edges) == 4  # cluster, namespace, pod, SERVER du node_name
    ids = {n.id for n in nodes}
    assert all(e.source_id in ids and e.target_id in ids for e in edges)  # arêtes sur nœuds émis


def test_normalizer_cluster_node_id_is_stable():
    raw = RawEvent(
        event_id="raw-2",
        tenant_id=TENANT,
        source="kubernetes",
        event_type=EventType.NODE_CREATED,
        timestamp=datetime.now(UTC),
        raw_data={"object_type": "cluster", "name": "acmecorp"},
    )
    assert Normalizer().normalize(raw)[0].node.id == "kubernetes:acmecorp"


# ── Connecteur avec faux client Kubernetes ───────────────────────────────────


def _fake_api(monkeypatch):
    ns = SimpleNamespace(metadata=SimpleNamespace(name="production", uid="ns-uid-production"))
    container = SimpleNamespace(
        image="ubuntu:20.04", security_context=SimpleNamespace(privileged=True, run_as_user=0)
    )
    pod = SimpleNamespace(
        metadata=SimpleNamespace(
            name="legacy-job",
            uid="pod-uid-legacy-job",
            labels={"app": "legacy"},
            owner_references=[],
        ),
        spec=SimpleNamespace(containers=[container], node_name="k3d-acmecorp-agent-0"),
        status=SimpleNamespace(phase="Running"),
    )
    svc = SimpleNamespace(
        metadata=SimpleNamespace(name="legacy-svc"),
        spec=SimpleNamespace(type="ClusterIP", selector={"app": "legacy"}),
    )

    class FakeCore:
        def list_namespace(self, limit=None):
            return SimpleNamespace(items=[ns])

        def list_node(self):
            node = SimpleNamespace(
                metadata=SimpleNamespace(name="k3d-acmecorp-agent-0", uid="node-uid")
            )
            return SimpleNamespace(items=[node])

        def list_namespaced_pod(self, name):
            return SimpleNamespace(items=[pod])

        def list_namespaced_service(self, name):
            return SimpleNamespace(items=[svc])

    class FakeNetworking:
        def list_ingress_for_all_namespaces(self):
            return SimpleNamespace(items=[])

    monkeypatch.setattr(connector_mod.config, "load_kube_config", lambda config_file: None)
    monkeypatch.setattr(connector_mod.client, "CoreV1Api", FakeCore)
    monkeypatch.setattr(connector_mod.client, "NetworkingV1Api", FakeNetworking)
    monkeypatch.setattr(connector_mod.client, "CustomObjectsApi", lambda: None)

    class FakeRbac:  # DEC-052 : aucun rôle ni binding dans ce scénario
        def list_cluster_role(self):
            return SimpleNamespace(items=[])

        def list_role_for_all_namespaces(self):
            return SimpleNamespace(items=[])

        def list_cluster_role_binding(self):
            return SimpleNamespace(items=[])

        def list_role_binding_for_all_namespaces(self):
            return SimpleNamespace(items=[])

    monkeypatch.setattr(connector_mod.client, "RbacAuthorizationV1Api", FakeRbac)


def test_pull_full_emits_cluster_namespace_and_pod(monkeypatch):
    _fake_api(monkeypatch)
    conn = KubernetesConnector(TENANT, kubeconfig_path="unused")
    events = asyncio.run(conn.pull_full())
    types = [e.raw_data["object_type"] for e in events]
    assert types == ["cluster", "node", "namespace", "pod"]
    pod = events[3].raw_data
    assert pod["privileged"] is True and pod["namespace_uid"] == "ns-uid-production"
    assert pod["is_public_exposed"] is False  # ClusterIP : pas exposé


def test_loadbalancer_service_marks_pod_exposed(monkeypatch):
    _fake_api(monkeypatch)
    conn = KubernetesConnector(TENANT, kubeconfig_path="unused")
    pod = SimpleNamespace(metadata=SimpleNamespace(labels={"app": "legacy"}))
    lb = [{"name": "s", "type": "LoadBalancer", "selector": {"app": "legacy"}}]
    assert conn._pod_is_public_exposed(pod, lb) is True


def test_test_connection_false_on_error(monkeypatch):
    class Broken:
        def list_namespace(self, limit=None):
            raise RuntimeError("unreachable")

    monkeypatch.setattr(connector_mod.config, "load_kube_config", lambda config_file: None)
    monkeypatch.setattr(connector_mod.client, "CoreV1Api", Broken)
    conn = KubernetesConnector(TENANT, kubeconfig_path="unused")
    assert asyncio.run(conn.test_connection()) is False


# ── Intégration : cluster k3d réel (skip si KUBECONFIG_PATH absent ou inaccessible) ──


@pytest.mark.skipif(not os.getenv("KUBECONFIG_PATH"), reason="KUBECONFIG_PATH non défini")
def test_live_cluster_reports_legacy_job_privileged():
    conn = KubernetesConnector(TENANT, kubeconfig_path=os.environ["KUBECONFIG_PATH"])
    if not asyncio.run(conn.test_connection()):
        pytest.skip("cluster k3d inaccessible")
    pods = [e.raw_data for e in asyncio.run(conn.pull_full()) if e.raw_data["object_type"] == "pod"]
    legacy = next(p for p in pods if p["name"] == "legacy-job")
    assert legacy["privileged"] is True


def test_namespace_event_links_namespace_to_cluster():
    raw = RawEvent(
        event_id="raw-3",
        tenant_id=TENANT,
        source="kubernetes",
        event_type=EventType.NODE_CREATED,
        timestamp=datetime.now(UTC),
        raw_data={
            "object_type": "namespace",
            "name": "empty-ns",
            "uid": "ns-empty",
            "cluster_name": "acmecorp",
        },
    )
    results = Normalizer().normalize(raw)
    edges = [r.edge for r in results if r.edge]
    assert [e.edge_type for e in edges] == [EdgeType.MEMBER_OF]


def test_owner_deployment_from_replicaset_name():
    from packages.connectors.kubernetes.connector import _owner_deployment

    pod = SimpleNamespace(
        metadata=SimpleNamespace(
            owner_references=[SimpleNamespace(kind="ReplicaSet", name="backend-655845b697")]
        )
    )
    assert _owner_deployment(pod) == "backend"
    naked = SimpleNamespace(metadata=SimpleNamespace(owner_references=None))
    assert _owner_deployment(naked) is None


# ── P2.7 : watch temps réel ──────────────────────────────────────────────────


def _watch_setup(monkeypatch, events: list[tuple[str, object]]):
    """FakeCore + faux Watch qui rejoue `events` à chaque (re)démarrage du stream."""
    _fake_api(monkeypatch)
    pod = connector_mod.client.CoreV1Api().list_namespaced_pod("production").items[0]
    pod.metadata.namespace = "production"

    class FakeCoreWatch(connector_mod.client.CoreV1Api):
        def read_namespace(self, name):
            return SimpleNamespace(metadata=SimpleNamespace(uid="ns-uid-production"))

        def list_pod_for_all_namespaces(self, **kwargs):  # passé au Watch, jamais appelé en vrai
            raise AssertionError

    class FakeWatch:
        def stream(self, fn, timeout_seconds=None):
            for kind in events:
                yield {"type": kind[0], "object": kind[1] or pod}

        def stop(self):
            pass

    monkeypatch.setattr(connector_mod.client, "CoreV1Api", FakeCoreWatch)
    monkeypatch.setattr(connector_mod.watch, "Watch", FakeWatch)
    return pod


def _take(conn, n: int):
    async def go():
        got = []
        stream = conn.subscribe_events()
        try:
            async for event in stream:
                got.append(event)
                if len(got) == n:
                    break
        finally:
            await stream.aclose()
        return got

    return asyncio.run(asyncio.wait_for(go(), timeout=5))


def test_watch_emits_full_pod_record_same_shape_as_pull_full(monkeypatch):
    _watch_setup(monkeypatch, [("ADDED", None)])
    conn = KubernetesConnector(TENANT, kubeconfig_path="unused")
    watched = _take(conn, 1)[0].raw_data
    full = next(
        e.raw_data for e in asyncio.run(conn.pull_full()) if e.raw_data["object_type"] == "pod"
    )
    assert watched == full  # le normalizer n'a qu'une forme (namespace_uid, images, privileged...)
    assert watched["namespace_uid"] == "ns-uid-production"


def test_watch_event_is_normalizable_without_dlq(monkeypatch):
    from packages.ingestion.normalizer import Normalizer

    _watch_setup(monkeypatch, [("MODIFIED", None)])
    raw = _take(KubernetesConnector(TENANT, kubeconfig_path="unused"), 1)[0]
    normalized = Normalizer().normalize(raw)
    assert any(e.node and e.node.name == "legacy-job" for e in normalized)
    assert any(e.edge for e in normalized)


def test_watch_ignores_deleted_and_bookmark_events(monkeypatch):
    _watch_setup(monkeypatch, [("DELETED", None), ("BOOKMARK", None), ("ADDED", None)])
    events = _take(KubernetesConnector(TENANT, kubeconfig_path="unused"), 2)
    assert all(e.raw_data["object_type"] == "pod" for e in events)  # jamais de suppression de nœud


def test_watch_does_not_block_the_event_loop(monkeypatch):
    """Le flux K8s est synchrone : s'il tournait dans la boucle, une autre tâche ne progresserait pas."""
    import time

    _watch_setup(monkeypatch, [("ADDED", None)])

    class SlowWatch:
        def stream(self, fn, timeout_seconds=None):
            time.sleep(0.5)  # watch bloquant, comme le vrai client
            yield {
                "type": "ADDED",
                "object": connector_mod.client.CoreV1Api().list_namespaced_pod("x").items[0],
            }

        def stop(self):
            pass

    monkeypatch.setattr(connector_mod.watch, "Watch", SlowWatch)
    conn = KubernetesConnector(TENANT, kubeconfig_path="unused")

    async def go():
        ticks = 0

        async def ticker():
            nonlocal ticks
            while True:
                ticks += 1
                await asyncio.sleep(0.01)

        task = asyncio.create_task(ticker())
        stream = conn.subscribe_events()
        await stream.__anext__()
        await stream.aclose()
        task.cancel()
        return ticks

    assert (
        asyncio.run(asyncio.wait_for(go(), timeout=5)) > 10
    )  # la boucle a continué pendant le watch


# ── DEC-044 : CIS-010 (secrets en clair dans l'env) et CIS-008/012 (Ingress -> API) ──


def _env(name, value=None, value_from=None):
    return SimpleNamespace(name=name, value=value, value_from=value_from)


def test_literal_secret_env_var_is_detected_without_its_value():
    from packages.connectors.kubernetes.connector import _plaintext_secret_env_keys

    app = SimpleNamespace(
        name="app",
        env=[
            _env("DB_PASSWORD", "hunter2"),
            _env("API_TOKEN", value_from=SimpleNamespace(secret_key_ref="x")),
            _env("LOG_LEVEL", "debug"),
        ],
    )
    init = SimpleNamespace(name="init", env=[_env("AWS_SECRET_ACCESS_KEY", "abc")])
    pod = SimpleNamespace(spec=SimpleNamespace(containers=[app], init_containers=[init]))
    keys = _plaintext_secret_env_keys(pod)
    assert keys == ["app:DB_PASSWORD", "init:AWS_SECRET_ACCESS_KEY"]
    assert "hunter2" not in str(keys)


def test_mapper_pod_plaintext_secret_flag():
    mapper = KubernetesMapper(TENANT)
    flagged = mapper.map_pod(_pod_raw(plaintext_secret_env_keys=["app:DB_PASSWORD"]))
    clean = mapper.map_pod(_pod_raw(plaintext_secret_env_keys=[]))
    legacy_record = mapper.map_pod(_pod_raw())  # enregistrement d'avant DEC-044
    assert flagged.attributes["plaintext_secret"] is True
    assert clean.attributes["plaintext_secret"] is False
    assert "plaintext_secret" not in legacy_record.attributes


def _ingress_raw(**overrides) -> dict:
    raw = {
        "uid": "ing-uid",
        "name": "frontend",
        "namespace": "production",
        "namespace_uid": "ns-uid-production",
        "cluster_name": "acmecorp",
        "ingress_class": "traefik",
        "hosts": ["www.acmecorp.local"],
        "tls": False,
        "owner": None,
        "auth_annotations": [],
        "rate_limit_annotations": [],
        "traefik_middlewares": [],
    }
    raw.update(overrides)
    return raw


def test_ingress_without_auth_or_rate_limit_is_public_api_flagged_false():
    node = KubernetesMapper(TENANT).map_ingress(_ingress_raw())
    assert node.node_type == NodeType.API
    assert node.name == "production/frontend"
    assert node.attributes["is_public"] is True
    assert node.attributes["auth_required"] is False
    assert node.attributes["rate_limited"] is False


def test_ingress_with_nginx_annotations_is_protected():
    node = KubernetesMapper(TENANT).map_ingress(
        _ingress_raw(
            auth_annotations=["nginx.ingress.kubernetes.io/auth-url"],
            rate_limit_annotations=["nginx.ingress.kubernetes.io/limit-rps"],
        )
    )
    assert node.attributes["auth_required"] is True
    assert node.attributes["rate_limited"] is True


def test_ingress_with_resolved_traefik_middlewares():
    node = KubernetesMapper(TENANT).map_ingress(
        _ingress_raw(
            traefik_middlewares=[
                {"ref": "production-auth", "kinds": ["basicAuth"]},
                {"ref": "production-headers", "kinds": ["headers"]},
            ]
        )
    )
    assert node.attributes["auth_required"] is True
    assert node.attributes["rate_limited"] is False


def test_unresolvable_middleware_makes_capability_unknown_not_false():
    node = KubernetesMapper(TENANT).map_ingress(
        _ingress_raw(traefik_middlewares=[{"ref": "production-mystery", "kinds": None}])
    )
    assert node.attributes["auth_required"] is None
    assert node.attributes["rate_limited"] is None


def test_normalizer_ingress_produces_api_linked_to_namespace():
    raw = RawEvent(
        event_id="r-ing",
        tenant_id=TENANT,
        source="kubernetes",
        event_type=EventType.NODE_CREATED,
        timestamp=datetime.now(UTC),
        raw_data={"object_type": "ingress", **_ingress_raw()},
    )
    results = Normalizer().normalize(raw)
    api = next(r.node for r in results if r.node and r.node.node_type == NodeType.API)
    edges = [r.edge for r in results if r.edge]
    assert api.id == "kubernetes:ing-uid"
    assert [(e.edge_type, e.source_id) for e in edges] == [(EdgeType.MEMBER_OF, api.id)]


def _connector_with_middlewares(monkeypatch, middlewares: dict):
    _fake_api(monkeypatch)

    class FakeCustom:
        def get_namespaced_custom_object(self, group, version, namespace, plural, name):
            key = (namespace, name)
            if group != "traefik.io" or key not in middlewares:
                raise RuntimeError("404")
            return {"spec": middlewares[key]}

    monkeypatch.setattr(connector_mod.client, "CustomObjectsApi", FakeCustom)
    return KubernetesConnector(TENANT, kubeconfig_path="unused")


def _ingress_obj(annotations: dict):
    return SimpleNamespace(
        metadata=SimpleNamespace(
            uid="ing-uid",
            name="frontend",
            namespace="prod-eu",
            annotations=annotations,
            labels={"owner": "team-web"},
        ),
        spec=SimpleNamespace(
            ingress_class_name="traefik",
            rules=[SimpleNamespace(host="www.acmecorp.local")],
            tls=None,
        ),
    )


def test_ingress_record_resolves_traefik_middleware_with_dashed_namespace(monkeypatch):
    """ "<ns>-<nom>" est ambigu : prod-eu-auth = namespace prod-eu + middleware auth."""
    conn = _connector_with_middlewares(
        monkeypatch, {("prod-eu", "auth"): {"basicAuth": {"secret": "users"}}}
    )
    ing = _ingress_obj(
        {"traefik.ingress.kubernetes.io/router.middlewares": "prod-eu-auth@kubernetescrd"}
    )
    record = conn._ingress_record(ing, "ns-uid", ["prod", "prod-eu"])
    assert record["traefik_middlewares"] == [{"ref": "prod-eu-auth", "kinds": ["basicAuth"]}]
    assert record["owner"] == "team-web"
    assert KubernetesMapper(TENANT).map_ingress(record).attributes["auth_required"] is True


def test_ingress_record_follows_traefik_chain(monkeypatch):
    conn = _connector_with_middlewares(
        monkeypatch,
        {
            ("prod-eu", "secure"): {"chain": {"middlewares": [{"name": "limit"}]}},
            ("prod-eu", "limit"): {"rateLimit": {"average": 100}},
        },
    )
    ing = _ingress_obj(
        {"traefik.ingress.kubernetes.io/router.middlewares": "prod-eu-secure@kubernetescrd"}
    )
    record = conn._ingress_record(ing, "ns-uid", ["prod-eu"])
    assert KubernetesMapper(TENANT).map_ingress(record).attributes["rate_limited"] is True


def test_ingress_record_never_keeps_annotation_values(monkeypatch):
    conn = _connector_with_middlewares(monkeypatch, {})
    ing = _ingress_obj(
        {
            "nginx.ingress.kubernetes.io/auth-url": "https://user:pass@auth.internal/verify",
            "some.other/annotation": "x",
        }
    )
    record = conn._ingress_record(ing, "ns-uid", ["prod-eu"])
    assert record["auth_annotations"] == ["nginx.ingress.kubernetes.io/auth-url"]
    assert "user:pass" not in str(record)


def test_pull_full_emits_ingress_after_pods(monkeypatch):
    _fake_api(monkeypatch)

    class FakeNetworking:
        def list_ingress_for_all_namespaces(self):
            ing = _ingress_obj({})
            ing.metadata.namespace = "production"
            return SimpleNamespace(items=[ing])

    monkeypatch.setattr(connector_mod.client, "NetworkingV1Api", FakeNetworking)
    events = asyncio.run(KubernetesConnector(TENANT, kubeconfig_path="unused").pull_full())
    types = [e.raw_data["object_type"] for e in events]
    assert types == ["cluster", "node", "namespace", "pod", "ingress"]
    assert events[-1].raw_data["namespace_uid"] == "ns-uid-production"


def test_pull_full_survives_ingress_listing_failure(monkeypatch):
    _fake_api(monkeypatch)

    class Forbidden:
        def list_ingress_for_all_namespaces(self):
            raise RuntimeError("403 Forbidden")

    monkeypatch.setattr(connector_mod.client, "NetworkingV1Api", Forbidden)
    events = asyncio.run(KubernetesConnector(TENANT, kubeconfig_path="unused").pull_full())
    assert [e.raw_data["object_type"] for e in events] == ["cluster", "node", "namespace", "pod"]
