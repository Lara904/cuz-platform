"""DEC-052 : RBAC Kubernetes -> sujet -HAS_ROLE-> (rôle, portée) -ALLOWS-> cluster/namespace."""

import asyncio
from types import SimpleNamespace

import pytest

from packages.connectors.kubernetes import connector as connector_mod
from packages.connectors.kubernetes.connector import KubernetesConnector, KubernetesRBACScanError
from packages.connectors.kubernetes.rbac import dangerous_permissions, is_admin, is_bootstrap
from packages.core.models.enums import EdgeType, NodeType
from packages.ingestion.normalizer import Normalizer

TENANT = "acmecorp"


def _rule(groups, resources, verbs):
    return {"api_groups": groups, "resources": resources, "verbs": verbs}


# Règles réelles (abrégées) des ClusterRoles par défaut de Kubernetes
CLUSTER_ADMIN = [_rule(["*"], ["*"], ["*"])]
ADMIN = [
    _rule([""], ["pods", "secrets"], ["get", "list", "create", "delete"]),
    _rule(["rbac.authorization.k8s.io"], ["rolebindings", "roles"], ["create", "update", "get"]),
]
EDIT = [
    _rule([""], ["pods", "secrets"], ["get", "list", "watch", "create", "delete"]),
    _rule([""], ["pods/exec", "pods/attach"], ["create"]),
    _rule(["apps"], ["deployments"], ["create", "update"]),
]
VIEW = [_rule([""], ["pods", "services", "configmaps"], ["get", "list", "watch"])]


# ── évaluation des permissions ─────────────────────────────────────────────
def test_cluster_admin_is_wildcard_admin():
    perms = dangerous_permissions(CLUSTER_ADMIN)
    assert "wildcard" in perms and is_admin(perms)


def test_admin_role_escalates_through_rbac():
    perms = dangerous_permissions(ADMIN)
    assert "rbac_escalation" in perms and is_admin(perms)


def test_edit_role_is_dangerous_but_not_admin():
    perms = dangerous_permissions(EDIT)
    assert perms == ["create_workloads", "exec_pods", "read_secrets"]
    assert not is_admin(perms)


def test_view_role_has_no_dangerous_permission():
    assert dangerous_permissions(VIEW) == []


def test_impersonation_subresource_wildcards_and_node_proxy():
    assert "impersonate" in dangerous_permissions([_rule([""], ["users"], ["impersonate"])])
    assert "exec_pods" in dangerous_permissions([_rule([""], ["pods/*"], ["create"])])
    assert "node_proxy" in dangerous_permissions([_rule([""], ["nodes/proxy"], ["get"])])
    # même ressource, autre groupe d'API : jamais confondue
    assert dangerous_permissions([_rule(["example.com"], ["secrets"], ["get"])]) == []


def test_bootstrap_bindings_are_recognized():
    assert is_bootstrap({"rbac.authorization.kubernetes.io/autoupdate": "true"})
    assert not is_bootstrap(None) and not is_bootstrap({})


# ── connecteur (API RBAC simulée, objets du client Python officiel) ─────────
def _meta(name, namespace=None, annotations=None):
    return SimpleNamespace(
        name=name, namespace=namespace, annotations=annotations, uid=f"uid-{name}"
    )


def _role(name, rules, namespace=None):
    return SimpleNamespace(
        metadata=_meta(name, namespace),
        rules=[
            SimpleNamespace(api_groups=r["api_groups"], resources=r["resources"], verbs=r["verbs"])
            for r in rules
        ],
    )


def _binding(name, role_kind, role_name, subjects, namespace=None, bootstrap=False):
    annotations = {"rbac.authorization.kubernetes.io/autoupdate": "true"} if bootstrap else None
    return SimpleNamespace(
        metadata=_meta(name, namespace, annotations),
        role_ref=SimpleNamespace(kind=role_kind, name=role_name),
        subjects=[SimpleNamespace(kind=k, name=n, namespace=ns) for k, n, ns in subjects],
    )


class FakeRbac:
    fail = False

    def list_cluster_role(self):
        if self.fail:
            raise PermissionError("403 Forbidden")
        return SimpleNamespace(items=[_role("cluster-admin", CLUSTER_ADMIN), _role("edit", EDIT)])

    def list_role_for_all_namespaces(self):
        return SimpleNamespace(items=[_role("reader", VIEW, "production")])

    def list_cluster_role_binding(self):
        return SimpleNamespace(
            items=[
                _binding(
                    "cluster-admin",
                    "ClusterRole",
                    "cluster-admin",
                    [("Group", "system:masters", None)],
                    bootstrap=True,
                ),
                _binding(
                    "ci-admin",
                    "ClusterRole",
                    "cluster-admin",
                    [("ServiceAccount", "ci", "cuz-acmecorp")],
                ),
            ]
        )

    def list_role_binding_for_all_namespaces(self):
        return SimpleNamespace(
            items=[
                _binding(
                    "dev-admin",
                    "ClusterRole",
                    "cluster-admin",
                    [("User", "dev@acme", None)],
                    "production",
                ),
                _binding(
                    "app-edit",
                    "ClusterRole",
                    "edit",
                    [("ServiceAccount", "app", None)],
                    "production",
                ),
                _binding(
                    "ghost", "Role", "deleted-role", [("ServiceAccount", "app", None)], "production"
                ),
            ]
        )


@pytest.fixture
def connector(monkeypatch):
    ns = SimpleNamespace(metadata=SimpleNamespace(name="production", uid="ns-uid-production"))
    core = SimpleNamespace(
        list_node=lambda: SimpleNamespace(items=[]),
        list_namespace=lambda limit=None: SimpleNamespace(items=[ns]),
        list_namespaced_pod=lambda name: SimpleNamespace(items=[]),
        list_namespaced_service=lambda name: SimpleNamespace(items=[]),
    )
    monkeypatch.setattr(connector_mod.config, "load_kube_config", lambda config_file: None)
    monkeypatch.setattr(connector_mod.client, "CoreV1Api", lambda: core)
    monkeypatch.setattr(
        connector_mod.client,
        "NetworkingV1Api",
        lambda: SimpleNamespace(list_ingress_for_all_namespaces=lambda: SimpleNamespace(items=[])),
    )
    monkeypatch.setattr(connector_mod.client, "CustomObjectsApi", lambda: None)
    FakeRbac.fail = False
    monkeypatch.setattr(connector_mod.client, "RbacAuthorizationV1Api", FakeRbac)
    return KubernetesConnector(TENANT, kubeconfig_path="unused")


def test_rbac_events_skip_bootstrap_and_resolve_roles(connector):
    events = [
        e.raw_data
        for e in asyncio.run(connector.pull_full())
        if e.raw_data["object_type"] == "rbac_binding"
    ]
    assert [e["binding_name"] for e in events] == ["ci-admin", "dev-admin", "app-edit", "ghost"]
    by_name = {e["binding_name"]: e for e in events}
    assert by_name["dev-admin"]["namespace_uid"] == "ns-uid-production"
    assert by_name["dev-admin"]["role_rules"] == CLUSTER_ADMIN  # ClusterRole via RoleBinding
    assert by_name["ghost"]["role_rules"] is None  # rôle référencé introuvable


def test_unreadable_rbac_fails_the_scan(connector):
    FakeRbac.fail = True
    with pytest.raises(KubernetesRBACScanError, match="cuz-reader"):
        asyncio.run(connector.pull_full())


def test_rbac_scan_can_be_disabled(connector):
    FakeRbac.fail = True
    connector.scan_rbac = False
    assert all(
        e.raw_data["object_type"] != "rbac_binding" for e in asyncio.run(connector.pull_full())
    )


# ── normalisation : la portée d'une attribution n'est jamais élargie ────────
def test_same_role_cluster_wide_and_namespaced_gives_distinct_grants(connector):
    out = [ne for e in asyncio.run(connector.pull_full()) for ne in Normalizer().normalize(e)]
    nodes = {ne.node.id: ne.node for ne in out if ne.node}
    edges = [ne.edge for ne in out if ne.edge]
    has_role = {(e.source_id, e.target_id) for e in edges if e.edge_type == EdgeType.HAS_ROLE}
    allows = {(e.source_id, e.target_id) for e in edges if e.edge_type == EdgeType.ALLOWS}

    cluster_grant = "kubernetes:grant/cluster/ClusterRole/cluster-admin"
    ns_grant = "kubernetes:grant/ns/production/ClusterRole/cluster-admin"
    assert ("kubernetes:sa/cuz-acmecorp/ci", cluster_grant) in has_role
    assert ("kubernetes:user/dev@acme", ns_grant) in has_role
    assert (cluster_grant, "kubernetes:acmecorp") in allows
    assert (ns_grant, "kubernetes:ns-uid-production") in allows
    # dev@acme n'est relié qu'à l'attribution du namespace, jamais au cluster entier
    assert ("kubernetes:user/dev@acme", cluster_grant) not in has_role
    assert {t for s, t in allows if s == ns_grant} == {"kubernetes:ns-uid-production"}

    assert nodes[cluster_grant].attributes["is_admin"] is True
    assert nodes["kubernetes:grant/ns/production/ClusterRole/edit"].attributes["is_admin"] is False
    ghost = nodes["kubernetes:grant/ns/production/Role/deleted-role"]
    assert ghost.attributes["role_missing"] is True and ghost.attributes["is_admin"] is False
    # sujets : SA dans le namespace du binding quand il n'est pas précisé ; aucun MFA supposé
    app = nodes["kubernetes:sa/production/app"]
    assert app.node_type == NodeType.SERVICE_ACCOUNT
    dev = nodes["kubernetes:user/dev@acme"]
    assert dev.node_type == NodeType.USER and "has_mfa" not in dev.attributes
    assert not any("system:masters" in nid for nid in nodes)  # amorçage écarté
    assert all(e.source_id in nodes and e.target_id in nodes for e in edges)


# ── DEC-052 : pod -> compte de service (RUNS_AS) ───────────────────────────
def _pod_event(service_account="ci", automount=None, with_field=True):
    data = {
        "object_type": "pod",
        "uid": f"pod-{service_account}-{automount}",
        "name": f"job-{service_account}",
        "namespace": "cuz-acmecorp",
        "namespace_uid": "ns-uid-cuz",
        "cluster_name": "acmecorp",
        "node_name": None,
        "privileged": True,
    }
    if with_field:
        data.update({"service_account": service_account, "automount_token": automount})
    return connector_mod.KubernetesConnector._wrap(SimpleNamespace(tenant_id=TENANT), "pod", data)


def _runs_as(event):
    out = Normalizer().normalize(event)
    return {
        (ne.edge.source_id, ne.edge.target_id)
        for ne in out
        if ne.edge and ne.edge.edge_type == EdgeType.RUNS_AS
    }


def test_pod_runs_as_its_service_account_when_token_is_mounted():
    edges = _runs_as(_pod_event(automount=None))  # défaut Kubernetes : jeton monté
    assert edges == {("kubernetes:pod-ci-None", "kubernetes:sa/cuz-acmecorp/ci")}
    # même id que le sujet RBAC : le chemin pod -> compte -> rôle se forme dans le graphe


def test_no_link_when_token_is_not_mounted_or_unknown():
    assert _runs_as(_pod_event(automount=False)) == set()
    assert _runs_as(_pod_event(with_field=False)) == set()  # ancien connecteur : rien supposé


def test_pod_record_reads_service_account_and_automount(connector):
    spec = SimpleNamespace(
        containers=[],
        node_name=None,
        service_account_name="ci",
        automount_service_account_token=False,
    )
    pod = SimpleNamespace(
        metadata=SimpleNamespace(name="p", uid="u", labels={}, owner_references=[]),
        spec=spec,
        status=SimpleNamespace(phase="Running"),
    )
    record = connector._pod_record(pod, "ns", "ns-uid", [])
    assert record["service_account"] == "ci" and record["automount_token"] is False
