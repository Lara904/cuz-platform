# packages/connectors/kubernetes/rbac.py
"""DEC-052 : autorisations RBAC Kubernetes -> qui peut faire quoi, où.

Fonctions pures : le connecteur leur passe les objets RBAC lus via l'API (lecture seule,
ClusterRole cuz-reader), le mapper en fait des nœuds/arêtes.

Modèle (important) : un même rôle peut être accordé à un compte sur TOUT le cluster
(ClusterRoleBinding) et à un autre sur UN namespace (RoleBinding vers un ClusterRole).
Relier le rôle à ses deux portées ferait croire que le second atteint tout le cluster. Le
nœud ROLE représente donc une ATTRIBUTION : (rôle, portée). Deux bindings qui accordent le
même rôle sur la même portée donnent le même nœud -- mêmes droits, même endroit.

Permissions dangereuses reconnues (verbes `*` et ressources `*` / `<ressource>/*` gérés) :
- wildcard         : tous les verbes sur toutes les ressources (cluster-admin) ;
- rbac_escalation  : créer/modifier des rôles ou des bindings, ou verbes escalate/bind ;
- impersonate      : se faire passer pour un autre utilisateur / groupe / compte ;
- read_secrets     : lire les Secrets ;
- exec_pods        : exec / attach dans un pod ;
- create_workloads : créer des pods ou des contrôleurs (permet de monter un Secret ou un
                     compte privilégié) ;
- node_proxy       : nodes/proxy (accès au kubelet).
is_admin = wildcard, rbac_escalation ou impersonate : chacun suffit à prendre le contrôle
de la portée. Les autres sont signalées (`dangerous_permissions`) sans faire un admin.
"""

from __future__ import annotations

from typing import Any

BOOTSTRAP_ANNOTATION = "rbac.authorization.kubernetes.io/autoupdate"

_RBAC_GROUP = "rbac.authorization.k8s.io"
_WORKLOADS = {
    "": ("pods",),
    "apps": ("deployments", "daemonsets", "statefulsets", "replicasets"),
    "batch": ("jobs", "cronjobs"),
}
ADMIN_CAPABILITIES = frozenset({"wildcard", "rbac_escalation", "impersonate"})


def _covers(values: list[str] | None, wanted: str) -> bool:
    return any(v == "*" or v == wanted for v in (values or []))


def _covers_resource(resources: list[str] | None, wanted: str) -> bool:
    base = wanted.split("/", 1)[0]
    return any(r == "*" or r == wanted or r == f"{base}/*" for r in (resources or []))


def _grants(rule: dict[str, Any], group: str, resource: str, verbs: tuple[str, ...]) -> bool:
    return (
        _covers(rule.get("api_groups"), group)
        and _covers_resource(rule.get("resources"), resource)
        and any(_covers(rule.get("verbs"), v) for v in verbs)
    )


def dangerous_permissions(rules: list[dict[str, Any]]) -> list[str]:
    found: set[str] = set()
    for rule in rules:
        if (
            _covers(rule.get("verbs"), "*")
            and "*" in (rule.get("resources") or [])
            and _covers(rule.get("api_groups"), "*")
        ):
            found.add("wildcard")
        for res in ("roles", "clusterroles", "rolebindings", "clusterrolebindings"):
            if _grants(rule, _RBAC_GROUP, res, ("create", "update", "patch", "escalate", "bind")):
                found.add("rbac_escalation")
        for res in ("users", "groups", "serviceaccounts"):
            if _grants(rule, "", res, ("impersonate",)):
                found.add("impersonate")
        if _grants(rule, "", "secrets", ("get", "list", "watch")):
            found.add("read_secrets")
        if _grants(rule, "", "pods/exec", ("create", "get")) or _grants(
            rule, "", "pods/attach", ("create", "get")
        ):
            found.add("exec_pods")
        for group, resources in _WORKLOADS.items():
            if any(_grants(rule, group, r, ("create",)) for r in resources):
                found.add("create_workloads")
        if _grants(rule, "", "nodes/proxy", ("get", "create")):
            found.add("node_proxy")
    return sorted(found)


def is_admin(permissions: list[str]) -> bool:
    return bool(ADMIN_CAPABILITIES.intersection(permissions))


def is_bootstrap(metadata_annotations: dict[str, str] | None) -> bool:
    """Politique d'amorçage recréée par l'API server lui-même (system:*) : configuration
    de la plateforme, pas du client -- écartée (sinon des dizaines de nœuds `system:`)."""
    return (metadata_annotations or {}).get(BOOTSTRAP_ANNOTATION) == "true"


def grant_external_id(role_kind: str, role_name: str, namespace: str | None) -> str:
    scope = f"ns/{namespace}" if namespace else "cluster"
    return f"grant/{scope}/{role_kind}/{role_name}"


def subject_external_id(subject: dict[str, Any], binding_namespace: str | None) -> str | None:
    kind = subject.get("kind")
    name = subject.get("name")
    if not name:
        return None
    if kind == "ServiceAccount":
        return f"sa/{subject.get('namespace') or binding_namespace}/{name}"
    if kind == "User":
        return f"user/{name}"
    if kind == "Group":
        return f"group/{name}"
    return None
