# packages/connectors/kubernetes/mapper.py
from datetime import UTC, datetime
from typing import Any

from packages.connectors.kubernetes.rbac import (
    dangerous_permissions,
    grant_external_id,
    is_admin,
    subject_external_id,
)
from packages.core.models.edge import CuzEdge
from packages.core.models.enums import EdgeType, NodeType
from packages.core.models.node import CuzNode
from packages.core.scoring import compute_confidence, compute_freshness


def _node(
    tenant_id: str,
    node_type: NodeType,
    name: str,
    external_id: str,
    attributes: dict[str, Any],
    tags: dict[str, Any],
) -> CuzNode:
    last_seen = datetime.now(UTC)
    return CuzNode(
        tenant_id=tenant_id,
        node_type=node_type,
        name=name,
        external_id=external_id,
        external_ids={"kubernetes": external_id},
        confidence_score=compute_confidence(["kubernetes"]),
        freshness_score=compute_freshness(node_type, last_seen),
        sources=["kubernetes"],
        last_seen=last_seen,
        attributes=attributes,
        tags={"source": "kubernetes", **tags},
    )


# Clés de spec d'un Middleware Traefik qui authentifient / limitent le débit.
TRAEFIK_AUTH_KINDS = frozenset({"basicAuth", "digestAuth", "forwardAuth"})
TRAEFIK_RATE_LIMIT_KINDS = frozenset({"rateLimit"})


def _plaintext_secret_attributes(raw: dict[str, Any]) -> dict[str, Any]:
    """CIS-010 : enregistrement d'un connecteur antérieur (sans le champ) -> rien de posé,
    plaintext_secret reste absent plutôt que faussement False."""
    keys = raw.get("plaintext_secret_env_keys")
    if keys is None:
        return {}
    return {"plaintext_secret": bool(keys), "plaintext_secret_keys": list(keys)}


def _ingress_capability(
    raw: dict[str, Any], annotation_field: str, traefik_kinds: frozenset[str]
) -> bool | None:
    """True si une annotation nginx ou un middleware Traefik résolu la fournit ; None si un
    middleware référencé n'a pas pu être lu et qu'aucun signal positif n'existe (inconnu) ;
    False seulement quand toute la configuration a été lue et ne la fournit pas."""
    if raw.get(annotation_field):
        return True
    unresolved = False
    for mw in raw.get("traefik_middlewares", []):
        kinds = mw.get("kinds")
        if kinds is None:
            unresolved = True
        elif traefik_kinds.intersection(kinds):
            return True
    return None if unresolved else False


def token_mounted(raw: dict[str, Any]) -> bool | None:
    """DEC-052 : le jeton du compte de service est-il monté dans le pod ?
    `automountServiceAccountToken` du pod : false -> non ; true -> oui ; absent -> défaut
    Kubernetes = oui, SAUF si le compte de service lui-même le désactive (non lu ici :
    sur-estimation assumée, jamais sous-estimation). None : enregistrement sans le champ."""
    if "service_account" not in raw:
        return None
    return raw.get("automount_token") is not False


class KubernetesMapper:
    def __init__(self, tenant_id: str):
        self.tenant_id = tenant_id

    def map_cluster(self, raw: dict[str, Any]) -> CuzNode:
        return _node(
            self.tenant_id,
            NodeType.CLUSTER,
            raw["name"],
            raw["name"],
            {"cluster_name": raw["name"]},
            {"object_type": "cluster"},
        )

    def map_node(self, raw: dict[str, Any]) -> CuzNode:
        """Nœud Kubernetes (worker ou control plane) → SERVER. external_id = nom du nœud,
        stable entre runs et résolvable depuis node_name d'un pod."""
        return _node(
            self.tenant_id,
            NodeType.SERVER,
            raw["name"],
            raw["name"],
            {"cluster_name": raw.get("cluster_name"), "k8s_uid": raw.get("uid")},
            {"object_type": "k8s_node"},
        )

    def map_namespace(self, raw: dict[str, Any]) -> CuzNode:
        return _node(
            self.tenant_id,
            NodeType.CLUSTER,
            f"{raw['cluster_name']}/{raw['name']}",
            raw["uid"],
            {"cluster_name": raw["cluster_name"], "namespace": raw["name"]},
            {"object_type": "namespace"},
        )

    def map_pod(self, raw: dict[str, Any]) -> CuzNode:
        return _node(
            self.tenant_id,
            NodeType.CONTAINER,
            raw["name"],
            raw["uid"],
            {
                "namespace": raw["namespace"],
                "cluster_name": raw["cluster_name"],
                "node_name": raw.get("node_name"),
                "privileged": raw.get("privileged", False),
                "run_as_root": raw.get("run_as_root", False),
                "images": raw.get("images", []),
                "is_public_exposed": raw.get("is_public_exposed", False),
                "phase": raw.get("phase"),
                "owner_deployment": raw.get("owner_deployment"),
                "service_account": raw.get("service_account"),
                "service_account_token_mounted": token_mounted(raw),
                **_plaintext_secret_attributes(raw),
            },
            {"object_type": "pod"},
        )

    def map_ingress(self, raw: dict[str, Any]) -> CuzNode:
        """Ingress -> API (CIS-008/012, DEC-044). is_public=True : un Ingress est par
        définition le point d'entrée HTTP depuis l'extérieur du cluster (doc Kubernetes).
        auth_required/rate_limited ne portent QUE sur la configuration au niveau ingress ;
        une authentification faite par l'application elle-même n'est pas observable ici."""
        auth = _ingress_capability(raw, "auth_annotations", TRAEFIK_AUTH_KINDS)
        rate = _ingress_capability(raw, "rate_limit_annotations", TRAEFIK_RATE_LIMIT_KINDS)
        return _node(
            self.tenant_id,
            NodeType.API,
            f"{raw['namespace']}/{raw['name']}",
            raw["uid"],
            {
                "namespace": raw["namespace"],
                "cluster_name": raw["cluster_name"],
                "hosts": raw.get("hosts", []),
                "ingress_class": raw.get("ingress_class"),
                "tls": raw.get("tls"),
                "owner": raw.get("owner"),
                "is_public": True,
                "auth_required": auth,
                "rate_limited": rate,
                "traefik_middlewares": [m["ref"] for m in raw.get("traefik_middlewares", [])],
            },
            {"object_type": "ingress"},
        )

    def _edge(
        self,
        edge_type: EdgeType,
        source: CuzNode,
        target: CuzNode,
        sources: list[str],
        attributes: dict[str, Any] | None = None,
    ) -> CuzEdge:
        return CuzEdge(
            tenant_id=self.tenant_id,
            edge_type=edge_type,
            source_id=source.id,
            target_id=target.id,
            confidence_score=compute_confidence(sources),
            freshness_score=compute_freshness(source.node_type, datetime.now(UTC)),
            sources=sources,
            attributes=attributes or {},
        )

    def map_member_of_edge(self, child: CuzNode, parent: CuzNode) -> CuzEdge:
        """pod → namespace, namespace → cluster."""
        return self._edge(EdgeType.MEMBER_OF, child, parent, ["kubernetes"])

    def map_runs_on_edge(self, pod_node: CuzNode, cluster_node: CuzNode) -> CuzEdge:
        return self._edge(EdgeType.RUNS_ON, pod_node, cluster_node, ["kubernetes"])

    def map_affects_edge(self, vuln_node: CuzNode, pod_node: CuzNode) -> CuzEdge:
        """VULNERABILITY → CONTAINER, si le nom d'image du pod correspond au repo qui déclare la
        dépendance (convention AcmeCorp). Non produit pour legacy-job : son image est ubuntu:20.04."""
        return self._edge(
            EdgeType.AFFECTS,
            vuln_node,
            pod_node,
            ["kubernetes", "gitea"],
            {"resolution_method": "image_name_repo_match"},
        )

    def map_exposes_edge(self, pod_node: CuzNode, storage_node: CuzNode) -> CuzEdge:
        """CONTAINER exposé publiquement → STORAGE public. Dépend de is_public_exposed (Service)."""
        return self._edge(EdgeType.EXPOSES, pod_node, storage_node, ["kubernetes", "minio"])

    # ── DEC-052 : RBAC ───────────────────────────────────────────────────────
    def map_rbac_grant(self, raw: dict[str, Any]) -> CuzNode:
        """Attribution (rôle, portée) -> ROLE. Rôle référencé introuvable : aucun droit
        n'est supposé (role_missing=True, is_admin=False)."""
        ns = raw.get("namespace")
        rules = raw.get("role_rules")
        perms = dangerous_permissions(rules) if rules is not None else []
        scope = f"namespace {ns}" if ns else "cluster"
        return _node(
            self.tenant_id,
            NodeType.ROLE,
            f"{raw['role_name']} @ {scope}",
            grant_external_id(raw["role_kind"], raw["role_name"], ns),
            {
                "is_admin": is_admin(perms),
                "dangerous_permissions": perms,
                "identity_store": "kubernetes",
                "role_kind": raw["role_kind"],
                "role_name": raw["role_name"],
                "role_scope": "namespace" if ns else "cluster",
                "namespace": ns,
                "cluster_name": raw.get("cluster_name"),
                "role_missing": rules is None,
            },
            {"object_type": "rbac_grant"},
        )

    def map_rbac_subject(
        self, subject: dict[str, Any], binding_namespace: str | None
    ) -> CuzNode | None:
        """ServiceAccount -> SERVICE_ACCOUNT ; User / Group (identités du fournisseur
        d'authentification du cluster) -> USER / GROUP. Aucun attribut MFA : Kubernetes ne
        le connaît pas (jamais supposé). Aucune fusion par nom avec Entra (pas d'id fort)."""
        external = subject_external_id(subject, binding_namespace)
        if external is None:
            return None
        kind = subject["kind"]
        node_type = {
            "ServiceAccount": NodeType.SERVICE_ACCOUNT,
            "User": NodeType.USER,
            "Group": NodeType.GROUP,
        }[kind]
        name = external.split("/", 1)[1]
        return _node(
            self.tenant_id,
            node_type,
            name,
            external,
            {"identity_store": "kubernetes", "k8s_subject_kind": kind},
            {"object_type": f"rbac_{kind.lower()}"},
        )

    def map_runs_as_edge(self, pod: CuzNode, service_account: CuzNode) -> CuzEdge:
        """Pod -> compte de service dont il peut utiliser le jeton (posée seulement si le
        jeton est monté) : la compromission du pod donne les droits du compte."""
        return self._edge(
            EdgeType.RUNS_AS,
            pod,
            service_account,
            ["kubernetes"],
            {"token_mounted": True},
        )

    def map_has_role_edge(self, subject: CuzNode, grant: CuzNode, raw: dict[str, Any]) -> CuzEdge:
        binding = (
            f"{raw['namespace']}/{raw['binding_name']}"
            if raw.get("namespace")
            else raw["binding_name"]
        )
        return self._edge(
            EdgeType.HAS_ROLE,
            subject,
            grant,
            ["kubernetes"],
            {"binding_kind": raw["binding_kind"], "binding": binding},
        )

    def map_allows_edge(self, grant: CuzNode, scope: CuzNode) -> CuzEdge:
        """Attribution -> cluster ou namespace sur lequel elle s'applique."""
        return self._edge(
            EdgeType.ALLOWS,
            grant,
            scope,
            ["kubernetes"],
            {"dangerous_permissions": grant.attributes.get("dangerous_permissions", [])},
        )
