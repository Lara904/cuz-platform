# packages/connectors/kubernetes/connector.py
"""Connecteur Kubernetes (P2.1).

RÈGLE 1 : lecture seule (ClusterRole cuz-reader), jamais d'écriture directe dans Neo4j.
Chaque pod est émis avec le uid de son namespace et le nom du cluster : pod, namespace et
cluster partent dans le même message, donc leurs arêtes ne dépendent pas de l'ordre
d'arrivée entre messages.
"""

import asyncio
import logging
import threading
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from typing import Any, cast

from kubernetes import client, config, watch

from packages.connectors.kubernetes.rbac import is_bootstrap
from packages.core.interfaces.connector import IConnector
from packages.core.models.events import EventType, RawEvent
from packages.core.secret_detection import is_secret_key

logger = logging.getLogger(__name__)

WATCH_QUEUE_SIZE = 1000  # borne la mémoire : au-delà, le thread du watch attend (contre-pression)

# CIS-008/012 (DEC-044) : annotations Ingress pertinentes, seules conservées (jamais toutes les
# annotations : elles peuvent elles-mêmes contenir des valeurs sensibles).
NGINX_AUTH_ANNOTATIONS = (
    "nginx.ingress.kubernetes.io/auth-url",
    "nginx.ingress.kubernetes.io/auth-type",
    "nginx.ingress.kubernetes.io/auth-tls-secret",
)
NGINX_RATE_LIMIT_ANNOTATIONS = (
    "nginx.ingress.kubernetes.io/limit-rps",
    "nginx.ingress.kubernetes.io/limit-rpm",
    "nginx.ingress.kubernetes.io/limit-connections",
    "nginx.ingress.kubernetes.io/global-rate-limit",
)
TRAEFIK_MIDDLEWARES_ANNOTATION = "traefik.ingress.kubernetes.io/router.middlewares"
# Traefik v3 (traefik.io) puis v2 historique (traefik.containo.us) -- k3d embarque Traefik.
TRAEFIK_CRD_GROUPS = ("traefik.io", "traefik.containo.us")
MIDDLEWARE_CHAIN_MAX_DEPTH = 3


class KubernetesRBACScanError(RuntimeError):
    """RBAC illisible : le scan Kubernetes échoue explicitement (jamais un inventaire de
    droits vide présenté comme complet -- cf. DEC-052, même principe que DEC-049)."""


def _plaintext_secret_env_keys(pod: Any) -> list[str]:
    """CIS-010 (DEC-044) : variables d'environnement à valeur LITTÉRALE dont le nom évoque un
    secret (`DB_PASSWORD=...` en dur dans le manifeste, au lieu d'un valueFrom secretKeyRef).
    Seuls `conteneur:VARIABLE` sont renvoyés, jamais la valeur."""
    keys = []
    spec = pod.spec
    containers = list(spec.containers or []) + list(getattr(spec, "init_containers", None) or [])
    for c in containers:
        for env in getattr(c, "env", None) or []:
            if env.value_from is None and env.value and is_secret_key(env.name):
                keys.append(f"{c.name}:{env.name}")
    return sorted(keys)


def _owner_deployment(pod: Any) -> str | None:
    """Deployment propriétaire : ReplicaSet « <deploy>-<hash> » → <deploy>. None si pod nu."""
    for ref in pod.metadata.owner_references or []:
        if ref.kind == "ReplicaSet" and "-" in ref.name:
            return cast(str, ref.name.rsplit("-", 1)[0])
    return None


class KubernetesConnector(IConnector):
    def __init__(
        self,
        tenant_id: str,
        kubeconfig_path: str,
        cluster_name: str = "acmecorp",
        scan_rbac: bool = True,
    ):
        super().__init__(tenant_id, {})
        self.cluster_name = cluster_name
        config.load_kube_config(config_file=kubeconfig_path)  # type: ignore[no-untyped-call, unused-ignore]  # stubs kubernetes sans annotations
        self.core_v1 = client.CoreV1Api()
        self.networking_v1 = client.NetworkingV1Api()
        self.custom_api = client.CustomObjectsApi()
        self.rbac_v1 = client.RbacAuthorizationV1Api()
        # DEC-052 : RBAC (ClusterRole cuz-reader étendu, lecture seule)
        self.scan_rbac = scan_rbac

    async def test_connection(self) -> bool:
        try:
            self.core_v1.list_namespace(limit=1)
            return True
        except Exception:
            return False

    @staticmethod
    def _pod_is_public_exposed(pod: Any, services: list[dict[str, Any]]) -> bool:
        """Exposé publiquement = sélectionné par un Service LoadBalancer ou NodePort."""
        pod_labels = pod.metadata.labels or {}
        for svc in services:
            if svc["type"] not in ("LoadBalancer", "NodePort"):
                continue
            selector = svc.get("selector") or {}
            if selector and all(pod_labels.get(k) == v for k, v in selector.items()):
                return True
        return False

    def _list_services(self, namespace: str) -> list[dict[str, Any]]:
        return [
            {"name": s.metadata.name, "type": s.spec.type, "selector": s.spec.selector}
            for s in cast(list[Any], self.core_v1.list_namespaced_service(namespace).items)
        ]

    def _pod_record(
        self, pod: Any, namespace: str, namespace_uid: str, services: list[dict[str, Any]]
    ) -> dict[str, Any]:
        """Enregistrement d'un pod, identique pour pull_full et le watch : le normalizer n'a qu'une forme."""
        containers = pod.spec.containers or []
        return {
            "uid": pod.metadata.uid,
            "name": pod.metadata.name,
            "namespace": namespace,
            "namespace_uid": namespace_uid,
            "cluster_name": self.cluster_name,
            "node_name": pod.spec.node_name,
            "privileged": any(
                c.security_context and c.security_context.privileged for c in containers
            ),
            "run_as_root": any(
                c.security_context and c.security_context.run_as_user == 0 for c in containers
            ),
            "images": [c.image for c in containers],
            "labels": pod.metadata.labels or {},
            "owner_deployment": _owner_deployment(pod),
            "is_public_exposed": self._pod_is_public_exposed(pod, services),
            "phase": pod.status.phase,
            "plaintext_secret_env_keys": _plaintext_secret_env_keys(pod),
            # DEC-052 : identité du pod (compte de service) et montage de son jeton
            "service_account": getattr(pod.spec, "service_account_name", None) or "default",
            "automount_token": getattr(pod.spec, "automount_service_account_token", None),
        }

    def _resolve_traefik_middleware(
        self, namespace: str, name: str, depth: int = 0
    ) -> list[str] | None:
        """Types de middleware Traefik (clés de spec : basicAuth, rateLimit...). None si le
        CRD n'est pas lisible (absent, 403, 404) : on ne conclut jamais à l'absence d'auth
        sur un middleware qu'on n'a pas pu lire."""
        for group in TRAEFIK_CRD_GROUPS:
            try:
                obj = cast(
                    dict[str, Any],
                    self.custom_api.get_namespaced_custom_object(
                        group, "v1alpha1", namespace, "middlewares", name
                    ),
                )
            except Exception:
                continue
            spec = obj.get("spec") or {}
            kinds = list(spec.keys())
            chain = (spec.get("chain") or {}).get("middlewares") or []
            if chain:
                if depth >= MIDDLEWARE_CHAIN_MAX_DEPTH:
                    return None
                for link in chain:
                    sub = self._resolve_traefik_middleware(
                        link.get("namespace") or namespace, link["name"], depth + 1
                    )
                    if sub is None:
                        return None
                    kinds.extend(sub)
            return kinds
        return None

    def _ingress_record(
        self, ing: Any, namespace_uid: str, known_namespaces: list[str]
    ) -> dict[str, Any]:
        annotations = ing.metadata.annotations or {}
        middlewares = []
        for ref in filter(None, (annotations.get(TRAEFIK_MIDDLEWARES_ANNOTATION) or "").split(",")):
            ref = ref.strip().split("@", 1)[0]  # "<ns>-<nom>@kubernetescrd"
            # "<ns>-<nom>" est ambigu si l'un des deux contient un tiret : on prend le plus
            # long namespace connu qui préfixe la référence.
            candidates = [ns for ns in known_namespaces if ref.startswith(f"{ns}-")]
            if not candidates:
                middlewares.append({"ref": ref, "kinds": None})
                continue
            ns = max(candidates, key=len)
            kinds = self._resolve_traefik_middleware(ns, ref[len(ns) + 1 :])
            middlewares.append({"ref": ref, "kinds": kinds})
        rules = ing.spec.rules or []
        return {
            "uid": ing.metadata.uid,
            "name": ing.metadata.name,
            "namespace": ing.metadata.namespace,
            "namespace_uid": namespace_uid,
            "cluster_name": self.cluster_name,
            "ingress_class": ing.spec.ingress_class_name,
            "hosts": sorted({r.host for r in rules if r.host}),
            "tls": bool(ing.spec.tls),
            "owner": (ing.metadata.labels or {}).get("owner"),
            "auth_annotations": sorted(a for a in NGINX_AUTH_ANNOTATIONS if a in annotations),
            "rate_limit_annotations": sorted(
                a for a in NGINX_RATE_LIMIT_ANNOTATIONS if a in annotations
            ),
            "traefik_middlewares": middlewares,
        }

    def _ingress_events(self, namespace_uids: dict[str, str]) -> list[RawEvent]:
        """CIS-008/012 (DEC-044). Lecture seule (ClusterRole cuz-reader étendu aux ingresses et
        middlewares). Échec de listing (RBAC) : journalisé, aucun nœud API émis."""
        try:
            ingresses = cast(list[Any], self.networking_v1.list_ingress_for_all_namespaces().items)
        except Exception as e:
            logger.warning("Ingresses non collectés (%s) : CIS-008/CIS-012 sans données.", e)
            return []
        known = list(namespace_uids)
        return [
            self._wrap(
                "ingress",
                self._ingress_record(ing, namespace_uids.get(ing.metadata.namespace, ""), known),
            )
            for ing in ingresses
            if ing.metadata.namespace in namespace_uids
        ]

    async def pull_full(self) -> list[RawEvent]:
        events: list[RawEvent] = [self._wrap("cluster", {"name": self.cluster_name})]
        for node in cast(list[Any], self.core_v1.list_node().items):  # nœuds du cluster → SERVER
            events.append(
                self._wrap(
                    "node",
                    {
                        "name": node.metadata.name,
                        "uid": node.metadata.uid,
                        "cluster_name": self.cluster_name,
                    },
                )
            )
        namespace_uids: dict[str, str] = {}
        for ns in cast(list[Any], self.core_v1.list_namespace().items):
            ns_name = ns.metadata.name
            namespace_uids[ns_name] = ns.metadata.uid
            ns_raw = {"name": ns_name, "uid": ns.metadata.uid, "cluster_name": self.cluster_name}
            events.append(self._wrap("namespace", ns_raw))
            services = self._list_services(ns_name)
            for pod in cast(list[Any], self.core_v1.list_namespaced_pod(ns_name).items):
                events.append(
                    self._wrap("pod", self._pod_record(pod, ns_name, ns.metadata.uid, services))
                )
        # Ingresses : pull_full uniquement (réconciliation), pas de watch -- limite assumée,
        # un ingress modifié est pris en compte au prochain pull_full.
        events.extend(self._ingress_events(namespace_uids))
        if self.scan_rbac:
            events.extend(self._rbac_events(namespace_uids))
        return events

    @staticmethod
    def _rules(role: Any) -> list[dict[str, Any]]:
        return [
            {
                "api_groups": list(r.api_groups or []),
                "resources": list(r.resources or []),
                "verbs": list(r.verbs or []),
            }
            for r in (role.rules or [])
        ]

    def _rbac_events(self, namespace_uids: dict[str, str]) -> list[RawEvent]:
        """DEC-052 : une attribution RBAC (binding) par message, avec les règles du rôle
        référencé, ses sujets et sa portée (cluster ou namespace + uid) : le normalizer pose
        nœuds et arêtes sans dépendre d'un autre message. Bindings d'amorçage écartés."""
        try:
            cluster_roles = {
                r.metadata.name: self._rules(r)
                for r in cast(list[Any], self.rbac_v1.list_cluster_role().items)
            }
            roles = {
                (r.metadata.namespace, r.metadata.name): self._rules(r)
                for r in cast(list[Any], self.rbac_v1.list_role_for_all_namespaces().items)
            }
            bindings: list[tuple[str, Any]] = [
                ("ClusterRoleBinding", b)
                for b in cast(list[Any], self.rbac_v1.list_cluster_role_binding().items)
            ]
            bindings += [
                ("RoleBinding", b)
                for b in cast(list[Any], self.rbac_v1.list_role_binding_for_all_namespaces().items)
            ]
        except Exception as e:
            raise KubernetesRBACScanError(
                f"RBAC illisible ({type(e).__name__}: {e}) -- appliquer k8s/rbac/cuz-reader.yaml "
                "(lecture des rôles et bindings), ou K8S_SCAN_RBAC=false pour s'en passer"
            ) from e
        events, skipped = [], 0
        for kind, b in bindings:
            if is_bootstrap(b.metadata.annotations):
                skipped += 1
                continue
            ns = b.metadata.namespace if kind == "RoleBinding" else None
            ref = b.role_ref
            rules = (
                cluster_roles.get(ref.name)
                if ref.kind == "ClusterRole"
                else roles.get((ns, ref.name))
            )
            events.append(
                self._wrap(
                    "rbac_binding",
                    {
                        "binding_kind": kind,
                        "binding_name": b.metadata.name,
                        "namespace": ns,
                        "namespace_uid": namespace_uids.get(ns) if ns else None,
                        "cluster_name": self.cluster_name,
                        "role_kind": ref.kind,
                        "role_name": ref.name,
                        "role_rules": rules,  # None : rôle référencé introuvable
                        "subjects": [
                            {"kind": s.kind, "name": s.name, "namespace": s.namespace}
                            for s in (b.subjects or [])
                        ],
                    },
                )
            )
        logger.info(
            "RBAC : %d attribution(s) émise(s), %d d'amorçage écartée(s)", len(events), skipped
        )
        return events

    async def subscribe_events(self) -> AsyncIterator[RawEvent]:
        """Watch des pods en temps réel. Le watch du client Kubernetes est synchrone : il tourne dans un
        thread et alimente une file bornée, sinon il gèlerait tous les autres flux de la boucle asyncio.
        Chaque événement porte l'enregistrement COMPLET du pod (même forme que pull_full).
        DELETED n'est pas publié : le graphe ne supprime jamais de nœud, la fraîcheur décroît
        (stale-detection P1.14). Un watch interrompu repart après 5 s ; le replay ADDED est idempotent."""
        loop = asyncio.get_running_loop()
        queue: asyncio.Queue[RawEvent] = asyncio.Queue(maxsize=WATCH_QUEUE_SIZE)
        stop = threading.Event()
        watcher = watch.Watch()  # type: ignore[no-untyped-call, unused-ignore]  # stubs kubernetes sans annotations
        namespace_uids: dict[str, str] = {}

        def namespace_uid(name: str) -> str:
            if name not in namespace_uids:
                namespace_uids[name] = cast(Any, self.core_v1.read_namespace(name)).metadata.uid
            return namespace_uids[name]

        def run_watch() -> None:
            while not stop.is_set():
                try:
                    for event in watcher.stream(  # type: ignore[no-untyped-call, unused-ignore]  # stubs kubernetes sans annotations
                        self.core_v1.list_pod_for_all_namespaces, timeout_seconds=60
                    ):
                        if stop.is_set():
                            return
                        if event["type"] not in ("ADDED", "MODIFIED"):
                            continue
                        pod = event["object"]
                        ns = pod.metadata.namespace
                        record = self._pod_record(
                            pod, ns, namespace_uid(ns), self._list_services(ns)
                        )
                        asyncio.run_coroutine_threadsafe(
                            queue.put(self._wrap("pod", record)), loop
                        ).result()
                except Exception as e:  # coupure API, 410 Gone... : on repart
                    logger.warning("watch pods interrompu (%s), reprise dans 5 s", e)
                    stop.wait(5)

        threading.Thread(target=run_watch, name="k8s-pod-watch", daemon=True).start()
        try:
            while True:
                yield await queue.get()
        finally:
            stop.set()
            watcher.stop()  # type: ignore[no-untyped-call, unused-ignore]  # stubs kubernetes sans annotations

    def _wrap(self, object_type: str, data: dict[str, Any]) -> RawEvent:
        return RawEvent(
            event_id=str(uuid.uuid4()),
            tenant_id=self.tenant_id,
            source="kubernetes",
            event_type=EventType.NODE_CREATED,
            timestamp=datetime.now(UTC),
            raw_data={"object_type": object_type, **data},
        )
