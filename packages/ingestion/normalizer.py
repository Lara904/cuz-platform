# packages/ingestion/normalizer.py
import uuid
from typing import Any

from packages.connectors.cloud_detection.mapper import CloudDetectionMapper
from packages.connectors.cloud_generic.mapper import CloudGenericMapper
from packages.connectors.cloud_generic.resources import (
    CloudAccount,
    CloudResource,
    CloudRoleAssignment,
)
from packages.connectors.crypto_scan.mapper import CryptoScanMapper
from packages.connectors.ea_tool.mapper import EAToolMapper
from packages.connectors.entra_id.mapper import EntraIDMapper
from packages.connectors.expense.mapper import ExpenseMapper
from packages.connectors.gitea.mapper import GiteaMapper
from packages.connectors.kubernetes.mapper import KubernetesMapper
from packages.connectors.minio_connector.mapper import MinIOMapper
from packages.connectors.network_egress.mapper import NetworkEgressMapper
from packages.connectors.network_physical.mapper import NetworkPhysicalMapper
from packages.connectors.observability.mapper import ObservabilityMapper
from packages.connectors.secrets_manager.mapper import SecretsManagerMapper
from packages.connectors.servicenow.mapper import ServiceNowMapper
from packages.connectors.terraform.mapper import TerraformMapper
from packages.connectors.vuln_scanner.mapper import VulnScannerMapper
from packages.core.models.edge import CuzEdge
from packages.core.models.events import MatchedEdge, NodeEnrichment, NormalizedEvent, RawEvent
from packages.core.models.node import CuzNode


class Normalizer:
    def __init__(self) -> None:
        self._mappers: dict[tuple[str, str], Any] = {}
        self._repo_node_cache: dict[
            tuple[str, Any], CuzNode | None
        ] = {}  # (tenant_id, repo_external_id) -> CuzNode

    def _get_mapper(self, source: str, tenant_id: str) -> Any:
        key = (source, tenant_id)
        if key not in self._mappers:
            if source == "servicenow":
                self._mappers[key] = ServiceNowMapper(tenant_id)
            elif source == "minio":
                self._mappers[key] = MinIOMapper(tenant_id)
            elif source == "entra_id":
                self._mappers[key] = EntraIDMapper(tenant_id)
            elif source == "gitea":
                self._mappers[key] = GiteaMapper(tenant_id)
            elif source == "terraform":
                self._mappers[key] = TerraformMapper(tenant_id)
            elif source == "kubernetes":
                self._mappers[key] = KubernetesMapper(tenant_id)
            elif source == "cloud_detection":
                self._mappers[key] = CloudDetectionMapper(tenant_id)
            elif source == "vuln_scanner":
                self._mappers[key] = VulnScannerMapper(tenant_id)
            elif source == "crypto_scan":
                self._mappers[key] = CryptoScanMapper(tenant_id)
            # DEC-053 : P2.19 à P2.24
            elif source == "network_egress":
                self._mappers[key] = NetworkEgressMapper(tenant_id)
            elif source == "expense":
                self._mappers[key] = ExpenseMapper(tenant_id)
            elif source == "cloud_generic":
                self._mappers[key] = CloudGenericMapper(tenant_id)
            elif source == "observability":
                self._mappers[key] = ObservabilityMapper(tenant_id)
            elif source == "network_physical":
                self._mappers[key] = NetworkPhysicalMapper(tenant_id)
            elif source == "ea_tool":
                self._mappers[key] = EAToolMapper(tenant_id)
            elif source == "secrets_manager":
                self._mappers[key] = SecretsManagerMapper(tenant_id)
        return self._mappers.get(key)

    @staticmethod
    def _stamp(node: CuzNode | None) -> CuzNode | None:
        """Id stable `{connector}:{external_id}` (CLAUDE.md). Un id aléatoire
        par exécution casse les MATCH par id des arêtes lors d'un rescan."""
        if node is not None:
            node.id = f"{node.sources[0]}:{node.external_id or node.name}"
        return node

    def normalize(self, raw: RawEvent) -> list[NormalizedEvent]:
        """Retourne une LISTE de NormalizedEvent (peut être vide) : un repo
        Gitea peut produire 1 événement nœud + N événements arête (une par
        dépendance). Changement de signature par rapport à la v1.0, qui
        retournait Optional[NormalizedEvent]."""
        mapper = self._get_mapper(raw.source, raw.tenant_id)
        if not mapper:
            return []

        results: list[NormalizedEvent] = []

        if raw.source == "servicenow":
            table = raw.raw_data["table"]
            record = raw.raw_data["record"]
            if table == "cmdb_rel_ci":
                # FIX-1 (P1.16) / P2.13bis : relation CMDB -> arête DEPENDS_ON,
                # jusqu'ici silencieusement ignorée (cf. mapper.map_relationship).
                edge = mapper.map_relationship(record)
                if edge:
                    results.append(self._wrap(raw, edge=edge))
            else:
                node = self._stamp(mapper.map_ci(table, record))
                if node:
                    results.append(self._wrap(raw, node=node))

        elif raw.source == "minio":
            if raw.raw_data.get("object_type") == "iam_user":
                # DEC-049 : compte + ses policies + arêtes HAS_ROLE/ALLOWS, dans le même
                # message (même partition, ordre préservé), comme les pods Kubernetes.
                data = raw.raw_data
                buckets = data.get("known_buckets", [])
                results.append(self._wrap(raw, node=self._stamp(mapper.map_iam_user(data))))
                for policy in data.get("policies", []):
                    role = self._stamp(mapper.map_policy(policy, buckets))
                    results.append(self._wrap(raw, node=role))
                    edge = mapper.map_has_role_edge(
                        data["access_key"], policy["name"], policy["granted_via"]
                    )
                    results.append(self._wrap(raw, edge=edge))
                    for allows in mapper.map_allows_edges(policy, buckets):
                        results.append(self._wrap(raw, edge=allows))
            else:
                node = self._stamp(mapper.map_bucket(raw.raw_data))
                results.append(self._wrap(raw, node=node))

        elif raw.source == "entra_id":
            obj_type = raw.raw_data.get("object_type")
            if obj_type == "user":
                node = self._stamp(mapper.map_user(raw.raw_data["record"]))
                results.append(self._wrap(raw, node=node))
            elif obj_type == "service_principal":
                node = self._stamp(mapper.map_service_principal(raw.raw_data["record"]))
                results.append(self._wrap(raw, node=node))
            elif obj_type == "group":
                # CIS-005 (DEC-044) : groupe + arêtes USER -> GROUP (membres directs), même
                # message donc même partition, comme les pods Kubernetes.
                group = self._stamp(mapper.map_group(raw.raw_data["record"]))
                results.append(self._wrap(raw, node=group))
                for user_id in raw.raw_data.get("member_user_ids", []):
                    edge = mapper.map_member_of_edge(user_id, raw.raw_data["record"]["id"])
                    results.append(self._wrap(raw, edge=edge))
            elif obj_type == "directory_role":
                # DEC-052 : rôle d'administration + arêtes HAS_ROLE de ses titulaires
                role = self._stamp(mapper.map_directory_role(raw.raw_data["record"]))
                results.append(self._wrap(raw, node=role))
                for member in raw.raw_data.get("members", []):
                    holder = mapper.map_role_holder_edge(member, raw.raw_data["record"])
                    if holder is not None:
                        results.append(self._wrap(raw, edge=holder))

        elif raw.source == "cloud_detection":
            record = raw.raw_data["record"]
            if raw.raw_data.get("object_type") == "alert":
                node = mapper.map_alert(record)
            else:
                node = mapper.map_recommendation(record)
            results.append(self._wrap(raw, node=self._stamp(node)))

        elif raw.source == "vuln_scanner":
            if raw.raw_data.get("object_type") == "cve_finding":
                node = self._stamp(mapper.map_cve(raw.raw_data["record"]))
                results.append(self._wrap(raw, node=node))

        elif raw.source == "crypto_scan":
            # protected_node_id vient déjà du connecteur (fait de configuration, pas une lecture
            # du graphe — cf. packages/connectors/crypto_scan/connector.py) : pas besoin de Neo4j
            # ici pour poser l'arête SECURES, même principe que gitea (node + edge, même event).
            if raw.raw_data.get("object_type") == "crypto_asset":
                crypto_node = self._stamp(mapper.map_crypto_asset(raw.raw_data))
                results.append(self._wrap(raw, node=crypto_node))
                edge = mapper.map_secures_edge(crypto_node, raw.raw_data["protected_node_id"])
                results.append(self._wrap(raw, edge=edge))

        elif raw.source == "kubernetes":
            # Un pod part avec son namespace et son cluster, et leurs arêtes : tout dans
            # le même message, donc même partition et ordre préservé (cf. clé de publication).
            obj = raw.raw_data.get("object_type")
            if obj == "node":
                results.append(self._wrap(raw, node=self._stamp(mapper.map_node(raw.raw_data))))
            elif obj == "cluster":
                results.append(self._wrap(raw, node=self._stamp(mapper.map_cluster(raw.raw_data))))
            elif obj == "namespace":
                cluster = self._stamp(mapper.map_cluster({"name": raw.raw_data["cluster_name"]}))
                namespace = self._stamp(mapper.map_namespace(raw.raw_data))
                results.append(self._wrap(raw, node=cluster))
                results.append(self._wrap(raw, node=namespace))
                results.append(self._wrap(raw, edge=mapper.map_member_of_edge(namespace, cluster)))
            elif obj == "pod":
                data = raw.raw_data
                cluster = self._stamp(mapper.map_cluster({"name": data["cluster_name"]}))
                namespace = self._stamp(
                    mapper.map_namespace(
                        {
                            "name": data["namespace"],
                            "uid": data["namespace_uid"],
                            "cluster_name": data["cluster_name"],
                        }
                    )
                )
                pod = self._stamp(mapper.map_pod(data))
                nodes = [cluster, namespace, pod]
                # Le SERVER du node_name est ré-émis avec le pod : pas de dépendance d'ordre
                if data.get("node_name"):
                    server = self._stamp(
                        mapper.map_node(
                            {"name": data["node_name"], "cluster_name": data["cluster_name"]}
                        )
                    )
                    nodes.append(server)
                for node in nodes:
                    results.append(self._wrap(raw, node=node))
                results.append(self._wrap(raw, edge=mapper.map_member_of_edge(pod, namespace)))
                results.append(self._wrap(raw, edge=mapper.map_member_of_edge(namespace, cluster)))
                results.append(self._wrap(raw, edge=mapper.map_runs_on_edge(pod, cluster)))
                if data.get("node_name"):
                    results.append(self._wrap(raw, edge=mapper.map_runs_on_edge(pod, server)))
                # DEC-052 : pod -> compte de service (même id que le sujet RBAC), si jeton monté
                if pod is not None and pod.attributes.get("service_account_token_mounted"):
                    sa = self._stamp(
                        mapper.map_rbac_subject(
                            {"kind": "ServiceAccount", "name": data["service_account"]},
                            data["namespace"],
                        )
                    )
                    if sa is not None:
                        results.append(self._wrap(raw, node=sa))
                        results.append(self._wrap(raw, edge=mapper.map_runs_as_edge(pod, sa)))

            elif obj == "ingress":
                # CIS-008/012 (DEC-044) : Ingress -> API, rattaché à son namespace comme un pod.
                data = raw.raw_data
                cluster = self._stamp(mapper.map_cluster({"name": data["cluster_name"]}))
                namespace = self._stamp(
                    mapper.map_namespace(
                        {
                            "name": data["namespace"],
                            "uid": data["namespace_uid"],
                            "cluster_name": data["cluster_name"],
                        }
                    )
                )
                api = self._stamp(mapper.map_ingress(data))
                for node in (cluster, namespace, api):
                    results.append(self._wrap(raw, node=node))
                results.append(self._wrap(raw, edge=mapper.map_member_of_edge(api, namespace)))

            elif obj == "rbac_binding":
                # DEC-052 : attribution RBAC -> sujets -HAS_ROLE-> (rôle, portée) -ALLOWS->
                # cluster ou namespace. Tout dans le même message, comme un pod.
                data = raw.raw_data
                cluster = self._stamp(mapper.map_cluster({"name": data["cluster_name"]}))
                results.append(self._wrap(raw, node=cluster))
                scope = cluster
                if data.get("namespace"):
                    if not data.get("namespace_uid"):
                        return results  # namespace inconnu du scan : aucune portée inventée
                    scope = self._stamp(
                        mapper.map_namespace(
                            {
                                "name": data["namespace"],
                                "uid": data["namespace_uid"],
                                "cluster_name": data["cluster_name"],
                            }
                        )
                    )
                    results.append(self._wrap(raw, node=scope))
                grant = self._stamp(mapper.map_rbac_grant(data))
                results.append(self._wrap(raw, node=grant))
                results.append(self._wrap(raw, edge=mapper.map_allows_edge(grant, scope)))
                for subject in data.get("subjects", []):
                    holder = self._stamp(mapper.map_rbac_subject(subject, data.get("namespace")))
                    if holder is None:
                        continue
                    results.append(self._wrap(raw, node=holder))
                    results.append(
                        self._wrap(raw, edge=mapper.map_has_role_edge(holder, grant, data))
                    )

        elif raw.source == "terraform":
            node = self._stamp(mapper.map_resource(raw.raw_data["resource"]))
            if node:
                results.append(self._wrap(raw, node=node))

        elif raw.source == "gitea":
            obj_type = raw.raw_data.get("object_type")
            if obj_type == "repository":
                repo_node = self._stamp(mapper.map_repo(raw.raw_data))
                results.append(self._wrap(raw, node=repo_node))
                cache_key = (raw.tenant_id, raw.raw_data["repo_id"])
                self._repo_node_cache[cache_key] = repo_node

                # FIX-2 : produire un événement nœud + un événement arête
                # par dépendance, en réutilisant map_repo_dependency_edge()
                # déjà présent dans GiteaMapper (jusqu'ici jamais appelé).
                for dep in raw.raw_data.get("dependencies", []):
                    dep_node = self._stamp(mapper.map_dependency(dep))
                    results.append(self._wrap(raw, node=dep_node))
                    edge = mapper.map_repo_dependency_edge(repo_node, dep_node)
                    results.append(self._wrap(raw, edge=edge))

        else:
            results.extend(self._normalize_exhaustivity(raw, mapper))

        return results

    def _normalize_exhaustivity(self, raw: RawEvent, mapper: Any) -> list[NormalizedEvent]:
        """DEC-053 : sources P2.19 à P2.24. Les nœuds SaaS (P2.19) et les nœuds de repli EA
        (P2.23) portent déjà leur id définitif (indépendant de la source) : pas de _stamp."""
        out: list[NormalizedEvent] = []
        obj = raw.raw_data.get("object_type")
        if raw.source == "network_egress" and obj == "saas_usage":
            node = mapper.map_usage(raw.raw_data["usage"])
            if node is not None:
                out.append(self._wrap(raw, node=node))
        elif raw.source == "expense" and obj == "saas_subscription":
            sub = raw.raw_data["subscription"]
            node = mapper.map_subscription(sub)
            if node is not None:
                out.append(self._wrap(raw, node=node))
                for me in mapper.map_owned_by_edges(node, sub):
                    out.append(self._wrap(raw, matched_edge=me))
        elif raw.source == "cloud_generic":
            record = raw.raw_data["record"]
            if obj == "cloud_account":
                out.append(
                    self._wrap(raw, node=self._stamp(mapper.map_account(CloudAccount(**record))))
                )
            elif obj == "cloud_resource":
                res = CloudResource(**record)
                node = self._stamp(mapper.map_resource(res))
                if node is not None:
                    out.append(self._wrap(raw, node=node))
                    out.append(self._wrap(raw, edge=mapper.map_containment_edge(res)))
            elif obj == "cloud_role_assignment":
                ra = CloudRoleAssignment(**record)
                grant = self._stamp(mapper.map_role_grant(ra))
                assert grant is not None
                out.append(self._wrap(raw, node=grant))
                out.append(self._wrap(raw, edge=mapper.map_scope_edge(ra, grant)))
                principal = mapper.map_principal_edge(ra, grant)
                if principal is not None:
                    out.append(self._wrap(raw, edge=principal))
        elif raw.source == "observability" and obj == "scrape_status":
            out.append(self._wrap(raw, enrichment=mapper.map_scrape_status(raw.raw_data["group"])))
        elif raw.source == "network_physical" and obj == "network_device":
            device = raw.raw_data["device"]
            out.append(self._wrap(raw, node=self._stamp(mapper.map_device(device))))
            direct, matched = mapper.map_links(device)
            out += [self._wrap(raw, edge=e) for e in direct]
            out += [self._wrap(raw, matched_edge=m) for m in matched]
        elif raw.source == "ea_tool":
            if obj == "ea_application":
                out.append(
                    self._wrap(raw, enrichment=mapper.map_application(raw.raw_data["application"]))
                )
            elif obj == "ea_interface":
                out.append(self._wrap(raw, matched_edge=mapper.map_interface(raw.raw_data)))
            elif obj == "ea_process_link":
                out.append(self._wrap(raw, matched_edge=mapper.map_process_link(raw.raw_data)))
        elif raw.source == "secrets_manager" and obj == "application_secrets":
            out.append(
                self._wrap(raw, enrichment=mapper.map_application_secrets(raw.raw_data["group"]))
            )
        return out

    def _wrap(
        self,
        raw: RawEvent,
        node: CuzNode | None = None,
        edge: CuzEdge | None = None,
        enrichment: NodeEnrichment | None = None,
        matched_edge: MatchedEdge | None = None,
    ) -> NormalizedEvent:
        return NormalizedEvent(
            event_id=str(uuid.uuid4()),
            raw_event_id=raw.event_id,
            tenant_id=raw.tenant_id,
            source=raw.source,
            event_type=raw.event_type,
            timestamp=raw.timestamp,
            node=node,
            edge=edge,
            enrichment=enrichment,
            matched_edge=matched_edge,
        )
